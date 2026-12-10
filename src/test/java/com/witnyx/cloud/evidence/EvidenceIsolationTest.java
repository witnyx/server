package com.witnyx.cloud.evidence;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.anchor.Anchor;
import com.witnyx.cloud.anchor.AnchorProperties;
import com.witnyx.cloud.anchor.AnchorService;
import com.witnyx.cloud.anchor.ConfiguredTimestampClient;
import com.witnyx.cloud.anchor.MerkleTree;
import com.witnyx.cloud.anchor.Rfc3161TimestampClient;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Hex;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.RecordingSleeper;
import com.witnyx.cloud.testing.TestTimestampAuthority;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Row-level security on the four evidence tables (plan M9b, ruling M9b-1): a tenant's scope shows its own chain, its
 * entries and its anchor leaves, and the system chain's; with no scope, only the system chain's; every anchor is
 * visible everywhere. The queries here have no WHERE clause on the tenant: the policies alone decide. Two tenants,
 * {@code a} and {@code b}, each get a chain with one entry, made in its own scope, and the system chain one new entry,
 * so that all three are in the one anchor each test makes. Other tests' chains may be in it too; they belong to other
 * tenants.
 */
class EvidenceIsolationTest extends DatabaseTest {

    private static final Instant T0 = Instant.parse("2026-11-16T09:00:00Z");
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final String THREE_CHAINS = "SELECT id FROM evidence_chains WHERE id IN (?, ?, ?) ORDER BY id";
    private static final String CHAINS_WITH_ENTRIES = "SELECT DISTINCT chain_id FROM evidence_entries";
    private static final String LEAF_CHAINS =
            "SELECT chain_id FROM anchor_leaves WHERE anchor_id = ? ORDER BY chain_id";
    private static final String ANCHOR = "SELECT count(*) FROM anchors WHERE id = ?";

    @Autowired
    EvidenceLog log;

    @Autowired
    TenantScope scope;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    ArtefactStore store;

    @Autowired
    MutableClock clock;

    @Autowired
    RecordingSleeper sleeper;

    private TestTimestampAuthority authority;
    private AnchorService anchors;
    private UUID a;
    private UUID b;
    private long chainA;
    private long chainB;
    private long system;
    private Anchor anchor;

    @BeforeEach
    void twoTenantChainsAndTheSystemChainInOneAnchor() {
        clock.set(T0);
        authority = TestTimestampAuthority.startWithCa(clock);
        anchors = anchorService(authority);
        a = UUID.randomUUID();
        b = UUID.randomUUID();
        chainA = chainWithOneEntry(a);
        chainB = chainWithOneEntry(b);
        system = log.systemChainId();
        log.append(system, EvidenceType.SOURCE_SNAPSHOT, Map.of("isolation", "system"), List.of(), "system");
        anchor = anchors.anchorPending().orElseThrow();
    }

    @AfterEach
    void stopAuthority() {
        authority.close();
    }

    @Test
    void eachTenantSeesItsOwnChainItsEntriesItsLeavesAndTheSystemChain() {
        scope.run(a, () -> {
            assertThat(jdbc.sql(THREE_CHAINS).params(chainA, chainB, system).query(Long.class).list())
                    .containsExactlyInAnyOrder(chainA, system);
            assertThat(jdbc.sql(CHAINS_WITH_ENTRIES).query(Long.class).list())
                    .contains(chainA, system).doesNotContain(chainB);
            assertThat(jdbc.sql(LEAF_CHAINS).param(anchor.id()).query(Long.class).list())
                    .containsExactlyInAnyOrder(chainA, system);
            assertThat(jdbc.sql(ANCHOR).param(anchor.id()).query(Long.class).single()).isOne();
        });
    }

    @Test
    void withNoScopeOnlyTheSystemChainAndTheAnchorsAreVisible() {
        assertThat(jdbc.sql(THREE_CHAINS).params(chainA, chainB, system).query(Long.class).list())
                .containsExactly(system);
        assertThat(jdbc.sql(CHAINS_WITH_ENTRIES).query(Long.class).list()).isSubsetOf(system);
        assertThat(jdbc.sql(LEAF_CHAINS).param(anchor.id()).query(Long.class).list()).containsExactly(system);
        assertThat(jdbc.sql(ANCHOR).param(anchor.id()).query(Long.class).single()).isOne();
    }

    @Test
    void anotherTenantsChainCannotBeMadeReadOrAppendedToInsideTheScope() {
        assertThatThrownBy(() -> scope.run(a, () -> log.createTenantChain(b)))
                .rootCause()
                .hasMessageContaining("new row violates row-level security policy for table \"evidence_chains\"");
        assertThatThrownBy(() -> scope.run(a, () -> log.append(chainB, EvidenceType.SOURCE_SNAPSHOT,
                Map.of("isolation", "intruder"), List.of(), "system")))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unknown evidence chain " + chainB);
        assertThatThrownBy(() -> scope.run(a, () -> jdbc.sql("""
                        INSERT INTO evidence_entries (chain_id, seq, type, recorded_at, canonical, hash, prev_hash)
                        VALUES (?, 2, 'source_snapshot', now(), '{}', ?, ?)""")
                .params(chainB, neverStored(), neverStored()).update()))
                .rootCause()
                .hasMessageContaining("new row violates row-level security policy for table \"evidence_entries\"");
    }

    @Test
    void theFourTablesHaveRowLevelSecurityThatTheApplicationRoleCannotBypass() {
        List<String> secured = ownerJdbc().sql("""
                        SELECT relname FROM pg_class
                        WHERE relnamespace = 'public'::regnamespace
                          AND relname IN ('anchor_leaves', 'anchors', 'evidence_chains', 'evidence_entries')
                          AND relrowsecurity AND NOT relforcerowsecurity
                        ORDER BY relname""")
                .query(String.class).list();

        assertThat(secured).containsExactly("anchor_leaves", "anchors", "evidence_chains", "evidence_entries");
    }

    @Test
    void oneTenantsProofMatchesTheProofFromEveryLeaf() {
        List<byte[]> everyLeaf = ownerJdbc().sql(
                        "SELECT entry_hash FROM anchor_leaves WHERE anchor_id = ? ORDER BY leaf_index")
                .param(anchor.id()).query(String.class).list().stream().map(Hex::parse).toList();
        int indexOfA = ownerJdbc().sql("SELECT leaf_index FROM anchor_leaves WHERE anchor_id = ? AND chain_id = ?")
                .params(anchor.id(), chainA).query(Integer.class).single();

        List<String> proof = scope.call(a, () -> anchors.inclusionProof(anchor.id(), chainA));

        assertThat(proof).isNotEmpty()
                .isEqualTo(MerkleTree.inclusionProof(indexOfA, everyLeaf).stream().map(Hex::of).toList());
    }

    @Test
    void anInclusionProofForAnotherTenantsChainIsRefused() {
        assertThatThrownBy(() -> scope.call(a, () -> anchors.inclusionProof(anchor.id(), chainB)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("anchor " + anchor.id() + " has no leaf for chain " + chainB);
    }

    /** A new chain of {@code tenant}, with one entry, made in its scope. */
    private long chainWithOneEntry(UUID tenant) {
        return scope.call(tenant, () -> {
            long chain = log.createTenantChain(tenant);
            log.append(chain, EvidenceType.SOURCE_SNAPSHOT, Map.of("isolation", "tenant"), List.of(), "system");
            return chain;
        });
    }

    private AnchorService anchorService(TestTimestampAuthority tsa) {
        return new AnchorService(jdbc, store, List.of(client(tsa)),
                new AnchorProperties(true, "-", Duration.ofHours(1), Duration.ofHours(3), 3, Duration.ofSeconds(20),
                        List.of()),
                clock, sleeper);
    }

    /** A qualified provider that trusts the authority's CA and stores that CA's certificate with each anchor. */
    private ConfiguredTimestampClient client(TestTimestampAuthority tsa) {
        try {
            return new ConfiguredTimestampClient(new Rfc3161TimestampClient("isolation-tsa", tsa.url(), true, HTTP,
                    Duration.ofSeconds(5), List.of(tsa.caCertificate()), clock, new SecureRandom()),
                    pem(tsa.caCertificate()));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** A SHA-256 that names no entry. */
    private static String neverStored() {
        return Sha256.hex(UUID.randomUUID().toString().getBytes(StandardCharsets.US_ASCII));
    }

    /** The certificate as PEM, the way {@code openssl x509 -outform PEM} writes it. */
    private static byte[] pem(X509Certificate certificate) throws Exception {
        Base64.Encoder base64 = Base64.getMimeEncoder(64, new byte[] {'\n'});
        return ("-----BEGIN CERTIFICATE-----\n" + base64.encodeToString(certificate.getEncoded())
                + "\n-----END CERTIFICATE-----\n").getBytes(StandardCharsets.US_ASCII);
    }
}
