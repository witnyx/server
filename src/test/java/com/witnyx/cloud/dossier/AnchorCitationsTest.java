package com.witnyx.cloud.dossier;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.anchor.AnchorLeaf;
import com.witnyx.cloud.anchor.AnchorProperties;
import com.witnyx.cloud.anchor.AnchorService;
import com.witnyx.cloud.anchor.ConfiguredTimestampClient;
import com.witnyx.cloud.anchor.MerkleTree;
import com.witnyx.cloud.anchor.Rfc3161TimestampClient;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.artefact.FileArtefactStore;
import com.witnyx.cloud.crypto.Hex;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.RecordingSleeper;
import com.witnyx.cloud.testing.TestTimestampAuthority;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Anchor citations (ruling 5) over real anchors: an interim provider that is not qualified, and a qualified one.
 * The database is shared, so each test first anchors whatever earlier tests left pending, then works with chains it
 * creates, and asserts only on those and on its own anchors. Each tenant chain is made, appended to and read in its
 * tenant's scope, as row-level security requires (plan M9b, ruling M9b-1); the one test that reads the leaves of
 * several tenants' chains at once reads them as the owner.
 */
class AnchorCitationsTest extends DatabaseTest {

    private static final Instant T0 = Instant.parse("2026-11-16T09:00:00Z");
    private static final byte[] TRUST = "trust bundle of the qualified provider".getBytes(StandardCharsets.UTF_8);
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    @Autowired
    JdbcClient jdbc;

    @Autowired
    EvidenceLog log;

    @Autowired
    ArtefactStore store;

    @Autowired
    MutableClock clock;

    @Autowired
    RecordingSleeper sleeper;

    @Autowired
    TenantScope scope;

    @TempDir
    Path emptyStore;

    private TestTimestampAuthority qualifiedAuthority;
    private TestTimestampAuthority interimAuthority;

    @BeforeEach
    void startWithNothingPending() {
        clock.set(T0);
        qualifiedAuthority = TestTimestampAuthority.start(clock);
        interimAuthority = TestTimestampAuthority.start(clock);
        qualifiedService().anchorPending();
        sleeper.clear();
    }

    @AfterEach
    void stopAuthorities() {
        qualifiedAuthority.close();
        interimAuthority.close();
    }

    @Test
    void anchoringNamesTheFirstAnchorAndTheFirstQualifiedAnchor() {
        long chain = chainWith(1);
        var interim = interimService().anchorPending().orElseThrow();
        append(chain);
        var qualified = qualifiedService().anchorPending().orElseThrow();
        assertThat(interim.qualified()).isFalse();
        assertThat(qualified.qualified()).isTrue();
        AnchorCitations citations = citations(store);

        assertThat(in(chain, () -> citations.anchoring(chain, 1, citations.cut())))
                .isEqualTo(new EntryAnchoring(chain, 1, interim.id(), qualified.id()));
        assertThat(in(chain, () -> citations.anchoring(chain, 2, citations.cut())))
                .isEqualTo(new EntryAnchoring(chain, 2, qualified.id(), qualified.id()));
    }

    @Test
    void theTwoAnchorsAreTheSameWhenTheFirstAnchorIsQualified() {
        long chain = chainWith(1);
        var qualified = qualifiedService().anchorPending().orElseThrow();

        AnchorCitations citations = citations(store);

        assertThat(in(chain, () -> citations.anchoring(chain, 1, citations.cut())))
                .isEqualTo(new EntryAnchoring(chain, 1, qualified.id(), qualified.id()));
    }

    @Test
    void anEntryOnlyAnInterimAnchorCoversHasNoQualifiedAnchor() {
        long chain = chainWith(1);
        var interim = interimService().anchorPending().orElseThrow();
        AnchorCitations citations = citations(store);

        assertThat(in(chain, () -> citations.anchoring(chain, 1, citations.cut())))
                .isEqualTo(new EntryAnchoring(chain, 1, interim.id(), null));
    }

    @Test
    void anEntryNoAnchorCoversHasNeitherAnchor() {
        long chain = chainWith(1);
        qualifiedService().anchorPending().orElseThrow();
        append(chain);
        AnchorCitations citations = citations(store);

        assertThat(in(chain, () -> citations.anchoring(chain, 2, citations.cut())))
                .isEqualTo(new EntryAnchoring(chain, 2, null, null));
        assertThat(in(chain, () -> citations.anchoring(chain, 3, citations.cut())))
                .isEqualTo(new EntryAnchoring(chain, 3, null, null));
    }

    /**
     * The cut is the highest anchor id when it is read: an anchor made after it is not counted, though it covers
     * the entry, and a cut of 0 (no anchor yet) counts none.
     */
    @Test
    void anAnchorAboveTheCutIsNotCounted() {
        long chain = chainWith(1);
        var interim = interimService().anchorPending().orElseThrow();
        AnchorCitations citations = citations(store);
        long cut = citations.cut();
        append(chain);
        var qualified = qualifiedService().anchorPending().orElseThrow();

        assertThat(cut).isEqualTo(interim.id());
        assertThat(in(chain, () -> citations.anchoring(chain, 1, cut)))
                .isEqualTo(new EntryAnchoring(chain, 1, interim.id(), null));
        assertThat(in(chain, () -> citations.anchoring(chain, 2, cut)))
                .isEqualTo(new EntryAnchoring(chain, 2, null, null));
        assertThat(in(chain, () -> citations.anchoring(chain, 2, citations.cut())))
                .isEqualTo(new EntryAnchoring(chain, 2, qualified.id(), qualified.id()));
        assertThat(in(chain, () -> citations.anchoring(chain, 1, 0)))
                .isEqualTo(new EntryAnchoring(chain, 1, null, null));
    }

    @Test
    void anchoringRefusesASeqBelowOne() {
        AnchorCitations citations = citations(store);

        assertThatThrownBy(() -> citations.anchoring(chainWith(1), 0, citations.cut()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("seq starts at 1");
    }

    @Test
    void recordHoldsOnlyTheLeavesOfTheRequestedChainsWithProofsThatVerify() {
        long first = chainWith(2);
        long second = chainWith(1);
        long third = chainWith(3);
        var anchor = qualifiedService().anchorPending().orElseThrow();
        long fourth = chainWith(1);
        AnchorCitations citations = new AnchorCitations(new AnchorService(ownerJdbc(), store,
                List.of(configured(qualifiedAuthority, "qualified-tsa", true, TRUST)), properties(), clock, sleeper),
                store);

        AnchorRecord record = citations.record(anchor.id(), List.of(third, first, fourth));

        assertThat(record.id()).isEqualTo(anchor.id());
        assertThat(record.root()).isEqualTo(anchor.root());
        assertThat(record.treeSize()).isEqualTo(anchor.treeSize()).isGreaterThanOrEqualTo(3);
        assertThat(record.provider()).isEqualTo("qualified-tsa");
        assertThat(record.qualified()).isTrue();
        assertThat(record.genTime()).isEqualTo(anchor.genTime());
        assertThat(record.token()).isEqualTo(anchor.tokenSha256());
        assertThat(record.trust()).isEqualTo(anchor.trustSha256()).isNotNull();
        assertThat(record.leaves()).extracting(LeafRecord::chain).containsExactly(first, third);
        assertThat(record.leaves()).extracting(LeafRecord::index).isSorted();
        for (LeafRecord leaf : record.leaves()) {
            AnchorLeaf stored = anchor.leaves().stream().filter(each -> each.chainId() == leaf.chain())
                    .findFirst().orElseThrow();
            assertThat(leaf.seq()).isEqualTo(stored.seq());
            assertThat(leaf.entryHash()).isEqualTo(stored.entryHash())
                    .isEqualTo(in(leaf.chain(), () -> log.head(leaf.chain())).orElseThrow().hash());
            assertThat(leaf.index()).isEqualTo(stored.index());
            assertThat(MerkleTree.verifyInclusion(Hex.parse(leaf.entryHash()), leaf.index(), record.treeSize(),
                    leaf.proof().stream().map(Hex::parse).toList(), Hex.parse(record.root()))).isTrue();
        }
        assertThat(record.leaves()).extracting(LeafRecord::seq).containsExactly(2L, 3L);
        assertThat(citations.record(anchor.id(), List.of(second)).leaves()).extracting(LeafRecord::chain)
                .containsExactly(second);
        assertThat(citations.record(anchor.id(), List.of()).leaves()).isEmpty();
    }

    @Test
    void recordRefusesAnUnknownAnchor() {
        assertThatThrownBy(() -> citations(store).record(-1, List.of(chainWith(1))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unknown anchor");
    }

    @Test
    void bytesAreTheStoredTokenAndCertificateChain() {
        chainWith(1);
        var anchor = qualifiedService().anchorPending().orElseThrow();
        AnchorRecord record = citations(store).record(anchor.id(), List.of());

        AnchorBytes bytes = citations(store).bytes(record);

        assertThat(bytes.token()).isEqualTo(store.get(anchor.tokenSha256()).orElseThrow()).isNotEmpty();
        assertThat(bytes.trust()).isEqualTo(TRUST);
    }

    @Test
    void trustIsNullWhenTheProviderHadNoCertificateChain() {
        chainWith(1);
        var anchor = interimService().anchorPending().orElseThrow();
        AnchorRecord record = citations(store).record(anchor.id(), List.of());

        AnchorBytes bytes = citations(store).bytes(record);

        assertThat(record.trust()).isNull();
        assertThat(bytes.trust()).isNull();
        assertThat(bytes.token()).isEqualTo(store.get(anchor.tokenSha256()).orElseThrow());
    }

    @Test
    void bytesRefuseAnAnchorWhoseArtefactsAreMissing() {
        chainWith(1);
        var anchor = qualifiedService().anchorPending().orElseThrow();
        AnchorRecord record = citations(store).record(anchor.id(), List.of());
        AnchorCitations emptyStore = citations(new FileArtefactStore(this.emptyStore));

        assertThatThrownBy(() -> emptyStore.bytes(record))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("anchor artefact missing");

        ArtefactStore tokenOnly = new FileArtefactStore(this.emptyStore.resolve("token-only"));
        tokenOnly.put(store.get(anchor.tokenSha256()).orElseThrow());
        assertThatThrownBy(() -> citations(tokenOnly).bytes(record))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("anchor artefact missing");
    }

    /** The qualified provider first, with a certificate chain; it makes qualified anchors. */
    private AnchorService qualifiedService() {
        return service(configured(qualifiedAuthority, "qualified-tsa", true, TRUST));
    }

    /** A primary that is not qualified and has no certificate chain; it makes interim anchors. */
    private AnchorService interimService() {
        return service(configured(interimAuthority, "interim-tsa", false, null));
    }

    private AnchorService service(ConfiguredTimestampClient client) {
        return new AnchorService(jdbc, store, List.of(client), properties(), clock, sleeper);
    }

    private static AnchorProperties properties() {
        return new AnchorProperties(true, "-", Duration.ofHours(1), Duration.ofHours(3), 3, Duration.ofSeconds(20),
                List.of());
    }

    private AnchorCitations citations(ArtefactStore artefacts) {
        return new AnchorCitations(service(configured(qualifiedAuthority, "qualified-tsa", true, TRUST)), artefacts);
    }

    private ConfiguredTimestampClient configured(TestTimestampAuthority authority, String name, boolean qualified,
                                                 byte[] trustPem) {
        return new ConfiguredTimestampClient(new Rfc3161TimestampClient(name, authority.url(), qualified, HTTP,
                Duration.ofSeconds(5), List.of(authority.certificate()), clock, new SecureRandom()), trustPem);
    }

    /** A new tenant chain with {@code entries} entries, made in its tenant's scope. */
    private long chainWith(int entries) {
        UUID tenant = UUID.randomUUID();
        long chain = scope.call(tenant, () -> log.createTenantChain(tenant));
        for (int i = 0; i < entries; i++) {
            append(chain);
        }
        return chain;
    }

    private void append(long chain) {
        in(chain, () -> log.append(chain, EvidenceType.SOURCE_SNAPSHOT, Map.of("source", "anchor-citations-test"),
                List.of(), "system"));
    }

    /** {@code work} in the scope of the tenant whose chain {@code chain} is, as the owner reads it. */
    private <T> T in(long chain, Supplier<T> work) {
        UUID tenant = ownerJdbc().sql("SELECT tenant_id FROM evidence_chains WHERE id = ?").param(chain)
                .query(UUID.class).single();
        return scope.call(tenant, work);
    }
}
