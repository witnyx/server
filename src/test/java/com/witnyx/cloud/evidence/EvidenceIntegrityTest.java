package com.witnyx.cloud.evidence;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.anchor.Anchor;
import com.witnyx.cloud.anchor.AnchorLeaf;
import com.witnyx.cloud.anchor.AnchorProperties;
import com.witnyx.cloud.anchor.AnchorService;
import com.witnyx.cloud.anchor.ConfiguredTimestampClient;
import com.witnyx.cloud.anchor.Rfc3161TimestampClient;
import com.witnyx.cloud.anchor.TimestampResult;
import com.witnyx.cloud.artefact.ArtefactCorruptedException;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Hex;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.RecordingSleeper;
import com.witnyx.cloud.testing.TestTimestampAuthority;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampToken;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.jdbc.core.SqlTypeValue;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The integrity check (plan C4, ruling 15) over the shared database. {@code check()} covers every chain and every
 * anchor in it, and other test classes leave damaged ones behind on purpose ({@code EvidenceVerifyTest},
 * {@code AnchorSchemaTest}, {@code AnchorServiceTest}), so these tests assert only on the chains and anchors they
 * create. Anchors come from the real {@link AnchorService} and a {@link TestTimestampAuthority} whose signer
 * certificate is issued by a test CA; each anchor stores that CA's certificate as its chain. A damaged anchor is a
 * copy of a real one with one value changed, written by the owner: anchors cannot be updated, not even by the
 * owner, and the application role adds them only through {@code witnyx_anchor_add}, which takes as a leaf only a
 * stored entry or its chain's recorded head.
 */
@ExtendWith(OutputCaptureExtension.class)
class EvidenceIntegrityTest extends DatabaseTest {

    private static final Instant T0 = Instant.parse("2026-11-16T09:00:00Z");
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final String TRIGGER = "evidence_entries_append_only";

    @Autowired
    EvidenceIntegrity integrity;

    @Autowired
    EvidenceLog log;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    ArtefactStore store;

    @Autowired
    MutableClock clock;

    @Autowired
    RecordingSleeper sleeper;

    @Autowired
    PlatformTransactionManager transactionManager;

    @Autowired
    TenantScope scope;

    private TestTimestampAuthority authority;
    private AnchorService anchors;

    /** Anchors whatever earlier tests left pending, so the anchors a test makes hold only its own chains. */
    @BeforeEach
    void anchorWhatIsPending() {
        clock.set(T0);
        authority = TestTimestampAuthority.startWithCa(clock);
        anchors = anchorService(authority);
        anchors.anchorPending();
    }

    @AfterEach
    void stopAuthority() {
        authority.close();
    }

    @Test
    void intactChainsAndTheirAnchorPassAndEveryChainAndAnchorIsChecked(CapturedOutput output) {
        long chain = chainWith(2);
        long empty = chainWith(0);
        Anchor anchor = anchors.anchorPending().orElseThrow();
        List<Long> chainIds = ownerJdbc().sql("SELECT id FROM evidence_chains ORDER BY id").query(Long.class).list();
        int anchorCount = jdbc.sql("SELECT count(*) FROM anchors").query(Integer.class).single();

        IntegrityReport report = integrity.check();

        assertThat(report.chains()).extracting(ChainVerification::chainId).containsExactlyElementsOf(chainIds);
        assertThat(report.chains()).contains(
                new ChainVerification(chain, true, 2, null, null),
                new ChainVerification(empty, true, 0, null, null));
        assertThat(report.anchorsChecked()).isEqualTo(anchorCount);
        assertThat(problemsOf(report, Set.of(anchor.id()))).isEmpty();
        long broken = report.chains().stream().filter(verification -> !verification.intact()).count();
        assertThat(output.getAll().lines().filter(line -> line.contains("evidence-check: ")
                && line.contains(" INFO ")))
                .containsExactly(lineEnding(output, "evidence-check: " + chainIds.size() + " chains, " + broken
                        + " broken; " + anchorCount + " anchors, " + report.anchors().size() + " failed"));
    }

    /**
     * Plan M9b, review focus 2: under row-level security the check still verifies every chain, the chain of a tenant
     * id with no tenant row included, so it never skips one it can no longer see outside a scope.
     */
    @Test
    void everyChainIsCheckedUnderRowLevelSecurity() {
        UUID tenant = UUID.randomUUID();
        long chain = scope.call(tenant, () -> log.createTenantChain(tenant));
        assertThat(jdbc.sql("SELECT count(*) FROM evidence_chains WHERE id = ?").param(chain).query(Long.class)
                .single()).as("the chain outside its scope").isZero();

        IntegrityReport report = integrity.check();

        assertThat(report.chains()).hasSize(
                ownerJdbc().sql("SELECT count(*) FROM evidence_chains").query(Integer.class).single());
        assertThat(report.chains()).extracting(ChainVerification::chainId).contains(chain);
    }

    @Test
    void aBrokenChainIsReportedAtItsFirstBadSeqAndLogged(CapturedOutput output) throws SQLException {
        long chain = chainWith(3);
        tamper("UPDATE evidence_entries SET canonical = replace(canonical, '\"n\":2', '\"n\":20') "
                + "WHERE chain_id = ? AND seq = 2", chain);

        IntegrityReport report = integrity.check();

        assertThat(report.chains()).contains(new ChainVerification(chain, false, 1, 2L, "hash mismatch"));
        assertThat(report.ok()).isFalse();
        assertThat(lineEnding(output, "evidence-check: chain " + chain + " broken at seq 2: hash mismatch"))
                .contains(" ERROR ");
    }

    @Test
    void eachDamagedCopyOfAnAnchorIsReportedWithItsFirstProblemOnly(CapturedOutput output) throws Exception {
        long chain = chainWith(2);
        Anchor anchor = anchors.anchorPending().orElseThrow();
        chainWith(1);
        Anchor other = anchors.anchorPending().orElseThrow();
        byte[] token = store.get(anchor.tokenSha256()).orElseThrow();
        // The last byte of the DER token is the last byte of the ECDSA signature, which nothing else covers.
        byte[] badSignature = token.clone();
        badSignature[badSignature.length - 1] ^= 0x01;
        String untrusted;
        try (TestTimestampAuthority stranger = TestTimestampAuthority.startWithCa(clock)) {
            untrusted = store.put(pem(stranger.caCertificate()));
        }

        long unchanged = copy(anchor, copy -> {
        });
        Map<Long, String> expected = new LinkedHashMap<>();
        expected.put(copy(anchor, copy -> copy.treeSize++), "leaves do not give the root");
        expected.put(copy(anchor, copy -> copy.root = "0".repeat(64)), "leaves do not give the root");
        expected.put(copy(anchor, copy -> copy.leaves = moved(copy.leaves, chain, 7)), "leaf entry missing");
        expected.put(copy(anchor, copy -> copy.leaves = moved(copy.leaves, chain, 1)), "leaf hash mismatch");
        expected.put(copy(anchor, copy -> copy.token = neverStored()), "token missing");
        expected.put(copy(anchor, copy -> copy.token = store.put("not a token".getBytes(StandardCharsets.US_ASCII))),
                "token unreadable");
        expected.put(copy(anchor, copy -> copy.token = other.tokenSha256()), "imprint mismatch");
        expected.put(copy(anchor, copy -> copy.genTime = copy.genTime.plusMillis(1)), "gen time mismatch");
        expected.put(copy(anchor, copy -> copy.token = store.put(badSignature)), "signature invalid");
        expected.put(copy(anchor, copy -> copy.trust = neverStored()), "certificate chain missing");
        expected.put(copy(anchor, copy -> copy.trust = untrusted), "certificate not trusted");
        expected.put(copy(anchor, copy -> {
            copy.treeSize++;
            copy.token = neverStored();
        }), "leaves do not give the root");

        IntegrityReport report = integrity.check();

        assertThat(problemsOf(report, Set.of(anchor.id(), other.id(), unchanged))).isEmpty();
        assertThat(problemsOf(report, expected.keySet())).isEqualTo(expected);
        for (Map.Entry<Long, String> failed : expected.entrySet()) {
            assertThat(lineEnding(output, "evidence-check: anchor " + failed.getKey() + " failed: " + failed.getValue()))
                    .contains(" ERROR ");
        }
    }

    @Test
    void withoutAStoredChainOnlyTheSignatureIsChecked() throws Exception {
        chainWith(1);
        Anchor anchor = anchors.anchorPending().orElseThrow();
        TimestampResult foreign;
        try (TestTimestampAuthority stranger = TestTimestampAuthority.startWithCa(clock)) {
            foreign = client(stranger).client().timestamp(Hex.parse(anchor.root()));
        }
        String foreignToken = store.put(foreign.tokenDer());

        long withoutChain = copy(anchor, copy -> {
            copy.token = foreignToken;
            copy.genTime = foreign.genTime();
            copy.trust = null;
        });
        long withChain = copy(anchor, copy -> {
            copy.token = foreignToken;
            copy.genTime = foreign.genTime();
        });

        IntegrityReport report = integrity.check();

        assertThat(problemsOf(report, Set.of(withoutChain, withChain)))
                .isEqualTo(Map.of(withChain, "certificate not trusted"));
    }

    @Test
    void anArtefactWhoseBytesNoLongerMatchItsNameIsUnreadableOrUntrusted() {
        chainWith(1);
        Anchor anchor = anchors.anchorPending().orElseThrow();
        String corruptToken = store.put("token changed on disk".getBytes(StandardCharsets.US_ASCII));
        String corruptTrust = store.put("trust changed on disk".getBytes(StandardCharsets.US_ASCII));
        ArtefactStore disk = corrupting(Set.of(corruptToken, corruptTrust));

        long badToken = copy(anchor, copy -> copy.token = corruptToken);
        long badTrust = copy(anchor, copy -> copy.trust = corruptTrust);

        IntegrityReport report = new EvidenceIntegrity(log, jdbc, disk, scope, EvidenceIntegrity.PAGE_SIZE).check();

        assertThat(problemsOf(report, Set.of(anchor.id(), badToken, badTrust)))
                .isEqualTo(Map.of(badToken, "token unreadable", badTrust, "certificate not trusted"));
    }

    /**
     * Added in Task 9 fix round 1: a token validly signed with a certificate that lacks the critical timeStamping
     * extended key usage. The client refuses such a token when an anchor is written, so the check must not pass it.
     */
    @Test
    void aSignerWithoutTheTimestampingUsageIsASignatureProblem() throws Exception {
        chainWith(1);
        Anchor anchor = anchors.anchorPending().orElseThrow();
        authority.signWithoutTimestampingUsageNext();
        byte[] token = rawToken(authority, Hex.parse(anchor.root()));
        assertThat(signerOf(token).getExtendedKeyUsage()).isNull();
        String stored = store.put(token);
        Instant genTime = parsed(token).getTimeStampInfo().getGenTime().toInstant();

        long withoutUsage = copy(anchor, copy -> {
            copy.token = stored;
            copy.genTime = genTime;
        });

        IntegrityReport report = integrity.check();

        assertThat(problemsOf(report, Set.of(anchor.id(), withoutUsage)))
                .isEqualTo(Map.of(withoutUsage, "signature invalid"));
    }

    /** Added in Task 9 fix round 1: the token's signer ID names a certificate the token does not carry. */
    @Test
    void aTokenWithoutTheCertificateItsSignerIdNamesIsASignatureProblem() throws Exception {
        chainWith(1);
        Anchor anchor = anchors.anchorPending().orElseThrow();
        authority.omitCertificateNext();
        byte[] token = rawToken(authority, Hex.parse(anchor.root()));
        assertThat(parsed(token).getCertificates().getMatches(null)).isEmpty();
        String stored = store.put(token);
        Instant genTime = parsed(token).getTimeStampInfo().getGenTime().toInstant();

        long withoutSigner = copy(anchor, copy -> {
            copy.token = stored;
            copy.genTime = genTime;
        });

        IntegrityReport report = integrity.check();

        assertThat(problemsOf(report, Set.of(anchor.id(), withoutSigner)))
                .isEqualTo(Map.of(withoutSigner, "signature invalid"));
    }

    /**
     * Added in Task 9 fix round 1: a stored certificate chain that hashes right but holds no certificate, either
     * empty (read as no certificates) or text (refused by the certificate parser).
     */
    @Test
    void aStoredChainThatHoldsNoCertificateIsNotTrusted() {
        chainWith(1);
        Anchor anchor = anchors.anchorPending().orElseThrow();
        String empty = store.put(new byte[0]);
        String text = store.put("no certificate here\n".getBytes(StandardCharsets.US_ASCII));

        long emptyChain = copy(anchor, copy -> copy.trust = empty);
        long textChain = copy(anchor, copy -> copy.trust = text);

        IntegrityReport report = integrity.check();

        assertThat(problemsOf(report, Set.of(anchor.id(), emptyChain, textChain)))
                .isEqualTo(Map.of(emptyChain, "certificate not trusted", textChain, "certificate not trusted"));
    }

    @Test
    void theChainIsCheckedAtTheTokensTimeSoAnExpiredCertificateStillPasses() {
        Instant past = Instant.parse("2021-03-01T09:00:00Z");
        clock.set(past);
        Anchor anchor;
        try (TestTimestampAuthority old = TestTimestampAuthority.startWithCa(clock)) {
            chainWith(1);
            anchor = anchorService(old).anchorPending().orElseThrow();
        }
        assertThat(old(anchor)).isTrue();
        clock.set(T0);

        IntegrityReport report = integrity.check();

        assertThat(problemsOf(report, Set.of(anchor.id()))).isEmpty();
    }

    @Test
    void anchorsAreReadInPagesWithoutSkippingOne() {
        for (int i = 0; i < 3; i++) {
            chainWith(1);
            anchors.anchorPending().orElseThrow();
        }
        int anchorCount = jdbc.sql("SELECT count(*) FROM anchors").query(Integer.class).single();

        IntegrityReport report = new EvidenceIntegrity(log, jdbc, store, scope, 2).check();

        assertThat(report.anchorsChecked()).isEqualTo(anchorCount);
        assertThat(report.anchors()).extracting(IntegrityReport.AnchorProblem::anchor).isSorted()
                .doesNotHaveDuplicates();
    }

    @Test
    void theCheckRefusesToRunInsideATransaction() {
        TransactionTemplate transaction = new TransactionTemplate(transactionManager);

        assertThatThrownBy(() -> transaction.executeWithoutResult(status -> integrity.check()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("the integrity check runs outside any transaction");
    }

    @Test
    void aReportIsOkOnlyWhenEveryChainIsIntactAndNoAnchorFailed() {
        ChainVerification intact = new ChainVerification(1, true, 3, null, null);
        ChainVerification broken = new ChainVerification(2, false, 1, 2L, "hash mismatch");
        IntegrityReport.AnchorProblem failed = new IntegrityReport.AnchorProblem(5, "token missing");

        assertThat(new IntegrityReport(List.of(intact), List.of(), 4).ok()).isTrue();
        assertThat(new IntegrityReport(List.of(), List.of(), 0).ok()).isTrue();
        assertThat(new IntegrityReport(List.of(intact, broken), List.of(), 4).ok()).isFalse();
        assertThat(new IntegrityReport(List.of(intact), List.of(failed), 4).ok()).isFalse();
    }

    @Test
    void aReportCopiesItsLists() {
        List<ChainVerification> chains = new ArrayList<>(List.of(new ChainVerification(1, true, 3, null, null)));
        IntegrityReport report = new IntegrityReport(chains, List.of(), 0);
        chains.add(new ChainVerification(2, false, 1, 2L, "hash mismatch"));

        assertThat(report.chains()).hasSize(1);
        assertThat(report.ok()).isTrue();
        assertThatThrownBy(() -> report.anchors().add(new IntegrityReport.AnchorProblem(1, "token missing")))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    /** The store, except that reading one of {@code corrupted} fails as a file changed on disk does. */
    private ArtefactStore corrupting(Set<String> corrupted) {
        return new ArtefactStore() {
            @Override
            public String put(byte[] content) {
                return store.put(content);
            }

            @Override
            public Optional<byte[]> get(String sha256) {
                if (corrupted.contains(sha256)) {
                    throw new ArtefactCorruptedException("artefact " + sha256 + " does not match its hash");
                }
                return store.get(sha256);
            }

            @Override
            public boolean exists(String sha256) {
                return store.exists(sha256);
            }
        };
    }

    /** The anchor's certificates have expired by now: the signer's a year after it was made, the CA's after two. */
    private static boolean old(Anchor anchor) {
        return anchor.genTime().plus(Duration.ofDays(731)).isBefore(Instant.now());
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
            return new ConfiguredTimestampClient(new Rfc3161TimestampClient("integrity-tsa", tsa.url(), true, HTTP,
                    Duration.ofSeconds(5), List.of(tsa.caCertificate()), clock, new SecureRandom()),
                    pem(tsa.caCertificate()));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * A new tenant chain with {@code entries} entries whose subjects are {"n":1}, {"n":2} and so on, made in its
     * tenant's scope.
     */
    private long chainWith(int entries) {
        UUID tenant = UUID.randomUUID();
        return scope.call(tenant, () -> {
            long chain = log.createTenantChain(tenant);
            for (int n = 1; n <= entries; n++) {
                log.append(chain, EvidenceType.SOURCE_SNAPSHOT, Map.of("n", n), List.of(), "system");
            }
            return chain;
        });
    }

    /** The anchors among {@code ids} that failed, with their problem. */
    private static Map<Long, String> problemsOf(IntegrityReport report, Set<Long> ids) {
        return report.anchors().stream().filter(problem -> ids.contains(problem.anchor()))
                .collect(Collectors.toMap(IntegrityReport.AnchorProblem::anchor,
                        IntegrityReport.AnchorProblem::problem));
    }

    /** The one line of output that ends with {@code text}. */
    private static String lineEnding(CapturedOutput output, String text) {
        List<String> lines = output.getAll().lines().filter(line -> line.endsWith(text)).toList();
        assertThat(lines).as("lines ending with: " + text).hasSize(1);
        return lines.getFirst();
    }

    /** The anchor's stored values, which a test changes before {@link #copy} writes them as a new anchor. */
    private static final class Copy {

        String root;
        int treeSize;
        Instant genTime;
        String token;
        String trust;
        List<AnchorLeaf> leaves;

        Copy(Anchor anchor) {
            root = anchor.root();
            treeSize = anchor.treeSize();
            genTime = anchor.genTime();
            token = anchor.tokenSha256();
            trust = anchor.trustSha256();
            leaves = anchor.leaves();
        }
    }

    /**
     * Writes the anchor again, changed by {@code change}, with its leaves, in one statement as the owner; returns the
     * new ID.
     */
    private long copy(Anchor anchor, Consumer<Copy> change) {
        Copy copy = new Copy(anchor);
        change.accept(copy);
        return ownerJdbc().sql("""
                        WITH anchor AS (
                            INSERT INTO anchors
                                (created_at, root, tree_size, provider, qualified, gen_time, token_sha256, trust_sha256)
                            VALUES (?, ?, ?, 'integrity-copy', false, ?, ?, ?)
                            RETURNING id),
                        leaves AS (
                            INSERT INTO anchor_leaves (anchor_id, leaf_index, chain_id, seq, entry_hash)
                            SELECT anchor.id, leaf.leaf_index, leaf.chain_id, leaf.seq, leaf.entry_hash
                            FROM anchor, unnest(?::integer[], ?::bigint[], ?::bigint[], ?::text[])
                                AS leaf (leaf_index, chain_id, seq, entry_hash))
                        SELECT id FROM anchor""")
                .params(OffsetDateTime.ofInstant(T0, ZoneOffset.UTC), copy.root, copy.treeSize,
                        OffsetDateTime.ofInstant(copy.genTime, ZoneOffset.UTC), copy.token, copy.trust,
                        array("integer", copy.leaves.stream().map(AnchorLeaf::index).toArray()),
                        array("bigint", copy.leaves.stream().map(AnchorLeaf::chainId).toArray()),
                        array("bigint", copy.leaves.stream().map(AnchorLeaf::seq).toArray()),
                        array("text", copy.leaves.stream().map(AnchorLeaf::entryHash).toArray()))
                .query(Long.class).single();
    }

    /** The leaves, with the leaf of {@code chain} moved to {@code seq}; its hash and so the root stay as they were. */
    private static List<AnchorLeaf> moved(List<AnchorLeaf> leaves, long chain, long seq) {
        return leaves.stream().map(leaf -> leaf.chainId() == chain
                ? new AnchorLeaf(leaf.index(), chain, seq, leaf.entryHash()) : leaf).toList();
    }

    /** The token the authority sends for {@code digest}, read without the client, which would refuse some of them. */
    private static byte[] rawToken(TestTimestampAuthority tsa, byte[] digest) throws Exception {
        TimeStampRequestGenerator requests = new TimeStampRequestGenerator();
        requests.setCertReq(true);
        HttpResponse<byte[]> reply = HTTP.send(HttpRequest.newBuilder(tsa.url())
                        .header("Content-Type", "application/timestamp-query")
                        .POST(HttpRequest.BodyPublishers.ofByteArray(
                                requests.generate(TSPAlgorithms.SHA256, digest).getEncoded()))
                        .build(),
                HttpResponse.BodyHandlers.ofByteArray());
        assertThat(reply.statusCode()).isEqualTo(200);
        return new TimeStampResponse(reply.body()).getTimeStampToken().getEncoded(ASN1Encoding.DER);
    }

    private static TimeStampToken parsed(byte[] token) throws Exception {
        return new TimeStampToken(new CMSSignedData(token));
    }

    /** The one certificate the token carries. */
    private static X509Certificate signerOf(byte[] token) throws Exception {
        List<X509CertificateHolder> carried = new ArrayList<>(parsed(token).getCertificates().getMatches(null));
        assertThat(carried).hasSize(1);
        return new JcaX509CertificateConverter().getCertificate(carried.getFirst());
    }

    /** A SHA-256 that names no artefact. */
    private static String neverStored() {
        return Sha256.hex(UUID.randomUUID().toString().getBytes(StandardCharsets.US_ASCII));
    }

    private static SqlTypeValue array(String elementType, Object[] elements) {
        return (ps, index, sqlType, typeName) ->
                ps.setArray(index, ps.getConnection().createArrayOf(elementType, elements));
    }

    /** The certificate as PEM, the way {@code openssl x509 -outform PEM} writes it. */
    private static byte[] pem(X509Certificate certificate) throws Exception {
        Base64.Encoder base64 = Base64.getMimeEncoder(64, new byte[] {'\n'});
        return ("-----BEGIN CERTIFICATE-----\n" + base64.encodeToString(certificate.getEncoded())
                + "\n-----END CERTIFICATE-----\n").getBytes(StandardCharsets.US_ASCII);
    }

    /** As the owner, in one transaction: disable the trigger, run {@code sql} on exactly one row, enable it again. */
    private static void tamper(String sql, Object... params) throws SQLException {
        try (Connection connection = DriverManager.getConnection(
                POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword())) {
            connection.setAutoCommit(false);
            try (Statement statement = connection.createStatement()) {
                statement.execute("ALTER TABLE evidence_entries DISABLE TRIGGER " + TRIGGER);
            }
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                for (int i = 0; i < params.length; i++) {
                    statement.setObject(i + 1, params[i]);
                }
                assertThat(statement.executeUpdate()).isEqualTo(1);
            }
            try (Statement statement = connection.createStatement()) {
                statement.execute("ALTER TABLE evidence_entries ENABLE TRIGGER " + TRIGGER);
            }
            connection.commit();
        }
    }
}
