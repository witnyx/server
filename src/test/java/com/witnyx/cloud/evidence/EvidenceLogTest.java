package com.witnyx.cloud.evidence;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.json.CanonicalJson;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import java.util.stream.LongStream;

import static com.witnyx.cloud.evidence.EvidenceType.SOURCE_SNAPSHOT;
import static com.witnyx.cloud.evidence.EvidenceType.SOURCE_UNAVAILABLE;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The evidence log against PostgreSQL. Each test makes its own tenant chain, or works relative to a head. A tenant
 * chain is made, appended to and read in its tenant's scope, as row-level security requires (plan M9b, ruling M9b-1).
 */
class EvidenceLogTest extends DatabaseTest {

    private static final String SHA_A = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    private static final String SHA_B = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    @Autowired
    EvidenceLog log;

    @Autowired
    MutableClock clock;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    TenantScope scope;

    @BeforeEach
    void resetClock() {
        clock.set(TEST_START);
    }

    private long newTenantChain() {
        return createTenantChain(UUID.randomUUID());
    }

    /** The chain of {@code tenant}, made in its scope. */
    private long createTenantChain(UUID tenant) {
        return scope.call(tenant, () -> log.createTenantChain(tenant));
    }

    private EvidenceEntry append(long chain, int n) {
        return in(chain, () -> log.append(chain, SOURCE_SNAPSHOT, Map.of("n", n), List.of(), "system"));
    }

    /**
     * {@code work} in the scope of the tenant whose chain {@code chain} is, as the owner reads it; outside any scope
     * for a chain without a tenant, or one that does not exist.
     */
    private <T> T in(long chain, Supplier<T> work) {
        UUID tenant = tenantOf(chain);
        return tenant == null ? work.get() : scope.call(tenant, work);
    }

    /** The tenant of the chain, as the owner reads it; null for the system chain or a chain that does not exist. */
    private static UUID tenantOf(long chain) {
        List<UUID> tenant = ownerJdbc().sql("SELECT tenant_id FROM evidence_chains WHERE id = ?").param(chain)
                .query(UUID.class).list();
        return tenant.isEmpty() ? null : tenant.getFirst();
    }

    @Test
    void systemChainIdIsTheMigrationsSystemChain() {
        Long expected = ownerJdbc().sql("SELECT id FROM evidence_chains WHERE kind = 'system'")
                .query(Long.class).single();
        assertThat(log.systemChainId()).isEqualTo(expected);
    }

    @Test
    void createTenantChainStartsAnEmptyChainAtTheClocksTime() {
        clock.set(Instant.parse("2026-11-20T10:00:00.123456Z"));
        UUID tenant = UUID.randomUUID();

        long chain = createTenantChain(tenant);

        Map<String, Object> row = ownerJdbc().sql(
                        "SELECT kind, tenant_id, created_at, head_seq, head_hash FROM evidence_chains WHERE id = ?")
                .param(chain).query().singleRow();
        assertThat(row.get("kind")).isEqualTo("tenant");
        assertThat(row.get("tenant_id")).isEqualTo(tenant);
        assertThat(((Timestamp) row.get("created_at")).toInstant())
                .isEqualTo(Instant.parse("2026-11-20T10:00:00.123Z"));
        assertThat(row.get("head_seq")).isEqualTo(0L);
        assertThat(row.get("head_hash")).isNull();
        assertThat(in(chain, () -> log.head(chain))).isEmpty();
    }

    @Test
    void aTenantGetsOnlyOneChain() {
        UUID tenant = UUID.randomUUID();
        createTenantChain(tenant);
        assertThatThrownBy(() -> createTenantChain(tenant))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("already has an evidence chain");
    }

    @Test
    void appendingGivesSeqOneToNChainedFromTheGenesisPrev() {
        long chain = newTenantChain();

        EvidenceEntry first = append(chain, 1);
        EvidenceEntry second = append(chain, 2);
        EvidenceEntry third = append(chain, 3);

        assertThat(List.of(first.seq(), second.seq(), third.seq())).containsExactly(1L, 2L, 3L);
        assertThat(first.prevHash()).isEqualTo(EvidenceEntry.GENESIS_PREV).isEqualTo("0".repeat(64));
        assertThat(second.prevHash()).isEqualTo(first.hash());
        assertThat(third.prevHash()).isEqualTo(second.hash());
        assertThat(in(chain, () -> log.head(chain))).contains(third);
    }

    @Test
    void theHashIsTheSha256OfTheStoredCanonicalText() {
        long chain = newTenantChain();
        EvidenceEntry entry = in(chain, () -> log.append(chain, SOURCE_SNAPSHOT, Map.of("source", "cisa-kev"),
                List.of(new ArtefactRef("body", SHA_A)), "system"));

        Map<String, Object> row = in(chain, () -> jdbc.sql("SELECT canonical, hash, prev_hash, type "
                        + "FROM evidence_entries WHERE chain_id = ? AND seq = 1")
                .param(chain).query().singleRow());
        assertThat(entry.hash()).isEqualTo(Sha256.hex(entry.canonical().getBytes(StandardCharsets.UTF_8)));
        assertThat(row.get("canonical")).isEqualTo(entry.canonical());
        assertThat(row.get("hash")).isEqualTo(entry.hash());
        assertThat(row.get("prev_hash")).isEqualTo(EvidenceEntry.GENESIS_PREV);
        assertThat(row.get("type")).isEqualTo("source_snapshot");
        assertThat(CanonicalJson.canonicalize(CanonicalJson.parse(entry.canonical()))).isEqualTo(entry.canonical());
    }

    @Test
    void theCanonicalTextHasExactlyTheHeaderKeysInJcsOrder() {
        clock.set(Instant.parse("2026-11-16T07:15:00.123Z"));
        UUID tenant = UUID.randomUUID();
        long chain = createTenantChain(tenant);

        EvidenceEntry entry = in(chain, () -> log.append(chain, SOURCE_SNAPSHOT, Map.of("source", "x", "n", 1),
                List.of(new ArtefactRef("body", SHA_A)), "user:4f1c2b7e-0d1a-4c55-9a43-1f0e2d3c4b5a"));

        assertThat(entry.canonical()).isEqualTo("{"
                + "\"actor\":\"user:4f1c2b7e-0d1a-4c55-9a43-1f0e2d3c4b5a\","
                + "\"artefacts\":[{\"name\":\"body\",\"sha256\":\"" + SHA_A + "\"}],"
                + "\"chain\":" + chain + ","
                + "\"prev\":\"" + "0".repeat(64) + "\","
                + "\"recordedAt\":\"2026-11-16T07:15:00.123Z\","
                + "\"seq\":1,"
                + "\"subject\":{\"n\":1,\"source\":\"x\"},"
                + "\"tenant\":\"" + tenant + "\","
                + "\"type\":\"source_snapshot\","
                + "\"v\":1}");
        Map<?, ?> tree = (Map<?, ?>) CanonicalJson.parse(entry.canonical());
        assertThat(new ArrayList<Object>(tree.keySet())).containsExactlyInAnyOrder(
                "v", "chain", "tenant", "seq", "type", "recordedAt", "actor", "subject", "artefacts", "prev");
    }

    @Test
    void theEntryCarriesWhatWasAppended() {
        long chain = newTenantChain();
        Map<String, Object> subject = new HashMap<>();
        subject.put("source", "enisa-kev");
        subject.put("itemCount", null);
        subject.put("bytes", 1234);

        EvidenceEntry entry = in(chain, () -> log.append(chain, SOURCE_UNAVAILABLE, subject,
                List.of(new ArtefactRef("body", SHA_A), new ArtefactRef("token.der", SHA_B)), "system"));

        assertThat(entry.chainId()).isEqualTo(chain);
        assertThat(entry.type()).isEqualTo(SOURCE_UNAVAILABLE);
        assertThat(entry.actor()).isEqualTo("system");
        assertThat(entry.subject()).containsEntry("source", "enisa-kev").containsEntry("itemCount", null)
                .containsEntry("bytes", 1234L).hasSize(3);
        assertThat(entry.artefacts()).containsExactly(new ArtefactRef("body", SHA_A), new ArtefactRef("token.der", SHA_B));
        assertThat(entry.recordedAt()).isEqualTo(TEST_START);
        assertThat(entry.canonical()).contains("\"recordedAt\":\"2026-11-16T07:15:00.000Z\"");
    }

    @Test
    void recordedAtIsTheClockTruncatedToMilliseconds() {
        clock.set(Instant.parse("2026-11-16T07:15:00.123456789Z"));
        long chain = newTenantChain();

        EvidenceEntry entry = append(chain, 1);

        Instant expected = Instant.parse("2026-11-16T07:15:00.123Z");
        assertThat(entry.recordedAt()).isEqualTo(expected);
        assertThat(entry.canonical()).contains("\"recordedAt\":\"2026-11-16T07:15:00.123Z\"");
        OffsetDateTime stored = in(chain, () -> jdbc.sql(
                        "SELECT recorded_at FROM evidence_entries WHERE chain_id = ? AND seq = 1")
                .param(chain).query(OffsetDateTime.class).single());
        assertThat(stored.toInstant()).isEqualTo(expected);
    }

    @Test
    void theSystemChainHasNoTenantAndGrowsFromItsCurrentHead() {
        long system = log.systemChainId();
        Optional<EvidenceEntry> before = log.head(system);

        EvidenceEntry entry = log.append(system, SOURCE_SNAPSHOT, Map.of("source", "test"), List.of(), "system");

        assertThat(entry.tenant()).isNull();
        assertThat(entry.canonical()).contains("\"tenant\":null");
        assertThat(entry.seq()).isEqualTo(before.map(EvidenceEntry::seq).orElse(0L) + 1);
        assertThat(entry.prevHash()).isEqualTo(before.map(EvidenceEntry::hash).orElse(EvidenceEntry.GENESIS_PREV));
    }

    @Test
    void tenantChainsAreIndependent() {
        UUID tenantA = UUID.randomUUID();
        long a = createTenantChain(tenantA);
        long b = newTenantChain();

        append(a, 1);
        EvidenceEntry a2 = append(a, 2);
        EvidenceEntry b1 = append(b, 1);

        assertThat(b1.seq()).isEqualTo(1);
        assertThat(b1.prevHash()).isEqualTo(EvidenceEntry.GENESIS_PREV);
        assertThat(a2.seq()).isEqualTo(2);
        assertThat(a2.tenant()).isEqualTo(tenantA.toString());
        assertThat(in(a, () -> log.entries(a, 1, 100))).extracting(EvidenceEntry::chainId).containsOnly(a)
                .hasSize(2);
        assertThat(in(b, () -> log.entries(b, 1, 100))).containsExactly(b1);
    }

    @Test
    void entriesReadsAWindowInSeqOrder() {
        long chain = newTenantChain();
        List<EvidenceEntry> appended = new ArrayList<>();
        for (int i = 1; i <= 5; i++) {
            appended.add(append(chain, i));
        }

        assertThat(in(chain, () -> log.entries(chain, 1, 1000))).containsExactlyElementsOf(appended);
        assertThat(in(chain, () -> log.entries(chain, 2, 2))).containsExactly(appended.get(1), appended.get(2));
        assertThat(in(chain, () -> log.entries(chain, 5, 10))).containsExactly(appended.get(4));
        assertThat(in(chain, () -> log.entries(chain, 6, 10))).isEmpty();
    }

    @Test
    void entriesRefusesAStartBelowOneAndALimitOutsideOneToAThousand() {
        long chain = newTenantChain();
        assertThatThrownBy(() -> in(chain, () -> log.entries(chain, 0, 10)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> in(chain, () -> log.entries(chain, 1, 0)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> in(chain, () -> log.entries(chain, 1, 1001)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void anUnknownChainIsRefused() {
        long unknown = Long.MAX_VALUE;
        assertThatThrownBy(() -> append(unknown, 1))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown evidence chain " + unknown);
        assertThatThrownBy(() -> log.head(unknown))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown evidence chain " + unknown);
        assertThatThrownBy(() -> log.entries(unknown, 1, 10))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown evidence chain " + unknown);
        assertThatThrownBy(() -> log.verify(unknown))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unknown evidence chain " + unknown);
    }

    @ParameterizedTest
    @ValueSource(strings = {"system", "user:42", "user:4f1c2b7e-0d1a-4c55-9a43-1f0e2d3c4b5a"})
    void acceptsTheSystemOrAPseudonymousUserAsActor(String actor) {
        long chain = newTenantChain();
        assertThat(in(chain, () -> log.append(chain, SOURCE_SNAPSHOT, Map.of(), List.of(), actor)).actor())
                .isEqualTo(actor);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"System", "admin", "user:", "user:Alice", "user:alice@example.com", "user:a b",
            "user:-1", "system "})
    void refusesAnyOtherActor(String actor) {
        long chain = newTenantChain();
        assertThatThrownBy(() -> in(chain, () -> log.append(chain, SOURCE_SNAPSHOT, Map.of(), List.of(), actor)))
                .isInstanceOf(IllegalArgumentException.class).hasMessageStartingWith("actor must be");
        assertThat(in(chain, () -> log.head(chain))).isEmpty();
    }

    @Test
    void aSubjectOutsideTheCanonicalModelIsRefusedAndNothingIsWritten() {
        long chain = newTenantChain();
        append(chain, 1);

        assertThatThrownBy(() -> in(chain, () -> log.append(chain, SOURCE_SNAPSHOT, Map.of("ratio", 0.5), List.of(),
                "system")))
                .isInstanceOf(IllegalArgumentException.class);

        assertThat(in(chain, () -> log.head(chain))).map(EvidenceEntry::seq).contains(1L);
        assertThat(in(chain, () -> log.entries(chain, 1, 10))).hasSize(1);
    }

    @Test
    void concurrentAppendsFromVirtualThreadsGiveAContiguousIntactChain() throws Exception {
        long chain = newTenantChain();
        int threads = 8;
        int perThread = 5;
        CountDownLatch start = new CountDownLatch(1);
        List<Future<?>> futures = new ArrayList<>();

        try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            for (int t = 0; t < threads; t++) {
                int thread = t;
                futures.add(pool.submit(() -> {
                    start.await();
                    for (int i = 0; i < perThread; i++) {
                        int n = i;
                        in(chain, () -> log.append(chain, SOURCE_SNAPSHOT, Map.of("thread", thread, "i", n), List.of(),
                                "system"));
                    }
                    return null;
                }));
            }
            start.countDown();
            for (Future<?> future : futures) {
                future.get(60, TimeUnit.SECONDS);
            }
        }

        long total = (long) threads * perThread;
        assertThat(in(chain, () -> log.entries(chain, 1, 1000))).extracting(EvidenceEntry::seq)
                .containsExactlyElementsOf(LongStream.rangeClosed(1, total).boxed().toList());
        assertThat(scope.callInSnapshot(tenantOf(chain), () -> log.verify(chain)))
                .isEqualTo(new ChainVerification(chain, true, total, null, null));
    }
}
