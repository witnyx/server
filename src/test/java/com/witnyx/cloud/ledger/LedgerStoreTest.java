package com.witnyx.cloud.ledger;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The ledger tables through {@link LedgerStore}. The database is shared and keeps its rows, so every test uses
 * record IDs and package keys of its own, and input rows of kind {@code document}: an {@code entry} row would move
 * the builder's cursor for every later test.
 */
class LedgerStoreTest extends DatabaseTest {

    private static final Instant NOW = Instant.parse("2026-11-16T07:40:00.123Z");
    private static final Instant T1 = Instant.parse("2026-11-01T00:00:00Z");
    private static final Instant T2 = Instant.parse("2026-11-02T00:00:00Z");
    private static final Instant T3 = Instant.parse("2026-11-03T00:00:00Z");
    private static final String SHA_A = "a".repeat(64);
    private static final String SHA_B = "b".repeat(64);

    @Autowired
    LedgerStore ledger;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    MutableClock clock;

    @BeforeEach
    void setUp() {
        clock.set(NOW);
    }

    @Test
    void anInputRowIsRecordedOkOrRejectedWithItsReason() {
        String okKey = key();
        String rejectedKey = key();

        long ok = ledger.recordInput(okKey, "document", "cisa-kev", 7, null, 3);
        long rejected = ledger.recordInput(rejectedKey, "document", "osv", 8, Rejection.DUPLICATE_MEMBER, 0);

        assertThat(rejected).isGreaterThan(ok);
        assertThat(input(okKey)).hasSize(8).containsEntry("reason", null).containsAllEntriesOf(Map.of(
                "id", ok, "kind", "document", "source", "cisa-kev", "system_seq", 7L, "status", "ok",
                "observations", 3, "processed_at", NOW));
        assertThat(input(rejectedKey)).containsEntry("status", "rejected")
                .containsEntry("reason", "duplicate member")
                .containsEntry("observations", 0);
    }

    @Test
    void theProcessedTimeIsTheClockCutToMilliseconds() {
        clock.set(Instant.parse("2026-11-16T07:40:00.123456789Z"));
        String key = key();

        ledger.recordInput(key, "document", "nvd", 1, null, 0);

        assertThat(input(key)).containsEntry("processed_at", Instant.parse("2026-11-16T07:40:00.123Z"));
    }

    @Test
    void documentRowsDoNotMoveTheLastProcessedSeq() {
        long before = ledger.lastProcessedSeq();

        ledger.recordInput(key(), "document", "cisa-kev", before + 1_000_000_000L, null, 0);

        assertThat(ledger.lastProcessedSeq()).isEqualTo(before);
    }

    @Test
    void insertReturnsTheRowsAddedAndRoundTripsEveryValue() {
        String id = recordId();
        String pkg = packageKey();
        Map<String, Object> affected = new LinkedHashMap<>();
        affected.put("versions", List.of("2.14.1", "2.14.0"));
        affected.put("ranges", List.of(Map.of("type", "ECOSYSTEM",
                "events", List.of(Map.of("introduced", "2.0-beta9"), Map.of("fixed", "2.15.0")))));
        affected.put("database_specific", Map.of(
                "text", "quote \" backslash \\ line\nbreak " + (char) 0x00E9 + new String(Character.toChars(0x1F600)),
                "big", 9_007_199_254_740_991L, "negative", -1, "flag", false));
        affected.put("none", null);
        Observation observation = new Observation("osv", Observation.OBSERVED, id,
                List.of("GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228"), pkg, affected, false, T1, SHA_A,
                "github/advisory-database@" + "c".repeat(40));
        long input = documentInput(5);

        int added = ledger.insert(input, 5, List.of(observation));

        assertThat(added).isOne();
        List<StoredObservation> stored = ledger.byPackage(pkg);
        assertThat(stored).singleElement().satisfies(row -> {
            assertThat(row.observation()).isEqualTo(observation);
            assertThat(row.systemSeq()).isEqualTo(5);
            assertThat(row.id()).isPositive();
        });
        Map<String, Object> columns = jdbc.sql("""
                        SELECT content_sha256, input_id, jsonb_typeof(affected) AS affected_type,
                               affected @> '{"versions":["2.14.1"]}'::jsonb AS contains_version,
                               array_to_string(aliases, ',') AS aliases
                        FROM ledger_observations WHERE id = ?""")
                .param(stored.getFirst().id()).query().singleRow();
        assertThat(columns.get("content_sha256")).isEqualTo(observation.contentSha256())
                .isEqualTo(stored.getFirst().observation().contentSha256());
        assertThat(columns.get("input_id")).isEqualTo(input);
        assertThat(columns.get("affected_type")).isEqualTo("object");
        assertThat(columns.get("contains_version")).isEqualTo(true);
        assertThat(columns.get("aliases")).isEqualTo("CVE-2021-44228,GHSA-jfh8-c2jp-5v3q," + id);
    }

    @Test
    void anObservationWithoutPackageOrAffectedRoundTrips() {
        String id = recordId();
        Observation observation = new Observation("cisa-kev", Observation.OBSERVED, id, List.of(), null, null, true,
                T1, SHA_A, null);

        ledger.insert(documentInput(9), 9, List.of(observation));

        assertThat(ledger.byIdentifiers(List.of(id))).singleElement()
                .satisfies(row -> assertThat(row.observation()).isEqualTo(observation));
        assertThat(jdbc.sql("SELECT content_sha256 FROM ledger_observations WHERE record_id = ?").param(id)
                .query(String.class).single()).isEqualTo(observation.contentSha256());
    }

    /** Ruling 25: the same content again adds nothing, so the first row keeps the earliest as_of. */
    @Test
    void aDuplicateIsSkippedAndTheFirstRowKeepsItsValues() {
        String id = recordId();
        Observation first = exploited(id, T1, SHA_A, "cisa-kev", Observation.OBSERVED);
        Observation again = exploited(id, T2, SHA_B, "cisa-kev", Observation.OBSERVED);
        long firstInput = documentInput(10);
        long laterInput = documentInput(11);

        assertThat(ledger.insert(firstInput, 10, List.of(first))).isOne();
        assertThat(ledger.insert(laterInput, 11, List.of(again))).isZero();

        assertThat(ledger.byIdentifiers(List.of(id))).singleElement().satisfies(row -> {
            assertThat(row.observation().asOf()).isEqualTo(T1);
            assertThat(row.observation().artefactSha256()).isEqualTo(SHA_A);
            assertThat(row.systemSeq()).isEqualTo(10);
        });
        assertThat(jdbc.sql("SELECT input_id FROM ledger_observations WHERE record_id = ?").param(id)
                .query(Long.class).single()).isEqualTo(firstInput);
    }

    @Test
    void aDuplicateWithinOneCallIsSkippedToo() {
        String id = recordId();

        int added = ledger.insert(documentInput(12), 12, List.of(
                exploited(id, T2, SHA_A, "enisa-kev", Observation.OBSERVED),
                exploited(id, T3, SHA_B, "enisa-kev", Observation.OBSERVED)));

        assertThat(added).isOne();
        assertThat(ledger.byIdentifiers(List.of(id))).extracting(row -> row.observation().asOf()).containsExactly(T2);
    }

    /** The dedupe key is source, grade, record ID, package key and content: each one alone makes a new row. */
    @Test
    void sourceGradeRecordAndPackageEachMakeANewRow() {
        String id = recordId();
        String otherId = recordId();
        String pkg = packageKey();
        Observation base = withPackage("osv", Observation.OBSERVED, id, List.of("CVE-2021-44228"), null);

        int added = ledger.insert(documentInput(13), 13, List.of(
                base,
                withPackage("ghsa", Observation.OBSERVED, id, List.of("CVE-2021-44228"), null),
                withPackage("osv", Observation.RECONSTRUCTED, id, List.of("CVE-2021-44228"), null),
                withPackage("osv", Observation.OBSERVED, id, List.of("CVE-2021-44228"), pkg),
                withPackage("osv", Observation.OBSERVED, otherId, List.of("CVE-2021-44228", id), null),
                withPackage("osv", Observation.OBSERVED, id, List.of("CVE-2021-44228"), null)));

        assertThat(added).isEqualTo(5);
    }

    /** More rows than one statement takes: the store writes them in chunks, in order. */
    @Test
    void manyObservationsAreAllInsertedInOrder() {
        String prefix = "LST-" + UUID.randomUUID().toString().substring(0, 8) + "-";
        List<Observation> observations = new ArrayList<>();
        for (int i = 0; i < 1201; i++) {
            observations.add(exploited(prefix + i, T1.plusSeconds(i), SHA_A, "nvd", Observation.RECONSTRUCTED));
        }

        int added = ledger.insert(documentInput(14), 14, observations);

        assertThat(added).isEqualTo(1201);
        List<Long> ids = jdbc.sql("SELECT id FROM ledger_observations WHERE record_id LIKE ? ORDER BY as_of")
                .param(prefix + "%").query(Long.class).list();
        assertThat(ids).hasSize(1201).isSorted();
    }

    @Test
    void insertingNothingAddsNothing() {
        assertThat(ledger.insert(documentInput(15), 15, List.of())).isZero();
    }

    @Test
    void byPackageOrdersByAsOfThenId() {
        String pkg = packageKey();
        String late = recordId();
        String early = recordId();
        String sameTimeFirst = recordId();
        String sameTimeSecond = recordId();
        ledger.insert(documentInput(16), 16, List.of(
                withPackageAt(late, pkg, T3), withPackageAt(sameTimeFirst, pkg, T2),
                withPackageAt(early, pkg, T1), withPackageAt(sameTimeSecond, pkg, T2)));
        ledger.insert(documentInput(17), 17, List.of(withPackageAt(recordId(), packageKey(), T1)));

        assertThat(ledger.byPackage(pkg)).extracting(row -> row.observation().recordId())
                .containsExactly(early, sameTimeFirst, sameTimeSecond, late);
        assertThat(ledger.byPackage(packageKey())).isEmpty();
    }

    @Test
    void byIdentifiersMatchesTheRecordIdOrAnyAliasExactlyInAsOfOrder() {
        String cve = "CVE-2099-" + ThreadLocalRandom.current().nextLong(1_000_000_000L, 10_000_000_000L);
        String osvId = recordId();
        String ghsaId = recordId();
        String kevId = cve;
        String unrelated = recordId();
        ledger.insert(documentInput(18), 18, List.of(
                withPackage("osv", Observation.OBSERVED, osvId, List.of(cve), null, T2),
                withPackage("ghsa", Observation.RECONSTRUCTED, ghsaId, List.of(cve, osvId), packageKey(), T3),
                exploited(kevId, T1, SHA_A, "cisa-kev", Observation.OBSERVED),
                exploited(unrelated, T1, SHA_A, "cisa-kev", Observation.OBSERVED)));

        assertThat(ledger.byIdentifiers(List.of(cve))).extracting(row -> row.observation().recordId())
                .containsExactly(kevId, osvId, ghsaId);
        assertThat(ledger.byIdentifiers(List.of(osvId))).extracting(row -> row.observation().recordId())
                .containsExactly(osvId, ghsaId);
        assertThat(ledger.byIdentifiers(List.of(ghsaId, unrelated))).extracting(row -> row.observation().recordId())
                .containsExactly(unrelated, ghsaId);
        assertThat(ledger.byIdentifiers(List.of(cve.toLowerCase()))).isEmpty();
        assertThat(ledger.byIdentifiers(List.of())).isEmpty();
    }

    @Test
    void identifiersOfGathersTheIdentifiersOfTheGivenRecordsInOneSource() {
        String first = recordId();
        String second = recordId();
        String elsewhere = recordId();
        String oneFlaw = recordId();
        String severalFlaws = recordId();
        ledger.insert(documentInput(19), 19, List.of(
                withPackage("osv", Observation.OBSERVED, first, List.of("CVE-2098-1000001"), null),
                withPackage("osv", Observation.OBSERVED, first, List.of("CVE-2098-1000001", "CVE-2098-1000002"),
                        packageKey()),
                withPackage("osv", Observation.OBSERVED, second, List.of("GHSA-2222-3333-4444"), null),
                withPackage("ghsa", Observation.OBSERVED, first, List.of("CVE-2098-1000003"), null),
                withPackage("osv", Observation.OBSERVED, elsewhere, List.of("CVE-2098-1000004"), null),
                withUpstream(oneFlaw, List.of("CVE-2098-1000005")),
                withUpstream(severalFlaws, List.of("CVE-2098-1000006", "CVE-2098-1000007"))));

        assertThat(ledger.identifiersOf(List.of(first, second), "osv")).containsExactlyInAnyOrder(
                "CVE-2098-1000001", "CVE-2098-1000002", "GHSA-2222-3333-4444", first, second);
        assertThat(ledger.identifiersOf(List.of(first), "ghsa")).containsExactly("CVE-2098-1000003", first);
        assertThat(ledger.identifiersOf(List.of(first), "nvd")).isEmpty();
        assertThat(ledger.identifiersOf(List.of(), "osv")).isEmpty();
        // the CVE upstream names for one flaw is an identifier; those of an advisory for several flaws are not
        assertThat(ledger.identifiersOf(List.of(oneFlaw, severalFlaws), "osv"))
                .containsExactlyInAnyOrder("CVE-2098-1000005", oneFlaw, severalFlaws);
    }

    /** Issue #17: the CVE and GHSA IDs of an OSV record's {@code upstream}, in OSV's order. */
    @Test
    void upstreamIsStoredInOrderAndReadBack() {
        String id = recordId();
        String pkg = packageKey();
        Observation observation = new Observation("osv", Observation.OBSERVED, id, List.of(), pkg,
                Map.of("versions", List.of("1.0.0")), false, T1, SHA_A, null,
                List.of("CVE-2098-1000009", "GHSA-2222-3333-4444", "CVE-2098-1000008"));

        assertThat(ledger.insert(documentInput(20), 20, List.of(observation))).isOne();

        assertThat(ledger.byPackage(pkg)).singleElement()
                .satisfies(row -> assertThat(row.observation()).isEqualTo(observation));
        assertThat(jdbc.sql("SELECT array_to_string(upstream, ',') FROM ledger_observations WHERE record_id = ?")
                .param(id).query(String.class).single())
                .isEqualTo("CVE-2098-1000009,GHSA-2222-3333-4444,CVE-2098-1000008");
    }

    /** A record read again after the parser keeps upstream is a new content, so it gets a row of its own. */
    @Test
    void theSameRecordWithUpstreamIsANewRowAndWithoutItIsNot() {
        String id = recordId();
        String pkg = packageKey();
        Observation before = withPackage("osv", Observation.OBSERVED, id, List.of(), pkg, T1);
        Observation after = new Observation("osv", Observation.OBSERVED, id, List.of(), pkg,
                Map.of("versions", List.of("1.0.0")), false, T2, SHA_B, null, List.of("CVE-2098-1000010"));

        assertThat(ledger.insert(documentInput(21), 21, List.of(before))).isOne();
        assertThat(ledger.insert(documentInput(22), 22, List.of(withPackage("osv", Observation.OBSERVED, id,
                List.of(), pkg, T2)))).isZero();
        assertThat(ledger.insert(documentInput(23), 23, List.of(after))).isOne();

        assertThat(ledger.byPackage(pkg)).extracting(row -> row.observation().upstream())
                .containsExactly(List.of(), List.of("CVE-2098-1000010"));
    }

    /**
     * Issue #16: a row keeps its entry's ecosystem, and two entries of one record that differ only in it (Red Hat's
     * E4S and TUS streams fix in the same version) are two rows. The same entry read again is no new row.
     */
    @Test
    void theEcosystemIsStoredAndTwoEntriesThatDifferOnlyInItAreTwoRows() {
        String id = recordId();
        String pkg = packageKey();
        Observation e4s = inEcosystem(id, pkg, T1, "Red Hat:rhel_e4s:8.8::baseos");
        Observation tus = inEcosystem(id, pkg, T1, "Red Hat:rhel_tus:8.8::baseos");

        assertThat(ledger.insert(documentInput(24), 24, List.of(e4s, tus))).isEqualTo(2);
        assertThat(ledger.insert(documentInput(25), 25,
                List.of(inEcosystem(id, pkg, T2, "Red Hat:rhel_e4s:8.8::baseos")))).isZero();

        assertThat(ledger.byPackage(pkg)).extracting(StoredObservation::observation).containsExactly(e4s, tus);
        assertThat(jdbc.sql("SELECT ecosystem FROM ledger_observations WHERE record_id = ? ORDER BY id")
                .param(id).query(String.class).list())
                .containsExactly("Red Hat:rhel_e4s:8.8::baseos", "Red Hat:rhel_tus:8.8::baseos");
    }

    private static Observation inEcosystem(String recordId, String packageKey, Instant asOf, String ecosystem) {
        return new Observation("osv", Observation.OBSERVED, recordId, List.of(), packageKey,
                Map.of("versions", List.of("1.0.0")), false, asOf, SHA_A, null, List.of(), ecosystem);
    }

    private long documentInput(long systemSeq) {
        return ledger.recordInput(key(), "document", "ledger-store-test", systemSeq, null, 0);
    }

    private Map<String, Object> input(String inputKey) {
        Map<String, Object> row = new LinkedHashMap<>(jdbc.sql("""
                        SELECT id, kind, source, system_seq, status, reason, observations, processed_at
                        FROM ledger_inputs WHERE input_key = ?""")
                .param(inputKey).query().singleRow());
        row.put("processed_at", ((Timestamp) row.get("processed_at")).toInstant());
        return row;
    }

    private static Observation exploited(String recordId, Instant asOf, String sha256, String source, String grade) {
        return new Observation(source, grade, recordId, List.of(), null, null, true, asOf, sha256, null);
    }

    private static Observation withPackage(String source, String grade, String recordId, List<String> aliases,
                                           String packageKey) {
        return withPackage(source, grade, recordId, aliases, packageKey, T1);
    }

    private static Observation withPackage(String source, String grade, String recordId, List<String> aliases,
                                           String packageKey, Instant asOf) {
        return new Observation(source, grade, recordId, aliases, packageKey,
                Map.of("versions", List.of("1.0.0")), false, asOf, SHA_A, null);
    }

    private static Observation withUpstream(String recordId, List<String> upstream) {
        return new Observation("osv", Observation.OBSERVED, recordId, List.of(), null, null, false, T1, SHA_A, null,
                upstream);
    }

    private static Observation withPackageAt(String recordId, String packageKey, Instant asOf) {
        return withPackage("osv", Observation.OBSERVED, recordId, List.of(), packageKey, asOf);
    }

    private static String key() {
        return "ledger-store-test:" + UUID.randomUUID();
    }

    private static String recordId() {
        return "LST-" + UUID.randomUUID();
    }

    private static String packageKey() {
        return "npm:ledger-store-test-" + UUID.randomUUID();
    }
}
