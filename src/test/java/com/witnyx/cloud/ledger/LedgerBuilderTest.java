package com.witnyx.cloud.ledger;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.testing.MutableClock;
import org.assertj.core.api.InstanceOfAssertFactories;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.PlatformTransactionManager;
import tools.jackson.databind.JsonNode;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

/**
 * Deriving observations from recorded system-chain entries. The system chain is shared by every test class and
 * holds their entries too, so each test first builds whatever is pending, then records its own entries and asserts
 * on its own CVE IDs and seqs. Entries are recorded the way the archiver and {@code BatchRecorder} record them.
 */
class LedgerBuilderTest extends DatabaseTest {

    private static final Instant NOW = Instant.parse("2026-11-16T07:15:02.345Z");
    private static final String TEST_SOURCE = "ledger-builder-test";
    private static final String BASE = "https://feeds.example.test";
    private static final String SECRET = "SECRET-FEED-TEXT";

    @Autowired
    EvidenceLog evidence;

    @Autowired
    ArtefactStore store;

    @Autowired
    LedgerStore ledger;

    @Autowired
    LedgerBuilder builder;

    @Autowired
    List<SourceParser> parsers;

    @Autowired
    PlatformTransactionManager transactionManager;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    MutableClock clock;

    private long systemChain;

    @BeforeEach
    void buildWhatOtherTestsRecorded() {
        clock.set(NOW);
        systemChain = evidence.systemChainId();
        builder.buildPending();
        assertThat(ledger.lastProcessedSeq()).isEqualTo(headSeq());
    }

    @Test
    void theApplicationsBuilderReadsBothExploitedLists() {
        assertThat(parsers).extracting(SourceParser::snapshotSource).contains("cisa-kev", "enisa-kev");
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aCisaKevSnapshotGivesOneExploitedObservationPerListedCve(CapturedOutput output) {
        String first = cve();
        String second = cve();
        byte[] body = cisaKev(first, second);
        EvidenceEntry entry = bodySnapshot("cisa-kev", "ok", body);

        assertThat(builder.buildPending()).isEqualTo(2);

        assertThat(ledger.byIdentifiers(List.of(first, second)))
                .extracting(StoredObservation::observation, StoredObservation::systemSeq)
                .containsExactly(
                        tuple(new Observation("cisa-kev", "observed", first, List.of(), null, null, true, NOW,
                                Sha256.hex(body), null), entry.seq()),
                        tuple(new Observation("cisa-kev", "observed", second, List.of(), null, null, true, NOW,
                                Sha256.hex(body), null), entry.seq()));
        assertThat(rows(entry.seq())).containsExactly(
                new Row("system:" + entry.seq(), "document", "cisa-kev", "ok", null, 2),
                new Row("entry:" + entry.seq(), "entry", "cisa-kev", "ok", null, 2));
        assertThat(ledger.lastProcessedSeq()).isEqualTo(entry.seq());
        assertThat(output.getAll()).contains(
                "ledger: built system entries " + entry.seq() + " to " + entry.seq() + ": 2 new observations");
    }

    @Test
    void anEnisaSnapshotGivesEachCveWithItsEuvdAlias() {
        String cve = cve();
        String euvd = "EUVD-2099-" + ThreadLocalRandom.current().nextLong(1_000_000_000L, 10_000_000_000L);
        byte[] body = utf8("[{\"cveId\":\"" + cve + "\",\"euvdId\":\"" + euvd + "\",\"sources\":[\"eukev_kev\"]}]");
        EvidenceEntry entry = bodySnapshot("enisa-kev", "ok", body);

        assertThat(builder.buildPending()).isOne();

        assertThat(ledger.byIdentifiers(List.of(euvd))).singleElement().satisfies(row -> assertThat(row.observation())
                .isEqualTo(new Observation("enisa-kev", "observed", cve, List.of(euvd), null, null, true, NOW,
                        Sha256.hex(body), null)));
        assertThat(rows(entry.seq())).extracting(Row::status).containsExactly("ok", "ok");
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aSnapshotThatFailedValidationIsRejectedAndGivesNothing(CapturedOutput output) {
        String cve = cve();
        EvidenceEntry entry = bodySnapshot("cisa-kev", "invalid: too few items", cisaKev(cve));

        assertThat(builder.buildPending()).isZero();

        assertThat(ledger.byIdentifiers(List.of(cve))).isEmpty();
        assertThat(rows(entry.seq())).containsExactly(
                new Row("system:" + entry.seq(), "document", "cisa-kev", "rejected", "snapshot not ok", 0),
                new Row("entry:" + entry.seq(), "entry", "cisa-kev", "ok", null, 0));
        assertThat(output.getAll())
                .contains("ledger: system entry " + entry.seq() + " (cisa-kev): 1 of 1 documents rejected");
    }

    @Test
    void aSourceUnavailableEntryMovesTheCursorOnWithNothing() {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("source", "cisa-kev");
        subject.put("url", BASE + "/kev.json");
        subject.put("failure", "network");
        subject.put("httpStatus", null);
        subject.put("attempts", 3);
        EvidenceEntry entry = evidence.append(systemChain, EvidenceType.SOURCE_UNAVAILABLE, subject, List.of(),
                "system");

        assertThat(builder.buildPending()).isZero();

        assertThat(rows(entry.seq())).containsExactly(
                new Row("entry:" + entry.seq(), "entry", "cisa-kev", "ok", null, 0));
        assertThat(ledger.lastProcessedSeq()).isEqualTo(entry.seq());
    }

    @Test
    void aSnapshotOfASourceWithoutAParserIsOkWithNothing() {
        String cve = cve();
        EvidenceEntry entry = bodySnapshot("ledger-no-parser", "ok", cisaKev(cve));

        assertThat(builder.buildPending()).isZero();

        assertThat(rows(entry.seq())).containsExactly(
                new Row("entry:" + entry.seq(), "entry", "ledger-no-parser", "ok", null, 0));
        assertThat(ledger.byIdentifiers(List.of(cve))).isEmpty();
    }

    @Test
    void anEntryWithoutAUsableSourceIsRecordedUnderNone() {
        EvidenceEntry entry = evidence.append(systemChain, EvidenceType.SOURCE_SNAPSHOT,
                Map.of("source", "Not A Source!"), List.of(), "system");

        assertThat(builder.buildPending()).isZero();

        assertThat(rows(entry.seq())).containsExactly(new Row("entry:" + entry.seq(), "entry", "none", "ok", null, 0));
    }

    /** A partial run is not rejected wholesale: its stored items are good documents, its failed ones are skipped. */
    @Test
    void aBatchEntryGivesOneDocumentPerStoredItemInManifestOrder() {
        String first = cve();
        String second = cve();
        byte[] firstBody = document(first);
        byte[] secondBody = document(second);
        Map<String, String> context = Map.of("environments", "production", "base", "x");
        TestParser parser = new TestParser(null, null);
        EvidenceEntry entry = batch(TEST_SOURCE, context, List.of(
                stored("item-b", "2026-11-15T10:00:00Z", firstBody),
                failed("item-a"),
                stored("item-c", null, secondBody)));

        assertThat(builderWith(parser).buildPending()).isEqualTo(2);

        assertThat(parser.inputs).extracting(ParseInput::snapshotSource, ParseInput::systemSeq,
                        ParseInput::recordedAt, ParseInput::artefactSha256, ParseInput::itemKey, ParseInput::itemAt,
                        ParseInput::context)
                .containsExactly(
                        tuple(TEST_SOURCE, entry.seq(), NOW, Sha256.hex(firstBody), "item-b", "2026-11-15T10:00:00Z",
                                Map.of("base", "x", "environments", "production")),
                        tuple(TEST_SOURCE, entry.seq(), NOW, Sha256.hex(secondBody), "item-c", null,
                                Map.of("base", "x", "environments", "production")));
        assertThat(parser.inputs.get(0).body()).isEqualTo(firstBody);
        assertThat(parser.inputs.get(1).body()).isEqualTo(secondBody);
        assertThat(rows(entry.seq())).containsExactly(
                new Row("system:" + entry.seq() + ":item-b", "document", TEST_SOURCE, "ok", null, 1),
                new Row("system:" + entry.seq() + ":item-c", "document", TEST_SOURCE, "ok", null, 1),
                new Row("entry:" + entry.seq(), "entry", TEST_SOURCE, "ok", null, 2));
        assertThat(ledger.byIdentifiers(List.of(first, second)))
                .extracting(row -> row.observation().recordId(), row -> row.observation().artefactSha256())
                .containsExactly(tuple(first, Sha256.hex(firstBody)), tuple(second, Sha256.hex(secondBody)));
    }

    @Test
    void aBodyThatIsNotInTheStoreIsAMissingArtefact() {
        EvidenceEntry entry = bodyEntry("cisa-kev", "ok", absentSha256(), 10);

        assertThat(builder.buildPending()).isZero();

        assertThat(rows(entry.seq())).containsExactly(
                new Row("system:" + entry.seq(), "document", "cisa-kev", "rejected", "missing artefact", 0),
                new Row("entry:" + entry.seq(), "entry", "cisa-kev", "ok", null, 0));
    }

    @Test
    void aManifestThatIsNotInTheStoreRejectsTheEntry() {
        EvidenceEntry entry = batchEntry(TEST_SOURCE, absentSha256(), 1, 0);

        assertThat(builderWith(new TestParser(null, null)).buildPending()).isZero();

        assertThat(rows(entry.seq())).containsExactly(
                new Row("entry:" + entry.seq(), "entry", TEST_SOURCE, "rejected", "missing artefact", 0));
    }

    @Test
    void anItemBodyThatIsNotInTheStoreIsAMissingArtefactAndTheOtherItemsCount() {
        String cve = cve();
        Manifest.Item missing = new Manifest.Item("item-1", "GET", BASE + "/item-1", null, null, absentSha256(), 10,
                200, null);
        EvidenceEntry entry = batch(TEST_SOURCE, Map.of(), List.of(missing, stored("item-2", null, document(cve))));

        assertThat(builderWith(new TestParser(null, null)).buildPending()).isOne();

        assertThat(rows(entry.seq())).containsExactly(
                new Row("system:" + entry.seq() + ":item-1", "document", TEST_SOURCE, "rejected", "missing artefact",
                        0),
                new Row("system:" + entry.seq() + ":item-2", "document", TEST_SOURCE, "ok", null, 1),
                new Row("entry:" + entry.seq(), "entry", TEST_SOURCE, "ok", null, 1));
    }

    @Test
    void aSnapshotWithNeitherBodyNorManifestRejectsTheEntry() {
        EvidenceEntry entry = evidence.append(systemChain, EvidenceType.SOURCE_SNAPSHOT,
                Map.of("source", "cisa-kev", "validation", "ok"), List.of(new ArtefactRef("other", absentSha256())),
                "system");

        assertThat(builder.buildPending()).isZero();

        assertThat(rows(entry.seq())).containsExactly(
                new Row("entry:" + entry.seq(), "entry", "cisa-kev", "rejected", "missing artefact", 0));
    }

    @Test
    void aManifestThatDoesNotReadBackOrNamesAnotherSourceRejectsTheEntry() {
        EvidenceEntry unreadable = batchEntry(TEST_SOURCE, store.put(utf8("{\"v\":1,\"items\":[]}")), 0, 0);
        Manifest other = new Manifest("another-source", Map.of(), List.of(stored("item-1", null, document(cve()))));
        EvidenceEntry otherSource = batchEntry(TEST_SOURCE,
                store.put(other.canonical().getBytes(StandardCharsets.UTF_8)), 1, 1);

        assertThat(builderWith(new TestParser(null, null)).buildPending()).isZero();

        assertThat(rows(unreadable.seq())).containsExactly(
                new Row("entry:" + unreadable.seq(), "entry", TEST_SOURCE, "rejected", "unexpected shape", 0));
        assertThat(rows(otherSource.seq())).containsExactly(
                new Row("entry:" + otherSource.seq(), "entry", TEST_SOURCE, "rejected", "unexpected shape", 0));
    }

    /** Ruling 15: a document with a duplicate member is not used; the other documents still are. */
    @Test
    void aDocumentWithADuplicateMemberIsRejectedAndTheOthersAreUsed() {
        String duplicated = cve();
        String kept = cve();
        EvidenceEntry kev = bodySnapshot("cisa-kev", "ok", utf8(
                "{\"vulnerabilities\":[{\"cveID\":\"" + duplicated + "\",\"cveID\":\"" + duplicated + "\"}]}"));
        EvidenceEntry batch = batch(TEST_SOURCE, Map.of(), List.of(
                stored("item-1", null, utf8("{\"cve\":\"" + duplicated + "\",\"cve\":\"" + kept + "\"}")),
                stored("item-2", null, document(kept))));

        assertThat(builderWith(new TestParser(null, null)).buildPending()).isOne();

        assertThat(rows(kev.seq())).containsExactly(
                new Row("system:" + kev.seq(), "document", "cisa-kev", "rejected", "duplicate member", 0),
                new Row("entry:" + kev.seq(), "entry", "cisa-kev", "ok", null, 0));
        assertThat(rows(batch.seq())).extracting(Row::key, Row::status, Row::reason).containsExactly(
                tuple("system:" + batch.seq() + ":item-1", "rejected", "duplicate member"),
                tuple("system:" + batch.seq() + ":item-2", "ok", null),
                tuple("entry:" + batch.seq(), "ok", null));
        assertThat(ledger.byIdentifiers(List.of(duplicated))).isEmpty();
        assertThat(ledger.byIdentifiers(List.of(kept))).hasSize(1);
    }

    @Test
    void aSecondBuildFindsNothingAndALaterSnapshotOfTheSameListingKeepsTheFirstAsOf() {
        String cve = cve();
        byte[] body = cisaKev(cve);
        EvidenceEntry first = bodySnapshot("cisa-kev", "ok", body);
        assertThat(builder.buildPending()).isOne();
        long inputs = jdbc.sql("SELECT count(*) FROM ledger_inputs").query(Long.class).single();

        assertThat(builder.buildPending()).isZero();
        assertThat(jdbc.sql("SELECT count(*) FROM ledger_inputs").query(Long.class).single()).isEqualTo(inputs);

        clock.advance(Duration.ofHours(6));
        EvidenceEntry later = bodySnapshot("cisa-kev", "ok", body);
        assertThat(builder.buildPending()).isZero();

        assertThat(rows(later.seq())).containsExactly(
                new Row("system:" + later.seq(), "document", "cisa-kev", "ok", null, 1),
                new Row("entry:" + later.seq(), "entry", "cisa-kev", "ok", null, 1));
        assertThat(ledger.byIdentifiers(List.of(cve))).singleElement().satisfies(row -> {
            assertThat(row.observation().asOf()).isEqualTo(NOW);
            assertThat(row.systemSeq()).isEqualTo(first.seq());
        });
    }

    /**
     * One transaction per entry: the failing entry's first document is rolled back with it, nothing after it is
     * read, and the next build starts again at that entry.
     */
    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aFailureStopsTheBuildAtThatEntryAndTheNextBuildRetriesIt(CapturedOutput output) {
        String first = cve();
        String second = cve();
        String third = cve();
        EvidenceEntry failing = batch(TEST_SOURCE, Map.of(), List.of(
                stored("item-1", null, document(first)), stored("item-2", null, document(second))));
        EvidenceEntry after = bodySnapshot("cisa-kev", "ok", cisaKev(third));

        int added = builderWith(new TestParser(new IllegalStateException(SECRET), "item-2")).buildPending();

        assertThat(added).isZero();
        assertThat(ledger.lastProcessedSeq()).isEqualTo(failing.seq() - 1);
        assertThat(rows(failing.seq())).isEmpty();
        assertThat(rows(after.seq())).isEmpty();
        assertThat(ledger.byIdentifiers(List.of(first, second, third))).isEmpty();
        assertThat(output.getAll().lines().filter(line -> line.contains("could not be processed")))
                .singleElement(InstanceOfAssertFactories.STRING)
                .contains("ledger: system entry " + failing.seq() + " could not be processed "
                        + "(java.lang.IllegalStateException); the build stops here and retries it next time")
                .containsPattern("\\bERROR\\b");
        assertThat(output.getAll()).doesNotContain(SECRET);

        assertThat(builderWith(new TestParser(null, null)).buildPending()).isEqualTo(3);

        assertThat(rows(failing.seq())).extracting(Row::status).containsExactly("ok", "ok", "ok");
        assertThat(rows(after.seq())).extracting(Row::status).containsExactly("ok", "ok");
        assertThat(ledger.lastProcessedSeq()).isEqualTo(after.seq());
    }

    /** A parser that refuses a value of the document cannot be fixed by trying again, so the document is rejected. */
    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aParserThatRefusesAValueRejectsThatDocumentAsAnUnexpectedShape(CapturedOutput output) {
        String kept = cve();
        EvidenceEntry entry = batch(TEST_SOURCE, Map.of(), List.of(
                stored("item-1", null, document(cve())), stored("item-2", null, document(kept))));

        int added = builderWith(new TestParser(new IllegalArgumentException(SECRET), "item-1")).buildPending();

        assertThat(added).isOne();
        assertThat(rows(entry.seq())).containsExactly(
                new Row("system:" + entry.seq() + ":item-1", "document", TEST_SOURCE, "rejected", "unexpected shape",
                        0),
                new Row("system:" + entry.seq() + ":item-2", "document", TEST_SOURCE, "ok", null, 1),
                new Row("entry:" + entry.seq(), "entry", TEST_SOURCE, "ok", null, 1));
        assertThat(output.getAll()).contains("ledger: system entry " + entry.seq() + " (" + TEST_SOURCE
                + "): the parser refused a value (java.lang.IllegalArgumentException); the document is rejected");
        assertThat(output.getAll()).doesNotContain(SECRET);
    }

    @Test
    void moreThanOnePageOfEntriesIsBuiltInOneRun() {
        long firstSeq = headSeq() + 1;
        for (int i = 0; i < 1001; i++) {
            evidence.append(systemChain, EvidenceType.SOURCE_UNAVAILABLE,
                    Map.of("source", "ledger-page-test", "failure", "timeout"), List.of(), "system");
        }

        builder.buildPending();

        assertThat(ledger.lastProcessedSeq()).isEqualTo(firstSeq + 1000);
        assertThat(jdbc.sql("SELECT count(*) FROM ledger_inputs WHERE kind = 'entry' AND system_seq >= ?")
                .param(firstSeq).query(Long.class).single()).isEqualTo(1001);
    }

    @Test
    void twoParsersForOneSnapshotSourceAreRefused() {
        assertThatThrownBy(() -> new LedgerBuilder(evidence, store, ledger,
                List.of(new TestParser(null, null), new TestParser(null, null)), transactionManager))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("two ledger parsers for one snapshot source");
    }

    // ---- Recording entries as the archiver and BatchRecorder do ----

    private EvidenceEntry bodySnapshot(String source, String validation, byte[] body) {
        return bodyEntry(source, validation, store.put(body), body.length);
    }

    private EvidenceEntry bodyEntry(String source, String validation, String sha256, int bytes) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("source", source);
        subject.put("url", BASE + "/" + source + ".json");
        subject.put("httpStatus", 200);
        subject.put("contentType", "application/json");
        subject.put("bytes", bytes);
        subject.put("validation", validation);
        subject.put("itemCount", 1);
        subject.put("attempts", 1);
        return evidence.append(systemChain, EvidenceType.SOURCE_SNAPSHOT, subject,
                List.of(new ArtefactRef("body", sha256)), "system");
    }

    private EvidenceEntry batch(String source, Map<String, String> context, List<Manifest.Item> items) {
        Manifest manifest = new Manifest(source, context, items);
        String sha256 = store.put(manifest.canonical().getBytes(StandardCharsets.UTF_8));
        int stored = (int) items.stream().filter(item -> item.sha256() != null).count();
        return batchEntry(source, sha256, items.size(), stored);
    }

    private EvidenceEntry batchEntry(String source, String manifestSha256, int items, int stored) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("source", source);
        subject.put("url", BASE);
        subject.put("items", items);
        subject.put("stored", stored);
        subject.put("failed", items - stored);
        subject.put("validation", items == stored ? "ok" : "partial");
        return evidence.append(systemChain, EvidenceType.SOURCE_SNAPSHOT, subject,
                List.of(new ArtefactRef("manifest", manifestSha256)), "system");
    }

    private Manifest.Item stored(String key, String at, byte[] body) {
        return new Manifest.Item(key, "GET", BASE + "/" + key, at, null, store.put(body), body.length, 200, null);
    }

    private static Manifest.Item failed(String key) {
        return new Manifest.Item(key, "GET", BASE + "/" + key, null, null, null, null, null, "network");
    }

    private LedgerBuilder builderWith(SourceParser parser) {
        List<SourceParser> all = new ArrayList<>(parsers);
        all.add(parser);
        return new LedgerBuilder(evidence, store, ledger, all, transactionManager);
    }

    private long headSeq() {
        return evidence.head(systemChain).map(EvidenceEntry::seq).orElse(0L);
    }

    /** The input rows of one system entry, in the order they were written; each names that entry's seq. */
    private List<Row> rows(long seq) {
        List<Long> seqs = jdbc.sql("""
                        SELECT system_seq FROM ledger_inputs
                        WHERE input_key = ? OR input_key = ? OR input_key LIKE ? ORDER BY id""")
                .params("entry:" + seq, "system:" + seq, "system:" + seq + ":%")
                .query(Long.class).list();
        assertThat(seqs).allMatch(rowSeq -> rowSeq == seq);
        return jdbc.sql("""
                        SELECT input_key, kind, source, status, reason, observations FROM ledger_inputs
                        WHERE input_key = ? OR input_key = ? OR input_key LIKE ? ORDER BY id""")
                .params("entry:" + seq, "system:" + seq, "system:" + seq + ":%")
                .query((rs, n) -> new Row(rs.getString("input_key"), rs.getString("kind"), rs.getString("source"),
                        rs.getString("status"), rs.getString("reason"), rs.getInt("observations")))
                .list();
    }

    private record Row(String key, String kind, String source, String status, String reason, int observations) {
    }

    private static String cve() {
        return "CVE-2099-" + ThreadLocalRandom.current().nextLong(1_000_000_000L, 10_000_000_000L);
    }

    /** A CISA KEV body listing {@code cves}. */
    private static byte[] cisaKev(String... cves) {
        StringBuilder json = new StringBuilder("{\"title\":\"test\",\"vulnerabilities\":[");
        for (int i = 0; i < cves.length; i++) {
            json.append(i == 0 ? "" : ",").append("{\"cveID\":\"").append(cves[i]).append("\"}");
        }
        return utf8(json.append("]}").toString());
    }

    /** A document for {@link TestParser}. */
    private static byte[] document(String cve) {
        return utf8("{\"cve\":\"" + cve + "\"}");
    }

    private static String absentSha256() {
        return Sha256.hex(utf8("never stored " + ThreadLocalRandom.current().nextLong()));
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Reads {@code {"cve": "<CVE>"}} into one EUVD observation and remembers every input. With a failure, it throws
     * that failure for the item {@code failOn} (or for every document when {@code failOn} is null).
     */
    private static final class TestParser implements SourceParser {

        final List<ParseInput> inputs = new ArrayList<>();
        private final RuntimeException failure;
        private final String failOn;

        TestParser(RuntimeException failure, String failOn) {
            this.failure = failure;
            this.failOn = failOn;
        }

        @Override
        public String snapshotSource() {
            return TEST_SOURCE;
        }

        @Override
        public List<Observation> parse(ParseInput input) throws LedgerRejectedException {
            inputs.add(input);
            if (failure != null && (failOn == null || failOn.equals(input.itemKey()))) {
                throw failure;
            }
            JsonNode cve = LedgerJson.read(input.body()).get("cve");
            if (cve == null || !cve.isString()) {
                throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
            }
            return List.of(new Observation("euvd", Observation.OBSERVED, cve.stringValue(), List.of(), null, null,
                    false, input.recordedAt(), input.artefactSha256(), null));
        }
    }
}
