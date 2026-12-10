package com.witnyx.cloud.ledger.euvd;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.ProductionComponents;
import com.witnyx.cloud.ledger.BatchRecorder;
import com.witnyx.cloud.ledger.LedgerBuilder;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.ledger.LedgerSnapshotter;
import com.witnyx.cloud.ledger.LedgerStore;
import com.witnyx.cloud.ledger.LoopbackCveFeeds;
import com.witnyx.cloud.ledger.LoopbackCveFeeds.Reply;
import com.witnyx.cloud.ledger.LoopbackCveFeeds.Request;
import com.witnyx.cloud.ledger.Manifest;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.ledger.StoredObservation;
import com.witnyx.cloud.ledger.osv.OsvProperties;
import com.witnyx.cloud.ledger.osv.OsvSnapshotter;
import com.witnyx.cloud.ledger.osv.OsvTargets;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.RecordingSleeper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.PlatformTransactionManager;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicLong;

import static com.witnyx.cloud.ledger.LoopbackCveFeeds.cve;
import static com.witnyx.cloud.ledger.LoopbackCveFeeds.modified;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The daily EUVD searches against a loopback EUVD, into the real evidence log, artefact store and ledger tables.
 * Each test puts {@code cyclonedx-small.json} in production for a new tenant, and makes CVE IDs of its own the
 * targets with an OSV run whose answers list them (ruling 20), on a day of its own.
 */
@ExtendWith(OutputCaptureExtension.class)
class EuvdSnapshotterTest extends DatabaseTest {

    private static final Instant FIRST_DAY = Instant.parse("2027-02-01T02:41:00Z");
    private static final AtomicLong DAYS = new AtomicLong();
    private static final String SECRET = "SECRET-EUVD-TEXT";
    private static final DateTimeFormatter RUN_START =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    @Autowired
    EvidenceLog evidence;

    @Autowired
    ArtefactStore store;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    PlatformTransactionManager transactions;

    @Autowired
    MutableClock clock;

    @Autowired
    TenantDirectory directory;

    @Autowired
    ApiKeys keys;

    @Autowired
    DeployRecorder deploys;

    @Autowired
    ProductionComponents production;

    @Autowired
    LedgerProperties ledgerProperties;

    @Autowired
    LedgerBuilder builder;

    @Autowired
    LedgerStore ledger;

    @Autowired
    OsvTargets targets;

    @Autowired
    List<LedgerSnapshotter> snapshotters;

    private final RecordingSleeper sleeper = new RecordingSleeper();
    private LoopbackCveFeeds feeds;
    private BatchRecorder recorder;
    private long systemChain;

    @BeforeEach
    void setUp() throws IOException {
        clock.set(FIRST_DAY.plus(Duration.ofDays(DAYS.getAndIncrement())));
        systemChain = evidence.systemChainId();
        feeds = new LoopbackCveFeeds();
        recorder = LoopbackCveFeeds.recorder(store, evidence, jdbc, transactions, sleeper, clock);
        LoopbackCveFeeds.deployToProduction(directory, keys, deploys);
    }

    @AfterEach
    void tearDown() {
        feeds.close();
    }

    @Test
    void itIsTheSecondLedgerSnapshotterAndABean() {
        EuvdSnapshotter snapshotter = snapshotter(Duration.ZERO, 2000);

        assertThat(snapshotter.name()).isEqualTo("euvd");
        assertThat(snapshotter.order()).isEqualTo(20);
        assertThat(snapshotters).hasAtLeastOneElementOfType(EuvdSnapshotter.class);
    }

    /**
     * One run: one search per CVE that the latest OSV answers name, in CVE order, as one batch entry whose items are
     * keyed {@code <CVE>@<run start>}; each stored answer gets its {@code ledger_fetches} row.
     */
    @Test
    void oneRunSearchesEuvdOnceForEachCveTheLatestOsvAnswersName() {
        List<String> cves = sorted(cve(), cve());
        listedByOsv(cves);
        long headBefore = headSeq();

        snapshotter(Duration.ZERO, 2000).snapshot();

        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        assertThat(entry.seq()).isEqualTo(headBefore + 1);
        assertThat(entry.subject()).containsEntry("source", "euvd").containsEntry("url", feeds.base().toString())
                .containsEntry("items", 2L).containsEntry("stored", 2L).containsEntry("failed", 0L)
                .containsEntry("validation", "ok");
        String runStart = RUN_START.format(clock.instant());
        Manifest manifest = manifest(entry);
        assertThat(manifest.source()).isEqualTo("euvd");
        assertThat(manifest.items()).extracting(Manifest.Item::key)
                .containsExactly(cves.get(0) + "@" + runStart, cves.get(1) + "@" + runStart);
        assertThat(manifest.items()).extracting(Manifest.Item::url).containsExactly(
                feeds.base() + "/api/search?text=" + cves.get(0) + "&size=100",
                feeds.base() + "/api/search?text=" + cves.get(1) + "&size=100");
        assertThat(manifest.items()).allSatisfy(item -> {
            assertThat(item.method()).isEqualTo("GET");
            assertThat(item.at()).isNull();
            assertThat(item.httpStatus()).isEqualTo(200);
            assertThat(recorder.fetchedSha256("euvd", item.key())).contains(item.sha256());
        });
        assertThat(feeds.requests("/api/search")).containsExactly(
                new Request("/api/search", "text=" + cves.get(0) + "&size=100", "application/json", null),
                new Request("/api/search", "text=" + cves.get(1) + "&size=100", "application/json", null));
    }

    /** EUVD is searched every day: the keys hold the run's start, so two days' answers both keep their rows. */
    @Test
    void twoDailyRunsMakeTwoEntriesWithDistinctKeys() {
        String cve = cve();
        listedByOsv(List.of(cve));
        snapshotter(Duration.ZERO, 2000).snapshot();
        EvidenceEntry first = evidence.head(systemChain).orElseThrow();
        clock.advance(Duration.ofDays(1));

        snapshotter(Duration.ZERO, 2000).snapshot();

        EvidenceEntry second = evidence.head(systemChain).orElseThrow();
        assertThat(second.seq()).isGreaterThan(first.seq());
        String firstKey = manifest(first).items().getFirst().key();
        String secondKey = manifest(second).items().getFirst().key();
        assertThat(firstKey).isEqualTo(cve + "@" + RUN_START.format(first.recordedAt()));
        assertThat(secondKey).isEqualTo(cve + "@" + RUN_START.format(second.recordedAt())).isNotEqualTo(firstKey);
        assertThat(seqOf(firstKey)).isEqualTo(first.seq());
        assertThat(seqOf(secondKey)).isEqualTo(second.seq());
        assertThat(feeds.requests("/api/search")).hasSize(2);
    }

    /** The list is kept small (spec section 6.3): the first max-cves CVEs in order, the rest left out. */
    @Test
    void atMostMaxCvesAreSearchedPerRun(CapturedOutput output) {
        List<String> cves = sorted(cve(), cve(), cve());
        listedByOsv(cves);

        snapshotter(Duration.ZERO, 2).snapshot();

        assertThat(feeds.requests("/api/search")).extracting(Request::query).containsExactly(
                "text=" + cves.get(0) + "&size=100", "text=" + cves.get(1) + "&size=100");
        assertThat(output).contains("ledger: euvd reached max-cves (2); CVEs not searched in this run: 1");
    }

    @Test
    void itWaitsTheIntervalBeforeEverySearchButTheFirst() {
        listedByOsv(sorted(cve(), cve(), cve()));
        sleeper.clear();

        snapshotter(Duration.ofSeconds(2), 2000).snapshot();

        assertThat(sleeper.sleeps()).containsExactly(Duration.ofSeconds(2), Duration.ofSeconds(2));
    }

    /**
     * A search answered with a server error is tried three times, ten seconds apart, then recorded as a failed
     * item; the next search still runs, and the log holds counts and fixed words only.
     */
    @Test
    void aSearchAnsweredWithAServerErrorIsTriedAgainThenRecordedAsFailed(CapturedOutput output) {
        List<String> cves = sorted(cve(), cve());
        listedByOsv(cves);
        feeds.euvd(cves.get(0), Reply.of(503, SECRET));
        sleeper.clear();

        snapshotter(Duration.ZERO, 2000).snapshot();

        assertThat(feeds.requests("/api/search")).hasSize(4);
        assertThat(sleeper.sleeps()).containsExactly(EuvdSnapshotter.RETRY_DELAY, EuvdSnapshotter.RETRY_DELAY);
        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        assertThat(entry.subject()).containsEntry("stored", 1L).containsEntry("failed", 1L)
                .containsEntry("validation", "partial");
        Manifest.Item failed = manifest(entry).items().getFirst();
        assertThat(failed.failure()).isEqualTo("http_status");
        assertThat(failed.httpStatus()).isEqualTo(503);
        assertThat(recorder.fetched("euvd", failed.key())).isFalse();
        assertThat(output).contains("ledger: euvd searched for 2 CVEs (1 failed)")
                .doesNotContain(SECRET, cves.get(0), cves.get(1), feeds.base().toString());
    }

    @Test
    void nothingIsFetchedOrRecordedWhenDisabledOrWhenOsvNamesNoCve(CapturedOutput output) {
        listedByOsv(List.of(cve()));
        long headBefore = headSeq();

        new EuvdSnapshotter(new EuvdProperties(false, feeds.base(), Duration.ZERO, 2000, 1_000_000), targets,
                recorder, clock).snapshot();

        assertThat(feeds.requests("/api/search")).isEmpty();
        assertThat(headSeq()).isEqualTo(headBefore);
        assertThat(output).contains("ledger: euvd disabled by configuration; nothing fetched");

        clock.advance(Duration.ofHours(1));
        feeds.listInOsv("GHSA-2222-3333-4444", modified());
        osvRun();
        assertThat(targets.cveIds()).isEmpty();
        long afterOsv = headSeq();

        snapshotter(Duration.ZERO, 2000).snapshot();

        assertThat(feeds.requests("/api/search")).isEmpty();
        assertThat(headSeq()).isEqualTo(afterOsv);
        assertThat(output).contains("ledger: euvd has no CVE to search for; nothing fetched");
    }

    /**
     * The builder derives one observed {@code euvd} observation from the record whose aliases name the CVE, as of
     * the entry's {@code recordedAt}; the record that only mentions it gives none.
     */
    @Test
    void theBuilderDerivesAnObservationFromTheRecordThatNamesTheCve() {
        String cve = cve();
        String record = euvdId();
        String mentions = euvdId();
        String otherCve = cve();
        listedByOsv(List.of(cve));
        feeds.euvd(cve, Reply.of(200, "{\"items\":["
                + "{\"id\":\"" + mentions + "\",\"aliases\":\"" + otherCve + "\\n\",\"description\":\"" + cve + "\"},"
                + "{\"id\":\"" + record + "\",\"aliases\":\"GHSA-2222-3333-4444\\n" + cve + "\\n\"}],\"total\":2}"));
        snapshotter(Duration.ZERO, 2000).snapshot();
        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        Manifest.Item item = manifest(entry).items().getFirst();

        builder.buildPending();

        assertThat(input("system:" + entry.seq() + ":" + item.key()))
                .isEqualTo(Map.of("status", "ok", "observations", 1));
        List<Observation> euvd = ledger.byIdentifiers(List.of(cve)).stream()
                .map(StoredObservation::observation)
                .filter(observation -> observation.source().equals("euvd"))
                .toList();
        assertThat(euvd).containsExactly(new Observation("euvd", "observed", record,
                List.of(cve, "GHSA-2222-3333-4444"), null, null, false, entry.recordedAt(), item.sha256(), null));
        assertThat(ledger.byIdentifiers(List.of(mentions, otherCve))).isEmpty();
    }

    /** A text search also finds records that only mention the CVE: the record that names it may be on a later page. */
    @Test
    void theRecordThatNamesTheCveOnALaterPageGivesItsObservation() {
        String cve = cve();
        String record = euvdId();
        listedByOsv(List.of(cve));
        feeds.euvdPage(cve, 0, Reply.of(200, page(3, mentioning(euvdId(), cve()))));
        feeds.euvdPage(cve, 1, Reply.of(200, page(3, mentioning(euvdId(), cve()))));
        feeds.euvdPage(cve, 2, Reply.of(200, page(3, naming(record, cve))));
        snapshotter(Duration.ZERO, 2000).snapshot();
        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        String runStart = RUN_START.format(clock.instant());

        builder.buildPending();

        assertThat(feeds.requests("/api/search")).extracting(Request::query).containsExactly(
                "text=" + cve + "&size=100", "text=" + cve + "&size=100&page=1", "text=" + cve + "&size=100&page=2");
        assertThat(manifest(entry).items()).extracting(Manifest.Item::key).containsExactly(
                cve + "@" + runStart, cve + ":p1@" + runStart, cve + ":p2@" + runStart);
        assertThat(manifest(entry).context()).doesNotContainKey("incomplete-cves");
        assertThat(ledger.byIdentifiers(List.of(cve)).stream().map(StoredObservation::observation)
                .filter(observation -> observation.source().equals("euvd")))
                .extracting(Observation::recordId).containsExactly(record);
    }

    /** At most 10 pages per CVE; a CVE still short is visible in the run's context and the log, never silent. */
    @Test
    void aCveStillShortAfterTenPagesIsRecordedAsIncompleteAndNotAskedForAnEleventhPage(CapturedOutput output) {
        String cve = cve();
        listedByOsv(List.of(cve));
        for (int page = 0; page <= 11; page++) {
            feeds.euvdPage(cve, page, Reply.of(200, page(1000, mentioning(euvdId(), cve()))));
        }

        snapshotter(Duration.ZERO, 2000).snapshot();

        assertThat(feeds.requests("/api/search")).hasSize(10);
        assertThat(feeds.requests("/api/search").getLast().query()).isEqualTo("text=" + cve + "&size=100&page=9");
        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        assertThat(entry.subject()).containsEntry("items", 10L).containsEntry("validation", "ok");
        assertThat(manifest(entry).context()).containsEntry("incomplete-cves", "1");
        assertThat(output).contains("CVEs with an incomplete search: 1").doesNotContain(cve);
    }

    /** A page that adds no record ID not seen before ends the paging, whatever the page number means to EUVD. */
    @Test
    void aPageThatRepeatsThePageBeforeStopsThePaging() {
        String cve = cve();
        listedByOsv(List.of(cve));
        String first = page(5, mentioning(euvdId(), cve()));
        feeds.euvdPage(cve, 0, Reply.of(200, first));
        feeds.euvdPage(cve, 1, Reply.of(200, first));
        feeds.euvdPage(cve, 2, Reply.of(200, page(5, mentioning(euvdId(), cve()))));

        snapshotter(Duration.ZERO, 2000).snapshot();

        assertThat(feeds.requests("/api/search")).hasSize(2);
        assertThat(manifest(evidence.head(systemChain).orElseThrow()).context()).containsEntry("incomplete-cves", "1");
    }

    /** After 5 failed items in a row the run stops asking, is recorded, and says how many CVEs were not asked. */
    @Test
    void afterFiveFailedItemsInARowTheRunStopsAndRecordsWhatWasNotAsked(CapturedOutput output) {
        List<String> cves = sorted(cve(), cve(), cve(), cve(), cve(), cve(), cve());
        listedByOsv(cves);
        for (String cve : cves) {
            feeds.euvd(cve, Reply.of(404, SECRET));
        }

        snapshotter(Duration.ZERO, 2000).snapshot();

        assertThat(feeds.requests("/api/search")).hasSize(5);
        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        assertThat(entry.subject()).containsEntry("items", 5L).containsEntry("failed", 5L)
                .containsEntry("validation", "partial");
        assertThat(manifest(entry).context()).containsEntry("cves-not-asked", "2");
        assertThat(output).contains("ledger: euvd stopped after 5 failed items in a row; CVEs not searched in this run: 2")
                .doesNotContain(SECRET);
    }

    @Test
    void aStreakOfFailuresBrokenByASuccessDoesNotStopTheRun() {
        List<String> cves = sorted(cve(), cve(), cve(), cve(), cve(), cve(), cve(), cve(), cve());
        listedByOsv(cves);
        for (int i = 0; i < cves.size(); i++) {
            if (i != 4) {
                feeds.euvd(cves.get(i), Reply.of(404, "{}"));
            }
        }

        snapshotter(Duration.ZERO, 2000).snapshot();

        assertThat(feeds.requests("/api/search")).hasSize(9);
        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        assertThat(entry.subject()).containsEntry("items", 9L).containsEntry("failed", 8L);
        assertThat(manifest(entry).context()).doesNotContainKey("cves-not-asked");
    }

    private static String mentioning(String euvdId, String otherCve) {
        return "{\"id\":\"" + euvdId + "\",\"aliases\":\"" + otherCve + "\\n\"}";
    }

    private static String naming(String euvdId, String cve) {
        return "{\"id\":\"" + euvdId + "\",\"aliases\":\"" + cve + "\\n\"}";
    }

    private static String page(int total, String... records) {
        return "{\"items\":[" + String.join(",", records) + "],\"total\":" + total + "}";
    }

    /** OSV lists {@code cves} for every production package URL, and an OSV run records that (ruling 20). */
    private void listedByOsv(List<String> cves) {
        List<String> idThenModified = new ArrayList<>();
        for (String cve : cves) {
            idThenModified.add(cve);
            idThenModified.add(modified());
        }
        feeds.listInOsv(idThenModified.toArray(String[]::new));
        osvRun();
        assertThat(targets.cveIds()).containsExactlyElementsOf(cves);
    }

    private void osvRun() {
        new OsvSnapshotter(new OsvProperties(true, feeds.base(), 1000, 10, 20000, 1_000_000), ledgerProperties,
                production, recorder, clock).snapshot();
    }

    private EuvdSnapshotter snapshotter(Duration interval, int maxCves) {
        return new EuvdSnapshotter(new EuvdProperties(true, feeds.base(), interval, maxCves, 1_000_000), targets,
                recorder, clock);
    }

    private static List<String> sorted(String... cves) {
        return Arrays.stream(cves).sorted().toList();
    }

    private static String euvdId() {
        return "EUVD-2099-" + ThreadLocalRandom.current().nextLong(1_000_000_000L, 10_000_000_000L);
    }

    private Manifest manifest(EvidenceEntry entry) {
        ArtefactRef ref = entry.artefacts().getFirst();
        assertThat(ref.name()).isEqualTo("manifest");
        return Manifest.parse(store.get(ref.sha256()).orElseThrow());
    }

    private long seqOf(String itemKey) {
        return jdbc.sql("SELECT system_seq FROM ledger_fetches WHERE source = 'euvd' AND item_key = ?")
                .param(itemKey).query(Long.class).single();
    }

    private Map<String, Object> input(String inputKey) {
        return jdbc.sql("SELECT status, observations FROM ledger_inputs WHERE input_key = ?")
                .param(inputKey)
                .query((rs, n) -> Map.<String, Object>of("status", rs.getString("status"),
                        "observations", rs.getInt("observations")))
                .single();
    }

    private long headSeq() {
        return evidence.head(systemChain).map(EvidenceEntry::seq).orElse(0L);
    }
}
