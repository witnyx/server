package com.witnyx.cloud.ledger.nvd;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Sha256;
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
import com.witnyx.cloud.ledger.euvd.EuvdProperties;
import com.witnyx.cloud.ledger.euvd.EuvdSnapshotter;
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
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import static com.witnyx.cloud.ledger.LoopbackCveFeeds.cve;
import static com.witnyx.cloud.ledger.LoopbackCveFeeds.modified;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The NVD lookups against a loopback NVD, into the real evidence log, artefact store and ledger tables. Each test
 * puts {@code cyclonedx-small.json} in production for a new tenant, and makes CVE IDs of its own the targets with an
 * OSV run whose answers list them (ruling 20), on a day of its own. NVD is asked about a CVE until the shared ledger
 * holds an {@code nvd} observation of it, so only the end-to-end test looks up CVE-2021-44228.
 */
@ExtendWith(OutputCaptureExtension.class)
class NvdSnapshotterTest extends DatabaseTest {

    private static final Instant FIRST_DAY = Instant.parse("2027-03-01T02:42:00Z");
    private static final AtomicLong DAYS = new AtomicLong();
    private static final String LOG4SHELL = "CVE-2021-44228";
    private static final String JFH8 = "GHSA-jfh8-c2jp-5v3q";
    private static final Duration WITHOUT_KEY = Duration.ofMillis(6500);
    private static final Duration WITH_KEY = Duration.ofMillis(700);
    private static final String NO_RESULTS = "{\"resultsPerPage\":0,\"startIndex\":0,\"totalResults\":0,"
            + "\"format\":\"NVD_CVE\",\"version\":\"2.0\",\"vulnerabilities\":[]}";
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
    void itIsTheThirdLedgerSnapshotterAndABean() {
        NvdSnapshotter snapshotter = snapshotter("", 500);

        assertThat(snapshotter.name()).isEqualTo("nvd");
        assertThat(snapshotter.order()).isEqualTo(30);
        assertThat(snapshotters).hasAtLeastOneElementOfType(NvdSnapshotter.class);
    }

    /**
     * One run: the record and change history of each CVE without an {@code nvd} observation, in CVE order, as one
     * batch entry whose keys hold the run's start; each stored answer gets its {@code ledger_fetches} row.
     */
    @Test
    void eachCveIsLookedUpInBothEndpoints() {
        List<String> cves = sorted(cve(), cve());
        listedByOsv(cves);
        long headBefore = headSeq();

        snapshotter("", 500).snapshot();

        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        assertThat(entry.seq()).isEqualTo(headBefore + 1);
        assertThat(entry.subject()).containsEntry("source", "nvd").containsEntry("url", feeds.base().toString())
                .containsEntry("items", 4L).containsEntry("stored", 4L).containsEntry("failed", 0L)
                .containsEntry("validation", "ok");
        String at = "@" + RUN_START.format(clock.instant());
        Manifest manifest = manifest(entry);
        assertThat(manifest.items()).extracting(Manifest.Item::key).containsExactly(
                "cve:" + cves.get(0) + at, "history:" + cves.get(0) + at,
                "cve:" + cves.get(1) + at, "history:" + cves.get(1) + at);
        assertThat(manifest.items()).extracting(Manifest.Item::url).containsExactly(
                feeds.base() + "/rest/json/cves/2.0?cveId=" + cves.get(0),
                feeds.base() + "/rest/json/cvehistory/2.0?cveId=" + cves.get(0),
                feeds.base() + "/rest/json/cves/2.0?cveId=" + cves.get(1),
                feeds.base() + "/rest/json/cvehistory/2.0?cveId=" + cves.get(1));
        assertThat(manifest.items()).allSatisfy(item -> {
            assertThat(item.method()).isEqualTo("GET");
            assertThat(item.at()).isNull();
            assertThat(recorder.fetchedSha256("nvd", item.key())).contains(item.sha256());
        });
        assertThat(feeds.requests("/rest/")).extracting(Request::accept).containsOnly("application/json");
    }

    /**
     * What stops the asking is the ledger's {@code nvd} observation, not a stored answer: without a build in between,
     * the next run asks again; once the build has derived the observation, the CVE is not asked for.
     */
    @Test
    void aCveWithAnNvdObservationIsNotAskedFor(CapturedOutput output) {
        String cve = cve();
        listedByOsv(List.of(cve));
        snapshotter("", 500).snapshot();
        clock.advance(Duration.ofDays(1));

        snapshotter("", 500).snapshot();

        assertThat(feeds.requests("/rest/json/cves/2.0")).hasSize(2);

        builder.buildPending();
        assertThat(ledger.identifiersOf(List.of(cve), "nvd")).containsExactly(cve);
        clock.advance(Duration.ofDays(1));
        long headBefore = headSeq();

        snapshotter("", 500).snapshot();

        assertThat(feeds.requests("/rest/")).hasSize(4);
        assertThat(headSeq()).isEqualTo(headBefore);
        assertThat(output).contains("ledger: nvd has no CVE to look up; nothing fetched");
    }

    /**
     * A CVE NVD does not have yet is answered with no results: the answer is stored and gives no observation, so the
     * next run asks again, until NVD has published it. A CVE that gave an observation is not asked again.
     */
    @Test
    void anAnswerWithoutResultsIsAskedForAgainOnTheNextRun() {
        List<String> cves = sorted(cve(), cve());
        String known = cves.get(0);
        String unknown = cves.get(1);
        listedByOsv(cves);
        feeds.nvdCve(unknown, Reply.of(200, NO_RESULTS),
                Reply.of(200, LoopbackCveFeeds.nvdCveAnswer(unknown, "2027-03-02T09:00:00.5")));
        snapshotter("", 500).snapshot();
        EvidenceEntry first = evidence.head(systemChain).orElseThrow();
        String at = "@" + RUN_START.format(clock.instant());
        builder.buildPending();
        assertThat(input("system:" + first.seq() + ":cve:" + known + at))
                .isEqualTo(Map.of("status", "ok", "observations", 1));
        assertThat(input("system:" + first.seq() + ":cve:" + unknown + at))
                .isEqualTo(Map.of("status", "ok", "observations", 0));
        clock.advance(Duration.ofDays(1));

        snapshotter("", 500).snapshot();

        assertThat(feeds.requests("/rest/json/cves/2.0")).extracting(Request::query)
                .containsExactly("cveId=" + known, "cveId=" + unknown, "cveId=" + unknown);
        builder.buildPending();
        assertThat(ledger.byIdentifiers(List.of(unknown))).extracting(StoredObservation::observation)
                .filteredOn(observation -> observation.source().equals("nvd"))
                .extracting(Observation::asOf)
                .containsExactly(Instant.parse("2027-03-02T09:00:00.500Z"));
        clock.advance(Duration.ofDays(1));

        snapshotter("", 500).snapshot();

        assertThat(feeds.requests("/rest/json/cves/2.0")).hasSize(3);
    }

    /**
     * NVD answered 503 once before 200 when the fixtures were fetched: a 5xx is tried again ten seconds later, and
     * the history follows after the interval.
     */
    @Test
    void aServiceUnavailableAnswerIsTriedAgain() {
        String cve = cve();
        listedByOsv(List.of(cve));
        feeds.nvdCve(cve, Reply.of(503, "{}"), Reply.of(200, LoopbackCveFeeds.nvdCveAnswer(cve, "2021-12-10T10:15:09")));
        sleeper.clear();

        snapshotter("", 500).snapshot();

        assertThat(feeds.requests("/rest/json/cves/2.0")).hasSize(2);
        assertThat(sleeper.sleeps()).containsExactly(NvdSnapshotter.RETRY_DELAY, WITHOUT_KEY);
        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        assertThat(entry.subject()).containsEntry("failed", 0L).containsEntry("validation", "ok");
        Manifest.Item item = manifest(entry).items().getFirst();
        assertThat(item.key()).isEqualTo("cve:" + cve + "@" + RUN_START.format(clock.instant()));
        assertThat(item.httpStatus()).isEqualTo(200);
        assertThat(recorder.fetched("nvd", item.key())).isTrue();
    }

    /** A failed record gives no observation, so the next run asks for the CVE again, both items under new keys. */
    @Test
    void aFailedRecordIsAskedForAgainByTheNextRun() {
        String cve = cve();
        listedByOsv(List.of(cve));
        feeds.nvdCve(cve, Reply.of(404, "{}"),
                Reply.of(200, LoopbackCveFeeds.nvdCveAnswer(cve, LoopbackCveFeeds.DEFAULT_PUBLISHED)));
        snapshotter("", 500).snapshot();
        EvidenceEntry first = evidence.head(systemChain).orElseThrow();
        assertThat(first.subject()).containsEntry("failed", 1L).containsEntry("validation", "partial");
        Manifest.Item failed = manifest(first).items().getFirst();
        assertThat(failed.failure()).isEqualTo("http_status");
        assertThat(failed.httpStatus()).isEqualTo(404);
        assertThat(recorder.fetched("nvd", failed.key())).isFalse();
        builder.buildPending();
        clock.advance(Duration.ofDays(1));

        snapshotter("", 500).snapshot();

        EvidenceEntry second = evidence.head(systemChain).orElseThrow();
        String at = "@" + RUN_START.format(clock.instant());
        assertThat(second.subject()).containsEntry("failed", 0L).containsEntry("validation", "ok");
        assertThat(manifest(second).items()).extracting(Manifest.Item::key)
                .containsExactly("cve:" + cve + at, "history:" + cve + at);
        assertThat(feeds.requests("/rest/json/cves/2.0")).hasSize(2);
        assertThat(feeds.requests("/rest/json/cvehistory/2.0")).hasSize(2);
    }

    /** The key goes in an {@code apiKey} header when one is configured, and nowhere else. */
    @Test
    void theApiKeyIsSentOnlyWhenConfiguredAndAppearsInNoLogLineOrRecord(CapturedOutput output) {
        String key = "nvd-test-key-" + UUID.randomUUID();
        String withKey = cve();
        listedByOsv(List.of(withKey));

        snapshotter(key, 500).snapshot();

        assertThat(feeds.requests("/rest/")).extracting(Request::apiKey).containsExactly(key, key);
        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        assertThat(entry.canonical()).doesNotContain(key);
        ArtefactRef manifest = entry.artefacts().getFirst();
        assertThat(new String(store.get(manifest.sha256()).orElseThrow(), StandardCharsets.UTF_8))
                .doesNotContain(key);
        assertThat(output).contains("ledger: nvd looked up 1 CVEs in 2 items (0 failed) with an API key")
                .doesNotContain(key);

        clock.advance(Duration.ofHours(1));
        String withoutKey = cve();
        listedByOsv(List.of(withoutKey));
        snapshotter("", 500).snapshot();

        assertThat(feeds.requests("/rest/")).extracting(Request::apiKey).containsExactly(key, key, null, null);
        assertThat(output).contains("ledger: nvd looked up 1 CVEs in 2 items (0 failed) without an API key");
    }

    /** NVD allows 5 requests per rolling 30 seconds without a key and 50 with one (ruling 22). */
    @Test
    void theIntervalBetweenRequestsDependsOnTheKey() {
        listedByOsv(sorted(cve(), cve()));
        sleeper.clear();

        snapshotter("", 500).snapshot();

        assertThat(sleeper.sleeps()).containsExactly(WITHOUT_KEY, WITHOUT_KEY, WITHOUT_KEY);

        clock.advance(Duration.ofHours(1));
        listedByOsv(sorted(cve(), cve()));
        sleeper.clear();

        snapshotter("nvd-test-key", 500).snapshot();

        assertThat(sleeper.sleeps()).containsExactly(WITH_KEY, WITH_KEY, WITH_KEY);
    }

    /** After 5 failed items in a row the run stops asking, is recorded, and says how many CVEs were not asked. */
    @Test
    void afterFiveFailedItemsInARowTheRunStopsAndRecordsWhatWasNotAsked(CapturedOutput output) {
        List<String> cves = sorted(cve(), cve(), cve(), cve());
        listedByOsv(cves);
        for (String cve : cves) {
            feeds.nvdCve(cve, Reply.of(404, "{}"));
            feeds.nvdHistory(cve, Reply.of(404, "{}"));
        }

        snapshotter("", 500).snapshot();

        assertThat(feeds.requests("/rest/")).hasSize(5);
        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        assertThat(entry.subject()).containsEntry("items", 5L).containsEntry("failed", 5L)
                .containsEntry("validation", "partial");
        assertThat(manifest(entry).context()).containsEntry("cves-not-asked", "2");
        assertThat(output).contains("ledger: nvd stopped after 5 failed items in a row; CVEs not looked up in this run: 2");
    }

    @Test
    void aStreakOfFailuresBrokenByASuccessDoesNotStopTheRun() {
        List<String> cves = sorted(cve(), cve(), cve(), cve(), cve(), cve());
        listedByOsv(cves);
        for (String cve : cves) {
            feeds.nvdCve(cve, Reply.of(404, "{}"));
        }

        snapshotter("", 500).snapshot();

        assertThat(feeds.requests("/rest/")).hasSize(12);
        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        assertThat(entry.subject()).containsEntry("items", 12L).containsEntry("failed", 6L);
        assertThat(manifest(entry).context()).doesNotContainKey("cves-not-asked");
    }

    /** At most max-cves CVEs per run, in order; after the build, the next run takes the rest. */
    @Test
    void atMostMaxCvesAreLookedUpPerRun(CapturedOutput output) {
        List<String> cves = sorted(cve(), cve(), cve());
        listedByOsv(cves);

        snapshotter("", 2).snapshot();

        assertThat(feeds.requests("/rest/json/cves/2.0")).extracting(Request::query)
                .containsExactly("cveId=" + cves.get(0), "cveId=" + cves.get(1));
        assertThat(output).contains("ledger: nvd reached max-cves (2); CVEs left for the next run: 1");

        builder.buildPending();
        clock.advance(Duration.ofDays(1));
        snapshotter("", 2).snapshot();

        assertThat(feeds.requests("/rest/json/cves/2.0")).extracting(Request::query)
                .containsExactly("cveId=" + cves.get(0), "cveId=" + cves.get(1), "cveId=" + cves.get(2));
    }

    @Test
    void nothingIsFetchedOrRecordedWhenDisabled(CapturedOutput output) {
        listedByOsv(List.of(cve()));
        long headBefore = headSeq();

        new NvdSnapshotter(new NvdProperties(false, feeds.base(), "", WITHOUT_KEY, WITH_KEY, 500, 1_000_000),
                targets, ledger, recorder, clock).snapshot();

        assertThat(feeds.requests("/rest/")).isEmpty();
        assertThat(headSeq()).isEqualTo(headBefore);
        assertThat(output).contains("ledger: nvd disabled by configuration; nothing fetched");
    }

    /**
     * The daily order end to end on the recorded answers of 16 Nov 2026: OSV lists Log4Shell's GitHub advisory for
     * log4j-core 2.14.1, EUVD and NVD are asked about its CVE, and the builder gives the {@code euvd} and
     * {@code nvd} observations of CVE-2021-44228. NVD is asked only while the ledger has no {@code nvd}
     * observation of it, so no other test may record one.
     */
    @Test
    void theBuilderGivesTheEuvdAndNvdObservationsOfLog4Shell() {
        assertThat(ledger.identifiersOf(List.of(LOG4SHELL), "nvd"))
                .as("no other test records an nvd observation of CVE-2021-44228")
                .isEmpty();
        feeds.listInOsv(JFH8, modified());
        feeds.osvRecord(JFH8, LoopbackCveFeeds.resource("/ledger/osv/GHSA-jfh8-c2jp-5v3q.json"));
        osvRun();
        assertThat(targets.cveIds()).containsExactly(LOG4SHELL);
        byte[] euvdAnswer = LoopbackCveFeeds.resource("/ledger/euvd/search-CVE-2021-44228.json");
        byte[] nvdRecord = LoopbackCveFeeds.resource("/ledger/nvd/cve-CVE-2021-44228.json");
        feeds.euvd(LOG4SHELL, new Reply(200, euvdAnswer));
        feeds.nvdCve(LOG4SHELL, new Reply(503, new byte[0]), new Reply(200, nvdRecord));
        feeds.nvdHistory(LOG4SHELL,
                new Reply(200, LoopbackCveFeeds.resource("/ledger/nvd/cvehistory-CVE-2021-44228.json")));
        new EuvdSnapshotter(new EuvdProperties(true, feeds.base(), Duration.ZERO, 2000, 1_000_000,
                EuvdProperties.Order.LEAST_RECENTLY_SEARCHED, Duration.ofDays(1)), targets, recorder, jdbc, clock)
                .snapshot();
        EvidenceEntry euvdEntry = evidence.head(systemChain).orElseThrow();
        snapshotter("", 500).snapshot();
        EvidenceEntry nvdEntry = evidence.head(systemChain).orElseThrow();

        builder.buildPending();

        String at = "@" + RUN_START.format(clock.instant());
        assertThat(input("system:" + euvdEntry.seq() + ":" + LOG4SHELL + at))
                .isEqualTo(Map.of("status", "ok", "observations", 1));
        assertThat(input("system:" + nvdEntry.seq() + ":cve:" + LOG4SHELL + at))
                .isEqualTo(Map.of("status", "ok", "observations", 1));
        assertThat(input("system:" + nvdEntry.seq() + ":history:" + LOG4SHELL + at))
                .isEqualTo(Map.of("status", "ok", "observations", 0));
        List<Observation> observations = ledger.byIdentifiers(List.of(LOG4SHELL)).stream()
                .map(StoredObservation::observation)
                .toList();
        assertThat(observations).filteredOn(observation -> observation.source().equals("euvd")).anySatisfy(euvd -> {
            assertThat(euvd.recordId()).isEqualTo("EUVD-2021-34768");
            assertThat(euvd.grade()).isEqualTo("observed");
            assertThat(euvd.aliases()).containsExactly(LOG4SHELL, "EUVD-2021-34768", JFH8);
            assertThat(euvd.exploited()).isFalse();
        });
        assertThat(observations).filteredOn(observation -> observation.source().equals("nvd")).anySatisfy(nvd -> {
            assertThat(nvd.recordId()).isEqualTo(LOG4SHELL);
            assertThat(nvd.grade()).isEqualTo("reconstructed");
            assertThat(nvd.aliases()).containsExactly(LOG4SHELL);
            assertThat(nvd.asOf()).isEqualTo(Instant.parse("2021-12-10T10:15:09.143Z"));
            assertThat(nvd.historyRef()).isEqualTo("nvd:cves/2.0:CVE-2021-44228");
            assertThat(nvd.exploited()).isFalse();
        });
        assertThat(manifest(nvdEntry).items()).extracting(Manifest.Item::sha256)
                .startsWith(Sha256.hex(nvdRecord));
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

    private NvdSnapshotter snapshotter(String apiKey, int maxCves) {
        return new NvdSnapshotter(new NvdProperties(true, feeds.base(), apiKey, WITHOUT_KEY, WITH_KEY, maxCves,
                1_000_000), targets, ledger, recorder, clock);
    }

    private static List<String> sorted(String... cves) {
        return Arrays.stream(cves).sorted().toList();
    }

    private Manifest manifest(EvidenceEntry entry) {
        ArtefactRef ref = entry.artefacts().getFirst();
        assertThat(ref.name()).isEqualTo("manifest");
        return Manifest.parse(store.get(ref.sha256()).orElseThrow());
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
