package com.witnyx.cloud.ledger.osv;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.ProductionComponents;
import com.witnyx.cloud.ledger.AffectedMatcher;
import com.witnyx.cloud.ledger.BatchRecorder;
import com.witnyx.cloud.ledger.LedgerBuilder;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.ledger.LedgerSnapshotter;
import com.witnyx.cloud.ledger.LedgerStore;
import com.witnyx.cloud.ledger.Manifest;
import com.witnyx.cloud.ledger.StoredObservation;
import com.witnyx.cloud.ledger.osv.LoopbackOsv.Reply;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.RecordingSleeper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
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
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import static com.witnyx.cloud.ledger.osv.LoopbackOsv.JFH8;
import static com.witnyx.cloud.ledger.osv.LoopbackOsv.LODASH;
import static com.witnyx.cloud.ledger.osv.LoopbackOsv.LOG4J_CORE;
import static com.witnyx.cloud.ledger.osv.LoopbackOsv.ghsa;
import static com.witnyx.cloud.ledger.osv.LoopbackOsv.lodashRecord;
import static com.witnyx.cloud.ledger.osv.LoopbackOsv.modified;
import static com.witnyx.cloud.ledger.osv.LoopbackOsv.vulns;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The daily OSV snapshot against a loopback OSV, into the real evidence log, artefact store and ledger tables. Each
 * test puts {@code cyclonedx-small.json} in production for a new tenant, runs on a day of its own (query keys hold
 * the run's start), and lists records under a {@code modified} of its own, so no other run has fetched them.
 * Production here is {@link #ENVIRONMENT}, which no other test class deploys to: the tests count batches, and the
 * database is shared, so another class's deploys to {@code production} (1,500 components in
 * {@code DossierStreamingTest}) would add batches when that class runs first.
 */
@ExtendWith(OutputCaptureExtension.class)
class OsvSnapshotterTest extends DatabaseTest {

    private static final String ENVIRONMENT = "osv-snapshotter-test";
    private static final Instant FIRST_DAY = Instant.parse("2026-12-01T02:40:00Z");
    private static final AtomicLong DAYS = new AtomicLong();
    private static final String SECRET = "SECRET-OSV-TEXT";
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
    LedgerProperties configured;

    @Autowired
    LedgerBuilder builder;

    @Autowired
    LedgerStore ledger;

    @Autowired
    List<LedgerSnapshotter> snapshotters;

    private final RecordingSleeper sleeper = new RecordingSleeper();
    private LoopbackOsv osv;
    private BatchRecorder recorder;
    private long systemChain;
    /** The configured ledger settings with {@link #ENVIRONMENT} as the only production environment. */
    private LedgerProperties ledgerProperties;

    @BeforeEach
    void setUp() throws IOException {
        clock.set(FIRST_DAY.plus(Duration.ofDays(DAYS.getAndIncrement())));
        systemChain = evidence.systemChainId();
        osv = new LoopbackOsv();
        recorder = LoopbackOsv.recorder(store, evidence, jdbc, transactions, sleeper, clock);
        ledgerProperties = new LedgerProperties(configured.enabled(), configured.buildCron(),
                configured.snapshotCron(), configured.staleAfter(), List.of(ENVIRONMENT));
        LoopbackOsv.deployTo(directory, keys, deploys, ENVIRONMENT);
    }

    @AfterEach
    void tearDown() {
        osv.close();
    }

    @Test
    void itIsTheFirstLedgerSnapshotterAndABean() {
        OsvSnapshotter snapshotter = snapshotter(1000, 10, 20000);

        assertThat(snapshotter.name()).isEqualTo("osv");
        assertThat(snapshotter.order()).isEqualTo(10);
        assertThat(snapshotters).hasAtLeastOneElementOfType(OsvSnapshotter.class);
    }

    /**
     * One run: a batch query with the production package URLs, then the records it listed; one entry whose manifest
     * holds them in that order, and a {@code ledger_fetches} row for each.
     */
    @Test
    void theFirstRunAsksAboutProductionVersionsAndFetchesTheRecordsListed() {
        String log4jModified = modified();
        String lodashId = ghsa();
        String lodashModified = modified();
        osv.answer(LOG4J_CORE, vulns(JFH8, log4jModified));
        osv.answer(LODASH, vulns(lodashId, lodashModified));
        osv.record(JFH8, LoopbackOsv.resource("/ledger/osv/GHSA-jfh8-c2jp-5v3q.json"));
        osv.record(lodashId, lodashRecord(lodashId, null, LoopbackOsv.cve()));
        long headBefore = headSeq();

        snapshotter(1000, 10, 20000).snapshot();

        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        assertThat(entry.seq()).isEqualTo(headBefore + 1);
        assertThat(entry.type()).isEqualTo(EvidenceType.SOURCE_SNAPSHOT);
        assertThat(entry.subject()).containsEntry("source", "osv").containsEntry("url", osv.base().toString())
                .containsEntry("failed", 0L).containsEntry("validation", "ok");
        Manifest manifest = manifest(entry);
        int queryItems = osv.queries().size();
        assertThat(queryItems).isEqualTo(1);
        assertThat(manifest.items()).extracting(Manifest.Item::key).containsExactly(
                queryKey(1), JFH8 + "@" + log4jModified, lodashId + "@" + lodashModified);
        Manifest.Item query = manifest.items().getFirst();
        assertThat(query.method()).isEqualTo("POST");
        assertThat(query.url()).isEqualTo(osv.base() + "/v1/querybatch");
        assertThat(new String(store.get(query.requestSha256()).orElseThrow(), StandardCharsets.UTF_8))
                .isEqualTo(osv.queries().getFirst())
                .contains("{\"package\":{\"purl\":\"" + LOG4J_CORE + "\"}}")
                .contains("{\"package\":{\"purl\":\"" + LODASH + "\"}}")
                .doesNotContain("page_token");
        Manifest.Item record = manifest.items().get(1);
        assertThat(record.method()).isEqualTo("GET");
        assertThat(record.url()).isEqualTo(osv.base() + "/v1/vulns/" + JFH8);
        assertThat(record.at()).isEqualTo(log4jModified);
        assertThat(fetchSeqs(manifest)).containsOnly(entry.seq());
        assertThat(recorder.fetched("osv", JFH8 + "@" + log4jModified)).isTrue();
    }

    /** The same (id, modified) is fetched once; a record whose {@code modified} changed is fetched again. */
    @Test
    void aLaterRunAsksAgainButFetchesOnlyRecordsItDoesNotHold() {
        String first = modified();
        String changed = modified();
        String other = ghsa();
        String otherModified = modified();
        osv.answer(LOG4J_CORE, vulns(JFH8, first));
        osv.answer(LODASH, vulns(other, otherModified));
        osv.record(JFH8, LoopbackOsv.resource("/ledger/osv/GHSA-jfh8-c2jp-5v3q.json"));
        osv.record(other, lodashRecord(other, null));
        snapshotter(1000, 10, 20000).snapshot();
        String firstKey = queryKey(1);
        clock.advance(Duration.ofHours(1));

        snapshotter(1000, 10, 20000).snapshot();

        assertThat(osv.queries()).hasSize(2);
        assertThat(osv.recordHits(JFH8)).isEqualTo(1);
        assertThat(osv.recordHits(other)).isEqualTo(1);
        Manifest second = manifest(evidence.head(systemChain).orElseThrow());
        assertThat(second.items()).extracting(Manifest.Item::key).containsExactly(queryKey(1));
        assertThat(queryKey(1)).isNotEqualTo(firstKey);

        clock.advance(Duration.ofHours(1));
        osv.answer(LOG4J_CORE, vulns(JFH8, changed));
        snapshotter(1000, 10, 20000).snapshot();

        assertThat(osv.recordHits(JFH8)).isEqualTo(2);
        assertThat(manifest(evidence.head(systemChain).orElseThrow()).items()).extracting(Manifest.Item::key)
                .endsWith(JFH8 + "@" + changed);
    }

    /** Only the queries whose result had a next page are asked again, each with its token. */
    @Test
    void aResultWithANextPageIsAskedAgainWithItsToken() {
        String firstPage = ghsa();
        String secondPage = ghsa();
        String lodashId = ghsa();
        String at = modified();
        osv.answer(LOG4J_CORE, token -> token == null
                ? "{\"vulns\":[{\"id\":\"" + firstPage + "\",\"modified\":\"" + at + "\"}],\"next_page_token\":\"t1\"}"
                : "t1".equals(token) ? vulns(secondPage, at) : "{}");
        osv.answer(LODASH, vulns(lodashId, at));
        for (String id : List.of(firstPage, secondPage, lodashId)) {
            osv.record(id, lodashRecord(id, null));
        }

        snapshotter(1000, 10, 20000).snapshot();

        assertThat(osv.queries()).hasSize(2);
        assertThat(osv.queries().get(1))
                .isEqualTo("{\"queries\":[{\"package\":{\"purl\":\"" + LOG4J_CORE + "\"},\"page_token\":\"t1\"}]}");
        assertThat(manifest(evidence.head(systemChain).orElseThrow()).items()).extracting(Manifest.Item::key)
                .containsExactly(queryKey(1), queryKey(2), firstPage + "@" + at, lodashId + "@" + at,
                        secondPage + "@" + at);
    }

    @Test
    void pagingStopsAfterMaxPagesRoundsInAll(CapturedOutput output) {
        osv.answer(LOG4J_CORE, token -> "{\"next_page_token\":\"" + (token == null ? 1 : Integer.parseInt(token) + 1)
                + "\"}");

        snapshotter(1000, 3, 20000).snapshot();

        assertThat(osv.queries()).hasSize(3);
        assertThat(osv.queries().get(2)).contains("\"page_token\":\"2\"");
        assertThat(output).contains("ledger: osv stopped asking for further pages after 3 rounds; next pages left: 1");
    }

    /** A record answered 404 is a failed item: recorded, not remembered as fetched, and asked again next run. */
    @Test
    void aRecordAnsweredWithAnErrorIsAFailedItemAndIsAskedAgainNextRun() {
        String missing = ghsa();
        String at = modified();
        osv.answer(LOG4J_CORE, vulns(missing, at));

        snapshotter(1000, 10, 20000).snapshot();

        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        assertThat(entry.subject()).containsEntry("failed", 1L).containsEntry("validation", "partial");
        Manifest.Item failed = manifest(entry).items().getLast();
        assertThat(failed.key()).isEqualTo(missing + "@" + at);
        assertThat(failed.failure()).isEqualTo("http_status");
        assertThat(failed.httpStatus()).isEqualTo(404);
        assertThat(recorder.fetched("osv", missing + "@" + at)).isFalse();

        clock.advance(Duration.ofHours(1));
        snapshotter(1000, 10, 20000).snapshot();

        assertThat(osv.recordHits(missing)).isEqualTo(2);
    }

    /**
     * An answer that is not JSON, or not one result per query, ends the query phase: with one package URL per batch,
     * no second batch is sent. The answer stays in the manifest, and the run is recorded.
     */
    @ParameterizedTest
    @ValueSource(strings = {"not json", "[]", "{}", "{\"results\":{}}", "{\"results\":[]}", "{\"results\":[{},{}]}",
            "{\"results\":[7]}", "{\"results\":[{\"vulns\":{}}]}", "{\"results\":[{}],\"results\":[{}]}"})
    void anAnswerThatIsNotUsableEndsTheQueryPhase(String answer) {
        osv.answerEveryQuery(Reply.of(200, answer));
        long headBefore = headSeq();

        snapshotter(1, 10, 20000).snapshot();

        assertThat(osv.queries()).hasSize(1);
        assertThat(osv.recordHits()).isZero();
        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        assertThat(entry.seq()).isEqualTo(headBefore + 1);
        Manifest.Item item = manifest(entry).items().getFirst();
        assertThat(manifest(entry).items()).hasSize(1);
        assertThat(store.get(item.sha256()).orElseThrow()).isEqualTo(answer.getBytes(StandardCharsets.UTF_8));
    }

    /** A query answered with an error is a failed item; the next batch is still asked. */
    @Test
    void aQueryAnsweredWithAnErrorIsAFailedItemAndTheNextBatchIsAsked() {
        osv.answerEveryQuery(Reply.of(400, "{\"code\":3,\"message\":\"" + SECRET + "\"}"));
        int productionPurls = production.purls(ledgerProperties.productionEnvironments()).size();

        snapshotter(1, 10, 20000).snapshot();

        assertThat(osv.queries()).hasSize(productionPurls);
        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        assertThat(entry.subject()).containsEntry("stored", 0L).containsEntry("failed", (long) productionPurls)
                .containsEntry("validation", "partial");
        assertThat(manifest(entry).items()).allSatisfy(item -> {
            assertThat(item.failure()).isEqualTo("http_status");
            assertThat(item.httpStatus()).isEqualTo(400);
        });
    }

    @Test
    void vulnerabilitiesAndTokensThatDoNotMatchTheirPatternsAreSkippedAndCounted(CapturedOutput output) {
        String good = ghsa();
        String at = modified();
        osv.answer(LOG4J_CORE, "{\"vulns\":["
                + "{\"id\":\"../../v1/querybatch\",\"modified\":\"" + at + "\"},"
                + "{\"id\":\"" + ghsa() + "\",\"modified\":\"yesterday\"},"
                + "{\"id\":7,\"modified\":\"" + at + "\"},"
                + "{\"id\":\"" + ghsa() + "\"},"
                + "\"" + ghsa() + "\","
                + "{\"id\":\"" + good + "\",\"modified\":\"" + at + "\"}],"
                + "\"next_page_token\":\"a token with spaces\"}");
        osv.record(good, lodashRecord(good, null));

        snapshotter(1000, 10, 20000).snapshot();

        assertThat(osv.queries()).hasSize(1);
        assertThat(osv.recordHits()).isEqualTo(1);
        assertThat(osv.recordHits(good)).isEqualTo(1);
        assertThat(output).contains("found 1 vulnerabilities (6 entries skipped as malformed)");
    }

    /** At most max-records per run; the rest are fetched by the next run. */
    @Test
    void atMostMaxRecordsAreFetchedPerRun(CapturedOutput output) {
        String at = modified();
        List<String> ids = List.of(ghsa(), ghsa(), ghsa());
        osv.answer(LOG4J_CORE, vulns(ids.get(0), at, ids.get(1), at, ids.get(2), at));
        for (String id : ids) {
            osv.record(id, lodashRecord(id, null));
        }

        snapshotter(1000, 10, 2).snapshot();

        assertThat(ids).extracting(osv::recordHits).containsExactly(1, 1, 0);
        assertThat(output).contains("ledger: osv reached max-records (2); records left for the next run: 1");

        clock.advance(Duration.ofHours(1));
        snapshotter(1000, 10, 2).snapshot();

        assertThat(ids).extracting(osv::recordHits).containsExactly(1, 1, 1);
    }

    /**
     * After 5 failed record fetches in a row (here each record is answered 404, which is not tried again) the run
     * stops asking, is recorded, and says how many records under max-records were not asked. The one over
     * max-records is counted as before.
     */
    @Test
    void afterFiveFailedRecordsInARowTheRunStopsAndRecordsWhatWasNotAsked(CapturedOutput output) {
        String at = modified();
        List<String> ids = List.of(ghsa(), ghsa(), ghsa(), ghsa(), ghsa(), ghsa(), ghsa(), ghsa());
        osv.answer(LOG4J_CORE, vulns(ids.stream().flatMap(id -> Stream.of(id, at))
                .toArray(String[]::new)));

        snapshotter(1000, 10, 7).snapshot();

        assertThat(ids).extracting(osv::recordHits).containsExactly(1, 1, 1, 1, 1, 0, 0, 0);
        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        assertThat(entry.subject()).containsEntry("items", 6L).containsEntry("failed", 5L)
                .containsEntry("validation", "partial");
        assertThat(manifest(entry).context()).containsEntry("records-not-asked", "2");
        assertThat(output).contains("ledger: osv stopped after 5 failed items in a row; records not fetched in this "
                + "run: 2").contains("ledger: osv reached max-records (7); records left for the next run: 1");
    }

    @Test
    void aStreakOfFailedRecordsBrokenByASuccessDoesNotStopTheRun(CapturedOutput output) {
        String at = modified();
        List<String> ids = List.of(ghsa(), ghsa(), ghsa(), ghsa(), ghsa(), ghsa(), ghsa(), ghsa(), ghsa());
        osv.answer(LOG4J_CORE, vulns(ids.stream().flatMap(id -> Stream.of(id, at))
                .toArray(String[]::new)));
        osv.record(ids.get(4), lodashRecord(ids.get(4), null));

        snapshotter(1000, 10, 20000).snapshot();

        assertThat(osv.recordHits()).isEqualTo(9);
        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();
        assertThat(entry.subject()).containsEntry("items", 10L).containsEntry("failed", 8L);
        assertThat(manifest(entry).context()).doesNotContainKey("records-not-asked");
        assertThat(output).doesNotContain("ledger: osv stopped after");
    }

    /**
     * OSV answers a package URL with a {@code distro} qualifier with no records at all, so the query leaves it out
     * (issue #16): two package URLs that differ only in it are one query. The epoch stays, as OSV reads it in the
     * version. The deploy goes to an environment of its own, so the other tests' production stays as it was.
     */
    @Test
    void theQueryLeavesOutTheDistroAndAsksEachPackageUrlOnce() {
        String environment = "distro-" + UUID.randomUUID().toString().substring(0, 8);
        LoopbackOsv.deployTo(directory, keys, deploys, environment, sbom(
                "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12",
                "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=arm64&distro=debian-11",
                "pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7?arch=x86_64&distro=almalinux-8&epoch=1",
                "pkg:npm/lodash@4.17.20"));
        LedgerProperties distroProduction = new LedgerProperties(true, "-", "-", Duration.ofHours(23),
                List.of(environment));
        assertThat(production.purls(List.of(environment))).containsExactly(
                "pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-11",
                "pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12",
                "pkg:npm/lodash@4.17.20",
                "pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7?distro=almalinux-8&epoch=1");

        new OsvSnapshotter(properties(1, 10, 20000), distroProduction, production, recorder, clock).snapshot();

        assertThat(osv.queries()).containsExactly(
                "{\"queries\":[{\"package\":{\"purl\":\"pkg:deb/debian/openssl@3.0.11-1~deb12u2\"}}]}",
                "{\"queries\":[{\"package\":{\"purl\":\"pkg:npm/lodash@4.17.20\"}}]}",
                "{\"queries\":[{\"package\":{\"purl\":\"pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7?epoch=1\"}}]}");
    }

    @Test
    void theDistroIsTheOnlyQualifierLeftOut() {
        assertThat(OsvSnapshotter.withoutDistro(List.of(
                "pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7?distro=almalinux-8&epoch=1",
                "pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7?epoch=1",
                "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.16?distro=fips-preview%2Fjammy%20lts",
                "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.16",
                "pkg:npm/distro@1.0.0"))).containsExactly(
                "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.16",
                "pkg:npm/distro@1.0.0",
                "pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7?epoch=1");
    }

    @Test
    void nothingIsFetchedOrRecordedWhenDisabledOrWhenNothingIsInProduction() {
        long headBefore = headSeq();
        LedgerProperties nowhere = new LedgerProperties(true, "-", "-", Duration.ofHours(23),
                List.of("none-" + UUID.randomUUID().toString().substring(0, 8)));

        new OsvSnapshotter(new OsvProperties(false, osv.base(), 1000, 10, 20000, 1_000_000), ledgerProperties,
                production, recorder, clock).snapshot();
        new OsvSnapshotter(properties(1000, 10, 20000), nowhere, production, recorder, clock).snapshot();

        assertThat(osv.queries()).isEmpty();
        assertThat(headSeq()).isEqualTo(headBefore);
    }

    /**
     * The builder derives one {@code osv} observation per affected package of each fetched record, and none from the
     * query answers: here GHSA-jfh8's three entries for log4j-core, one of which includes 2.14.1.
     */
    @Test
    void theBuilderDerivesObservationsFromTheRecordsOnly() {
        String at = modified();
        osv.answer(LOG4J_CORE, vulns(JFH8, at));
        osv.record(JFH8, LoopbackOsv.resource("/ledger/osv/GHSA-jfh8-c2jp-5v3q.json"));
        snapshotter(1000, 10, 20000).snapshot();
        EvidenceEntry entry = evidence.head(systemChain).orElseThrow();

        builder.buildPending();

        String queryKey = manifest(entry).items().getFirst().key();
        assertThat(input("system:" + entry.seq() + ":" + queryKey)).isEqualTo(Map.of("status", "ok",
                "observations", 0));
        assertThat(input("system:" + entry.seq() + ":" + JFH8 + "@" + at)).isEqualTo(Map.of("status", "ok",
                "observations", 5));
        List<StoredObservation> log4j = ledger.byPackage("maven:org.apache.logging.log4j:log4j-core").stream()
                .filter(stored -> stored.observation().source().equals("osv"))
                .filter(stored -> stored.observation().recordId().equals(JFH8))
                .toList();
        assertThat(log4j).hasSizeGreaterThanOrEqualTo(3);
        assertThat(log4j).allSatisfy(stored -> {
            assertThat(stored.observation().grade()).isEqualTo("observed");
            assertThat(stored.observation().aliases()).containsExactly("CVE-2021-44228", JFH8);
            assertThat(stored.observation().exploited()).isFalse();
        });
        assertThat(log4j).filteredOn(stored -> AffectedMatcher.affects(stored.observation().affected(), "2.14.1",
                stored.observation().packageKey())).isNotEmpty();
    }

    /** Log lines hold counts and fixed words: no package URL, ID, URL, token or body. */
    @Test
    void logLinesHoldCountsOnly(CapturedOutput output) {
        String id = ghsa();
        String at = modified();
        osv.answer(LOG4J_CORE, "{\"vulns\":[{\"id\":\"" + id + "\",\"modified\":\"" + at + "\"}],"
                + "\"next_page_token\":\"" + SECRET + "\"}");
        osv.record(id, Reply.of(500, SECRET));

        snapshotter(1000, 1, 20000).snapshot();

        assertThat(output).contains("ledger: osv asked about")
                .doesNotContain(SECRET, id, at, LOG4J_CORE, LODASH, osv.base().toString());
        assertThat(sleeper.sleeps()).containsExactly(OsvSnapshotter.RETRY_DELAY, OsvSnapshotter.RETRY_DELAY);
    }

    /** The real answer of 16 Nov 2026 for log4j-core 2.14.1, lodash 4.17.20 and left-pad 1.3.0. */
    @Test
    void aRealAnswerReadsAsOneResultPerQuery() {
        List<OsvSnapshotter.Result> results = OsvSnapshotter
                .readAnswer(LoopbackOsv.resource("/ledger/osv/querybatch-answer.json")).orElseThrow();

        assertThat(results).extracting(result -> result.vulnerabilities().size()).containsExactly(8, 4, 0);
        assertThat(results.getFirst().vulnerabilities()).contains(
                new OsvSnapshotter.Vulnerability(JFH8, "2025-10-22T19:37:02.616807Z"));
        assertThat(results).allSatisfy(result -> {
            assertThat(result.skipped()).isZero();
            assertThat(result.nextPageToken()).isNull();
        });
    }

    @Test
    void anEmptyPageTokenMeansNoNextPage() {
        List<OsvSnapshotter.Result> results = OsvSnapshotter.readAnswer(
                "{\"results\":[{\"next_page_token\":\"\"},{\"vulns\":null,\"next_page_token\":null}]}"
                        .getBytes(StandardCharsets.UTF_8)).orElseThrow();

        assertThat(results).extracting(OsvSnapshotter.Result::nextPageToken).containsExactly(null, null);
        assertThat(results).extracting(OsvSnapshotter.Result::skipped).containsExactly(0, 0);
    }

    /** The key of the run's query item {@code number} when the run starts now. */
    private String queryKey(int number) {
        return "query@" + RUN_START.format(clock.instant()) + "/" + String.format(Locale.ROOT, "%04d", number);
    }

    /** A CycloneDX 1.6 SBOM with one library per package URL. */
    private static byte[] sbom(String... purls) {
        StringBuilder components = new StringBuilder();
        for (int i = 0; i < purls.length; i++) {
            components.append(i == 0 ? "" : ",").append("{\"type\":\"library\",\"bom-ref\":\"c").append(i)
                    .append("\",\"name\":\"c").append(i).append("\",\"version\":\"1\",\"purl\":\"")
                    .append(purls[i]).append("\"}");
        }
        return ("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"version\":1,\"components\":["
                + components + "]}").getBytes(StandardCharsets.UTF_8);
    }

    private OsvSnapshotter snapshotter(int batchSize, int maxPages, int maxRecords) {
        return new OsvSnapshotter(properties(batchSize, maxPages, maxRecords), ledgerProperties, production,
                recorder, clock);
    }

    private OsvProperties properties(int batchSize, int maxPages, int maxRecords) {
        return new OsvProperties(true, osv.base(), batchSize, maxPages, maxRecords, 1_000_000);
    }

    private Manifest manifest(EvidenceEntry entry) {
        ArtefactRef ref = entry.artefacts().getFirst();
        assertThat(ref.name()).isEqualTo("manifest");
        return Manifest.parse(store.get(ref.sha256()).orElseThrow());
    }

    /** The system seq of each stored item's {@code ledger_fetches} row. */
    private List<Long> fetchSeqs(Manifest manifest) {
        return manifest.items().stream()
                .filter(item -> item.sha256() != null)
                .map(item -> jdbc.sql("SELECT system_seq FROM ledger_fetches WHERE source = 'osv' AND item_key = ?")
                        .param(item.key()).query(Long.class).single())
                .toList();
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
