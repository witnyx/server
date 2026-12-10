package com.witnyx.cloud.ledger.history;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ledger.LedgerBuilder;
import com.witnyx.cloud.ledger.LedgerSnapshotter;
import com.witnyx.cloud.ledger.LedgerStore;
import com.witnyx.cloud.ledger.Manifest;
import com.witnyx.cloud.ledger.StoredObservation;
import com.witnyx.cloud.ledger.history.GithubProperties.GhsaHistory;
import com.witnyx.cloud.ledger.history.GithubProperties.KevHistory;
import com.witnyx.cloud.ledger.history.LoopbackGithub.Commit;
import com.witnyx.cloud.ledger.history.LoopbackGithub.Reply;
import com.witnyx.cloud.ledger.history.LoopbackGithub.Request;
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
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static com.witnyx.cloud.ledger.history.KevHistoryParserTest.catalog;
import static com.witnyx.cloud.ledger.history.LoopbackGithub.cve;
import static com.witnyx.cloud.ledger.history.LoopbackGithub.sha;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The KEV history import against a loopback GitHub, into the real evidence log, artefact store and ledger tables.
 * Every test runs on a day of its own (list keys hold the run's start) and gives its commits random IDs, its first
 * commit included, so no other run has fetched them.
 */
@ExtendWith(OutputCaptureExtension.class)
class KevHistoryImporterTest extends DatabaseTest {

    private static final Instant FIRST_DAY = Instant.parse("2027-02-01T02:40:00Z");
    private static final AtomicLong DAYS = new AtomicLong();
    private static final String REPOSITORY = "cisagov/kev-data";
    private static final String PATH = "known_exploited_vulnerabilities.json";
    private static final Instant SINCE = Instant.parse("2025-01-01T00:00:00Z");
    private static final Instant HISTORY_START = Instant.parse("2025-01-27T22:38:50Z");
    private static final String TOKEN = "ghp_SECRETTOKEN0123456789";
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
    LedgerBuilder builder;

    @Autowired
    LedgerStore ledger;

    @Autowired
    List<LedgerSnapshotter> snapshotters;

    private final RecordingSleeper sleeper = new RecordingSleeper();
    private LoopbackGithub github;
    private com.witnyx.cloud.ledger.BatchRecorder recorder;
    private long systemChain;
    private String firstCommit;

    @BeforeEach
    void setUp() throws IOException {
        clock.set(FIRST_DAY.plus(Duration.ofDays(DAYS.getAndIncrement())));
        systemChain = evidence.systemChainId();
        github = new LoopbackGithub();
        recorder = LoopbackGithub.recorder(store, evidence, jdbc, transactions, sleeper, clock);
        firstCommit = sha();
    }

    @AfterEach
    void tearDown() {
        github.close();
    }

    @Test
    void itIsTheLastLedgerSnapshotterAndABean() {
        KevHistoryImporter importer = importer("", 1000);

        assertThat(importer.name()).isEqualTo("kev-history");
        assertThat(importer.order()).isEqualTo(50);
        assertThat(snapshotters).hasAtLeastOneElementOfType(KevHistoryImporter.class);
    }

    /**
     * 103 commits: two pages (100, then 3) are listed before any file is asked for; then every version is fetched,
     * oldest first. Two entries: the list run on the API base, then the version run on the raw base.
     */
    @Test
    void theWholeHistoryIsListedPageByPageThenEveryVersionIsFetchedOldestFirst() {
        List<Commit> history = history(103);
        long headBefore = headSeq();

        importer("", 1000).snapshot();

        List<Request> requests = github.requests();
        assertThat(requests).hasSize(2 + 103);
        assertThat(requests.subList(0, 2)).extracting(Request::host).containsOnly("api");
        assertThat(requests.get(0).path()).isEqualTo("/repos/cisagov/kev-data/commits");
        assertThat(requests.get(0).query()).isEqualTo(
                "path=known_exploited_vulnerabilities.json&since=2025-01-01T00%3A00%3A00Z&per_page=100&page=1");
        assertThat(requests.get(1).query()).endsWith("&page=2");
        assertThat(github.rawCommits()).containsExactlyElementsOf(oldestFirst(history));
        assertThat(github.rawCommits().getFirst()).isEqualTo(firstCommit);

        List<EvidenceEntry> entries = evidence.entries(systemChain, headBefore + 1, 10);
        assertThat(entries).hasSize(2);
        EvidenceEntry lists = entries.get(0);
        EvidenceEntry versions = entries.get(1);
        assertThat(lists.type()).isEqualTo(EvidenceType.SOURCE_SNAPSHOT);
        assertThat(lists.subject()).containsEntry("source", "kev-history")
                .containsEntry("url", github.apiBase().toString()).containsEntry("items", 2L)
                .containsEntry("validation", "ok");
        assertThat(versions.subject()).containsEntry("source", "kev-history")
                .containsEntry("url", github.rawBase().toString()).containsEntry("items", 103L)
                .containsEntry("validation", "ok");
        assertThat(manifest(lists).items()).extracting(Manifest.Item::key)
                .containsExactly(listKey(1), listKey(2));
        Manifest versionManifest = manifest(versions);
        assertThat(versionManifest.items()).extracting(Manifest.Item::key)
                .containsExactlyElementsOf(oldestFirst(history));
        assertThat(versionManifest.items().getFirst().at()).isEqualTo(HISTORY_START.toString());
        assertThat(versionManifest.items().getFirst().url()).isEqualTo(
                github.rawBase() + "/cisagov/kev-data/" + firstCommit + "/known_exploited_vulnerabilities.json");
        // historyStart is written as evidence times are: UTC with milliseconds.
        assertThat(versionManifest.context()).containsExactlyInAnyOrderEntriesOf(Map.of("repository", REPOSITORY,
                "path", PATH, "historyStart", "2025-01-27T22:38:50.000Z", "firstCommit", firstCommit));
        assertThat(manifest(lists).context()).isEqualTo(versionManifest.context());
        assertThat(recorder.fetched("kev-history", firstCommit)).isTrue();
    }

    /** Exactly 100 commits: the second page is empty, which ends the listing. */
    @Test
    void aFullPageIsFollowedByTheNextEvenWhenItIsEmpty() {
        history(100);

        importer("", 1000).snapshot();

        assertThat(github.requests("api")).hasSize(2);
        assertThat(github.requests("raw")).hasSize(100);
    }

    /** The real last page of 16 Nov 2026, served as a one-page history: its oldest commit is the first version. */
    @Test
    void theRealLastPageEndsWithTheRepositorysFirstVersion() {
        List<Commit> real = new ArrayList<>();
        for (GithubCommits.Commit commit : GithubCommits.readPage(LoopbackGithub.resource(
                "/ledger/history/commits-kev-data-page4.json")).orElseThrow()) {
            real.add(new Commit(commit.sha(), commit.date()));
        }
        github.history(PATH, real);
        for (Commit commit : real) {
            github.file(REPOSITORY, commit.sha(), PATH, catalog(cve(), "2025-01-01"));
        }
        firstCommit = "2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f";

        importer("", 1000).snapshot();

        assertThat(github.requests("api")).hasSize(1);
        assertThat(github.rawCommits()).hasSize(44).startsWith(firstCommit)
                .endsWith("bd36e533a4176137da15192917bb7de7b3d51ef9");
        Manifest versions = manifest(evidence.head(systemChain).orElseThrow());
        assertThat(versions.items().getFirst().at()).isEqualTo("2025-01-27T22:38:50Z");
    }

    /** A later run lists again, but fetches only the versions it does not hold. */
    @Test
    void aLaterRunFetchesOnlyNewVersions() {
        List<Commit> history = history(3);
        importer("", 1000).snapshot();
        Commit newest = new Commit(sha(), "2026-01-01T00:00:00Z");
        List<Commit> grown = new ArrayList<>(history);
        grown.addFirst(newest);
        github.history(PATH, grown);
        github.file(REPOSITORY, newest.sha(), PATH, catalog(cve(), "2026-01-01"));
        clock.advance(Duration.ofDays(1));
        long headBefore = headSeq();

        importer("", 1000).snapshot();

        assertThat(github.requests("api")).hasSize(2);
        assertThat(github.rawCommits()).hasSize(4).endsWith(newest.sha());
        assertThat(manifest(evidence.head(systemChain).orElseThrow()).items()).extracting(Manifest.Item::key)
                .containsExactly(newest.sha());
        assertThat(headSeq()).isEqualTo(headBefore + 2);

        clock.advance(Duration.ofDays(1));
        importer("", 1000).snapshot();

        assertThat(github.requests("raw")).hasSize(4);
        assertThat(headSeq()).as("only the list run is recorded").isEqualTo(headBefore + 3);
    }

    /**
     * A version that fails stops the later ones, so no newer version is stored before it. The next run fetches it,
     * then the rest, in order.
     */
    @Test
    void aFailedVersionStopsTheLaterOnesUntilANextRunFetchesIt() {
        List<Commit> history = history(4);
        List<String> order = oldestFirst(history);
        github.file(REPOSITORY, order.get(1), PATH, Reply.of(500, "unavailable"));

        importer("", 1000).snapshot();

        assertThat(github.rawCommits()).containsExactly(order.get(0), order.get(1), order.get(1), order.get(1));
        assertThat(sleeper.sleeps()).containsExactly(Duration.ofSeconds(10), Duration.ofSeconds(10));
        EvidenceEntry versions = evidence.head(systemChain).orElseThrow();
        assertThat(versions.subject()).containsEntry("stored", 1L).containsEntry("failed", 1L)
                .containsEntry("validation", "partial");
        assertThat(manifest(versions).items().getLast().httpStatus()).isEqualTo(500);

        github.file(REPOSITORY, order.get(1), PATH, catalog(cve(), "2025-02-01"));
        clock.advance(Duration.ofDays(1));
        importer("", 1000).snapshot();

        assertThat(github.rawCommits().subList(4, 7)).containsExactly(order.get(1), order.get(2), order.get(3));
    }

    /**
     * A version answered 404 (the file is not at that commit) is skipped: a failed item of the run, and the next
     * versions are still fetched. It is not held, so the next run asks for it again, and only for it.
     */
    @Test
    void aVersionNotFoundIsSkippedAndTheNextOnesAreFetched(CapturedOutput output) {
        List<String> order = oldestFirst(history(4));
        github.file(REPOSITORY, order.get(1), PATH, Reply.of(404, "404: Not Found"));

        importer("", 1000).snapshot();

        assertThat(github.rawCommits()).containsExactlyElementsOf(order);
        EvidenceEntry versions = evidence.head(systemChain).orElseThrow();
        assertThat(versions.subject()).containsEntry("stored", 3L).containsEntry("failed", 1L);
        assertThat(manifest(versions).items().get(1).httpStatus()).isEqualTo(404);
        assertThat(recorder.fetched("kev-history", order.get(1))).isFalse();
        assertThat(output).contains("3 versions fetched, 1 not found, 0 already held");

        clock.advance(Duration.ofDays(1));
        importer("", 1000).snapshot();

        assertThat(github.rawCommits().subList(4, github.rawCommits().size())).containsExactly(order.get(1));
    }

    /** GitHub's rate limit on the list: the list run is recorded with the refusal, and no version is fetched. */
    @ParameterizedTest
    @ValueSource(ints = {403, 429})
    void aRateLimitOnTheListFetchesNoVersion(int status, CapturedOutput output) {
        history(150);
        github.page(PATH, 2, Reply.of(status, "{\"message\":\"API rate limit exceeded\"}"));
        long headBefore = headSeq();

        importer("", 1000).snapshot();

        assertThat(github.requests("api")).hasSize(2);
        assertThat(github.requests("raw")).isEmpty();
        assertThat(headSeq()).isEqualTo(headBefore + 1);
        Manifest lists = manifest(evidence.head(systemChain).orElseThrow());
        assertThat(lists.items()).extracting(Manifest.Item::httpStatus).containsExactly(200, status);
        assertThat(output).contains("ledger: kev-history listing ended after 2 requests (rate limited); "
                + "no version fetched");
    }

    /** With max-requests 1, two pages cannot be listed: nothing is fetched until a run can list them all. */
    @Test
    void aListingCutShortByMaxRequestsFetchesNoVersion(CapturedOutput output) {
        history(150);

        importer("", 1).snapshot();

        assertThat(github.requests("api")).hasSize(1);
        assertThat(github.requests("raw")).isEmpty();
        assertThat(output).contains("(max-requests reached); no version fetched");
    }

    /** A page that fails (once: API requests are not tried again) or does not read leaves the listing incomplete. */
    @ParameterizedTest
    @ValueSource(strings = {"500", "not json", "{\"message\":\"Not Found\"}", "[{\"sha\":\"HEAD\"}]"})
    void aPageThatFailsOrDoesNotReadFetchesNoVersion(String answer, CapturedOutput output) {
        history(3);
        github.page(PATH, 1, answer.equals("500") ? Reply.of(500, "{}") : Reply.of(200, answer));

        importer("", 1000).snapshot();

        assertThat(github.requests("api")).hasSize(1);
        assertThat(github.requests("raw")).isEmpty();
        assertThat(output).contains("(a page failed); no version fetched");
    }

    /**
     * The oldest commit listed must be first-commit: otherwise the history start and the dates do not hold. That
     * stops the KEV history until the owner looks, so it is one ERROR line naming the keys to check.
     */
    @Test
    void aHistoryWhoseOldestCommitIsNotFirstCommitFetchesNoVersion(CapturedOutput output) {
        history(3);
        firstCommit = sha();

        importer("", 1000).snapshot();

        assertThat(github.requests("raw")).isEmpty();
        String refusal = "ledger: kev-history: the oldest commit listed is not "
                + "witnyx.ledger.github.kev-history.first-commit, so no version is fetched; check first-commit "
                + "and history-start against the repository's first version, and since";
        assertThat(output.getAll().lines().filter(line -> line.contains(refusal)).toList())
                .singleElement().satisfies(line -> assertThat(line).contains(" ERROR "));
    }

    /**
     * The token goes to the API as a bearer token, never to the raw host; it is in no manifest, no subject and no
     * log line. Every API request names GitHub's media type and API version.
     */
    @Test
    void theTokenIsSentToTheApiOnlyAndIsNeverRecordedOrLogged(CapturedOutput output) {
        history(2);
        long headBefore = headSeq();

        importer(TOKEN, 1000).snapshot();

        assertThat(github.requests("api")).allSatisfy(request -> {
            assertThat(request.authorization()).isEqualTo("Bearer " + TOKEN);
            assertThat(request.accept()).isEqualTo("application/vnd.github+json");
            assertThat(request.apiVersion()).isEqualTo("2022-11-28");
        });
        assertThat(github.requests("raw")).hasSize(2).allSatisfy(request -> {
            assertThat(request.authorization()).isNull();
            assertThat(request.apiVersion()).isNull();
        });
        List<EvidenceEntry> entries = evidence.entries(systemChain, headBefore + 1, 10);
        assertThat(entries).hasSize(2).allSatisfy(entry -> {
            assertThat(entry.subject().toString()).doesNotContain(TOKEN);
            String manifest = new String(store.get(entry.artefacts().getFirst().sha256()).orElseThrow(),
                    StandardCharsets.UTF_8);
            assertThat(manifest).doesNotContain(TOKEN).doesNotContain("SECRET");
        });
        assertThat(output).doesNotContain("SECRET");
    }

    @Test
    void withoutATokenNoAuthorizationIsSent() {
        history(2);

        importer("", 1000).snapshot();

        assertThat(github.requests()).isNotEmpty().allSatisfy(request ->
                assertThat(request.authorization()).isNull());
    }

    @Test
    void theIntervalIsWaitedBetweenRequestsToEachHost() {
        history(102);

        new KevHistoryImporter(properties("", 1000, Duration.ofSeconds(1), true), recorder, clock).snapshot();

        assertThat(sleeper.sleeps()).hasSize(1 + 101).containsOnly(Duration.ofSeconds(1));
    }

    @Test
    void nothingIsAskedOrRecordedWhenDisabled() {
        history(2);
        long headBefore = headSeq();

        new KevHistoryImporter(properties("", 1000, Duration.ZERO, false), recorder, clock).snapshot();

        assertThat(github.requests()).isEmpty();
        assertThat(headSeq()).isEqualTo(headBefore);
    }

    /** Log lines hold counts and fixed words: no commit, URL or token. */
    @Test
    void logLinesHoldCountsOnly(CapturedOutput output) {
        List<Commit> history = history(2);

        importer(TOKEN, 1000).snapshot();

        assertThat(output).contains("ledger: kev-history listed 2 commits in 1 requests; 2 versions fetched, "
                + "0 not found, 0 already held").doesNotContain(history.get(0).sha(), history.get(1).sha(), TOKEN,
                github.apiBase().toString(), github.rawBase().toString());
    }

    /**
     * The builder dates each CVE by the first version that lists it, or, for the CVEs of the first version, by
     * {@code dateAdded} when that is before the history start. A CVE first listed later gets that version's date even
     * with an earlier {@code dateAdded}. Later versions add nothing for a CVE already listed.
     */
    @Test
    void theBuilderDatesEachCveByItsFirstVersionOrItsDateAdded() {
        builder.buildPending();
        String old = cve();
        String added = cve();
        String backdated = cve();
        List<Commit> history = history(3);
        List<String> order = oldestFirst(history);
        github.file(REPOSITORY, order.get(0), PATH, catalog(old, "2022-03-28"));
        github.file(REPOSITORY, order.get(1), PATH, catalog(old, "2022-03-28", added, "2025-01-28"));
        github.file(REPOSITORY, order.get(2), PATH, catalog(old, "2022-03-28", added, "2025-01-28",
                backdated, "2023-05-01"));
        importer("", 1000).snapshot();
        EvidenceEntry versions = evidence.head(systemChain).orElseThrow();

        builder.buildPending();

        List<StoredObservation> rows = ledger.byIdentifiers(List.of(old, added, backdated));
        assertThat(rows).hasSize(3).allSatisfy(row -> {
            assertThat(row.observation().source()).isEqualTo("cisa-kev");
            assertThat(row.observation().grade()).isEqualTo("reconstructed");
            assertThat(row.observation().exploited()).isTrue();
            assertThat(row.systemSeq()).isEqualTo(versions.seq());
        });
        assertThat(rows.get(0).observation().recordId()).isEqualTo(old);
        assertThat(rows.get(0).observation().asOf()).isEqualTo(Instant.parse("2022-03-28T00:00:00Z"));
        assertThat(rows.get(0).observation().historyRef()).isEqualTo("cisa-kev:dateAdded@" + firstCommit);
        assertThat(rows.get(1).observation().recordId()).isEqualTo(added);
        assertThat(rows.get(1).observation().asOf()).isEqualTo(Instant.parse(history.get(1).date()));
        assertThat(rows.get(1).observation().historyRef()).isEqualTo("cisagov/kev-data@" + order.get(1));
        assertThat(rows.get(2).observation().recordId()).isEqualTo(backdated);
        assertThat(rows.get(2).observation().asOf()).isEqualTo(Instant.parse(history.get(0).date()));
        assertThat(rows.get(2).observation().historyRef()).isEqualTo("cisagov/kev-data@" + order.get(2));
        assertThat(input("system:" + (versions.seq() - 1) + ":" + listKey(1))).isEqualTo(
                Map.of("status", "ok", "observations", 0));
        assertThat(input("system:" + versions.seq() + ":" + order.get(2))).isEqualTo(
                Map.of("status", "ok", "observations", 3));
    }

    /**
     * {@code count} commits, newest first, one day apart from the history start; the oldest is this test's
     * first commit. Each version lists a CVE of its own.
     */
    private List<Commit> history(int count) {
        List<Commit> history = LoopbackGithub.commits(count, firstCommit, HISTORY_START);
        github.history(PATH, history);
        for (Commit commit : history) {
            github.file(REPOSITORY, commit.sha(), PATH, catalog(cve(), "2025-02-01"));
        }
        return history;
    }

    private static List<String> oldestFirst(List<Commit> newestFirst) {
        List<String> shas = new ArrayList<>(newestFirst.stream().map(Commit::sha).toList());
        java.util.Collections.reverse(shas);
        return shas;
    }

    private KevHistoryImporter importer(String token, int maxRequests) {
        return new KevHistoryImporter(properties(token, maxRequests, Duration.ZERO, true), recorder, clock);
    }

    private GithubProperties properties(String token, int maxRequests, Duration interval, boolean enabled) {
        return new GithubProperties(github.apiBase(), github.rawBase(), token, interval, maxRequests,
                new KevHistory(enabled, REPOSITORY, PATH, SINCE, HISTORY_START, firstCommit, 1_000_000),
                new GhsaHistory(true, "github/advisory-database", 200, 1_000_000));
    }

    private String listKey(int page) {
        return "commits@" + RUN_START.format(clock.instant()) + "/" + page;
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
