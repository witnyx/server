package com.witnyx.cloud.ledger.history;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.ledger.AffectedMatcher;
import com.witnyx.cloud.ledger.BatchRecorder;
import com.witnyx.cloud.ledger.LedgerBuilder;
import com.witnyx.cloud.ledger.LedgerSnapshotter;
import com.witnyx.cloud.ledger.LedgerStore;
import com.witnyx.cloud.ledger.Manifest;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.ledger.StoredObservation;
import com.witnyx.cloud.ledger.history.GithubProperties.GhsaHistory;
import com.witnyx.cloud.ledger.history.GithubProperties.KevHistory;
import com.witnyx.cloud.ledger.history.LoopbackGithub.Commit;
import com.witnyx.cloud.ledger.history.LoopbackGithub.Reply;
import com.witnyx.cloud.ledger.history.LoopbackGithub.Request;
import com.witnyx.cloud.ledger.osv.OsvTargets;
import com.witnyx.cloud.ledger.osv.OsvTargets.GhsaTarget;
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
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static com.witnyx.cloud.ledger.history.LoopbackGithub.ghsa;
import static com.witnyx.cloud.ledger.history.LoopbackGithub.sha;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The GitHub advisory history import against a loopback GitHub, into the real evidence log, artefact store and
 * ledger tables. The targets come from a mocked {@link OsvTargets}; each test follows advisories of its own (random
 * GHSA IDs and {@code modified} values), so no other run has listed or fetched them.
 */
@ExtendWith(OutputCaptureExtension.class)
class GhsaHistoryImporterTest extends DatabaseTest {

    private static final String REPOSITORY = "github/advisory-database";
    private static final Instant FIRST_COMMIT = Instant.parse("2022-02-15T07:07:48Z");
    private static final String TOKEN = "ghp_SECRETTOKEN0123456789";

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
    private final OsvTargets targets = mock(OsvTargets.class);
    private LoopbackGithub github;
    private BatchRecorder recorder;
    private long systemChain;

    @BeforeEach
    void setUp() throws IOException {
        systemChain = evidence.systemChainId();
        github = new LoopbackGithub();
        recorder = LoopbackGithub.recorder(store, evidence, jdbc, transactions, sleeper, clock);
    }

    @AfterEach
    void tearDown() {
        github.close();
    }

    @Test
    void itRunsBeforeTheKevHistoryAndIsABean() {
        GhsaHistoryImporter importer = importer("", 1000, 200);

        assertThat(importer.name()).isEqualTo("ghsa-history");
        assertThat(importer.order()).isEqualTo(40);
        assertThat(snapshotters).hasAtLeastOneElementOfType(GhsaHistoryImporter.class);
    }

    /**
     * Each advisory's file is listed, then its versions are fetched oldest first, before the next advisory. Two
     * entries: the list run on the API base, then the version run on the raw base.
     */
    @Test
    void eachAdvisoryIsListedThenItsVersionsAreFetchedOldestFirst() {
        GhsaTarget a = target();
        GhsaTarget b = target();
        List<Commit> aHistory = history(a, 3);
        List<Commit> bHistory = history(b, 2);
        targets(a, b);
        long headBefore = headSeq();

        importer("", 1000, 200).snapshot();

        List<Request> requests = github.requests();
        assertThat(requests).extracting(Request::host)
                .containsExactly("api", "raw", "raw", "raw", "api", "raw", "raw");
        assertThat(requests.getFirst().path()).isEqualTo("/repos/github/advisory-database/commits");
        assertThat(requests.getFirst().query()).isEqualTo("path=" + a.advisoryPath().replace("/", "%2F")
                + "&per_page=100&page=1");
        List<String> expected = new ArrayList<>(oldestFirst(aHistory));
        expected.addAll(oldestFirst(bHistory));
        assertThat(github.rawCommits()).containsExactlyElementsOf(expected);

        List<EvidenceEntry> entries = evidence.entries(systemChain, headBefore + 1, 10);
        assertThat(entries).hasSize(2);
        assertThat(entries.get(0).subject()).containsEntry("source", "ghsa-history")
                .containsEntry("url", github.apiBase().toString()).containsEntry("items", 2L);
        assertThat(entries.get(1).subject()).containsEntry("source", "ghsa-history")
                .containsEntry("url", github.rawBase().toString()).containsEntry("items", 5L);
        assertThat(manifest(entries.get(0)).items()).extracting(Manifest.Item::key).containsExactly(
                "commits:" + a.ghsaId() + "@" + a.modified() + "/1",
                "commits:" + b.ghsaId() + "@" + b.modified() + "/1");
        Manifest versions = manifest(entries.get(1));
        assertThat(versions.context()).isEqualTo(Map.of("repository", REPOSITORY));
        Manifest.Item first = versions.items().getFirst();
        assertThat(first.key()).isEqualTo(oldestFirst(aHistory).getFirst() + ":" + a.advisoryPath());
        assertThat(first.at()).isEqualTo(FIRST_COMMIT.toString());
        assertThat(first.url()).isEqualTo(github.rawBase() + "/" + REPOSITORY + "/"
                + oldestFirst(aHistory).getFirst() + "/" + a.advisoryPath());
    }

    /** Exactly 100 commits: the second page is empty, which ends the listing. */
    @Test
    void aFullPageIsFollowedByTheNextEvenWhenItIsEmpty() {
        GhsaTarget a = target();
        history(a, 100);
        targets(a);

        importer("", 1000, 200).snapshot();

        assertThat(github.requests("api")).hasSize(2);
        assertThat(github.requests("api").get(1).query()).endsWith("&page=2");
        assertThat(github.requests("raw")).hasSize(100);
    }

    /** An advisory listed for its {@code modified} with every version stored is done: no request, no entry. */
    @Test
    void aDoneAdvisoryIsSkippedWithoutAnyRequest() {
        GhsaTarget a = target();
        history(a, 2);
        targets(a);
        importer("", 1000, 200).snapshot();
        long headBefore = headSeq();

        importer("", 1000, 200).snapshot();

        assertThat(github.requests()).hasSize(1 + 2);
        assertThat(headSeq()).isEqualTo(headBefore);
    }

    /**
     * A version that fails (here a 500, tried three times) stops that advisory's later versions. The next run reads
     * the stored listing back, with no API request, and fetches the missing version, then the rest.
     */
    @Test
    void aStoredListingIsReadBackToFetchWhatAFailedVersionHeldUp() {
        GhsaTarget a = target();
        List<String> order = oldestFirst(history(a, 3));
        github.file(REPOSITORY, order.get(1), a.advisoryPath(), Reply.of(500, "unavailable"));
        targets(a);

        importer("", 1000, 200).snapshot();

        assertThat(github.rawCommits()).containsExactly(order.get(0), order.get(1), order.get(1), order.get(1));

        github.file(REPOSITORY, order.get(1), a.advisoryPath(), advisory(a.ghsaId(), "pkg-" + UUID.randomUUID(),
                "0", "1.0.0"));
        importer("", 1000, 200).snapshot();

        assertThat(github.requests("api")).hasSize(1);
        assertThat(github.rawCommits().subList(4, github.rawCommits().size()))
                .containsExactly(order.get(1), order.get(2));
    }

    /**
     * A version answered 404 (the file is not at that commit) is skipped, and the next versions are still fetched.
     * It is not held, so the advisory is not done: the next run reads the stored listing back and asks for it alone.
     */
    @Test
    void aVersionNotFoundIsSkippedAndTheNextOnesAreFetched() {
        GhsaTarget a = target();
        List<String> order = oldestFirst(history(a, 3));
        github.file(REPOSITORY, order.get(1), a.advisoryPath(), Reply.of(404, "404: Not Found"));
        targets(a);

        importer("", 1000, 200).snapshot();

        assertThat(github.rawCommits()).containsExactlyElementsOf(order);
        Manifest versions = manifest(evidence.head(systemChain).orElseThrow());
        assertThat(versions.items()).extracting(Manifest.Item::httpStatus).containsExactly(200, 404, 200);

        importer("", 1000, 200).snapshot();

        assertThat(github.requests("api")).hasSize(1);
        assertThat(github.rawCommits().subList(3, github.rawCommits().size())).containsExactly(order.get(1));
    }

    /** A new {@code modified} is listed again, and only the commit it brought is fetched. */
    @Test
    void aNewModifiedIsListedAgainButOnlyNewVersionsAreFetched() {
        GhsaTarget a = target();
        List<Commit> history = history(a, 2);
        targets(a);
        importer("", 1000, 200).snapshot();
        GhsaTarget changed = new GhsaTarget(a.ghsaId(), modified(), a.advisoryPath());
        Commit newest = new Commit(sha(), "2026-11-15T19:37:02Z");
        List<Commit> grown = new ArrayList<>(history);
        grown.addFirst(newest);
        github.history(a.advisoryPath(), grown);
        github.file(REPOSITORY, newest.sha(), a.advisoryPath(), advisory(a.ghsaId(), "pkg-" + UUID.randomUUID(),
                "0", "2.0.0"));
        targets(changed);

        importer("", 1000, 200).snapshot();

        assertThat(github.requests("api")).hasSize(2);
        assertThat(github.rawCommits()).hasSize(3).endsWith(newest.sha());
        assertThat(manifest(evidence.head(systemChain).orElseThrow()).items()).extracting(Manifest.Item::key)
                .containsExactly(newest.sha() + ":" + a.advisoryPath());
    }

    /** GitHub's rate limit ends the run: the next advisory is not asked about, and what was fetched is recorded. */
    @ParameterizedTest
    @ValueSource(ints = {403, 429})
    void aRateLimitEndsTheRunAndKeepsWhatWasFetched(int status, CapturedOutput output) {
        GhsaTarget a = target();
        GhsaTarget b = target();
        GhsaTarget c = target();
        history(a, 2);
        history(b, 2);
        history(c, 2);
        github.page(b.advisoryPath(), 1, Reply.of(status, "{\"message\":\"API rate limit exceeded\"}"));
        targets(a, b, c);
        long headBefore = headSeq();

        importer("", 1000, 200).snapshot();

        assertThat(github.requests()).extracting(Request::host).containsExactly("api", "raw", "raw", "api");
        List<EvidenceEntry> entries = evidence.entries(systemChain, headBefore + 1, 10);
        assertThat(entries).hasSize(2);
        assertThat(manifest(entries.get(0)).items()).extracting(Manifest.Item::httpStatus)
                .containsExactly(200, status);
        assertThat(manifest(entries.get(1)).items()).hasSize(2);
        assertThat(output).contains("ledger: ghsa-history stopped listing (rate limited); the next run resumes");
    }

    /** With max-requests 1, the second advisory waits for the next run. */
    @Test
    void maxRequestsEndsTheRun(CapturedOutput output) {
        GhsaTarget a = target();
        GhsaTarget b = target();
        history(a, 2);
        history(b, 2);
        targets(a, b);

        importer("", 1, 200).snapshot();

        assertThat(github.requests()).extracting(Request::host).containsExactly("api", "raw", "raw");
        assertThat(output).contains("ledger: ghsa-history stopped listing (max-requests reached)");
    }

    /** At most max-advisories advisories per run; done ones do not count, so the next run moves on. */
    @Test
    void atMostMaxAdvisoriesArePerRun(CapturedOutput output) {
        GhsaTarget a = target();
        GhsaTarget b = target();
        history(a, 1);
        history(b, 1);
        targets(a, b);

        importer("", 1000, 1).snapshot();

        assertThat(github.requests()).hasSize(2);
        assertThat(output).contains("ledger: ghsa-history reached max-advisories (1); the rest wait for the next run");

        importer("", 1000, 1).snapshot();

        assertThat(github.requests()).hasSize(4);
        assertThat(github.requests().get(2).query()).startsWith("path=" + b.advisoryPath().replace("/", "%2F"));
    }

    /**
     * After 5 failed versions in a row (each a 500, tried three times) the run stops following advisories: the rest
     * are neither listed nor fetched. Both entries are recorded and say how many advisories were not asked.
     */
    @Test
    void afterFiveFailedVersionsInARowTheRunStopsAndRecordsWhatWasNotAsked(CapturedOutput output) {
        List<GhsaTarget> all = new ArrayList<>();
        for (int i = 0; i < 7; i++) {
            GhsaTarget target = target();
            Commit only = history(target, 1).getFirst();
            github.file(REPOSITORY, only.sha(), target.advisoryPath(), Reply.of(500, "unavailable"));
            all.add(target);
        }
        targets(all.toArray(GhsaTarget[]::new));
        long headBefore = headSeq();

        importer("", 1000, 200).snapshot();

        assertThat(github.requests("api")).hasSize(5);
        assertThat(github.requests("raw")).hasSize(15);
        List<EvidenceEntry> entries = evidence.entries(systemChain, headBefore + 1, 10);
        assertThat(entries).hasSize(2);
        assertThat(entries.get(1).subject()).containsEntry("items", 5L).containsEntry("failed", 5L)
                .containsEntry("validation", "partial");
        assertThat(entries).allSatisfy(entry ->
                assertThat(manifest(entry).context()).containsEntry("advisories-not-asked", "2"));
        assertThat(output).contains("ledger: ghsa-history stopped after 5 failed items in a row; advisories not "
                + "followed in this run: 2");
    }

    /**
     * Versions answered 404 never stop the run: they are not held, so they are asked again every run, and they say
     * nothing about the source being down. Many in a row, across advisories, and the later advisories are followed.
     */
    @Test
    void manyVersionsNotFoundInARowNeverStopTheRun(CapturedOutput output) {
        List<GhsaTarget> all = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            GhsaTarget deleted = target();
            for (String commit : oldestFirst(history(deleted, 6))) {
                github.file(REPOSITORY, commit, deleted.advisoryPath(), Reply.of(404, "404: Not Found"));
            }
            all.add(deleted);
        }
        GhsaTarget later = target();
        history(later, 2);
        all.add(later);
        targets(all.toArray(GhsaTarget[]::new));

        importer("", 1000, 200).snapshot();

        assertThat(github.requests("api")).hasSize(4);
        assertThat(github.requests("raw")).hasSize(3 * 6 + 2);
        Manifest versions = manifest(evidence.head(systemChain).orElseThrow());
        assertThat(versions.items()).hasSize(3 * 6 + 2);
        assertThat(versions.items()).filteredOn(item -> item.httpStatus() == 200).hasSize(2);
        assertThat(versions.context()).doesNotContainKey("advisories-not-asked");
        assertThat(output).doesNotContain("ledger: ghsa-history stopped after");
    }

    /**
     * Failed versions between which some are 404 still stop the run at the fifth that is not 404: a 404 neither
     * resets the count nor advances it.
     */
    @Test
    void versionsNotFoundBetweenOtherFailuresNeitherResetNorAdvanceTheCount(CapturedOutput output) {
        List<GhsaTarget> all = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            GhsaTarget target = target();
            Commit only = history(target, 1).getFirst();
            int status = i % 2 == 0 ? 500 : 404;
            github.file(REPOSITORY, only.sha(), target.advisoryPath(), Reply.of(status, "unavailable"));
            all.add(target);
        }
        targets(all.toArray(GhsaTarget[]::new));
        long headBefore = headSeq();

        importer("", 1000, 200).snapshot();

        assertThat(github.requests("api")).hasSize(9);
        assertThat(github.requests("raw")).hasSize(5 * 3 + 4);
        List<EvidenceEntry> entries = evidence.entries(systemChain, headBefore + 1, 10);
        assertThat(entries).hasSize(2);
        assertThat(entries).allSatisfy(entry ->
                assertThat(manifest(entry).context()).containsEntry("advisories-not-asked", "1"));
        assertThat(output).contains("advisories not followed in this run: 1");
    }

    @Test
    void aStreakOfFailedVersionsBrokenByASuccessDoesNotStopTheRun(CapturedOutput output) {
        List<GhsaTarget> all = new ArrayList<>();
        for (int i = 0; i < 9; i++) {
            GhsaTarget target = target();
            Commit only = history(target, 1).getFirst();
            if (i != 4) {
                github.file(REPOSITORY, only.sha(), target.advisoryPath(), Reply.of(500, "unavailable"));
            }
            all.add(target);
        }
        targets(all.toArray(GhsaTarget[]::new));

        importer("", 1000, 200).snapshot();

        assertThat(github.requests("api")).hasSize(9);
        assertThat(github.requests("raw")).hasSize(8 * 3 + 1);
        Manifest versions = manifest(evidence.head(systemChain).orElseThrow());
        assertThat(versions.context()).doesNotContainKey("advisories-not-asked");
        assertThat(output).doesNotContain("ledger: ghsa-history stopped after");
    }

    /** A listing that fails gives that advisory no version; the run goes on with the next. */
    @ParameterizedTest
    @ValueSource(strings = {"500", "404", "not json"})
    void aListingThatFailsGivesThatAdvisoryNoVersion(String answer) {
        GhsaTarget a = target();
        GhsaTarget b = target();
        history(a, 2);
        List<Commit> bHistory = history(b, 2);
        github.page(a.advisoryPath(), 1, answer.equals("not json") ? Reply.of(200, answer)
                : Reply.of(Integer.parseInt(answer), "{}"));
        targets(a, b);

        importer("", 1000, 200).snapshot();

        assertThat(github.requests()).extracting(Request::host).containsExactly("api", "api", "raw", "raw");
        assertThat(github.rawCommits()).containsExactlyElementsOf(oldestFirst(bHistory));
    }

    /** The token goes to the API only, and appears in no manifest, subject or log line. */
    @Test
    void theTokenIsSentToTheApiOnlyAndIsNeverRecordedOrLogged(CapturedOutput output) {
        GhsaTarget a = target();
        history(a, 2);
        targets(a);
        long headBefore = headSeq();

        importer(TOKEN, 1000, 200).snapshot();

        assertThat(github.requests("api")).singleElement().satisfies(request -> {
            assertThat(request.authorization()).isEqualTo("Bearer " + TOKEN);
            assertThat(request.accept()).isEqualTo("application/vnd.github+json");
            assertThat(request.apiVersion()).isEqualTo("2022-11-28");
        });
        assertThat(github.requests("raw")).hasSize(2)
                .allSatisfy(request -> assertThat(request.authorization()).isNull());
        assertThat(evidence.entries(systemChain, headBefore + 1, 10)).hasSize(2).allSatisfy(entry -> {
            assertThat(entry.subject().toString()).doesNotContain("SECRET");
            assertThat(new String(store.get(entry.artefacts().getFirst().sha256()).orElseThrow(),
                    StandardCharsets.UTF_8)).doesNotContain("SECRET");
        });
        assertThat(output).doesNotContain("SECRET");
    }

    @Test
    void nothingIsAskedOrRecordedWhenDisabledOrWithoutTargets() {
        GhsaTarget a = target();
        history(a, 2);
        long headBefore = headSeq();
        targets();

        importer("", 1000, 200).snapshot();
        targets(a);
        new GhsaHistoryImporter(properties("", 1000, 200, false), targets, recorder, store).snapshot();

        assertThat(github.requests()).isEmpty();
        assertThat(headSeq()).isEqualTo(headBefore);
    }

    /** Log lines hold counts and fixed words: no advisory ID, commit, path, URL or token. */
    @Test
    void logLinesHoldCountsOnly(CapturedOutput output) {
        GhsaTarget a = target();
        List<Commit> history = history(a, 2);
        targets(a);

        importer(TOKEN, 1000, 200).snapshot();

        assertThat(output).contains("ledger: ghsa-history followed 1 advisories (0 from stored listings, 0 not "
                + "listed), 0 done before; 1 API requests; 2 versions fetched, 0 not found, 0 advisories stopped at "
                + "a failed version").doesNotContain(a.ghsaId(), a.modified(), history.get(0).sha(), TOKEN,
                github.apiBase().toString());
    }

    /**
     * The builder gives each range the date of the first version that stated it: the second version repeats the
     * first's range (only its summary changed) and adds nothing; the third narrows it.
     */
    @Test
    void theBuilderGivesEachRangeTheDateOfTheFirstVersionThatStatedIt() {
        builder.buildPending();
        GhsaTarget a = target();
        String name = "ghsa-history-test-" + UUID.randomUUID();
        List<Commit> history = history(a, 3);
        List<String> order = oldestFirst(history);
        github.file(REPOSITORY, order.get(0), a.advisoryPath(), advisory(a.ghsaId(), name, "0", "2.0.0"));
        github.file(REPOSITORY, order.get(1), a.advisoryPath(), advisoryWithSummary(a.ghsaId(), name, "0", "2.0.0"));
        github.file(REPOSITORY, order.get(2), a.advisoryPath(), advisory(a.ghsaId(), name, "1.5.0", "2.0.0"));
        targets(a);
        importer("", 1000, 200).snapshot();
        EvidenceEntry versions = evidence.head(systemChain).orElseThrow();

        builder.buildPending();

        List<StoredObservation> rows = ledger.byPackage("npm:" + name);
        assertThat(rows).hasSize(2).allSatisfy(row -> {
            assertThat(row.observation().source()).isEqualTo("ghsa");
            assertThat(row.observation().grade()).isEqualTo("reconstructed");
            assertThat(row.observation().recordId()).isEqualTo(a.ghsaId());
            assertThat(row.systemSeq()).isEqualTo(versions.seq());
        });
        assertThat(rows.get(0).observation().asOf()).isEqualTo(Instant.parse(history.get(2).date()));
        assertThat(rows.get(0).observation().historyRef())
                .isEqualTo(REPOSITORY + "@" + order.get(0) + ":" + a.advisoryPath());
        assertThat(rows.get(1).observation().asOf()).isEqualTo(Instant.parse(history.get(0).date()));
        assertThat(rows.get(1).observation().historyRef())
                .isEqualTo(REPOSITORY + "@" + order.get(2) + ":" + a.advisoryPath());
        Observation first = rows.get(0).observation();
        Observation second = rows.get(1).observation();
        assertThat(AffectedMatcher.affects(first.affected(), "1.0.0", first.packageKey())).isTrue();
        assertThat(AffectedMatcher.affects(second.affected(), "1.0.0", second.packageKey())).isFalse();
    }

    /** An advisory of this test's own: a random GHSA ID and {@code modified}, and its file path. */
    private static GhsaTarget target() {
        String id = ghsa();
        return new GhsaTarget(id, modified(), "advisories/github-reviewed/2099/01/" + id + "/" + id + ".json");
    }

    private static String modified() {
        int nanos = ThreadLocalRandom.current().nextInt(1_000_000_000);
        return "2026-11-15T19:37:02." + String.format(Locale.ROOT, "%09d", nanos) + "Z";
    }

    /** {@code count} commits of the target's file, newest first, the oldest at {@link #FIRST_COMMIT}. */
    private List<Commit> history(GhsaTarget target, int count) {
        List<Commit> history = LoopbackGithub.commits(count, null, FIRST_COMMIT);
        github.history(target.advisoryPath(), history);
        for (Commit commit : history) {
            github.file(REPOSITORY, commit.sha(), target.advisoryPath(),
                    advisory(target.ghsaId(), "pkg-" + UUID.randomUUID(), "0", "1.0.0"));
        }
        return history;
    }

    private void targets(GhsaTarget... listed) {
        when(targets.ghsaTargets()).thenReturn(List.of(listed));
    }

    /** A small advisory file: one npm package with one SEMVER range, and no alias. */
    private static byte[] advisory(String id, String packageName, String introduced, String fixed) {
        return ("{\"id\":\"" + id + "\",\"aliases\":[],\"affected\":[{\"package\":"
                + "{\"ecosystem\":\"npm\",\"name\":\"" + packageName + "\"},\"ranges\":[{\"type\":\"SEMVER\","
                + "\"events\":[{\"introduced\":\"" + introduced + "\"},{\"fixed\":\"" + fixed + "\"}]}]}]}")
                .getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] advisoryWithSummary(String id, String packageName, String introduced, String fixed) {
        String advisory = new String(advisory(id, packageName, introduced, fixed), StandardCharsets.UTF_8);
        return ("{\"summary\":\"reworded\"," + advisory.substring(1)).getBytes(StandardCharsets.UTF_8);
    }

    private static List<String> oldestFirst(List<Commit> newestFirst) {
        List<String> shas = new ArrayList<>(newestFirst.stream().map(Commit::sha).toList());
        Collections.reverse(shas);
        return shas;
    }

    private GhsaHistoryImporter importer(String token, int maxRequests, int maxAdvisories) {
        return new GhsaHistoryImporter(properties(token, maxRequests, maxAdvisories, true), targets, recorder, store);
    }

    private GithubProperties properties(String token, int maxRequests, int maxAdvisories, boolean enabled) {
        return new GithubProperties(github.apiBase(), github.rawBase(), token, Duration.ZERO, maxRequests,
                new KevHistory(true, "cisagov/kev-data", "known_exploited_vulnerabilities.json",
                        Instant.parse("2025-01-01T00:00:00Z"), Instant.parse("2025-01-27T22:38:50Z"),
                        "2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f", 1_000_000),
                new GhsaHistory(enabled, REPOSITORY, maxAdvisories, 1_000_000));
    }

    private Manifest manifest(EvidenceEntry entry) {
        ArtefactRef ref = entry.artefacts().getFirst();
        assertThat(ref.name()).isEqualTo("manifest");
        return Manifest.parse(store.get(ref.sha256()).orElseThrow());
    }

    private long headSeq() {
        return evidence.head(systemChain).map(EvidenceEntry::seq).orElse(0L);
    }
}
