package com.witnyx.cloud.ledger.history;

import com.witnyx.cloud.ledger.BatchItemResult;
import com.witnyx.cloud.ledger.BatchRecorder;
import com.witnyx.cloud.ledger.BatchRun;
import com.witnyx.cloud.ledger.LedgerSnapshotter;
import com.witnyx.cloud.ledger.history.GithubCommits.Commit;
import com.witnyx.cloud.ledger.history.GithubCommits.Listing;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Reconstructs when each CVE joined CISA's KEV catalog from the git history of {@code cisagov/kev-data} (spec
 * section 6.3, rulings 23 and 24), as batch runs of source {@code kev-history} on the system chain.
 * <ol>
 *   <li>Every page of the catalog file's commits since {@code since} is listed through GitHub's API, as items
 *       {@code commits@<run start>/<page>} of one run on the API base. The run's start (UTC, milliseconds) keeps
 *       the keys of two days apart, since the list changes every day.</li>
 *   <li>Only when the listing is complete and its oldest commit is {@code first-commit}, the versions of the file not
 *       fetched before are fetched oldest first from the raw base, as items {@code <commit>} of a second run, each
 *       with its committer date as the item's {@code at}. A version answered 404 is skipped: it stays a failed
 *       item, and the next versions are still fetched. Any other failure stops the fetching, so a later run never
 *       stores an older version after a newer one.</li>
 * </ol>
 * A batch run has one base, and the API and the raw files are two hosts, so each importer run records up to two
 * entries: the list run first, then the version run. Both carry the context {@code repository}, {@code path},
 * {@code historyStart} (UTC with milliseconds, as evidence times are written) and {@code firstCommit}, so that the
 * parser depends only on recorded data.
 * <p>
 * At most {@code max-requests} API requests per run; a 403 or 429 ends the run. Either way the list run is recorded
 * and no version is fetched. An oldest commit other than {@code first-commit} is one ERROR line naming the keys to
 * check, since it stops the KEV history until the owner looks. Log lines hold counts and fixed words only.
 */
@Component
public class KevHistoryImporter implements LedgerSnapshotter {

    /** The snapshot source; the parser maps it to the ledger source {@code cisa-kev}. */
    public static final String SOURCE = "kev-history";

    /** How every list item's key starts. */
    public static final String LIST_PREFIX = "commits@";

    private static final Logger LOG = LoggerFactory.getLogger(KevHistoryImporter.class);

    /** Evidence times, UTC with milliseconds: the run's start and {@code historyStart}. */
    private static final DateTimeFormatter EVIDENCE_TIME =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    private final GithubProperties github;
    private final BatchRecorder recorder;
    private final Clock clock;

    public KevHistoryImporter(GithubProperties github, BatchRecorder recorder, Clock clock) {
        this.github = Objects.requireNonNull(github, "github");
        this.recorder = Objects.requireNonNull(recorder, "recorder");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public String name() {
        return SOURCE;
    }

    @Override
    public int order() {
        return 50;
    }

    /**
     * Runs one import; nothing at all when disabled.
     *
     * @throws java.util.concurrent.CancellationException when the thread is interrupted; the run in progress records
     *                                                    nothing
     */
    @Override
    public void snapshot() {
        GithubProperties.KevHistory kev = github.kevHistory();
        if (!kev.enabled()) {
            LOG.info("ledger: kev-history disabled by configuration; nothing fetched");
            return;
        }
        Map<String, String> context = new LinkedHashMap<>();
        context.put("repository", kev.repository());
        context.put("path", kev.path());
        context.put("historyStart", EVIDENCE_TIME.format(kev.historyStart()));
        context.put("firstCommit", kev.firstCommit());
        String runStart = EVIDENCE_TIME.format(clock.instant());

        BatchRun lists = recorder.start(SOURCE, github.apiBase(),
                GithubCommits.apiOptions(kev.maxBytes(), github.interval()));
        context.forEach(lists::context);
        Listing listing = GithubCommits.list(lists, github.apiBase(), kev.repository(), kev.path(), kev.since(),
                page -> LIST_PREFIX + runStart + "/" + page, new GithubCommits.Budget(github.maxRequests()),
                GithubCommits.apiHeaders(github.token()));
        lists.finish();
        if (!listing.complete()) {
            LOG.warn("ledger: kev-history listing ended after {} requests ({}); no version fetched",
                    listing.requests(), listing.end().words());
            return;
        }
        List<Commit> commits = listing.oldestFirst();
        if (commits.isEmpty() || !commits.getFirst().sha().equals(kev.firstCommit())) {
            LOG.error("ledger: kev-history: the oldest commit listed is not "
                    + "witnyx.ledger.github.kev-history.first-commit, so no version is fetched; check "
                    + "first-commit and history-start against the repository's first version, and since");
            return;
        }

        BatchRun versions = recorder.start(SOURCE, github.rawBase(),
                GithubCommits.rawOptions(kev.maxBytes(), github.interval()));
        context.forEach(versions::context);
        int held = 0;
        int fetched = 0;
        int missing = 0;
        boolean stopped = false;
        for (Commit commit : commits) {
            if (recorder.fetched(SOURCE, commit.sha())) {
                held++;
                continue;
            }
            BatchItemResult item = versions.get(commit.sha(),
                    GithubCommits.fileUrl(github.rawBase(), kev.repository(), commit.sha(), kev.path()), Map.of(),
                    commit.date());
            if (GithubCommits.notFound(item)) {
                missing++;
                continue;
            }
            if (item.failure() != null) {
                stopped = true;
                break;
            }
            fetched++;
        }
        versions.finish();
        LOG.info("ledger: kev-history listed {} commits in {} requests; {} versions fetched, {} not found, "
                        + "{} already held{}", commits.size(), listing.requests(), fetched, missing, held,
                stopped ? "; a version failed and the later ones wait for the next run" : "");
    }
}
