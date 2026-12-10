package com.witnyx.cloud.ledger.history;

import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.ledger.BatchItemResult;
import com.witnyx.cloud.ledger.BatchRecorder;
import com.witnyx.cloud.ledger.BatchRun;
import com.witnyx.cloud.ledger.LedgerSnapshotter;
import com.witnyx.cloud.ledger.history.GithubCommits.Commit;
import com.witnyx.cloud.ledger.history.GithubCommits.End;
import com.witnyx.cloud.ledger.history.GithubCommits.Listing;
import com.witnyx.cloud.ledger.osv.OsvTargets;
import com.witnyx.cloud.ledger.osv.OsvTargets.GhsaTarget;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Reconstructs what each GitHub advisory said over time from the git history of {@code github/advisory-database}
 * (spec section 6.3, rulings 20 and 23), as batch runs of source {@code ghsa-history} on the system chain.
 * <p>
 * The targets are the advisories of the latest OSV run, each with its OSV {@code modified} and its advisory file
 * ({@link OsvTargets#ghsaTargets()}). For each target, in ID order:
 * <ol>
 *   <li>A target whose listing for that {@code modified} is stored complete, and all of whose versions are stored,
 *       is done and skipped. It does not count against {@code max-advisories}.</li>
 *   <li>Otherwise, at most {@code max-advisories} targets per run: every page of the file's commits is listed as
 *       items {@code commits:<GHSA>@<modified>/<page>} of a run on the API base. A listing stored complete by an
 *       earlier run is read back instead, without a request. A listing that fails gives that target no version.</li>
 *   <li>The versions not fetched before are fetched oldest first from the raw base, as items
 *       {@code <commit>:<path>} of a second run, each with its committer date as the item's {@code at}. A version
 *       answered 404 is skipped: it stays a failed item, and the next versions are still fetched. Any other failure
 *       stops that target's versions, so a later run never stores an older version after a newer one.</li>
 * </ol>
 * Ruling 24: a 404 is not held, so it is asked again on every run, and it says nothing about the source being
 * down. After {@value BatchRun#MAX_FAILED_IN_A_ROW} failed versions in a row that are not 404 (across targets; a
 * 404 neither counts nor resets the count; a success resets it) the run stops asking: no further version is
 * fetched and no further target is listed. The targets under {@code max-advisories} it did not follow are counted
 * in the context of both entries as {@code advisories-not-asked}. The list run keeps the shared stop rule of
 * {@link BatchRun#failing()}, which counts every failed page.
 * A batch run has one base, and the API and the raw files are two hosts, so each importer run records up to two
 * entries: the list run first, then the version run. Both carry the context {@code repository}. At most
 * {@code max-requests} API requests per run; when they are spent, or GitHub answers 403 or 429, the run stops, and
 * what it fetched is recorded. Log lines hold counts and fixed words only.
 */
@Component
public class GhsaHistoryImporter implements LedgerSnapshotter {

    /** The snapshot source; the parser maps it to the ledger source {@code ghsa}. */
    public static final String SOURCE = "ghsa-history";

    /** The manifests' context member: how many advisories were not followed because the run stopped after failures. */
    static final String NOT_ASKED_CONTEXT = "advisories-not-asked";

    private static final Logger LOG = LoggerFactory.getLogger(GhsaHistoryImporter.class);

    private final GithubProperties github;
    private final OsvTargets targets;
    private final BatchRecorder recorder;
    private final ArtefactStore store;

    public GhsaHistoryImporter(GithubProperties github, OsvTargets targets, BatchRecorder recorder,
                               ArtefactStore store) {
        this.github = Objects.requireNonNull(github, "github");
        this.targets = Objects.requireNonNull(targets, "targets");
        this.recorder = Objects.requireNonNull(recorder, "recorder");
        this.store = Objects.requireNonNull(store, "store");
    }

    /** The key of page {@code page} of a target's listing. */
    static String listKey(GhsaTarget target, int page) {
        return "commits:" + target.ghsaId() + "@" + target.modified() + "/" + page;
    }

    /** The key of a target's file at {@code commit}. */
    static String versionKey(String commit, String advisoryPath) {
        return commit + ":" + advisoryPath;
    }

    @Override
    public String name() {
        return SOURCE;
    }

    @Override
    public int order() {
        return 40;
    }

    /**
     * Runs one import; nothing at all when disabled or when the latest OSV run names no advisory file.
     *
     * @throws java.util.concurrent.CancellationException when the thread is interrupted; nothing is recorded
     */
    @Override
    public void snapshot() {
        GithubProperties.GhsaHistory ghsa = github.ghsaHistory();
        if (!ghsa.enabled()) {
            LOG.info("ledger: ghsa-history disabled by configuration; nothing fetched");
            return;
        }
        List<GhsaTarget> all = targets.ghsaTargets();
        if (all.isEmpty()) {
            LOG.info("ledger: ghsa-history has no advisory to follow; nothing fetched");
            return;
        }
        BatchRun lists = recorder.start(SOURCE, github.apiBase(),
                GithubCommits.apiOptions(ghsa.maxBytes(), github.interval()));
        BatchRun versions = recorder.start(SOURCE, github.rawBase(),
                GithubCommits.rawOptions(ghsa.maxBytes(), github.interval()));
        lists.context("repository", ghsa.repository());
        versions.context("repository", ghsa.repository());
        GithubCommits.Budget budget = new GithubCommits.Budget(github.maxRequests());
        Map<String, String> headers = GithubCommits.apiHeaders(github.token());
        Counts counts = new Counts();
        End stop = null;
        for (GhsaTarget target : all) {
            Optional<List<Commit>> stored = storedListing(target);
            if (stored.isPresent() && allFetched(stored.get(), target.advisoryPath())) {
                counts.done++;
                continue;
            }
            if (counts.followed + counts.notAsked == ghsa.maxAdvisories()) {
                LOG.warn("ledger: ghsa-history reached max-advisories ({}); the rest wait for the next run",
                        ghsa.maxAdvisories());
                break;
            }
            if (counts.failing()) {
                counts.notAsked++;
                continue;
            }
            counts.followed++;
            List<Commit> commits;
            if (stored.isPresent()) {
                commits = stored.get();
                counts.reused++;
            } else {
                Listing listing = GithubCommits.list(lists, github.apiBase(), ghsa.repository(),
                        target.advisoryPath(), null, page -> listKey(target, page), budget, headers);
                counts.requests += listing.requests();
                if (listing.endsRun()) {
                    stop = listing.end();
                    break;
                }
                if (!listing.complete()) {
                    counts.unlisted++;
                    continue;
                }
                commits = listing.oldestFirst();
            }
            fetchVersions(versions, target, commits, counts);
        }
        if (counts.notAsked > 0) {
            lists.context(NOT_ASKED_CONTEXT, String.valueOf(counts.notAsked));
            versions.context(NOT_ASKED_CONTEXT, String.valueOf(counts.notAsked));
        }
        lists.finish();
        versions.finish();
        LOG.info("ledger: ghsa-history followed {} advisories ({} from stored listings, {} not listed), {} done "
                        + "before; {} API requests; {} versions fetched, {} not found, {} advisories stopped at a "
                        + "failed version", counts.followed, counts.reused, counts.unlisted, counts.done,
                counts.requests, counts.versions, counts.missing, counts.stopped);
        if (stop != null) {
            LOG.warn("ledger: ghsa-history stopped listing ({}); the next run resumes", stop.words());
        }
        if (counts.notAsked > 0) {
            LOG.warn("ledger: ghsa-history stopped after {} failed items in a row; advisories not followed in this "
                    + "run: {}", BatchRun.MAX_FAILED_IN_A_ROW, counts.notAsked);
        }
    }

    /**
     * The versions of one target not held yet, oldest first, up to the first that fails other than with 404, or
     * until the run is failing (see {@link Counts#failing()}).
     */
    private void fetchVersions(BatchRun versions, GhsaTarget target, List<Commit> commits, Counts counts) {
        for (Commit commit : commits) {
            String key = versionKey(commit.sha(), target.advisoryPath());
            if (recorder.fetched(SOURCE, key)) {
                continue;
            }
            if (counts.failing()) {
                counts.stopped++;
                return;
            }
            BatchItemResult item = versions.get(key, GithubCommits.fileUrl(github.rawBase(),
                    github.ghsaHistory().repository(), commit.sha(), target.advisoryPath()), Map.of(), commit.date());
            if (GithubCommits.notFound(item)) {
                counts.missing++;
                continue;
            }
            if (item.failure() != null) {
                counts.failedInARow++;
                counts.stopped++;
                return;
            }
            counts.failedInARow = 0;
            counts.versions++;
        }
    }

    /** The target's listing for its {@code modified} as an earlier run stored it, when stored complete. */
    private Optional<List<Commit>> storedListing(GhsaTarget target) {
        return GithubCommits.stored(page -> recorder.fetchedSha256(SOURCE, listKey(target, page))
                .flatMap(store::get));
    }

    private boolean allFetched(List<Commit> commits, String advisoryPath) {
        for (Commit commit : commits) {
            if (!recorder.fetched(SOURCE, versionKey(commit.sha(), advisoryPath))) {
                return false;
            }
        }
        return true;
    }

    /** What one run did, for its log lines. */
    private static final class Counts {
        int followed;
        int reused;
        int unlisted;
        int done;
        int requests;
        int versions;
        int missing;
        int stopped;
        int notAsked;
        /** Failed versions in a row that were not 404; a 404 neither counts nor resets. */
        int failedInARow;

        boolean failing() {
            return failedInARow >= BatchRun.MAX_FAILED_IN_A_ROW;
        }
    }
}
