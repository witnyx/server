package com.witnyx.cloud.ledger.history;

import com.witnyx.cloud.feeds.Failure;
import com.witnyx.cloud.feeds.FeedUrls;
import com.witnyx.cloud.feeds.Identifiers;
import com.witnyx.cloud.ledger.BatchItemResult;
import com.witnyx.cloud.ledger.BatchRecorder;
import com.witnyx.cloud.ledger.BatchRun;
import com.witnyx.cloud.ledger.LedgerJson;
import com.witnyx.cloud.ledger.LedgerRejectedException;
import tools.jackson.databind.JsonNode;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.IntFunction;

/**
 * What both history importers share (ruling 23): one file's commits listed through GitHub's commits API, every page
 * before any version is fetched, and the URL of the file at one commit.
 * <ul>
 *   <li>{@code GET <api base>/repos/<owner>/<name>/commits?path=<path>[&since=<instant>]&per_page=100&page=<n>},
 *       from page 1 until a page holds fewer than 100 commits. GitHub's {@code Link} header would say the same, but
 *       the fetcher returns no response headers.</li>
 *   <li>Each API request takes one request from the run's {@link Budget}, and is tried once, so the budget counts
 *       requests exactly. A 403 or 429 is GitHub's rate limit and ends the importer's run; any other failure, or a
 *       page that does not read, leaves the listing incomplete.</li>
 *   <li>A page is a JSON array of commits, newest first, each with a {@code sha} and a
 *       {@code commit.committer.date}. The listing is returned oldest first, each commit once.</li>
 *   <li>The file at a commit is {@code <raw base>/<owner>/<name>/<commit>/<path>}, fetched without the token: the
 *       raw host needs none for a public repository, and the token goes to one host only. A 404 there means the
 *       file is not at that commit (the commits list includes a commit that deleted it): the importers skip that
 *       version and go on, while any other failure stops the file's versions.</li>
 * </ul>
 */
final class GithubCommits {

    /** Commits per page: the most GitHub's commits API gives. */
    static final int PER_PAGE = 100;

    static final String API_ACCEPT = "application/vnd.github+json";

    static final String API_VERSION_HEADER = "X-GitHub-Api-Version";

    static final String API_VERSION = "2022-11-28";

    /** Raw files are served as {@code text/plain} whatever is asked. */
    static final String RAW_ACCEPT = "*/*";

    /** Tries per raw file: only {@code network}, {@code timeout} and HTTP 5xx are tried again. */
    static final int RAW_ATTEMPTS = 3;

    static final Duration RAW_RETRY_DELAY = Duration.ofSeconds(10);

    /** How a listing ended. */
    enum End {
        /** Every page was read. */
        COMPLETE("complete"),
        /** A page failed or did not read: this file gets no version in this run. */
        FAILED("a page failed"),
        /** No API request was left in the run's budget: the importer's run ends. */
        BUDGET("max-requests reached"),
        /** GitHub answered 403 or 429: the importer's run ends. */
        RATE_LIMITED("rate limited");

        private final String words;

        End(String words) {
            this.words = words;
        }

        /** Fixed words for log lines. */
        String words() {
            return words;
        }
    }

    /** One commit of a file: its full ID and its committer date, as GitHub wrote it. */
    record Commit(String sha, String date) {
    }

    /**
     * A listing: how it ended and, when {@link End#COMPLETE}, the commits oldest first.
     *
     * @param requests the API requests it made
     */
    record Listing(End end, List<Commit> oldestFirst, int requests) {

        boolean complete() {
            return end == End.COMPLETE;
        }

        /** True when the importer's run must end: the budget is spent or GitHub refused. */
        boolean endsRun() {
            return end == End.BUDGET || end == End.RATE_LIMITED;
        }
    }

    /** The API requests an importer run may still make ({@code max-requests}). Used by one thread. */
    static final class Budget {

        private int left;

        Budget(int requests) {
            this.left = requests;
        }

        /** Takes one request; false when none is left. */
        boolean take() {
            if (left == 0) {
                return false;
            }
            left--;
            return true;
        }
    }

    private GithubCommits() {
    }

    /** How an API run fetches: GitHub's JSON media type, one try per request, {@code interval} apart. */
    static BatchRecorder.BatchOptions apiOptions(long maxBytes, Duration interval) {
        return new BatchRecorder.BatchOptions(API_ACCEPT, maxBytes, 1, Duration.ZERO, interval);
    }

    /** How a raw-file run fetches: three tries ten seconds apart, {@code interval} between files. */
    static BatchRecorder.BatchOptions rawOptions(long maxBytes, Duration interval) {
        return new BatchRecorder.BatchOptions(RAW_ACCEPT, maxBytes, RAW_ATTEMPTS, RAW_RETRY_DELAY, interval);
    }

    /** The API version header, and {@code Authorization: Bearer <token>} only when a token is set. */
    static Map<String, String> apiHeaders(String token) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put(API_VERSION_HEADER, API_VERSION);
        if (token != null && !token.isEmpty()) {
            headers.put("Authorization", "Bearer " + token);
        }
        return Collections.unmodifiableMap(headers);
    }

    /**
     * Lists every commit of {@code path} in {@code repository}, page by page, as items of {@code run} keyed by
     * {@code key}. Stops at the first page that fails or does not read, when the budget is spent, and after a page
     * of fewer than {@value #PER_PAGE} commits.
     *
     * @param since the earliest commit date to list, or null for the whole history
     * @throws java.util.concurrent.CancellationException when the thread is interrupted
     */
    static Listing list(BatchRun run, URI apiBase, String repository, String path, Instant since,
                        IntFunction<String> key, Budget budget, Map<String, String> headers) {
        List<Commit> newestFirst = new ArrayList<>();
        int requests = 0;
        for (int page = 1; ; page++) {
            if (!budget.take()) {
                return new Listing(End.BUDGET, List.of(), requests);
            }
            requests++;
            BatchItemResult item = run.get(key.apply(page), commitsUrl(apiBase, repository, path, since, page),
                    headers, null);
            if (item.failure() != null) {
                boolean limited = item.httpStatus() != null && (item.httpStatus() == 403 || item.httpStatus() == 429);
                return new Listing(limited ? End.RATE_LIMITED : End.FAILED, List.of(), requests);
            }
            Optional<List<Commit>> commits = readPage(item.body());
            if (commits.isEmpty()) {
                return new Listing(End.FAILED, List.of(), requests);
            }
            newestFirst.addAll(commits.get());
            if (commits.get().size() < PER_PAGE) {
                return new Listing(End.COMPLETE, oldestFirst(newestFirst), requests);
            }
        }
    }

    /**
     * A listing stored by an earlier run, read back page by page from {@code page}: empty unless every page up to
     * one of fewer than {@value #PER_PAGE} commits is stored and reads.
     */
    static Optional<List<Commit>> stored(IntFunction<Optional<byte[]>> page) {
        List<Commit> newestFirst = new ArrayList<>();
        for (int number = 1; ; number++) {
            Optional<List<Commit>> commits = page.apply(number).flatMap(GithubCommits::readPage);
            if (commits.isEmpty()) {
                return Optional.empty();
            }
            newestFirst.addAll(commits.get());
            if (commits.get().size() < PER_PAGE) {
                return Optional.of(oldestFirst(newestFirst));
            }
        }
    }

    /**
     * Reads one page of the commits API: a JSON array whose every element has a {@code sha} matching
     * {@link Identifiers#GIT_COMMIT} and a {@code commit.committer.date} matching {@link Identifiers#TIMESTAMP}
     * that parses as an instant. Anything else makes the whole page unusable.
     *
     * @return the commits in page order (newest first), or empty when the page is not usable
     */
    static Optional<List<Commit>> readPage(byte[] body) {
        JsonNode root;
        try {
            root = LedgerJson.read(body);
        } catch (LedgerRejectedException e) {
            return Optional.empty();
        }
        if (!root.isArray()) {
            return Optional.empty();
        }
        List<Commit> commits = new ArrayList<>(root.size());
        for (JsonNode node : root.values()) {
            String sha = text(node, "sha");
            JsonNode commit = node.isObject() ? node.get("commit") : null;
            JsonNode committer = commit != null && commit.isObject() ? commit.get("committer") : null;
            String date = committer == null ? null : text(committer, "date");
            if (sha == null || !Identifiers.GIT_COMMIT.matcher(sha).matches() || date == null || !instant(date)) {
                return Optional.empty();
            }
            commits.add(new Commit(sha, date));
        }
        return Optional.of(List.copyOf(commits));
    }

    /** The commits API URL of one page. */
    static URI commitsUrl(URI apiBase, String repository, String path, Instant since, int page) {
        String[] ownerAndName = Identifiers.require(Identifiers.REPOSITORY, repository, "repository").split("/");
        Map<String, String> query = new LinkedHashMap<>();
        query.put("path", path);
        if (since != null) {
            query.put("since", since.toString());
        }
        query.put("per_page", Integer.toString(PER_PAGE));
        query.put("page", Integer.toString(page));
        return FeedUrls.resolve(apiBase, List.of("repos", ownerAndName[0], ownerAndName[1], "commits"), query);
    }

    /** True when a raw file was answered 404: the file is not at that commit. */
    static boolean notFound(BatchItemResult item) {
        return item.failure() == Failure.HTTP_STATUS && item.httpStatus() != null && item.httpStatus() == 404;
    }

    /** The raw URL of {@code path} at {@code commit}. */
    static URI fileUrl(URI rawBase, String repository, String commit, String path) {
        Identifiers.require(Identifiers.REPOSITORY, repository, "repository");
        Identifiers.require(Identifiers.GIT_COMMIT, commit, "commit");
        return FeedUrls.path(rawBase, repository + "/" + commit + "/" + path);
    }

    /** Newest first to oldest first, each commit once (a commit pushed while paging repeats one at a page edge). */
    private static List<Commit> oldestFirst(List<Commit> newestFirst) {
        List<Commit> reversed = new ArrayList<>(newestFirst);
        Collections.reverse(reversed);
        Set<String> seen = new HashSet<>();
        List<Commit> oldestFirst = new ArrayList<>(reversed.size());
        for (Commit commit : reversed) {
            if (seen.add(commit.sha())) {
                oldestFirst.add(commit);
            }
        }
        return List.copyOf(oldestFirst);
    }

    private static String text(JsonNode node, String name) {
        JsonNode value = node.isObject() ? node.get(name) : null;
        return value != null && value.isString() ? value.stringValue() : null;
    }

    private static boolean instant(String text) {
        if (!Identifiers.TIMESTAMP.matcher(text).matches()) {
            return false;
        }
        try {
            Instant.parse(text);
            return true;
        } catch (DateTimeParseException e) {
            return false;
        }
    }
}
