package com.witnyx.cloud.ledger.history;

import com.witnyx.cloud.feeds.FeedFetcher;
import com.witnyx.cloud.feeds.Identifiers;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.regex.Pattern;

/**
 * {@code witnyx.ledger.github}: reconstructed history from git through GitHub's REST API (rulings 23 and 24).
 * Invalid values stop the application at start-up, with messages that never quote a value.
 *
 * @param apiBase     GitHub's API, {@code https://api.github.com}: the commits lists. An absolute {@code https} or
 *                    {@code http} URL with a host and without user info, query or fragment; the fetcher refuses plain
 *                    {@code http} except to loopback hosts in tests
 * @param rawBase     GitHub's raw files, {@code https://raw.githubusercontent.com}: each file at a commit. The same
 *                    rules as {@code apiBase}
 * @param token       a GitHub token, or empty (GitHub then allows 60 API requests an hour instead of 5,000). Sent to
 *                    {@code apiBase} only, as {@code Authorization: Bearer}; never logged and never recorded. At most
 *                    1,024 visible ASCII characters without spaces. {@link #toString()} does not show it
 * @param interval    the wait between two requests to the same host, not negative
 * @param maxRequests API requests per importer run, at least 1; raw file fetches do not count
 * @param kevHistory  CISA KEV's history in {@code cisagov/kev-data}
 * @param ghsaHistory the history of GitHub advisories in {@code github/advisory-database}
 */
@ConfigurationProperties("witnyx.ledger.github")
public record GithubProperties(URI apiBase, URI rawBase, String token, Duration interval, int maxRequests,
                               KevHistory kevHistory, GhsaHistory ghsaHistory) {

    /**
     * A file in a repository, relative to its root: one to ten segments of {@code [A-Za-z0-9._-]} separated by
     * {@code /}, none starting with a dot, at most 200 characters.
     */
    static final Pattern FILE_PATH =
            Pattern.compile("(?=.{1,200}$)[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*){0,9}");

    /** A token as it may appear in a header: visible ASCII, no spaces. */
    private static final Pattern TOKEN = Pattern.compile("[!-~]{1,1024}");

    private static final String PREFIX = "witnyx.ledger.github.";

    public GithubProperties {
        checkBase(apiBase, "api-base");
        checkBase(rawBase, "raw-base");
        token = token == null ? "" : token;
        if (!token.isEmpty() && !TOKEN.matcher(token).matches()) {
            throw new IllegalArgumentException(
                    PREFIX + "token must be empty or 1 to 1024 visible ASCII characters without spaces");
        }
        if (interval == null || interval.isNegative()) {
            throw new IllegalArgumentException(PREFIX + "interval must be zero or more");
        }
        if (maxRequests < 1) {
            throw new IllegalArgumentException(PREFIX + "max-requests must be at least 1");
        }
        if (kevHistory == null) {
            throw new IllegalArgumentException(PREFIX + "kev-history must be set");
        }
        if (ghsaHistory == null) {
            throw new IllegalArgumentException(PREFIX + "ghsa-history must be set");
        }
    }

    /** True when a token is configured. */
    public boolean hasToken() {
        return !token.isEmpty();
    }

    /** Every value but the token, which shows only whether one is set. */
    @Override
    public String toString() {
        return "GithubProperties[apiBase=" + apiBase + ", rawBase=" + rawBase + ", token="
                + (hasToken() ? "(set)" : "(empty)") + ", interval=" + interval + ", maxRequests=" + maxRequests
                + ", kevHistory=" + kevHistory + ", ghsaHistory=" + ghsaHistory + "]";
    }

    /**
     * {@code witnyx.ledger.github.kev-history} (ruling 24).
     *
     * @param enabled      false skips the KEV history; the other ledger jobs still run
     * @param repository   {@code owner/name}, matching {@link Identifiers#REPOSITORY}
     * @param path         the catalog's file in the repository, matching {@link #FILE_PATH}
     * @param since        the commits list starts here; not after {@code historyStart}, so that the first version
     *                     is listed
     * @param historyStart the committer date of the repository's first version: a CVE whose {@code dateAdded} is
     *                     before it is dated by {@code dateAdded}
     * @param firstCommit  that first version's commit, a full lowercase commit ID: the oldest commit listed must be
     *                     this one, or the history is not used
     * @param maxBytes     the cap on each commits page and each version of the file, 1 to
     *                     {@link FeedFetcher#MAX_CAP}
     */
    public record KevHistory(boolean enabled, String repository, String path, Instant since, Instant historyStart,
                             String firstCommit, long maxBytes) {

        private static final String KEV = PREFIX + "kev-history.";

        public KevHistory {
            checkRepository(repository, KEV);
            if (path == null || !FILE_PATH.matcher(path).matches()) {
                throw new IllegalArgumentException(KEV + "path must be a relative file path: segments of "
                        + "[A-Za-z0-9._-] separated by /, none starting with a dot, at most 200 characters");
            }
            if (since == null || historyStart == null) {
                throw new IllegalArgumentException(KEV + "since and history-start must be set");
            }
            if (since.isAfter(historyStart)) {
                throw new IllegalArgumentException(KEV + "since must not be after history-start");
            }
            if (firstCommit == null || !Identifiers.GIT_COMMIT.matcher(firstCommit).matches()) {
                throw new IllegalArgumentException(KEV + "first-commit must be a full lowercase commit ID");
            }
            checkMaxBytes(maxBytes, KEV);
        }
    }

    /**
     * {@code witnyx.ledger.github.ghsa-history} (ruling 20).
     *
     * @param enabled       false skips the GitHub advisory history; the other ledger jobs still run
     * @param repository    {@code owner/name}, matching {@link Identifiers#REPOSITORY}
     * @param maxAdvisories advisories whose history is listed or fetched per run, at least 1
     * @param maxBytes      the cap on each commits page and each version of an advisory file, 1 to
     *                      {@link FeedFetcher#MAX_CAP}
     */
    public record GhsaHistory(boolean enabled, String repository, int maxAdvisories, long maxBytes) {

        private static final String GHSA = PREFIX + "ghsa-history.";

        public GhsaHistory {
            checkRepository(repository, GHSA);
            if (maxAdvisories < 1) {
                throw new IllegalArgumentException(GHSA + "max-advisories must be at least 1");
            }
            checkMaxBytes(maxBytes, GHSA);
        }
    }

    private static void checkBase(URI base, String name) {
        if (base == null || !base.isAbsolute() || base.getHost() == null
                || !("https".equalsIgnoreCase(base.getScheme()) || "http".equalsIgnoreCase(base.getScheme()))
                || base.getRawUserInfo() != null || base.getRawQuery() != null || base.getRawFragment() != null) {
            throw new IllegalArgumentException(PREFIX + name
                    + " must be an absolute http or https URL with a host, without user info, query or fragment");
        }
    }

    private static void checkRepository(String repository, String prefix) {
        if (repository == null || !Identifiers.REPOSITORY.matcher(repository).matches()) {
            throw new IllegalArgumentException(prefix + "repository must be owner/name");
        }
    }

    private static void checkMaxBytes(long maxBytes, String prefix) {
        if (maxBytes < 1 || maxBytes > FeedFetcher.MAX_CAP) {
            throw new IllegalArgumentException(prefix + "max-bytes must be 1 to " + FeedFetcher.MAX_CAP);
        }
    }
}
