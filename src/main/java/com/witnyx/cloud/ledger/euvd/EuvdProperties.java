package com.witnyx.cloud.ledger.euvd;

import com.witnyx.cloud.feeds.FeedFetcher;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.net.URI;
import java.time.Duration;

/**
 * {@code witnyx.ledger.euvd}: the daily EUVD searches (rulings 20 and 21). Invalid values stop the application
 * at start-up. Which CVEs a run searches, and in what order, is {@code order} and {@code search-again-after} (issue
 * #18): a CVE is due when it was never searched, or {@code search-again-after} days have passed since the UTC day of
 * the run that last searched it; a run searches at most {@code max-cves} of the due ones, in {@code order}.
 *
 * @param enabled  false skips the EUVD searches; the other ledger jobs still run
 * @param base     EUVD's API, {@code https://euvdservices.enisa.europa.eu}: every request goes to this scheme, host
 *                 and port (ruling 14). An absolute {@code https} or {@code http} URL with a host and without user
 *                 info, query or fragment; the fetcher refuses plain {@code http} except to loopback hosts in tests
 * @param interval the wait before every search but the first, zero or more: EUVD's API is slow for bulk use
 * @param maxCves  CVE IDs searched for per run, at least 1
 * @param maxBytes the cap on each answer, 1 to {@link FeedFetcher#MAX_CAP}
 * @param order    which due CVEs a run searches first
 * @param searchAgainAfter how long before a CVE is due again: a whole number of days, at least one ({@code P1D},
 *                 each day)
 */
@ConfigurationProperties("witnyx.ledger.euvd")
public record EuvdProperties(boolean enabled, URI base, Duration interval, int maxCves, long maxBytes, Order order,
                             Duration searchAgainAfter) {

    /** Which due CVEs a run searches first, when there are more than {@code max-cves}. */
    public enum Order {
        /**
         * {@code least-recently-searched}: the ones searched on the earliest day first, those never searched (or
         * whose searches all failed) before them, and the newest first among those of one day. Every CVE is then
         * searched at least once in as many days as it takes to search them all {@code max-cves} a day.
         */
        LEAST_RECENTLY_SEARCHED,
        /**
         * {@code newest-first}: by year, then by number, the newest first, whenever each was last searched. Past
         * {@code max-cves}, the oldest are not searched until fewer are due.
         */
        NEWEST_FIRST
    }

    public EuvdProperties {
        if (base == null || !base.isAbsolute() || base.getHost() == null
                || !("https".equalsIgnoreCase(base.getScheme()) || "http".equalsIgnoreCase(base.getScheme()))
                || base.getRawUserInfo() != null || base.getRawQuery() != null || base.getRawFragment() != null) {
            throw new IllegalArgumentException("witnyx.ledger.euvd.base must be an absolute http or https URL "
                    + "with a host, without user info, query or fragment");
        }
        if (interval == null || interval.isNegative()) {
            throw new IllegalArgumentException("witnyx.ledger.euvd.interval must be zero or more");
        }
        if (maxCves < 1) {
            throw new IllegalArgumentException("witnyx.ledger.euvd.max-cves must be at least 1");
        }
        if (maxBytes < 1 || maxBytes > FeedFetcher.MAX_CAP) {
            throw new IllegalArgumentException("witnyx.ledger.euvd.max-bytes must be 1 to " + FeedFetcher.MAX_CAP);
        }
        if (order == null) {
            throw new IllegalArgumentException(
                    "witnyx.ledger.euvd.order must be least-recently-searched or newest-first");
        }
        if (searchAgainAfter == null || searchAgainAfter.compareTo(Duration.ofDays(1)) < 0
                || !searchAgainAfter.equals(Duration.ofDays(searchAgainAfter.toDays()))) {
            throw new IllegalArgumentException(
                    "witnyx.ledger.euvd.search-again-after must be a whole number of days, at least P1D");
        }
    }
}
