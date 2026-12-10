package com.witnyx.cloud.ledger.euvd;

import com.witnyx.cloud.feeds.FeedFetcher;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.net.URI;
import java.time.Duration;

/**
 * {@code witnyx.ledger.euvd}: the daily EUVD searches (rulings 20 and 21). Invalid values stop the application
 * at start-up.
 *
 * @param enabled  false skips the EUVD searches; the other ledger jobs still run
 * @param base     EUVD's API, {@code https://euvdservices.enisa.europa.eu}: every request goes to this scheme, host
 *                 and port (ruling 14). An absolute {@code https} or {@code http} URL with a host and without user
 *                 info, query or fragment; the fetcher refuses plain {@code http} except to loopback hosts in tests
 * @param interval the wait before every search but the first, zero or more: EUVD's API is slow for bulk use
 * @param maxCves  CVE IDs searched for per run, at least 1; the first ones in ID order
 * @param maxBytes the cap on each answer, 1 to {@link FeedFetcher#MAX_CAP}
 */
@ConfigurationProperties("witnyx.ledger.euvd")
public record EuvdProperties(boolean enabled, URI base, Duration interval, int maxCves, long maxBytes) {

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
    }
}
