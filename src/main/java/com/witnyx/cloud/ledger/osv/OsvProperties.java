package com.witnyx.cloud.ledger.osv;

import com.witnyx.cloud.feeds.FeedFetcher;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.net.URI;

/**
 * {@code witnyx.ledger.osv}: the daily OSV snapshot (ruling 18). Invalid values stop the application at start-up.
 *
 * @param enabled    false skips the OSV snapshot; the other ledger jobs still run
 * @param base       OSV's API, {@code https://api.osv.dev}: every request goes to this scheme, host and port
 *                   (ruling 14). An absolute {@code https} or {@code http} URL with a host and without user info,
 *                   query or fragment; the fetcher refuses plain {@code http} except to loopback hosts in tests
 * @param batchSize  package URLs per {@code POST /v1/querybatch}, 1 to {@value #MAX_BATCH_SIZE}
 * @param maxPages   rounds of batch queries per run, the first included: a result with a {@code next_page_token}
 *                   is asked again in the next round; at least 1
 * @param maxRecords full records ({@code GET /v1/vulns/{id}}) fetched per run, at least 1
 * @param maxBytes   the cap on each answer and each record, 1 to {@link FeedFetcher#MAX_CAP}
 */
@ConfigurationProperties("witnyx.ledger.osv")
public record OsvProperties(boolean enabled, URI base, int batchSize, int maxPages, int maxRecords, long maxBytes) {

    /** The most package URLs in one batch query (ruling 18). */
    public static final int MAX_BATCH_SIZE = 1000;

    public OsvProperties {
        if (base == null || !base.isAbsolute() || base.getHost() == null
                || !("https".equalsIgnoreCase(base.getScheme()) || "http".equalsIgnoreCase(base.getScheme()))
                || base.getRawUserInfo() != null || base.getRawQuery() != null || base.getRawFragment() != null) {
            throw new IllegalArgumentException("witnyx.ledger.osv.base must be an absolute http or https URL "
                    + "with a host, without user info, query or fragment");
        }
        if (batchSize < 1 || batchSize > MAX_BATCH_SIZE) {
            throw new IllegalArgumentException("witnyx.ledger.osv.batch-size must be 1 to " + MAX_BATCH_SIZE);
        }
        if (maxPages < 1) {
            throw new IllegalArgumentException("witnyx.ledger.osv.max-pages must be at least 1");
        }
        if (maxRecords < 1) {
            throw new IllegalArgumentException("witnyx.ledger.osv.max-records must be at least 1");
        }
        if (maxBytes < 1 || maxBytes > FeedFetcher.MAX_CAP) {
            throw new IllegalArgumentException("witnyx.ledger.osv.max-bytes must be 1 to " + FeedFetcher.MAX_CAP);
        }
    }
}
