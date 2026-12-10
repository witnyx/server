package com.witnyx.cloud.ledger.nvd;

import com.witnyx.cloud.feeds.FeedFetcher;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.net.URI;
import java.time.Duration;
import java.util.regex.Pattern;

/**
 * {@code witnyx.ledger.nvd}: the NVD lookups (ruling 22). Invalid values stop the application at start-up, and
 * no message or {@link #toString()} ever shows the API key.
 *
 * @param enabled            false skips the NVD lookups; the other ledger jobs still run
 * @param base               NVD's API, {@code https://services.nvd.nist.gov}: every request goes to this scheme,
 *                           host and port (ruling 14). An absolute {@code https} or {@code http} URL with a host and
 *                           without user info, query or fragment; the fetcher refuses plain {@code http} except to
 *                           loopback hosts in tests
 * @param apiKey             NVD's API key, sent as the {@code apiKey} header, or empty (or missing) for none: 1 to
 *                           256 visible ASCII characters, so that it is a valid header value
 * @param intervalWithoutKey the wait before every request but the first when there is no key, zero or more
 * @param intervalWithKey    the same with a key, zero or more
 * @param maxCves            CVE IDs looked up per run, at least 1; the first ones in ID order
 * @param maxBytes           the cap on each record and each history, 1 to {@link FeedFetcher#MAX_CAP}
 */
@ConfigurationProperties("witnyx.ledger.nvd")
public record NvdProperties(boolean enabled, URI base, String apiKey, Duration intervalWithoutKey,
                            Duration intervalWithKey, int maxCves, long maxBytes) {

    private static final Pattern API_KEY = Pattern.compile("[!-~]{1,256}");

    public NvdProperties {
        if (base == null || !base.isAbsolute() || base.getHost() == null
                || !("https".equalsIgnoreCase(base.getScheme()) || "http".equalsIgnoreCase(base.getScheme()))
                || base.getRawUserInfo() != null || base.getRawQuery() != null || base.getRawFragment() != null) {
            throw new IllegalArgumentException("witnyx.ledger.nvd.base must be an absolute http or https URL "
                    + "with a host, without user info, query or fragment");
        }
        apiKey = apiKey == null ? "" : apiKey;
        if (!apiKey.isEmpty() && !API_KEY.matcher(apiKey).matches()) {
            throw new IllegalArgumentException(
                    "witnyx.ledger.nvd.api-key must be empty or 1 to 256 visible ASCII characters");
        }
        if (intervalWithoutKey == null || intervalWithoutKey.isNegative()) {
            throw new IllegalArgumentException("witnyx.ledger.nvd.interval-without-key must be zero or more");
        }
        if (intervalWithKey == null || intervalWithKey.isNegative()) {
            throw new IllegalArgumentException("witnyx.ledger.nvd.interval-with-key must be zero or more");
        }
        if (maxCves < 1) {
            throw new IllegalArgumentException("witnyx.ledger.nvd.max-cves must be at least 1");
        }
        if (maxBytes < 1 || maxBytes > FeedFetcher.MAX_CAP) {
            throw new IllegalArgumentException("witnyx.ledger.nvd.max-bytes must be 1 to " + FeedFetcher.MAX_CAP);
        }
    }

    /** True when a key is configured. */
    public boolean hasApiKey() {
        return !apiKey.isEmpty();
    }

    /** The wait between requests: {@code intervalWithKey} with a key, otherwise {@code intervalWithoutKey}. */
    public Duration interval() {
        return hasApiKey() ? intervalWithKey : intervalWithoutKey;
    }

    /** The record's fields, with {@code (set)} or {@code (none)} in place of the key. */
    @Override
    public String toString() {
        return "NvdProperties[enabled=" + enabled + ", base=" + base + ", apiKey=" + (hasApiKey() ? "(set)" : "(none)")
                + ", intervalWithoutKey=" + intervalWithoutKey + ", intervalWithKey=" + intervalWithKey
                + ", maxCves=" + maxCves + ", maxBytes=" + maxBytes + "]";
    }
}
