package com.witnyx.cloud.ledger;

import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.feeds.FeedFetcher;
import com.witnyx.cloud.feeds.FeedUrls;
import com.witnyx.cloud.time.Sleeper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.Objects;
import java.util.Optional;

/**
 * Starts batch snapshots (ruling 17): runs of per-record fetches that become one {@code source_snapshot} entry on
 * the system chain, whose {@code manifest} artefact lists every item. Fetch first, derive later (ruling 16): the
 * ledger derives observations only from what a run recorded.
 * <p>
 * {@code ledger_fetches} remembers the first stored fetch of each item key, so a snapshotter can skip records it
 * already holds, such as an OSV record at a {@code modified} value fetched before.
 */
@Service
public class BatchRecorder {

    private final FeedFetcher fetcher;
    private final ArtefactStore store;
    private final EvidenceLog evidence;
    private final JdbcClient jdbc;
    private final TransactionTemplate transactions;
    private final Sleeper sleeper;
    private final Clock clock;

    public BatchRecorder(FeedFetcher fetcher, ArtefactStore store, EvidenceLog evidence, JdbcClient jdbc,
                         PlatformTransactionManager transactionManager, Sleeper sleeper, Clock clock) {
        this.fetcher = Objects.requireNonNull(fetcher, "fetcher");
        this.store = Objects.requireNonNull(store, "store");
        this.evidence = Objects.requireNonNull(evidence, "evidence");
        this.jdbc = Objects.requireNonNull(jdbc, "jdbc");
        this.transactions = new TransactionTemplate(Objects.requireNonNull(transactionManager, "transactionManager"));
        this.sleeper = Objects.requireNonNull(sleeper, "sleeper");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * How a run fetches.
     *
     * @param accept     the {@code Accept} header of every request
     * @param maxBytes   the cap on each response body
     * @param attempts   tries per item; only {@code network}, {@code timeout} and HTTP 5xx are tried again
     * @param retryDelay the wait between tries of one item
     * @param interval   the wait before every item but the first (a source's rate limit)
     */
    public record BatchOptions(String accept, long maxBytes, int attempts, Duration retryDelay, Duration interval) {

        /**
         * @throws IllegalArgumentException for a blank {@code accept}, {@code maxBytes} outside 1 to
         *                                  {@link FeedFetcher#MAX_CAP}, {@code attempts} below 1, or a negative
         *                                  duration
         */
        public BatchOptions {
            if (accept == null || accept.isBlank()) {
                throw new IllegalArgumentException("accept must not be blank");
            }
            if (maxBytes < 1 || maxBytes > FeedFetcher.MAX_CAP) {
                throw new IllegalArgumentException("maxBytes must be between 1 and " + FeedFetcher.MAX_CAP);
            }
            if (attempts < 1) {
                throw new IllegalArgumentException("attempts must be at least 1");
            }
            Objects.requireNonNull(retryDelay, "retryDelay");
            Objects.requireNonNull(interval, "interval");
            if (retryDelay.isNegative() || interval.isNegative()) {
                throw new IllegalArgumentException("retryDelay and interval must not be negative");
            }
        }
    }

    /**
     * Starts a run for {@code source}. Every item's URL must have {@code base}'s scheme, host and port, and the
     * entry's subject records {@code base} as its {@code url}.
     *
     * @throws IllegalArgumentException for a source outside {@code [a-z0-9-]{1,40}}, or a base that
     *                                  {@link FeedUrls#checkBase} refuses (not an absolute URL with a host, or with
     *                                  user info, a query or a fragment)
     */
    public BatchRun start(String source, URI base, BatchOptions options) {
        if (source == null || !Manifest.SOURCE.matcher(source).matches()) {
            throw new IllegalArgumentException("source must match [a-z0-9-]{1,40}");
        }
        Objects.requireNonNull(base, "base");
        Objects.requireNonNull(options, "options");
        FeedUrls.checkBase(base);
        return new BatchRun(fetcher, store, evidence, jdbc, transactions, sleeper, clock, source, base, options);
    }

    /** True when a run of {@code source} stored the item {@code itemKey} before. */
    public boolean fetched(String source, String itemKey) {
        return fetchedSha256(source, itemKey).isPresent();
    }

    /** The SHA-256 of the body stored the first time a run of {@code source} fetched {@code itemKey}. */
    public Optional<String> fetchedSha256(String source, String itemKey) {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(itemKey, "itemKey");
        return jdbc.sql("SELECT artefact_sha256 FROM ledger_fetches WHERE source = ? AND item_key = ?")
                .params(source, itemKey)
                .query(String.class)
                .optional();
    }
}
