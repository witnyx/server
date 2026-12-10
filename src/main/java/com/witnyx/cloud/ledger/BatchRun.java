package com.witnyx.cloud.ledger;

import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.feeds.Failure;
import com.witnyx.cloud.feeds.FeedFetcher;
import com.witnyx.cloud.feeds.FetchException;
import com.witnyx.cloud.feeds.FetchResult;
import com.witnyx.cloud.time.Sleeper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CancellationException;

/**
 * One batch snapshot in progress, from {@link BatchRecorder#start}: each {@link #get} or {@link #post} fetches one
 * item and stores its body, and {@link #finish} records the run. Not a bean, and used by one thread.
 * <ul>
 *   <li>Before every item but the first, the run waits {@code interval}. An item is tried up to {@code attempts}
 *       times, {@code retryDelay} apart, but only after {@code network}, {@code timeout} or an HTTP 5xx.
 *       {@code refused_url}, {@code too_large} and any other status are the source's answer and are not tried
 *       again. A fetch that throws something other than a {@code FetchException} is tried again as
 *       {@code network}, as in the archiver.</li>
 *   <li>A body that cannot be stored is {@code not_stored} after that try, as in the archiver. A POST stores its
 *       request body before sending it; if that fails, the item is {@code not_stored} and nothing is sent.</li>
 *   <li>An interrupt ends the run with a {@link CancellationException}: nothing is recorded, the interrupt flag
 *       stays set, and every later call is refused.</li>
 *   <li>Log lines name the source, the item's number in the run, counts and failure words: never a URL, a key, a
 *       body or a header.</li>
 * </ul>
 */
public final class BatchRun {

    private static final Logger LOG = LoggerFactory.getLogger(BatchRun.class);

    private static final String ACTOR = "system";
    private static final String GET = "GET";
    private static final String POST = "POST";

    /** How many failed items in a row a snapshotter takes as an outage of the source. */
    public static final int MAX_FAILED_IN_A_ROW = 5;

    private enum State { OPEN, FINISHED, CANCELLED }

    /**
     * An item as the manifest records it and, when its body was stored, the time it was. The body is not kept: the
     * caller has it, and a history run may store hundreds of files of megabytes each.
     */
    private record Done(Manifest.Item item, Instant fetchedAt) {
    }

    private final FeedFetcher fetcher;
    private final ArtefactStore store;
    private final EvidenceLog evidence;
    private final JdbcClient jdbc;
    private final TransactionTemplate transactions;
    private final Sleeper sleeper;
    private final Clock clock;
    private final String source;
    private final URI base;
    private final BatchRecorder.BatchOptions options;

    private final Map<String, String> context = new TreeMap<>();
    private final List<Done> items = new ArrayList<>();
    private final Set<String> keys = new HashSet<>();
    private State state = State.OPEN;
    private int failedInARow;

    BatchRun(FeedFetcher fetcher, ArtefactStore store, EvidenceLog evidence, JdbcClient jdbc,
             TransactionTemplate transactions, Sleeper sleeper, Clock clock, String source, URI base,
             BatchRecorder.BatchOptions options) {
        this.fetcher = fetcher;
        this.store = store;
        this.evidence = evidence;
        this.jdbc = jdbc;
        this.transactions = transactions;
        this.sleeper = sleeper;
        this.clock = clock;
        this.source = source;
        this.base = base;
        this.options = options;
    }

    /**
     * GETs one item.
     *
     * @param at the item's "as of", for the manifest, or null
     * @throws IllegalArgumentException for a key that is not 1 to 300 of {@code [A-Za-z0-9._:@+/-]} or was used in
     *                                  this run, an {@code at} that is not 1 to 64 of {@code [0-9A-Za-z:.+-]}, a URL
     *                                  off the base's scheme, host and port, or a header the fetcher refuses; before
     *                                  any network, and nothing is recorded for the item
     * @throws IllegalStateException    after {@link #finish} or a cancellation
     * @throws CancellationException    when the thread is interrupted
     */
    public BatchItemResult get(String key, URI url, Map<String, String> headers, String at) {
        checkOpen();
        checkItem(key, url, headers);
        if (at != null && !Manifest.AT.matcher(at).matches()) {
            throw new IllegalArgumentException("at must be 1 to 64 of [0-9A-Za-z:.+-]");
        }
        waitBeforeItem();
        return fetchItem(key, GET, url, at, null, null, null, headers);
    }

    /**
     * POSTs {@code body} as {@code contentType} for one item, after storing it as the item's request body.
     *
     * @throws IllegalArgumentException as for {@link #get}, and for a content type the fetcher refuses
     * @throws IllegalStateException    after {@link #finish} or a cancellation
     * @throws CancellationException    when the thread is interrupted
     */
    public BatchItemResult post(String key, URI url, String contentType, byte[] body, Map<String, String> headers) {
        checkOpen();
        checkItem(key, url, headers);
        Objects.requireNonNull(contentType, "contentType");
        Objects.requireNonNull(body, "body");
        waitBeforeItem();
        int number = items.size() + 1;
        String requestSha256;
        try {
            requestSha256 = store.put(body);
        } catch (RuntimeException e) {
            if (Thread.currentThread().isInterrupted()) {
                throw cancel();
            }
            LOG.error("ledger: {} item {} request body not stored ({}); recorded as {}",
                    source, number, e.getClass().getName(), Failure.NOT_STORED.wireName());
            return add(new BatchItemResult(key, POST, url, null, null, null, null, null, Failure.NOT_STORED, null),
                    null);
        }
        return fetchItem(key, POST, url, null, contentType, body, requestSha256, headers);
    }

    /**
     * How many items in a row failed so far: a stored item sets it back to zero. A snapshotter asks
     * {@link #failing()} after each item, to stop asking a source that is down.
     */
    public int failedInARow() {
        return failedInARow;
    }

    /** True once {@value #MAX_FAILED_IN_A_ROW} items in a row have failed. */
    public boolean failing() {
        return failedInARow >= MAX_FAILED_IN_A_ROW;
    }

    /**
     * Sets a member of the manifest's {@code context}, for example the query a run answered; a second call with
     * the same name replaces the value.
     *
     * @throws IllegalArgumentException for a name outside {@code [A-Za-z][A-Za-z0-9._-]{0,63}}, or a value longer
     *                                  than 1024 characters or holding a lone surrogate
     * @throws IllegalStateException    after {@link #finish} or a cancellation
     */
    public void context(String name, String value) {
        checkState();
        Manifest.checkContext(name, value);
        context.put(name, value);
    }

    /**
     * Records the run: the manifest artefact, then in one transaction one {@code source_snapshot} entry on the
     * system chain and a {@code ledger_fetches} row for each stored item whose key has none yet. The subject is
     * {@code source}, {@code url} (the base), {@code items}, {@code stored}, {@code failed} and {@code validation}
     * ({@code ok} when no item failed, otherwise {@code partial}); the one artefact is {@code manifest}. A run is
     * finished once, also when this throws.
     *
     * @return the entry, or empty when the run fetched no item; nothing is written then
     * @throws IllegalStateException when the run is already finished or was cancelled
     * @throws CancellationException when the thread is interrupted; nothing is recorded
     */
    public Optional<EvidenceEntry> finish() {
        checkOpen();
        state = State.FINISHED;
        if (items.isEmpty()) {
            LOG.info("ledger: {} run fetched no item; nothing recorded", source);
            return Optional.empty();
        }
        List<Manifest.Item> manifestItems = new ArrayList<>(items.size());
        for (Done done : items) {
            manifestItems.add(done.item());
        }
        Manifest manifest = new Manifest(source, context, manifestItems);
        String manifestSha256 = store.put(manifest.canonical().getBytes(StandardCharsets.UTF_8));
        long stored = items.stream().filter(done -> done.item().sha256() != null).count();
        long failed = items.size() - stored;
        String validation = failed == 0 ? "ok" : "partial";
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("source", source);
        subject.put("url", base.toString());
        subject.put("items", items.size());
        subject.put("stored", stored);
        subject.put("failed", failed);
        subject.put("validation", validation);
        EvidenceEntry entry = transactions.execute(status -> {
            EvidenceEntry appended = evidence.append(evidence.systemChainId(), EvidenceType.SOURCE_SNAPSHOT,
                    subject, List.of(new ArtefactRef("manifest", manifestSha256)), ACTOR);
            for (Done done : items) {
                if (done.item().sha256() != null) {
                    jdbc.sql("""
                            INSERT INTO ledger_fetches (source, item_key, artefact_sha256, system_seq, fetched_at)
                            VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING""")
                            .params(source, done.item().key(), done.item().sha256(), appended.seq(),
                                    OffsetDateTime.ofInstant(done.fetchedAt(), ZoneOffset.UTC))
                            .update();
                }
            }
            return appended;
        });
        Objects.requireNonNull(entry, "entry");
        LOG.info("ledger: {} batch recorded as system entry {} ({} items, {} stored, {} failed, {})",
                source, entry.seq(), items.size(), stored, failed, validation);
        return Optional.of(entry);
    }

    private BatchItemResult fetchItem(String key, String method, URI url, String at, String contentType,
                                      byte[] requestBody, String requestSha256, Map<String, String> headers) {
        int number = items.size() + 1;
        Failure failure = null;
        Integer httpStatus = null;
        int attempt = 0;
        while (attempt < options.attempts()) {
            if (attempt > 0) {
                pause(options.retryDelay());
            }
            attempt++;
            FetchResult result;
            try {
                result = requestBody == null
                        ? fetcher.fetch(url, options.accept(), options.maxBytes(), headers)
                        : fetcher.post(url, contentType, requestBody, options.accept(), options.maxBytes(), headers);
            } catch (FetchException e) {
                if (Thread.currentThread().isInterrupted()) {
                    throw cancel();
                }
                failure = e.failure();
                httpStatus = e.status();
                LOG.warn("ledger: {} item {} attempt {} of {} failed ({})",
                        source, number, attempt, options.attempts(), describe(failure, httpStatus));
                if (!worthRetrying(e)) {
                    break;
                }
                continue;
            } catch (IllegalArgumentException e) {
                // the fetcher refused an argument (a header) before any network: the caller's error, not the source's
                throw e;
            } catch (RuntimeException e) {
                if (Thread.currentThread().isInterrupted()) {
                    throw cancel();
                }
                failure = Failure.NETWORK;
                httpStatus = null;
                LOG.warn("ledger: {} item {} attempt {} of {} failed (unexpected {})",
                        source, number, attempt, options.attempts(), e.getClass().getName());
                continue;
            }
            return storeBody(key, method, url, at, requestSha256, result, number);
        }
        LOG.warn("ledger: {} item {} failed after {} attempt(s) ({})",
                source, number, attempt, describe(failure, httpStatus));
        return add(new BatchItemResult(key, method, url, at, requestSha256, null, null, httpStatus, failure, null),
                null);
    }

    private BatchItemResult storeBody(String key, String method, URI url, String at, String requestSha256,
                                      FetchResult result, int number) {
        byte[] body = result.body();
        String sha256;
        try {
            sha256 = store.put(body);
        } catch (RuntimeException e) {
            if (Thread.currentThread().isInterrupted()) {
                throw cancel();
            }
            LOG.error("ledger: {} item {} body not stored ({}); recorded as {}",
                    source, number, e.getClass().getName(), Failure.NOT_STORED.wireName());
            return add(new BatchItemResult(key, method, url, at, requestSha256, null, null, result.status(),
                    Failure.NOT_STORED, null), null);
        }
        return add(new BatchItemResult(key, method, url, at, requestSha256, sha256, body.length, result.status(),
                null, body), clock.instant().truncatedTo(ChronoUnit.MILLIS));
    }

    private BatchItemResult add(BatchItemResult result, Instant fetchedAt) {
        Manifest.Item item;
        try {
            item = result.item();
        } catch (IllegalArgumentException e) {
            // a value from outside that the manifest refuses must not cost the run its record: keep the item as a
            // failure with only the values the caller chose (the key, method, URL and "at" were checked on the way in)
            LOG.error("ledger: {} item {} could not be written as a manifest item ({}); recorded as {}",
                    source, items.size() + 1, e.getClass().getName(), Failure.NETWORK.wireName());
            result = new BatchItemResult(result.key(), result.method(), result.url(), result.at(), null, null, null,
                    null, Failure.NETWORK, null);
            item = result.item();
            fetchedAt = null;
        }
        items.add(new Done(item, fetchedAt));
        keys.add(result.key());
        failedInARow = result.failure() == null ? 0 : failedInARow + 1;
        return result;
    }

    /** Only the network, a timeout or the server's own error can turn out differently on another try. */
    private static boolean worthRetrying(FetchException e) {
        return switch (e.kind()) {
            case NETWORK, TIMEOUT -> true;
            case HTTP_STATUS -> e.status() != null && e.status() >= 500;
            case REFUSED_URL, TOO_LARGE -> false;
        };
    }

    private void checkItem(String key, URI url, Map<String, String> headers) {
        if (key == null || !Manifest.KEY.matcher(key).matches()) {
            throw new IllegalArgumentException("key must be 1 to 300 of [A-Za-z0-9._:@+/-]");
        }
        if (keys.contains(key)) {
            throw new IllegalArgumentException("the key was already used in this run");
        }
        Objects.requireNonNull(url, "url");
        Objects.requireNonNull(headers, "headers");
        boolean onBase = url.getScheme() != null && url.getScheme().equalsIgnoreCase(base.getScheme())
                && url.getHost() != null && url.getHost().equalsIgnoreCase(base.getHost())
                && url.getPort() == base.getPort() && url.getRawUserInfo() == null;
        if (!onBase) {
            throw new IllegalArgumentException("the URL is not on the run's base scheme, host and port");
        }
    }

    private void waitBeforeItem() {
        if (!items.isEmpty()) {
            pause(options.interval());
        }
    }

    /** Waits through the sleeper; a zero wait is skipped. */
    private void pause(Duration duration) {
        if (duration.isZero()) {
            return;
        }
        try {
            sleeper.sleep(duration);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw cancel();
        }
    }

    /** Refuses a finished or cancelled run, and cancels the run when the thread is interrupted. */
    private void checkOpen() {
        checkState();
        if (Thread.currentThread().isInterrupted()) {
            throw cancel();
        }
    }

    private void checkState() {
        if (state == State.FINISHED) {
            throw new IllegalStateException("the run is already finished");
        }
        if (state == State.CANCELLED) {
            throw new IllegalStateException("the run was cancelled");
        }
    }

    private CancellationException cancel() {
        state = State.CANCELLED;
        LOG.warn("ledger: {} interrupted after {} item(s); the run stops and records nothing", source, items.size());
        return new CancellationException("ledger batch interrupted");
    }

    /** The failure as a fixed word plus the status, for log lines: never response text. */
    private static String describe(Failure failure, Integer httpStatus) {
        return httpStatus == null ? failure.wireName() : failure.wireName() + " " + httpStatus;
    }
}
