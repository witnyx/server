package com.witnyx.cloud.archiver;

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
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CancellationException;

/**
 * Snapshots each source into evidence (spec sections 6.3 and 7, rulings 2 and 11). Every snapshot is a
 * {@code source_snapshot} entry on the system chain whose {@code body} artefact holds the exact bytes served, also
 * when they fail validation. A source that delivered no body after {@code attempts} tries is a
 * {@code source_unavailable} entry, so gaps in coverage are recorded rather than hidden. Its {@code failure} is a
 * {@link Failure} wire name: the fetch's own (a fetch that threw something other than a {@code FetchException} is
 * {@code network}), or {@code not_stored} when a body was fetched but could not be validated or stored.
 * <p>
 * Feed bodies and headers never reach a log line or an exception message; only the {@code Content-Type}, cut to
 * 200 characters, goes into evidence.
 */
@Service
public class Archiver {

    private static final Logger LOG = LoggerFactory.getLogger(Archiver.class);

    private static final String ACCEPT = "application/json";
    private static final String ACTOR = "system";
    private static final int MAX_SUBJECT_TEXT = 200;

    private final ArchiverProperties properties;
    private final FeedFetcher fetcher;
    private final ArtefactStore store;
    private final EvidenceLog evidence;
    private final Sleeper sleeper;

    public Archiver(ArchiverProperties properties, FeedFetcher fetcher, ArtefactStore store, EvidenceLog evidence,
                    Sleeper sleeper) {
        this.properties = Objects.requireNonNull(properties, "properties");
        this.fetcher = Objects.requireNonNull(fetcher, "fetcher");
        this.store = Objects.requireNonNull(store, "store");
        this.evidence = Objects.requireNonNull(evidence, "evidence");
        this.sleeper = Objects.requireNonNull(sleeper, "sleeper");
    }

    /**
     * Snapshots every configured source in order and returns the entries written. A source whose snapshot throws
     * (for example, the database or the disk failed) is logged and skipped, and the next source still runs. An
     * interrupt stops the run: the entries written so far are returned and the interrupt flag stays set.
     */
    public List<EvidenceEntry> runAll() {
        List<EvidenceEntry> written = new ArrayList<>();
        for (SourceDefinition source : properties.sources()) {
            try {
                written.add(snapshot(source));
            } catch (CancellationException e) {
                LOG.warn("archiver: interrupted during {}; the run stops", source.id());
                break;
            } catch (RuntimeException e) {
                LOG.error("archiver: {} failed ({}); continuing with the next source",
                        source.id(), e.getClass().getName());
            }
        }
        return List.copyOf(written);
    }

    /**
     * Fetches {@code source} up to {@code attempts} times, {@code retryDelay} apart, and records the outcome.
     * A refused URL is not retried: it is refused before the network is touched, so a retry cannot succeed. A fetch
     * that throws anything other than a {@code FetchException} is retried as {@code network}. A body that is
     * fetched but cannot be validated or stored is recorded as {@code not_stored} after that try.
     *
     * @return the {@code source_snapshot} or {@code source_unavailable} entry
     * @throws CancellationException when the thread is interrupted; nothing is recorded for the source then, and
     *                               the interrupt flag stays set
     */
    public EvidenceEntry snapshot(SourceDefinition source) {
        Objects.requireNonNull(source, "source");
        String failure = null;
        Integer failureStatus = null;
        int attempt = 0;
        while (attempt < properties.attempts()) {
            if (attempt > 0) {
                pause();
            }
            attempt++;
            FetchResult result;
            try {
                result = fetcher.fetch(source.url(), ACCEPT, source.maxBytes());
            } catch (FetchException e) {
                if (Thread.currentThread().isInterrupted()) {
                    throw interrupted();
                }
                failure = e.wireName();
                failureStatus = e.status();
                LOG.warn("archiver: {} attempt {} of {} failed ({})",
                        source.id(), attempt, properties.attempts(), describe(failure, failureStatus));
                if (e.kind() == FetchException.Kind.REFUSED_URL) {
                    break;
                }
                continue;
            } catch (RuntimeException e) {
                if (Thread.currentThread().isInterrupted()) {
                    throw interrupted();
                }
                failure = Failure.NETWORK.wireName();
                failureStatus = null;
                LOG.warn("archiver: {} attempt {} of {} failed (unexpected {})",
                        source.id(), attempt, properties.attempts(), e.getClass().getName());
                continue;
            }
            return recordSnapshot(source, result, attempt);
        }
        return recordUnavailable(source, failure, failureStatus, attempt);
    }

    private EvidenceEntry recordSnapshot(SourceDefinition source, FetchResult result, int attempts) {
        byte[] body = result.body();
        SnapshotValidator.Result validation;
        String sha256;
        try {
            validation = SnapshotValidator.validate(body, source);
            sha256 = store.put(body);
        } catch (RuntimeException e) {
            LOG.error("archiver: {} snapshot not stored ({}); recorded as unavailable",
                    source.id(), e.getClass().getName());
            return recordUnavailable(source, Failure.NOT_STORED.wireName(), result.status(), attempts);
        }
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("source", source.id());
        subject.put("url", source.url().toString());
        subject.put("httpStatus", result.status());
        subject.put("contentType", cut(result.contentType()));
        subject.put("bytes", body.length);
        subject.put("validation", validation.validation());
        subject.put("itemCount", validation.itemCount());
        subject.put("attempts", attempts);
        EvidenceEntry entry = evidence.append(evidence.systemChainId(), EvidenceType.SOURCE_SNAPSHOT, subject,
                List.of(new ArtefactRef("body", sha256)), ACTOR);
        LOG.info("archiver: {} snapshot recorded as system entry {} ({} bytes, {}, {} attempt(s))",
                source.id(), entry.seq(), body.length, validation.validation(), attempts);
        return entry;
    }

    private EvidenceEntry recordUnavailable(SourceDefinition source, String failure, Integer httpStatus,
                                            int attempts) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("source", source.id());
        subject.put("url", source.url().toString());
        subject.put("failure", failure);
        subject.put("httpStatus", httpStatus);
        subject.put("attempts", attempts);
        EvidenceEntry entry = evidence.append(evidence.systemChainId(), EvidenceType.SOURCE_UNAVAILABLE, subject,
                List.of(), ACTOR);
        LOG.warn("archiver: {} unavailable after {} attempt(s) ({}), recorded as system entry {}",
                source.id(), attempts, describe(failure, httpStatus), entry.seq());
        return entry;
    }

    private void pause() {
        try {
            sleeper.sleep(properties.retryDelay());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw interrupted();
        }
    }

    /**
     * Outside text in a subject is cut to at most 200 characters (Global Constraints), never inside a surrogate
     * pair, so the canonical JSON stays valid.
     */
    static String cut(String text) {
        if (text == null || text.length() <= MAX_SUBJECT_TEXT) {
            return text;
        }
        boolean splitsPair = Character.isHighSurrogate(text.charAt(MAX_SUBJECT_TEXT - 1));
        return text.substring(0, splitsPair ? MAX_SUBJECT_TEXT - 1 : MAX_SUBJECT_TEXT);
    }

    /** The failure as a fixed word plus the status, for log lines: never response text. */
    private static String describe(String failure, Integer httpStatus) {
        return httpStatus == null ? failure : failure + " " + httpStatus;
    }

    private static CancellationException interrupted() {
        return new CancellationException("archiver interrupted");
    }
}
