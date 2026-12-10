package com.witnyx.cloud.ledger;

import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Derives observations from recorded system-chain entries (rulings 16 and 25): fetch first, derive later, once per
 * entry and in seq order. Each entry is processed in its own transaction, and gets {@code ledger_inputs} rows:
 * <ul>
 *   <li>{@code entry:<seq>} (kind {@code entry}), for every entry, whatever its type, written last. It moves the
 *       cursor ({@link LedgerStore#lastProcessedSeq()}) past the entry, so a {@code source_unavailable} entry, or a
 *       snapshot of a source without a parser, is {@code ok} with 0 observations. It is {@code rejected} only when
 *       the entry's documents cannot be listed: a snapshot with neither a {@code body} nor a {@code manifest}
 *       artefact, a manifest missing from the store ({@link Rejection#MISSING_ARTEFACT}), or one that does not read
 *       back as this source's manifest ({@link Rejection#UNEXPECTED_SHAPE});</li>
 *   <li>{@code system:<seq>} (kind {@code document}), for the {@code body} of a single-body snapshot: rejected
 *       {@link Rejection#SNAPSHOT_NOT_OK} unless the subject's {@code validation} is {@code ok};</li>
 *   <li>{@code system:<seq>:<item key>} (kind {@code document}), for each stored item of a batch snapshot, in
 *       manifest order. A batch's {@code validation} is {@code partial} when an item failed, but its stored items
 *       are good documents; failed items have no body and no row.</li>
 * </ul>
 * A document missing from the store is {@link Rejection#MISSING_ARTEFACT}; a parser's
 * {@link LedgerRejectedException} rejects that document only, and so does an {@code IllegalArgumentException} from
 * a parser, which reading the same bytes again cannot change. Any other {@code RuntimeException} rolls the entry back
 * and stops the build there, so the next build tries that entry again. Feed text never reaches a log line.
 */
@Service
public class LedgerBuilder {

    private static final Logger LOG = LoggerFactory.getLogger(LedgerBuilder.class);

    private static final int PAGE = 1000;
    private static final Pattern SOURCE = Pattern.compile("[a-z0-9-]{1,40}");
    /** The source recorded for an entry whose subject names none that the table accepts. */
    private static final String NO_SOURCE = "none";
    private static final String ENTRY = "entry";
    private static final String DOCUMENT = "document";

    private final EvidenceLog evidence;
    private final ArtefactStore store;
    private final LedgerStore ledger;
    private final Map<String, SourceParser> parsers;
    private final TransactionTemplate transactions;

    /** @throws IllegalStateException when two parsers read the same snapshot source */
    public LedgerBuilder(EvidenceLog evidence, ArtefactStore store, LedgerStore ledger, List<SourceParser> parsers,
                         PlatformTransactionManager transactionManager) {
        this.evidence = Objects.requireNonNull(evidence, "evidence");
        this.store = Objects.requireNonNull(store, "store");
        this.ledger = Objects.requireNonNull(ledger, "ledger");
        this.transactions = new TransactionTemplate(Objects.requireNonNull(transactionManager, "transactionManager"));
        Map<String, SourceParser> bySource = new HashMap<>();
        for (SourceParser parser : parsers) {
            if (bySource.putIfAbsent(parser.snapshotSource(), parser) != null) {
                throw new IllegalStateException("two ledger parsers for one snapshot source");
            }
        }
        this.parsers = Map.copyOf(bySource);
    }

    /**
     * Processes every system-chain entry after {@link LedgerStore#lastProcessedSeq()}, reading the chain in pages of
     * at most 1,000 entries.
     *
     * @return the observations added (rows a duplicate did not skip)
     */
    public int buildPending() {
        long chain = evidence.systemChainId();
        long first = ledger.lastProcessedSeq() + 1;
        long next = first;
        int added = 0;
        while (true) {
            List<EvidenceEntry> page = evidence.entries(chain, next, PAGE);
            for (EvidenceEntry entry : page) {
                try {
                    added += Objects.requireNonNull(transactions.execute(status -> process(entry)));
                } catch (RuntimeException e) {
                    LOG.error("ledger: system entry {} could not be processed ({}); the build stops here and "
                            + "retries it next time", entry.seq(), e.getClass().getName());
                    return added;
                }
                next = entry.seq() + 1;
            }
            if (page.size() < PAGE) {
                break;
            }
        }
        if (next > first) {
            LOG.info("ledger: built system entries {} to {}: {} new observations", first, next - 1, added);
        }
        return added;
    }

    private int process(EvidenceEntry entry) {
        String source = sourceOf(entry);
        SourceParser parser = entry.type() == EvidenceType.SOURCE_SNAPSHOT ? parsers.get(source) : null;
        if (parser == null) {
            recordEntry(entry, source, null, 0);
            return 0;
        }
        Optional<ArtefactRef> body = artefact(entry, "body");
        if (body.isPresent()) {
            return processBody(entry, source, parser, body.get().sha256());
        }
        Optional<ArtefactRef> manifest = artefact(entry, "manifest");
        if (manifest.isPresent()) {
            return processManifest(entry, source, parser, manifest.get().sha256());
        }
        rejectEntry(entry, source, Rejection.MISSING_ARTEFACT);
        return 0;
    }

    private int processBody(EvidenceEntry entry, String source, SourceParser parser, String sha256) {
        Outcome outcome = "ok".equals(entry.subject().get("validation"))
                ? parse(parser, entry, source, sha256, null, null, Map.of())
                : Outcome.rejected(Rejection.SNAPSHOT_NOT_OK);
        int added = recordDocument("system:" + entry.seq(), entry, source, outcome);
        recordEntry(entry, source, null, outcome.observations().size());
        warnIfRejected(entry, source, outcome.rejection() == null ? 0 : 1, 1);
        return added;
    }

    private int processManifest(EvidenceEntry entry, String source, SourceParser parser, String sha256) {
        Optional<byte[]> bytes = store.get(sha256);
        if (bytes.isEmpty()) {
            rejectEntry(entry, source, Rejection.MISSING_ARTEFACT);
            return 0;
        }
        Manifest manifest;
        try {
            manifest = Manifest.parse(bytes.get());
        } catch (IllegalArgumentException e) {
            rejectEntry(entry, source, Rejection.UNEXPECTED_SHAPE);
            return 0;
        }
        if (!manifest.source().equals(source)) {
            rejectEntry(entry, source, Rejection.UNEXPECTED_SHAPE);
            return 0;
        }
        int added = 0;
        int derived = 0;
        int documents = 0;
        int rejected = 0;
        for (Manifest.Item item : manifest.items()) {
            if (item.sha256() == null) {
                continue;
            }
            Outcome outcome = parse(parser, entry, source, item.sha256(), item.key(), item.at(), manifest.context());
            added += recordDocument("system:" + entry.seq() + ":" + item.key(), entry, source, outcome);
            derived += outcome.observations().size();
            documents++;
            rejected += outcome.rejection() == null ? 0 : 1;
        }
        recordEntry(entry, source, null, derived);
        warnIfRejected(entry, source, rejected, documents);
        return added;
    }

    /** Reads one stored document. A missing artefact or a parser's refusal is that document's rejection. */
    private Outcome parse(SourceParser parser, EvidenceEntry entry, String source, String sha256, String itemKey,
                          String itemAt, Map<String, String> context) {
        Optional<byte[]> body = store.get(sha256);
        if (body.isEmpty()) {
            return Outcome.rejected(Rejection.MISSING_ARTEFACT);
        }
        ParseInput input = new ParseInput(source, entry.seq(), entry.recordedAt(), sha256, body.get(), itemKey,
                itemAt, context);
        try {
            return new Outcome(null, List.copyOf(parser.parse(input)));
        } catch (LedgerRejectedException e) {
            return Outcome.rejected(e.rejection());
        } catch (IllegalArgumentException e) {
            LOG.warn("ledger: system entry {} ({}): the parser refused a value ({}); the document is rejected",
                    entry.seq(), source, e.getClass().getName());
            return Outcome.rejected(Rejection.UNEXPECTED_SHAPE);
        }
    }

    private int recordDocument(String inputKey, EvidenceEntry entry, String source, Outcome outcome) {
        long inputId = ledger.recordInput(inputKey, DOCUMENT, source, entry.seq(), outcome.rejection(),
                outcome.observations().size());
        return ledger.insert(inputId, entry.seq(), outcome.observations());
    }

    private void recordEntry(EvidenceEntry entry, String source, Rejection rejection, int observations) {
        ledger.recordInput("entry:" + entry.seq(), ENTRY, source, entry.seq(), rejection, observations);
    }

    private void rejectEntry(EvidenceEntry entry, String source, Rejection rejection) {
        recordEntry(entry, source, rejection, 0);
        LOG.warn("ledger: system entry {} ({}) rejected ({})", entry.seq(), source, rejection.reason());
    }

    private static void warnIfRejected(EvidenceEntry entry, String source, int rejected, int documents) {
        if (rejected > 0) {
            LOG.warn("ledger: system entry {} ({}): {} of {} documents rejected", entry.seq(), source, rejected,
                    documents);
        }
    }

    /** The subject's {@code source} when the table accepts it as one, otherwise {@code none}. */
    private static String sourceOf(EvidenceEntry entry) {
        return entry.subject().get("source") instanceof String source && SOURCE.matcher(source).matches()
                ? source
                : NO_SOURCE;
    }

    private static Optional<ArtefactRef> artefact(EvidenceEntry entry, String name) {
        return entry.artefacts().stream().filter(ref -> ref.name().equals(name)).findFirst();
    }

    /** What one document gave: its observations, or the reason it gave none. */
    private record Outcome(Rejection rejection, List<Observation> observations) {

        static Outcome rejected(Rejection rejection) {
            return new Outcome(rejection, List.of());
        }
    }
}
