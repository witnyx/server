package com.witnyx.cloud.dossier;

import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.json.CanonicalJson;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Each system source's coverage in a period (ruling 8), read from the system chain. Only {@code source_snapshot}
 * and {@code source_unavailable} entries whose {@code source} is one of {@link #SOURCES} are read; times are the
 * entries' {@code recordedAt}, and entries are taken in time order (then seq order), not seq order alone, so a
 * clock that stepped back cannot invent a gap. The period is [{@code from}, {@code to}), both cut to milliseconds.
 * <ul>
 *   <li>A counting snapshot is a {@code source_snapshot} whose {@code validation} is {@code ok} or
 *       {@code partial}. {@code snapshots} counts those in the period.</li>
 *   <li>The first snapshot is the earliest counting snapshot recorded at or before {@code to}: a snapshot after
 *       the period says nothing about it.</li>
 *   <li>{@code missed}, for the archiver's sources {@code cisa-kev} and {@code enisa-kev} only: the neighbours
 *       are the last counting snapshot before {@code from} (or {@code from} itself when there is none), the
 *       counting snapshots in the period, and {@code to}. Two neighbours further apart than 6 hours plus 2 hours,
 *       strictly, are a gap from one to the other; so a gap can start before the period. Such a source with no
 *       counting snapshot at or before {@code to} has one gap from {@code from} to {@code to}, however short the
 *       period. The batch sources write no entry on a day with nothing to ask, so they have no missed gaps.</li>
 *   <li>{@code unavailable}: each {@code source_unavailable} entry in the period. {@code invalid}: each snapshot in
 *       the period whose {@code validation} is anything but {@code ok} or {@code partial}, or absent.
 *       {@code partial}: each counting snapshot in the period whose {@code validation} is {@code partial}, or
 *       whose not-asked count is above zero. Each is a gap from and to the entry's time.</li>
 *   <li>A batch source's counting snapshot in the period has its manifest read, the {@code context} object only:
 *       the not-asked count is the sum of its {@link #NOT_ASKED} members, a missing member counting 0. A partial
 *       gap carries that count and the subject's {@code failed}.</li>
 * </ul>
 * Gaps are ordered by their start, then kind in the order {@code missed}, {@code unavailable}, {@code partial},
 * {@code invalid}, then seq. A manifest that is not in the store, does not read, or holds a not-asked value that
 * is not a count stops the dossier: {@code IllegalStateException("snapshot manifest missing")}, fixed text, since
 * manifests hold feed text.
 */
@Service
public class SourceCoverageReader {

    /** The system sources, in the order a dossier shows them. */
    public static final List<String> SOURCES =
            List.of("cisa-kev", "enisa-kev", "kev-history", "osv", "ghsa-history", "euvd", "nvd");

    /** How much later than expected an archiver snapshot may come before the interval counts as missed. */
    static final Duration TOLERANCE = Duration.ofHours(2);

    /** The manifest context members that count what a batch run did not ask, written by the snapshotters. */
    static final List<String> NOT_ASKED =
            List.of("incomplete-cves", "cves-not-asked", "records-not-asked", "advisories-not-asked");

    static final int PAGE_SIZE = 1000;

    static final String MISSED = "missed";
    static final String UNAVAILABLE = "unavailable";
    static final String PARTIAL = "partial";
    static final String INVALID = "invalid";

    private static final String OK = "ok";
    private static final String MANIFEST = "manifest";
    private static final List<String> KINDS = List.of(MISSED, UNAVAILABLE, PARTIAL, INVALID);
    private static final Pattern COUNT = Pattern.compile("[0-9]{1,18}");

    /** A canonical manifest starts with its context, since RFC 8785 sorts the keys, and goes on with its items. */
    private static final byte[] CONTEXT_START = "{\"context\":".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ITEMS_START = ",\"items\":".getBytes(StandardCharsets.US_ASCII);

    /** The archiver runs every six hours and writes an entry on every run; the batch sources have no schedule. */
    private static final Map<String, Duration> EXPECTED = Map.of(
            "cisa-kev", Duration.ofHours(6),
            "enisa-kev", Duration.ofHours(6));

    /** The system sources each ledger source is derived from. */
    private static final Map<String, List<String>> FEEDS = Map.of(
            "cisa-kev", List.of("cisa-kev", "kev-history"),
            "enisa-kev", List.of("enisa-kev"),
            "osv", List.of("osv"),
            "ghsa", List.of("ghsa-history"),
            "euvd", List.of("euvd"),
            "nvd", List.of("nvd"));

    private static final Comparator<EvidenceEntry> BY_TIME =
            Comparator.comparing(EvidenceEntry::recordedAt).thenComparingLong(EvidenceEntry::seq);
    private static final Comparator<CoverageGap> GAP_ORDER = Comparator.comparing(CoverageGap::from)
            .thenComparingInt(gap -> KINDS.indexOf(gap.kind()))
            .thenComparing(CoverageGap::seq, Comparator.nullsFirst(Comparator.naturalOrder()));

    private final EvidenceLog evidence;
    private final ArtefactStore store;
    private final int pageSize;

    @Autowired
    public SourceCoverageReader(EvidenceLog evidence, ArtefactStore store) {
        this(evidence, store, PAGE_SIZE);
    }

    /** As the public constructor, with a smaller page; tests use it to cross a page boundary. */
    SourceCoverageReader(EvidenceLog evidence, ArtefactStore store, int pageSize) {
        this.evidence = Objects.requireNonNull(evidence, "evidence");
        this.store = Objects.requireNonNull(store, "store");
        this.pageSize = pageSize;
    }

    /**
     * The coverage of every source in {@link #SOURCES}, in that order, over [{@code from}, {@code to}). Reads the
     * whole system chain from seq 1, a page at a time; an empty period ({@code from} equal to {@code to}) is
     * allowed.
     *
     * @throws IllegalArgumentException when {@code from} is after {@code to}; before anything is read
     * @throws IllegalStateException    when a batch run's manifest is missing or does not read
     */
    public List<SourceCoverage> coverage(Instant from, Instant to) {
        checkPeriod(from, to);
        long chain = evidence.systemChainId();
        List<EvidenceEntry> entries = new ArrayList<>();
        long next = 1;
        while (true) {
            List<EvidenceEntry> page = evidence.entries(chain, next, pageSize);
            entries.addAll(page);
            if (page.size() < pageSize) {
                break;
            }
            next = page.getLast().seq() + 1;
        }
        return compute(entries, store::get, from, to);
    }

    /**
     * The rules of the class comment over given entries, for {@link #coverage} and for tests.
     *
     * @param artefacts a manifest's bytes by SHA-256, empty when absent
     * @throws IllegalArgumentException when {@code from} is after {@code to}
     * @throws IllegalStateException    when a batch run's manifest is missing or does not read
     */
    static List<SourceCoverage> compute(List<EvidenceEntry> systemEntries,
                                        Function<String, Optional<byte[]>> artefacts, Instant from, Instant to) {
        checkPeriod(from, to);
        Objects.requireNonNull(systemEntries, "systemEntries");
        Objects.requireNonNull(artefacts, "artefacts");
        Map<String, List<EvidenceEntry>> bySource = new HashMap<>();
        for (EvidenceEntry entry : systemEntries) {
            boolean sourceEntry = entry.type() == EvidenceType.SOURCE_SNAPSHOT
                    || entry.type() == EvidenceType.SOURCE_UNAVAILABLE;
            if (sourceEntry && entry.subject().get("source") instanceof String source && SOURCES.contains(source)) {
                bySource.computeIfAbsent(source, key -> new ArrayList<>()).add(entry);
            }
        }
        Instant start = Dossier.millis(from);
        Instant end = Dossier.millis(to);
        List<SourceCoverage> coverage = new ArrayList<>(SOURCES.size());
        for (String source : SOURCES) {
            coverage.add(coverage(source, bySource.getOrDefault(source, List.of()), artefacts, start, end));
        }
        return List.copyOf(coverage);
    }

    /**
     * How often an archiver source is snapshotted when all is well: 6 hours for {@code cisa-kev} and
     * {@code enisa-kev}; empty for the batch sources, which have no missed gaps.
     *
     * @throws IllegalArgumentException for anything but one of {@link #SOURCES}
     */
    public static Optional<Duration> expectedInterval(String source) {
        if (source == null || !SOURCES.contains(source)) {
            throw new IllegalArgumentException("unknown source");
        }
        return Optional.ofNullable(EXPECTED.get(source));
    }

    /**
     * The system sources a ledger source is derived from: {@code cisa-kev} from {@code cisa-kev} and
     * {@code kev-history}, {@code ghsa} from {@code ghsa-history}, the others from the source of the same name.
     *
     * @throws IllegalArgumentException for anything but the ledger sources {@code cisa-kev}, {@code enisa-kev},
     *                                  {@code osv}, {@code ghsa}, {@code euvd} and {@code nvd}
     */
    public static List<String> systemSources(String ledgerSource) {
        List<String> sources = ledgerSource == null ? null : FEEDS.get(ledgerSource);
        if (sources == null) {
            throw new IllegalArgumentException("unknown source");
        }
        return sources;
    }

    private static SourceCoverage coverage(String source, List<EvidenceEntry> entries,
                                           Function<String, Optional<byte[]>> artefacts, Instant from, Instant to) {
        Optional<Duration> expected = expectedInterval(source);
        EvidenceEntry first = null;
        Instant before = null;
        List<Instant> snapshots = new ArrayList<>();
        List<CoverageGap> gaps = new ArrayList<>();
        for (EvidenceEntry entry : entries.stream().sorted(BY_TIME).toList()) {
            Instant at = entry.recordedAt();
            if (at.isAfter(to)) {
                break;
            }
            boolean counting = counting(entry);
            if (counting && first == null) {
                first = entry;
            }
            if (at.isBefore(from)) {
                if (counting) {
                    before = at;
                }
            } else if (at.isBefore(to)) {
                if (counting) {
                    snapshots.add(at);
                }
                CoverageGap gap = eventGap(entry, expected.isEmpty(), artefacts);
                if (gap != null) {
                    gaps.add(gap);
                }
            }
        }
        if (expected.isPresent()) {
            gaps.addAll(missed(first != null, before, snapshots, expected.get().plus(TOLERANCE), from, to));
        }
        gaps.sort(GAP_ORDER);
        return new SourceCoverage(source, first == null ? null : first.recordedAt(),
                first == null ? null : first.seq(), snapshots.size(), gaps);
    }

    /** An archiver source's missed gaps between neighbours, or over the whole period when it was never seen. */
    private static List<CoverageGap> missed(boolean seen, Instant before, List<Instant> snapshots, Duration longest,
                                            Instant from, Instant to) {
        if (!seen) {
            return List.of(missedGap(from, to));
        }
        List<CoverageGap> gaps = new ArrayList<>();
        Instant previous = before == null ? from : before;
        for (Instant at : snapshots) {
            if (Duration.between(previous, at).compareTo(longest) > 0) {
                gaps.add(missedGap(previous, at));
            }
            previous = at;
        }
        if (Duration.between(previous, to).compareTo(longest) > 0) {
            gaps.add(missedGap(previous, to));
        }
        return gaps;
    }

    private static boolean counting(EvidenceEntry entry) {
        Object validation = entry.subject().get("validation");
        return entry.type() == EvidenceType.SOURCE_SNAPSHOT && (OK.equals(validation) || PARTIAL.equals(validation));
    }

    /** The gap an entry in the period stands for, or null for a complete run. */
    private static CoverageGap eventGap(EvidenceEntry entry, boolean batch,
                                        Function<String, Optional<byte[]>> artefacts) {
        Instant at = entry.recordedAt();
        if (entry.type() == EvidenceType.SOURCE_UNAVAILABLE) {
            return new CoverageGap(UNAVAILABLE, at, at, entry.seq(), 0, 0);
        }
        if (!counting(entry)) {
            return new CoverageGap(INVALID, at, at, entry.seq(), 0, 0);
        }
        long batchFailed = batch ? batchFailed(entry) : 0;
        long notAsked = batch ? notAsked(entry, artefacts) : 0;
        if (!PARTIAL.equals(entry.subject().get("validation")) && notAsked == 0) {
            return null;
        }
        long failed = batch ? batchFailed
                : entry.subject().get("failed") instanceof Long count && count >= 0 ? count : 0;
        return new CoverageGap(PARTIAL, at, at, entry.seq(), failed, notAsked);
    }

    /**
     * A batch run's failed-item count. {@code BatchRun} always writes it as a whole number, so anything else is
     * not read as 0 (that would hide a gap); the dossier stops.
     */
    private static long batchFailed(EvidenceEntry entry) {
        if (entry.subject().get("failed") instanceof Long count && count >= 0) {
            return count;
        }
        throw manifestMissing();
    }

    /** The sum of the not-asked counts in a batch run's manifest context; a missing member counts 0. */
    private static long notAsked(EvidenceEntry entry, Function<String, Optional<byte[]>> artefacts) {
        ArtefactRef ref = entry.artefacts().stream().filter(a -> a.name().equals(MANIFEST)).findFirst()
                .orElseThrow(SourceCoverageReader::manifestMissing);
        byte[] manifest = artefacts.apply(ref.sha256()).orElseThrow(SourceCoverageReader::manifestMissing);
        Map<String, String> context = manifestContext(manifest);
        long sum = 0;
        for (String name : NOT_ASKED) {
            String value = context.get(name);
            if (value == null) {
                continue;
            }
            if (!COUNT.matcher(value).matches()) {
                throw manifestMissing();
            }
            sum += Long.parseLong(value);
        }
        return sum;
    }

    /**
     * The {@code context} of a manifest from its canonical bytes, without reading its items, which can run to
     * megabytes: the object after the opening <code>{"context":</code>, which must be followed by
     * <code>,"items":</code>, decoded as strict UTF-8 and read as canonical JSON whose values are all strings.
     *
     * @throws IllegalStateException {@code snapshot manifest missing} for anything else
     */
    static Map<String, String> manifestContext(byte[] manifest) {
        if (!startsWith(manifest, CONTEXT_START, 0)) {
            throw manifestMissing();
        }
        int start = CONTEXT_START.length;
        int end = objectEnd(manifest, start);
        if (end < 0 || !startsWith(manifest, ITEMS_START, end)) {
            throw manifestMissing();
        }
        Object tree;
        try {
            String text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(manifest, start, end - start))
                    .toString();
            tree = CanonicalJson.parse(text);
            if (!CanonicalJson.canonicalize(tree).equals(text)) {
                throw manifestMissing();
            }
        } catch (CharacterCodingException | IllegalArgumentException e) {
            throw manifestMissing();
        }
        if (!(tree instanceof Map<?, ?> members)) {
            throw manifestMissing();
        }
        Map<String, String> context = new LinkedHashMap<>();
        for (Map.Entry<?, ?> member : members.entrySet()) {
            if (!(member.getValue() instanceof String value)) {
                throw manifestMissing();
            }
            context.put((String) member.getKey(), value);
        }
        return context;
    }

    /**
     * The index just after the JSON object that starts at {@code start}, or -1 when there is none. Quotes,
     * backslashes and braces are ASCII, which never occurs inside a multi-byte UTF-8 sequence, so the bytes can be
     * scanned without decoding them; strings are skipped, with their escapes.
     */
    private static int objectEnd(byte[] bytes, int start) {
        if (start >= bytes.length || bytes[start] != '{') {
            return -1;
        }
        int depth = 0;
        boolean inString = false;
        for (int i = start; i < bytes.length; i++) {
            byte b = bytes[i];
            if (inString) {
                if (b == '\\') {
                    i++;
                } else if (b == '"') {
                    inString = false;
                }
            } else if (b == '"') {
                inString = true;
            } else if (b == '{') {
                depth++;
            } else if (b == '}' && --depth == 0) {
                return i + 1;
            }
        }
        return -1;
    }

    private static boolean startsWith(byte[] bytes, byte[] prefix, int at) {
        if (bytes.length - at < prefix.length) {
            return false;
        }
        for (int i = 0; i < prefix.length; i++) {
            if (bytes[at + i] != prefix[i]) {
                return false;
            }
        }
        return true;
    }

    private static CoverageGap missedGap(Instant from, Instant to) {
        return new CoverageGap(MISSED, from, to, null, 0, 0);
    }

    private static IllegalStateException manifestMissing() {
        return new IllegalStateException("snapshot manifest missing");
    }

    private static void checkPeriod(Instant from, Instant to) {
        Objects.requireNonNull(from, "from");
        Objects.requireNonNull(to, "to");
        if (Dossier.millis(from).isAfter(Dossier.millis(to))) {
            throw new IllegalArgumentException("from must not be after to");
        }
    }
}
