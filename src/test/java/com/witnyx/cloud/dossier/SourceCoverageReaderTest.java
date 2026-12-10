package com.witnyx.cloud.dossier;

import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ledger.Manifest;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

/**
 * The coverage rules of ruling 8, from hand-built system entries: no database. The period is two days, and every
 * time is given in hours from its start ({@link #at}). Entries are shaped as their writers shape them: the
 * archiver's {@code source_snapshot} ({@code cisa-kev}, {@code enisa-kev}) with a {@code body} and a
 * {@code validation} of {@code ok} or {@code invalid: ...}, and its {@code source_unavailable}; a batch run's
 * {@code source_snapshot} with {@code items}, {@code stored}, {@code failed}, a {@code validation} of {@code ok} or
 * {@code partial} and a {@code manifest} in the artefact map. Outside the period, where no manifest is read, a few
 * tests give a batch source an archiver-shaped entry.
 */
class SourceCoverageReaderTest {

    private static final Instant FROM = Instant.parse("2026-11-02T00:00:00Z");
    private static final Instant TO = FROM.plus(Duration.ofHours(48));
    private static final String BODY = "ab".repeat(32);
    private static final String ABSENT = "ef".repeat(32);
    private static final String SECRET = "SECRET-FEED-TEXT";

    /** The artefact store the rules read manifests from, and the hashes they asked for. */
    private final Map<String, byte[]> store = new HashMap<>();
    private final List<String> asked = new ArrayList<>();
    private long nextSeq = 100;

    private static Instant at(long hours) {
        return FROM.plus(Duration.ofHours(hours));
    }

    private Optional<byte[]> artefact(String sha256) {
        asked.add(sha256);
        return Optional.ofNullable(store.get(sha256));
    }

    private String stored(byte[] bytes) {
        String sha256 = Sha256.hex(bytes);
        store.put(sha256, bytes);
        return sha256;
    }

    private List<SourceCoverage> compute(Instant from, Instant to, List<EvidenceEntry> entries) {
        return SourceCoverageReader.compute(entries, this::artefact, from, to);
    }

    private List<SourceCoverage> compute(Instant from, Instant to, EvidenceEntry... entries) {
        return compute(from, to, List.of(entries));
    }

    private static SourceCoverage of(List<SourceCoverage> coverage, String source) {
        return coverage.get(SourceCoverageReader.SOURCES.indexOf(source));
    }

    private SourceCoverage coverageOf(String source, Instant from, Instant to, EvidenceEntry... entries) {
        return of(compute(from, to, entries), source);
    }

    private EvidenceEntry entry(EvidenceType type, Instant at, Map<String, Object> subject,
                                List<ArtefactRef> artefacts) {
        return new EvidenceEntry(1, null, nextSeq++, type, at, "system", subject, artefacts,
                EvidenceEntry.GENESIS_PREV, "cd".repeat(32), "{}");
    }

    /** An archiver snapshot; a null {@code validation} leaves the member out. */
    private EvidenceEntry snapshot(String source, Instant at, Object validation) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("source", source);
        subject.put("url", "https://feeds.example.test/" + source);
        subject.put("httpStatus", 200L);
        if (validation != null) {
            subject.put("validation", validation);
        }
        return entry(EvidenceType.SOURCE_SNAPSHOT, at, subject, List.of(new ArtefactRef("body", BODY)));
    }

    private EvidenceEntry ok(String source, Instant at) {
        return snapshot(source, at, "ok");
    }

    private EvidenceEntry unavailable(String source, Instant at) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("source", source);
        subject.put("url", "https://feeds.example.test/" + source);
        subject.put("failure", "timeout");
        subject.put("httpStatus", null);
        subject.put("attempts", 3L);
        return entry(EvidenceType.SOURCE_UNAVAILABLE, at, subject, List.of());
    }

    private static byte[] manifest(String source, Map<String, String> context) {
        return new Manifest(source, context, List.of(new Manifest.Item("CVE-2026-0001@run", "GET",
                "https://feeds.example.test/item", null, null, null, null, null, "timeout")))
                .canonical().getBytes(StandardCharsets.UTF_8);
    }

    /** A batch run with a stored manifest: {@code ok} without failed items, else {@code partial}. */
    private EvidenceEntry batch(String source, Instant at, long failed, Map<String, String> context) {
        return batchEntry(source, at, failed, failed == 0 ? "ok" : "partial",
                List.of(new ArtefactRef("manifest", stored(manifest(source, context)))));
    }

    private EvidenceEntry batchEntry(String source, Instant at, long failed, String validation,
                                     List<ArtefactRef> artefacts) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("source", source);
        subject.put("url", "https://feeds.example.test/" + source);
        subject.put("items", failed + 1);
        subject.put("stored", 1L);
        subject.put("failed", failed);
        subject.put("validation", validation);
        return entry(EvidenceType.SOURCE_SNAPSHOT, at, subject, artefacts);
    }

    private static CoverageGap missed(Instant from, Instant to) {
        return new CoverageGap("missed", from, to, null, 0, 0);
    }

    private static CoverageGap gap(String kind, EvidenceEntry entry) {
        return new CoverageGap(kind, entry.recordedAt(), entry.recordedAt(), entry.seq(), 0, 0);
    }

    private static CoverageGap partialGap(EvidenceEntry entry, long failed, long notAsked) {
        return new CoverageGap("partial", entry.recordedAt(), entry.recordedAt(), entry.seq(), failed, notAsked);
    }

    @Test
    void theSourcesAreTheSevenSystemSourcesInRulingOrder() {
        assertThat(SourceCoverageReader.SOURCES).containsExactly(
                "cisa-kev", "enisa-kev", "kev-history", "osv", "ghsa-history", "euvd", "nvd");
    }

    @Test
    void onlyTheArchiverSourcesHaveAnExpectedInterval() {
        assertThat(SourceCoverageReader.expectedInterval("cisa-kev")).contains(Duration.ofHours(6));
        assertThat(SourceCoverageReader.expectedInterval("enisa-kev")).contains(Duration.ofHours(6));
        for (String batch : List.of("kev-history", "osv", "ghsa-history", "euvd", "nvd")) {
            assertThat(SourceCoverageReader.expectedInterval(batch)).as(batch).isEmpty();
        }
    }

    @Test
    void anUnknownSourceHasNoExpectedInterval() {
        for (String unknown : new String[] {"ghsa", "CISA-KEV", "", null}) {
            assertThatThrownBy(() -> SourceCoverageReader.expectedInterval(unknown))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("unknown source");
        }
    }

    @Test
    void eachLedgerSourceIsFedByItsSystemSources() {
        assertThat(SourceCoverageReader.systemSources("cisa-kev")).containsExactly("cisa-kev", "kev-history");
        assertThat(SourceCoverageReader.systemSources("enisa-kev")).containsExactly("enisa-kev");
        assertThat(SourceCoverageReader.systemSources("osv")).containsExactly("osv");
        assertThat(SourceCoverageReader.systemSources("ghsa")).containsExactly("ghsa-history");
        assertThat(SourceCoverageReader.systemSources("euvd")).containsExactly("euvd");
        assertThat(SourceCoverageReader.systemSources("nvd")).containsExactly("nvd");

        // every system source feeds exactly one ledger source
        List<String> fed = new ArrayList<>();
        for (String ledgerSource : List.of("cisa-kev", "enisa-kev", "osv", "ghsa", "euvd", "nvd")) {
            fed.addAll(SourceCoverageReader.systemSources(ledgerSource));
        }
        assertThat(fed).containsExactlyInAnyOrderElementsOf(SourceCoverageReader.SOURCES);
    }

    @Test
    void aSystemSourceNameIsNotALedgerSource() {
        for (String unknown : new String[] {"kev-history", "ghsa-history", "github", "OSV", null}) {
            assertThatThrownBy(() -> SourceCoverageReader.systemSources(unknown))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("unknown source");
        }
    }

    @Test
    void withNothingAtAllTheArchiverSourcesMissTheWholePeriodAndTheBatchSourcesShowNoGap() {
        List<SourceCoverage> coverage = compute(FROM, TO);

        assertThat(coverage).extracting(SourceCoverage::source)
                .containsExactlyElementsOf(SourceCoverageReader.SOURCES);
        for (String source : List.of("cisa-kev", "enisa-kev")) {
            assertThat(of(coverage, source))
                    .isEqualTo(new SourceCoverage(source, null, null, 0, List.of(missed(FROM, TO))));
        }
        for (String source : List.of("kev-history", "osv", "ghsa-history", "euvd", "nvd")) {
            assertThat(of(coverage, source)).isEqualTo(new SourceCoverage(source, null, null, 0, List.of()));
        }
    }

    @Test
    void anArchiverSourceNeverSnapshottedMissesEvenAPeriodShorterThanItsInterval() {
        Instant to = at(1);
        EvidenceEntry invalid = snapshot("cisa-kev", FROM.plus(Duration.ofMinutes(10)), "invalid: too few items");
        EvidenceEntry down = unavailable("cisa-kev", FROM.plus(Duration.ofMinutes(20)));
        EvidenceEntry afterThePeriod = ok("cisa-kev", at(2));

        assertThat(coverageOf("cisa-kev", FROM, to, invalid, down, afterThePeriod)).isEqualTo(new SourceCoverage(
                "cisa-kev", null, null, 0,
                List.of(missed(FROM, to), gap("invalid", invalid), gap("unavailable", down))));
    }

    @Test
    void archiverSnapshotsExactlyEightHoursApartLeaveNoGap() {
        List<EvidenceEntry> entries = new ArrayList<>();
        // cisa-kev every 8 hours from the period's start; the last is 8 hours before its end
        for (int hour = 0; hour <= 40; hour += 8) {
            entries.add(ok("cisa-kev", at(hour)));
        }
        // enisa-kev: the first snapshot 8 hours after the period's start, with none before
        for (int hour = 8; hour <= 40; hour += 8) {
            entries.add(ok("enisa-kev", at(hour)));
        }

        List<SourceCoverage> coverage = compute(FROM, TO, entries);

        assertThat(of(coverage, "cisa-kev").gaps()).isEmpty();
        assertThat(of(coverage, "cisa-kev").snapshots()).isEqualTo(6);
        assertThat(of(coverage, "enisa-kev").gaps()).isEmpty();
        assertThat(of(coverage, "enisa-kev").snapshots()).isEqualTo(5);
    }

    @Test
    void oneMillisecondMoreIsAMissedGap() {
        List<EvidenceEntry> entries = new ArrayList<>();
        entries.add(ok("cisa-kev", at(0)));
        for (int hour = 8; hour <= 40; hour += 8) {
            entries.add(ok("cisa-kev", at(hour).plusMillis(1)));
        }
        entries.add(ok("enisa-kev", at(8).plusMillis(1)));
        entries.add(ok("enisa-kev", at(16)));
        entries.add(ok("enisa-kev", at(24)));
        entries.add(ok("enisa-kev", at(32)));
        entries.add(ok("enisa-kev", at(40).minusMillis(1)));

        List<SourceCoverage> coverage = compute(FROM, TO, entries);

        assertThat(of(coverage, "cisa-kev").gaps()).containsExactly(missed(at(0), at(8).plusMillis(1)));
        // the period's start and end are neighbours too
        assertThat(of(coverage, "enisa-kev").gaps())
                .containsExactly(missed(FROM, at(8).plusMillis(1)), missed(at(40).minusMillis(1), TO));
    }

    @Test
    void batchSourcesHaveNoMissedGaps() {
        EvidenceEntry longAgo = batch("osv", at(-100), 0, Map.of());
        EvidenceEntry osv = batch("osv", at(30), 0, Map.of());
        EvidenceEntry first = batch("kev-history", at(1), 0, Map.of());
        EvidenceEntry last = batch("kev-history", at(47), 0, Map.of());
        EvidenceEntry afterThePeriod = batch("ghsa-history", TO.plusMillis(1), 0, Map.of());

        List<SourceCoverage> coverage = compute(FROM, TO, longAgo, osv, first, last, afterThePeriod);

        assertThat(of(coverage, "osv")).isEqualTo(new SourceCoverage("osv", at(-100), longAgo.seq(), 1, List.of()));
        assertThat(of(coverage, "kev-history"))
                .isEqualTo(new SourceCoverage("kev-history", at(1), first.seq(), 2, List.of()));
        assertThat(of(coverage, "ghsa-history"))
                .isEqualTo(new SourceCoverage("ghsa-history", null, null, 0, List.of()));
        assertThat(of(coverage, "nvd")).isEqualTo(new SourceCoverage("nvd", null, null, 0, List.of()));
    }

    @Test
    void theLastCountingSnapshotBeforeFromIsTheStartsNeighbour() {
        List<EvidenceEntry> entries = new ArrayList<>();
        // cisa-kev: the snapshot five hours before the period covers its start; an older one does not matter
        EvidenceEntry oldest = ok("cisa-kev", at(-30));
        entries.add(oldest);
        entries.add(ok("cisa-kev", at(-5)));
        for (int hour = 2; hour <= 42; hour += 8) {
            entries.add(ok("cisa-kev", at(hour)));
        }
        // enisa-kev: ten hours between the last snapshot before the period and the first in it; the gap starts
        // before the period
        entries.add(ok("enisa-kev", at(-9)));
        for (int hour = 1; hour <= 41; hour += 8) {
            entries.add(ok("enisa-kev", at(hour)));
        }

        List<SourceCoverage> coverage = compute(FROM, TO, entries);

        assertThat(of(coverage, "cisa-kev"))
                .isEqualTo(new SourceCoverage("cisa-kev", at(-30), oldest.seq(), 6, List.of()));
        assertThat(of(coverage, "enisa-kev").gaps()).containsExactly(missed(at(-9), at(1)));
        assertThat(of(coverage, "enisa-kev").snapshots()).isEqualTo(6);
    }

    @Test
    void anInvalidSnapshotBeforeThePeriodIsNoNeighbourAndNoGap() {
        EvidenceEntry before = ok("cisa-kev", at(-7));
        List<EvidenceEntry> entries = new ArrayList<>();
        entries.add(before);
        entries.add(snapshot("cisa-kev", at(-1), "invalid: not json"));
        for (int hour = 2; hour <= 42; hour += 8) {
            entries.add(ok("cisa-kev", at(hour)));
        }

        assertThat(of(compute(FROM, TO, entries), "cisa-kev").gaps()).containsExactly(missed(at(-7), at(2)));
    }

    @Test
    void aBatchRunBeforeOrAfterThePeriodHasItsManifestLeftUnread() {
        EvidenceEntry before = batchEntry("euvd", at(-20), 2, "partial", List.of(new ArtefactRef("manifest", ABSENT)));
        EvidenceEntry justBefore = batchEntry("euvd", FROM.minusMillis(1), 0, "ok",
                List.of(new ArtefactRef("manifest", ABSENT)));
        EvidenceEntry atTheEnd = batchEntry("euvd", TO, 0, "ok", List.of(new ArtefactRef("manifest", ABSENT)));

        assertThat(coverageOf("euvd", FROM, TO, before, justBefore, atTheEnd))
                .isEqualTo(new SourceCoverage("euvd", at(-20), before.seq(), 0, List.of()));
        assertThat(asked).isEmpty();
    }

    @Test
    void aPartialBatchRunCarriesItsFailedAndNotAskedCounts() {
        EvidenceEntry partial = batch("euvd", at(1), 3, Map.of("incomplete-cves", "2", "cves-not-asked", "40",
                "records-not-asked", "5", "advisories-not-asked", "7", "repository", "github/advisory-database"));
        EvidenceEntry complete = batch("euvd", at(25), 0, Map.of());

        assertThat(coverageOf("euvd", FROM, TO, partial, complete)).isEqualTo(
                new SourceCoverage("euvd", at(1), partial.seq(), 2, List.of(partialGap(partial, 3, 54))));
        assertThat(asked).hasSize(2);
    }

    @Test
    void anOkBatchRunWithANotAskedCountIsAPartialGap() {
        EvidenceEntry incomplete = batch("euvd", at(1), 0, Map.of("incomplete-cves", "3"));
        EvidenceEntry zero = batch("nvd", at(2), 0, Map.of("cves-not-asked", "0"));
        EvidenceEntry other = batch("osv", at(3), 0, Map.of("repository", "github/advisory-database"));
        EvidenceEntry padded = batch("ghsa-history", at(4), 0, Map.of("advisories-not-asked", "0012"));

        List<SourceCoverage> coverage = compute(FROM, TO, incomplete, zero, other, padded);

        assertThat(of(coverage, "euvd").gaps()).containsExactly(partialGap(incomplete, 0, 3));
        assertThat(of(coverage, "nvd").gaps()).isEmpty();
        assertThat(of(coverage, "osv").gaps()).isEmpty();
        assertThat(of(coverage, "ghsa-history").gaps()).containsExactly(partialGap(padded, 0, 12));
        assertThat(coverage).extracting(SourceCoverage::snapshots).containsExactly(0, 0, 0, 1, 1, 1, 1);
    }

    @Test
    void aMissingContextMemberCountsZero() {
        EvidenceEntry none = batch("nvd", at(1), 1, Map.of());
        EvidenceEntry one = batch("nvd", at(20), 2, Map.of("cves-not-asked", "9"));

        assertThat(coverageOf("nvd", FROM, TO, none, one).gaps())
                .containsExactly(partialGap(none, 1, 0), partialGap(one, 2, 9));
    }

    @Test
    void aNotAskedValueThatIsNotACountStopsTheDossier() {
        for (String value : List.of(SECRET, "-3", "1.5", "+5", "1234567890123456789", "")) {
            EvidenceEntry odd = batch("osv", at(1), 0, Map.of("records-not-asked", value));

            assertThatThrownBy(() -> compute(FROM, TO, odd)).as(value)
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessage("snapshot manifest missing");
        }
    }

    @Test
    void aMissingOrUnreadableManifestStopsTheDossier() {
        List<EvidenceEntry> broken = new ArrayList<>();
        // an ok run as well as a partial one: every batch run in the period has its manifest read
        broken.add(batchEntry("osv", at(1), 0, "ok", List.of(new ArtefactRef("body", BODY))));
        broken.add(batchEntry("osv", at(1), 1, "partial", List.of()));
        broken.add(batchEntry("osv", at(1), 0, "ok", List.of(new ArtefactRef("manifest", ABSENT))));
        for (String text : List.of(
                SECRET + " is not a manifest",
                "{\"items\":[],\"source\":\"osv\",\"v\":1}",
                "{\"context\":{}}",
                "{\"context\":{\"records-not-asked\":5},\"items\":[],\"source\":\"osv\",\"v\":1}",
                "{\"context\":{\"records-not-asked\":\"1\",\"cves-not-asked\":\"2\"},\"items\":[],\"v\":1}",
                "{\"context\":{ \"records-not-asked\":\"1\"},\"items\":[],\"source\":\"osv\",\"v\":1}",
                "{\"context\":[],\"items\":[],\"source\":\"osv\",\"v\":1}",
                "{\"context\":{\"records-not-asked\":\"1\",\"items\":[],\"source\":\"osv\",\"v\":1}",
                "{\"context\":{\"a\":\"b\",},\"items\":[],\"source\":\"osv\",\"v\":1}",
                "{\"context\":{\"a\":tru},\"items\":[],\"source\":\"osv\",\"v\":1}",
                "{\"context\":{\"a\":\"b\" \"c\":\"d\"},\"items\":[],\"source\":\"osv\",\"v\":1}")) {
            broken.add(batchEntry("osv", at(1), 0, "ok",
                    List.of(new ArtefactRef("manifest", stored(text.getBytes(StandardCharsets.UTF_8))))));
        }
        String withAByteToBreak = "{\"context\":{\"repository\":\"x?\"},\"items\":[],\"source\":\"osv\",\"v\":1}";
        byte[] notUtf8 = withAByteToBreak.getBytes(StandardCharsets.US_ASCII);
        notUtf8[withAByteToBreak.indexOf('?')] = (byte) 0xC3;
        broken.add(batchEntry("osv", at(1), 0, "ok", List.of(new ArtefactRef("manifest", stored(notUtf8)))));

        for (EvidenceEntry entry : broken) {
            assertThatThrownBy(() -> compute(FROM, TO, entry)).as("entry %d", entry.seq())
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessage("snapshot manifest missing")
                    .hasNoCause();
        }
    }

    @Test
    void aBatchSnapshotWhoseFailedCountIsNotAWholeNumberStopsTheDossier() {
        ArtefactRef manifest = new ArtefactRef("manifest", stored(manifest("osv", Map.of())));
        for (Object bad : new Object[] {null, "2", -1L, 1.5}) {
            Map<String, Object> subject = new LinkedHashMap<>();
            subject.put("source", "osv");
            subject.put("url", "https://feeds.example.test/osv");
            subject.put("items", 3L);
            subject.put("stored", 1L);
            if (bad != null) {
                subject.put("failed", bad);
            }
            subject.put("validation", "partial");
            EvidenceEntry entry = entry(EvidenceType.SOURCE_SNAPSHOT, at(1), subject, List.of(manifest));

            assertThatThrownBy(() -> compute(FROM, TO, entry)).as(String.valueOf(bad))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessage("snapshot manifest missing")
                    .hasNoCause();
        }
    }

    @Test
    void anArchiverSnapshotWithoutFailedStillReads() {
        EvidenceEntry partial = snapshot("cisa-kev", at(1), "partial");

        assertThat(coverageOf("cisa-kev", FROM, TO, partial).gaps()).contains(partialGap(partial, 0, 0));
    }

    @Test
    void aBigManifestIsReadFromItsContextAlone() {
        Map<String, String> context = Map.of("records-not-asked", "17",
                "repository", "a}\"b\\{c " + SECRET);
        List<Manifest.Item> items = new ArrayList<>();
        for (int i = 0; i < 20_000; i++) {
            String id = "OSV-2026-" + (100_000 + i);
            items.add(new Manifest.Item(id, "GET", "https://api.osv.example.test/v1/vulns/" + id, null, null,
                    Sha256.hex(id.getBytes(StandardCharsets.UTF_8)), 1000 + i, 200, null));
        }
        byte[] manifest = new Manifest("osv", context, items).canonical().getBytes(StandardCharsets.UTF_8);
        EvidenceEntry run = batchEntry("osv", at(1), 0, "ok", List.of(new ArtefactRef("manifest", stored(manifest))));

        assertThat(manifest.length).isGreaterThan(4_000_000);
        assertThat(SourceCoverageReader.manifestContext(manifest)).isEqualTo(context);
        assertThat(coverageOf("osv", FROM, TO, run).gaps()).containsExactly(partialGap(run, 0, 17));
    }

    @Test
    void anInvalidSnapshotIsAGapAndDoesNotCount() {
        List<EvidenceEntry> entries = new ArrayList<>();
        // cisa-kev: the invalid snapshot does not cover the nine hours around it
        entries.add(ok("cisa-kev", at(0)));
        EvidenceEntry notJson = snapshot("cisa-kev", at(4), "invalid: not json");
        entries.add(notJson);
        for (int hour = 9; hour <= 41; hour += 8) {
            entries.add(ok("cisa-kev", at(hour)));
        }
        // enisa-kev: no validation, a number, another spelling of ok, and an archiver refusal are all invalid
        for (int hour = 0; hour <= 42; hour += 6) {
            entries.add(ok("enisa-kev", at(hour)));
        }
        EvidenceEntry none = snapshot("enisa-kev", at(1), null);
        EvidenceEntry number = snapshot("enisa-kev", at(2), 1L);
        EvidenceEntry upper = snapshot("enisa-kev", at(3), "OK");
        EvidenceEntry tooFew = snapshot("enisa-kev", at(4), "invalid: too few items");
        entries.addAll(List.of(none, number, upper, tooFew));
        // euvd: an invalid batch snapshot has no manifest read
        EvidenceEntry batchInvalid = batchEntry("euvd", at(5), 0, "invalid: not a run",
                List.of(new ArtefactRef("manifest", ABSENT)));
        entries.add(batchInvalid);

        List<SourceCoverage> coverage = compute(FROM, TO, entries);

        assertThat(of(coverage, "cisa-kev").gaps()).containsExactly(missed(at(0), at(9)), gap("invalid", notJson));
        assertThat(of(coverage, "cisa-kev").snapshots()).isEqualTo(6);
        assertThat(of(coverage, "enisa-kev").gaps()).containsExactly(gap("invalid", none), gap("invalid", number),
                gap("invalid", upper), gap("invalid", tooFew));
        assertThat(of(coverage, "enisa-kev").snapshots()).isEqualTo(8);
        assertThat(of(coverage, "euvd")).isEqualTo(
                new SourceCoverage("euvd", null, null, 0, List.of(gap("invalid", batchInvalid))));
        assertThat(asked).isEmpty();
    }

    @Test
    void anUnavailableEntryIsAGapAtItsTimeAndDoesNotCount() {
        List<EvidenceEntry> entries = new ArrayList<>();
        entries.add(ok("cisa-kev", at(0)));
        EvidenceEntry first = unavailable("cisa-kev", at(6));
        EvidenceEntry second = unavailable("cisa-kev", at(12));
        entries.add(first);
        entries.add(second);
        for (int hour = 13; hour <= 45; hour += 8) {
            entries.add(ok("cisa-kev", at(hour)));
        }

        SourceCoverage coverage = of(compute(FROM, TO, entries), "cisa-kev");

        assertThat(coverage.gaps()).containsExactly(missed(at(0), at(13)), gap("unavailable", first),
                gap("unavailable", second));
        assertThat(coverage.snapshots()).isEqualTo(6);
    }

    @Test
    void eventsOutsideThePeriodAreNotShown() {
        List<EvidenceEntry> entries = new ArrayList<>();
        entries.add(ok("cisa-kev", at(-1)));
        entries.add(unavailable("cisa-kev", FROM.minusMillis(1)));
        EvidenceEntry atTheStart = unavailable("cisa-kev", FROM);
        entries.add(atTheStart);
        for (int hour = 7; hour <= 47; hour += 8) {
            entries.add(ok("cisa-kev", at(hour)));
        }
        EvidenceEntry beforeTheEnd = snapshot("cisa-kev", TO.minusMillis(1), "invalid: not json");
        entries.add(beforeTheEnd);
        entries.add(snapshot("cisa-kev", TO, "invalid: not json"));
        entries.add(ok("cisa-kev", TO));
        entries.add(unavailable("cisa-kev", at(49)));

        SourceCoverage coverage = of(compute(FROM, TO, entries), "cisa-kev");

        assertThat(coverage.gaps()).containsExactly(gap("unavailable", atTheStart), gap("invalid", beforeTheEnd));
        assertThat(coverage.snapshots()).isEqualTo(6);
    }

    @Test
    void theFirstSnapshotIsTheEarliestCountingSnapshotAtOrBeforeTheEnd() {
        List<EvidenceEntry> entries = new ArrayList<>();
        // osv: an invalid snapshot and an unavailable entry do not start coverage; a partial snapshot does
        entries.add(snapshot("osv", at(-50), "invalid: not json"));
        entries.add(unavailable("osv", at(-49)));
        EvidenceEntry partial = batchEntry("osv", at(-48), 1, "partial", List.of(new ArtefactRef("manifest", ABSENT)));
        entries.add(partial);
        entries.add(ok("osv", at(-47)));
        entries.add(batch("osv", at(4), 0, Map.of()));
        entries.add(batch("osv", at(28), 0, Map.of()));
        // nvd: a snapshot after the period is not its first
        entries.add(ok("nvd", TO.plusMillis(1)));
        // euvd and enisa-kev: one exactly at the end is, but it is not in the period
        EvidenceEntry euvdAtTheEnd = ok("euvd", TO);
        EvidenceEntry enisaAtTheEnd = ok("enisa-kev", TO);
        entries.add(euvdAtTheEnd);
        entries.add(enisaAtTheEnd);

        List<SourceCoverage> coverage = compute(FROM, TO, entries);

        assertThat(of(coverage, "osv")).isEqualTo(new SourceCoverage("osv", at(-48), partial.seq(), 2, List.of()));
        assertThat(of(coverage, "nvd")).isEqualTo(new SourceCoverage("nvd", null, null, 0, List.of()));
        assertThat(of(coverage, "euvd")).isEqualTo(new SourceCoverage("euvd", TO, euvdAtTheEnd.seq(), 0, List.of()));
        assertThat(of(coverage, "enisa-kev"))
                .isEqualTo(new SourceCoverage("enisa-kev", TO, enisaAtTheEnd.seq(), 0, List.of(missed(FROM, TO))));
    }

    @Test
    void recordedTimesOrderTheSnapshotsNotSeqs() {
        // the clock stepped back between appends: seq order is not time order
        nextSeq = 30;
        EvidenceEntry s30 = ok("cisa-kev", at(16));
        EvidenceEntry s31 = ok("cisa-kev", at(8));
        EvidenceEntry s32 = ok("cisa-kev", at(0));
        EvidenceEntry s33 = ok("cisa-kev", at(0));
        EvidenceEntry s34 = ok("cisa-kev", at(24));
        EvidenceEntry s35 = ok("cisa-kev", at(32));
        EvidenceEntry s36 = ok("cisa-kev", at(40));

        assertThat(coverageOf("cisa-kev", FROM, TO, s34, s30, s36, s33, s31, s35, s32))
                .isEqualTo(new SourceCoverage("cisa-kev", at(0), 32L, 7, List.of()));
    }

    @Test
    void gapsAreOrderedByTimeThenKindThenSeq() {
        // cisa-kev: missed before invalid, and unavailable before invalid, at the same time; then seq order
        EvidenceEntry seen = ok("cisa-kev", at(1));
        EvidenceEntry invalidWithIt = snapshot("cisa-kev", at(1), "invalid: not json");
        EvidenceEntry invalid = snapshot("cisa-kev", at(2), "invalid: not json");
        EvidenceEntry down = unavailable("cisa-kev", at(2));
        EvidenceEntry downAgain = unavailable("cisa-kev", at(3));
        EvidenceEntry downOnceMore = unavailable("cisa-kev", at(3));
        // euvd: unavailable before partial before invalid at the same time, whatever their seqs
        EvidenceEntry euvdInvalid = snapshot("euvd", at(5), "invalid: not json");
        EvidenceEntry euvdPartial = batch("euvd", at(5), 1, Map.of());
        EvidenceEntry euvdDown = unavailable("euvd", at(5));

        List<SourceCoverage> coverage = compute(FROM, TO, euvdDown, euvdPartial, euvdInvalid, downOnceMore,
                downAgain, down, invalid, invalidWithIt, seen);

        assertThat(of(coverage, "cisa-kev").gaps()).containsExactly(missed(at(1), TO), gap("invalid", invalidWithIt),
                gap("unavailable", down), gap("invalid", invalid), gap("unavailable", downAgain),
                gap("unavailable", downOnceMore));
        assertThat(of(coverage, "euvd").gaps()).containsExactly(gap("unavailable", euvdDown),
                partialGap(euvdPartial, 1, 0), gap("invalid", euvdInvalid));
        assertThat(invalid.seq()).isLessThan(down.seq());
        assertThat(euvdInvalid.seq()).isLessThan(euvdPartial.seq());
    }

    @Test
    void entriesOfOtherSourcesAndTypesAreIgnored() {
        Map<String, Object> noSource = new LinkedHashMap<>(Map.of("url", "https://feeds.example.test/"));
        Map<String, Object> numberSource = new LinkedHashMap<>(Map.of("source", 42L));
        Map<String, Object> osv = new LinkedHashMap<>(Map.of("source", "osv", "validation", "partial"));

        List<SourceCoverage> coverage = compute(FROM, TO,
                unavailable("some-feed", at(1)),
                ok("OSV", at(1)),
                entry(EvidenceType.SOURCE_UNAVAILABLE, at(2), noSource, List.of()),
                entry(EvidenceType.SOURCE_SNAPSHOT, at(3), numberSource, List.of()),
                entry(EvidenceType.DEPLOY, at(4), osv, List.of()),
                entry(EvidenceType.EXPORT, at(5), osv, List.of()));

        assertThat(coverage).isEqualTo(compute(FROM, TO));
        assertThat(asked).isEmpty();
    }

    @Test
    void anEmptyPeriodIsAllowedAndAStartAfterTheEndIsRefused() {
        EvidenceEntry recent = ok("cisa-kev", at(-1));

        assertThat(coverageOf("cisa-kev", FROM, FROM)).isEqualTo(new SourceCoverage("cisa-kev", null, null, 0,
                List.of(missed(FROM, FROM))));
        assertThat(coverageOf("cisa-kev", FROM, FROM, recent)).isEqualTo(new SourceCoverage("cisa-kev", at(-1),
                recent.seq(), 0, List.of()));
        assertThat(coverageOf("osv", FROM, FROM)).isEqualTo(new SourceCoverage("osv", null, null, 0, List.of()));
        assertThatThrownBy(() -> compute(TO, FROM))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("from must not be after to");
        assertThatThrownBy(() -> compute(null, TO)).isInstanceOf(NullPointerException.class).hasMessage("from");
        assertThatThrownBy(() -> compute(FROM, null)).isInstanceOf(NullPointerException.class).hasMessage("to");
    }

    @Test
    void thePeriodIsCutToMillisecondsFirst() {
        EvidenceEntry atTheStart = unavailable("cisa-kev", FROM);

        assertThat(coverageOf("cisa-kev", FROM.plusNanos(999_999), TO.plusNanos(999_999), atTheStart).gaps())
                .containsExactly(missed(FROM, TO), gap("unavailable", atTheStart));
    }

    @Test
    void coverageReadsTheSystemChainFromSeqOneInPages() {
        EvidenceLog log = mock(EvidenceLog.class);
        ArtefactStore artefacts = mock(ArtefactStore.class);
        nextSeq = 1;
        List<EvidenceEntry> entries = new ArrayList<>();
        for (int hour = 0; hour <= 40; hour += 8) {
            entries.add(ok("cisa-kev", at(hour)));
        }
        when(log.systemChainId()).thenReturn(1L);
        when(log.entries(1L, 1L, 3)).thenReturn(entries.subList(0, 3));
        when(log.entries(1L, 4L, 3)).thenReturn(entries.subList(3, 6));
        when(log.entries(1L, 7L, 3)).thenReturn(List.of());

        List<SourceCoverage> coverage = new SourceCoverageReader(log, artefacts, 3).coverage(FROM, TO);

        assertThat(coverage).isEqualTo(compute(FROM, TO, entries));
        assertThat(of(coverage, "cisa-kev").snapshots()).isEqualTo(6);
        verify(log).systemChainId();
        verify(log).entries(1L, 1L, 3);
        verify(log).entries(1L, 4L, 3);
        verify(log).entries(1L, 7L, 3);
        verifyNoMoreInteractions(log);

        // the bean's constructor reads pages of 1000, and a short page is the last
        EvidenceLog beanLog = mock(EvidenceLog.class);
        when(beanLog.systemChainId()).thenReturn(1L);
        when(beanLog.entries(1L, 1L, 1000)).thenReturn(entries);
        assertThat(new SourceCoverageReader(beanLog, artefacts).coverage(FROM, TO)).isEqualTo(coverage);
        verify(beanLog).systemChainId();
        verify(beanLog).entries(1L, 1L, 1000);
        verifyNoMoreInteractions(beanLog);
        verifyNoInteractions(artefacts);
    }

    @Test
    void coverageRefusesABadPeriodBeforeReadingTheChain() {
        EvidenceLog log = mock(EvidenceLog.class);
        ArtefactStore artefacts = mock(ArtefactStore.class);
        SourceCoverageReader reader = new SourceCoverageReader(log, artefacts);

        assertThatThrownBy(() -> reader.coverage(TO, FROM))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("from must not be after to");
        assertThatThrownBy(() -> reader.coverage(null, TO)).isInstanceOf(NullPointerException.class);
        verifyNoInteractions(log, artefacts);
    }
}
