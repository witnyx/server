package com.witnyx.cloud.dossier;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ledger.Manifest;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@link SourceCoverageReader#coverage} on the real system chain. The chain is shared with every other test, so
 * this test appends its entries at clock times centuries ahead, at a random hour, and asks about a window that
 * holds only its own entries. The entries are shaped as the archiver and a batch run write them, with a real
 * manifest in the artefact store, which the reader reads for every batch run in the window. The first snapshot of
 * a source may be another test's, so only its bound is checked.
 */
class SourceCoverageReaderDatabaseTest extends DatabaseTest {

    @Autowired
    EvidenceLog evidence;

    @Autowired
    ArtefactStore store;

    @Autowired
    SourceCoverageReader reader;

    @Autowired
    MutableClock clock;

    @AfterEach
    void resetClock() {
        clock.set(TEST_START);
    }

    /** An archiver entry for enisa-kev: a snapshot with its body, or unavailable when {@code validation} is null. */
    private EvidenceEntry enisa(Instant at, String validation) {
        clock.set(at);
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("source", "enisa-kev");
        subject.put("url", "https://euvdservices.enisa.example.test/api/kev/dump");
        if (validation == null) {
            subject.put("failure", "timeout");
            subject.put("httpStatus", null);
            subject.put("attempts", 3);
            return evidence.append(evidence.systemChainId(), EvidenceType.SOURCE_UNAVAILABLE, subject, List.of(),
                    "system");
        }
        byte[] body = "[]".getBytes(StandardCharsets.UTF_8);
        subject.put("httpStatus", 200);
        subject.put("contentType", "application/json");
        subject.put("bytes", body.length);
        subject.put("validation", validation);
        subject.put("itemCount", validation.equals("ok") ? 0 : null);
        subject.put("attempts", 1);
        return evidence.append(evidence.systemChainId(), EvidenceType.SOURCE_SNAPSHOT, subject,
                List.of(new ArtefactRef("body", store.put(body))), "system");
    }

    /** A batch run for euvd: one stored search answer, {@code failed} failed items and the manifest's context. */
    private EvidenceEntry euvd(Instant at, int failed, Map<String, String> context) {
        clock.set(at);
        String run = "@" + at;
        List<Manifest.Item> items = new ArrayList<>();
        byte[] answer = "{\"items\":[],\"total\":0}".getBytes(StandardCharsets.UTF_8);
        items.add(new Manifest.Item("CVE-2099-0000001" + run, "GET", "https://euvd.example.test/api/search", null,
                null, store.put(answer), answer.length, 200, null));
        for (int i = 2; i < 2 + failed; i++) {
            items.add(new Manifest.Item("CVE-2099-000000" + i + run, "GET", "https://euvd.example.test/api/search",
                    null, null, null, null, null, "timeout"));
        }
        Manifest manifest = new Manifest("euvd", context, items);
        String manifestSha256 = store.put(manifest.canonical().getBytes(StandardCharsets.UTF_8));
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("source", "euvd");
        subject.put("url", "https://euvd.example.test");
        subject.put("items", items.size());
        subject.put("stored", 1);
        subject.put("failed", failed);
        subject.put("validation", failed == 0 ? "ok" : "partial");
        return evidence.append(evidence.systemChainId(), EvidenceType.SOURCE_SNAPSHOT, subject,
                List.of(new ArtefactRef("manifest", manifestSha256)), "system");
    }

    private static SourceCoverage of(List<SourceCoverage> coverage, String source) {
        return coverage.get(SourceCoverageReader.SOURCES.indexOf(source));
    }

    @Test
    void readsTheWholeSystemChainAndKeepsToThePeriod() {
        Instant from = Instant.parse("2600-01-01T00:00:00Z")
                .plus(Duration.ofHours(ThreadLocalRandom.current().nextLong(24L * 365 * 100)));
        Instant to = from.plus(Duration.ofHours(24));
        // enisa-kev, every six hours from an hour before the period, but nothing between 5 and 20 hours in
        enisa(from.minus(Duration.ofHours(1)), "ok");
        enisa(from.plus(Duration.ofHours(5)), "ok");
        EvidenceEntry invalid = enisa(from.plus(Duration.ofHours(7)), "invalid: too few items");
        EvidenceEntry unavailable = enisa(from.plus(Duration.ofHours(11)), null);
        enisa(from.plus(Duration.ofHours(20)), "ok");
        enisa(to, null);
        enisa(to.plus(Duration.ofHours(1)), null);
        // euvd: a run before the period; in it a partial run, a complete one, and one with CVEs not asked
        euvd(from.minus(Duration.ofHours(3)), 0, Map.of());
        EvidenceEntry partial = euvd(from.plus(Duration.ofHours(2)), 1,
                Map.of("incomplete-cves", "2", "cves-not-asked", "5"));
        euvd(from.plus(Duration.ofHours(6)), 0, Map.of());
        EvidenceEntry notAsked = euvd(from.plus(Duration.ofHours(10)), 0, Map.of("cves-not-asked", "4"));

        List<SourceCoverage> coverage = reader.coverage(from, to);

        assertThat(coverage).extracting(SourceCoverage::source)
                .containsExactlyElementsOf(SourceCoverageReader.SOURCES);
        SourceCoverage enisa = of(coverage, "enisa-kev");
        assertThat(enisa.snapshots()).isEqualTo(2);
        assertThat(enisa.gaps()).containsExactly(
                new CoverageGap("missed", from.plus(Duration.ofHours(5)), from.plus(Duration.ofHours(20)), null, 0, 0),
                new CoverageGap("invalid", invalid.recordedAt(), invalid.recordedAt(), invalid.seq(), 0, 0),
                new CoverageGap("unavailable", unavailable.recordedAt(), unavailable.recordedAt(), unavailable.seq(),
                        0, 0));
        assertThat(enisa.firstSnapshot()).isBeforeOrEqualTo(from.minus(Duration.ofHours(1)));
        assertThat(enisa.firstSnapshotSeq()).isNotNull();

        SourceCoverage euvd = of(coverage, "euvd");
        assertThat(euvd.snapshots()).isEqualTo(3);
        assertThat(euvd.gaps()).containsExactly(
                new CoverageGap("partial", partial.recordedAt(), partial.recordedAt(), partial.seq(), 1, 7),
                new CoverageGap("partial", notAsked.recordedAt(), notAsked.recordedAt(), notAsked.seq(), 0, 4));
        assertThat(euvd.firstSnapshot()).isBeforeOrEqualTo(from.minus(Duration.ofHours(3)));

        // nvd has nothing in the window, and a batch source has no missed gaps
        SourceCoverage nvd = of(coverage, "nvd");
        assertThat(nvd.snapshots()).isZero();
        assertThat(nvd.gaps()).isEmpty();

        // the same answer when the chain is read three entries at a time
        assertThat(new SourceCoverageReader(evidence, store, 3).coverage(from, to)).isEqualTo(coverage);
    }
}
