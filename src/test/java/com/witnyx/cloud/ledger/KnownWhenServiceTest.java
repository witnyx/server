package com.witnyx.cloud.ledger;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.ledger.KnownWhen.Sighting;
import com.witnyx.cloud.ledger.KnownWhen.Vulnerability;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.PurlQualifiers;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static com.witnyx.cloud.ledger.Observation.OBSERVED;
import static com.witnyx.cloud.ledger.Observation.RECONSTRUCTED;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Known-when through {@link LedgerStore} and the ledger tables. The database is shared and keeps its rows, so each
 * test uses a package ({@code npm:known-when-test-<uuid>}), record IDs and CVE IDs ({@code CVE-2099-} and 15 random
 * digits, where other classes use 10) of its own, and input rows of kind {@code document} only.
 */
class KnownWhenServiceTest extends DatabaseTest {

    private static final Instant T1 = Instant.parse("2026-11-01T00:00:00Z");
    private static final Instant T2 = Instant.parse("2026-11-02T00:00:00Z");
    private static final Instant T3 = Instant.parse("2026-11-03T00:00:00Z");
    private static final String SHA_A = "a".repeat(64);
    private static final String SHA_B = "b".repeat(64);
    private static final String KEV_HISTORY_REF = "cisa-kev:dateAdded@2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f";
    /** Every version before 2.0.0. */
    private static final Map<String, Object> BEFORE_2 = Map.of("ranges", List.of(Map.of("type", "SEMVER",
            "events", List.of(Map.of("introduced", "0"), Map.of("fixed", "2.0.0")))), "versions", List.of());

    @Autowired
    KnownWhenService service;

    @Autowired
    LedgerStore ledger;

    @Test
    void itAnswersFromTheLedgerTables() {
        String name = "known-when-test-" + UUID.randomUUID();
        String record = recordId();
        String cve = cve();
        insert(31, new Observation("osv", OBSERVED, record, List.of(cve), "npm:" + name, BEFORE_2, false, T2,
                        SHA_A, null),
                // the same record's entry for another package: found by identifier, never joined
                new Observation("osv", OBSERVED, record, List.of(cve), "npm:" + name + "-other", BEFORE_2, false,
                        T1, SHA_A, null));
        insert(32, new Observation("cisa-kev", OBSERVED, cve, List.of(), null, null, true, T3, SHA_B, null));
        insert(33, new Observation("cisa-kev", RECONSTRUCTED, cve, List.of(), null, null, true, T1, SHA_B,
                KEV_HISTORY_REF));
        insert(34, new Observation("nvd", RECONSTRUCTED, cve, List.of(), null, null, false, T1, SHA_B, null));

        KnownWhen answer = service.knownWhen(Purl.parse("pkg:npm/" + name + "@1.3.0"), PurlQualifiers.NONE);

        Sighting kev = new Sighting("cisa-kev", cve, RECONSTRUCTED, T1, SHA_B, KEV_HISTORY_REF, 33);
        assertThat(answer).isEqualTo(new KnownWhen("pkg:npm/" + name + "@1.3.0", List.of(new Vulnerability(
                List.of(cve, record),
                List.of(kev, new Sighting("osv", record, OBSERVED, T2, SHA_A, null, 31),
                        new Sighting("nvd", cve, RECONSTRUCTED, T1, SHA_B, null, 34)),
                kev))));
        assertThat(service.knownWhen(Purl.parse("pkg:npm/" + name + "@2.0.0"), PurlQualifiers.NONE))
                .isEqualTo(new KnownWhen("pkg:npm/" + name + "@2.0.0", List.of()));
    }

    @Test
    void atTheSameTimeTheRowWrittenFirstCounts() {
        String name = "known-when-test-" + UUID.randomUUID();
        String record = recordId();
        String cve = cve();
        insert(41, new Observation("osv", OBSERVED, record, List.of(cve), "npm:" + name, BEFORE_2, false, T1,
                SHA_A, null));
        // one statement, so the rows get IDs in this order
        insert(42, new Observation("enisa-kev", OBSERVED, cve, List.of(), null, null, true, T2, SHA_A, null),
                new Observation("cisa-kev", OBSERVED, cve, List.of(), null, null, true, T2, SHA_B, null),
                new Observation("enisa-kev", OBSERVED, cve, List.of(record), null, null, true, T2, SHA_B, null));

        Vulnerability vulnerability = service.knownWhen(Purl.parse("pkg:npm/" + name + "@1.0.0"), PurlQualifiers.NONE)
                .vulnerabilities().getFirst();

        Sighting enisa = new Sighting("enisa-kev", cve, OBSERVED, T2, SHA_A, null, 42);
        assertThat(vulnerability.listed()).containsExactly(
                new Sighting("cisa-kev", cve, OBSERVED, T2, SHA_B, null, 42), enisa,
                new Sighting("osv", record, OBSERVED, T1, SHA_A, null, 41));
        assertThat(vulnerability.exploited()).isEqualTo(enisa);
    }

    /**
     * Issue #17, through the tables: a distribution record whose {@code upstream} names one flaw is shown with its
     * CVE, and CISA and NVD join through it; an advisory for several flaws is marked exploited by CISA's listing of
     * one of its CVEs, which is not listed, and NVD's record of that CVE does not join it.
     */
    @Test
    void upstreamIdsAreReadFromTheTables() {
        String name = "known-when-test-" + UUID.randomUUID();
        String oneFlaw = recordId();
        String severalFlaws = recordId();
        String cve = cve();
        String other = cve();
        String advisoryCve = cve();
        insert(51, new Observation("osv", OBSERVED, oneFlaw, List.of(), "npm:" + name, BEFORE_2, false, T1, SHA_A,
                        null, List.of(cve)),
                new Observation("osv", OBSERVED, severalFlaws, List.of(), "npm:" + name, BEFORE_2, false, T2, SHA_A,
                        null, List.of(other, advisoryCve)));
        insert(52, new Observation("cisa-kev", OBSERVED, cve, List.of(), null, null, true, T3, SHA_B, null),
                new Observation("cisa-kev", OBSERVED, advisoryCve, List.of(), null, null, true, T3, SHA_B, null),
                new Observation("nvd", RECONSTRUCTED, cve, List.of(), null, null, false, T1, SHA_B, null),
                new Observation("nvd", RECONSTRUCTED, advisoryCve, List.of(), null, null, false, T1, SHA_B, null));

        KnownWhen answer = service.knownWhen(Purl.parse("pkg:npm/" + name + "@1.0.0"), PurlQualifiers.NONE);

        Sighting kev = new Sighting("cisa-kev", cve, OBSERVED, T3, SHA_B, null, 52);
        assertThat(answer.vulnerabilities()).containsExactly(
                new Vulnerability(List.of(cve, oneFlaw), List.of(kev,
                        new Sighting("osv", oneFlaw, OBSERVED, T1, SHA_A, null, 51),
                        new Sighting("nvd", cve, RECONSTRUCTED, T1, SHA_B, null, 52)), kev),
                new Vulnerability(List.of(severalFlaws),
                        List.of(new Sighting("osv", severalFlaws, OBSERVED, T2, SHA_A, null, 51)),
                        new Sighting("cisa-kev", advisoryCve, OBSERVED, T3, SHA_B, null, 52)));
    }

    @Test
    void aPackageTheLedgerHasNoRowsForListsNothing() {
        String purl = "pkg:npm/known-when-test-" + UUID.randomUUID() + "@1.0.0";

        assertThat(service.knownWhen(Purl.parse(purl), PurlQualifiers.NONE)).isEqualTo(new KnownWhen(purl, List.of()));
    }

    /** Records one document input and inserts the observations for it, as the builder does. */
    private void insert(long systemSeq, Observation... observations) {
        long input = ledger.recordInput("known-when-test:" + UUID.randomUUID(), "document", "known-when-test",
                systemSeq, null, observations.length);
        assertThat(ledger.insert(input, systemSeq, List.of(observations))).isEqualTo(observations.length);
    }

    private static String recordId() {
        return "KWT-" + UUID.randomUUID();
    }

    private static String cve() {
        return "CVE-2099-" + ThreadLocalRandom.current().nextLong(100_000_000_000_000L, 1_000_000_000_000_000L);
    }
}
