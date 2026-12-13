package com.witnyx.cloud.ledger;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.ledger.KnownWhen.Sighting;
import com.witnyx.cloud.ledger.KnownWhen.Vulnerability;
import com.witnyx.cloud.ledger.osv.OsvRecordParser;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.PurlQualifiers;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.witnyx.cloud.ledger.Observation.OBSERVED;
import static com.witnyx.cloud.ledger.Observation.RECONSTRUCTED;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Known-when as a pure function (spec sections 6.3 and 11). Log4Shell is built from recorded feed fixtures, read by
 * the ledger's own parsers where they exist; the EUVD, NVD and reconstructed KEV observations are built by hand, as
 * Tasks 11 and 12 will derive them. Then one focused case per rule. {@link Ledger} stands in for {@link LedgerStore}
 * and answers in the same order: as of, then row ID.
 */
class KnownWhenTest {

    private static final String CVE = "CVE-2021-44228";
    private static final String GHSA = "GHSA-jfh8-c2jp-5v3q";
    private static final String EUVD = "EUVD-2021-34768";
    private static final String LOG4J_CORE = "pkg:maven/org.apache.logging.log4j/log4j-core";

    /** C1's archiver snapshots of the two exploited lists. */
    private static final Instant ENISA_RECORDED = Instant.parse("2026-11-16T07:15:01.234Z");
    private static final Instant CISA_RECORDED = Instant.parse("2026-11-16T07:15:02.345Z");
    /** The next daily ledger run: OSV first, then EUVD. */
    private static final Instant OSV_RECORDED = Instant.parse("2026-11-17T02:40:03.456Z");
    private static final Instant EUVD_RECORDED = Instant.parse("2026-11-17T02:41:10.567Z");
    /** NVD's {@code published} for CVE-2021-44228, which NVD gives in UTC without a zone. */
    private static final Instant NVD_PUBLISHED = Instant.parse("2021-12-10T10:15:09.143Z");
    /** The oldest version of the advisory file in {@code github/advisory-database}. */
    private static final Instant GHSA_FIRST_COMMIT = Instant.parse("2022-02-15T07:07:48Z");
    private static final String GHSA_HISTORY_REF =
            "github/advisory-database@a251e54891749aeb6ae0e46f83d2626779a76748";
    /** CISA's {@code dateAdded} at 00:00 UTC: the CVE was listed before {@code cisagov/kev-data} began (ruling 24). */
    private static final Instant KEV_DATE_ADDED = Instant.parse("2021-12-10T00:00:00Z");
    private static final String KEV_HISTORY_REF = "cisa-kev:dateAdded@2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f";
    /** Stand-ins for the stored EUVD answer, NVD record and first kev-data file, which these tests do not read. */
    private static final String EUVD_SHA = "e".repeat(64);
    private static final String NVD_SHA = "d".repeat(64);
    private static final String KEV_FILE_SHA = "c".repeat(64);

    private static final String ENISA_FILE = "/archiver/enisa-kev-dump.json";
    private static final String CISA_FILE = "/archiver/cisa-kev.json";
    private static final String OSV_FILE = "/ledger/osv/GHSA-jfh8-c2jp-5v3q.json";
    private static final String GHSA_FILE = "/ledger/osv/GHSA-jfh8-c2jp-5v3q-a251e548.json";
    private static final String ALSA_2025_1330 = "/ledger/osv/ALSA-2025_1330.json";
    private static final String UBUNTU_CVE_2022_40735 = "/ledger/osv/UBUNTU-CVE-2022-40735.json";
    private static final String ALMALINUX_8_OPENSSL =
            "pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7?distro=almalinux-8&epoch=1";

    private static final Sighting KEV_LISTED = new Sighting("cisa-kev", CVE, RECONSTRUCTED, KEV_DATE_ADDED,
            KEV_FILE_SHA, KEV_HISTORY_REF, 24);
    private static final Sighting ENISA_LISTED = new Sighting("enisa-kev", CVE, OBSERVED, ENISA_RECORDED,
            sha256(ENISA_FILE), null, 10);
    private static final Sighting EUVD_LISTED = new Sighting("euvd", EUVD, OBSERVED, EUVD_RECORDED, EUVD_SHA, null,
            21);
    private static final Sighting OSV_LISTED = new Sighting("osv", GHSA, OBSERVED, OSV_RECORDED, sha256(OSV_FILE),
            null, 20);
    private static final Sighting GHSA_LISTED = new Sighting("ghsa", GHSA, RECONSTRUCTED, GHSA_FIRST_COMMIT,
            sha256(GHSA_FILE), GHSA_HISTORY_REF, 23);
    private static final Sighting NVD_LISTED = new Sighting("nvd", CVE, RECONSTRUCTED, NVD_PUBLISHED, NVD_SHA, null,
            22);

    // The focused cases: one package, a range that includes 1.3.0, and four days.
    private static final String LEFT_PAD = "npm:left-pad";
    private static final String LEFT_PAD_130 = "pkg:npm/left-pad@1.3.0";
    private static final Map<String, Object> BEFORE_2 = before("2.0.0");
    private static final Map<String, Object> BEFORE_1 = before("1.0.0");
    private static final Instant T1 = Instant.parse("2026-11-01T00:00:00Z");
    private static final Instant T2 = Instant.parse("2026-11-02T00:00:00Z");
    private static final Instant T3 = Instant.parse("2026-11-03T00:00:00Z");
    private static final Instant T4 = Instant.parse("2026-11-04T00:00:00Z");
    private static final String SHA = "a".repeat(64);

    @Test
    void log4ShellIn2141IsListedBySixSourcesEachAtItsEarliestWithItsGrade() throws LedgerRejectedException {
        Ledger ledger = log4Shell();

        KnownWhen answer = ledger.knownWhen(LOG4J_CORE + "@2.14.1");

        // CISA's catalog was observed on 16 Nov 2026, but its dateAdded says 10 Dec 2021: the earlier date wins,
        // graded reconstructed, for both the listing and the exploited marking.
        assertThat(answer).isEqualTo(new KnownWhen(LOG4J_CORE + "@2.14.1", List.of(new Vulnerability(
                List.of(CVE, EUVD, GHSA),
                List.of(KEV_LISTED, ENISA_LISTED, EUVD_LISTED, OSV_LISTED, GHSA_LISTED, NVD_LISTED),
                KEV_LISTED))));
        assertThat(ledger.asked).containsExactly(Set.of(CVE, GHSA));
    }

    @Test
    void aReconstructedKevDateIsADayAndEverythingElseIsAnInstant() throws LedgerRejectedException {
        KnownWhen answer = log4Shell().knownWhen(LOG4J_CORE + "@2.14.1");

        Vulnerability vulnerability = answer.vulnerabilities().get(0);
        // Log4Shell's dateAdded "2021-12-10" is a calendar date, stored as 00:00 UTC
        assertThat(vulnerability.exploited().precision()).isEqualTo(Sighting.Precision.DAY);
        assertThat(vulnerability.exploited().asOf()).isEqualTo(KEV_DATE_ADDED);
        assertThat(vulnerability.listed()).extracting(Sighting::source, Sighting::precision).containsExactly(
                tuple("cisa-kev", Sighting.Precision.DAY), tuple("enisa-kev", Sighting.Precision.INSTANT),
                tuple("euvd", Sighting.Precision.INSTANT), tuple("osv", Sighting.Precision.INSTANT),
                tuple("ghsa", Sighting.Precision.INSTANT), tuple("nvd", Sighting.Precision.INSTANT));
        // a commit of kev-data is an instant, and so is an observed CISA sighting
        assertThat(new Sighting("cisa-kev", CVE, RECONSTRUCTED, T1, SHA, "cisagov/kev-data@abc123", 1).precision())
                .isEqualTo(Sighting.Precision.INSTANT);
        assertThat(seen("cisa-kev", CVE, OBSERVED, T1, 1).precision()).isEqualTo(Sighting.Precision.INSTANT);
    }

    @Test
    void precisionIsDerivedFromTheHistoryReferenceAndCannotBeSetApart() {
        // no component carries it, so no constructor call can make it disagree with the reference
        assertThat(Sighting.class.getRecordComponents()).extracting(java.lang.reflect.RecordComponent::getName)
                .doesNotContain("precision");
        assertThat(new Sighting("cisa-kev", CVE, RECONSTRUCTED, T1, SHA, "cisa-kev:dateAdded@x", 1).precision())
                .isEqualTo(Sighting.Precision.DAY);
        assertThat(new Sighting("cisa-kev", CVE, RECONSTRUCTED, T1, SHA, null, 1).precision())
                .isEqualTo(Sighting.Precision.INSTANT);
    }

    @Test
    void in2122OnlyTheAdvisorysFirstVersionListsItSoOsvIsAbsent() throws LedgerRejectedException {
        // GitHub's first version said every version before 2.15.0; today's OSV record says 2.4 to 2.12.2 (fixed).
        KnownWhen answer = log4Shell().knownWhen(LOG4J_CORE + "@2.12.2");

        assertThat(answer).isEqualTo(new KnownWhen(LOG4J_CORE + "@2.12.2", List.of(new Vulnerability(
                List.of(CVE, EUVD, GHSA),
                List.of(KEV_LISTED, ENISA_LISTED, EUVD_LISTED, GHSA_LISTED, NVD_LISTED),
                KEV_LISTED))));
    }

    @Test
    void in2171NothingListsItAndNothingElseIsAsked() throws LedgerRejectedException {
        Ledger ledger = log4Shell();

        assertThat(ledger.knownWhen(LOG4J_CORE + "@2.17.1"))
                .isEqualTo(new KnownWhen(LOG4J_CORE + "@2.17.1", List.of()));
        assertThat(ledger.asked).isEmpty();
    }

    @Test
    void recordsWhoseIdentifiersOverlapAreOneVulnerabilityEvenThroughAThirdRecord() {
        Ledger ledger = new Ledger();
        // Read in as-of order, the link comes last: it merges two groups already formed.
        ledger.add(1, List.of(
                ranged("osv", OBSERVED, "OSV-C", List.of("CVE-2099-0003"), T1),
                ranged("osv", OBSERVED, "OSV-A", List.of("CVE-2099-0001"), T2),
                ranged("osv", OBSERVED, "OSV-B", List.of("CVE-2099-0002"), T3),
                ranged("ghsa", RECONSTRUCTED, "GHSA-LINK", List.of("CVE-2099-0001", "CVE-2099-0002"), T4)));

        KnownWhen answer = ledger.knownWhen(LEFT_PAD_130);

        // the earliest listed comes first, although its identifiers sort after the other's
        assertThat(answer.vulnerabilities()).containsExactly(
                new Vulnerability(List.of("CVE-2099-0003", "OSV-C"), List.of(seen("osv", "OSV-C", OBSERVED, T1, 1)),
                        null),
                new Vulnerability(List.of("CVE-2099-0001", "CVE-2099-0002", "GHSA-LINK", "OSV-A", "OSV-B"),
                        List.of(seen("osv", "OSV-A", OBSERVED, T2, 1), seen("ghsa", "GHSA-LINK", RECONSTRUCTED, T4, 1)),
                        null));
    }

    @Test
    void rangesForAnotherPackageOrThatMissTheVersionDoNotCountThoughTheyShareAnIdentifier() {
        Ledger ledger = new Ledger();
        ledger.add(1, List.of(
                ranged("osv", OBSERVED, "OSV-A", List.of("CVE-2099-0001"), T3),
                // the same record's entry for another package, earlier
                new Observation("osv", OBSERVED, "OSV-A", List.of("CVE-2099-0001"), "npm:right-pad", BEFORE_2, false,
                        T1, SHA, null),
                // GitHub's advisory for that other package
                new Observation("ghsa", RECONSTRUCTED, "GHSA-OTHER", List.of("CVE-2099-0001"), "npm:right-pad",
                        BEFORE_2, false, T1, SHA, GHSA_HISTORY_REF),
                // an older range for this package, which ends before the version
                new Observation("ghsa", RECONSTRUCTED, "GHSA-OLD", List.of("CVE-2099-0001"), LEFT_PAD, BEFORE_1,
                        false, T2, SHA, GHSA_HISTORY_REF),
                // a range from a source other than OSV and GitHub, which no parser gives
                new Observation("euvd", OBSERVED, "EUVD-2099-9", List.of(), LEFT_PAD, BEFORE_2, false, T1, SHA,
                        null)));

        KnownWhen answer = ledger.knownWhen(LEFT_PAD_130);

        assertThat(answer.vulnerabilities()).containsExactly(new Vulnerability(
                List.of("CVE-2099-0001", "OSV-A"), List.of(seen("osv", "OSV-A", OBSERVED, T3, 1)), null));
        // handed every row, not only the package's, the function still keeps to the package
        assertThat(KnownWhenService.compute(Purl.parse(LEFT_PAD_130), PurlQualifiers.NONE, ledger.rows, ledger::byIdentifiers))
                .isEqualTo(answer);
    }

    @Test
    void theOtherSourcesJoinThroughTheRangedRecordsIdentifiersOnce() {
        Ledger ledger = new Ledger();
        ledger.add(1, List.of(ranged("osv", OBSERVED, "OSV-A", List.of("CVE-2099-0001"), T2)));
        ledger.add(2, List.of(
                // EUVD names a second CVE beside the first: it joins and widens the identifiers shown ...
                about("euvd", OBSERVED, "EUVD-2099-1", List.of("CVE-2099-0001", "CVE-2099-0002"), false, T3),
                // ... but what is said about the second CVE alone is not looked up
                about("nvd", RECONSTRUCTED, "CVE-2099-0002", List.of(), false, T1),
                about("cisa-kev", OBSERVED, "CVE-2099-0002", List.of(), true, T1)));

        KnownWhen answer = ledger.knownWhen(LEFT_PAD_130);

        assertThat(answer.vulnerabilities()).containsExactly(new Vulnerability(
                List.of("CVE-2099-0001", "CVE-2099-0002", "EUVD-2099-1", "OSV-A"),
                List.of(seen("euvd", "EUVD-2099-1", OBSERVED, T3, 2), seen("osv", "OSV-A", OBSERVED, T2, 1)),
                null));
        assertThat(ledger.asked).containsExactly(Set.of("CVE-2099-0001", "OSV-A"));
    }

    @Test
    void anObservationSharingIdentifiersWithTwoVulnerabilitiesJoinsBothWithoutMergingThem() {
        Ledger ledger = new Ledger();
        ledger.add(1, List.of(
                ranged("osv", OBSERVED, "OSV-A", List.of("CVE-2099-0001"), T1),
                ranged("osv", OBSERVED, "OSV-B", List.of("CVE-2099-0002"), T2)));
        ledger.add(2, List.of(
                about("euvd", OBSERVED, "EUVD-2099-1", List.of("CVE-2099-0001", "CVE-2099-0002"), false, T3)));

        Sighting euvd = seen("euvd", "EUVD-2099-1", OBSERVED, T3, 2);
        assertThat(ledger.knownWhen(LEFT_PAD_130).vulnerabilities()).containsExactly(
                new Vulnerability(List.of("CVE-2099-0001", "CVE-2099-0002", "EUVD-2099-1", "OSV-A"),
                        List.of(euvd, seen("osv", "OSV-A", OBSERVED, T1, 1)), null),
                new Vulnerability(List.of("CVE-2099-0001", "CVE-2099-0002", "EUVD-2099-1", "OSV-B"),
                        List.of(euvd, seen("osv", "OSV-B", OBSERVED, T2, 1)), null));
    }

    @Test
    void onlyTheTwoExploitedListsMarkItExploited() {
        Ledger ledger = new Ledger();
        ledger.add(1, List.of(
                ranged("osv", OBSERVED, "OSV-A", List.of("CVE-2099-0001"), T1),
                ranged("osv", OBSERVED, "OSV-B", List.of("CVE-2099-0002"), T1)));
        // EUVD's own exploited date comes from ENISA's list; it is not a third source (ruling 27)
        ledger.add(2, List.of(about("euvd", OBSERVED, "EUVD-2099-1", List.of("CVE-2099-0001"), true, T2)));
        // a row of an exploited list that does not mark it exploited lists it, but is not the marking
        ledger.add(3, List.of(about("cisa-kev", OBSERVED, "CVE-2099-0001", List.of(), false, T2)));
        ledger.add(4, List.of(about("enisa-kev", OBSERVED, "CVE-2099-0001", List.of(), true, T3)));
        ledger.add(5, List.of(about("cisa-kev", OBSERVED, "CVE-2099-0001", List.of(), true, T4)));

        List<Vulnerability> vulnerabilities = ledger.knownWhen(LEFT_PAD_130).vulnerabilities();

        assertThat(vulnerabilities).extracting(Vulnerability::exploited).containsExactly(
                seen("enisa-kev", "CVE-2099-0001", OBSERVED, T3, 4), null);
        assertThat(vulnerabilities.getFirst().listed()).containsExactly(
                seen("cisa-kev", "CVE-2099-0001", OBSERVED, T2, 3), seen("enisa-kev", "CVE-2099-0001", OBSERVED, T3, 4),
                seen("euvd", "EUVD-2099-1", OBSERVED, T2, 2), seen("osv", "OSV-A", OBSERVED, T1, 1));
    }

    @Test
    void theEarliestWinsWhateverItsGradeAndTheGradeIsShown() {
        Ledger ledger = new Ledger();
        ledger.add(1, List.of(
                ranged("osv", OBSERVED, "OSV-A", List.of("CVE-2099-0001"), T1),
                ranged("osv", OBSERVED, "OSV-B", List.of("CVE-2099-0002"), T1)));
        ledger.add(2, List.of(
                about("cisa-kev", OBSERVED, "CVE-2099-0001", List.of(), true, T3),
                about("cisa-kev", OBSERVED, "CVE-2099-0002", List.of(), true, T2)));
        ledger.add(3, List.of(
                new Observation("cisa-kev", RECONSTRUCTED, "CVE-2099-0001", List.of(), null, null, true, T2, SHA,
                        KEV_HISTORY_REF),
                new Observation("cisa-kev", RECONSTRUCTED, "CVE-2099-0002", List.of(), null, null, true, T3, SHA,
                        KEV_HISTORY_REF)));

        List<Vulnerability> vulnerabilities = ledger.knownWhen(LEFT_PAD_130).vulnerabilities();

        // a reconstructed date before the observed one wins ...
        Sighting reconstructed = new Sighting("cisa-kev", "CVE-2099-0001", RECONSTRUCTED, T2, SHA, KEV_HISTORY_REF, 3);
        // ... and an observed date before the reconstructed one wins too
        Sighting observed = seen("cisa-kev", "CVE-2099-0002", OBSERVED, T2, 2);
        assertThat(vulnerabilities).containsExactly(
                new Vulnerability(List.of("CVE-2099-0001", "OSV-A"),
                        List.of(reconstructed, seen("osv", "OSV-A", OBSERVED, T1, 1)), reconstructed),
                new Vulnerability(List.of("CVE-2099-0002", "OSV-B"),
                        List.of(observed, seen("osv", "OSV-B", OBSERVED, T1, 1)), observed));
    }

    @Test
    void tiesGoToTheRowWrittenFirstAndVulnerabilitiesListedAtOnceGoByIdentifier() {
        Ledger ledger = new Ledger();
        ledger.add(1, List.of(
                ranged("osv", OBSERVED, "OSV-B", List.of(), T1),
                ranged("osv", OBSERVED, "OSV-A", List.of("CVE-2099-0001"), T1)));
        ledger.add(2, List.of(about("enisa-kev", OBSERVED, "CVE-2099-0001", List.of("EUVD-2099-1"), true, T2)));
        ledger.add(3, List.of(about("cisa-kev", OBSERVED, "CVE-2099-0001", List.of(), true, T2)));
        ledger.add(4, List.of(about("enisa-kev", OBSERVED, "CVE-2099-0001", List.of(), true, T2)));

        KnownWhen answer = ledger.knownWhen(LEFT_PAD_130);

        // ENISA's row was written before CISA's at the same time, so it is the exploited marking, although
        // cisa-kev comes first in the listing
        Sighting enisa = seen("enisa-kev", "CVE-2099-0001", OBSERVED, T2, 2);
        assertThat(answer.vulnerabilities()).containsExactly(
                new Vulnerability(List.of("CVE-2099-0001", "EUVD-2099-1", "OSV-A"),
                        List.of(seen("cisa-kev", "CVE-2099-0001", OBSERVED, T2, 3), enisa,
                                seen("osv", "OSV-A", OBSERVED, T1, 1)),
                        enisa),
                new Vulnerability(List.of("OSV-B"), List.of(seen("osv", "OSV-B", OBSERVED, T1, 1)), null));
        // the rule is the row ID, not the order the rows arrive in
        assertThat(KnownWhenService.compute(Purl.parse(LEFT_PAD_130), PurlQualifiers.NONE,
                ledger.byPackage(LEFT_PAD).reversed(),
                ids -> ledger.byIdentifiers(ids).reversed())).isEqualTo(answer);
    }

    @Test
    void theAnswerCannotBeChanged() throws LedgerRejectedException {
        KnownWhen answer = log4Shell().knownWhen(LOG4J_CORE + "@2.14.1");
        Vulnerability vulnerability = answer.vulnerabilities().getFirst();

        assertThatThrownBy(() -> answer.vulnerabilities().clear()).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> vulnerability.ids().clear()).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> vulnerability.listed().clear()).isInstanceOf(UnsupportedOperationException.class);
    }

    // --- an RPM epoch written as a package URL qualifier (issue #10) ---

    /**
     * Syft writes epoch 1 as a qualifier and OSV writes it in its versions: 1:1.1.1k-9.el8_7 is past the fix of
     * AlmaLinux's ALSA-2022:5818 and inside the second range, while 1.1.1k-9.el8_7 (epoch 0) is the other way round.
     */
    @Test
    void anEpochQualifierGoesInFrontOfTheVersionBeforeRangesAreMatched() {
        Ledger ledger = openSslInEpoch1();

        assertThat(ledger.knownWhen("pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7?arch=x86_64&distro=almalinux-8&epoch=1")
                .vulnerabilities()).extracting(Vulnerability::ids).containsExactly(List.of("RPM-INTRODUCED-IN-1"));
        assertThat(ledger.knownWhen("pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7").vulnerabilities())
                .extracting(Vulnerability::ids).containsExactly(List.of("ALSA-2022:5818"));
    }

    @Test
    void anEpochOfZeroOrOnAVersionWithItsOwnChangesNothing() {
        Ledger ledger = openSslInEpoch1();

        assertThat(ledger.knownWhen("pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7?epoch=0").vulnerabilities())
                .extracting(Vulnerability::ids).containsExactly(List.of("ALSA-2022:5818"));
        assertThat(ledger.knownWhen("pkg:rpm/almalinux/openssl@1:1.1.1k-9.el8_7?epoch=2").vulnerabilities())
                .extracting(Vulnerability::ids).containsExactly(List.of("RPM-INTRODUCED-IN-1"));
    }

    // --- upstream (issue #17): distribution records name their CVE there, not in aliases ---

    /**
     * Looney Tunables in Debian 12: Debian's record and its advisory each name CVE-2023-4911 in {@code upstream}
     * only. One flaw each, so they are one vulnerability, shown with the CVE, and CISA's listing and NVD's record
     * join it through the CVE.
     */
    @Test
    void aDistributionRecordAndItsAdvisoryAreOneVulnerabilityShownWithTheirCve() throws LedgerRejectedException {
        Ledger ledger = new Ledger();
        ledger.add(30, osvRecord(30, "/ledger/osv/DEBIAN-CVE-2023-4911.json", "DEBIAN-CVE-2023-4911"));
        ledger.add(31, osvRecord(31, "/ledger/osv/DSA-5514-1.json", "DSA-5514-1"));
        ledger.add(32, List.of(
                about("cisa-kev", OBSERVED, "CVE-2023-4911", List.of(), true, T2),
                about("nvd", RECONSTRUCTED, "CVE-2023-4911", List.of(), false, T1)));

        KnownWhen answer = ledger.knownWhen("pkg:deb/debian/glibc@2.36-9%2Bdeb12u1?arch=amd64&distro=debian-12");

        Sighting kev = seen("cisa-kev", "CVE-2023-4911", OBSERVED, T2, 32);
        assertThat(answer.vulnerabilities()).containsExactly(new Vulnerability(
                List.of("CVE-2023-4911", "DEBIAN-CVE-2023-4911", "DSA-5514-1"),
                List.of(kev,
                        new Sighting("osv", "DEBIAN-CVE-2023-4911", OBSERVED, OSV_RECORDED,
                                sha256("/ledger/osv/DEBIAN-CVE-2023-4911.json"), null, 30),
                        seen("nvd", "CVE-2023-4911", RECONSTRUCTED, T1, 32)),
                kev));
    }

    /**
     * Red Hat's advisory fixes four flaws. CISA's listing of one of them marks it exploited and the exploited
     * sighting names that CVE, but the listing is not when this advisory was known: it is not listed, and the four
     * CVEs are not shown. EUVD and NVD do not join through them at all.
     */
    @Test
    void anAdvisoryForSeveralFlawsIsExploitedThroughItsCvesWithoutListingOrShowingThem()
            throws LedgerRejectedException {
        Ledger ledger = new Ledger();
        ledger.add(40, osvRecord(40, "/ledger/osv/RHSA-2023_5453.json", "RHSA-2023:5453"));
        ledger.add(41, List.of(
                about("enisa-kev", OBSERVED, "CVE-2023-4911", List.of(), true, T3),
                about("cisa-kev", OBSERVED, "CVE-2023-4911", List.of(), true, T2),
                about("cisa-kev", OBSERVED, "CVE-2023-4806", List.of(), false, T1),
                about("nvd", RECONSTRUCTED, "CVE-2023-4911", List.of(), false, T1),
                about("euvd", OBSERVED, "EUVD-2023-4911", List.of("CVE-2023-4911"), true, T1)));

        KnownWhen answer = ledger.knownWhen("pkg:rpm/redhat/glibc@2.34-60.el9?arch=x86_64&distro=rhel-9.2");

        assertThat(answer.vulnerabilities()).containsExactly(new Vulnerability(
                List.of("RHSA-2023:5453"),
                List.of(new Sighting("osv", "RHSA-2023:5453", OBSERVED, OSV_RECORDED,
                        sha256("/ledger/osv/RHSA-2023_5453.json"), null, 40)),
                seen("cisa-kev", "CVE-2023-4911", OBSERVED, T2, 41)));
        assertThat(ledger.asked).containsExactly(Set.of("RHSA-2023:5453",
                "CVE-2023-4527", "CVE-2023-4806", "CVE-2023-4813", "CVE-2023-4911"));
    }

    /**
     * Two advisories for several flaws that share a CVE stay two vulnerabilities, and a record of that one CVE is a
     * third. CISA's listing of the CVE joins the third and marks all three exploited, merging none.
     */
    @Test
    void advisoriesForSeveralFlawsThatShareACveStayApart() {
        Ledger ledger = new Ledger();
        ledger.add(1, List.of(
                fromUpstream("ADV-2099-1", List.of("CVE-2099-0001", "CVE-2099-0002"), T1),
                fromUpstream("ADV-2099-2", List.of("CVE-2099-0002", "CVE-2099-0003"), T2),
                fromUpstream("ONE-2099-3", List.of("CVE-2099-0002"), T3)));
        ledger.add(2, List.of(about("cisa-kev", OBSERVED, "CVE-2099-0002", List.of(), true, T4)));

        KnownWhen answer = ledger.knownWhen(LEFT_PAD_130);

        Sighting kev = seen("cisa-kev", "CVE-2099-0002", OBSERVED, T4, 2);
        assertThat(answer.vulnerabilities()).containsExactly(
                new Vulnerability(List.of("ADV-2099-1"), List.of(seen("osv", "ADV-2099-1", OBSERVED, T1, 1)), kev),
                new Vulnerability(List.of("ADV-2099-2"), List.of(seen("osv", "ADV-2099-2", OBSERVED, T2, 1)), kev),
                new Vulnerability(List.of("CVE-2099-0002", "ONE-2099-3"),
                        List.of(kev, seen("osv", "ONE-2099-3", OBSERVED, T3, 1)), kev));
    }

    /** The observations of a stored OSV record, as the ledger's parser derives them at OSV_RECORDED. */
    // --- the distribution rule (issue #16), on records as OSV served them on 2026-12-13 ---

    /**
     * AlmaLinux's ALSA-2025:1330 is for AlmaLinux 9 only, and its range would include an AlmaLinux 8 openssl. That one
     * does not read it. An AlmaLinux openssl whose release is not known reads it, as the core does, and so does an
     * AlmaLinux 9 one.
     */
    @Test
    void aRecordForAnotherReleaseOnlyIsNotRead() throws LedgerRejectedException {
        Ledger ledger = new Ledger();
        ledger.add(50, osvRecord(50, ALSA_2025_1330, "ALSA-2025:1330"));

        assertThat(ledger.knownWhen(ALMALINUX_8_OPENSSL).vulnerabilities()).isEmpty();
        for (String purl : List.of("pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7?epoch=1",
                "pkg:rpm/almalinux/openssl@3.2.2-6.el9_5?distro=almalinux-9.5&epoch=1")) {
            assertThat(ledger.knownWhen(purl).vulnerabilities()).as(purl).extracting(Vulnerability::ids)
                    .containsExactly(List.of("ALSA-2025:1330", "CVE-2024-12797"));
        }
    }

    /**
     * Rocky Linux's RLSA-2025:1330 is the same fix for the same CVE, under the same package key. An AlmaLinux openssl
     * never reads it, with its release or without, and a Rocky Linux one reads only it. A Debian openssl never reads
     * Ubuntu's entries, though the FIPS-preview one has no fix and so includes every version.
     */
    @Test
    void anotherDistributionsEntriesAreNeverRead() throws LedgerRejectedException {
        Ledger ledger = new Ledger();
        ledger.add(50, osvRecord(50, ALSA_2025_1330, "ALSA-2025:1330"));
        ledger.add(51, osvRecord(51, "/ledger/osv/RLSA-2025_1330.json", "RLSA-2025:1330"));
        ledger.add(52, osvRecord(52, UBUNTU_CVE_2022_40735, "UBUNTU-CVE-2022-40735"));

        for (String purl : List.of("pkg:rpm/almalinux/openssl@3.2.2-6.el9_5?distro=almalinux-9&epoch=1",
                "pkg:rpm/almalinux/openssl@3.2.2-6.el9_5?epoch=1")) {
            assertThat(ledger.knownWhen(purl).vulnerabilities()).as(purl).extracting(Vulnerability::ids)
                    .containsExactly(List.of("ALSA-2025:1330", "CVE-2024-12797"));
        }
        assertThat(ledger.knownWhen("pkg:rpm/rocky-linux/openssl@3.2.2-6.el9_5?distro=rocky-linux-9&epoch=1")
                .vulnerabilities()).extracting(Vulnerability::ids)
                .containsExactly(List.of("CVE-2024-12797", "RLSA-2025:1330"));
        for (String purl : List.of("pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12",
                "pkg:deb/debian/openssl@3.0.11-1~deb12u2")) {
            assertThat(ledger.knownWhen(purl).vulnerabilities()).as(purl).isEmpty();
        }
    }

    /**
     * DSA-5514-1 has entries for Debian 11 and 12, DEBIAN-CVE-2023-4911 for Debian 12, 13 and 14. A Debian 11 glibc
     * reads the advisory's Debian 11 entry only; Debian 12's ranges, which include its version, are not read.
     */
    @Test
    void aDebianReleaseReadsOnlyItsOwnEntries() throws LedgerRejectedException {
        Ledger ledger = new Ledger();
        ledger.add(30, osvRecord(30, "/ledger/osv/DEBIAN-CVE-2023-4911.json", "DEBIAN-CVE-2023-4911"));
        ledger.add(31, osvRecord(31, "/ledger/osv/DSA-5514-1.json", "DSA-5514-1"));

        KnownWhen answer = ledger.knownWhen("pkg:deb/debian/glibc@2.31-13%2Bdeb11u6?arch=amd64&distro=debian-11");

        assertThat(answer.vulnerabilities()).singleElement().satisfies(vulnerability -> {
            assertThat(vulnerability.ids()).containsExactly("CVE-2023-4911", "DSA-5514-1");
            assertThat(vulnerability.listed()).extracting(Sighting::recordId).containsExactly("DSA-5514-1");
        });
    }

    /**
     * Red Hat names minor releases in its ecosystems: RHSA-2025:21248 is for "enterprise_linux:10.1", RHSA-2026:38805
     * for the 8.8 E4S and TUS streams. Each counts for every release with the same major version, as the core reads
     * them; a Red Hat 9 openssl, whose version both ranges would include, reads neither.
     */
    @Test
    void redHatMinorReleasesCountForTheirMajorRelease() throws LedgerRejectedException {
        Ledger ledger = new Ledger();
        ledger.add(60, osvRecord(60, "/ledger/osv/RHSA-2025_21248.json", "RHSA-2025:21248"));
        ledger.add(61, osvRecord(61, "/ledger/osv/RHSA-2026_38805.json", "RHSA-2026:38805"));

        for (String release : List.of("rhel-10.1", "rhel-10.0")) {
            assertThat(ledger.knownWhen("pkg:rpm/redhat/openssl@3.5.1-3.el10?distro=" + release + "&epoch=1")
                    .vulnerabilities()).as(release).extracting(Vulnerability::ids)
                    .containsExactly(List.of("CVE-2025-9230", "RHSA-2025:21248"));
        }
        assertThat(ledger.knownWhen("pkg:rpm/redhat/openssl@1.1.1k-9.el8_7?distro=rhel-8.7&epoch=1")
                .vulnerabilities()).extracting(Vulnerability::ids)
                .containsExactly(List.of("CVE-2026-28390", "RHSA-2026:38805"));
        assertThat(ledger.knownWhen("pkg:rpm/redhat/openssl@1.0.2k-26.el9?distro=rhel-9.6&epoch=1")
                .vulnerabilities()).isEmpty();
    }

    /**
     * UBUNTU-CVE-2022-40735 has an entry for Ubuntu 22.04 itself and two for its FIPS variants. A 22.04 openssl reads
     * only the release's entry, which says 3.0.2-0ubuntu1.16 is fixed. FIPS-preview's entry has no fix: it is read
     * only when the release is not known.
     */
    @Test
    void theReleaseItselfIsReadBeforeItsVariants() throws LedgerRejectedException {
        Ledger ledger = new Ledger();
        ledger.add(52, osvRecord(52, UBUNTU_CVE_2022_40735, "UBUNTU-CVE-2022-40735"));
        List<String> ids = List.of("CVE-2022-40735", "UBUNTU-CVE-2022-40735");

        assertThat(ledger.knownWhen("pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.16?distro=ubuntu-22.04")
                .vulnerabilities()).isEmpty();
        assertThat(ledger.knownWhen("pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.15?distro=ubuntu-22.04")
                .vulnerabilities()).extracting(Vulnerability::ids).containsExactly(ids);
        assertThat(ledger.knownWhen("pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.16").vulnerabilities())
                .extracting(Vulnerability::ids).containsExactly(ids);
    }

    /**
     * USN-5051-2 names Ubuntu 14.04 and 16.04 only as Ubuntu Pro. A 16.04 openssl reads its Pro entry; a 14.04 one does
     * not read 16.04's, whose range would include its version.
     */
    @Test
    void aVariantIsReadWhenTheRecordHasNoEntryForTheReleaseItself() throws LedgerRejectedException {
        Ledger ledger = new Ledger();
        ledger.add(53, osvRecord(53, "/ledger/osv/USN-5051-2.json", "USN-5051-2"));

        assertThat(ledger.knownWhen("pkg:deb/ubuntu/openssl@1.0.2g-1ubuntu4.20?distro=ubuntu-16.04")
                .vulnerabilities()).extracting(Vulnerability::ids)
                .containsExactly(List.of("CVE-2021-3712", "USN-5051-2"));
        assertThat(ledger.knownWhen("pkg:deb/ubuntu/openssl@1.0.2g-1ubuntu4.20?distro=ubuntu-14.04")
                .vulnerabilities()).isEmpty();
    }

    /**
     * A row stored before issue #16 has no ecosystem. It is read as before, beside the newer rows of its record, until
     * the ledger is derived again, so its earlier date still counts. An ecosystem outside the table, such as Wolfi's
     * for an Alpine package, is read too.
     */
    @Test
    void aRowWithoutAnEcosystemAndOneOutsideTheTableAreReadAsBefore() throws LedgerRejectedException {
        Ledger ledger = new Ledger();
        ledger.add(49, List.of(new Observation("osv", OBSERVED, "ALSA-2025:1330", List.of(), "rpm:openssl",
                rpmRange("0", "1:3.2.2-6.el9_5.1"), false, T1, SHA, null, List.of("CVE-2024-12797"))));
        ledger.add(50, osvRecord(50, ALSA_2025_1330, "ALSA-2025:1330"));
        ledger.add(70, List.of(new Observation("osv", OBSERVED, "CGA-2222-3333-4444", List.of(), "apk:openssl",
                rpmRange("0", "3.3.2-r1"), false, T1, SHA, null, List.of(), "Wolfi")));

        assertThat(ledger.knownWhen(ALMALINUX_8_OPENSSL).vulnerabilities()).singleElement()
                .satisfies(vulnerability -> {
                    assertThat(vulnerability.ids()).containsExactly("ALSA-2025:1330", "CVE-2024-12797");
                    assertThat(vulnerability.listed()).extracting(Sighting::asOf, Sighting::systemSeq)
                            .containsExactly(tuple(T1, 49L));
                });
        assertThat(ledger.knownWhen("pkg:apk/alpine/openssl@3.3.2-r0?arch=x86_64&distro=alpine-3.20.3")
                .vulnerabilities()).extracting(Vulnerability::ids).containsExactly(List.of("CGA-2222-3333-4444"));
    }

    private static List<Observation> osvRecord(long systemSeq, String file, String id) throws LedgerRejectedException {
        byte[] record = resource(file);
        return new OsvRecordParser().parse(new ParseInput("osv", systemSeq, OSV_RECORDED, Sha256.hex(record), record,
                id + "@2026-12-12T00:00:00Z", "2026-12-12T00:00:00Z", Map.of()));
    }

    /** An OSV record about {@code npm:left-pad}, every version before 2.0.0, whose CVEs are in {@code upstream}. */
    private static Observation fromUpstream(String recordId, List<String> upstream, Instant asOf) {
        return new Observation("osv", OBSERVED, recordId, List.of(), LEFT_PAD, BEFORE_2, false, asOf, SHA, null,
                upstream);
    }

    /** Two OSV records about {@code rpm:openssl}: one fixed in 1:1.1.1k-7.el8_6, one from 1:1.1.1k-8.el8_7. */
    private static Ledger openSslInEpoch1() {
        Ledger ledger = new Ledger();
        ledger.add(30, List.of(
                new Observation("osv", OBSERVED, "ALSA-2022:5818", List.of(), "rpm:openssl",
                        rpmRange("0", "1:1.1.1k-7.el8_6"), false, T1, SHA, null),
                new Observation("osv", OBSERVED, "RPM-INTRODUCED-IN-1", List.of(), "rpm:openssl",
                        rpmRange("1:1.1.1k-8.el8_7", "1:1.1.1k-12.el8_9"), false, T2, SHA, null)));
        return ledger;
    }

    /** An RPM range as OSV writes it ({@code ECOSYSTEM}): from {@code introduced} up to, not including, {@code fixed}. */
    private static Map<String, Object> rpmRange(String introduced, String fixed) {
        return Map.of("ranges", List.of(Map.of("type", "ECOSYSTEM", "events",
                List.of(Map.of("introduced", introduced), Map.of("fixed", fixed)))), "versions", List.of());
    }

    @Test
    void aPurlWithoutAVersionIsRefused() {
        LedgerStore store = mock(LedgerStore.class);
        Purl unversioned = Purl.parse(LOG4J_CORE);

        assertThatThrownBy(() -> new KnownWhenService(store).knownWhen(unversioned, PurlQualifiers.NONE))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("known-when needs a package URL with a version");
        assertThatThrownBy(() -> KnownWhenService.compute(unversioned, PurlQualifiers.NONE, List.of(), ids -> List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("known-when needs a package URL with a version");
        // the record's constructor allows a blank version, which "introduced 0" would otherwise match
        assertThatThrownBy(() -> new KnownWhenService(store).knownWhen(new Purl("npm", null, "left-pad", " "),
                PurlQualifiers.NONE))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("known-when needs a package URL with a version");
        verifyNoInteractions(store);
    }

    @Test
    void aPurlWithoutAPackageKeyListsNothingAndReadsNothing() {
        LedgerStore store = mock(LedgerStore.class);
        // "npm:" and 2,048 more bytes: longer than any key the ledger can hold
        Purl tooLong = new Purl("npm", null, "a".repeat(PackageKey.MAX_BYTES), "1.0.0");
        assertThat(PackageKey.of(tooLong)).isEmpty();

        assertThat(new KnownWhenService(store).knownWhen(tooLong, PurlQualifiers.NONE))
                .isEqualTo(new KnownWhen(tooLong.canonical(), List.of()));
        verifyNoInteractions(store);
    }

    /** Log4Shell as the ledger holds it after the snapshots and both histories, in system-chain order. */
    private static Ledger log4Shell() throws LedgerRejectedException {
        Ledger ledger = new Ledger();
        byte[] enisa = resource(ENISA_FILE);
        ledger.add(10, new EnisaKevParser().parse(snapshot("enisa-kev", 10, ENISA_RECORDED, enisa)));
        byte[] cisa = resource(CISA_FILE);
        ledger.add(11, new CisaKevParser().parse(snapshot("cisa-kev", 11, CISA_RECORDED, cisa)));
        byte[] record = resource(OSV_FILE);
        ledger.add(20, new OsvRecordParser().parse(new ParseInput("osv", 20, OSV_RECORDED, Sha256.hex(record),
                record, GHSA + "@2025-10-22T19:37:02.616807Z", "2025-10-22T19:37:02.616807Z", Map.of())));
        ledger.add(21, List.of(new Observation("euvd", OBSERVED, EUVD, List.of(CVE, GHSA), null, null, false,
                EUVD_RECORDED, EUVD_SHA, null)));
        ledger.add(22, List.of(new Observation("nvd", RECONSTRUCTED, CVE, List.of(), null, null, false,
                NVD_PUBLISHED, NVD_SHA, null)));
        byte[] advisory = resource(GHSA_FILE);
        ledger.add(23, OsvRecordParser.observations(LedgerJson.read(advisory), "ghsa", RECONSTRUCTED,
                GHSA_FIRST_COMMIT, Sha256.hex(advisory), GHSA_HISTORY_REF));
        ledger.add(24, List.of(new Observation("cisa-kev", RECONSTRUCTED, CVE, List.of(), null, null, true,
                KEV_DATE_ADDED, KEV_FILE_SHA, KEV_HISTORY_REF)));
        return ledger;
    }

    private static ParseInput snapshot(String source, long systemSeq, Instant recordedAt, byte[] body) {
        return new ParseInput(source, systemSeq, recordedAt, Sha256.hex(body), body, null, null, Map.of());
    }

    /** An observation about {@code npm:left-pad} whose range includes every version before 2.0.0. */
    private static Observation ranged(String source, String grade, String recordId, List<String> aliases,
                                      Instant asOf) {
        return new Observation(source, grade, recordId, aliases, LEFT_PAD, BEFORE_2, false, asOf, SHA, null);
    }

    /** An observation about no one package, as the exploited lists, EUVD and NVD give them. */
    private static Observation about(String source, String grade, String recordId, List<String> aliases,
                                     boolean exploited, Instant asOf) {
        return new Observation(source, grade, recordId, aliases, null, null, exploited, asOf, SHA, null);
    }

    private static Sighting seen(String source, String recordId, String grade, Instant asOf, long systemSeq) {
        return new Sighting(source, recordId, grade, asOf, SHA, null, systemSeq);
    }

    private static Map<String, Object> before(String fixed) {
        return Map.of("ranges", List.of(Map.of("type", "SEMVER", "events",
                List.of(Map.of("introduced", "0"), Map.of("fixed", fixed)))), "versions", List.of());
    }

    private static String sha256(String name) {
        return Sha256.hex(resource(name));
    }

    private static byte[] resource(String name) {
        try (InputStream in = KnownWhenTest.class.getResourceAsStream(name)) {
            if (in == null) {
                throw new IllegalStateException("no test resource " + name);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * Stands in for {@link LedgerStore}: rows get IDs in the order they are added, both lookups answer in as-of,
     * then ID order, and each identifier lookup is remembered.
     */
    private static final class Ledger {

        private static final Comparator<StoredObservation> LEDGER_ORDER =
                Comparator.comparing((StoredObservation row) -> row.observation().asOf())
                        .thenComparingLong(StoredObservation::id);

        private final List<StoredObservation> rows = new ArrayList<>();
        private final List<Set<String>> asked = new ArrayList<>();

        void add(long systemSeq, List<Observation> observations) {
            for (Observation observation : observations) {
                rows.add(new StoredObservation(rows.size() + 1, observation, systemSeq));
            }
        }

        List<StoredObservation> byPackage(String packageKey) {
            return rows.stream()
                    .filter(row -> packageKey.equals(row.observation().packageKey()))
                    .sorted(LEDGER_ORDER)
                    .toList();
        }

        List<StoredObservation> byIdentifiers(Collection<String> ids) {
            asked.add(Set.copyOf(ids));
            return rows.stream()
                    .filter(row -> !Collections.disjoint(row.observation().aliases(), ids))
                    .sorted(LEDGER_ORDER)
                    .toList();
        }

        KnownWhen knownWhen(String purl) {
            Purl parsed = Purl.parse(purl);
            return KnownWhenService.compute(parsed, PurlQualifiers.parse(purl),
                    byPackage(PackageKey.of(parsed).orElseThrow()), this::byIdentifiers);
        }
    }
}
