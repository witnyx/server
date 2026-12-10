package com.witnyx.cloud.dossier;

import com.witnyx.core.report.TerminalText;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.function.UnaryOperator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

/**
 * {@code dossier.pdf}: {@link DossierPdf#render} of {@link DossierJsonTest#goldenDossier()}, read back with PDFBox.
 * PDFBox may reflow spaces, so the text is compared with every run of white space made one space; a line that wraps
 * at a space reads back the same.
 */
class DossierPdfTest {

    private static final String TENANT_CHAIN_ENTRY_7 = "entry seq 7 (070707070707), anchor 7, qualified 7";

    @Test
    void writesTheSectionsInTheHeadersOrder() throws IOException {
        String text = text(DossierPdf.render(DossierJsonTest.goldenDossier()));

        int at = -1;
        for (String section : List.of("Evidence record", Dossier.STATEMENT, "Scope Tenant:", "Summary Deploys listed:",
                "Deploys In production at the start of the period:", "Recorded in the period:",
                "Periods with no recorded deploy", "Upload gaps", "Findings Finding 1 of 2", "Finding 2 of 2",
                "Coverage of the sources", "Anchors", "How to verify", "Limitations 1. ")) {
            int next = text.indexOf(section, at + 1);
            assertThat(next).as(section).isGreaterThan(at);
            at = next;
        }
    }

    /**
     * The summary counts the system entries the dossier holds, which are the cited ones and the entries that link
     * them to their anchors, so it does not call them cited.
     */
    @Test
    void theSummaryCountsTheSystemEntriesTheDossierHolds() throws IOException {
        Dossier golden = DossierJsonTest.goldenDossier();
        String text = text(DossierPdf.render(golden));

        assertThat(text).contains("Findings: 2 (1 closed, 1 open) System entries held: "
                + golden.systemSeqs().size() + " Anchors: " + golden.anchors().size()).doesNotContain("Cited system");
    }

    /** Read without joining continuation lines: the fixed text carries no mark, so it reads verbatim as it is. */
    @Test
    void carriesTheStatementAndEveryLimitation() throws IOException {
        String text = raw(DossierPdf.render(DossierJsonTest.goldenDossier()));

        assertThat(text).contains(Dossier.STATEMENT);
        for (int i = 0; i < Dossier.LIMITATIONS.size(); i++) {
            assertThat(text).contains((i + 1) + ". " + Dossier.LIMITATIONS.get(i));
        }
    }

    /**
     * Ruling 13: the timestamps are checked against a trust file the reader obtained, never against the dossier's
     * own {@code trust.pem}, with the roots of the providers on the operator's list, never the dossier's; the files
     * are bound through the export entry, which is not timestamped in the dossier; a fresh copy and OpenSSL 3; the
     * script is only as trustworthy as whoever handed it over; the five exit codes, exit 0 naming what only the
     * export entry binds; an entry not yet timestamped is not a failure, but not verified either; an anchor shows
     * when entries existed, not who wrote them; a rewritten record can be timestamped later, so compare the times;
     * and anchor.txt's provider and qualified lines are not checked. Page numbers are taken out, since a page may
     * end in the middle. Read without joining continuation lines: this fixed text carries no mark.
     */
    @Test
    void tellsTheReaderToVerifyWithTheirOwnTrustFile() throws IOException {
        String text = raw(DossierPdf.render(DossierJsonTest.goldenDossier())).replaceAll(" page \\d+ of \\d+", "");

        String section = text.substring(text.indexOf("How to verify "), text.indexOf(" Limitations 1. "));

        assertThat(section).isEqualTo("How to verify "
                + "1. Unzip the dossier into a fresh folder, and check it as unzipped: a file that a file manager "
                + "adds, such as .DS_Store on macOS, fails the first check. SHA256SUMS lists the SHA-256 of every "
                + "file except itself and evidence/entries.jsonl. "
                + "2. evidence/entries.jsonl holds the tenant chain from seq 1. Its last entry is the export entry, "
                + "which carries the SHA-256 of SHA256SUMS, so every file is bound to the tenant chain through the "
                + "export entry, which is not timestamped in this dossier (see step 6). "
                + "3. Obtain the list of the service's timestamp providers from the service's operator (once the "
                + "format document is published, from that document), never from the dossier's anchor.txt files. "
                + "Get each provider's root certificates yourself, from its published certificates (for a qualified "
                + "provider, the EU trusted list), and put them all in one file outside the dossier. An anchor that "
                + "names a provider not on the list, or whose signer is not the provider's published certificate, "
                + "is a reason to reject the dossier. The dossier's own trust.pem files are not proof of who signed "
                + "a timestamp: anyone can make a certificate chain. "
                + "4. The verify.sh in the dossier is only as trustworthy as whoever handed the dossier over: read "
                + "it before you run it (it is short POSIX sh). Once the format document is published, use the "
                + "script published with it, or check that this copy's SHA-256 matches the published one. "
                + "5. Run sh verify.sh -t <your trust file> in the dossier's folder. It needs a POSIX shell and "
                + "OpenSSL 3.0 or later, and no network; the openssl that macOS ships is LibreSSL, which cannot run "
                + "it: use OpenSSL 3. It checks every file, the tenant chain, every system entry the dossier holds, "
                + "every Merkle proof and every timestamp token, and prints one line per check. It also prints the "
                + "SHA-256 fingerprint and subject of each certificate in trust.pem and of each timestamp's signer: "
                + "check them against the provider's published certificates. "
                + "6. Exit code 0 (entries timestamped): every check passed, and every entry before the export "
                + "entry is covered by an anchor whose token verified against your trust file, which shows when "
                + "they existed, not who wrote them; dossier.json, dossier.pdf, ledger/citations.txt, "
                + "README-verify.md, verify.sh, the provider and qualified lines of anchor.txt and the export entry "
                + "itself are bound only by the export entry, which is not yet timestamped. 1: a check failed. 2: a "
                + "tool is missing, the arguments are wrong, or the folder is not a dossier. 3: every check passed, "
                + "but the timestamp signers were checked only against certificates shipped in the dossier (run "
                + "without -t). 4: every check passed with your trust file, but some entries are not yet "
                + "timestamped (or the dossier holds no anchor), so they are not established; export again after the "
                + "next hourly anchor. "
                + "An entry after the last anchor of its chain is reported as not yet timestamped. An entry not yet "
                + "timestamped is not a failure, but it is not verified either (exit 4). The export entry itself is "
                + "always not yet timestamped and does not count; a later dossier of the same tenant carries it "
                + "with its anchor. "
                + "A timestamp names the provider that signed it, not who asked for it. So an anchor shows that the "
                + "entries it covers existed no later than its time; this dossier does not prove who wrote them. "
                + "Whoever holds a dossier can rewrite entries and have them timestamped again later; the anchors "
                + "then carry the later time. The service timestamps each entry within about an hour of its "
                + "recorded time (outages aside), and a dossier ships that first anchor for every entry it cites. "
                + "The script notes, for each anchor, the entries it is the first to timestamp and the earliest and "
                + "latest times they were recorded. For each entry this dossier cites (each is shown here with its "
                + "anchors), find the note whose range holds its seq, and compare that anchor's time with the "
                + "entry's own recorded time: a long gap is a reason to ask the service's operator. A range can "
                + "start long before its anchor in a genuine dossier, because entries the dossier does not cite may "
                + "have been first timestamped by an anchor it does not ship. The script also notes each entry "
                + "recorded before the entry before it: that too is a reason to ask. "
                + "The provider and qualified lines of anchor.txt are what the dossier says, not what was checked: "
                + "compare the signer with the provider's published certificate, and check a qualified provider on "
                + "the EU trusted list yourself. "
                + "7. README-verify.md explains each step.");
    }

    @Test
    void showsADaySightingAsItsDateOnly() throws IOException {
        String text = text(DossierPdf.render(DossierJsonTest.goldenDossier()));

        assertThat(text).contains("cisa-kev: CVE-2024-12345, reconstructed, 2024-06-12 (date only)")
                .contains("exploited: cisa-kev CVE-2024-12345, reconstructed, 2024-06-12 (date only)")
                .contains("osv: GHSA-4v7x-pqr2-9c3m, observed, 2026-10-30 06:00:00.789 UTC")
                .doesNotContain("2024-06-12 00:00");
    }

    @Test
    void labelsTheTimesTheCustomersCiReported() throws IOException {
        String text = text(DossierPdf.render(DossierJsonTest.goldenDossier()));

        assertThat(text).contains("2026-10-28 09:00:00.000 UTC: \"deploy\", environment \"production\"")
                .contains("CI time 2026-10-28 08:59:58.250 UTC (reported by customer)")
                .contains("failed at 2026-11-05 13:10:00.000 UTC (reported by customer)")
                .contains("no CI time");
    }

    @Test
    void showsPeopleByNameOrAsErased() throws IOException {
        String text = text(DossierPdf.render(DossierJsonTest.goldenDossier()));

        assertThat(text).contains("by \"Dana M?ller\" (user:66666666-6666-4666-8666-666666666601)")
                .contains("to user:66666666-6666-4666-8666-666666666602 (person erased)")
                .doesNotContain("@example");
    }

    /**
     * Each cited entry, the tenant chain's head among them: seq, the first 12 hex digits of its hash, and its anchors
     * (ruling 5).
     */
    @Test
    void citesEachEntryWithItsSeqShortHashAndAnchors() throws IOException {
        String text = text(DossierPdf.render(DossierJsonTest.goldenDossier()));

        assertThat(text).contains(TENANT_CHAIN_ENTRY_7)
                .contains("entry seq 4 (040404040404), not yet timestamped")
                .contains("entry seq 13 (131313131313), not yet timestamped")
                .contains("osv GHSA-4v7x-pqr2-9c3m, system seq 1201, not yet timestamped")
                .contains("system seq 1300, not yet timestamped")
                .contains("document d1d1d1d1d1d1, listed in manifest d2d2d2d2d2d2")
                .contains("document d3d3d3d3d3d3, stored as the entry's body")
                .contains("Tenant chain: 42, described through entry seq 17 (171717171717), not yet timestamped; "
                        + "the dossier's export entry comes after it")
                .doesNotContain("040404040404040404");

        Dossier withAnchors = withAnchoring(DossierJsonTest.goldenDossier(), List.of(
                new EntryAnchoring(1, 1201, 12L, 15L), new EntryAnchoring(42, 4, 12L, null),
                new EntryAnchoring(42, 17, 12L, 15L)));
        String anchored = text(DossierPdf.render(withAnchors));
        assertThat(anchored).contains("system seq 1201, anchor 12, qualified 15")
                .contains("entry seq 4 (040404040404), anchor 12, no qualified anchor yet")
                .contains("described through entry seq 17 (171717171717), anchor 12, qualified 15; the dossier's");
    }

    /**
     * Next to every known-when answer, the coverage of the system sources that feed each ledger source; and the gap
     * kinds as ruling 8 defines them: {@code missed} only for the two archiver sources, since a batch source records
     * nothing on a day with nothing to ask.
     */
    @Test
    void showsCoverageBesideKnownWhenAndAFindingOutsideTheAnswer() throws IOException {
        byte[] pdf = DossierPdf.render(DossierJsonTest.goldenDossier());
        String text = text(pdf);

        assertThat(text)
                .contains("known-when, today's ledger answer for CVE-2024-12345, GHSA-4v7x-pqr2-9c3m:")
                .contains("coverage: osv first snapshot 2026-09-01 06:00:00.000 UTC, 4 gaps in the period")
                .contains("coverage: cisa-kev not in this dossier; kev-history not in this dossier")
                .contains("ghsa: no sighting coverage: ghsa-history not in this dossier")
                .contains("euvd: no sighting coverage: euvd has no snapshot by the end of the period")
                .contains("known-when: not in today's ledger answer coverage for cisa-kev:")
                .contains("osv: first snapshot 2026-09-01 06:00:00.000 UTC, system seq 1001, not in this dossier "
                        + "13 snapshots counted in the period")
                .contains("euvd: no snapshot by the end of the period 0 snapshots counted in the period")
                .contains("partial 2026-11-09 06:00:00.000 UTC, system seq 1290, not in this dossier, 2 failed, "
                        + "5 not asked")
                .contains("missed 2026-11-01 00:00:00.000 UTC to 2026-11-15 00:00:00.000 UTC");
        assertThat(raw(pdf)).contains("For each source: its first snapshot recorded by the end of the period, and its "
                + "gaps in the period. A snapshot counts when it validated, fully or in part; an unavailable or "
                + "invalid run does not count. missed (cisa-kev and enisa-kev only): no snapshot that counts for "
                + "longer than 8 hours. The other sources record a run only on days they had something to ask, so a "
                + "day without a run shows nothing either way. unavailable: the source could not be read. partial: "
                + "a run that failed some items or did not ask some. invalid: a run whose snapshot did not "
                + "validate.");
        assertThat(count(raw(pdf), "An empty answer, or a source missing from one, proves nothing before that "
                + "source's coverage begins.")).isEqualTo(3);
    }

    /**
     * A coverage seq (a source's first snapshot, a gap's run) names a system entry that the dossier may or may not
     * hold: a cited one is shown with its anchoring, like every cited system entry; one that only links a cited entry
     * to its anchor is in evidence/system.jsonl; any other is not in the dossier.
     */
    @Test
    void citesCoverageEntriesByWhetherTheDossierHoldsThem() throws IOException {
        Dossier golden = DossierJsonTest.goldenDossier();
        Instant at = Instant.parse("2026-11-08T06:00:00Z");
        List<SourceCoverage> coverage = List.of(new SourceCoverage("osv", Instant.parse("2026-09-01T06:00:00Z"),
                1201L, 13, List.of(
                        new CoverageGap("unavailable", at, at, 1250L, 0, 0),
                        new CoverageGap("partial", at.plusSeconds(86_400), at.plusSeconds(86_400), 1300L, 2, 5),
                        new CoverageGap("invalid", at.plusSeconds(172_800), at.plusSeconds(172_800), 1295L, 0, 0))));
        List<EntryAnchoring> anchoring = new ArrayList<>(golden.anchoring());
        anchoring.add(new EntryAnchoring(1, 1201, 12L, 15L));
        Dossier dossier = new Dossier(golden.generatedAt(), golden.tenant(), golden.scope(), golden.serviceName(),
                golden.chain(), golden.deploys(), golden.currentAtStart(), golden.quietPeriods(), golden.uploadGaps(),
                golden.findings(), coverage, anchoring, golden.anchors(), golden.systemSeqs());

        String text = text(DossierPdf.render(dossier));

        assertThat(golden.systemSeqs()).containsExactly(1201L, 1250L, 1300L);
        assertThat(text)
                .contains("osv: first snapshot 2026-09-01 06:00:00.000 UTC, system seq 1201, anchor 12, qualified 15 "
                        + "13 snapshots counted in the period")
                .contains("unavailable 2026-11-08 06:00:00.000 UTC, system seq 1250, in evidence/system.jsonl")
                .contains("partial 2026-11-09 06:00:00.000 UTC, system seq 1300, not yet timestamped, 2 failed, "
                        + "5 not asked")
                .contains("invalid 2026-11-10 06:00:00.000 UTC, system seq 1295, not in this dossier");
    }

    /**
     * The service's fixed text (the statement, the limitations, how to verify, the explanations) wraps without the
     * mark, so it reads verbatim with its words in order; a line holding a customer value still marks its
     * continuation. Read without joining continuation lines.
     */
    @Test
    void printsTheFixedTextVerbatimAndStillMarksCustomerValues() throws IOException {
        Dossier golden = DossierJsonTest.goldenDossier();
        String name = "Acme " + "w".repeat(40) + " " + "x".repeat(40);
        byte[] pdf = DossierPdf.render(outside(golden, s -> s.equals(golden.tenant().name()) ? name : s));
        List<String> lines = lines(pdf);
        String raw = raw(pdf);

        int statement = lines.indexOf("This record shows events as received and observed by the service. It is not "
                + "legal advice,");
        assertThat(statement).isNotNegative();
        assertThat(lines.get(statement + 1)).isEqualTo("and it does not show that a product was free of defects.");
        assertThat(raw).contains(Dossier.STATEMENT).contains("7. README-verify.md explains each step.");
        for (int i = 0; i < Dossier.LIMITATIONS.size(); i++) {
            assertThat(raw).contains((i + 1) + ". " + Dossier.LIMITATIONS.get(i));
        }
        int howToVerify = lines.indexOf("How to verify");
        int limitations = lines.indexOf("Limitations");
        assertThat(lines.subList(howToVerify, lines.size())).noneMatch(line -> line.startsWith("|"));
        assertThat(howToVerify).isLessThan(limitations);

        assertThat(lines).contains("Tenant: \"Acme " + "w".repeat(40), "| " + "x".repeat(40) + "\"",
                "| " + "x".repeat(40) + "\" (11111111-1111-4111-8111-111111111111)");
    }

    @Test
    void showsTheResponseClockWithReadableDurations() throws IOException {
        String text = text(DossierPdf.render(DossierJsonTest.goldenDossier()));

        assertThat(text).contains("time to acknowledge 1h 10m 30.250s, from the first accepted alert")
                .contains("time to fix 3d 5h 25m 0.500s, from the first accepted alert")
                .contains("closed as fixed by deploy 33333333-3333-4333-8333-333333333302")
                .contains("acknowledged not recorded closed open time to acknowledge not measured")
                .contains("\"production\": 4d 14h 30m 0.500s")
                .doesNotContain("PT1H");
        assertThat(DossierPdf.duration(Duration.parse("PT26H3M"))).isEqualTo("1d 2h 3m");
        assertThat(DossierPdf.duration(Duration.ZERO)).isEqualTo("0s");
        assertThat(DossierPdf.duration(Duration.ofMillis(500))).isEqualTo("0.500s");
        assertThat(DossierPdf.duration(Duration.ofDays(2).plusSeconds(7))).isEqualTo("2d 7s");
    }

    /**
     * Every outside string (the customer strings and the history reference) passes {@code TerminalText.safe} and
     * then becomes printable ASCII, in double quotes, with a backslash before each backslash. A string shown without
     * {@code safe} would read {@code ???} here, and one shown without the {@code ?} rule would make the writer refuse
     * it.
     */
    @Test
    void showsEveryOutsideStringMadeSafeAndAscii() throws IOException {
        String mark = String.valueOf((char) 0x1B) + (char) 0x202E + (char) 0xFC;
        String shown = TerminalText.safe(mark).replace((char) 0xFC, '?');
        Dossier golden = DossierJsonTest.goldenDossier();

        byte[] pdf = DossierPdf.render(outside(golden, s -> s + mark));
        String text = text(pdf);

        assertThat(text).doesNotContain("??");
        assertThat(text).contains("Tenant: " + quoted(TerminalText.safe(golden.tenant().name()) + shown))
                .contains("service " + quoted("checkout-api" + shown) + " (22222222")
                .contains(quoted("deploy" + shown) + ", environment " + quoted("production" + shown))
                .contains("commit " + quoted("a1b2c3d" + shown)).contains("commit " + quoted("e4f5a6b" + shown))
                .contains("reason: " + quoted("network timeout" + shown))
                .contains("component: " + quoted("pkg:npm/left-pad@1.3.0" + shown))
                .contains("by " + quoted("Dana M?ller" + shown) + " (user:")
                .contains("history " + quoted("cisa-kev:dateAdded@3f2a9c1" + shown));
        for (int i = 15; i < pdf.length; i++) {
            assertThat(pdf[i] == '\n' || (pdf[i] >= 0x20 && pdf[i] <= 0x7E)).as("byte %d", i).isTrue();
        }
    }

    @Test
    void writesTheSameBytesForTheSameDossier() {
        assertThat(DossierPdf.render(DossierJsonTest.goldenDossier()))
                .isEqualTo(DossierPdf.render(DossierJsonTest.goldenDossier()));
    }

    /** Spec section 4: the text claims nothing; "legal advice" appears only in the fixed statement. */
    @Test
    void neverUsesTheForbiddenWords() throws IOException {
        for (Dossier dossier : List.of(DossierJsonTest.goldenDossier(), vulnerabilityDossier())) {
            String text = text(DossierPdf.render(dossier)).replace(Dossier.STATEMENT, "").toLowerCase(Locale.ROOT);

            assertThat(text).doesNotContain("compliant").doesNotContain("compliance").doesNotContain("guarantee")
                    .doesNotContain("court-proof").doesNotContain("court proof").doesNotContain("legal advice")
                    .doesNotContain("protect").doesNotContainPattern("\\bcra\\b");
        }
    }

    @Test
    void runsManyFindingsOverSeveralPages() throws IOException {
        Dossier golden = DossierJsonTest.goldenDossier();
        List<FindingRecord> findings = new ArrayList<>();
        for (int i = 0; i < 30; i++) {
            FindingRecord f = golden.findings().get(i % 2);
            findings.add(new FindingRecord(UUID.randomUUID(), f.service(), f.serviceName(), f.environment(), f.ids(),
                    f.idsCut(), f.component(), f.opened(), f.exploitedAtOpen(), f.basis(), f.notAffected(),
                    f.alerts(), f.acknowledged(), f.closed(), f.clock(), f.knownWhen()));
        }
        Dossier many = new Dossier(golden.generatedAt(), golden.tenant(), golden.scope(), golden.serviceName(),
                golden.chain(), golden.deploys(), golden.currentAtStart(), golden.quietPeriods(), golden.uploadGaps(),
                findings, golden.coverage(), golden.anchoring(), golden.anchors(), golden.systemSeqs());

        try (PDDocument document = Loader.loadPDF(DossierPdf.render(many))) {
            int pages = document.getNumberOfPages();
            assertThat(pages).isGreaterThan(10);
            String text = read(document);
            assertThat(text).contains("Finding 30 of 30").contains("page 1 of " + pages)
                    .endsWith("page " + pages + " of " + pages);
        }
    }

    /** An empty chain keeps its own head line: there is no head entry to cite. */
    @Test
    void writesAVulnerabilityDossier() throws IOException {
        String text = text(DossierPdf.render(vulnerabilityDossier()));

        assertThat(text).contains("Vulnerability: CVE-2024-12345, in every service of the tenant; no period")
                .contains("Tenant chain: 42, with no entries before this dossier's export entry Summary")
                .contains("Deploys listed: 0 (cited by the findings)")
                .contains("Deploys Cited by the findings: none")
                .contains("Not shown: a dossier for one vulnerability has no period.")
                .contains("No findings in this scope.")
                .contains("which for one vulnerability runs from the earliest finding's opening")
                .contains("none: no cited entry was timestamped yet")
                .doesNotContain("Period:");
    }

    /**
     * A customer value cannot pose as a line of the record: it is quoted, with a backslash before a quote inside it
     * and each run of spaces made one space, and a line that wraps continues on lines marked "| ", which no line of
     * the record starts with. Here every outside value ends in a quote, spaces and the text of a cited entry, and the
     * first finding's package URL is long enough for its line to wrap just before that text.
     */
    @Test
    void customerTextCannotPoseAsALineOfTheRecord() throws IOException {
        String crafted = "entry seq 5 (abcdefabcdef), anchor 9, qualified 9";
        String purl = "pkg:npm/" + "a".repeat(64);
        Dossier dossier = outside(DossierJsonTest.goldenDossier(),
                s -> (s.equals("pkg:npm/left-pad@1.3.0") ? purl : s) + "\"" + " ".repeat(90) + crafted);

        byte[] pdf = DossierPdf.render(dossier);
        List<String> lines = lines(pdf);

        assertThat(lines).doesNotContain(crafted).noneMatch(line -> line.startsWith("entry seq 5 (abcdefabcdef)"));
        int component = lines.indexOf("component: \"" + purl + "\\\"");
        assertThat(component).isNotNegative();
        assertThat(lines.get(component + 1)).isEqualTo("| " + crafted + "\"");
        assertThat(text(pdf)).contains("component: \"" + purl + "\\\" " + crafted + "\"")
                .contains("reason: \"network timeout\\\" " + crafted + "\"")
                .contains("history \"cisa-kev:dateAdded@3f2a9c1\\\" " + crafted + "\"");
    }

    /**
     * A sighting from a source outside the ledger's six is shown by its own name, with its own name as its
     * coverage, which this dossier does not hold; the render does not fail on it.
     */
    @Test
    void showsASightingFromASourceOutsideTheLedgersSix() throws IOException {
        Dossier golden = DossierJsonTest.goldenDossier();
        FindingRecord f = golden.findings().getFirst();
        List<SightingRecord> listed = new ArrayList<>(f.knownWhen().listed());
        listed.add(new SightingRecord("redhat", "RHSA-2024:1234", "observed", Instant.parse("2026-10-31T07:00:00Z"),
                false, null, "d4".repeat(32), 1310, "body", "d4".repeat(32)));
        FindingRecord withRedhat = new FindingRecord(f.finding(), f.service(), f.serviceName(), f.environment(),
                f.ids(), f.idsCut(), f.component(), f.opened(), f.exploitedAtOpen(), f.basis(), f.notAffected(),
                f.alerts(), f.acknowledged(), f.closed(), f.clock(),
                new KnownWhenRecord(f.knownWhen().ids(), listed, f.knownWhen().exploited()));
        Dossier dossier = withFindings(golden, List.of(withRedhat, golden.findings().get(1)));

        assertThatCode(() -> DossierPdf.render(dossier)).doesNotThrowAnyException();
        String text = text(DossierPdf.render(dossier));

        assertThat(text).contains("nvd: no sighting coverage: nvd")
                .contains("redhat: RHSA-2024:1234, observed, 2026-10-31 07:00:00.000 UTC "
                        + "document d4d4d4d4d4d4, stored as the entry's body system seq 1310, not yet timestamped "
                        + "coverage: redhat not in this dossier exploited: cisa-kev CVE-2024-12345");
        assertThat(text.indexOf("nvd: no sighting")).isLessThan(text.indexOf("redhat: RHSA-2024:1234"));
    }

    private static Dossier vulnerabilityDossier() {
        return new Dossier(Instant.parse("2026-11-17T10:00:00Z"),
                new TenantRef(UUID.fromString("11111111-1111-4111-8111-111111111111"), "Acme", 42),
                DossierScope.vulnerability("CVE-2024-12345"), null, new ChainRef(42, 0, null), List.of(), List.of(),
                List.of(), List.of(), List.of(), List.of(), List.of(), List.of(), List.of());
    }

    private static Dossier withAnchoring(Dossier d, List<EntryAnchoring> anchoring) {
        return new Dossier(d.generatedAt(), d.tenant(), d.scope(), d.serviceName(), d.chain(), d.deploys(),
                d.currentAtStart(), d.quietPeriods(), d.uploadGaps(), d.findings(), d.coverage(), anchoring,
                d.anchors(), d.systemSeqs());
    }

    /** {@code d} with {@code o} applied to every string that is customer text or a history reference. */
    private static Dossier outside(Dossier d, UnaryOperator<String> o) {
        UnaryOperator<String> nullable = s -> s == null ? null : o.apply(s);
        List<DeployRecord> deploys = d.deploys().stream().map(x -> new DeployRecord(x.entry(), x.deploy(),
                x.service(), o.apply(x.serviceName()), o.apply(x.environment()), o.apply(x.event()),
                nullable.apply(x.commit()), x.reportedAt(), x.metadata(), x.sbom(), x.report(), x.components(),
                x.componentsWithPurl())).toList();
        List<QuietPeriod> quiet = d.quietPeriods().stream()
                .map(q -> new QuietPeriod(o.apply(q.environment()), q.from(), q.to())).toList();
        List<UploadGapRecord> gaps = d.uploadGaps().stream().map(g -> new UploadGapRecord(g.entry(), g.service(),
                o.apply(g.environment()), o.apply(g.event()), nullable.apply(g.commit()), g.failedAt(),
                nullable.apply(g.reason()))).toList();
        UnaryOperator<SightingRecord> sighting = s -> s == null ? null : new SightingRecord(s.source(), s.record(),
                s.grade(), s.asOf(), s.dayPrecision(), nullable.apply(s.historyRef()), s.document(), s.systemSeq(),
                s.via(), s.viaSha256());
        List<FindingRecord> findings = d.findings().stream().map(f -> new FindingRecord(f.finding(), f.service(),
                o.apply(f.serviceName()), o.apply(f.environment()), f.ids(), f.idsCut(),
                new ComponentRef(f.component().deploy(), f.component().position(),
                        nullable.apply(f.component().purl())),
                f.opened(), f.exploitedAtOpen(), f.basis(), f.notAffected(),
                f.alerts().stream().map(a -> new AlertRecord(a.entry(), a.message(), a.recipient(),
                        nullable.apply(a.recipientName()), a.reason(), a.delivery())).toList(),
                f.acknowledged() == null ? null : new AckRecord(f.acknowledged().entry(),
                        f.acknowledged().message(), f.acknowledged().actor(), nullable.apply(f.acknowledged().name())),
                f.closed(), f.clock(),
                f.knownWhen() == null ? null : new KnownWhenRecord(f.knownWhen().ids(),
                        f.knownWhen().listed().stream().map(sighting).toList(),
                        sighting.apply(f.knownWhen().exploited())))).toList();
        return new Dossier(d.generatedAt(), new TenantRef(d.tenant().id(), o.apply(d.tenant().name()),
                d.tenant().chain()), d.scope(), nullable.apply(d.serviceName()), d.chain(), deploys,
                d.currentAtStart(), quiet, gaps, findings, d.coverage(), d.anchoring(), d.anchors(), d.systemSeqs());
    }

    private static Dossier withFindings(Dossier d, List<FindingRecord> findings) {
        return new Dossier(d.generatedAt(), d.tenant(), d.scope(), d.serviceName(), d.chain(), d.deploys(),
                d.currentAtStart(), d.quietPeriods(), d.uploadGaps(), findings, d.coverage(), d.anchoring(),
                d.anchors(), d.systemSeqs());
    }

    private static String text(byte[] pdf) throws IOException {
        try (PDDocument document = Loader.loadPDF(pdf)) {
            return read(document);
        }
    }

    /**
     * The text as a reader takes it in: each continuation line, which {@link PdfWriter#wrap} marks "| ", joined to
     * the line it continues, and every run of white space made one space.
     */
    private static String read(PDDocument document) throws IOException {
        return normalised(new PDFTextStripper().getText(document).replaceAll("\\R\\h*\\|\\h*", " "));
    }

    /** The text as it is, continuation marks and all, with every run of white space made one space. */
    private static String raw(byte[] pdf) throws IOException {
        return normalised(String.join("\n", lines(pdf)));
    }

    /** The lines as PDFBox reads them back, without their indentation; a continuation line keeps its mark. */
    private static List<String> lines(byte[] pdf) throws IOException {
        try (PDDocument document = Loader.loadPDF(pdf)) {
            return new PDFTextStripper().getText(document).lines().map(String::strip).toList();
        }
    }

    /** A customer value as the PDF shows it: in double quotes, with a backslash before each backslash and quote. */
    private static String quoted(String shown) {
        return "\"" + shown.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    private static String normalised(String text) {
        return PdfWriterTest.normalised(text);
    }

    private static int count(String text, String part) {
        int n = 0;
        for (int at = text.indexOf(part); at >= 0; at = text.indexOf(part, at + 1)) {
            n++;
        }
        return n;
    }
}
