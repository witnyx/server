package com.witnyx.cloud.dossier;

import com.witnyx.core.report.TerminalText;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;

/**
 * Writes {@code dossier.pdf}: the dossier for people (spec sections 3 item 4 and 10), as plain text on A4 pages
 * (ruling 12, {@link PdfWriter}).
 *
 * <p>The sections, in order: title and statement; scope, tenant and period; summary counts; deploys; periods with no
 * recorded deploy; upload gaps; each finding; coverage of every source; anchors; how to verify; limitations.
 *
 * <p>Text rules:
 * <ul>
 *   <li>Customer text (the tenant's and services' names, environments, events, commits, package URLs, upload-gap
 *       reasons, people's names) and a sighting's history reference, which is feed text, pass
 *       {@link TerminalText#safe} first (spec section 8), as in {@link DossierJson}; then every character outside
 *       printable ASCII becomes {@code ?}. Every other string of the model gets the same {@code ?} rule, so the
 *       writer never meets a character it refuses. Each outside value is then shown in double quotes, with a
 *       backslash before a quote or backslash inside it and each run of spaces made one space; a line that wraps
 *       continues on lines marked "| " ({@link PdfWriter#wrap}). So a value cannot pose as a line of the record.
 *       Only the service's own fixed text, built from constants (the statement, the explanations, how to verify,
 *       the limitations), wraps without the mark, so it reads verbatim.</li>
 *   <li>Times are the service's recorded times, {@code uuuu-MM-dd HH:mm:ss.SSS UTC}; a day-precision sighting shows
 *       its date and "(date only)"; a time the customer's CI reported is labelled "reported by customer" (spec
 *       section 7).</li>
 *   <li>Each cited entry shows its seq, the first 12 hex digits of its hash and its anchors (ruling 5), or "not yet
 *       timestamped". A system entry that only the coverage names is shown as in {@code evidence/system.jsonl} or
 *       as not in this dossier.</li>
 *   <li>A person shows by display name while their identity exists, else as {@code user:<uuid>} "(person erased)"
 *       (spec section 6.4). Email addresses are not in the model.</li>
 * </ul>
 */
public final class DossierPdf {

    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss.SSS 'UTC'", Locale.ROOT).withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DAY =
            DateTimeFormatter.ofPattern("uuuu-MM-dd", Locale.ROOT).withZone(ZoneOffset.UTC);
    /** Hex digits shown of an entry's or artefact's hash. */
    private static final int SHORT_HASH = 12;
    /** Where the values of a section's labelled lines start. */
    private static final int SUMMARY = 24;
    private static final int CLOCK = 28;
    private static final int GAP = 17;
    private static final int ANCHOR = 18;

    /** The ledger's sources, in the ledger's order ({@code KnownWhen.Vulnerability.listed}). */
    private static final List<String> LEDGER_SOURCES = List.of("cisa-kev", "enisa-kev", "euvd", "osv", "ghsa", "nvd");

    private static final String EMPTY_ANSWER = "An empty answer, or a source missing from one, proves nothing "
            + "before that source's coverage begins.";

    private record At(long chain, long seq) {
    }

    private final Dossier dossier;
    private final PdfWriter pdf = new PdfWriter();
    private final Map<At, EntryAnchoring> anchoring = new HashMap<>();
    /** Anchoring of the system chain's entries, by seq: every chain of {@code anchoring} but the tenant's. */
    private final Map<Long, EntryAnchoring> systemAnchoring = new HashMap<>();
    /** The system entries this dossier holds in {@code evidence/system.jsonl}. */
    private final Set<Long> systemSeqs;
    private final Map<String, SourceCoverage> coverage = new HashMap<>();

    private DossierPdf(Dossier dossier) {
        this.dossier = dossier;
        for (EntryAnchoring a : dossier.anchoring()) {
            anchoring.putIfAbsent(new At(a.chain(), a.seq()), a);
            if (a.chain() != dossier.tenant().chain()) {
                systemAnchoring.putIfAbsent(a.seq(), a);
            }
        }
        for (SourceCoverage c : dossier.coverage()) {
            coverage.putIfAbsent(c.source(), c);
        }
        systemSeqs = new HashSet<>(dossier.systemSeqs());
    }

    /** The bytes of {@code dossier.pdf}; the same dossier always gives the same bytes. */
    public static byte[] render(Dossier dossier) {
        DossierPdf r = new DossierPdf(dossier);
        r.title();
        r.scope();
        r.summary();
        r.deploys();
        r.quietPeriods();
        r.uploadGaps();
        r.findings();
        r.coverage();
        r.anchors();
        r.howToVerify();
        r.limitations();
        return r.pdf.finish(dossier.generatedAt());
    }

    private void title() {
        pdf.heading("Evidence record");
        pdf.line("Tenant: " + outside(dossier.tenant().name()));
        pdf.line("Made: " + time(dossier.generatedAt()) + ". Format: dossier version " + Dossier.FORMAT
                + "; dossier.json holds the same record for machines.");
        pdf.blank();
        fixed(Dossier.STATEMENT);
    }

    private void scope() {
        section("Scope");
        DossierScope scope = dossier.scope();
        pdf.line("Tenant:        " + outside(dossier.tenant().name()) + " (" + dossier.tenant().id() + ")");
        if (scope.kind() == DossierScope.Kind.SERVICE) {
            String name = dossier.serviceName() == null ? "name not recorded" : outside(dossier.serviceName());
            pdf.line("Service:       " + name + " (" + scope.service() + ")");
            pdf.line("Period:        from " + time(scope.from()) + " (included)");
            pdf.line("               to " + time(scope.to()) + " (not included)");
        } else {
            pdf.line("Vulnerability: " + ascii(scope.vulnerability()) + ", in every service of the tenant; no period");
        }
        ChainRef chain = dossier.chain();
        if (chain.headSeq() == 0) {
            pdf.line("Tenant chain:  " + chain.chain() + ", with no entries before this dossier's export entry");
        } else {
            pdf.line("Tenant chain:  " + chain.chain() + ", described through "
                    + entry(chain.chain(), chain.headSeq(), chain.headHash())
                    + "; the dossier's export entry comes after it");
        }
    }

    private void summary() {
        section("Summary");
        List<DeployRecord> deploys = dossier.deploys();
        if (isService()) {
            long inPeriod = deploys.stream().filter(this::inPeriod).count();
            pdf.line(field("Deploys listed:", SUMMARY, deploys.size() + " (" + inPeriod + " recorded in the period, "
                    + dossier.currentAtStart().size() + " in production at the start)"));
            pdf.line(field("Periods with no deploy:", SUMMARY, dossier.quietPeriods().size() + " of 24 hours or more"));
        } else {
            pdf.line(field("Deploys listed:", SUMMARY, deploys.size() + " (cited by the findings)"));
        }
        pdf.line(field("Upload gaps reported:", SUMMARY, String.valueOf(dossier.uploadGaps().size())));
        long closed = dossier.findings().stream().filter(f -> f.closed() != null).count();
        pdf.line(field("Findings:", SUMMARY, dossier.findings().size() + " (" + closed + " closed, "
                + (dossier.findings().size() - closed) + " open)"));
        pdf.line(field("System entries held:", SUMMARY, String.valueOf(dossier.systemSeqs().size())));
        pdf.line(field("Anchors:", SUMMARY, String.valueOf(dossier.anchors().size())));
    }

    private void deploys() {
        section("Deploys");
        if (!isService()) {
            pdf.line("Cited by the findings:");
            each(dossier.deploys(), this::deploy, "  none");
            return;
        }
        Set<UUID> atStart = new HashSet<>(dossier.currentAtStart());
        List<DeployRecord> start = new ArrayList<>();
        List<DeployRecord> period = new ArrayList<>();
        List<DeployRecord> other = new ArrayList<>();
        for (DeployRecord d : dossier.deploys()) {
            if (atStart.contains(d.deploy())) {
                start.add(d);
            } else if (inPeriod(d)) {
                period.add(d);
            } else {
                other.add(d);
            }
        }
        pdf.line("In production at the start of the period:");
        each(start, this::deploy, "  none recorded");
        pdf.line("Recorded in the period:");
        each(period, this::deploy, "  none");
        if (!other.isEmpty()) {
            pdf.line("Cited by the findings, recorded outside the period:");
            each(other, this::deploy, "  none");
        }
    }

    private void deploy(DeployRecord d) {
        pdf.line("  " + time(d.entry().recordedAt()) + ": " + outside(d.event()) + ", environment "
                + outside(d.environment()));
        pdf.line("    deploy " + d.deploy());
        pdf.line("    service " + outside(d.serviceName()) + " (" + d.service() + ")");
        pdf.line(d.commit() == null ? "    no commit" : "    commit " + outside(d.commit()));
        pdf.line(d.reportedAt() == null ? "    no CI time"
                : "    CI time " + time(d.reportedAt()) + " (reported by customer)");
        pdf.line("    " + d.components() + " components, " + d.componentsWithPurl() + " with a package URL");
        pdf.line("    metadata " + shortHash(d.metadata()) + ", SBOM " + shortHash(d.sbom()) + ", "
                + (d.report() == null ? "no report" : "report " + shortHash(d.report())));
        pdf.line("    " + entry(d.entry()));
    }

    private void quietPeriods() {
        section("Periods with no recorded deploy");
        if (!isService()) {
            pdf.line("Not shown: a dossier for one vulnerability has no period.");
            return;
        }
        fixed("Each period of 24 hours or more in which no deploy was recorded, per production environment:");
        each(dossier.quietPeriods(), q -> {
            pdf.line("  " + outside(q.environment()) + ": " + duration(Duration.between(q.from(), q.to())));
            pdf.line("    from " + time(q.from()) + " to " + time(q.to()));
        }, "  none");
    }

    private void uploadGaps() {
        section("Upload gaps");
        fixed("Uploads that failed in the customer's CI, as a later upload reported them:");
        each(dossier.uploadGaps(), g -> {
            pdf.line("  " + time(g.entry().recordedAt()) + ": " + outside(g.event()) + ", environment "
                    + outside(g.environment()));
            pdf.line(g.commit() == null ? "    no commit" : "    commit " + outside(g.commit()));
            pdf.line(g.failedAt() == null ? "    no failure time"
                    : "    failed at " + time(g.failedAt()) + " (reported by customer)");
            pdf.line(g.reason() == null ? "    no reason given" : "    reason: " + outside(g.reason()));
            pdf.line("    " + entry(g.entry()));
        }, "  none reported");
    }

    private void findings() {
        section("Findings");
        List<FindingRecord> findings = dossier.findings();
        if (findings.isEmpty()) {
            pdf.line("No findings in this scope.");
        }
        for (int i = 0; i < findings.size(); i++) {
            finding(findings.get(i), i + 1, findings.size());
        }
    }

    private void finding(FindingRecord f, int number, int count) {
        pdf.blank();
        pdf.heading("Finding " + number + " of " + count);
        pdf.line("  finding " + f.finding());
        pdf.line("  identifiers: " + ascii(String.join(", ", f.ids()))
                + (f.idsCut() ? " (cut: the entry holds the first ones only)" : ""));
        pdf.line("  service " + outside(f.serviceName()) + " (" + f.service() + "), environment "
                + outside(f.environment()));
        ComponentRef c = f.component();
        pdf.line("  component: " + (c.purl() == null ? "package URL not recorded" : outside(c.purl())));
        pdf.line("    position " + c.position() + " in deploy " + c.deploy());
        pdf.line("  opened " + time(f.opened().recordedAt()));
        pdf.line("    " + entry(f.opened()));
        pdf.line("  exploited when opened: " + (f.exploitedAtOpen() ? "yes" : "no"));
        pdf.line("  opened on:");
        each(f.basis(), b -> pdf.line("    " + ascii(b.source()) + " " + ascii(b.record()) + ", "
                + systemEntry(b.systemSeq())), "    no ledger row named");
        knownWhen(f.knownWhen());
        notAffected(f.notAffected());
        alerts(f.alerts());
        acknowledged(f.acknowledged());
        closed(f.closed());
        clock(f.clock());
    }

    /** Today's ledger answer per source (ruling 7), each next to the coverage of the sources that feed it. */
    private void knownWhen(KnownWhenRecord k) {
        if (k == null) {
            pdf.line("  known-when: not in today's ledger answer");
            for (String source : LEDGER_SOURCES) {
                pdf.line("    coverage for " + source + ": " + sourceCoverage(source));
            }
        } else {
            pdf.line("  known-when, today's ledger answer for " + ascii(String.join(", ", k.ids())) + ":");
            Set<String> sources = new LinkedHashSet<>(LEDGER_SOURCES);
            k.listed().forEach(s -> sources.add(s.source()));
            for (String source : sources) {
                SightingRecord s = k.listed().stream().filter(l -> l.source().equals(source)).findFirst()
                        .orElse(null);
                if (s == null) {
                    pdf.line("    " + ascii(source) + ": no sighting");
                } else {
                    sighting(ascii(source) + ": ", s);
                }
                pdf.line("      coverage: " + sourceCoverage(source));
            }
            if (k.exploited() == null) {
                pdf.line("    exploited: no exploited sighting");
            } else {
                sighting("exploited: " + ascii(k.exploited().source()) + " ", k.exploited());
            }
        }
        fixed("    " + EMPTY_ANSWER);
    }

    private void sighting(String label, SightingRecord s) {
        String date = s.dayPrecision() ? DAY.format(s.asOf()) + " (date only)" : time(s.asOf());
        pdf.line("    " + label + ascii(s.record()) + ", " + ascii(s.grade()) + ", " + date);
        if (s.historyRef() != null) {
            pdf.line("      history " + outside(s.historyRef()));
        }
        pdf.line("      document " + shortHash(s.document()) + ("body".equals(s.via()) ? ", stored as the entry's body"
                : ", listed in " + ascii(s.via()) + " " + shortHash(s.viaSha256())));
        pdf.line("      " + systemEntry(s.systemSeq()));
    }

    /**
     * The coverage of the system sources that feed one ledger source (ruling 8,
     * {@link SourceCoverageReader#systemSources}). A source outside the ledger's six, which that method refuses, is
     * shown by its own name, so the PDF never fails on a source a later ledger adds.
     */
    private String sourceCoverage(String ledgerSource) {
        List<String> systemSources = LEDGER_SOURCES.contains(ledgerSource)
                ? SourceCoverageReader.systemSources(ledgerSource) : List.of(ledgerSource);
        List<String> parts = new ArrayList<>();
        for (String source : systemSources) {
            SourceCoverage c = coverage.get(source);
            if (c == null) {
                parts.add(ascii(source) + " not in this dossier");
            } else if (c.firstSnapshot() == null) {
                parts.add(ascii(source) + " has no snapshot by the end of the period");
            } else {
                parts.add(ascii(source) + " first snapshot " + time(c.firstSnapshot()) + ", " + c.gaps().size()
                        + (c.gaps().size() == 1 ? " gap" : " gaps") + " in the period");
            }
        }
        return String.join("; ", parts);
    }

    private void notAffected(List<NotAffectedRecord> decisions) {
        each(decisions, n -> {
            pdf.line("  not affected, recorded " + time(n.entry().recordedAt()));
            pdf.line("    report " + shortHash(n.report()) + ", finding index " + n.reportFinding() + ", of deploy "
                    + n.deploy());
            pdf.line("    " + entry(n.entry()));
        }, "  not-affected decisions: none");
    }

    private void alerts(List<AlertRecord> alerts) {
        each(alerts, a -> {
            pdf.line("  alert " + time(a.entry().recordedAt()) + ", delivery " + ascii(a.delivery()) + ", reason "
                    + ascii(a.reason()));
            pdf.line("    to " + person(a.recipient(), a.recipientName()));
            pdf.line("    message " + a.message());
            pdf.line("    " + entry(a.entry()));
        }, "  alerts: none sent");
    }

    private void acknowledged(AckRecord a) {
        if (a == null) {
            pdf.line("  acknowledged: not recorded");
            return;
        }
        pdf.line("  acknowledged " + time(a.entry().recordedAt()));
        pdf.line("    by " + person(a.actor(), a.name()));
        pdf.line("    through the link in message " + a.message());
        pdf.line("    " + entry(a.entry()));
    }

    private void closed(CloseRecord c) {
        if (c == null) {
            pdf.line("  closed: not recorded; the finding is open");
            return;
        }
        pdf.line("  closed as " + ascii(c.as()) + " by deploy " + c.deploy());
        pdf.line("    that deploy was recorded " + time(c.at()));
        pdf.line("    " + entry(c.entry()));
    }

    /** The response clock (ruling 11). */
    private void clock(ClockRecord c) {
        pdf.line("  response clock:");
        pdf.line(field("    opened", CLOCK, time(c.opened())));
        pdf.line(field("    first accepted alert", CLOCK, orElse(c.firstAcceptedAlert(), "none")));
        pdf.line(field("    acknowledged", CLOCK, orElse(c.acknowledged(), "not recorded")));
        pdf.line(field("    closed", CLOCK, orElse(c.closed(), "open")));
        pdf.line(field("    time to acknowledge", CLOCK, c.timeToAcknowledge() == null ? "not measured"
                : duration(c.timeToAcknowledge()) + ", from the first accepted alert"));
        String from = ClockRecord.FROM_OPENED.equals(c.fixMeasuredFrom())
                ? ", from the opening (no alert was accepted)" : ", from the first accepted alert";
        pdf.line(field("    time to fix", CLOCK,
                c.timeToFix() == null ? "not measured" : duration(c.timeToFix()) + from));
    }

    private void coverage() {
        section("Coverage of the sources");
        fixed("For each source: its first snapshot recorded by the end of the period, and its gaps in the "
                + "period" + (isService() ? "." : ", which for one vulnerability runs from the earliest finding's "
                + "opening to when the dossier was made."));
        fixed("A snapshot counts when it validated, fully or in part; an unavailable or invalid run does not "
                + "count.");
        fixed("missed (cisa-kev and enisa-kev only): no snapshot that counts for longer than 8 hours. The "
                + "other sources record a run only on days they had something to ask, so a day without a run shows "
                + "nothing either way.");
        fixed("unavailable: the source could not be read. partial: a run that failed some items or did not "
                + "ask some. invalid: a run whose snapshot did not validate.");
        each(dossier.coverage(), c -> {
            pdf.line("  " + ascii(c.source()) + ": " + (c.firstSnapshot() == null
                    ? "no snapshot by the end of the period"
                    : "first snapshot " + time(c.firstSnapshot()) + ", " + coverageEntry(c.firstSnapshotSeq())));
            pdf.line("    " + c.snapshots() + " snapshots counted in the period");
            each(c.gaps(), g -> {
                String when = g.seq() == null ? time(g.from()) + " to " + time(g.to())
                        : time(g.from()) + ", " + coverageEntry(g.seq());
                String counts = g.failed() > 0 || g.notAsked() > 0
                        ? ", " + g.failed() + " failed, " + g.notAsked() + " not asked" : "";
                pdf.line(field("    " + ascii(g.kind()), GAP, when + counts));
            }, "    no gaps in the period");
        }, "  none recorded");
    }

    private void anchors() {
        section("Anchors");
        fixed("An anchor is a Merkle root over chain heads, timestamped by an RFC 3161 provider. The token and "
                + "certificates lines give the SHA-256 of anchors/<id>/token.tsr and trust.pem. Each leaf is the head "
                + "of a chain this dossier holds, with its Merkle proof.");
        each(dossier.anchors(), a -> {
            pdf.line("  anchor " + a.id() + ", provider " + ascii(a.provider())
                    + (a.qualified() ? " (qualified)" : " (not qualified)"));
            pdf.line(field("    token time", ANCHOR, time(a.genTime())));
            pdf.line(field("    root", ANCHOR, ascii(a.root())));
            pdf.line(field("    tree size", ANCHOR, String.valueOf(a.treeSize())));
            pdf.line(field("    token", ANCHOR, ascii(a.token())));
            pdf.line(field("    certificates", ANCHOR, a.trust() == null ? "none stored" : ascii(a.trust())));
            for (LeafRecord l : a.leaves()) {
                pdf.line("    leaf " + l.index() + ": chain " + l.chain() + " seq " + l.seq() + ", entry "
                        + shortHash(l.entryHash()) + ", proof of " + l.proof().size() + " hashes");
            }
        }, "  none: no cited entry was timestamped yet");
    }

    private void howToVerify() {
        section("How to verify");
        fixed("1. Unzip the dossier into a fresh folder, and check it as unzipped: a file that a file manager adds, "
                + "such as .DS_Store on macOS, fails the first check. SHA256SUMS lists the SHA-256 of every file "
                + "except itself and evidence/entries.jsonl.");
        fixed("2. evidence/entries.jsonl holds the tenant chain from seq 1. Its last entry is the export entry, "
                + "which carries the SHA-256 of SHA256SUMS, so every file is bound to the tenant chain through the "
                + "export entry, which is not timestamped in this dossier (see step 6).");
        fixed("3. Obtain the list of the service's timestamp providers from the service's operator (once the format "
                + "document is published, from that document), never from the dossier's anchor.txt files. Get each "
                + "provider's root certificates yourself, from its published certificates (for a qualified provider, "
                + "the EU trusted list), and put them all in one file outside the dossier. An anchor that names a "
                + "provider not on the list, or whose signer is not the provider's published certificate, is a "
                + "reason to reject the dossier. The dossier's own trust.pem files are not proof of who signed a "
                + "timestamp: anyone can make a certificate chain.");
        fixed("4. The verify.sh in the dossier is only as trustworthy as whoever handed the dossier over: read it "
                + "before you run it (it is short POSIX sh). Once the format document is published, use the script "
                + "published with it, or check that this copy's SHA-256 matches the published one.");
        fixed("5. Run sh verify.sh -t <your trust file> in the dossier's folder. It needs a POSIX shell and OpenSSL "
                + "3.0 or later, and no network; the openssl that macOS ships is LibreSSL, which cannot run it: use "
                + "OpenSSL 3. It checks every file, the tenant chain, every system entry the dossier holds, every "
                + "Merkle proof and every timestamp token, and prints one line per check. It also prints the SHA-256 "
                + "fingerprint and subject of each certificate in trust.pem and of each timestamp's signer: check "
                + "them against the provider's published certificates.");
        fixed("6. Exit code 0 (entries timestamped): every check passed, and every entry before the export entry is "
                + "covered by an anchor whose token verified against your trust file, which shows when they existed, "
                + "not who wrote them; dossier.json, dossier.pdf, ledger/citations.txt, README-verify.md, verify.sh, "
                + "the provider and qualified lines of anchor.txt and the export entry itself are bound only by the "
                + "export entry, which is not yet timestamped. 1: a check failed. 2: a tool is missing, the "
                + "arguments are wrong, or the folder is not a dossier. 3: every check passed, but the timestamp "
                + "signers were checked only against certificates shipped in the dossier (run without -t). 4: every "
                + "check passed with your trust file, but some entries are not yet timestamped (or the dossier holds "
                + "no anchor), so they are not established; export again after the next hourly anchor.");
        fixed("   An entry after the last anchor of its chain is reported as not yet timestamped. An entry not yet "
                + "timestamped is not a failure, but it is not verified either (exit 4). The export entry itself is "
                + "always not yet timestamped and does not count; a later dossier of the same tenant carries it with "
                + "its anchor.");
        fixed("   A timestamp names the provider that signed it, not who asked for it. So an anchor shows that the "
                + "entries it covers existed no later than its time; this dossier does not prove who wrote them.");
        fixed("   Whoever holds a dossier can rewrite entries and have them timestamped again later; the anchors "
                + "then carry the later time. The service timestamps each entry within about an hour of its recorded "
                + "time (outages aside), and a dossier ships that first anchor for every entry it cites. The script "
                + "notes, for each anchor, the entries it is the first to timestamp and the earliest and latest times "
                + "they were recorded. For each entry this dossier cites (each is shown here with its anchors), find "
                + "the note whose range holds its seq, and compare that anchor's time with the entry's own recorded "
                + "time: a long gap is a reason to ask the service's operator. A range can start long before its "
                + "anchor in a genuine dossier, because entries the dossier does not cite may have been first "
                + "timestamped by an anchor it does not ship. The script also notes each entry recorded before the "
                + "entry before it: that too is a reason to ask.");
        fixed("   The provider and qualified lines of anchor.txt are what the dossier says, not what was checked: "
                + "compare the signer with the provider's published certificate, and check a qualified provider on "
                + "the EU trusted list yourself.");
        fixed("7. README-verify.md explains each step.");
    }

    private void limitations() {
        section("Limitations");
        for (int i = 0; i < Dossier.LIMITATIONS.size(); i++) {
            fixed((i + 1) + ". " + Dossier.LIMITATIONS.get(i));
        }
    }

    private void section(String title) {
        pdf.blank();
        pdf.heading(title);
    }

    /**
     * The service's own fixed text, built from constants only: wrapped without the continuation mark, so it reads
     * verbatim ({@link PdfWriter#fixedLine}). Never a line that holds a customer value.
     */
    private void fixed(String text) {
        pdf.fixedLine(text);
    }

    private <T> void each(List<T> items, Consumer<T> write, String none) {
        if (items.isEmpty()) {
            pdf.line(none);
        }
        items.forEach(write);
    }

    private boolean isService() {
        return dossier.scope().kind() == DossierScope.Kind.SERVICE;
    }

    /** Recorded in [{@code from}, {@code to}) of a service scope. */
    private boolean inPeriod(DeployRecord d) {
        Instant at = d.entry().recordedAt();
        return isService() && !at.isBefore(dossier.scope().from()) && at.isBefore(dossier.scope().to());
    }

    /** A tenant entry: its seq, short hash and anchors. */
    private String entry(EntryRef e) {
        return entry(e.chain(), e.seq(), e.hash());
    }

    private String entry(long chain, long seq, String hash) {
        return "entry seq " + seq + " (" + shortHash(hash) + "), " + anchored(anchoring.get(new At(chain, seq)));
    }

    /** A system entry: its seq and anchors. */
    private String systemEntry(long seq) {
        return "system seq " + seq + ", " + anchored(systemAnchoring.get(seq));
    }

    /**
     * A system entry that the coverage names (a source's first snapshot, or a gap's run), which the dossier may not
     * hold: a cited one with its anchors, like every cited system entry; one that only links a cited entry to its
     * anchor, which has no anchoring row, as in {@code evidence/system.jsonl}; any other as not in this dossier.
     */
    private String coverageEntry(long seq) {
        if (!systemSeqs.contains(seq)) {
            return "system seq " + seq + ", not in this dossier";
        }
        return systemAnchoring.containsKey(seq) ? systemEntry(seq) : "system seq " + seq + ", in evidence/system.jsonl";
    }

    private static String anchored(EntryAnchoring a) {
        if (a == null || a.anchor() == null) {
            return "not yet timestamped";
        }
        return "anchor " + a.anchor()
                + (a.qualifiedAnchor() == null ? ", no qualified anchor yet" : ", qualified " + a.qualifiedAnchor());
    }

    /** A person by display name while their identity exists, else by actor (spec section 6.4). */
    private static String person(String actor, String name) {
        return name == null ? ascii(actor) + " (person erased)" : outside(name) + " (" + ascii(actor) + ")";
    }

    /** {@code label} padded with spaces to {@code width} characters, then {@code value}. */
    private static String field(String label, int width, String value) {
        return label + " ".repeat(Math.max(1, width - label.length())) + value;
    }

    private static String orElse(Instant instant, String none) {
        return instant == null ? none : time(instant);
    }

    private static String time(Instant instant) {
        return TIME.format(instant);
    }

    private static String shortHash(String hash) {
        String shown = ascii(hash);
        return shown.length() <= SHORT_HASH ? shown : shown.substring(0, SHORT_HASH);
    }

    /** A duration for people: days, hours, minutes and seconds with milliseconds, such as {@code 1d 2h 3m}. */
    static String duration(Duration duration) {
        if (duration.isNegative()) {
            return "-" + duration(duration.negated());
        }
        List<String> parts = new ArrayList<>();
        if (duration.toDays() > 0) {
            parts.add(duration.toDays() + "d");
        }
        if (duration.toHoursPart() > 0) {
            parts.add(duration.toHoursPart() + "h");
        }
        if (duration.toMinutesPart() > 0) {
            parts.add(duration.toMinutesPart() + "m");
        }
        int seconds = duration.toSecondsPart();
        int millis = duration.toMillisPart();
        if (millis > 0) {
            parts.add(seconds + "." + String.format(Locale.ROOT, "%03d", millis) + "s");
        } else if (seconds > 0) {
            parts.add(seconds + "s");
        }
        return parts.isEmpty() ? "0s" : String.join(" ", parts);
    }

    /**
     * Outside text (customer text, or a feed's history reference): made safe, then printable ASCII, then in double
     * quotes, with a backslash before each quote and backslash inside and each run of spaces made one space. With
     * {@link PdfWriter#wrap}'s mark on every continuation line, the value cannot pose as a line of the record.
     */
    private static String outside(String text) {
        String shown = ascii(TerminalText.safe(text));
        StringBuilder s = new StringBuilder(shown.length() + 2).append('"');
        for (int i = 0; i < shown.length(); i++) {
            char c = shown.charAt(i);
            if (c == ' ' && i > 0 && shown.charAt(i - 1) == ' ') {
                continue;
            }
            if (c == '"' || c == '\\') {
                s.append('\\');
            }
            s.append(c);
        }
        return s.append('"').toString();
    }

    /** Every code point outside printable ASCII becomes {@code ?}. */
    private static String ascii(String text) {
        StringBuilder s = new StringBuilder(text.length());
        text.codePoints().forEach(c -> s.append(c >= 0x20 && c <= 0x7E ? (char) c : '?'));
        return s.toString();
    }
}
