package com.witnyx.cloud.admin;

import com.witnyx.cloud.alert.AlertRecipients;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.dossier.DossierExporter;
import com.witnyx.cloud.dossier.DossierScope;
import com.witnyx.cloud.dossier.ExportResult;
import com.witnyx.cloud.dossier.HistoryTooLargeException;
import com.witnyx.cloud.dossier.SourceCoverageReader;
import com.witnyx.cloud.evidence.ChainVerification;
import com.witnyx.cloud.evidence.EvidenceIntegrity;
import com.witnyx.cloud.evidence.IntegrityReport;
import com.witnyx.cloud.radar.FindingTimeline;
import com.witnyx.cloud.radar.ResponseClock;
import com.witnyx.cloud.summary.MonthlySummaries;
import com.witnyx.cloud.summary.MonthlySummary;
import com.witnyx.cloud.summary.SummaryRecipients;
import com.witnyx.cloud.summary.SummaryText;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.IdentityStatus;
import com.witnyx.cloud.tenant.LimitReachedException;
import com.witnyx.cloud.tenant.TenantDirectory;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.io.BufferedOutputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.channels.Channels;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Instant;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * One-shot administration (ruling 8). Under the {@code admin} profile, {@code CloudApplication} runs one command
 * with the program's non-option arguments and exits with its code: 0 done, 1 not found, refused or a result that
 * could not be written, 2 usage.
 *
 * <p>Standard output carries only the command's result lines, so a script can read them. A new API key is printed
 * here once and nowhere else. Names, display names and email addresses are customer text and personal data, so
 * they are never printed back: a refusal prints only the directory's fixed message, and a usage error only the
 * fixed usage text. A person is named by the actor {@code user:<uuid>}, and only once it has been found.
 *
 * <p>Plan C3 adds who gets alert emails (ruling 9) and the response clock of each finding (ruling 18). Times are
 * printed in the evidence format; an exploited date is a calendar date, since the sighting can name only the day.
 *
 * <p>Plan C4 adds the integrity check (ruling 15) and the dossier export (ruling 14). A dossier goes to a new file,
 * never to standard output, and a refusal never prints the path or any other argument back.
 *
 * <p>Plan C5A adds who has signed in to the web app (ruling 22), with no name or email address, and unlinking a
 * person's sign-in account (amendment A23).
 *
 * <p>Plan C5B2 adds who gets the monthly summary by email (ruling 10): the owner adds, removes and lists them by
 * actor, as with alert recipients. {@code summary-preview} prints the subject and the body that a month's summary
 * would have, with no links (the web app is off here), and sends and writes nothing. The body holds the tenant's
 * and its services' names, which the owner already knows, and no person's name or address.
 */
@Component
@Profile("admin")
public class AdminCommands {

    static final int DONE = 0;
    static final int REFUSED = 1;
    static final int USAGE = 2;

    static final String USAGE_TEXT = """
            usage: one of
              tenant-create <name>
              service-create <tenant-id> <service-name>
              key-create <tenant-id> <service-id>
              key-revoke <tenant-id> <prefix>
              identity-create <tenant-id> <display-name> <email>
              identity-list <tenant-id>
              identity-erase <tenant-id> <user:uuid>
              identity-unlink <tenant-id> <user:uuid>
              alert-recipient-add <tenant-id> <user:uuid> [<service-id>]
              alert-recipient-remove <tenant-id> <user:uuid> [<service-id>]
              summary-recipient-add <tenant-id> <user:uuid>
              summary-recipient-remove <tenant-id> <user:uuid>
              summary-recipient-list <tenant-id>
              summary-preview <tenant-id> <yyyy-MM>
              finding-list <tenant-id>
              evidence-check
              dossier-export <tenant-id> service <service-id> <from> <to> <out-file>
              dossier-export <tenant-id> vulnerability <identifier> <out-file>
            IDs are UUIDs, as the create commands print them. identity-list shows whether each person has signed in
            to the web app; identity-unlink lets a person link another sign-in account at their next sign-in. A
            recipient without a service ID gets alerts about every service of the tenant. A summary recipient gets
            the tenant's monthly summary by email; summary-preview prints a month's summary, as 2026-11, without
            sending it, and the current month's ends now. Times are UTC, as 2026-11-01T00:00:00Z or
            2026-11-01T00:00:00.000Z; a period runs from <from> up to but not including <to>. <out-file> is an
            absolute path ending .zip that does not exist yet.
            """;

    static final String WRITE_FAILED = "the result could not be written";
    static final String FILE_EXISTS = "file exists";
    static final String EXPORT_FAILED = "export failed";
    static final String BAD_TIME = "bad time";
    static final String BAD_MONTH = "bad month";
    static final String LATER_MONTH = "the month must not be after the current one";
    static final String SUMMARY_FAILED = "the summary could not be made";
    /** The actor of an export the owner runs here (ruling 4). */
    static final String EXPORT_ACTOR = "system";

    private static final Pattern ID =
            Pattern.compile("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("uuuu-MM-dd");
    /** A month argument: {@code uuuu-MM}. */
    private static final Pattern MONTH_ARGUMENT = Pattern.compile("[0-9]{4}-(0[1-9]|1[0-2])");
    /** A time argument: {@code uuuu-MM-ddTHH:mm:ssZ}, or with milliseconds. */
    private static final Pattern TIME_ARGUMENT =
            Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\\.[0-9]{3})?Z");
    /** The only refusals of the export's own call graph whose message is printed: the assembler's. */
    private static final Set<String> EXPORT_REFUSALS =
            Set.of("unknown tenant", "unknown service", "to must not be after now");
    private static final String NONE = "-";

    private final TenantDirectory tenants;
    private final ApiKeys keys;
    private final IdentityDirectory identities;
    private final AlertRecipients recipients;
    private final SummaryRecipients summaryRecipients;
    private final MonthlySummaries summaries;
    private final SourceCoverageReader coverage;
    private final ResponseClock responseClock;
    private final EvidenceIntegrity integrity;
    private final DossierExporter exporter;
    private final Clock clock;

    public AdminCommands(TenantDirectory tenants, ApiKeys keys, IdentityDirectory identities,
                         AlertRecipients recipients, SummaryRecipients summaryRecipients, MonthlySummaries summaries,
                         SourceCoverageReader coverage, ResponseClock responseClock, EvidenceIntegrity integrity,
                         DossierExporter exporter, Clock clock) {
        this.tenants = tenants;
        this.keys = keys;
        this.identities = identities;
        this.recipients = recipients;
        this.summaryRecipients = summaryRecipients;
        this.summaries = summaries;
        this.coverage = coverage;
        this.responseClock = responseClock;
        this.integrity = integrity;
        this.exporter = exporter;
        this.clock = clock;
    }

    /** Runs the command that {@code args} names, printing to {@code out} and {@code err}, and returns its exit code. */
    public int run(List<String> args, PrintStream out, PrintStream err) {
        Objects.requireNonNull(args, "args");
        Objects.requireNonNull(out, "out");
        Objects.requireNonNull(err, "err");
        try {
            int code = execute(args, out, err);
            // PrintStream swallows write errors. A result that was not delivered (a key shown to nobody) is no success.
            if (code == DONE && out.checkError()) {
                err.println(WRITE_FAILED);
                return REFUSED;
            }
            return code;
        } catch (UsageException e) {
            err.print(USAGE_TEXT);
            return USAGE;
        } catch (LimitReachedException e) {
            // Fixed text naming the limit, then the setting that raises it (plan M9d).
            err.println(e.getMessage() + " (" + e.setting() + ")");
            return REFUSED;
        } catch (IllegalArgumentException e) {
            // The directories' messages are fixed text that never quotes the input.
            err.println(e.getMessage());
            return REFUSED;
        }
    }

    private int execute(List<String> args, PrintStream out, PrintStream err) {
        String command = args.isEmpty() ? "" : args.getFirst();
        switch (command) {
            case "tenant-create" -> {
                expect(args, 1);
                out.println("tenant " + tenants.createTenant(args.get(1)).id());
            }
            case "service-create" -> {
                expect(args, 2);
                UUID tenant = id(args.get(1));
                out.println("service " + tenants.createService(tenant, args.get(2)).id());
            }
            case "key-create" -> {
                expect(args, 2);
                UUID tenant = id(args.get(1));
                UUID service = id(args.get(2));
                NewApiKey key = keys.create(tenant, service);
                out.println("key " + key.key());
                out.println("prefix " + key.prefix());
            }
            case "key-revoke" -> {
                expect(args, 2);
                UUID tenant = id(args.get(1));
                String prefix = args.get(2);
                if (!keys.revoke(tenant, prefix)) {
                    err.println("no active key with that prefix");
                    return REFUSED;
                }
                out.println("revoked " + prefix);
            }
            case "identity-create" -> {
                expect(args, 3);
                UUID tenant = id(args.get(1));
                out.println("identity " + identities.create(tenant, args.get(2), args.get(3)));
            }
            case "identity-list" -> {
                expect(args, 1);
                UUID tenant = id(args.get(1));
                for (IdentityStatus person : identities.list(tenant)) {
                    out.println("identity " + person.actor() + " " + (person.linked() ? "linked" : "invited") + " "
                            + TIME.format(person.createdAt()));
                }
            }
            case "identity-unlink" -> {
                expect(args, 2);
                UUID tenant = id(args.get(1));
                String actor = args.get(2);
                if (!identities.unlink(tenant, actor)) {
                    err.println("no sign-in link for that actor");
                    return REFUSED;
                }
                out.println("unlinked " + actor);
            }
            case "identity-erase" -> {
                expect(args, 2);
                UUID tenant = id(args.get(1));
                String actor = args.get(2);
                if (!identities.erase(tenant, actor)) {
                    err.println("no identity with that actor");
                    return REFUSED;
                }
                out.println("erased " + actor);
            }
            case "alert-recipient-add" -> {
                expect(args, 2, 3);
                UUID tenant = id(args.get(1));
                String actor = args.get(2);
                UUID service = args.size() == 4 ? id(args.get(3)) : null;
                recipients.add(tenant, actor, service);
                out.println("recipient " + actor + " " + services(service));
            }
            case "alert-recipient-remove" -> {
                expect(args, 2, 3);
                UUID tenant = id(args.get(1));
                String actor = args.get(2);
                UUID service = args.size() == 4 ? id(args.get(3)) : null;
                if (!recipients.remove(tenant, actor, service)) {
                    err.println("no such recipient");
                    return REFUSED;
                }
                out.println("removed " + actor + " " + services(service));
            }
            case "summary-recipient-add" -> {
                expect(args, 2);
                UUID tenant = id(args.get(1));
                String actor = args.get(2);
                summaryRecipients.add(tenant, actor);
                out.println("summary-recipient " + actor);
            }
            case "summary-recipient-remove" -> {
                expect(args, 2);
                UUID tenant = id(args.get(1));
                String actor = args.get(2);
                if (!summaryRecipients.remove(tenant, actor)) {
                    err.println("no such summary recipient");
                    return REFUSED;
                }
                out.println("removed summary-recipient " + actor);
            }
            case "summary-recipient-list" -> {
                expect(args, 1);
                UUID tenant = id(args.get(1));
                for (String actor : summaryRecipients.list(tenant)) {
                    out.println("summary-recipient " + actor);
                }
            }
            case "summary-preview" -> {
                expect(args, 2);
                UUID tenant = id(args.get(1));
                return summaryPreview(tenant, month(args.get(2)), out, err);
            }
            case "finding-list" -> {
                expect(args, 1);
                UUID tenant = id(args.get(1));
                for (FindingTimeline timeline : responseClock.timelines(tenant)) {
                    out.println(line(timeline));
                }
            }
            case "evidence-check" -> {
                expect(args, 0);
                return evidenceCheck(integrity.check(), out);
            }
            case "dossier-export" -> {
                return dossierExport(exportRequest(args), out, err);
            }
            default -> throw new UsageException();
        }
        return DONE;
    }

    /** What {@code dossier-export} is asked for: the tenant, the scope and the new file. */
    private record ExportRequest(UUID tenant, DossierScope scope, Path file) {
    }

    /**
     * Reads the arguments of {@code dossier-export}: first the usage errors (the number of arguments, the form, the
     * IDs, the out-file's shape), then the refusals that need no lookup (a bad time, a period that does not run
     * forward, a bad identifier).
     */
    private static ExportRequest exportRequest(List<String> args) {
        if (args.size() < 3) {
            throw new UsageException();
        }
        UUID tenant = id(args.get(1));
        switch (args.get(2)) {
            case "service" -> {
                expect(args, 6);
                UUID service = id(args.get(3));
                Path file = outFile(args.get(6));
                return new ExportRequest(tenant, DossierScope.service(service, time(args.get(4)), time(args.get(5))),
                        file);
            }
            case "vulnerability" -> {
                expect(args, 4);
                Path file = outFile(args.get(4));
                return new ExportRequest(tenant, DossierScope.vulnerability(args.get(3)), file);
            }
            default -> throw new UsageException();
        }
    }

    /**
     * Creates the file, never over another, and exports into it. When the export fails, the half-written file is
     * removed: a refusal is printed by {@link #run}, a history over the limit as {@link #tooLarge}, a failure to
     * create or write the file as {@link #WRITE_FAILED}, and any other failure (a missing artefact, a store that
     * cannot be read) as {@link #EXPORT_FAILED}. Neither the path nor an exception's message is printed, and nothing
     * is logged, so standard output stays the command's.
     */
    private int dossierExport(ExportRequest request, PrintStream out, PrintStream err) {
        OutFile file;
        try {
            file = new OutFile(create(request.file()));
        } catch (FileAlreadyExistsException e) {
            err.println(FILE_EXISTS);
            return REFUSED;
        } catch (IOException e) {
            // A missing folder or a denied write; the exception's message would name the path.
            err.println(WRITE_FAILED);
            return REFUSED;
        }
        ExportResult result;
        try {
            try (OutputStream zip = new BufferedOutputStream(file)) {
                result = exporter.export(request.tenant(), request.scope(), EXPORT_ACTOR, zip);
            }
        } catch (HistoryTooLargeException tooLarge) {
            removeHalfWritten(request.file());
            err.println(tooLarge(tooLarge));
            return REFUSED;
        } catch (IllegalArgumentException refusal) {
            removeHalfWritten(request.file());
            // Only the assembler's refusals print their message; any other one is a failure like the rest.
            if (EXPORT_REFUSALS.contains(refusal.getMessage())) {
                throw refusal;
            }
            err.println(file.failed ? WRITE_FAILED : EXPORT_FAILED);
            return REFUSED;
        } catch (IOException | RuntimeException e) {
            removeHalfWritten(request.file());
            err.println(file.failed ? WRITE_FAILED : EXPORT_FAILED);
            return REFUSED;
        }
        out.println("exported " + result.folder() + " seq=" + result.exportSeq() + " sha256=" + result.zipSha256()
                + " bytes=" + result.bytes());
        return DONE;
    }

    /**
     * The line for a history longer than one read takes (plan M9d, scan F1): the entries, the limit and the setting,
     * numbers and a fixed name only, so the operator knows what to raise. Nothing was appended or written.
     */
    private static String tooLarge(HistoryTooLargeException e) {
        return "the history of this workspace has " + e.entries() + " entries, more than the limit of " + e.limit()
                + " (" + HistoryTooLargeException.SETTING + ")";
    }

    /**
     * Prints the subject, a blank line and the body of the tenant's summary of {@code month}, as the job makes them
     * but without links: for a past month, the whole month; for the current month, up to now. A later month is
     * refused. Nothing is sent and nothing is written. A chain or a ledger that does not read as written prints
     * {@link #SUMMARY_FAILED}, never the exception's message.
     */
    private int summaryPreview(UUID tenant, YearMonth month, PrintStream out, PrintStream err) {
        Instant now = clock.instant();
        YearMonth current = YearMonth.from(now.atOffset(ZoneOffset.UTC));
        if (month.isAfter(current)) {
            throw new IllegalArgumentException(LATER_MONTH);
        }
        if (tenants.tenant(tenant).isEmpty()) {
            throw new IllegalArgumentException("unknown tenant");
        }
        Instant to = month.equals(current) ? now : MonthlySummaries.end(month);
        MonthlySummary summary;
        try {
            summary = summaries.build(tenant, month, to, coverage.coverage(MonthlySummaries.start(month), to));
        } catch (HistoryTooLargeException e) {
            err.println(tooLarge(e));
            return REFUSED;
        } catch (IllegalStateException e) {
            err.println(SUMMARY_FAILED);
            return REFUSED;
        }
        out.println(SummaryText.subject(month));
        out.println();
        out.print(SummaryText.body(summary, null, null));
        return DONE;
    }

    /**
     * Creates the new file readable and writable by its owner only; where the file system has no POSIX permissions,
     * it is created with the platform's defaults.
     */
    private static OutputStream create(Path path) throws IOException {
        if (path.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            return Channels.newOutputStream(Files.newByteChannel(path,
                    Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))));
        }
        return Files.newOutputStream(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    }

    private static void removeHalfWritten(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException e) {
            // The export's own failure is the one to report.
        }
    }

    /**
     * The out-file's stream, which remembers that writing, flushing or closing the file failed: the exporter wraps
     * such a failure like any other, and only this one is {@link #WRITE_FAILED}.
     */
    private static final class OutFile extends FilterOutputStream {

        boolean failed;

        OutFile(OutputStream file) {
            super(file);
        }

        @Override
        public void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            try {
                out.write(b, off, len);
            } catch (IOException e) {
                failed = true;
                throw e;
            }
        }

        @Override
        public void flush() throws IOException {
            try {
                out.flush();
            } catch (IOException e) {
                failed = true;
                throw e;
            }
        }

        @Override
        public void close() throws IOException {
            try {
                out.close();
            } catch (IOException e) {
                failed = true;
                throw e;
            }
        }
    }

    /** An absolute path whose file name ends with {@code .zip}; anything else is a usage error. */
    private static Path outFile(String text) {
        Path file;
        try {
            file = Path.of(text);
        } catch (InvalidPathException e) {
            // Its message quotes the input.
            throw new UsageException();
        }
        if (!file.isAbsolute() || file.getFileName() == null || !file.getFileName().toString().endsWith(".zip")) {
            throw new UsageException();
        }
        return file;
    }

    /** A time argument in one of the two shapes; any other text, or a date that does not exist, is a bad time. */
    private static Instant time(String text) {
        if (!TIME_ARGUMENT.matcher(text).matches()) {
            throw new IllegalArgumentException(BAD_TIME);
        }
        try {
            return Instant.parse(text);
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException(BAD_TIME);
        }
    }

    /** A month argument, as {@code 2026-11}; any other text is a bad month. */
    private static YearMonth month(String text) {
        if (!MONTH_ARGUMENT.matcher(text).matches()) {
            throw new IllegalArgumentException(BAD_MONTH);
        }
        return YearMonth.parse(text);
    }

    /**
     * The integrity check's lines: each chain, intact with its entry count or broken at its first bad seq, then each
     * failed anchor, then the summary. Exits with 1 when a chain is broken or an anchor failed.
     */
    private static int evidenceCheck(IntegrityReport report, PrintStream out) {
        int problems = report.anchors().size();
        for (ChainVerification chain : report.chains()) {
            if (chain.intact()) {
                out.println("chain " + chain.chainId() + " intact " + chain.entriesChecked());
            } else {
                problems++;
                out.println("chain " + chain.chainId() + " BROKEN at " + chain.firstBadSeq() + ": " + chain.problem());
            }
        }
        for (IntegrityReport.AnchorProblem anchor : report.anchors()) {
            out.println("anchor " + anchor.anchor() + " FAILED: " + anchor.problem());
        }
        if (problems > 0) {
            out.println("evidence FAILED: " + problems + " problems");
            return REFUSED;
        }
        out.println("evidence ok: " + report.chains().size() + " chains, " + report.anchorsChecked() + " anchors");
        return DONE;
    }

    /**
     * One finding: its ID, its state ({@code open}, {@code acknowledged} while open and acknowledged, or how it
     * closed), its service, environment and identifiers, the day it was known exploited, the times of the response
     * clock and the time to fix as an ISO-8601 duration. {@code -} stands for a time not reached.
     */
    private static String line(FindingTimeline timeline) {
        String state = timeline.closedAs() != null ? timeline.closedAs()
                : timeline.acknowledgedAt() != null ? "acknowledged" : "open";
        return "finding " + timeline.finding() + " " + state
                + " service=" + timeline.service()
                + " env=" + timeline.environment()
                + " ids=" + String.join(",", timeline.ids())
                + " exploited=" + (timeline.exploitedOn() == null ? NONE : DATE.format(timeline.exploitedOn()))
                + " opened=" + time(timeline.openedAt())
                + " alerted=" + time(timeline.firstAlertAt())
                + " acknowledged=" + time(timeline.acknowledgedAt())
                + " closed=" + time(timeline.closedAt())
                + " time-to-fix=" + (timeline.timeToFix() == null ? NONE : timeline.timeToFix().toString());
    }

    private static String time(Instant instant) {
        return instant == null ? NONE : TIME.format(instant);
    }

    /** The service a recipient row is for: its ID, or {@code all}. */
    private static String services(UUID service) {
        return service == null ? "all" : service.toString();
    }

    /** The command takes exactly {@code count} arguments after its name. */
    private static void expect(List<String> args, int count) {
        expect(args, count, count);
    }

    /** The command takes {@code min} to {@code max} arguments after its name. */
    private static void expect(List<String> args, int min, int max) {
        if (args.size() < min + 1 || args.size() > max + 1) {
            throw new UsageException();
        }
    }

    /** A UUID in its 8-4-4-4-12 form; {@code UUID.fromString} alone would also take shorter groups. */
    private static UUID id(String text) {
        if (!ID.matcher(text).matches()) {
            throw new UsageException();
        }
        return UUID.fromString(text);
    }

    /** Wrong arguments: answered with the usage text. Not an {@code IllegalArgumentException}, which is a refusal. */
    private static final class UsageException extends RuntimeException {

        UsageException() {
            super("usage", null, false, false);
        }
    }
}
