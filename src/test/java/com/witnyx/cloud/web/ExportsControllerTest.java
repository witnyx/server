package com.witnyx.cloud.web;

import com.witnyx.cloud.artefact.ArtefactProperties;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.tenant.TenantInfo;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.StringJoiner;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@code POST /api/v1/exports} with exports on (plan C5A, ruling 17 and amendments A14 to A17, A25, A35): the
 * dossier zip as the answer, with the person as the {@code export} entry's actor, and every refusal before the
 * entry. The form is sent as the web app's form sends it ({@link WebSession#postForm}). The body gate takes the form
 * only with a declared length of at most 4 KiB (plan C5B1, review ruling R22).
 */
@ExtendWith(OutputCaptureExtension.class)
class ExportsControllerTest extends WebTest {

    private static final String EXPORTS = "/api/v1/exports";
    private static final String BUSY = "{\"error\":{\"code\":\"busy\",\"message\":\"the service is busy; try again "
            + "shortly\"}}";
    private static final String INTEGRITY = "{\"error\":{\"code\":\"integrity\",\"message\":\"the evidence did not "
            + "pass its integrity check, so nothing was done\"}}";
    private static final String NOT_DATES = "service must be an id, and from and to dates in the form uuuu-MM-dd";
    private static final String TRIGGER = "evidence_entries_append_only";

    @Autowired
    EvidenceLog evidenceLog;

    @Autowired
    ExportGate gate;

    @Autowired
    ArtefactProperties artefacts;

    @TempDir
    Path temp;

    @DynamicPropertySource
    static void exportsOn(DynamicPropertyRegistry registry) {
        registry.add("witnyx.web.exports-enabled", () -> "true");
    }

    /** A person with one service, deployed to production on 14 November 2026; the clock back at TEST_START. */
    private record Exporter(SignedIn person, UUID service, DeployReceipt deploy) {
    }

    private Exporter exporter() {
        SignedIn person = signedIn();
        UUID service = directory.createService(person.tenant(), "shop-api").id();
        clock.set(Instant.parse("2026-11-14T10:00:00Z"));
        DeployReceipt deploy = fixtures.deploy(person.tenant(), service, "production", "pkg:npm/left-pad@1.3.0");
        clock.set(TEST_START);
        return new Exporter(person, service, deploy);
    }

    private static Map<String, String> period(UUID service, String from, String to) {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("scope", "service");
        form.put("service", service.toString());
        form.put("from", from);
        form.put("to", to);
        return form;
    }

    private EvidenceEntry head(UUID tenant) {
        long chain = chain(tenant);
        return scope.call(tenant, () -> evidenceLog.head(chain)).orElseThrow();
    }

    private long chain(UUID tenant) {
        return directory.tenant(tenant).orElseThrow().evidenceChainId();
    }

    /**
     * Ruling 17 and amendment A15: the zip, named after its folder, which shows the period's end (the first day not
     * included); the {@code export} entry by the person, its period from the start of {@code from} to the start of the
     * day after {@code to}; one log line with the zip's SHA-256 and nothing a customer typed.
     */
    @Test
    void aServicePeriodDownloadsTheDossierWithThePersonAsTheExportsActor(CapturedOutput output) throws IOException {
        Exporter exporter = exporter();
        TenantInfo tenant = directory.tenant(exporter.person().tenant()).orElseThrow();

        HttpResponse<byte[]> answer = exporter.person().session().postForm(EXPORTS,
                period(exporter.service(), "2026-11-14", "2026-11-15"));

        String folder = "dossier-" + exporter.service() + "-2026-11-14-2026-11-16";
        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(answer.headers().firstValue("Content-Type")).hasValue("application/zip");
        assertThat(answer.headers().firstValue("Content-Disposition"))
                .hasValue("attachment; filename=\"" + folder + ".zip\"");
        assertThat(answer.headers().firstValue("Cache-Control")).hasValueSatisfying(value -> assertThat(value)
                .contains("no-store"));
        assertThat(answer.headers().firstValue("X-Content-Type-Options")).hasValue("nosniff");
        Map<String, byte[]> files = unzip(answer.body());
        assertThat(files).containsKeys(folder + "/SHA256SUMS", folder + "/dossier.json",
                folder + "/artefacts/" + exporter.deploy().sbomSha256());
        assertOpens(answer.body());

        EvidenceEntry export = head(exporter.person().tenant());
        assertThat(export.type()).isEqualTo(EvidenceType.EXPORT);
        assertThat(export.actor()).isEqualTo(exporter.person().actor());
        assertThat(export.subject())
                .containsEntry("scope", "service")
                .containsEntry("service", exporter.service().toString())
                .containsEntry("from", "2026-11-14T00:00:00.000Z")
                .containsEntry("to", "2026-11-16T00:00:00.000Z")
                .containsEntry("checksums", Sha256.hex(files.get(folder + "/SHA256SUMS")));
        List<String> entries = new String(files.get(folder + "/evidence/entries.jsonl"), StandardCharsets.UTF_8)
                .lines().toList();
        assertThat(entries.getLast()).isEqualTo(export.canonical()).contains("\"actor\":\""
                + exporter.person().actor() + "\"");

        assertThat(output.getAll().lines().filter(line -> line.contains("export: tenant " + tenant.id())))
                .singleElement().satisfies(line -> assertThat(line).endsWith("dossier export: tenant " + tenant.id()
                        + ": export entry " + export.seq() + ", " + files.size() + " files, "
                        + answer.body().length + " bytes, zip sha256 " + Sha256.hex(answer.body())));
        assertThat(output.getAll()).doesNotContain(tenant.name()).doesNotContain("shop-api")
                .doesNotContain(exporter.person().email()).doesNotContain("left-pad");
    }

    /** The controller's ruling on Task 4's question 1: the web app asks whether exports are on. */
    @Test
    void availabilityIsTrueWhileExportsAreOn() {
        SignedIn person = signedIn();

        HttpResponse<String> answer = person.session().get("/api/v1/exports/availability");

        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(answer.headers().firstValue("Content-Type")).hasValue("application/json");
        assertThat(answer.headers().firstValue("Cache-Control")).hasValueSatisfying(value -> assertThat(value)
                .contains("no-store"));
        assertThat(answer.body()).isEqualTo("{\"enabled\":true}");
    }

    /** {@code to} is included; a period whose next day has not begun ends now, and the folder shows today. */
    @Test
    void aPeriodEndingTodayEndsNow() {
        Exporter exporter = exporter();

        HttpResponse<byte[]> answer = exporter.person().session().postForm(EXPORTS,
                period(exporter.service(), "2026-11-16", "2026-11-16"));

        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(answer.headers().firstValue("Content-Disposition")).hasValue("attachment; filename=\"dossier-"
                + exporter.service() + "-2026-11-16-2026-11-16.zip\"");
        assertThat(head(exporter.person().tenant()).subject())
                .containsEntry("from", "2026-11-16T00:00:00.000Z")
                .containsEntry("to", "2026-11-16T07:15:00.000Z");
    }

    @Test
    void aVulnerabilityDownloadsItsDossierWithThePersonAsTheExportsActor() throws IOException {
        Exporter exporter = exporter();
        String cve = "CVE-2094-" + (100_000 + Math.floorMod(UUID.randomUUID().hashCode(), 900_000));
        fixtures.openFinding(exporter.person().tenant(), exporter.service(), "production",
                exporter.deploy().deployId(), 0, cve);

        HttpResponse<byte[]> answer = exporter.person().session().postForm(EXPORTS,
                Map.of("scope", "vulnerability", "vulnerability", cve, "service", "", "from", "", "to", ""));

        String folder = "dossier-" + cve.toLowerCase(Locale.ROOT) + "-2026-11-16";
        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(answer.headers().firstValue("Content-Disposition"))
                .hasValue("attachment; filename=\"" + folder + ".zip\"");
        assertThat(unzip(answer.body())).containsKeys(folder + "/SHA256SUMS", folder + "/evidence/entries.jsonl");
        assertOpens(answer.body());
        EvidenceEntry export = head(exporter.person().tenant());
        assertThat(export.type()).isEqualTo(EvidenceType.EXPORT);
        assertThat(export.actor()).isEqualTo(exporter.person().actor());
        assertThat(export.subject()).containsEntry("scope", "vulnerability").containsEntry("vulnerability", cve);
    }

    /** One form that does not describe one scope, and the message it is refused with. */
    private record BadForm(String message, Function<UUID, Map<String, String>> form) {
    }

    static Stream<Named<BadForm>> badForms() {
        return Stream.of(
                Named.of("no scope", new BadForm("scope must be service or vulnerability",
                        service -> without(period(service, "2026-11-14", "2026-11-15"), "scope"))),
                Named.of("another scope", new BadForm("scope must be service or vulnerability",
                        service -> with(period(service, "2026-11-14", "2026-11-15"), "scope", "all"))),
                Named.of("no from", new BadForm("a service export needs service, from and to",
                        service -> without(period(service, "2026-11-14", "2026-11-15"), "from"))),
                Named.of("an empty service", new BadForm("a service export needs service, from and to",
                        service -> with(period(service, "2026-11-14", "2026-11-15"), "service", ""))),
                Named.of("a month 13", new BadForm(NOT_DATES,
                        service -> period(service, "2026-13-01", "2026-11-15"))),
                Named.of("the 30th of February", new BadForm(NOT_DATES,
                        service -> period(service, "2026-02-30", "2026-11-15"))),
                Named.of("a day-first date", new BadForm(NOT_DATES,
                        service -> period(service, "14/11/2026", "2026-11-15"))),
                Named.of("a time", new BadForm(NOT_DATES,
                        service -> period(service, "2026-11-14", "2026-11-15T00:00:00Z"))),
                Named.of("a five-digit year", new BadForm(NOT_DATES,
                        service -> period(service, "2026-11-14", "+10000-01-01"))),
                Named.of("a service that is not an id", new BadForm(NOT_DATES,
                        service -> with(period(service, "2026-11-14", "2026-11-15"), "service", "shop-api"))),
                Named.of("from after to", new BadForm("from must not be after to",
                        service -> period(service, "2026-11-15", "2026-11-14"))),
                Named.of("a period after today", new BadForm("the period must start before now",
                        service -> period(service, "2026-11-17", "2026-11-18"))),
                Named.of("a service export with a vulnerability", new BadForm(
                        "a service export takes no vulnerability",
                        service -> with(period(service, "2026-11-14", "2026-11-15"), "vulnerability",
                                "CVE-2026-12345"))),
                Named.of("no vulnerability", new BadForm("a vulnerability export needs vulnerability",
                        service -> Map.of("scope", "vulnerability"))),
                Named.of("a vulnerability export with a period", new BadForm(
                        "a vulnerability export takes no service, from or to",
                        service -> Map.of("scope", "vulnerability", "vulnerability", "CVE-2026-12345",
                                "from", "2026-11-14"))),
                Named.of("a vulnerability that is not an identifier", new BadForm(
                        "vulnerability must be an identifier such as CVE-2026-12345",
                        service -> Map.of("scope", "vulnerability", "vulnerability", "CVE 2026 12345"))));
    }

    /** Ruling 17: a bad date or scope is refused with {@code 400} before the {@code export} entry. */
    @ParameterizedTest
    @MethodSource("badForms")
    void aFormThatDoesNotDescribeOneScopeIs400AndAppendsNothing(BadForm bad) {
        Exporter exporter = exporter();
        EvidenceEntry before = head(exporter.person().tenant());

        HttpResponse<byte[]> answer = exporter.person().session().postForm(EXPORTS,
                bad.form().apply(exporter.service()));

        assertThat(answer.statusCode()).isEqualTo(400);
        assertThat(answer.headers().firstValue("Content-Type")).hasValue("application/json");
        assertThat(new String(answer.body(), StandardCharsets.UTF_8)).isEqualTo(
                "{\"error\":{\"code\":\"bad_request\",\"message\":\"" + bad.message() + "\"}}");
        assertThat(head(exporter.person().tenant())).isEqualTo(before);
    }

    /** A service of another tenant answers exactly as one that does not exist. */
    @Test
    void anotherTenantsServiceOrAnUnknownOneIs404AndAppendsNothing() {
        Exporter exporter = exporter();
        Exporter other = exporter();
        EvidenceEntry before = head(exporter.person().tenant());
        EvidenceEntry theirs = head(other.person().tenant());

        for (UUID service : List.of(other.service(), UUID.randomUUID())) {
            HttpResponse<byte[]> answer = exporter.person().session().postForm(EXPORTS,
                    period(service, "2026-11-14", "2026-11-15"));

            assertThat(answer.statusCode()).isEqualTo(404);
            assertThat(new String(answer.body(), StandardCharsets.UTF_8)).isEqualTo(WebSecurityTest.NOT_FOUND);
        }
        assertThat(head(exporter.person().tenant())).isEqualTo(before);
        assertThat(head(other.person().tenant())).isEqualTo(theirs);
    }

    /**
     * Amendment A25: while the tenant has an export running, another answers {@code 503 busy} at once; so does any
     * tenant's while two run. Nothing is appended, and the next export after them goes through.
     */
    @Test
    void anExportWhileTheTenantsOtherExportRunsIs503Busy() {
        Exporter exporter = exporter();
        UUID tenant = exporter.person().tenant();
        EvidenceEntry before = head(tenant);
        Map<String, String> form = period(exporter.service(), "2026-11-14", "2026-11-15");

        try (ExportGate.Permit running = gate.tryEnter(tenant).orElseThrow()) {
            HttpResponse<byte[]> answer = exporter.person().session().postForm(EXPORTS, form);

            assertThat(answer.statusCode()).isEqualTo(503);
            assertThat(new String(answer.body(), StandardCharsets.UTF_8)).isEqualTo(BUSY);
        }
        try (ExportGate.Permit one = gate.tryEnter(UUID.randomUUID()).orElseThrow();
             ExportGate.Permit two = gate.tryEnter(UUID.randomUUID()).orElseThrow()) {
            HttpResponse<byte[]> answer = exporter.person().session().postForm(EXPORTS, form);

            assertThat(answer.statusCode()).isEqualTo(503);
            assertThat(new String(answer.body(), StandardCharsets.UTF_8)).isEqualTo(BUSY);
        }
        assertThat(head(tenant)).isEqualTo(before);

        assertThat(exporter.person().session().postForm(EXPORTS, form).statusCode()).isEqualTo(200);
        assertThat(head(tenant).type()).isEqualTo(EvidenceType.EXPORT);
    }

    /**
     * Amendment A17: the tenant's chain is verified before the {@code export} entry; a broken one answers
     * {@code 503 integrity}, appends nothing and is logged with ids and fixed words. The chain is broken as
     * {@code EvidenceVerifyTest} breaks one: as the owner, with the append-only trigger off for one statement.
     */
    @Test
    void aBrokenChainIs503IntegrityAndAppendsNothing(CapturedOutput output) throws SQLException {
        Exporter exporter = exporter();
        UUID tenant = exporter.person().tenant();
        long chain = chain(tenant);
        tamper("UPDATE evidence_entries SET canonical = replace(canonical, '\"v\":1', '\"v\":2') "
                + "WHERE chain_id = ? AND seq = 1", chain);
        EvidenceEntry before = head(tenant);

        HttpResponse<byte[]> answer = exporter.person().session().postForm(EXPORTS,
                period(exporter.service(), "2026-11-14", "2026-11-15"));

        assertThat(answer.statusCode()).isEqualTo(503);
        assertThat(new String(answer.body(), StandardCharsets.UTF_8)).isEqualTo(INTEGRITY);
        assertThat(scope.call(tenant, () -> evidenceLog.head(chain)).orElseThrow().seq()).isEqualTo(before.seq());
        assertThat(output).contains("web export: tenant " + tenant + ": refused, its chain " + chain
                + " is broken at seq 1: hash mismatch");
        try (ExportGate.Permit free = gate.tryEnter(tenant).orElseThrow()) {
            assertThat(free).isNotNull();
        }
    }

    /**
     * Amendment A14: an artefact changed on disk is found while it streams, after the {@code export} entry and after
     * the answer began. The connection ends without the answer's last chunk, so the client's read fails; one line
     * logs the failure by class name; the gate is free again.
     */
    @Test
    void anArtefactChangedOnDiskEndsTheDownloadUnfinished(CapturedOutput output) throws IOException {
        Exporter exporter = exporter();
        UUID tenant = exporter.person().tenant();
        String sha256 = exporter.deploy().sbomSha256();
        Path file = artefacts.dir().resolve("sha256").resolve(sha256.substring(0, 2))
                .resolve(sha256.substring(2, 4)).resolve(sha256);
        byte[] original = Files.readAllBytes(file);
        byte[] changed = original.clone();
        changed[changed.length / 2] ^= 1;
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        Files.write(file, changed);
        try {
            assertThatThrownBy(() -> exporter.person().session().postForm(EXPORTS,
                    period(exporter.service(), "2026-11-14", "2026-11-15")))
                    .isInstanceOf(UncheckedIOException.class);
        } finally {
            Files.write(file, original);
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("r--r-----"));
        }

        EvidenceEntry export = head(tenant);
        assertThat(export.type()).isEqualTo(EvidenceType.EXPORT);
        assertThat(export.actor()).isEqualTo(exporter.person().actor());
        assertThat(output).contains("web export: tenant " + tenant + ": failed after the answer began, with "
                + "com.witnyx.cloud.artefact.ArtefactCorruptedException; the connection is ended");
        assertThat(output.getAll()).doesNotContain("dossier export: tenant " + tenant);
        try (ExportGate.Permit free = gate.tryEnter(tenant).orElseThrow()) {
            assertThat(free).isNotNull();
        }
    }

    /** Ruling 5: the form must carry {@code _csrf}; without it nothing is exported. */
    @Test
    void theFormWithoutTheCsrfTokenIs403() {
        Exporter exporter = exporter();
        EvidenceEntry before = head(exporter.person().tenant());
        StringJoiner body = new StringJoiner("&");
        period(exporter.service(), "2026-11-14", "2026-11-15").forEach((name, value) -> body.add(name + "="
                + URLEncoder.encode(value, StandardCharsets.UTF_8)));

        HttpResponse<String> answer = WithoutCsrf.send(port, exporter.person().session(), "POST", EXPORTS,
                "application/x-www-form-urlencoded", body.toString());

        assertThat(answer.statusCode()).isEqualTo(403);
        assertThat(answer.body()).isEqualTo(WebSecurityTest.CSRF_REFUSED);
        assertThat(head(exporter.person().tenant())).isEqualTo(before);
    }

    /**
     * Review ruling R22: the export form must declare a length of at most 4 KiB, which its largest body (under 500
     * bytes) does. A longer one, or a chunked one, which declares none, is {@code 413} at once, before the CSRF check
     * reads it, and nothing is exported. The body never comes here.
     */
    @ParameterizedTest
    @MethodSource("lengthsNotTaken")
    void aFormOverFourKiBOrChunkedIs413AtOnceAndAppendsNothing(String lengthHeader) throws IOException {
        Exporter exporter = exporter();
        EvidenceEntry before = head(exporter.person().tenant());

        String answer = answerWithoutBody(exporter.person().session(), lengthHeader);

        assertThat(answer).startsWith("HTTP/1.1 413 ").contains("Cache-Control: no-store")
                .endsWith("{\"error\":{\"code\":\"bad_request\",\"message\":\"a form body here must declare a "
                        + "Content-Length of at most 4096 bytes\"}}");
        assertThat(head(exporter.person().tenant())).isEqualTo(before);
    }

    static Stream<String> lengthsNotTaken() {
        return Stream.of("Content-Length: 4097", "Content-Length: 73000", "Transfer-Encoding: chunked");
    }

    /**
     * Sends only the head of an export form with {@code session}'s cookies, whose body {@code lengthHeader} announces,
     * and returns the whole answer: its head and as many bytes of body as its {@code Content-Length} says.
     */
    private String answerWithoutBody(WebSession session, String lengthHeader) throws IOException {
        try (Socket socket = new Socket(InetAddress.getByName("127.0.0.1"), port)) {
            socket.setSoTimeout(10_000);
            String head = "POST " + EXPORTS + " HTTP/1.1\r\n"
                    + "Host: 127.0.0.1:" + port + "\r\n"
                    + "Cookie: " + WebSecurity.SESSION_COOKIE + "=" + session.cookie(WebSecurity.SESSION_COOKIE) + "; "
                    + WebSecurity.CSRF_COOKIE + "=" + session.cookie(WebSecurity.CSRF_COOKIE) + "\r\n"
                    + "Content-Type: application/x-www-form-urlencoded\r\n"
                    + lengthHeader + "\r\n\r\n";
            OutputStream out = socket.getOutputStream();
            out.write(head.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            InputStream in = socket.getInputStream();
            ByteArrayOutputStream answer = new ByteArrayOutputStream();
            int end;
            while ((end = answer.toString(StandardCharsets.ISO_8859_1).indexOf("\r\n\r\n")) < 0) {
                int next = in.read();
                if (next < 0) {
                    throw new IOException("the server closed the connection before the end of the answer's head");
                }
                answer.write(next);
            }
            String text = answer.toString(StandardCharsets.ISO_8859_1);
            int length = text.substring(0, end).lines()
                    .filter(line -> line.toLowerCase(Locale.ROOT).startsWith("content-length:"))
                    .map(line -> Integer.parseInt(line.substring(line.indexOf(':') + 1).trim()))
                    .findFirst().orElseThrow(() -> new IOException("the answer has no Content-Length"));
            return text + new String(in.readNBytes(length), StandardCharsets.UTF_8);
        }
    }

    private static Map<String, String> with(Map<String, String> form, String name, String value) {
        Map<String, String> changed = new LinkedHashMap<>(form);
        changed.put(name, value);
        return changed;
    }

    private static Map<String, String> without(Map<String, String> form, String name) {
        Map<String, String> changed = new LinkedHashMap<>(form);
        changed.remove(name);
        return changed;
    }

    /** Every file of the zip by its name, read in order. */
    private static Map<String, byte[]> unzip(byte[] zip) throws IOException {
        Map<String, byte[]> files = new LinkedHashMap<>();
        try (ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(zip), StandardCharsets.UTF_8)) {
            for (ZipEntry entry = in.getNextEntry(); entry != null; entry = in.getNextEntry()) {
                if (!entry.isDirectory()) {
                    files.put(entry.getName(), in.readAllBytes());
                }
            }
        }
        return files;
    }

    /** The zip is finished: a reader that needs its central directory opens it. */
    private void assertOpens(byte[] zip) throws IOException {
        Path file = Files.write(Files.createTempFile(temp, "export-", ".zip"), zip);
        try (ZipFile opened = new ZipFile(file.toFile())) {
            assertThat(opened.size()).isPositive();
        }
    }

    /** As the owner, in one transaction: disable the trigger, run {@code sql} on exactly one row, enable it again. */
    private static void tamper(String sql, Object... params) throws SQLException {
        try (Connection connection = DriverManager.getConnection(
                POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword())) {
            connection.setAutoCommit(false);
            try (Statement statement = connection.createStatement()) {
                statement.execute("ALTER TABLE evidence_entries DISABLE TRIGGER " + TRIGGER);
            }
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                for (int i = 0; i < params.length; i++) {
                    statement.setObject(i + 1, params[i]);
                }
                assertThat(statement.executeUpdate()).isEqualTo(1);
            }
            try (Statement statement = connection.createStatement()) {
                statement.execute("ALTER TABLE evidence_entries ENABLE TRIGGER " + TRIGGER);
            }
            connection.commit();
        }
    }
}
