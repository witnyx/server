package com.witnyx.cloud.ingest;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.Multipart;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.TestPropertySource;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Plan C5B2, ruling 14, over real HTTP: an SBOM refused at one of its value bounds writes a line that names the
 * bound, at most one a minute for each bound, with the count since the last such line (amendment A29 of plan C5B1).
 * The line holds fixed text and the count only: no value from the SBOM, no tenant and no key. The answer stays the
 * contract's {@code 413 too_large} with the SBOM's one message, byte for byte. The SBOMs here may be as large as in
 * production, so this class has the two settings of {@link ValueCapUploadTest} and shares its context.
 */
@ExtendWith(OutputCaptureExtension.class)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@TestPropertySource(properties = {
        "witnyx.ingest.max-sbom-bytes=52428800", "witnyx.ingest.max-report-bytes=8388608"})
class SbomRefusalLogTest extends DatabaseTest {

    private static final String METADATA = """
            {"uploadVersion": 1, "environment": "production", "event": "deploy"}""";
    private static final byte[] SMALL_SBOM = SbomIntakeTest.fixture("cyclonedx-small.json");
    private static final String ANSWER =
            "{\"error\":{\"code\":\"too_large\",\"message\":\"the SBOM holds more values than the service accepts\","
                    + "\"field\":null}}";

    @LocalServerPort
    int port;

    @Autowired
    TenantDirectory directory;

    @Autowired
    ApiKeys keys;

    @Autowired
    MutableClock clock;

    private TenantInfo tenant;
    private String key;
    private HttpClient http;

    @BeforeAll
    void createTenantServiceAndKey() {
        tenant = directory.createTenant("Refused SBOMs " + UUID.randomUUID());
        key = keys.create(tenant.id(), directory.createService(tenant.id(), "shop-api").id()).key();
        http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
    }

    @AfterAll
    void closeClient() {
        http.close();
    }

    /**
     * Each bound has its own pacer: one refusal at each bound within one minute writes six lines, in the bounds'
     * order. Each test sets a clock of its own, more than a minute from every other test's, so each pacer's first
     * line is due; its count may include refusals of other tests that no line reported yet.
     */
    @Test
    void eachBoundWritesItsOwnLineAndEveryAnswerIsTheSame(CapturedOutput output) throws Exception {
        clock.set(Instant.parse("2026-12-01T10:00:00Z"));
        int before = output.getAll().length();

        for (SbomValueCount.Over bound : SbomValueCount.Over.values()) {
            assertRefused(post(SbomRefusalTest.sbomOver(bound)));
        }

        assertThat(lines(output, before)).satisfiesExactly(
                line -> assertLine(line, "values"),
                line -> assertLine(line, "long value"),
                line -> assertLine(line, "describes"),
                line -> assertLine(line, "purl slashes"),
                line -> assertLine(line, "dependency references"),
                line -> assertLine(line, "purl hashes"));
    }

    /**
     * Refusals at one bound within a minute of its last line write nothing; the first one a minute or more after it
     * writes the count of all since, itself included. Nothing the client sent is in the log.
     */
    @Test
    void refusalsAtOneBoundWriteAtMostOneLineAMinuteWithTheirCount(CapturedOutput output) throws Exception {
        clock.set(Instant.parse("2026-12-02T10:00:00Z"));
        String marker = "marker-" + UUID.randomUUID();
        byte[] sbom = SbomRefusalTest.withComponent("\"name\": \"" + marker + "\", \"purl\": \"pkg:"
                + "/".repeat(SbomValueCount.MAX_PURL_SLASHES + 1) + "npm/" + marker + "@1\"");
        int before = output.getAll().length();

        for (int i = 0; i < 3; i++) {
            assertRefused(post(sbom));
        }
        clock.advance(Duration.ofSeconds(59));
        assertRefused(post(sbom));
        clock.advance(Duration.ofSeconds(1));
        assertRefused(post(sbom));

        assertThat(lines(output, before)).satisfiesExactly(
                line -> assertLine(line, "purl slashes"),
                line -> assertThat(line).isEqualTo(
                        "ingest: SBOMs refused 413 at the purl slashes bound since the last such line: 4"));
        assertThat(output.getAll().substring(before)).doesNotContain(marker).doesNotContain("pkg:/")
                .doesNotContain(tenant.id().toString()).doesNotContain(key);
    }

    /**
     * Only an SBOM's value bound writes the line: an SBOM that the core cannot read, and a report over its value
     * cap, keep their answers and write none.
     */
    @Test
    void otherRefusalsWriteNoSuchLine(CapturedOutput output) throws Exception {
        clock.set(Instant.parse("2026-12-03T10:00:00Z"));
        int before = output.getAll().length();

        HttpResponse<byte[]> notParsed = post(upload("a deploy".getBytes(StandardCharsets.UTF_8), null));
        HttpResponse<byte[]> report = post(upload(SMALL_SBOM,
                PartValueCapsTest.report(StrictJson.MAX_TOKENS + 1, SbomIntakeTest.SMALL_SBOM_SHA256)));

        assertThat(notParsed.statusCode()).isEqualTo(400);
        assertThat(text(notParsed)).contains("\"code\":\"sbom_not_parsed\"");
        assertThat(report.statusCode()).isEqualTo(413);
        assertThat(text(report)).contains("\"message\":\"the report holds more values than the service accepts\"");
        assertThat(lines(output, before)).isEmpty();
    }

    private static void assertRefused(HttpResponse<byte[]> response) {
        assertThat(response.statusCode()).isEqualTo(413);
        assertThat(response.headers().firstValue("Content-Type")).hasValue("application/json");
        assertThat(text(response)).isEqualTo(ANSWER);
    }

    private static void assertLine(String line, String bound) {
        assertThat(line).matches(Pattern.quote("ingest: SBOMs refused 413 at the " + bound
                + " bound since the last such line: ") + "[1-9][0-9]*");
    }

    /** The lines about refused SBOMs written since {@code before}, each from its {@code ingest:} on. */
    private static List<String> lines(CapturedOutput output, int before) {
        return output.getAll().substring(before).lines().filter(line -> line.contains("SBOMs refused"))
                .map(line -> line.substring(line.indexOf("ingest: "))).toList();
    }

    private static String text(HttpResponse<byte[]> response) {
        return new String(response.body(), StandardCharsets.UTF_8);
    }

    private HttpResponse<byte[]> post(byte[] sbom) throws IOException, InterruptedException {
        return post(upload(sbom, null));
    }

    private static Multipart upload(byte[] sbom, byte[] report) {
        Multipart upload = new Multipart().part("metadata", METADATA.getBytes(StandardCharsets.UTF_8))
                .part("sbom", sbom);
        return report == null ? upload : upload.part("report", report);
    }

    private HttpResponse<byte[]> post(Multipart upload) throws IOException, InterruptedException {
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + DeployController.PATH))
                        .header("Content-Type", upload.contentType())
                        .header("Authorization", "Bearer " + key)
                        .POST(HttpRequest.BodyPublishers.ofByteArray(upload.body()))
                        .build(),
                HttpResponse.BodyHandlers.ofByteArray());
    }
}
