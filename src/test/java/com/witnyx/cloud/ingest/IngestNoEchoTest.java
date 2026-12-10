package com.witnyx.cloud.ingest;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.tenant.ServiceInfo;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.Multipart;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import tools.jackson.databind.JsonNode;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;

/**
 * Ruling 11: nothing a client sends comes back in an answer or goes into the log. Every request here carries a
 * marker, a random string that matches no rule of the contract, in member names and values, SBOM and report
 * content, part names and file names; neither the answer (body and headers) nor the captured output may hold it.
 */
@ExtendWith(OutputCaptureExtension.class)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class IngestNoEchoTest extends DatabaseTest {

    /** Upper case and an underscore, so it fits no name, commit or version rule; unique to this run. */
    private static final String MARKER =
            "ECHO_" + UUID.randomUUID().toString().replace("-", "").toUpperCase(Locale.ROOT);
    private static final byte[] SBOM = SbomIntakeTest.fixture("cyclonedx-small.json");
    private static final String METADATA = """
            {"uploadVersion": 1, "environment": "production", "event": "deploy"}""";

    @MockitoSpyBean
    DeployRecorder recorder;

    @LocalServerPort
    int port;

    @Autowired
    TenantDirectory directory;

    @Autowired
    ApiKeys keys;

    @Autowired
    EvidenceLog log;

    @Autowired
    TenantScope scope;

    @Autowired
    IngestProperties properties;

    private TenantInfo tenant;
    private String authorization;
    private HttpClient http;

    @BeforeAll
    void createTenantServiceAndKey() {
        tenant = directory.createTenant("No echo " + UUID.randomUUID());
        ServiceInfo service = directory.createService(tenant.id(), "shop-api");
        authorization = "Bearer " + keys.create(tenant.id(), service.id()).key();
        http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
    }

    @AfterAll
    void closeClient() {
        http.close();
    }

    @ParameterizedTest
    @MethodSource("refusedUploads")
    void aRefusalNeverEchoesTheUpload(Function<IngestProperties, Multipart> upload, int status, String code,
                                      CapturedOutput output) throws Exception {
        long before = headSeq();

        HttpResponse<byte[]> response = post(upload.apply(properties));

        assertThat(response.statusCode()).isEqualTo(status);
        assertThat(StrictJson.read(response.body()).get("error").get("code").stringValue()).isEqualTo(code);
        assertNoMarker(response, output);
        assertThat(headSeq()).isEqualTo(before);
    }

    static Stream<Arguments> refusedUploads() {
        return Stream.of(
                refused("an unknown member's name", 400, "metadata_invalid",
                        p -> upload(metadata("\"%s\": 1".formatted(MARKER)), SBOM)),
                refused("an unknown member's value", 400, "metadata_invalid",
                        p -> upload(metadata("\"note\": \"%s\"".formatted(MARKER)), SBOM)),
                refused("a value breaking its rule", 400, "metadata_invalid",
                        p -> upload("""
                                {"uploadVersion": 1, "environment": "%s", "event": "deploy"}""".formatted(MARKER),
                                SBOM)),
                refused("a gap's values", 400, "metadata_invalid",
                        p -> upload(metadata("""
                                "gaps": [{"failedAt": "2026-11-15T22:04:10Z", "environment": "production",
                                          "event": "deploy", "commit": "%1$s", "reason": "%1$s"}]"""
                                .formatted(MARKER)), SBOM)),
                refused("a repeated member", 400, "metadata_invalid",
                        p -> upload(metadata("\"%1$s\": 1, \"%1$s\": 2".formatted(MARKER)), SBOM)),
                refused("metadata that is not JSON", 400, "metadata_invalid",
                        p -> upload(MARKER, SBOM)),
                refused("an SBOM that is not one", 400, "sbom_not_parsed",
                        p -> upload(METADATA, ("<" + MARKER + ">").getBytes(StandardCharsets.UTF_8))),
                refused("an SBOM of no known format", 400, "sbom_unsupported",
                        p -> upload(METADATA, ("{\"" + MARKER + "\": true}").getBytes(StandardCharsets.UTF_8))),
                refused("a report that is not JSON", 400, "report_not_json",
                        p -> upload(METADATA, SBOM).part("report", MARKER.getBytes(StandardCharsets.UTF_8))),
                refused("a report of another schema", 400, "report_not_v1",
                        p -> upload(METADATA, SBOM).part("report",
                                ("{\"schema\": \"" + MARKER + "\"}").getBytes(StandardCharsets.UTF_8))),
                refused("a part's name", 400, "unknown_part",
                        p -> upload(METADATA, SBOM).part(MARKER, MARKER.getBytes(StandardCharsets.UTF_8))),
                refused("file names", 400, "metadata_invalid",
                        p -> new Multipart()
                                .part("metadata", MARKER + ".json", MARKER.getBytes(StandardCharsets.UTF_8))
                                .part("sbom", MARKER + ".json", SBOM)),
                refused("an SBOM over its cap", 413, "too_large",
                        p -> new Multipart()
                                .part("metadata", MARKER, METADATA.getBytes(StandardCharsets.UTF_8))
                                .part("sbom", MARKER, filled(p.maxSbomBytes() + 1))),
                refused("metadata over its cap", 413, "too_large",
                        p -> new Multipart()
                                .part("metadata", MARKER, filled(p.maxMetadataBytes() + 1))
                                .part("sbom", MARKER, SBOM)),
                refused("a report over its cap", 413, "too_large",
                        p -> upload(METADATA, SBOM).part("report", MARKER, filled(p.maxReportBytes() + 1))));
    }

    @Test
    void aMalformedBodyIsNotEchoed(CapturedOutput output) throws Exception {
        String body = "--" + MARKER + "\r\nContent-Disposition: form-data; name=\"" + MARKER + "\"\r\n\r\n" + MARKER;
        HttpRequest request = HttpRequest.newBuilder(uri())
                .header("Authorization", authorization)
                .header("Content-Type", "multipart/form-data; boundary=" + MARKER)
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();

        HttpResponse<byte[]> response = http.send(request, HttpResponse.BodyHandlers.ofByteArray());

        assertThat(response.statusCode()).isEqualTo(415);
        assertNoMarker(response, output);
    }

    /** A failed read of the parts is logged by the classes of the exception and its causes, never by a message. */
    @Test
    void aFailedReadOfThePartsIsLoggedByItsClassesOnly(CapturedOutput output) throws Exception {
        String body = "--" + MARKER + "\r\nContent-Disposition: form-data; name=\"" + MARKER + "\"\r\n\r\n" + MARKER;
        HttpRequest request = HttpRequest.newBuilder(uri())
                .header("Authorization", authorization)
                .header("Content-Type", "multipart/form-data; boundary=" + MARKER)
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();

        HttpResponse<byte[]> response = http.send(request, HttpResponse.BodyHandlers.ofByteArray());

        assertThat(response.statusCode()).isEqualTo(415);
        assertThat(output.getAll()).containsPattern(
                "ingest: the parts could not be read \\(org\\.apache\\.tomcat\\.util\\.http\\.fileupload\\.impl\\.IOFileUploadException"
                        + " <- org\\.apache\\.tomcat\\.util\\.http\\.fileupload\\.MultipartStream\\$MalformedStreamException\\); "
                        + "answered not_multipart");
        assertNoMarker(response, output);
    }

    /** The same for a body over Tomcat's limits: its class only, and the answer stays 413. */
    @Test
    void aPartOverTomcatsLimitIsLoggedByItsClassOnly(CapturedOutput output) throws Exception {
        byte[] large = new byte[2 * 1024 * 1024 + 1];
        Arrays.fill(large, (byte) 'X');
        System.arraycopy(MARKER.getBytes(StandardCharsets.UTF_8), 0, large, 0, MARKER.length());

        HttpResponse<byte[]> response = post(new Multipart()
                .part("metadata", METADATA.getBytes(StandardCharsets.UTF_8))
                .part("sbom", null, large));

        assertThat(response.statusCode()).isEqualTo(413);
        assertThat(output.getAll()).containsPattern(
                "ingest: the parts could not be read \\(java\\.lang\\.IllegalStateException( <- [\\w.$]+){0,4}\\); "
                        + "answered too_large");
        assertNoMarker(response, output);
    }

    @Test
    void aRecordedUploadIsNotEchoed(CapturedOutput output) throws Exception {
        byte[] sbom = new String(SBOM, StandardCharsets.UTF_8).replace("billing-rules", MARKER)
                .getBytes(StandardCharsets.UTF_8);

        HttpResponse<byte[]> response = post(new Multipart()
                .part("metadata", MARKER + ".json", METADATA.getBytes(StandardCharsets.UTF_8))
                .part("sbom", MARKER + ".json", sbom));

        assertThat(response.statusCode()).isEqualTo(201);
        assertNoMarker(response, output);
    }

    /** Anything but a refusal is 500 internal, logged by its class only, never by its message. */
    @Test
    void anUnexpectedFailureIsLoggedByItsClassOnly(CapturedOutput output) throws Exception {
        doThrow(new IllegalStateException(MARKER + " in the message")).when(recorder)
                .record(any(), any(), any(), any(), any(), any());
        long before = headSeq();

        HttpResponse<byte[]> response = post(new Multipart()
                .part("metadata", MARKER, METADATA.getBytes(StandardCharsets.UTF_8))
                .part("sbom", MARKER, SBOM));

        assertThat(response.statusCode()).isEqualTo(500);
        JsonNode error = StrictJson.read(response.body()).get("error");
        assertThat(error.get("code").stringValue()).isEqualTo("internal");
        assertThat(error.get("message").stringValue()).isEqualTo(IngestError.INTERNAL.message());
        assertThat(error.get("field").isNull()).isTrue();
        assertThat(output)
                .contains("ingest: an upload failed with java.lang.IllegalStateException; answered internal");
        assertNoMarker(response, output);
        assertThat(headSeq()).isEqualTo(before);
    }

    /**
     * Boot's own error answer, for requests no handler takes (here a GET), keeps its defaults (no message, stack
     * trace or exception) and, since plan C3, has no path either, so the request's header, query and path never
     * come back.
     */
    @Test
    void bootsErrorAnswerCarriesNoMessageTraceOrException(CapturedOutput output) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(uri() + "?note=" + MARKER))
                .header("Authorization", "Bearer " + MARKER)
                .GET()
                .build();

        HttpResponse<byte[]> response = http.send(request, HttpResponse.BodyHandlers.ofByteArray());

        assertThat(response.statusCode()).isEqualTo(405);
        JsonNode body = StrictJson.read(response.body());
        assertThat(List.copyOf(body.propertyNames())).containsExactlyInAnyOrder("timestamp", "status", "error");
        assertNoMarker(response, output);
    }

    private static Arguments refused(String what, int status, String code,
                                     Function<IngestProperties, Multipart> upload) {
        return Arguments.of(Named.of(what, upload), status, code);
    }

    private static String metadata(String extraMembers) {
        return METADATA.substring(0, METADATA.length() - 1) + ", " + extraMembers + "}";
    }

    private static Multipart upload(String metadata, byte[] sbom) {
        return new Multipart().part("metadata", metadata.getBytes(StandardCharsets.UTF_8)).part("sbom", sbom);
    }

    /** {@code size} bytes of the marker, repeated. */
    private static byte[] filled(long size) {
        byte[] marker = MARKER.getBytes(StandardCharsets.US_ASCII);
        byte[] filled = new byte[Math.toIntExact(size)];
        for (int i = 0; i < filled.length; i++) {
            filled[i] = marker[i % marker.length];
        }
        return filled;
    }

    private HttpResponse<byte[]> post(Multipart upload) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(uri())
                .header("Authorization", authorization)
                .header("Content-Type", upload.contentType())
                .POST(HttpRequest.BodyPublishers.ofByteArray(upload.body()))
                .build();
        return http.send(request, HttpResponse.BodyHandlers.ofByteArray());
    }

    private URI uri() {
        return URI.create("http://localhost:" + port + DeployController.PATH);
    }

    private long headSeq() {
        return scope.call(tenant.id(), () -> log.head(tenant.evidenceChainId())).map(EvidenceEntry::seq).orElse(0L);
    }

    private static void assertNoMarker(HttpResponse<byte[]> response, CapturedOutput output) {
        assertThat(new String(response.body(), StandardCharsets.UTF_8)).doesNotContain(MARKER);
        assertThat(response.headers().map().toString()).doesNotContain(MARKER);
        assertThat(output.getAll()).doesNotContain(MARKER);
    }
}
