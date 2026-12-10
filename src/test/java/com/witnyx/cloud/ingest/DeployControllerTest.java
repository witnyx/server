package com.witnyx.cloud.ingest;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.tenant.ServiceInfo;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.Multipart;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;
import tools.jackson.databind.JsonNode;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

import static com.witnyx.cloud.ingest.SbomIntakeTest.SMALL_SBOM_SHA256;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@code POST /api/v1/deploys} over real HTTP (upload contract, version 1): the success body member by member, and
 * every refusal with its status, code, message and field, after which the tenant's chain is unchanged.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class DeployControllerTest extends DatabaseTest {

    private static final byte[] SBOM = SbomIntakeTest.fixture("cyclonedx-small.json");
    private static final byte[] REPORT = SbomIntakeTest.fixture("cyclonedx-small-report.json");
    private static final byte[] SPDX = SbomIntakeTest.fixture("spdx-2.3-small.json");
    private static final Instant NOW = Instant.parse("2026-11-16T10:00:01.234567Z");
    private static final String RECEIVED_AT = "2026-11-16T10:00:01.234Z";
    private static final String FULL = """
            {"uploadVersion": 1, "environment": "production", "event": "deploy",
             "commit": "4f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39", "reportedAt": "2026-11-16T09:59:58.987Z",
             "client": {"name": "witnyx", "version": "0.5.0"}}""";
    private static final String MINIMAL = """
            {"uploadVersion": 1, "environment": "production", "event": "deploy"}""";
    private static final String WITH_GAPS = """
            {"uploadVersion": 1, "environment": "production", "event": "deploy", "gaps": [
              {"failedAt": "2026-11-15T22:04:10.5Z", "environment": "production", "event": "deploy",
               "reason": "network"},
              {"failedAt": "2026-11-15T23:00:00Z", "environment": "staging", "event": "release",
               "reason": "rate_limited"}]}""";
    /** Well-formed, 47 characters, and never issued. */
    private static final String UNKNOWN_KEY = "wxk_" + "A".repeat(43);
    /** More than 2 MiB, Tomcat's default limit on draining a body the server did not read. */
    private static final long UNSENT_BODY = 10L * 1024 * 1024;

    @LocalServerPort
    int port;

    @Autowired
    TenantDirectory directory;

    @Autowired
    ApiKeys keys;

    @Autowired
    EvidenceLog log;

    @Autowired
    ArtefactStore store;

    @Autowired
    TenantScope scope;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    UploadRateLimiter limiter;

    @Autowired
    IngestProperties properties;

    @Autowired
    MutableClock clock;

    private TenantInfo tenant;
    private ServiceInfo service;
    private String authorization;
    private HttpClient http;

    @BeforeAll
    void createTenantServiceAndKey() {
        tenant = directory.createTenant("Ingest API " + UUID.randomUUID());
        service = directory.createService(tenant.id(), "shop-api");
        authorization = "Bearer " + keys.create(tenant.id(), service.id()).key();
        http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
    }

    @AfterAll
    void closeClient() {
        http.close();
    }

    @BeforeEach
    void setClock() {
        clock.set(NOW);
    }

    @Test
    void anUploadIsRecordedAndAnsweredWithTheContractsBody() throws Exception {
        long before = headSeq();

        HttpResponse<byte[]> response = post(authorization, upload(FULL, SBOM, REPORT));

        assertThat(response.statusCode()).isEqualTo(201);
        assertThat(response.headers().firstValue("Content-Type")).hasValue("application/json");
        EvidenceEntry deploy = scope.call(tenant.id(), () -> log.head(tenant.evidenceChainId())).orElseThrow();
        assertThat(deploy.seq()).isEqualTo(before + 1);
        assertThat(deploy.type()).isEqualTo(EvidenceType.DEPLOY);
        String reportSha256 = Sha256.hex(REPORT);
        String metadataSha256 = Sha256.hex(FULL.getBytes(StandardCharsets.UTF_8));

        JsonNode body = StrictJson.read(response.body());
        assertThat(names(body)).containsExactly(
                "uploadVersion", "deploy", "service", "receivedAt", "evidence", "sbom", "report", "gapsRecorded");
        assertThat(body.get("uploadVersion").isInt()).isTrue();
        assertThat(body.get("uploadVersion").intValue()).isEqualTo(1);
        assertThat(body.get("deploy").stringValue()).isEqualTo(deploy.subject().get("deploy"));
        assertThat(body.get("service").stringValue()).isEqualTo(service.id().toString());
        assertThat(body.get("receivedAt").stringValue()).isEqualTo(RECEIVED_AT);
        assertThat(names(body.get("evidence"))).containsExactly("seq", "hash");
        assertThat(body.get("evidence").get("seq").longValue()).isEqualTo(deploy.seq());
        assertThat(body.get("evidence").get("hash").stringValue()).isEqualTo(deploy.hash());
        assertThat(names(body.get("sbom"))).containsExactly("sha256", "format", "components", "componentsWithPurl");
        assertThat(body.get("sbom").get("sha256").stringValue()).isEqualTo(SMALL_SBOM_SHA256);
        assertThat(body.get("sbom").get("format").stringValue()).isEqualTo("cyclonedx");
        assertThat(body.get("sbom").get("components").intValue()).isEqualTo(3);
        assertThat(body.get("sbom").get("componentsWithPurl").intValue()).isEqualTo(2);
        assertThat(names(body.get("report"))).containsExactly("sha256");
        assertThat(body.get("report").get("sha256").stringValue()).isEqualTo(reportSha256);
        assertThat(body.get("gapsRecorded").intValue()).isZero();

        assertThat(deploy.artefacts()).containsExactly(new ArtefactRef("metadata", metadataSha256),
                new ArtefactRef("sbom", SMALL_SBOM_SHA256), new ArtefactRef("report", reportSha256));
        assertThat(store.get(metadataSha256)).hasValue(FULL.getBytes(StandardCharsets.UTF_8));
        assertThat(store.get(SMALL_SBOM_SHA256)).hasValue(SBOM);
        assertThat(store.get(reportSha256)).hasValue(REPORT);
        UUID deployRow = scope.call(tenant.id(), () -> jdbc.sql(
                        "SELECT id FROM deploys WHERE evidence_chain_id = ? AND evidence_seq = ?")
                .params(tenant.evidenceChainId(), deploy.seq())
                .query(UUID.class)
                .single());
        assertThat(deployRow).hasToString(body.get("deploy").stringValue());
    }

    @Test
    void withoutAReportTheReportMemberIsNull() throws Exception {
        HttpResponse<byte[]> response = post(authorization, upload(MINIMAL, SBOM, null));

        assertThat(response.statusCode()).isEqualTo(201);
        JsonNode body = StrictJson.read(response.body());
        assertThat(names(body)).contains("report");
        assertThat(body.get("report").isNull()).isTrue();
        EvidenceEntry deploy = scope.call(tenant.id(), () -> log.head(tenant.evidenceChainId())).orElseThrow();
        assertThat(deploy.artefacts()).extracting(ArtefactRef::name).containsExactly("metadata", "sbom");
    }

    @Test
    void reportedGapsAreRecordedBeforeTheDeploy() throws Exception {
        long before = headSeq();

        HttpResponse<byte[]> response = post(authorization, upload(WITH_GAPS, SBOM, REPORT));

        assertThat(response.statusCode()).isEqualTo(201);
        JsonNode body = StrictJson.read(response.body());
        assertThat(body.get("gapsRecorded").intValue()).isEqualTo(2);
        assertThat(body.get("evidence").get("seq").longValue()).isEqualTo(before + 3);
        assertThat(scope.call(tenant.id(), () -> log.entries(tenant.evidenceChainId(), before + 1, 10)))
                .extracting(EvidenceEntry::type)
                .containsExactly(EvidenceType.UPLOAD_GAP_REPORTED, EvidenceType.UPLOAD_GAP_REPORTED,
                        EvidenceType.DEPLOY);
    }

    /** Part content types and file names are ignored; a small part may be sent as a form field. */
    @Test
    void fileNamesDoNotMatterAndMayBeLeftOut() throws Exception {
        Multipart upload = new Multipart()
                .part("sbom", "bom.spdx.txt", SPDX)
                .part("metadata", null, MINIMAL.getBytes(StandardCharsets.UTF_8));

        HttpResponse<byte[]> response = post(authorization, upload);

        assertThat(response.statusCode()).isEqualTo(201);
        JsonNode sbom = StrictJson.read(response.body()).get("sbom");
        assertThat(sbom.get("sha256").stringValue()).isEqualTo(Sha256.hex(SPDX));
        assertThat(sbom.get("format").stringValue()).isEqualTo("spdx");
        assertThat(sbom.get("components").intValue()).isEqualTo(2);
        assertThat(sbom.get("componentsWithPurl").intValue()).isEqualTo(2);
    }

    @ParameterizedTest
    @MethodSource("badAuthorizations")
    void aMissingOrBadKeyIsUnauthorized(String header) throws Exception {
        long before = headSeq();

        HttpResponse<byte[]> response = post(header, upload(MINIMAL, SBOM, null));

        assertRefused(response, 401, "unauthorized", IngestError.UNAUTHORIZED.message(), null);
        assertThat(response.headers().firstValue("WWW-Authenticate")).hasValue("Bearer");
        assertThat(headSeq()).isEqualTo(before);
    }

    static Stream<Arguments> badAuthorizations() {
        return Stream.of(
                Arguments.of(Named.of("no header", null)),
                Arguments.of(Named.of("another scheme", "Basic dXNlcjpwYXNzd29yZA==")),
                Arguments.of(Named.of("a malformed key", "Bearer wxk_short")),
                Arguments.of(Named.of("an unknown key", "Bearer " + UNKNOWN_KEY)));
    }

    @Test
    void aRevokedKeyIsUnauthorized() throws Exception {
        NewApiKey revoked = keys.create(tenant.id(), service.id());
        assertThat(keys.revoke(tenant.id(), revoked.prefix())).isTrue();
        long before = headSeq();

        HttpResponse<byte[]> response = post("Bearer " + revoked.key(), upload(MINIMAL, SBOM, null));

        assertRefused(response, 401, "unauthorized", IngestError.UNAUTHORIZED.message(), null);
        assertThat(headSeq()).isEqualTo(before);
    }

    @Test
    void theAnswerIsJsonWhateverTheClientAccepts() throws Exception {
        Multipart upload = upload(MINIMAL, SBOM, null);
        HttpRequest request = HttpRequest.newBuilder(uri())
                .header("Content-Type", upload.contentType())
                .header("Accept", "text/html")
                .POST(HttpRequest.BodyPublishers.ofByteArray(upload.body()))
                .build();

        HttpResponse<byte[]> response = http.send(request, HttpResponse.BodyHandlers.ofByteArray());

        assertRefused(response, 401, "unauthorized", IngestError.UNAUTHORIZED.message(), null);
    }

    @Test
    void theKeyIsCheckedBeforeTheContentType() throws Exception {
        HttpResponse<byte[]> response = post(null, "text/plain", "hello".getBytes(StandardCharsets.UTF_8));

        assertRefused(response, 401, "unauthorized", IngestError.UNAUTHORIZED.message(), null);
    }

    @Test
    void theHourlyLimitIsCheckedBeforeTheContentType() throws Exception {
        NewApiKey exhausted = exhaustedKey();

        HttpResponse<byte[]> response = post("Bearer " + exhausted.key(), "text/plain",
                "hello".getBytes(StandardCharsets.UTF_8));

        assertRefused(response, 429, "rate_limited", IngestError.RATE_LIMITED.message(), null);
    }

    /**
     * The request declares a body of 10 MiB and never sends it. A server that read the parts before checking the key
     * would wait for the body, and the socket read would time out.
     */
    @Test
    void anUploadWithoutAKeyIsRefusedBeforeItsBodyIsRead() throws Exception {
        String answer = answerWithoutBody(null, new Multipart().contentType(), UNSENT_BODY);

        assertThat(answer).startsWith("HTTP/1.1 401 ").contains("\"code\":\"unauthorized\"");
    }

    @Test
    void anUploadOverTheHourlyLimitIsRefusedBeforeItsBodyIsRead() throws Exception {
        NewApiKey exhausted = exhaustedKey();

        String answer = answerWithoutBody("Bearer " + exhausted.key(), new Multipart().contentType(), UNSENT_BODY);

        assertThat(answer).startsWith("HTTP/1.1 429 ").contains("\"code\":\"rate_limited\"");
    }

    /** Spring wraps any {@code multipart/} request for lazy parsing; only form data is read. */
    @Test
    void anUploadThatIsNotFormDataIsRefusedBeforeItsBodyIsRead() throws Exception {
        String answer = answerWithoutBody(authorization, "multipart/mixed; boundary=b", UNSENT_BODY);

        assertThat(answer).startsWith("HTTP/1.1 415 ").contains("\"code\":\"not_multipart\"");
    }

    /** Tomcat refuses a body over max-request-size (60 MB) from its declared length, before reading it. */
    @Test
    void aBodyOverTheMultipartLimitIsTooLargeBeforeItIsRead() throws Exception {
        long before = headSeq();

        String answer = answerWithoutBody(authorization, new Multipart().contentType(), 60L * 1024 * 1024 + 1);

        assertThat(answer).startsWith("HTTP/1.1 413 ").contains("\"code\":\"too_large\"").contains(
                "\"message\":\"the upload is over the server's limits on its size or on its number of parts\"");
        assertThat(headSeq()).isEqualTo(before);
    }

    @ParameterizedTest
    @ValueSource(strings = {"application/json", "text/plain", "multipart/mixed; boundary=b",
            "application/x-www-form-urlencoded", "multipart", "not a media type"})
    void anUploadThatIsNotMultipartFormDataIsRefused(String contentType) throws Exception {
        long before = headSeq();
        Multipart upload = upload(MINIMAL, SBOM, null);

        HttpResponse<byte[]> response = post(authorization, contentType, upload.body());

        assertRefused(response, 415, "not_multipart", IngestError.NOT_MULTIPART.message(), null);
        assertThat(headSeq()).isEqualTo(before);
    }

    @Test
    void anUploadWithoutAContentTypeIsRefused() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(uri())
                .header("Authorization", authorization)
                .POST(HttpRequest.BodyPublishers.ofByteArray(upload(MINIMAL, SBOM, null).body()))
                .build();

        HttpResponse<byte[]> response = http.send(request, HttpResponse.BodyHandlers.ofByteArray());

        assertRefused(response, 415, "not_multipart", IngestError.NOT_MULTIPART.message(), null);
    }

    /** A body that does not parse as {@code multipart/form-data} is "not multipart/form-data" too. */
    @ParameterizedTest
    @MethodSource("malformedBodies")
    void aMalformedMultipartBodyIsRefused(String contentType, byte[] body) throws Exception {
        long before = headSeq();

        HttpResponse<byte[]> response = post(authorization, contentType, body);

        assertRefused(response, 415, "not_multipart", IngestError.NOT_MULTIPART.message(), null);
        assertThat(headSeq()).isEqualTo(before);
    }

    static Stream<Arguments> malformedBodies() {
        Multipart upload = new Multipart()
                .part("metadata", MINIMAL.getBytes(StandardCharsets.UTF_8))
                .part("sbom", SBOM);
        byte[] body = upload.body();
        return Stream.of(
                Arguments.of(Named.of("no boundary", "multipart/form-data"), body),
                Arguments.of(Named.of("cut short", upload.contentType()), Arrays.copyOf(body, body.length / 2)));
    }

    /** Tomcat skips everything before the first boundary, so a body without it has no parts at all. */
    @Test
    void aBodyWithoutItsBoundaryHasNoParts() throws Exception {
        HttpResponse<byte[]> response = post(authorization, "multipart/form-data; boundary=elsewhere",
                upload(MINIMAL, SBOM, null).body());

        assertRefused(response, 400, "metadata_missing", IngestError.METADATA_MISSING.message(), null);
    }

    @Test
    void anUnknownPartIsRefused() throws Exception {
        long before = headSeq();
        Multipart upload = upload(MINIMAL, SBOM, REPORT).part("notes", new byte[] {'x'});

        HttpResponse<byte[]> response = post(authorization, upload);

        assertRefused(response, 400, "unknown_part", IngestError.UNKNOWN_PART.message(), null);
        assertThat(headSeq()).isEqualTo(before);
    }

    @Test
    void aRepeatedPartIsRefused() throws Exception {
        long before = headSeq();
        Multipart upload = upload(MINIMAL, SBOM, null).part("sbom", SPDX);

        HttpResponse<byte[]> response = post(authorization, upload);

        assertRefused(response, 400, "unknown_part",
                "each of the parts metadata, sbom and report may be sent only once", null);
        assertThat(headSeq()).isEqualTo(before);
    }

    @Test
    void theMetadataPartIsRequired() throws Exception {
        long before = headSeq();

        HttpResponse<byte[]> response = post(authorization, new Multipart().part("sbom", SBOM).part("report", REPORT));

        assertRefused(response, 400, "metadata_missing", IngestError.METADATA_MISSING.message(), null);
        assertThat(headSeq()).isEqualTo(before);
    }

    @Test
    void theSbomPartIsRequired() throws Exception {
        long before = headSeq();
        Multipart upload = new Multipart().part("metadata", MINIMAL.getBytes(StandardCharsets.UTF_8));

        HttpResponse<byte[]> response = post(authorization, upload);

        assertRefused(response, 400, "sbom_missing", IngestError.SBOM_MISSING.message(), null);
        assertThat(headSeq()).isEqualTo(before);
    }

    @ParameterizedTest
    @MethodSource("invalidMetadata")
    void invalidMetadataIsRefusedWithTheField(String metadata, String field, String message) throws Exception {
        long before = headSeq();

        HttpResponse<byte[]> response = post(authorization, upload(metadata, SBOM, null));

        assertRefused(response, 400, "metadata_invalid", message, field);
        assertThat(headSeq()).isEqualTo(before);
    }

    static Stream<Arguments> invalidMetadata() {
        return Stream.of(
                Arguments.of("""
                                {"uploadVersion": 1, "environment": "Production", "event": "deploy"}""",
                        "environment", "environment must be a string matching ^[a-z0-9][a-z0-9-]{0,31}$"),
                Arguments.of("""
                                {"uploadVersion": 1, "environment": "production", "event": "deploy", "gaps": [
                                  {"failedAt": "2026-11-15T22:04:10Z", "environment": "production",
                                   "event": "deploy", "reason": "lost"}]}""",
                        "gaps[0].reason",
                        "gaps[0].reason must be network, timeout, http_status, rate_limited, rejected or other"),
                Arguments.of("""
                                {"uploadVersion": 1, "environment": "production", "event": "deploy", "extra": 1}""",
                        null, "metadata has a member the contract does not define"));
    }

    @ParameterizedTest
    @MethodSource("unreadableSboms")
    void anSbomTheCoreCannotReadIsRefused(byte[] sbom, IngestError error) throws Exception {
        long before = headSeq();

        HttpResponse<byte[]> response = post(authorization, upload(MINIMAL, sbom, null));

        assertRefused(response, 400, error.code(), error.message(), null);
        assertThat(headSeq()).isEqualTo(before);
    }

    static Stream<Arguments> unreadableSboms() {
        return Stream.of(
                Arguments.of(Named.of("not JSON or XML", "a deploy".getBytes(StandardCharsets.UTF_8)),
                        IngestError.SBOM_NOT_PARSED),
                Arguments.of(Named.of("SPDX 2.1", SbomIntakeTest.fixture("spdx-2.1.json")),
                        IngestError.SBOM_UNSUPPORTED),
                Arguments.of(Named.of("no components", SbomIntakeTest.fixture("cyclonedx-empty.json")),
                        IngestError.SBOM_EMPTY));
    }

    @ParameterizedTest
    @MethodSource("refusedReports")
    void aReportThatFailsTheCheckIsRefused(byte[] sbom, byte[] report, IngestError error) throws Exception {
        long before = headSeq();

        HttpResponse<byte[]> response = post(authorization, upload(MINIMAL, sbom, report));

        assertRefused(response, 400, error.code(), error.message(), null);
        assertThat(headSeq()).isEqualTo(before);
    }

    static Stream<Arguments> refusedReports() {
        return Stream.of(
                Arguments.of(Named.of("not JSON", SBOM), "{\"schema\":".getBytes(StandardCharsets.UTF_8),
                        IngestError.REPORT_NOT_JSON),
                Arguments.of(Named.of("not a report v1", SBOM), "{\"schema\": \"x\"}".getBytes(StandardCharsets.UTF_8),
                        IngestError.REPORT_NOT_V1),
                Arguments.of(Named.of("for another SBOM", SPDX), REPORT, IngestError.REPORT_SBOM_MISMATCH));
    }

    /** The test profile's caps: metadata 64 KiB, sbom 1 MiB, report 256 KiB. */
    @ParameterizedTest
    @ValueSource(strings = {"metadata", "sbom", "report"})
    void aPartOverItsCapIsTooLarge(String part) throws Exception {
        long before = headSeq();
        long cap = cap(part);
        byte[] over = new byte[Math.toIntExact(cap + 1)];
        Arrays.fill(over, (byte) ' ');
        Multipart upload = switch (part) {
            case "metadata" -> upload(new String(over, StandardCharsets.US_ASCII), SBOM, REPORT);
            case "sbom" -> upload(MINIMAL, over, REPORT);
            default -> upload(MINIMAL, SBOM, over);
        };

        HttpResponse<byte[]> response = post(authorization, upload);

        assertRefused(response, 413, "too_large", "the " + part + " part is larger than its cap of " + cap + " bytes",
                null);
        assertThat(headSeq()).isEqualTo(before);
    }

    /**
     * Tomcat reads a part without a file name as a form field, and form fields together may not exceed its form
     * limit of 72 KiB (plan C5B1, ruling R2). Such a part is refused before the controller sees it, with the
     * backstop's message, whatever the part's own cap; in production that refuses an SBOM over 72 KiB sent without a
     * file name.
     */
    @Test
    void aLargePartWithoutAFileNameMeetsTomcatsFormLimit() throws Exception {
        byte[] large = new byte[2 * 1024 * 1024 + 1];
        Arrays.fill(large, (byte) ' ');
        Multipart upload = new Multipart()
                .part("metadata", MINIMAL.getBytes(StandardCharsets.UTF_8))
                .part("sbom", null, large);

        HttpResponse<byte[]> response = post(authorization, upload);

        assertRefused(response, 413, "too_large",
                "the upload is over the server's limits on its size or on its number of parts", null);
    }

    /** A part exactly at its cap is read: here the SBOM, which then fails to parse. */
    @Test
    void aPartAtItsCapIsRead() throws Exception {
        byte[] atCap = new byte[Math.toIntExact(properties.maxSbomBytes())];
        Arrays.fill(atCap, (byte) ' ');

        HttpResponse<byte[]> response = post(authorization, upload(MINIMAL, atCap, null));

        assertRefused(response, 400, "sbom_not_parsed", IngestError.SBOM_NOT_PARSED.message(), null);
    }

    @Test
    void aKeyOverItsHourlyUploadsIsRateLimited() throws Exception {
        NewApiKey exhausted = exhaustedKey();
        long before = headSeq();

        HttpResponse<byte[]> response = post("Bearer " + exhausted.key(), upload(MINIMAL, SBOM, null));

        assertRefused(response, 429, "rate_limited", IngestError.RATE_LIMITED.message(), null);
        assertThat(response.headers().firstValue("Retry-After")).hasValue("3600");
        assertThat(headSeq()).isEqualTo(before);
    }

    @Test
    void aRefusedUploadCountsAgainstTheKeysHourlyUploads() throws Exception {
        NewApiKey key = keys.create(tenant.id(), service.id());
        for (int i = 1; i < properties.uploadsPerHour(); i++) {
            assertThat(limiter.tryAcquire(key.id())).isEmpty();
        }
        Multipart withoutSbom = new Multipart().part("metadata", MINIMAL.getBytes(StandardCharsets.UTF_8));

        HttpResponse<byte[]> refused = post("Bearer " + key.key(), withoutSbom);
        HttpResponse<byte[]> next = post("Bearer " + key.key(), upload(MINIMAL, SBOM, null));

        assertThat(refused.statusCode()).isEqualTo(400);
        assertThat(next.statusCode()).isEqualTo(429);
    }

    private Multipart upload(String metadata, byte[] sbom, byte[] report) {
        Multipart upload = new Multipart()
                .part("metadata", metadata.getBytes(StandardCharsets.UTF_8))
                .part("sbom", sbom);
        return report == null ? upload : upload.part("report", report);
    }

    private HttpResponse<byte[]> post(String header, Multipart upload) throws IOException, InterruptedException {
        return post(header, upload.contentType(), upload.body());
    }

    private HttpResponse<byte[]> post(String header, String contentType, byte[] body)
            throws IOException, InterruptedException {
        HttpRequest.Builder request = HttpRequest.newBuilder(uri())
                .header("Content-Type", contentType)
                .POST(HttpRequest.BodyPublishers.ofByteArray(body));
        if (header != null) {
            request.header("Authorization", header);
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    /**
     * Sends only the head of an upload that declares a body of {@code contentLength} bytes, and returns the answer
     * up to the end of its JSON body. The body never comes, so a server that tried to read it would wait, and the
     * read here would time out.
     */
    private String answerWithoutBody(String header, String contentType, long contentLength) throws IOException {
        try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
            socket.setSoTimeout(10_000);
            StringBuilder head = new StringBuilder()
                    .append("POST ").append(DeployController.PATH).append(" HTTP/1.1\r\n")
                    .append("Host: localhost:").append(port).append("\r\n")
                    .append("Content-Type: ").append(contentType).append("\r\n")
                    .append("Content-Length: ").append(contentLength).append("\r\n");
            if (header != null) {
                head.append("Authorization: ").append(header).append("\r\n");
            }
            OutputStream out = socket.getOutputStream();
            out.write(head.append("\r\n").toString().getBytes(StandardCharsets.US_ASCII));
            out.flush();
            InputStream in = socket.getInputStream();
            ByteArrayOutputStream answer = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int read;
            while (!answer.toString(StandardCharsets.UTF_8).contains("}}") && (read = in.read(buffer)) != -1) {
                answer.write(buffer, 0, read);
            }
            return answer.toString(StandardCharsets.UTF_8);
        }
    }

    /** A new key of the test's service that has used up its uploads for this hour. */
    private NewApiKey exhaustedKey() {
        NewApiKey key = keys.create(tenant.id(), service.id());
        for (int i = 0; i < properties.uploadsPerHour(); i++) {
            assertThat(limiter.tryAcquire(key.id())).isEmpty();
        }
        return key;
    }

    private long cap(String part) {
        return switch (part) {
            case "metadata" -> properties.maxMetadataBytes();
            case "sbom" -> properties.maxSbomBytes();
            default -> properties.maxReportBytes();
        };
    }

    private URI uri() {
        return URI.create("http://localhost:" + port + DeployController.PATH);
    }

    private long headSeq() {
        return scope.call(tenant.id(), () -> log.head(tenant.evidenceChainId())).map(EvidenceEntry::seq).orElse(0L);
    }

    private static List<String> names(JsonNode object) {
        assertThat(object.isObject()).isTrue();
        return List.copyOf(object.propertyNames());
    }

    /** The contract's error answer, exactly: {@code error} with {@code code}, {@code message} and {@code field}. */
    private static void assertRefused(HttpResponse<byte[]> response, int status, String code, String message,
                                      String field) {
        assertThat(response.statusCode()).isEqualTo(status);
        assertThat(response.headers().firstValue("Content-Type")).hasValue("application/json");
        JsonNode body = StrictJson.read(response.body());
        assertThat(names(body)).containsExactly("error");
        JsonNode error = body.get("error");
        assertThat(names(error)).containsExactly("code", "message", "field");
        assertThat(error.get("code").stringValue()).isEqualTo(code);
        assertThat(error.get("message").stringValue()).isEqualTo(message);
        if (field == null) {
            assertThat(error.get("field").isNull()).isTrue();
        } else {
            assertThat(error.get("field").stringValue()).isEqualTo(field);
        }
    }
}
