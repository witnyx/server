package com.witnyx.cloud.ingest;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.Multipart;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.TestPropertySource;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The value caps of plan C5B1, rulings W15 and W20, over real HTTP: a part over its cap is the contract's
 * {@code 413 too_large}, byte for byte, with the part's own message and a null field, and nothing is recorded; parts
 * exactly at their caps are recorded. The parts here may
 * be as large as in production (the test profile's byte caps are smaller), so this class has a context of its own.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@TestPropertySource(properties = {
        "witnyx.ingest.max-sbom-bytes=52428800", "witnyx.ingest.max-report-bytes=8388608"})
class ValueCapUploadTest extends DatabaseTest {

    private static final byte[] METADATA = "{\"uploadVersion\": 1, \"environment\": \"production\", \"event\": \"deploy\"}"
            .getBytes(StandardCharsets.UTF_8);
    private static final byte[] SMALL_SBOM = SbomIntakeTest.fixture("cyclonedx-small.json");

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

    private TenantInfo tenant;
    private String authorization;
    private HttpClient http;

    @BeforeAll
    void createTenantServiceAndKey() {
        tenant = directory.createTenant("Value caps " + UUID.randomUUID());
        authorization = "Bearer " + keys.create(tenant.id(), directory.createService(tenant.id(), "shop-api").id()).key();
        http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
    }

    @AfterAll
    void closeClient() {
        http.close();
    }

    @Test
    void aJsonSbomOverItsCapIs413AndNothingIsRecorded() throws Exception {
        assertRefusedAndNothingRecorded(
                upload(PartValueCapsTest.jsonSbom(SbomIntake.MAX_JSON_TOKENS + 1), null),
                "the SBOM holds more values than the service accepts");
    }

    @Test
    void anXmlSbomOverItsCapIs413AndNothingIsRecorded() throws Exception {
        assertRefusedAndNothingRecorded(
                upload(PartValueCapsTest.xmlSbom(SbomIntake.MAX_XML_VALUES + 1), null),
                "the SBOM holds more values than the service accepts");
    }

    @Test
    void aReportOverItsCapIs413AndNothingIsRecorded() throws Exception {
        assertRefusedAndNothingRecorded(
                upload(SMALL_SBOM, PartValueCapsTest.report(StrictJson.MAX_TOKENS + 1, SbomIntakeTest.SMALL_SBOM_SHA256)),
                "the report holds more values than the service accepts");
    }

    @Test
    void anSbomAndAReportExactlyAtTheirCapsAreRecorded() throws Exception {
        long before = headSeq();
        byte[] sbom = PartValueCapsTest.jsonSbom(SbomIntake.MAX_JSON_TOKENS);

        HttpResponse<byte[]> response = post(upload(sbom, PartValueCapsTest.report(StrictJson.MAX_TOKENS,
                Sha256.hex(sbom))));

        assertThat(response.statusCode()).as(new String(response.body(), StandardCharsets.UTF_8)).isEqualTo(201);
        assertThat(headSeq()).isEqualTo(before + 1);
    }

    private void assertRefusedAndNothingRecorded(Multipart upload, String message) throws Exception {
        long before = headSeq();
        long deploys = deploys();

        HttpResponse<byte[]> response = post(upload);

        assertThat(response.statusCode()).isEqualTo(413);
        assertThat(response.headers().firstValue("Content-Type")).hasValue("application/json");
        assertThat(new String(response.body(), StandardCharsets.UTF_8)).isEqualTo(
                "{\"error\":{\"code\":\"too_large\",\"message\":\"" + message + "\",\"field\":null}}");
        assertThat(headSeq()).as("evidence entries").isEqualTo(before);
        assertThat(deploys()).as("deploys").isEqualTo(deploys);
    }

    private Multipart upload(byte[] sbom, byte[] report) {
        Multipart upload = new Multipart().part("metadata", METADATA).part("sbom", sbom);
        return report == null ? upload : upload.part("report", report);
    }

    private HttpResponse<byte[]> post(Multipart upload) throws IOException, InterruptedException {
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + DeployController.PATH))
                        .header("Content-Type", upload.contentType())
                        .header("Authorization", authorization)
                        .POST(HttpRequest.BodyPublishers.ofByteArray(upload.body()))
                        .build(),
                HttpResponse.BodyHandlers.ofByteArray());
    }

    private long headSeq() {
        return scope.call(tenant.id(), () -> log.head(tenant.evidenceChainId())).map(EvidenceEntry::seq).orElse(0L);
    }

    /** Every deploy of the tenant, read as the owner, past row-level security. */
    private long deploys() {
        return ownerJdbc().sql("SELECT count(*) FROM deploys WHERE tenant_id = ?").param(tenant.id())
                .query(Long.class).single();
    }
}
