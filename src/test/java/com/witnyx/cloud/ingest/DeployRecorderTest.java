package com.witnyx.cloud.ingest;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.ChainVerification;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.ParsedSbom.ComponentRow;
import com.witnyx.cloud.tenant.ServiceInfo;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static com.witnyx.cloud.ingest.SbomIntakeTest.SMALL_SBOM_SHA256;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * What one upload writes (ruling 4): the artefacts, the {@code upload_gap_reported} and {@code deploy} entries with
 * their exact subjects, and the rows, all in one transaction in the key's tenant.
 */
class DeployRecorderTest extends DatabaseTest {

    private static final byte[] SBOM = SbomIntakeTest.fixture("cyclonedx-small.json");
    private static final byte[] REPORT = SbomIntakeTest.fixture("cyclonedx-small-report.json");
    private static final Instant NOW = Instant.parse("2026-11-16T10:00:01.234567Z");
    private static final String RECEIVED_AT = "2026-11-16T10:00:01.234Z";
    private static final String COMMIT = "4f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39";
    private static final String FULL = """
            {"uploadVersion": 1, "environment": "production", "event": "deploy", "commit": "%s",
             "reportedAt": "2026-11-16T09:59:58.987654321Z", "client": {"name": "witnyx", "version": "0.5.0"}}"""
            .formatted(COMMIT);
    private static final String MINIMAL = """
            {"uploadVersion": 1, "environment": "staging", "event": "release"}""";
    private static final String WITH_GAPS = """
            {"uploadVersion": 1, "environment": "production", "event": "deploy", "gaps": [
              {"failedAt": "2026-11-15T22:04:10.5Z", "environment": "production", "event": "deploy",
               "commit": "0a1b2c3", "reason": "network"},
              {"failedAt": "2026-11-15T23:00:00Z", "environment": "staging", "event": "release",
               "reason": "rate_limited"}]}""";

    @Autowired
    DeployRecorder recorder;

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
    MutableClock clock;

    /** A new tenant with the service {@code shop-api} and an API key for it, as the key lookup returns it. */
    private record Fixture(TenantInfo tenant, ServiceInfo service, ApiKeyPrincipal key) {

        long chain() {
            return tenant.evidenceChainId();
        }
    }

    @BeforeEach
    void setClock() {
        clock.set(NOW);
    }

    private Fixture tenantWithKey() {
        TenantInfo tenant = directory.createTenant("Deploys " + UUID.randomUUID());
        ServiceInfo service = directory.createService(tenant.id(), "shop-api");
        NewApiKey key = keys.create(tenant.id(), service.id());
        return new Fixture(tenant, service, new ApiKeyPrincipal(key.id(), key.prefix(), tenant.id(), service.id()));
    }

    private DeployReceipt record(Fixture fixture, String metadata, byte[] report) {
        byte[] bytes = metadata.getBytes(StandardCharsets.UTF_8);
        return recorder.record(fixture.key(), UploadMetadata.parse(bytes), bytes, SbomIntake.read(SBOM), SBOM,
                report);
    }

    private List<EvidenceEntry> entries(Fixture fixture) {
        return scope.call(fixture.tenant().id(), () -> log.entries(fixture.chain(), 1, 1000));
    }

    /** A map in this order that may hold null values, which {@code Map.of} refuses. */
    private static Map<String, Object> map(Object... keysAndValues) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i < keysAndValues.length; i += 2) {
            map.put((String) keysAndValues[i], keysAndValues[i + 1]);
        }
        return map;
    }

    @Test
    void aKeyRevokedAfterItAuthenticatedRecordsNothing() {
        Fixture fixture = tenantWithKey();
        record(fixture, MINIMAL, null);
        long headBefore = scope.call(fixture.tenant().id(), () -> log.head(fixture.chain()).orElseThrow().seq());
        long deploysBefore = deploys(fixture);
        assertThat(keys.revoke(fixture.tenant().id(), fixture.key().prefix())).isTrue();

        assertThatThrownBy(() -> record(fixture, WITH_GAPS, REPORT))
                .isInstanceOfSatisfying(IngestException.class,
                        e -> assertThat(e.error()).isEqualTo(IngestError.UNAUTHORIZED));

        assertThat(scope.call(fixture.tenant().id(), () -> log.head(fixture.chain()).orElseThrow().seq()))
                .isEqualTo(headBefore);
        assertThat(deploys(fixture)).isEqualTo(deploysBefore);
    }

    @Test
    void anActiveKeyStillRecords() {
        Fixture fixture = tenantWithKey();

        record(fixture, MINIMAL, null);

        assertThat(entries(fixture)).hasSize(1);
        assertThat(deploys(fixture)).isEqualTo(1);
    }

    private long deploys(Fixture fixture) {
        return scope.call(fixture.tenant().id(), () -> jdbc.sql("SELECT count(*) FROM deploys WHERE tenant_id = ?")
                .param(fixture.tenant().id()).query(Long.class).single());
    }

    @Test
    void theDeployEntryRecordsTheUploadWithExactlyTheseSubjectKeys() {
        Fixture fixture = tenantWithKey();

        DeployReceipt receipt = record(fixture, FULL, REPORT);

        EvidenceEntry entry = entries(fixture).getFirst();
        assertThat(entries(fixture)).hasSize(1);
        assertThat(entry.type()).isEqualTo(EvidenceType.DEPLOY);
        assertThat(entry.actor()).isEqualTo("system");
        assertThat(entry.recordedAt()).isEqualTo(Instant.parse(RECEIVED_AT));
        assertThat(entry.subject()).containsExactlyEntriesOf(map(
                "apiKey", fixture.key().prefix(),
                "client", "witnyx 0.5.0",
                "commit", COMMIT,
                "components", 3L,
                "componentsWithPurl", 2L,
                "deploy", receipt.deployId().toString(),
                "environment", "production",
                "event", "deploy",
                "gaps", 0L,
                "reportedAt", "2026-11-16T09:59:58.987Z",
                "sbomFormat", "cyclonedx",
                "sbomSpecVersion", "1.6",
                "service", fixture.service().id().toString(),
                "serviceName", "shop-api",
                "uploadVersion", 1L));
        assertThat(receipt).isEqualTo(new DeployReceipt(receipt.deployId(), fixture.service().id(),
                Instant.parse(RECEIVED_AT), 1, entry.hash(), SMALL_SBOM_SHA256, "cyclonedx", 3, 2,
                Sha256.hex(REPORT), 0));
    }

    @Test
    void aSpecVersionThatIsNotVersionShapedIsNullInTheSubject() {
        Fixture fixture = tenantWithKey();
        byte[] metadata = MINIMAL.getBytes(StandardCharsets.UTF_8);
        byte[] hostile = ("{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"Acme " + String.valueOf((char) 0x5C)
                + "u0001 Corp\", \"version\": 1, \"components\": [{\"type\": \"library\", \"name\": \"a\", \"version\": \"1\"}]}").getBytes(StandardCharsets.UTF_8);

        recorder.record(fixture.key(), UploadMetadata.parse(metadata), metadata, SbomIntake.read(hostile), hostile,
                null);

        assertThat(entries(fixture).getFirst().subject()).containsEntry("sbomSpecVersion", null);
    }

    @Test
    void theThreePartsAreStoredAsArtefactsInThisOrder() {
        Fixture fixture = tenantWithKey();
        byte[] metadata = FULL.getBytes(StandardCharsets.UTF_8);

        record(fixture, FULL, REPORT);

        assertThat(entries(fixture).getFirst().artefacts()).containsExactly(
                new ArtefactRef("metadata", Sha256.hex(metadata)),
                new ArtefactRef("sbom", SMALL_SBOM_SHA256),
                new ArtefactRef("report", Sha256.hex(REPORT)));
        assertThat(store.get(Sha256.hex(metadata))).hasValue(metadata);
        assertThat(store.get(SMALL_SBOM_SHA256)).hasValue(SBOM);
        assertThat(store.get(Sha256.hex(REPORT))).hasValue(REPORT);
    }

    @Test
    void membersLeftOutAreNullAndWithoutAReportThereAreTwoArtefacts() {
        Fixture fixture = tenantWithKey();

        DeployReceipt receipt = record(fixture, MINIMAL, null);

        EvidenceEntry entry = entries(fixture).getFirst();
        assertThat(entry.subject())
                .containsEntry("environment", "staging")
                .containsEntry("event", "release")
                .containsEntry("commit", null)
                .containsEntry("reportedAt", null)
                .containsEntry("client", null)
                .hasSize(15);
        assertThat(entry.artefacts()).extracting(ArtefactRef::name).containsExactly("metadata", "sbom");
        assertThat(receipt.reportSha256()).isNull();
    }

    @Test
    void theRowAndItsComponentsAreStoredForTheTenant() {
        Fixture fixture = tenantWithKey();
        byte[] metadata = FULL.getBytes(StandardCharsets.UTF_8);

        DeployReceipt receipt = record(fixture, FULL, REPORT);

        Map<String, Object> row = scope.call(fixture.tenant().id(), () -> jdbc.sql(
                "SELECT * FROM deploys WHERE id = ?").param(receipt.deployId()).query().singleRow());
        assertThat(row)
                .containsEntry("tenant_id", fixture.tenant().id())
                .containsEntry("service_id", fixture.service().id())
                .containsEntry("environment", "production")
                .containsEntry("event", "deploy")
                .containsEntry("commit_sha", COMMIT)
                .containsEntry("sbom_sha256", SMALL_SBOM_SHA256)
                .containsEntry("report_sha256", Sha256.hex(REPORT))
                .containsEntry("metadata_sha256", Sha256.hex(metadata))
                .containsEntry("sbom_format", "cyclonedx")
                .containsEntry("component_count", 3)
                .containsEntry("evidence_chain_id", fixture.chain())
                .containsEntry("evidence_seq", 1L)
                .containsEntry("api_key_id", fixture.key().keyId());
        assertThat(((Timestamp) row.get("received_at")).toInstant()).isEqualTo(Instant.parse(RECEIVED_AT));
        assertThat(((Timestamp) row.get("reported_at")).toInstant())
                .isEqualTo(Instant.parse("2026-11-16T09:59:58.987Z"));

        List<ComponentRow> components = scope.call(fixture.tenant().id(), () -> jdbc.sql("""
                        SELECT position, purl, name, version FROM deploy_components
                        WHERE deploy_id = ? ORDER BY position""")
                .param(receipt.deployId())
                .query((rs, n) -> new ComponentRow(rs.getInt("position"), rs.getString("purl"),
                        rs.getString("name"), rs.getString("version")))
                .list());
        assertThat(components).isEqualTo(SbomIntake.read(SBOM).rows());
    }

    @Test
    void gapsAreRecordedBeforeTheDeployInTheOrderSent() {
        Fixture fixture = tenantWithKey();

        DeployReceipt receipt = record(fixture, WITH_GAPS, null);

        List<EvidenceEntry> entries = entries(fixture);
        assertThat(entries).extracting(EvidenceEntry::type).containsExactly(
                EvidenceType.UPLOAD_GAP_REPORTED, EvidenceType.UPLOAD_GAP_REPORTED, EvidenceType.DEPLOY);
        assertThat(entries).extracting(EvidenceEntry::actor).containsOnly("system");
        assertThat(entries.get(0).artefacts()).isEmpty();
        assertThat(entries.get(0).subject()).containsExactlyEntriesOf(map(
                "apiKey", fixture.key().prefix(),
                "commit", "0a1b2c3",
                "deploy", receipt.deployId().toString(),
                "environment", "production",
                "event", "deploy",
                "failedAt", "2026-11-15T22:04:10.500Z",
                "reason", "network",
                "service", fixture.service().id().toString(),
                "serviceName", "shop-api"));
        assertThat(entries.get(1).subject()).containsExactlyEntriesOf(map(
                "apiKey", fixture.key().prefix(),
                "commit", null,
                "deploy", receipt.deployId().toString(),
                "environment", "staging",
                "event", "release",
                "failedAt", "2026-11-15T23:00:00.000Z",
                "reason", "rate_limited",
                "service", fixture.service().id().toString(),
                "serviceName", "shop-api"));
        assertThat(entries.get(2).subject()).containsEntry("gaps", 2L);
        assertThat(receipt.gapsRecorded()).isEqualTo(2);
        assertThat(receipt.evidenceSeq()).isEqualTo(3);
        assertThat(receipt.evidenceHash()).isEqualTo(entries.get(2).hash());
    }

    @Test
    void theChainStillVerifiesAfterUploads() {
        Fixture fixture = tenantWithKey();

        record(fixture, WITH_GAPS, REPORT);
        record(fixture, MINIMAL, null);

        assertThat(scope.callInSnapshot(fixture.tenant().id(), () -> log.verify(fixture.chain())))
                .isEqualTo(new ChainVerification(fixture.chain(), true, 4, null, null));
    }

    @Test
    void anotherTenantsScopeSeesNoDeploy() {
        Fixture own = tenantWithKey();
        Fixture other = tenantWithKey();
        UUID deploy = record(own, FULL, REPORT).deployId();
        String deploys = "SELECT count(*) FROM deploys WHERE id = ?";
        String components = "SELECT count(*) FROM deploy_components WHERE deploy_id = ?";

        scope.run(own.tenant().id(), () -> {
            assertThat(jdbc.sql(deploys).param(deploy).query(Long.class).single()).isOne();
            assertThat(jdbc.sql(components).param(deploy).query(Long.class).single()).isEqualTo(3);
        });
        scope.run(other.tenant().id(), () -> {
            assertThat(jdbc.sql(deploys).param(deploy).query(Long.class).single()).isZero();
            assertThat(jdbc.sql(components).param(deploy).query(Long.class).single()).isZero();
        });
        assertThat(jdbc.sql(deploys).param(deploy).query(Long.class).single()).isZero();
        assertThat(entries(other)).isEmpty();
    }

    @Test
    void aKeyWhoseTenantDoesNotOwnTheServiceIsRefusedAndNothingIsRecorded() {
        Fixture own = tenantWithKey();
        Fixture other = tenantWithKey();
        ApiKeyPrincipal crossed = new ApiKeyPrincipal(
                own.key().keyId(), own.key().prefix(), own.tenant().id(), other.service().id());
        byte[] metadata = FULL.getBytes(StandardCharsets.UTF_8);

        assertThatThrownBy(() -> recorder.record(crossed, UploadMetadata.parse(metadata), metadata,
                SbomIntake.read(SBOM), SBOM, null))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("the API key's service is not one of its tenant's");

        assertThat(entries(own)).isEmpty();
        assertThat(entries(other)).isEmpty();
        assertThat(ownerJdbc().sql("SELECT count(*) FROM deploys WHERE tenant_id IN (?, ?)")
                .params(own.tenant().id(), other.tenant().id()).query(Long.class).single()).isZero();
    }

    @Test
    void aKeyOfAnUnknownTenantIsRefused() {
        Fixture fixture = tenantWithKey();
        ApiKeyPrincipal unknown = new ApiKeyPrincipal(
                fixture.key().keyId(), fixture.key().prefix(), UUID.randomUUID(), fixture.service().id());
        byte[] metadata = FULL.getBytes(StandardCharsets.UTF_8);

        assertThatThrownBy(() -> recorder.record(unknown, UploadMetadata.parse(metadata), metadata,
                SbomIntake.read(SBOM), SBOM, null))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("the API key's tenant does not exist");
    }

    /** A failure after the entries were appended rolls them back with everything else. */
    @Test
    void aFailedRowLeavesNoEntry() {
        Fixture fixture = tenantWithKey();
        byte[] metadata = WITH_GAPS.getBytes(StandardCharsets.UTF_8);
        ParsedSbom tooLong = new ParsedSbom(SMALL_SBOM_SHA256, "cyclonedx", "1.6", 1, 0,
                List.of(new ComponentRow(0, null, "n".repeat(2049), "1.0")));

        assertThatThrownBy(() -> recorder.record(fixture.key(), UploadMetadata.parse(metadata), metadata, tooLong,
                SBOM, null))
                .rootCause().hasMessageContaining("deploy_components_name_length");

        assertThat(entries(fixture)).isEmpty();
        assertThat(scope.call(fixture.tenant().id(), () -> log.head(fixture.chain()))).isEmpty();
        assertThat(ownerJdbc().sql("SELECT count(*) FROM deploys WHERE tenant_id = ?")
                .param(fixture.tenant().id()).query(Long.class).single()).isZero();
    }

    @Test
    void aParsedSbomFromOtherBytesIsRefused() {
        Fixture fixture = tenantWithKey();
        byte[] metadata = MINIMAL.getBytes(StandardCharsets.UTF_8);
        byte[] other = SbomIntakeTest.fixture("spdx-2.3-small.json");

        assertThatThrownBy(() -> recorder.record(fixture.key(), UploadMetadata.parse(metadata), metadata,
                SbomIntake.read(SBOM), other, null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("the parsed SBOM was not read from these bytes");
        assertThat(entries(fixture)).isEmpty();
    }
}
