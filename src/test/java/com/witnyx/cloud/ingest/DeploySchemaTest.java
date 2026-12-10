package com.witnyx.cloud.ingest;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The V6 tables themselves: row-level security in V4's style, the grants, and the named constraints that repeat
 * the upload contract. Rows are inserted as the owner, whom row-level security does not bind, so only the
 * constraint under test can refuse them.
 */
class DeploySchemaTest extends DatabaseTest {

    @Autowired
    DeployRecorder recorder;

    @Autowired
    TenantDirectory directory;

    @Autowired
    ApiKeys keys;

    @Autowired
    TenantScope scope;

    @Autowired
    JdbcClient jdbc;

    /** A tenant's recorded deploy: its tenant, service, chain, key and deploy IDs. */
    private record Fixture(UUID tenant, UUID service, long chain, UUID key, UUID deploy) {
    }

    private Fixture recordedDeploy() {
        TenantInfo tenant = directory.createTenant("Deploy schema " + UUID.randomUUID());
        UUID service = directory.createService(tenant.id(), "api").id();
        NewApiKey key = keys.create(tenant.id(), service);
        byte[] sbom = SbomIntakeTest.fixture("cyclonedx-small.json");
        byte[] metadata = "{\"uploadVersion\": 1, \"environment\": \"production\", \"event\": \"deploy\"}"
                .getBytes(StandardCharsets.UTF_8);
        UUID deploy = recorder.record(new ApiKeyPrincipal(key.id(), key.prefix(), tenant.id(), service),
                UploadMetadata.parse(metadata), metadata, SbomIntake.read(sbom), sbom, null).deployId();
        return new Fixture(tenant.id(), service, tenant.evidenceChainId(), key.id(), deploy);
    }

    /**
     * The values of a valid deploy row of the fixture's tenant, in column order; tests change one of them. Its seq
     * is 2, after the recorded deploy's entry; no foreign key ties a row to its entry.
     */
    private static Map<String, Object> deployRow(Fixture fixture) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", UUID.randomUUID());
        row.put("tenant_id", fixture.tenant());
        row.put("service_id", fixture.service());
        row.put("environment", "production");
        row.put("event", "deploy");
        row.put("commit_sha", "0a1b2c3");
        row.put("received_at", Timestamp.from(TEST_START));
        row.put("sbom_sha256", "a".repeat(64));
        row.put("report_sha256", "b".repeat(64));
        row.put("metadata_sha256", "c".repeat(64));
        row.put("sbom_format", "spdx");
        row.put("component_count", 0);
        row.put("evidence_chain_id", fixture.chain());
        row.put("evidence_seq", 2L);
        row.put("api_key_id", fixture.key());
        return row;
    }

    private static int insert(JdbcClient client, String table, Map<String, Object> row) {
        String columns = String.join(", ", row.keySet());
        String marks = row.keySet().stream().map(column -> "?").collect(Collectors.joining(", "));
        return client.sql("INSERT INTO " + table + " (" + columns + ") VALUES (" + marks + ")")
                .params(List.copyOf(row.values())).update();
    }

    private static Map<String, Object> componentRow(UUID deploy, UUID tenant) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("deploy_id", deploy);
        row.put("tenant_id", tenant);
        row.put("position", 100);
        row.put("purl", "pkg:npm/a@1.0.0");
        row.put("name", "a");
        row.put("version", "1.0.0");
        return row;
    }

    @Test
    void aValidRowIsAccepted() {
        Fixture fixture = recordedDeploy();

        assertThat(insert(ownerJdbc(), "deploys", deployRow(fixture))).isOne();
        assertThat(insert(ownerJdbc(), "deploy_components", componentRow(fixture.deploy(), fixture.tenant()))).isOne();
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "environment     | Production | deploys_environment_shape",
            "environment     | -prod      | deploys_environment_shape",
            "event           | rollback   | deploys_event_value",
            "commit_sha      | ABCDEF1    | deploys_commit_shape",
            "commit_sha      | abc12      | deploys_commit_shape",
            "sbom_sha256     | abc        | deploys_sbom_sha256_shape",
            "report_sha256   | ABC        | deploys_report_sha256_shape",
            "metadata_sha256 | xyz        | deploys_metadata_sha256_shape",
            "sbom_format     | swid       | deploys_sbom_format_value"})
    void aDeployRowOutsideTheContractIsRefused(String column, String value, String constraint) {
        Map<String, Object> row = deployRow(recordedDeploy());
        row.put(column, value);

        assertThatThrownBy(() -> insert(ownerJdbc(), "deploys", row))
                .rootCause().hasMessageContaining("violates check constraint \"" + constraint + "\"");
    }

    @Test
    void anEnvironmentEndingInANewlineIsRefused() {
        Map<String, Object> row = deployRow(recordedDeploy());
        row.put("environment", "production\n");

        assertThatThrownBy(() -> insert(ownerJdbc(), "deploys", row))
                .rootCause().hasMessageContaining("violates check constraint \"deploys_environment_shape\"");
    }

    @Test
    void countsAndSeqsCannotBeNegative() {
        Map<String, Object> negativeCount = deployRow(recordedDeploy());
        negativeCount.put("component_count", -1);
        Map<String, Object> zeroSeq = deployRow(recordedDeploy());
        zeroSeq.put("evidence_seq", 0L);

        assertThatThrownBy(() -> insert(ownerJdbc(), "deploys", negativeCount))
                .rootCause().hasMessageContaining("violates check constraint \"deploys_component_count_range\"");
        assertThatThrownBy(() -> insert(ownerJdbc(), "deploys", zeroSeq))
                .rootCause().hasMessageContaining("violates check constraint \"deploys_evidence_seq_range\"");
    }

    @Test
    void oneEntryRecordsOneDeploy() {
        Fixture fixture = recordedDeploy();
        Map<String, Object> row = deployRow(fixture);
        row.put("evidence_seq", 1L);

        assertThatThrownBy(() -> insert(ownerJdbc(), "deploys", row))
                .rootCause().hasMessageContaining("violates unique constraint \"deploys_evidence_entry\"");
    }

    /** The composite foreign keys refuse another tenant's service and chain, even to the owner. */
    @Test
    void aDeployNamesItsOwnTenantsServiceAndChain() {
        Fixture own = recordedDeploy();
        Fixture other = recordedDeploy();
        Map<String, Object> otherService = deployRow(own);
        otherService.put("service_id", other.service());
        Map<String, Object> otherChain = deployRow(own);
        otherChain.put("evidence_chain_id", other.chain());
        Map<String, Object> unknownKey = deployRow(own);
        unknownKey.put("api_key_id", UUID.randomUUID());

        assertThatThrownBy(() -> insert(ownerJdbc(), "deploys", otherService))
                .rootCause().hasMessageContaining("violates foreign key constraint \"deploys_own_service\"");
        assertThatThrownBy(() -> insert(ownerJdbc(), "deploys", otherChain))
                .rootCause().hasMessageContaining("violates foreign key constraint \"deploys_own_chain\"");
        assertThatThrownBy(() -> insert(ownerJdbc(), "deploys", unknownKey))
                .rootCause().hasMessageContaining("violates foreign key constraint \"deploys_api_key\"");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "position | -1   | deploy_components_position_range",
            "name     | 2049 | deploy_components_name_length",
            "version  | 2049 | deploy_components_version_length"})
    void aComponentRowOutsideTheLimitsIsRefused(String column, int value, String constraint) {
        Fixture fixture = recordedDeploy();
        Map<String, Object> row = componentRow(fixture.deploy(), fixture.tenant());
        row.put(column, column.equals("position") ? (Object) value : "x".repeat(value));

        assertThatThrownBy(() -> insert(ownerJdbc(), "deploy_components", row))
                .rootCause().hasMessageContaining("violates check constraint \"" + constraint + "\"");
    }

    @Test
    void aComponentBelongsToADeployOfItsOwnTenant() {
        Fixture own = recordedDeploy();
        Fixture other = recordedDeploy();

        assertThatThrownBy(() -> insert(ownerJdbc(), "deploy_components", componentRow(own.deploy(), other.tenant())))
                .rootCause()
                .hasMessageContaining("violates foreign key constraint \"deploy_components_own_deploy\"");
    }

    @Test
    void anotherTenantsRowIsRefusedInsideTheScopeAndAnyRowWithNone() {
        Fixture own = recordedDeploy();
        Fixture other = recordedDeploy();

        assertThatThrownBy(() -> scope.run(own.tenant(), () -> insert(jdbc, "deploys", deployRow(other))))
                .rootCause()
                .hasMessageContaining("new row violates row-level security policy for table \"deploys\"");
        assertThatThrownBy(() -> insert(jdbc, "deploy_components", componentRow(own.deploy(), own.tenant())))
                .rootCause()
                .hasMessageContaining("new row violates row-level security policy for table \"deploy_components\"");
    }

    @Test
    void rowLevelSecurityIsEnabledButNotForced() {
        List<Map<String, Object>> tables = ownerJdbc().sql("""
                        SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class
                        WHERE relname IN ('deploys', 'deploy_components') AND relkind = 'r' ORDER BY relname""")
                .query().listOfRows();
        List<String> policies = ownerJdbc().sql("""
                        SELECT tablename || ':' || policyname FROM pg_policies
                        WHERE tablename IN ('deploys', 'deploy_components') ORDER BY 1""")
                .query(String.class).list();

        assertThat(tables).containsExactly(
                Map.of("relname", "deploy_components", "relrowsecurity", true, "relforcerowsecurity", false),
                Map.of("relname", "deploys", "relrowsecurity", true, "relforcerowsecurity", false));
        assertThat(policies).containsExactly(
                "deploy_components:deploy_components_current", "deploys:deploys_current");
    }

    @Test
    void theApplicationRoleMayOnlyReadAndAdd() {
        List<String> grants = ownerJdbc().sql("""
                        SELECT table_name || ':' || privilege_type FROM information_schema.table_privileges
                        WHERE grantee = ? AND table_name IN ('deploys', 'deploy_components') ORDER BY 1""")
                .param(APP_ROLE).query(String.class).list();

        assertThat(grants).containsExactly(
                "deploy_components:INSERT", "deploy_components:SELECT", "deploys:INSERT", "deploys:SELECT");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "UPDATE deploys SET environment = environment", "DELETE FROM deploys", "TRUNCATE deploys CASCADE",
            "UPDATE deploy_components SET name = name", "DELETE FROM deploy_components", "TRUNCATE deploy_components"})
    void theApplicationRoleLacksThePermission(String sql) {
        assertThatThrownBy(() -> jdbc.sql(sql).update())
                .rootCause().hasMessageContaining("permission denied");
    }
}
