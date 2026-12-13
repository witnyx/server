package com.witnyx.cloud.radar;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.ParsedSbom;
import com.witnyx.cloud.ingest.UploadMetadata;
import com.witnyx.cloud.tenant.IdentityDirectory;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The V8 tables themselves (rulings 2, 4, 5 and 9 to 11): the named constraints, row-level security in V4's style on
 * all four tables, the application role's grants, the triggers that keep a finding's set columns and every delivery
 * as they are, and the tenant list. Rows for the constraint and trigger tests are inserted as the owner, whom
 * row-level security and grants do not bind, so only the constraint or trigger under test can refuse them. As in
 * {@code LedgerSchemaTest}, a row is a map of SQL expressions, and every value in them is made by the test.
 */
class RadarSchemaTest extends DatabaseTest {

    /** No ledger setting names this environment, so these deploys never reach the ledger's production list. */
    private static final String ENVIRONMENT = "radar-schema";

    private static final List<String> TABLES =
            List.of("alert_deliveries", "alert_recipients", "findings", "radar_progress");

    @Autowired
    TenantDirectory directory;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    ApiKeys keys;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    TenantScope scope;

    @Autowired
    JdbcClient jdbc;

    /** A tenant with one service, two recorded deploys of it and one person. */
    private record Fixture(UUID tenant, UUID service, UUID deploy, UUID laterDeploy, UUID identity) {

        String actor() {
            return "user:" + identity;
        }
    }

    private Fixture fixture() {
        TenantInfo tenant = directory.createTenant("Radar schema " + UUID.randomUUID());
        UUID service = directory.createService(tenant.id(), "api").id();
        NewApiKey key = keys.create(tenant.id(), service);
        ApiKeyPrincipal principal = new ApiKeyPrincipal(key.id(), key.prefix(), tenant.id(), service);
        String actor = identities.create(tenant.id(), "Radar Person", "person@radar.example");
        return new Fixture(tenant.id(), service, deploy(principal), deploy(principal),
                UUID.fromString(actor.substring("user:".length())));
    }

    /** Records a deploy of an SBOM without components: the rows here need only the deploy's ID. */
    private UUID deploy(ApiKeyPrincipal key) {
        byte[] sbomBytes = ("sbom " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8);
        ParsedSbom sbom = new ParsedSbom(Sha256.hex(sbomBytes), "cyclonedx", "1.6", 0, 0, List.of());
        byte[] metadata = ("{\"uploadVersion\": 1, \"environment\": \"" + ENVIRONMENT + "\", \"event\": \"deploy\"}")
                .getBytes(StandardCharsets.UTF_8);
        return recorder.record(key, UploadMetadata.parse(metadata), metadata, sbom, sbomBytes, null).deployId();
    }

    private static String text(Object value) {
        return "'" + value + "'";
    }

    /** An open finding of the fixture's tenant: the opening columns, in column order. */
    private static Map<String, String> openFinding(Fixture fixture) {
        Map<String, String> row = new LinkedHashMap<>();
        row.put("id", text(UUID.randomUUID()));
        row.put("tenant_id", text(fixture.tenant()));
        row.put("service_id", text(fixture.service()));
        row.put("environment", text(ENVIRONMENT));
        row.put("package_key", "'npm:radar-schema'");
        row.put("ids", "ARRAY['CVE-2099-0000000001', 'GHSA-2099-radar-test']");
        row.put("opened_deploy", text(fixture.deploy()));
        row.put("opened_component", "0");
        row.put("opened_seq", "1");
        row.put("opened_at", "now()");
        return row;
    }

    /** A finding with every later event recorded: exploited, marked not affected, acknowledged and fixed. */
    private static Map<String, String> closedFinding(Fixture fixture) {
        Map<String, String> row = openFinding(fixture);
        row.put("exploited_as_of", "now()");
        row.put("exploited_source", "'cisa-kev'");
        row.put("not_affected_deploy", text(fixture.laterDeploy()));
        row.put("not_affected_seq", "3");
        row.put("acknowledged_seq", "4");
        row.put("acknowledged_by", text(fixture.actor()));
        row.put("acknowledged_at", "now()");
        row.put("closed_as", "'fixed'");
        row.put("closed_deploy", text(fixture.laterDeploy()));
        row.put("closed_seq", "5");
        row.put("closed_at", "now()");
        return row;
    }

    /** The fixture's person as a recipient for {@code service}, or for all services when it is null. */
    private static Map<String, String> recipient(Fixture fixture, UUID service) {
        Map<String, String> row = new LinkedHashMap<>();
        row.put("tenant_id", text(fixture.tenant()));
        row.put("identity_id", text(fixture.identity()));
        row.put("service_id", service == null ? "NULL" : text(service));
        row.put("created_at", "now()");
        return row;
    }

    /** One finding in a new message to the fixture's person. */
    private static Map<String, String> delivery(Fixture fixture, UUID finding) {
        Map<String, String> row = new LinkedHashMap<>();
        row.put("tenant_id", text(fixture.tenant()));
        row.put("message_id", text(UUID.randomUUID()));
        row.put("finding_id", text(finding));
        row.put("recipient", text(fixture.actor()));
        row.put("reason", "'new'");
        row.put("delivery", "'accepted'");
        row.put("alert_seq", "6");
        row.put("attempted_at", "now()");
        return row;
    }

    private static Map<String, String> progress(Fixture fixture) {
        Map<String, String> row = new LinkedHashMap<>();
        row.put("tenant_id", text(fixture.tenant()));
        row.put("deploy_seq", "2");
        row.put("updated_at", "now()");
        return row;
    }

    private static String insert(String table, Map<String, String> row) {
        return "INSERT INTO " + table + " (" + String.join(", ", row.keySet()) + ") VALUES ("
                + String.join(", ", row.values()) + ")";
    }

    private static UUID insertFinding(JdbcClient client, Map<String, String> row) {
        return client.sql(insert("findings", row) + " RETURNING id").query(UUID.class).single();
    }

    /** As the application, inside the fixture's scope: one row in each table. Returns the finding's ID. */
    private UUID applicationRows(Fixture fixture) {
        return scope.call(fixture.tenant(), () -> {
            UUID finding = insertFinding(jdbc, openFinding(fixture));
            jdbc.sql(insert("alert_recipients", recipient(fixture, null))).update();
            jdbc.sql(insert("alert_deliveries", delivery(fixture, finding))).update();
            jdbc.sql(insert("radar_progress", progress(fixture))).update();
            return finding;
        });
    }

    private static Map<String, String> rowFor(String table, Fixture fixture, UUID finding) {
        return switch (table) {
            case "findings" -> openFinding(fixture);
            case "alert_recipients" -> recipient(fixture, fixture.service());
            case "alert_deliveries" -> delivery(fixture, finding);
            case "radar_progress" -> progress(fixture);
            default -> throw new IllegalArgumentException("unknown table");
        };
    }

    @Test
    void validRowsAreAcceptedInEveryTable() {
        Fixture fixture = fixture();

        UUID open = insertFinding(ownerJdbc(), openFinding(fixture));
        UUID closed = insertFinding(ownerJdbc(), closedFinding(fixture));

        assertThat(ownerJdbc().sql(insert("alert_recipients", recipient(fixture, null))).update()).isOne();
        assertThat(ownerJdbc().sql(insert("alert_recipients", recipient(fixture, fixture.service()))).update())
                .isOne();
        assertThat(ownerJdbc().sql(insert("alert_deliveries", delivery(fixture, open))).update()).isOne();
        assertThat(ownerJdbc().sql(insert("alert_deliveries", delivery(fixture, closed))).update()).isOne();
        assertThat(ownerJdbc().sql(insert("radar_progress", progress(fixture))).update()).isOne();
    }

    /** Each case sets one column of a finding with every event recorded; the message names the constraint. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '"', value = {
            "environment         | 'Production'                                    | findings_environment_shape",
            "environment         | concat('production', chr(10))                   | findings_environment_shape",
            "package_key         | ''                                              | findings_package_key_length",
            "package_key         | repeat('k', 2049)                               | findings_package_key_length",
            "package_key         | repeat(chr(233), 1025)                          | findings_package_key_length",
            "ids                 | ARRAY[]::text[]                                 | findings_ids_count",
            "ids | ARRAY(SELECT concat('CVE-2099-', n) FROM generate_series(1, 51) n) | findings_ids_count",
            "ids                 | ARRAY[['CVE-2099-1'], ['CVE-2099-2']]           | findings_ids_count",
            "ids                 | ARRAY['1CVE']                                   | findings_ids_format",
            "ids                 | ARRAY['CVE-2099-1', 'CVE 2099']                 | findings_ids_format",
            "ids                 | ARRAY['CVE-2099-1', NULL]                       | findings_ids_format",
            "ids                 | ARRAY[concat('C', repeat('x', 128))]            | findings_ids_format",
            "opened_component    | -1                                              | findings_opened_component_range",
            "opened_seq          | 0                                               | findings_opened_seq_range",
            "exploited_source    | 'nvd'                                           | findings_exploited_source_value",
            "exploited_source    | NULL                                            | findings_exploited_complete",
            "exploited_as_of     | NULL                                            | findings_exploited_complete",
            "not_affected_deploy | NULL                                            | findings_not_affected_complete",
            "not_affected_seq    | NULL                                            | findings_not_affected_complete",
            "not_affected_seq    | 0                                               | findings_not_affected_seq_range",
            "acknowledged_seq    | NULL                                            | findings_acknowledged_complete",
            "acknowledged_by     | NULL                                            | findings_acknowledged_complete",
            "acknowledged_at     | NULL                                            | findings_acknowledged_complete",
            "acknowledged_seq    | 0                                               | findings_acknowledged_seq_range",
            "acknowledged_by     | 'system'                                        | findings_acknowledged_by_shape",
            "acknowledged_by     | concat('user:', upper(gen_random_uuid()::text)) | findings_acknowledged_by_shape",
            "closed_as           | 'reverted'                                      | findings_closed_as_value",
            "closed_as           | NULL                                            | findings_closed_complete",
            "closed_deploy       | NULL                                            | findings_closed_complete",
            "closed_seq          | NULL                                            | findings_closed_complete",
            "closed_at           | NULL                                            | findings_closed_complete",
            "closed_seq          | 0                                               | findings_closed_seq_range"})
    void aFindingOutsideTheLimitsIsRefused(String column, String value, String constraint) {
        Map<String, String> row = closedFinding(fixture());
        row.put(column, value);

        assertThatThrownBy(() -> ownerJdbc().sql(insert("findings", row)).update())
                .rootCause().hasMessageContaining("violates check constraint \"" + constraint + "\"");
    }

    /** A finding closes as fixed, removed or, since V15, not_applicable (issue #16). */
    @ParameterizedTest
    @ValueSource(strings = {"fixed", "removed", "not_applicable"})
    void aFindingClosesAsFixedRemovedOrNotApplicable(String closedAs) {
        Map<String, String> row = closedFinding(fixture());
        row.put("closed_as", "'" + closedAs + "'");

        assertThat(ownerJdbc().sql(insert("findings", row)).update()).isOne();
    }

    /** The limits themselves: 2,048 bytes of package key (in one- or two-byte characters), 50 IDs, 128 characters. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '"', value = {
            "package_key | repeat('k', 2048)",
            "package_key | repeat(chr(233), 1024)",
            "ids         | ARRAY(SELECT concat('CVE-2099-', n) FROM generate_series(1, 50) n)",
            "ids         | ARRAY[concat('C', repeat('x', 127)), 'GHSA-xxxx-yyyy-zzzz', 'PYSEC-2099.1', 'osv:a_b']"})
    void aFindingAtTheLimitsIsAccepted(String column, String value) {
        Map<String, String> row = openFinding(fixture());
        row.put(column, value);

        assertThat(ownerJdbc().sql(insert("findings", row)).update()).isOne();
    }

    /** The composite foreign keys refuse another tenant's service and deploys, even to the owner. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "service_id          | findings_own_service",
            "opened_deploy       | findings_own_opened_deploy",
            "not_affected_deploy | findings_own_not_affected_deploy",
            "closed_deploy       | findings_own_closed_deploy"})
    void aFindingNamesItsOwnTenantsServiceAndDeploys(String column, String constraint) {
        Fixture own = fixture();
        Fixture other = fixture();
        Map<String, String> row = closedFinding(own);
        row.put(column, text(column.equals("service_id") ? other.service() : other.deploy()));

        assertThatThrownBy(() -> ownerJdbc().sql(insert("findings", row)).update())
                .rootCause().hasMessageContaining("violates foreign key constraint \"" + constraint + "\"");
    }

    /** "All services" (NULL) counts as its own value: a person is listed once for it, and once per service. */
    @Test
    void aPersonIsARecipientOncePerService() {
        Fixture fixture = fixture();
        ownerJdbc().sql(insert("alert_recipients", recipient(fixture, null))).update();
        ownerJdbc().sql(insert("alert_recipients", recipient(fixture, fixture.service()))).update();

        for (UUID service : new UUID[]{null, fixture.service()}) {
            assertThatThrownBy(() -> ownerJdbc().sql(insert("alert_recipients", recipient(fixture, service))).update())
                    .rootCause()
                    .hasMessageContaining("violates unique constraint \"alert_recipients_one_per_service\"");
        }
    }

    @Test
    void aRecipientIsAPersonAndAServiceOfItsOwnTenant() {
        Fixture own = fixture();
        Fixture other = fixture();
        Map<String, String> othersPerson = recipient(own, null);
        othersPerson.put("identity_id", text(other.identity()));
        Map<String, String> unknownPerson = recipient(own, null);
        unknownPerson.put("identity_id", text(UUID.randomUUID()));
        Map<String, String> othersService = recipient(own, other.service());

        for (Map<String, String> row : List.of(othersPerson, unknownPerson)) {
            assertThatThrownBy(() -> ownerJdbc().sql(insert("alert_recipients", row)).update())
                    .rootCause()
                    .hasMessageContaining("violates foreign key constraint \"alert_recipients_own_identity\"");
        }
        assertThatThrownBy(() -> ownerJdbc().sql(insert("alert_recipients", othersService)).update())
                .rootCause().hasMessageContaining("violates foreign key constraint \"alert_recipients_own_service\"");
    }

    /**
     * Ruling 9 and spec section 6.4: erasing a person removes their recipient rows. Adding a row twice with
     * {@code ON CONFLICT DO NOTHING} adds nothing, as the application role.
     */
    @Test
    void erasingAPersonRemovesTheirRecipientRows() {
        Fixture fixture = fixture();
        scope.run(fixture.tenant(), () -> {
            jdbc.sql(insert("alert_recipients", recipient(fixture, null))).update();
            jdbc.sql(insert("alert_recipients", recipient(fixture, fixture.service()))).update();
            assertThat(jdbc.sql(insert("alert_recipients", recipient(fixture, null)) + " ON CONFLICT DO NOTHING")
                    .update()).isZero();
        });

        assertThat(identities.erase(fixture.tenant(), fixture.actor())).isTrue();

        assertThat(ownerJdbc().sql("SELECT count(*) FROM alert_recipients WHERE tenant_id = ?")
                .param(fixture.tenant()).query(Long.class).single()).isZero();
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '"', value = {
            "recipient | 'system'                                        | alert_deliveries_recipient_shape",
            "recipient | concat('user:', upper(gen_random_uuid()::text)) | alert_deliveries_recipient_shape",
            "reason    | 'reminder'                                      | alert_deliveries_reason_value",
            "delivery  | 'bounced'                                       | alert_deliveries_delivery_value",
            "alert_seq | 0                                               | alert_deliveries_alert_seq_range"})
    void aDeliveryOutsideTheLimitsIsRefused(String column, String value, String constraint) {
        Fixture fixture = fixture();
        Map<String, String> row = delivery(fixture, insertFinding(ownerJdbc(), openFinding(fixture)));
        row.put(column, value);

        assertThatThrownBy(() -> ownerJdbc().sql(insert("alert_deliveries", row)).update())
                .rootCause().hasMessageContaining("violates check constraint \"" + constraint + "\"");
    }

    @Test
    void aDeliveryNamesAFindingOfItsOwnTenant() {
        Fixture own = fixture();
        Fixture other = fixture();
        UUID othersFinding = insertFinding(ownerJdbc(), openFinding(other));

        assertThatThrownBy(() -> ownerJdbc().sql(insert("alert_deliveries", delivery(own, othersFinding))).update())
                .rootCause().hasMessageContaining("violates foreign key constraint \"alert_deliveries_own_finding\"");
    }

    /** A message lists a finding once; the same finding in a later message is a new row. */
    @Test
    void aMessageListsAFindingOnce() {
        Fixture fixture = fixture();
        UUID finding = insertFinding(ownerJdbc(), openFinding(fixture));
        Map<String, String> first = delivery(fixture, finding);
        Map<String, String> again = delivery(fixture, finding);
        again.put("message_id", first.get("message_id"));
        ownerJdbc().sql(insert("alert_deliveries", first)).update();

        assertThatThrownBy(() -> ownerJdbc().sql(insert("alert_deliveries", again)).update())
                .rootCause().hasMessageContaining("violates unique constraint \"alert_deliveries_one_per_message\"");
        assertThat(ownerJdbc().sql(insert("alert_deliveries", delivery(fixture, finding))).update()).isOne();
    }

    @Test
    void theCursorIsOneRowPerTenantAndNeverNegative() {
        Fixture fixture = fixture();
        Map<String, String> negative = progress(fixture);
        negative.put("deploy_seq", "-1");
        Map<String, String> unknownTenant = progress(fixture);
        unknownTenant.put("tenant_id", text(UUID.randomUUID()));
        ownerJdbc().sql(insert("radar_progress", progress(fixture))).update();

        assertThatThrownBy(() -> ownerJdbc().sql(insert("radar_progress", negative)).update())
                .rootCause().hasMessageContaining("violates check constraint \"radar_progress_deploy_seq_range\"");
        assertThatThrownBy(() -> ownerJdbc().sql(insert("radar_progress", unknownTenant)).update())
                .rootCause().hasMessageContaining("violates foreign key constraint \"radar_progress_own_tenant\"");
        assertThatThrownBy(() -> ownerJdbc().sql(insert("radar_progress", progress(fixture))).update())
                .rootCause().hasMessageContaining("violates unique constraint \"radar_progress_pkey\"");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "DELETE FROM findings                        | DELETE on findings refused",
            "TRUNCATE findings CASCADE                   | TRUNCATE on findings refused",
            "UPDATE alert_deliveries SET reason = reason | UPDATE on alert_deliveries refused",
            "DELETE FROM alert_deliveries                | DELETE on alert_deliveries refused",
            "TRUNCATE alert_deliveries                   | TRUNCATE on alert_deliveries refused"})
    void theOwnerCannotRemoveAFindingOrChangeADelivery(String sql, String message) {
        assertThatThrownBy(() -> ownerJdbc().sql(sql).update())
                .rootCause().hasMessageContaining(message + ": evidence is append-only");
    }

    /**
     * Ruling 4: on a finding with every event recorded, the owner can change no column, nor clear an event. The
     * trigger runs before the foreign keys, so a random ID is refused by it too.
     */
    @ParameterizedTest
    @ValueSource(strings = {
            "id = gen_random_uuid()",
            "tenant_id = gen_random_uuid()",
            "service_id = gen_random_uuid()",
            "environment = 'staging'",
            "package_key = 'npm:other'",
            "ids = ARRAY['CVE-2099-0000000002']",
            "opened_deploy = gen_random_uuid()",
            "opened_component = 1",
            "opened_seq = 2",
            "opened_at = opened_at + interval '1 second'",
            "exploited_as_of = exploited_as_of + interval '1 second'",
            "exploited_source = 'enisa-kev'",
            "exploited_as_of = NULL, exploited_source = NULL",
            "acknowledged_seq = 40",
            "acknowledged_by = concat('user:', gen_random_uuid())",
            "acknowledged_at = acknowledged_at + interval '1 second'",
            "acknowledged_seq = NULL, acknowledged_by = NULL, acknowledged_at = NULL",
            "closed_as = 'removed'",
            "closed_deploy = gen_random_uuid()",
            "closed_seq = 50",
            "closed_at = closed_at + interval '1 second'",
            "closed_as = NULL, closed_deploy = NULL, closed_seq = NULL, closed_at = NULL"})
    void aColumnThatIsSetNeverChanges(String assignments) {
        UUID finding = insertFinding(ownerJdbc(), closedFinding(fixture()));

        assertThatThrownBy(() -> ownerJdbc().sql("UPDATE findings SET " + assignments + " WHERE id = ?")
                .param(finding).update())
                .rootCause().hasMessageContaining("UPDATE on findings refused: a column that is set never changes");
    }

    /** Ruling 7: the mark names the latest deploy whose report marks the finding, so it moves forward only. */
    @Test
    void theNotAffectedMarkMovesOnlyToALaterEntry() {
        Fixture fixture = fixture();
        UUID finding = insertFinding(ownerJdbc(), closedFinding(fixture));

        for (String assignments : List.of("not_affected_seq = 2", "not_affected_deploy = " + text(fixture.deploy()),
                "not_affected_deploy = NULL, not_affected_seq = NULL")) {
            assertThatThrownBy(() -> ownerJdbc().sql("UPDATE findings SET " + assignments + " WHERE id = ?")
                    .param(finding).update())
                    .rootCause().hasMessageContaining(
                            "UPDATE on findings refused: the not-affected mark moves only to a later entry");
        }
        assertThat(ownerJdbc().sql("UPDATE findings SET not_affected_deploy = ?, not_affected_seq = 7 WHERE id = ?")
                .params(fixture.deploy(), finding).update()).isOne();
        assertThat(ownerJdbc().sql("SELECT not_affected_deploy, not_affected_seq FROM findings WHERE id = ?")
                .param(finding).query().singleRow())
                .containsEntry("not_affected_deploy", fixture.deploy())
                .containsEntry("not_affected_seq", 7L);
    }

    /**
     * What the radar, remediation and the acknowledge page do, as the application role: lock a finding, then record
     * each later event once. Rewriting one is refused by the trigger, not by a missing grant.
     */
    @Test
    void theApplicationRecordsEachLaterEventOnce() {
        Fixture fixture = fixture();
        UUID finding = scope.call(fixture.tenant(), () -> insertFinding(jdbc, openFinding(fixture)));

        scope.run(fixture.tenant(), () -> {
            assertThat(jdbc.sql("SELECT id FROM findings WHERE id = ? FOR UPDATE").param(finding)
                    .query(UUID.class).single()).isEqualTo(finding);
            assertThat(jdbc.sql("UPDATE findings SET exploited_as_of = now(), exploited_source = 'enisa-kev'"
                    + " WHERE id = ?").param(finding).update()).isOne();
            assertThat(jdbc.sql("UPDATE findings SET not_affected_deploy = ?, not_affected_seq = 2 WHERE id = ?")
                    .params(fixture.deploy(), finding).update()).isOne();
            assertThat(jdbc.sql("UPDATE findings SET not_affected_deploy = ?, not_affected_seq = 3 WHERE id = ?")
                    .params(fixture.laterDeploy(), finding).update()).isOne();
            assertThat(jdbc.sql("UPDATE findings SET acknowledged_seq = 4, acknowledged_by = ?, acknowledged_at = now()"
                    + " WHERE id = ?").params(fixture.actor(), finding).update()).isOne();
            assertThat(jdbc.sql("UPDATE findings SET closed_as = 'removed', closed_deploy = ?, closed_seq = 5,"
                    + " closed_at = now() WHERE id = ?").params(fixture.laterDeploy(), finding).update()).isOne();
        });

        assertThatThrownBy(() -> scope.run(fixture.tenant(), () -> jdbc.sql(
                        "UPDATE findings SET acknowledged_by = ? WHERE id = ?")
                .params("user:" + UUID.randomUUID(), finding).update()))
                .rootCause().hasMessageContaining("UPDATE on findings refused: a column that is set never changes");
        assertThat(ownerJdbc().sql("""
                        SELECT exploited_source, not_affected_deploy, not_affected_seq, acknowledged_by, closed_as
                        FROM findings WHERE id = ?""")
                .param(finding).query().singleRow())
                .containsEntry("exploited_source", "enisa-kev")
                .containsEntry("not_affected_deploy", fixture.laterDeploy())
                .containsEntry("not_affected_seq", 3L)
                .containsEntry("acknowledged_by", fixture.actor())
                .containsEntry("closed_as", "removed");
    }

    /**
     * Remediation's cursor can move with one upsert, as the application role: INSERT, SELECT and the two column
     * grants are enough for {@code ON CONFLICT DO UPDATE}.
     */
    @Test
    void theApplicationMovesTheCursorWithOneStatement() {
        Fixture fixture = fixture();
        String upsert = """
                INSERT INTO radar_progress (tenant_id, deploy_seq, updated_at) VALUES (?, ?, now())
                ON CONFLICT (tenant_id) DO UPDATE
                SET deploy_seq = greatest(radar_progress.deploy_seq, excluded.deploy_seq),
                    updated_at = excluded.updated_at""";

        long seq = scope.call(fixture.tenant(), () -> {
            jdbc.sql(upsert).params(fixture.tenant(), 5L).update();
            jdbc.sql(upsert).params(fixture.tenant(), 3L).update();
            return jdbc.sql("SELECT deploy_seq FROM radar_progress WHERE tenant_id = ?").param(fixture.tenant())
                    .query(Long.class).single();
        });

        assertThat(seq).isEqualTo(5L);
    }

    @Test
    void rowLevelSecurityIsEnabledButNotForced() {
        List<Map<String, Object>> tables = ownerJdbc().sql("""
                        SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class
                        WHERE relname IN ('findings', 'alert_recipients', 'alert_deliveries', 'radar_progress')
                          AND relkind = 'r'
                        ORDER BY relname""")
                .query().listOfRows();
        List<String> policies = ownerJdbc().sql("""
                        SELECT tablename || ':' || policyname FROM pg_policies
                        WHERE tablename IN ('findings', 'alert_recipients', 'alert_deliveries', 'radar_progress')
                        ORDER BY 1""")
                .query(String.class).list();

        assertThat(tables).extracting(table -> table.get("relname")).containsExactlyElementsOf(TABLES);
        assertThat(tables).allSatisfy(table -> assertThat(table)
                .containsEntry("relrowsecurity", true).containsEntry("relforcerowsecurity", false));
        assertThat(policies).containsExactly(
                "alert_deliveries:alert_deliveries_current", "alert_recipients:alert_recipients_current",
                "findings:findings_current", "radar_progress:radar_progress_current");
    }

    /**
     * Spec section 11: two tenants each add a row to every table as the application role. Inside each tenant's scope,
     * a query with no WHERE clause finds that tenant's rows only; with no scope it finds none.
     */
    @Test
    void eachTenantSeesOnlyItsOwnRowsInEveryTable() {
        Fixture a = fixture();
        Fixture b = fixture();
        applicationRows(a);
        applicationRows(b);

        for (Fixture own : List.of(a, b)) {
            scope.run(own.tenant(), () -> {
                for (String table : TABLES) {
                    assertThat(jdbc.sql("SELECT DISTINCT tenant_id FROM " + table).query(UUID.class).list())
                            .as("tenants the application sees in " + table).containsExactly(own.tenant());
                }
            });
        }
        for (String table : TABLES) {
            assertThat(jdbc.sql("SELECT count(*) FROM " + table).query(Long.class).single())
                    .as("rows the application sees in " + table + " with no scope").isZero();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"findings", "alert_recipients", "alert_deliveries", "radar_progress"})
    void aRowForAnotherTenantIsRefusedInsideTheScope(String table) {
        Fixture a = fixture();
        Fixture b = fixture();
        UUID othersFinding = insertFinding(ownerJdbc(), openFinding(b));

        assertThatThrownBy(() -> scope.run(a.tenant(),
                () -> jdbc.sql(insert(table, rowFor(table, b, othersFinding))).update()))
                .rootCause()
                .hasMessageContaining("new row violates row-level security policy for table \"" + table + "\"");
    }

    @ParameterizedTest
    @ValueSource(strings = {"findings", "alert_recipients", "alert_deliveries", "radar_progress"})
    void aRowIsRefusedWithNoScope(String table) {
        Fixture a = fixture();
        UUID finding = insertFinding(ownerJdbc(), openFinding(a));

        assertThatThrownBy(() -> jdbc.sql(insert(table, rowFor(table, a, finding))).update())
                .rootCause()
                .hasMessageContaining("new row violates row-level security policy for table \"" + table + "\"");
    }

    @Test
    void namingAnotherTenantsRowsChangesNothing() {
        Fixture a = fixture();
        Fixture b = fixture();
        UUID othersFinding = applicationRows(b);

        scope.run(a.tenant(), () -> {
            assertThat(jdbc.sql("UPDATE findings SET closed_as = 'removed', closed_deploy = ?, closed_seq = 9,"
                    + " closed_at = now() WHERE id = ?").params(b.deploy(), othersFinding).update()).isZero();
            assertThat(jdbc.sql("UPDATE radar_progress SET deploy_seq = deploy_seq + 1 WHERE tenant_id = ?")
                    .param(b.tenant()).update()).isZero();
            assertThat(jdbc.sql("DELETE FROM alert_recipients WHERE tenant_id = ?").param(b.tenant()).update())
                    .isZero();
        });

        assertThat(ownerJdbc().sql("SELECT closed_as IS NULL FROM findings WHERE id = ?").param(othersFinding)
                .query(Boolean.class).single()).isTrue();
        assertThat(ownerJdbc().sql("SELECT deploy_seq FROM radar_progress WHERE tenant_id = ?").param(b.tenant())
                .query(Long.class).single()).isEqualTo(2L);
        assertThat(ownerJdbc().sql("SELECT count(*) FROM alert_recipients WHERE tenant_id = ?").param(b.tenant())
                .query(Long.class).single()).isOne();
    }

    @Test
    void theApplicationRoleHasExactlyTheGrantsItNeeds() {
        List<String> tableGrants = ownerJdbc().sql("""
                        SELECT table_name || ':' || privilege_type FROM information_schema.table_privileges
                        WHERE grantee = ?
                          AND table_name IN ('findings', 'alert_recipients', 'alert_deliveries', 'radar_progress')
                        ORDER BY 1""")
                .param(APP_ROLE).query(String.class).list();
        List<String> updatableColumns = ownerJdbc().sql("""
                        SELECT table_name || '.' || column_name FROM information_schema.column_privileges
                        WHERE grantee = ? AND privilege_type = 'UPDATE'
                          AND table_name IN ('findings', 'alert_recipients', 'alert_deliveries', 'radar_progress')
                        ORDER BY 1""")
                .param(APP_ROLE).query(String.class).list();

        assertThat(tableGrants).containsExactly(
                "alert_deliveries:INSERT", "alert_deliveries:SELECT",
                "alert_recipients:DELETE", "alert_recipients:INSERT", "alert_recipients:SELECT",
                "findings:INSERT", "findings:SELECT",
                "radar_progress:INSERT", "radar_progress:SELECT");
        assertThat(updatableColumns).containsExactly(
                "findings.acknowledged_at", "findings.acknowledged_by", "findings.acknowledged_seq",
                "findings.closed_as", "findings.closed_at", "findings.closed_deploy", "findings.closed_seq",
                "findings.exploited_as_of", "findings.exploited_source",
                "findings.not_affected_deploy", "findings.not_affected_seq",
                "radar_progress.deploy_seq", "radar_progress.updated_at");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "UPDATE findings SET id = id", "UPDATE findings SET tenant_id = tenant_id",
            "UPDATE findings SET service_id = service_id", "UPDATE findings SET environment = environment",
            "UPDATE findings SET package_key = package_key", "UPDATE findings SET ids = ids",
            "UPDATE findings SET opened_deploy = opened_deploy",
            "UPDATE findings SET opened_component = opened_component",
            "UPDATE findings SET opened_seq = opened_seq", "UPDATE findings SET opened_at = opened_at",
            "DELETE FROM findings", "TRUNCATE findings CASCADE",
            "UPDATE alert_recipients SET service_id = service_id", "TRUNCATE alert_recipients",
            "UPDATE alert_deliveries SET reason = reason", "DELETE FROM alert_deliveries", "TRUNCATE alert_deliveries",
            "UPDATE radar_progress SET tenant_id = tenant_id", "DELETE FROM radar_progress",
            "TRUNCATE radar_progress"})
    void theApplicationRoleLacksThePermission(String sql) {
        assertThatThrownBy(() -> jdbc.sql(sql).update())
                .rootCause().hasMessageContaining("permission denied");
    }

    @Test
    void theTenantListIsAStableDefinerFunctionWithAFixedSearchPath() {
        Map<String, Object> function = ownerJdbc().sql("""
                        SELECT prosecdef, provolatile, array_to_string(proconfig, ';') AS config,
                               pg_get_userbyid(proowner) AS owner
                        FROM pg_proc WHERE proname = 'witnyx_tenant_ids'""")
                .query().singleRow();

        assertThat(function)
                .containsEntry("prosecdef", true)
                .containsEntry("provolatile", "s")
                .containsEntry("config", "search_path=pg_catalog, public, pg_temp")
                .containsEntry("owner", "witnyx_definer");
    }

    /** No EXECUTE for PUBLIC: a role granted nothing cannot call the function; only the owner and the app can. */
    @Test
    void onlyTheOwnerAndTheApplicationRoleMayListTenants() {
        JdbcClient owner = ownerJdbc();
        String probe = "probe_" + UUID.randomUUID().toString().replace("-", "");
        owner.sql("CREATE ROLE " + probe + " NOLOGIN").update();
        try {
            assertThat(mayListTenants(owner, probe)).isFalse();
            assertThat(mayListTenants(owner, APP_ROLE)).isTrue();
        } finally {
            owner.sql("DROP ROLE " + probe).update();
        }
        List<String> grantees = owner.sql("""
                        SELECT coalesce(r.rolname, 'PUBLIC') FROM pg_proc p
                        CROSS JOIN LATERAL aclexplode(p.proacl) a
                        LEFT JOIN pg_roles r ON r.oid = a.grantee
                        WHERE p.proname = 'witnyx_tenant_ids' AND a.privilege_type = 'EXECUTE'""")
                .query(String.class).list();
        assertThat(grantees).containsExactlyInAnyOrder("witnyx_definer", APP_ROLE);
    }

    private static boolean mayListTenants(JdbcClient owner, String role) {
        return owner.sql("SELECT has_function_privilege(?, 'witnyx_tenant_ids()', 'EXECUTE')")
                .param(role).query(Boolean.class).single();
    }

    /** With no scope the application sees no tenant row, yet the function lists every tenant. */
    @Test
    void theApplicationRoleListsTenantsItCannotSee() {
        UUID first = directory.createTenant("Radar schema " + UUID.randomUUID()).id();
        UUID second = directory.createTenant("Radar schema " + UUID.randomUUID()).id();

        assertThat(jdbc.sql("SELECT tenant_id FROM witnyx_tenant_ids()").query(UUID.class).list())
                .contains(first, second);
        assertThat(jdbc.sql("SELECT count(*) FROM tenants").query(Long.class).single()).isZero();
    }

    @Test
    void theLookupIndexesExist() {
        List<String> definitions = ownerJdbc().sql("""
                        SELECT indexdef FROM pg_indexes
                        WHERE indexname IN ('alert_deliveries_finding', 'findings_open', 'ledger_inputs_entries')
                        ORDER BY indexname""")
                .query(String.class).list();

        assertThat(definitions).containsExactly(
                "CREATE INDEX alert_deliveries_finding ON public.alert_deliveries USING btree (tenant_id, finding_id)",
                "CREATE INDEX findings_open ON public.findings USING btree (tenant_id, service_id, environment)"
                        + " WHERE (closed_as IS NULL)",
                "CREATE INDEX ledger_inputs_entries ON public.ledger_inputs USING btree (system_seq)"
                        + " WHERE (kind = 'entry'::text)");
    }

    /** Every constraint has the name the migration gives it; none is left to PostgreSQL's default naming. */
    @Test
    void everyConstraintIsNamed() {
        List<String> constraints = ownerJdbc().sql("""
                        SELECT conrelid::regclass::text || ':' || conname FROM pg_constraint
                        WHERE conrelid IN ('findings'::regclass, 'alert_recipients'::regclass,
                                           'alert_deliveries'::regclass, 'radar_progress'::regclass)
                          AND contype <> 'n'
                        ORDER BY conrelid::regclass::text COLLATE "C", conname COLLATE "C"
                        """)
                .query(String.class).list();
        boolean identitiesUnique = ownerJdbc().sql("""
                        SELECT EXISTS (SELECT 1 FROM pg_constraint
                                       WHERE conrelid = 'identities'::regclass AND conname = 'identities_id_tenant'
                                         AND contype = 'u')""")
                .query(Boolean.class).single();

        assertThat(constraints).containsExactly(
                "alert_deliveries:alert_deliveries_alert_seq_range",
                "alert_deliveries:alert_deliveries_delivery_value",
                "alert_deliveries:alert_deliveries_one_per_message",
                "alert_deliveries:alert_deliveries_own_finding",
                "alert_deliveries:alert_deliveries_pkey",
                "alert_deliveries:alert_deliveries_reason_value",
                "alert_deliveries:alert_deliveries_recipient_shape",
                "alert_recipients:alert_recipients_one_per_service",
                "alert_recipients:alert_recipients_own_identity",
                "alert_recipients:alert_recipients_own_service",
                "findings:findings_acknowledged_by_shape",
                "findings:findings_acknowledged_complete",
                "findings:findings_acknowledged_seq_range",
                "findings:findings_closed_as_value",
                "findings:findings_closed_complete",
                "findings:findings_closed_seq_range",
                "findings:findings_environment_shape",
                "findings:findings_exploited_complete",
                "findings:findings_exploited_source_value",
                "findings:findings_id_tenant",
                "findings:findings_ids_count",
                "findings:findings_ids_format",
                "findings:findings_not_affected_complete",
                "findings:findings_not_affected_seq_range",
                "findings:findings_opened_component_range",
                "findings:findings_opened_seq_range",
                "findings:findings_own_closed_deploy",
                "findings:findings_own_not_affected_deploy",
                "findings:findings_own_opened_deploy",
                "findings:findings_own_service",
                "findings:findings_package_key_length",
                "findings:findings_pkey",
                "radar_progress:radar_progress_deploy_seq_range",
                "radar_progress:radar_progress_own_tenant",
                "radar_progress:radar_progress_pkey");
        assertThat(identitiesUnique).isTrue();
    }
}
