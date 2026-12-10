package com.witnyx.cloud.summary;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantScope;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Migration V11 (plan C5B2, rulings 4 and 8, interface 2): {@code summary_recipients}, one row per person who gets
 * the monthly summary, and {@code summary_deliveries}, one append-only row per attempt to send it. Both are tenant
 * tables under row-level security in V4's style, with the application role's narrow grants. Rows for the constraint
 * and trigger tests are inserted as the owner, whom row-level security and grants do not bind, so only the
 * constraint or trigger under test can refuse them. As in {@code RadarSchemaTest}, a row is a map of SQL
 * expressions, and every value in them is made by the test.
 */
class SummarySchemaTest extends DatabaseTest {

    private static final List<String> TABLES = List.of("summary_deliveries", "summary_recipients");

    @Autowired
    TenantDirectory directory;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    TenantScope scope;

    @Autowired
    JdbcClient jdbc;

    /** A tenant with one person. */
    private record Fixture(UUID tenant, UUID identity) {

        String actor() {
            return "user:" + identity;
        }
    }

    private Fixture fixture() {
        UUID tenant = directory.createTenant("Summary schema " + UUID.randomUUID()).id();
        String actor = identities.create(tenant, "Summary Person", "person-" + UUID.randomUUID() + "@example.com");
        return new Fixture(tenant, UUID.fromString(actor.substring("user:".length())));
    }

    private static String text(Object value) {
        return "'" + value + "'";
    }

    /** The fixture's person as a recipient. */
    private static Map<String, String> recipient(Fixture fixture) {
        Map<String, String> row = new LinkedHashMap<>();
        row.put("tenant_id", text(fixture.tenant()));
        row.put("identity_id", text(fixture.identity()));
        row.put("created_at", "now()");
        return row;
    }

    /** One accepted attempt to send the fixture's person the summary of November 2026, in a new message. */
    private static Map<String, String> delivery(Fixture fixture) {
        Map<String, String> row = new LinkedHashMap<>();
        row.put("tenant_id", text(fixture.tenant()));
        row.put("month", "'2026-11-01'");
        row.put("recipient", text(fixture.actor()));
        row.put("message_id", text(UUID.randomUUID()));
        row.put("delivery", "'accepted'");
        row.put("attempted_at", "now()");
        return row;
    }

    private static Map<String, String> rowFor(String table, Fixture fixture) {
        return switch (table) {
            case "summary_recipients" -> recipient(fixture);
            case "summary_deliveries" -> delivery(fixture);
            default -> throw new IllegalArgumentException("unknown table");
        };
    }

    private static String insert(String table, Map<String, String> row) {
        return "INSERT INTO " + table + " (" + String.join(", ", row.keySet()) + ") VALUES ("
                + String.join(", ", row.values()) + ")";
    }

    @Test
    void theTablesHaveTheirColumns() {
        List<String> columns = ownerJdbc().sql("""
                        SELECT table_name || '.' || column_name || ' ' || data_type || ' ' || is_nullable
                        FROM information_schema.columns
                        WHERE table_name IN ('summary_recipients', 'summary_deliveries')
                        ORDER BY table_name, ordinal_position""")
                .query(String.class).list();
        String identity = ownerJdbc().sql("""
                        SELECT is_identity || ' ' || identity_generation FROM information_schema.columns
                        WHERE table_name = 'summary_deliveries' AND column_name = 'id'""")
                .query(String.class).single();

        assertThat(columns).containsExactly(
                "summary_deliveries.id bigint NO",
                "summary_deliveries.tenant_id uuid NO",
                "summary_deliveries.month date NO",
                "summary_deliveries.recipient text NO",
                "summary_deliveries.message_id uuid NO",
                "summary_deliveries.delivery text NO",
                "summary_deliveries.attempted_at timestamp with time zone NO",
                "summary_recipients.tenant_id uuid NO",
                "summary_recipients.identity_id uuid NO",
                "summary_recipients.created_at timestamp with time zone NO");
        assertThat(identity).isEqualTo("YES ALWAYS");
    }

    @Test
    void validRowsAreAcceptedInBothTables() {
        Fixture fixture = fixture();
        Map<String, String> refused = delivery(fixture);
        refused.put("delivery", "'refused'");
        Map<String, String> failed = delivery(fixture);
        failed.put("delivery", "'failed'");
        failed.put("month", "'2027-02-01'");

        assertThat(ownerJdbc().sql(insert("summary_recipients", recipient(fixture))).update()).isOne();
        for (Map<String, String> row : List.of(delivery(fixture), refused, failed)) {
            assertThat(ownerJdbc().sql(insert("summary_deliveries", row)).update()).isOne();
        }
    }

    /** Ruling 4: a person is a recipient at most once; the key is the tenant and the person. */
    @Test
    void aPersonIsARecipientOnce() {
        Fixture fixture = fixture();
        ownerJdbc().sql(insert("summary_recipients", recipient(fixture))).update();

        assertThatThrownBy(() -> ownerJdbc().sql(insert("summary_recipients", recipient(fixture))).update())
                .rootCause()
                .hasMessageContaining("violates unique constraint \"summary_recipients_one_per_person\"");
    }

    @Test
    void aRecipientIsAPersonOfItsOwnTenant() {
        Fixture own = fixture();
        Fixture other = fixture();
        Map<String, String> othersPerson = recipient(own);
        othersPerson.put("identity_id", text(other.identity()));
        Map<String, String> unknownPerson = recipient(own);
        unknownPerson.put("identity_id", text(UUID.randomUUID()));

        for (Map<String, String> row : List.of(othersPerson, unknownPerson)) {
            assertThatThrownBy(() -> ownerJdbc().sql(insert("summary_recipients", row)).update())
                    .rootCause()
                    .hasMessageContaining("violates foreign key constraint \"summary_recipients_own_identity\"");
        }
    }

    /**
     * Ruling 4 and spec section 6.4: erasing a person removes their recipient row. Adding it twice with
     * {@code ON CONFLICT DO NOTHING} adds nothing, as the application role.
     */
    @Test
    void erasingAPersonRemovesTheirRecipientRowAndKeepsTheirDeliveries() {
        Fixture fixture = fixture();
        scope.run(fixture.tenant(), () -> {
            jdbc.sql(insert("summary_recipients", recipient(fixture))).update();
            assertThat(jdbc.sql(insert("summary_recipients", recipient(fixture)) + " ON CONFLICT DO NOTHING")
                    .update()).isZero();
            jdbc.sql(insert("summary_deliveries", delivery(fixture))).update();
        });

        assertThat(identities.erase(fixture.tenant(), fixture.actor())).isTrue();

        assertThat(ownerJdbc().sql("SELECT count(*) FROM summary_recipients WHERE tenant_id = ?")
                .param(fixture.tenant()).query(Long.class).single()).isZero();
        assertThat(ownerJdbc().sql("SELECT recipient FROM summary_deliveries WHERE tenant_id = ?")
                .param(fixture.tenant()).query(String.class).list()).containsExactly(fixture.actor());
    }

    /** Each case sets one column of an accepted delivery; the message names the constraint. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '"', value = {
            "month     | '2026-11-02'                                    | summary_deliveries_month_first_day",
            "month     | '2026-11-30'                                    | summary_deliveries_month_first_day",
            "recipient | 'system'                                        | summary_deliveries_recipient_shape",
            "recipient | concat('user:', upper(gen_random_uuid()::text)) | summary_deliveries_recipient_shape",
            "recipient | concat('user:', gen_random_uuid(), chr(10))     | summary_deliveries_recipient_shape",
            "recipient | 'Dana <dana@example.com>'                       | summary_deliveries_recipient_shape",
            "delivery  | 'bounced'                                       | summary_deliveries_delivery_value",
            "delivery  | 'Accepted'                                      | summary_deliveries_delivery_value"})
    void aDeliveryOutsideTheLimitsIsRefused(String column, String value, String constraint) {
        Map<String, String> row = delivery(fixture());
        row.put(column, value);

        assertThatThrownBy(() -> ownerJdbc().sql(insert("summary_deliveries", row)).update())
                .rootCause().hasMessageContaining("violates check constraint \"" + constraint + "\"");
    }

    /** A message is one attempt to one person; the same month and person again is a new message. */
    @Test
    void aMessageIsRecordedOnce() {
        Fixture fixture = fixture();
        Map<String, String> first = delivery(fixture);
        Map<String, String> again = delivery(fixture);
        again.put("message_id", first.get("message_id"));
        ownerJdbc().sql(insert("summary_deliveries", first)).update();

        assertThatThrownBy(() -> ownerJdbc().sql(insert("summary_deliveries", again)).update())
                .rootCause()
                .hasMessageContaining("violates unique constraint \"summary_deliveries_one_per_message\"");
        assertThat(ownerJdbc().sql(insert("summary_deliveries", delivery(fixture))).update()).isOne();
    }

    @Test
    void aDeliveryNamesAKnownTenant() {
        Map<String, String> row = delivery(fixture());
        row.put("tenant_id", text(UUID.randomUUID()));

        assertThatThrownBy(() -> ownerJdbc().sql(insert("summary_deliveries", row)).update())
                .rootCause()
                .hasMessageContaining("violates foreign key constraint \"summary_deliveries_own_tenant\"");
    }

    /** Ruling 8: like {@code alert_deliveries}, no row ever changes or goes, not even for the owner. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "UPDATE summary_deliveries SET delivery = delivery | UPDATE on summary_deliveries refused",
            "DELETE FROM summary_deliveries                    | DELETE on summary_deliveries refused",
            "TRUNCATE summary_deliveries                       | TRUNCATE on summary_deliveries refused"})
    void theOwnerCannotChangeOrRemoveADelivery(String sql, String message) {
        ownerJdbc().sql(insert("summary_deliveries", delivery(fixture()))).update();

        assertThatThrownBy(() -> ownerJdbc().sql(sql).update())
                .rootCause().hasMessageContaining(message + ": evidence is append-only");
    }

    @Test
    void rowLevelSecurityIsEnabledButNotForced() {
        List<Map<String, Object>> tables = ownerJdbc().sql("""
                        SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class
                        WHERE relname IN ('summary_recipients', 'summary_deliveries') AND relkind = 'r'
                        ORDER BY relname""")
                .query().listOfRows();
        List<String> policies = ownerJdbc().sql("""
                        SELECT tablename || ':' || policyname FROM pg_policies
                        WHERE tablename IN ('summary_recipients', 'summary_deliveries')
                        ORDER BY 1""")
                .query(String.class).list();

        assertThat(tables).extracting(table -> table.get("relname")).containsExactlyElementsOf(TABLES);
        assertThat(tables).allSatisfy(table -> assertThat(table)
                .containsEntry("relrowsecurity", true).containsEntry("relforcerowsecurity", false));
        assertThat(policies).containsExactly(
                "summary_deliveries:summary_deliveries_current", "summary_recipients:summary_recipients_current");
    }

    /**
     * Spec section 11: two tenants each add a row to both tables as the application role. Inside each tenant's scope,
     * a query with no WHERE clause finds that tenant's rows only; with no scope it finds none.
     */
    @Test
    void eachTenantSeesOnlyItsOwnRowsInBothTables() {
        Fixture a = fixture();
        Fixture b = fixture();
        for (Fixture own : List.of(a, b)) {
            scope.run(own.tenant(), () -> {
                for (String table : TABLES) {
                    jdbc.sql(insert(table, rowFor(table, own))).update();
                }
            });
        }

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
    @ValueSource(strings = {"summary_recipients", "summary_deliveries"})
    void aRowForAnotherTenantIsRefusedInsideTheScope(String table) {
        Fixture a = fixture();
        Fixture b = fixture();

        assertThatThrownBy(() -> scope.run(a.tenant(), () -> jdbc.sql(insert(table, rowFor(table, b))).update()))
                .rootCause()
                .hasMessageContaining("new row violates row-level security policy for table \"" + table + "\"");
    }

    @ParameterizedTest
    @ValueSource(strings = {"summary_recipients", "summary_deliveries"})
    void aRowIsRefusedWithNoScope(String table) {
        Fixture a = fixture();

        assertThatThrownBy(() -> jdbc.sql(insert(table, rowFor(table, a))).update())
                .rootCause()
                .hasMessageContaining("new row violates row-level security policy for table \"" + table + "\"");
    }

    @Test
    void namingAnotherTenantsRecipientRemovesNothing() {
        Fixture a = fixture();
        Fixture b = fixture();
        scope.run(b.tenant(), () -> jdbc.sql(insert("summary_recipients", recipient(b))).update());

        assertThat(scope.call(a.tenant(), () -> jdbc.sql("DELETE FROM summary_recipients WHERE tenant_id = ?")
                .param(b.tenant()).update())).isZero();
        assertThat(ownerJdbc().sql("SELECT count(*) FROM summary_recipients WHERE tenant_id = ?")
                .param(b.tenant()).query(Long.class).single()).isOne();
    }

    @Test
    void theApplicationRoleHasExactlyTheGrantsItNeeds() {
        List<String> tableGrants = ownerJdbc().sql("""
                        SELECT table_name || ':' || privilege_type FROM information_schema.table_privileges
                        WHERE grantee = ? AND table_name IN ('summary_recipients', 'summary_deliveries')
                        ORDER BY 1""")
                .param(APP_ROLE).query(String.class).list();
        List<String> updatableColumns = ownerJdbc().sql("""
                        SELECT table_name || '.' || column_name FROM information_schema.column_privileges
                        WHERE grantee = ? AND privilege_type = 'UPDATE'
                          AND table_name IN ('summary_recipients', 'summary_deliveries')""")
                .param(APP_ROLE).query(String.class).list();

        assertThat(tableGrants).containsExactly(
                "summary_deliveries:INSERT", "summary_deliveries:SELECT",
                "summary_recipients:DELETE", "summary_recipients:INSERT", "summary_recipients:SELECT");
        assertThat(updatableColumns).isEmpty();
    }

    /** Inside its own scope, so only the missing grant (or the trigger, which runs later) can refuse. */
    @ParameterizedTest
    @ValueSource(strings = {
            "UPDATE summary_recipients SET created_at = created_at", "TRUNCATE summary_recipients",
            "UPDATE summary_deliveries SET delivery = delivery", "DELETE FROM summary_deliveries",
            "TRUNCATE summary_deliveries"})
    void theApplicationRoleLacksThePermission(String sql) {
        Fixture fixture = fixture();

        assertThatThrownBy(() -> scope.run(fixture.tenant(), () -> jdbc.sql(sql).update()))
                .rootCause().hasMessageContaining("permission denied");
    }

    /** Every constraint has the name the migration gives it; none is left to PostgreSQL's default naming. */
    @Test
    void everyConstraintIsNamed() {
        List<String> constraints = ownerJdbc().sql("""
                        SELECT conrelid::regclass::text || ':' || conname FROM pg_constraint
                        WHERE conrelid IN ('summary_recipients'::regclass, 'summary_deliveries'::regclass)
                          AND contype <> 'n'
                        ORDER BY conrelid::regclass::text COLLATE "C", conname COLLATE "C"
                        """)
                .query(String.class).list();

        assertThat(constraints).containsExactly(
                "summary_deliveries:summary_deliveries_delivery_value",
                "summary_deliveries:summary_deliveries_month_first_day",
                "summary_deliveries:summary_deliveries_one_per_message",
                "summary_deliveries:summary_deliveries_own_tenant",
                "summary_deliveries:summary_deliveries_pkey",
                "summary_deliveries:summary_deliveries_recipient_shape",
                "summary_recipients:summary_recipients_one_per_person",
                "summary_recipients:summary_recipients_own_identity");
    }
}
