package com.witnyx.cloud.web;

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
 * Migration V12 (plan M7, ruling M7-2): {@code document_acceptances}, one append-only row per document and version a
 * person accepted, under row-level security in V4's style, which the application role may only read. Rows for the
 * constraint and trigger tests are inserted as the owner, whom row-level security and grants do not bind, so only the
 * constraint or trigger under test can refuse them. As in {@code SummarySchemaTest}, a row is a map of SQL
 * expressions, and every value in them is made by the test.
 */
class DocumentAcceptancesSchemaTest extends DatabaseTest {

    @Autowired
    TenantDirectory directory;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    TenantScope scope;

    @Autowired
    JdbcClient jdbc;

    /** A tenant with one person. */
    private record Fixture(UUID tenant, String actor) {
    }

    private Fixture fixture() {
        UUID tenant = directory.createTenant("Acceptances schema " + UUID.randomUUID()).id();
        String actor = identities.create(tenant, "Accepting Person", "person-" + UUID.randomUUID() + "@example.com");
        return new Fixture(tenant, actor);
    }

    private static String text(Object value) {
        return "'" + value + "'";
    }

    /** The fixture's person accepting the beta terms, version 2026-12-01, now. */
    private static Map<String, String> acceptance(Fixture fixture) {
        Map<String, String> row = new LinkedHashMap<>();
        row.put("tenant_id", text(fixture.tenant()));
        row.put("accepted_by", text(fixture.actor()));
        row.put("document", "'beta-terms'");
        row.put("version", "'2026-12-01'");
        row.put("accepted_at", "now()");
        return row;
    }

    private static String insert(Map<String, String> row) {
        return "INSERT INTO document_acceptances (" + String.join(", ", row.keySet()) + ") VALUES ("
                + String.join(", ", row.values()) + ")";
    }

    @Test
    void theTableHasItsColumns() {
        List<String> columns = ownerJdbc().sql("""
                        SELECT column_name || ' ' || data_type || ' ' || is_nullable
                        FROM information_schema.columns WHERE table_name = 'document_acceptances'
                        ORDER BY ordinal_position""")
                .query(String.class).list();

        assertThat(columns).containsExactly(
                "id bigint NO", "tenant_id uuid NO", "accepted_by text NO", "document text NO", "version text NO",
                "accepted_at timestamp with time zone NO");
    }

    @Test
    void validRowsAreAcceptedForBothDocumentsAndAnyVersionShape() {
        Fixture fixture = fixture();
        Map<String, String> agreement = acceptance(fixture);
        agreement.put("document", "'processing-agreement'");
        Map<String, String> longest = acceptance(fixture);
        longest.put("version", text("v" + "a.1_-".repeat(7) + "bbbb"));
        Map<String, String> shortest = acceptance(fixture);
        shortest.put("version", "'1'");

        for (Map<String, String> row : List.of(acceptance(fixture), agreement, longest, shortest)) {
            assertThat(ownerJdbc().sql(insert(row)).update()).isOne();
        }
    }

    /** Each case sets one column of an accepted row; the message names the constraint. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '"', value = {
            "document    | 'privacy'                                          | document_acceptances_document_value",
            "document    | 'Beta-Terms'                                       | document_acceptances_document_value",
            "version     | ''                                                 | document_acceptances_version_shape",
            "version     | '-2026'                                            | document_acceptances_version_shape",
            "version     | '.2026'                                            | document_acceptances_version_shape",
            "version     | '2026 12'                                          | document_acceptances_version_shape",
            "version     | repeat('a', 41)                                    | document_acceptances_version_shape",
            "version     | concat('2026', chr(10))                            | document_acceptances_version_shape",
            "accepted_by | 'system'                                           | document_acceptances_accepted_by_shape",
            "accepted_by | 'Dana <dana@example.com>'                          | document_acceptances_accepted_by_shape",
            "accepted_by | concat('user:', upper(gen_random_uuid()::text))    | document_acceptances_accepted_by_shape",
            "accepted_by | concat('user:', gen_random_uuid(), chr(10))        | document_acceptances_accepted_by_shape"})
    void aRowOutsideTheLimitsIsRefused(String column, String value, String constraint) {
        Map<String, String> row = acceptance(fixture());
        row.put(column, value);

        assertThatThrownBy(() -> ownerJdbc().sql(insert(row)).update())
                .rootCause().hasMessageContaining("violates check constraint \"" + constraint + "\"");
    }

    /** One row per person, document and version; another version, document or person is a new row. */
    @Test
    void aPersonAcceptsADocumentVersionOnce() {
        Fixture fixture = fixture();
        ownerJdbc().sql(insert(acceptance(fixture))).update();

        assertThatThrownBy(() -> ownerJdbc().sql(insert(acceptance(fixture))).update())
                .rootCause().hasMessageContaining("violates unique constraint \"document_acceptances_once\"");
        Map<String, String> newVersion = acceptance(fixture);
        newVersion.put("version", "'2027-01-01'");
        Map<String, String> otherDocument = acceptance(fixture);
        otherDocument.put("document", "'processing-agreement'");
        assertThat(ownerJdbc().sql(insert(newVersion)).update()).isOne();
        assertThat(ownerJdbc().sql(insert(otherDocument)).update()).isOne();
    }

    @Test
    void aRowNamesAKnownTenant() {
        Map<String, String> row = acceptance(fixture());
        row.put("tenant_id", text(UUID.randomUUID()));

        assertThatThrownBy(() -> ownerJdbc().sql(insert(row)).update())
                .rootCause()
                .hasMessageContaining("violates foreign key constraint \"document_acceptances_own_tenant\"");
    }

    /** Ruling M7-2: no row ever changes or goes, not even for the owner. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "UPDATE document_acceptances SET version = version | UPDATE on document_acceptances refused",
            "DELETE FROM document_acceptances                  | DELETE on document_acceptances refused",
            "TRUNCATE document_acceptances                     | TRUNCATE on document_acceptances refused"})
    void theOwnerCannotChangeOrRemoveARow(String sql, String message) {
        ownerJdbc().sql(insert(acceptance(fixture()))).update();

        assertThatThrownBy(() -> ownerJdbc().sql(sql).update())
                .rootCause().hasMessageContaining(message + ": evidence is append-only");
    }

    @Test
    void rowLevelSecurityIsEnabledButNotForced() {
        Map<String, Object> table = ownerJdbc().sql("""
                        SELECT relrowsecurity, relforcerowsecurity FROM pg_class
                        WHERE relname = 'document_acceptances' AND relkind = 'r'""")
                .query().singleRow();
        List<String> policies = ownerJdbc().sql("""
                        SELECT policyname FROM pg_policies WHERE tablename = 'document_acceptances'""")
                .query(String.class).list();

        assertThat(table).containsEntry("relrowsecurity", true).containsEntry("relforcerowsecurity", false);
        assertThat(policies).containsExactly("document_acceptances_current");
    }

    /** Two tenants each have a row; inside each tenant's scope a query with no WHERE clause finds its own only. */
    @Test
    void eachTenantSeesOnlyItsOwnRows() {
        Fixture a = fixture();
        Fixture b = fixture();
        ownerJdbc().sql(insert(acceptance(a))).update();
        ownerJdbc().sql(insert(acceptance(b))).update();

        for (Fixture own : List.of(a, b)) {
            scope.run(own.tenant(), () -> assertThat(
                    jdbc.sql("SELECT DISTINCT tenant_id FROM document_acceptances").query(UUID.class).list())
                    .containsExactly(own.tenant()));
        }
        assertThat(jdbc.sql("SELECT count(*) FROM document_acceptances").query(Long.class).single()).isZero();
    }

    @Test
    void theApplicationRoleHasExactlyTheSelectGrant() {
        List<String> tableGrants = ownerJdbc().sql("""
                        SELECT privilege_type FROM information_schema.table_privileges
                        WHERE grantee = ? AND table_name = 'document_acceptances' ORDER BY 1""")
                .param(APP_ROLE).query(String.class).list();
        List<String> columnGrants = ownerJdbc().sql("""
                        SELECT privilege_type || ' ' || column_name FROM information_schema.column_privileges
                        WHERE grantee = ? AND table_name = 'document_acceptances' AND privilege_type <> 'SELECT'""")
                .param(APP_ROLE).query(String.class).list();

        assertThat(tableGrants).containsExactly("SELECT");
        assertThat(columnGrants).isEmpty();
    }

    /** Inside its own scope, so only the missing grant (or the trigger, which runs later) can refuse them. */
    @ParameterizedTest
    @ValueSource(strings = {
            "UPDATE document_acceptances SET version = version", "DELETE FROM document_acceptances",
            "TRUNCATE document_acceptances"})
    void theApplicationRoleCannotChangeOrRemoveARow(String sql) {
        Fixture fixture = fixture();
        ownerJdbc().sql(insert(acceptance(fixture))).update();

        assertThatThrownBy(() -> scope.run(fixture.tenant(), () -> jdbc.sql(sql).update()))
                .rootCause().hasMessageContaining("permission denied");
    }

    @Test
    void theApplicationRoleCannotAddARow() {
        Fixture fixture = fixture();

        assertThatThrownBy(() -> scope.run(fixture.tenant(), () -> jdbc.sql(insert(acceptance(fixture))).update()))
                .rootCause().hasMessageContaining("permission denied for table document_acceptances");
    }

    /** Every constraint has the name the migration gives it; none is left to PostgreSQL's default naming. */
    @Test
    void everyConstraintIsNamed() {
        List<String> constraints = ownerJdbc().sql("""
                        SELECT conname FROM pg_constraint
                        WHERE conrelid = 'document_acceptances'::regclass AND contype <> 'n'
                        ORDER BY conname COLLATE "C" """)
                .query(String.class).list();

        assertThat(constraints).containsExactly(
                "document_acceptances_accepted_by_shape", "document_acceptances_document_value",
                "document_acceptances_once", "document_acceptances_own_tenant", "document_acceptances_pkey",
                "document_acceptances_version_shape");
    }
}
