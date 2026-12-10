package com.witnyx.cloud.tenant;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.evidence.EvidenceLog;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Row-level security isolation between two tenants (spec section 11). The queries here have no WHERE clause on
 * the tenant: the policies alone decide what the application role sees and may add.
 */
class TenantIsolationTest extends DatabaseTest {

    private static final List<String> TABLES = List.of("identities", "services", "tenants");

    @Autowired
    TenantDirectory directory;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    TenantScope scope;

    @Autowired
    EvidenceLog log;

    @Autowired
    JdbcClient jdbc;

    /** A tenant with two services and one person. */
    private record Fixture(TenantInfo tenant, List<UUID> services, List<UUID> people) {
    }

    private Fixture tenantWithRows(String label) {
        TenantInfo tenant = directory.createTenant("Isolation " + label + " " + UUID.randomUUID());
        UUID api = directory.createService(tenant.id(), "api").id();
        UUID web = directory.createService(tenant.id(), "web").id();
        String actor = identities.create(tenant.id(), "Person " + label, "person@" + label + ".example");
        return new Fixture(tenant, List.of(api, web), List.of(UUID.fromString(actor.substring("user:".length()))));
    }

    private List<UUID> ids(String table) {
        return jdbc.sql("SELECT id FROM " + table).query(UUID.class).list();
    }

    private long count(JdbcClient client, String table) {
        return client.sql("SELECT count(*) FROM " + table).query(Long.class).single();
    }

    @Test
    void eachTenantSeesOnlyItsOwnRowsInEveryTable() {
        Fixture a = tenantWithRows("a");
        Fixture b = tenantWithRows("b");

        for (Fixture own : List.of(a, b)) {
            scope.run(own.tenant().id(), () -> {
                assertThat(ids("tenants")).containsExactly(own.tenant().id());
                assertThat(ids("services")).containsExactlyInAnyOrderElementsOf(own.services());
                assertThat(ids("identities")).containsExactlyInAnyOrderElementsOf(own.people());
            });
        }
    }

    @Test
    void namingAnotherTenantsRowsFindsAndErasesNothing() {
        Fixture a = tenantWithRows("a");
        Fixture b = tenantWithRows("b");

        scope.run(a.tenant().id(), () -> {
            assertThat(jdbc.sql("SELECT count(*) FROM services WHERE tenant_id = ?").param(b.tenant().id())
                    .query(Long.class).single()).isZero();
            assertThat(jdbc.sql("DELETE FROM identities WHERE id = ?").param(b.people().getFirst()).update())
                    .isZero();
        });

        assertThat(identities.resolve(b.tenant().id(), "user:" + b.people().getFirst())).isPresent();
    }

    @Test
    void withNoScopeNothingIsVisible() {
        tenantWithRows("a");

        for (String table : TABLES) {
            assertThat(count(ownerJdbc(), table)).as("rows the owner sees in " + table).isPositive();
            assertThat(count(jdbc, table)).as("rows the application sees in " + table).isZero();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"tenants", "services", "identities"})
    void aRowForAnotherTenantIsRefusedInsideTheScope(String table) {
        Fixture a = tenantWithRows("a");
        Fixture b = tenantWithRows("b");

        assertThatThrownBy(() -> scope.run(a.tenant().id(), () -> insertFor(table, b.tenant())))
                .rootCause()
                .hasMessageContaining("new row violates row-level security policy for table \"" + table + "\"");
    }

    @ParameterizedTest
    @ValueSource(strings = {"tenants", "services", "identities"})
    void aRowIsRefusedWithNoScope(String table) {
        Fixture a = tenantWithRows("a");

        assertThatThrownBy(() -> insertFor(table, a.tenant()))
                .rootCause()
                .hasMessageContaining("new row violates row-level security policy for table \"" + table + "\"");
    }

    /**
     * Adds a row of {@code table} for {@code tenant}. For {@code tenants} it is a second row with the tenant's ID and
     * chain, so row-level security must refuse it before the unique constraints would.
     */
    private int insertFor(String table, TenantInfo tenant) {
        return switch (table) {
            case "tenants" -> jdbc.sql("""
                            INSERT INTO tenants (id, name, evidence_chain_id, created_at)
                            VALUES (?, 'Intruder', ?, now())""")
                    .params(tenant.id(), tenant.evidenceChainId()).update();
            case "services" -> jdbc.sql("""
                            INSERT INTO services (id, tenant_id, name, created_at)
                            VALUES (gen_random_uuid(), ?, 'intruder', now())""")
                    .param(tenant.id()).update();
            case "identities" -> jdbc.sql("""
                            INSERT INTO identities (id, tenant_id, display_name, email, created_at)
                            VALUES (gen_random_uuid(), ?, 'Intruder', 'intruder@example.com', now())""")
                    .param(tenant.id()).update();
            default -> throw new IllegalArgumentException("unknown table");
        };
    }

    @Test
    void theApplicationRoleCannotBypassRowLevelSecurityAndOwnsNoTable() {
        Map<String, Object> role = ownerJdbc().sql("SELECT rolbypassrls, rolsuper FROM pg_roles WHERE rolname = ?")
                .param(APP_ROLE).query().singleRow();
        List<String> owned = ownerJdbc().sql("SELECT tablename FROM pg_tables WHERE tableowner = ?")
                .param(APP_ROLE).query(String.class).list();
        List<String> secured = ownerJdbc().sql("""
                        SELECT relname FROM pg_class
                        WHERE relname IN ('tenants', 'services', 'identities')
                          AND relrowsecurity AND NOT relforcerowsecurity
                        ORDER BY relname""")
                .query(String.class).list();

        assertThat(role).containsEntry("rolbypassrls", false).containsEntry("rolsuper", false);
        assertThat(owned).isEmpty();
        assertThat(secured).containsExactlyElementsOf(TABLES);
    }

    @Test
    void theApplicationRoleHasExactlyTheGrantsItNeeds() {
        List<String> grants = ownerJdbc().sql("""
                        SELECT table_name || ':' || privilege_type FROM information_schema.table_privileges
                        WHERE grantee = ? AND table_name IN ('tenants', 'services', 'identities') ORDER BY 1""")
                .param(APP_ROLE).query(String.class).list();

        assertThat(grants).containsExactly(
                "identities:DELETE", "identities:INSERT", "identities:SELECT",
                "services:INSERT", "services:SELECT",
                "tenants:INSERT", "tenants:SELECT");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "UPDATE tenants SET name = name", "DELETE FROM tenants", "TRUNCATE tenants CASCADE",
            "UPDATE services SET name = name", "DELETE FROM services",
            "UPDATE identities SET email = email", "TRUNCATE identities"})
    void theApplicationRoleLacksThePermission(String sql) {
        assertThatThrownBy(() -> jdbc.sql(sql).update())
                .rootCause().hasMessageContaining("permission denied");
    }

    /**
     * Ruling 7: the composite foreign key makes a tenant's chain its own. The owner bypasses row-level security,
     * so the foreign key alone refuses these rows: a chain made for another tenant ID, and the system chain.
     */
    @Test
    void aTenantRowCannotNameAChainThatIsNotItsOwn() {
        UUID other = UUID.randomUUID();
        long othersChain = scope.call(other, () -> log.createTenantChain(other));
        long systemChain = log.systemChainId();

        for (long chain : new long[]{othersChain, systemChain}) {
            assertThatThrownBy(() -> ownerJdbc().sql("""
                            INSERT INTO tenants (id, name, evidence_chain_id, created_at)
                            VALUES (?, 'Intruder', ?, now())""")
                    .params(UUID.randomUUID(), chain).update())
                    .rootCause().hasMessageContaining("violates foreign key constraint \"tenants_own_chain\"");
        }
    }
}
