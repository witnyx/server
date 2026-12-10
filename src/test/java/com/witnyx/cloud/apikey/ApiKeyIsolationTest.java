package com.witnyx.cloud.apikey;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Row-level security on {@code api_keys} (spec sections 8 and 11), and the one way past it: the definer function
 * {@code witnyx_api_key}, which finds a key by its hash before anyone knows the tenant. As in
 * {@code TenantIsolationTest}, the queries have no WHERE clause on the tenant.
 */
class ApiKeyIsolationTest extends DatabaseTest {

    private static final String LOOKUP =
            "SELECT key_id, prefix, tenant_id, service_id, revoked FROM witnyx_api_key(?)";

    @Autowired
    TenantDirectory directory;

    @Autowired
    ApiKeys keys;

    @Autowired
    TenantScope scope;

    @Autowired
    JdbcClient jdbc;

    /** A tenant with one service and two keys for it. */
    private record Fixture(TenantInfo tenant, UUID service, List<NewApiKey> keys) {

        List<UUID> keyIds() {
            return keys.stream().map(NewApiKey::id).toList();
        }
    }

    private Fixture tenantWithKeys(String label) {
        TenantInfo tenant = directory.createTenant("Key isolation " + label + " " + UUID.randomUUID());
        UUID service = directory.createService(tenant.id(), "api").id();
        return new Fixture(tenant, service,
                List.of(keys.create(tenant.id(), service), keys.create(tenant.id(), service)));
    }

    private List<UUID> visibleKeyIds() {
        return jdbc.sql("SELECT id FROM api_keys").query(UUID.class).list();
    }

    @Test
    void eachTenantSeesOnlyItsOwnKeys() {
        Fixture a = tenantWithKeys("a");
        Fixture b = tenantWithKeys("b");

        for (Fixture own : List.of(a, b)) {
            scope.run(own.tenant().id(),
                    () -> assertThat(visibleKeyIds()).containsExactlyInAnyOrderElementsOf(own.keyIds()));
        }
    }

    @Test
    void withNoScopeTheApplicationSeesNoKey() {
        tenantWithKeys("a");

        assertThat(ownerJdbc().sql("SELECT count(*) FROM api_keys").query(Long.class).single()).isPositive();
        assertThat(jdbc.sql("SELECT count(*) FROM api_keys").query(Long.class).single()).isZero();
    }

    @Test
    void namingAnotherTenantsKeyRevokesNothing() {
        Fixture a = tenantWithKeys("a");
        Fixture b = tenantWithKeys("b");

        scope.run(a.tenant().id(), () -> assertThat(jdbc.sql("UPDATE api_keys SET revoked_at = now() WHERE id = ?")
                .param(b.keyIds().getFirst()).update()).isZero());

        assertThat(keys.authenticate("Bearer " + b.keys().getFirst().key())).isPresent();
    }

    @Test
    void aKeyForAnotherTenantIsRefusedInsideTheScope() {
        Fixture a = tenantWithKeys("a");
        Fixture b = tenantWithKeys("b");

        assertThatThrownBy(() -> scope.run(a.tenant().id(), () -> insertKeyFor(jdbc, b)))
                .rootCause()
                .hasMessageContaining("new row violates row-level security policy for table \"api_keys\"");
    }

    @Test
    void aKeyIsRefusedWithNoScope() {
        Fixture a = tenantWithKeys("a");

        assertThatThrownBy(() -> insertKeyFor(jdbc, a))
                .rootCause()
                .hasMessageContaining("new row violates row-level security policy for table \"api_keys\"");
    }

    /** The owner bypasses row-level security, so the composite foreign key alone refuses another tenant's service. */
    @Test
    void aKeyCannotNameAServiceOfAnotherTenant() {
        Fixture a = tenantWithKeys("a");
        Fixture b = tenantWithKeys("b");

        assertThatThrownBy(() -> insertKeyFor(ownerJdbc(), new Fixture(a.tenant(), b.service(), List.of())))
                .rootCause().hasMessageContaining("violates foreign key constraint \"api_keys_own_service\"");
    }

    @ParameterizedTest
    @CsvSource({
            "wxk_short, 0000000000000000000000000000000000000000000000000000000000000000, api_keys_prefix_shape",
            "WXK_abcdefgh, 0000000000000000000000000000000000000000000000000000000000000000, api_keys_prefix_shape",
            "rlk_abcdefgh, 0000000000000000000000000000000000000000000000000000000000000000, api_keys_prefix_shape",
            "wxk_abcdefgh, 0000000000000000000000000000000000000000000000000000000000000000a, api_keys_key_sha256_shape",
            "wxk_abcdefgh, ABCDEF0000000000000000000000000000000000000000000000000000000000, api_keys_key_sha256_shape",
            "wxk_abcdefgh, 000000000000000000000000000000000000000000000000000000000000000, api_keys_key_sha256_shape"})
    void theTableRefusesAMalformedPrefixOrHash(String prefix, String hash, String constraint) {
        Fixture a = tenantWithKeys("a");

        assertThatThrownBy(() -> scope.run(a.tenant().id(), () -> jdbc.sql("""
                        INSERT INTO api_keys (id, tenant_id, service_id, prefix, key_sha256, created_at)
                        VALUES (gen_random_uuid(), ?, ?, ?, ?, now())""")
                .params(a.tenant().id(), a.service(), prefix, hash).update()))
                .rootCause().hasMessageContaining("violates check constraint \"" + constraint + "\"");
    }

    /** Adds a key row for the fixture's tenant and service, with a random prefix and hash. */
    private static int insertKeyFor(JdbcClient client, Fixture fixture) {
        String random = UUID.randomUUID().toString().replace("-", "");
        return client.sql("""
                        INSERT INTO api_keys (id, tenant_id, service_id, prefix, key_sha256, created_at)
                        VALUES (gen_random_uuid(), ?, ?, ?, ?, now())""")
                .params(fixture.tenant().id(), fixture.service(), "wxk_" + random.substring(0, 8), random + random)
                .update();
    }

    @Test
    void theLookupFunctionNeedsNoScopeAndReturnsOnlyTheMatchingKey() {
        Fixture a = tenantWithKeys("a");
        tenantWithKeys("b");
        NewApiKey key = a.keys().getFirst();

        List<Map<String, Object>> rows = jdbc.sql(LOOKUP).param(ApiKeys.sha256(key.key())).query().listOfRows();

        assertThat(rows).containsExactly(Map.of(
                "key_id", key.id(), "prefix", key.prefix(), "tenant_id", a.tenant().id(),
                "service_id", a.service(), "revoked", false));
        assertThat(jdbc.sql(LOOKUP).param(ApiKeys.sha256("wxk_never-issued")).query().listOfRows()).isEmpty();
    }

    @Test
    void theLookupFunctionReportsARevokedKey() {
        Fixture a = tenantWithKeys("a");
        NewApiKey key = a.keys().getFirst();

        keys.revoke(a.tenant().id(), key.prefix());

        assertThat(jdbc.sql(LOOKUP).param(ApiKeys.sha256(key.key())).query().singleRow())
                .containsEntry("key_id", key.id())
                .containsEntry("revoked", true);
    }

    @Test
    void theLookupFunctionIsAStableDefinerFunctionWithAFixedSearchPath() {
        Map<String, Object> function = ownerJdbc().sql("""
                        SELECT prosecdef, provolatile, array_to_string(proconfig, ';') AS config,
                               pg_get_userbyid(proowner) AS owner
                        FROM pg_proc WHERE proname = 'witnyx_api_key'""")
                .query().singleRow();

        assertThat(function)
                .containsEntry("prosecdef", true)
                .containsEntry("provolatile", "s")
                .containsEntry("config", "search_path=pg_catalog, public, pg_temp")
                .containsEntry("owner", "witnyx_definer");
    }

    /** No EXECUTE for PUBLIC: a role granted nothing cannot call the function; only the owner and the app can. */
    @Test
    void onlyTheOwnerAndTheApplicationRoleMayExecuteTheLookupFunction() {
        JdbcClient owner = ownerJdbc();
        String probe = "probe_" + UUID.randomUUID().toString().replace("-", "");
        owner.sql("CREATE ROLE " + probe + " NOLOGIN").update();
        try {
            assertThat(mayExecute(owner, probe)).isFalse();
            assertThat(mayExecute(owner, APP_ROLE)).isTrue();
        } finally {
            owner.sql("DROP ROLE " + probe).update();
        }
        List<String> grantees = owner.sql("""
                        SELECT coalesce(r.rolname, 'PUBLIC') FROM pg_proc p
                        CROSS JOIN LATERAL aclexplode(p.proacl) a
                        LEFT JOIN pg_roles r ON r.oid = a.grantee
                        WHERE p.proname = 'witnyx_api_key' AND a.privilege_type = 'EXECUTE'""")
                .query(String.class).list();
        assertThat(grantees).containsExactlyInAnyOrder("witnyx_definer", APP_ROLE);
    }

    private static boolean mayExecute(JdbcClient owner, String role) {
        return owner.sql("SELECT has_function_privilege(?, 'witnyx_api_key(text)', 'EXECUTE')")
                .param(role).query(Boolean.class).single();
    }

    @Test
    void rowLevelSecurityIsEnabledButNotForced() {
        Map<String, Object> table = ownerJdbc().sql("""
                        SELECT relrowsecurity, relforcerowsecurity FROM pg_class
                        WHERE relname = 'api_keys' AND relkind = 'r'""")
                .query().singleRow();
        List<String> policies = ownerJdbc().sql("SELECT policyname FROM pg_policies WHERE tablename = 'api_keys'")
                .query(String.class).list();

        assertThat(table).containsEntry("relrowsecurity", true).containsEntry("relforcerowsecurity", false);
        assertThat(policies).containsExactly("api_keys_current");
    }

    @Test
    void theApplicationRoleHasExactlyTheGrantsItNeeds() {
        List<String> tableGrants = ownerJdbc().sql("""
                        SELECT privilege_type FROM information_schema.table_privileges
                        WHERE grantee = ? AND table_name = 'api_keys' ORDER BY 1""")
                .param(APP_ROLE).query(String.class).list();
        List<String> updatableColumns = ownerJdbc().sql("""
                        SELECT column_name FROM information_schema.column_privileges
                        WHERE grantee = ? AND table_name = 'api_keys' AND privilege_type = 'UPDATE'""")
                .param(APP_ROLE).query(String.class).list();

        assertThat(tableGrants).containsExactly("INSERT", "SELECT");
        assertThat(updatableColumns).containsExactly("revoked_at");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "UPDATE api_keys SET key_sha256 = key_sha256", "UPDATE api_keys SET prefix = prefix",
            "UPDATE api_keys SET tenant_id = tenant_id", "UPDATE api_keys SET service_id = service_id",
            "UPDATE api_keys SET created_at = created_at", "DELETE FROM api_keys", "TRUNCATE api_keys"})
    void theApplicationRoleLacksThePermission(String sql) {
        assertThatThrownBy(() -> jdbc.sql(sql).update())
                .rootCause().hasMessageContaining("permission denied");
    }
}
