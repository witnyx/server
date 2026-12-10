package com.witnyx.cloud.web;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantScope;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Migration V9 (plan C5A, ruling 9 and amendments A10, A23 and A32): the table {@code identity_logins} under
 * row-level security, which the application may read and delete from but never write, and the fourth definer
 * function, {@code witnyx_login}, which only the application may call.
 */
class SignInSchemaTest extends DatabaseTest {

    private static final Instant AT = Instant.parse("2026-11-18T09:30:00Z");

    @Autowired
    LoginLinks links;

    @Autowired
    TenantDirectory directory;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    TenantScope scope;

    @Autowired
    JdbcClient jdbc;

    /** A tenant with one person linked to a new account; the person's id. */
    private record Linked(UUID tenant, UUID identity) {
    }

    private Linked linked() {
        UUID tenant = directory.createTenant("Sign-in schema " + UUID.randomUUID()).id();
        String email = "schema-" + UUID.randomUUID() + "@example.com";
        UUID identity = UUID.fromString(identities.create(tenant, "Schema Person", email).substring(5));
        assertThat(links.link("https://idp.example.com", "schema-" + UUID.randomUUID(), email, AT)).isPresent();
        return new Linked(tenant, identity);
    }

    @Test
    void theTableHasItsColumnsAndConstraints() {
        List<String> columns = ownerJdbc().sql("""
                        SELECT column_name || ' ' || data_type || ' ' || is_nullable FROM information_schema.columns
                        WHERE table_name = 'identity_logins' ORDER BY ordinal_position""")
                .query(String.class).list();
        List<String> constraints = ownerJdbc().sql("""
                        SELECT conname FROM pg_constraint
                        WHERE conrelid = 'identity_logins'::regclass AND contype <> 'n' ORDER BY 1""")
                .query(String.class).list();

        assertThat(columns).containsExactly("identity_id uuid NO", "tenant_id uuid NO", "issuer text NO",
                "subject text NO", "linked_at timestamp with time zone NO");
        assertThat(constraints).containsExactly("identity_logins_issuer_size", "identity_logins_one_per_account",
                "identity_logins_own_identity", "identity_logins_pkey", "identity_logins_subject_size");
    }

    @Test
    void rowLevelSecurityIsEnabledButNotForcedWithOnePolicy() {
        Map<String, Object> table = ownerJdbc().sql("""
                        SELECT relrowsecurity, relforcerowsecurity FROM pg_class
                        WHERE relname = 'identity_logins' AND relkind = 'r'""")
                .query().singleRow();
        List<String> policies = ownerJdbc().sql(
                        "SELECT policyname FROM pg_policies WHERE tablename = 'identity_logins'")
                .query(String.class).list();

        assertThat(table).containsEntry("relrowsecurity", true).containsEntry("relforcerowsecurity", false);
        assertThat(policies).containsExactly("identity_logins_current");
    }

    /** Amendment A23: the application reads and deletes; only the function adds a link. */
    @Test
    void theApplicationRoleHasExactlyTheGrantsItNeeds() {
        List<String> tableGrants = ownerJdbc().sql("""
                        SELECT privilege_type FROM information_schema.table_privileges
                        WHERE grantee = ? AND table_name = 'identity_logins' ORDER BY 1""")
                .param(APP_ROLE).query(String.class).list();
        List<String> columnGrants = ownerJdbc().sql("""
                        SELECT DISTINCT privilege_type FROM information_schema.column_privileges
                        WHERE grantee = ? AND table_name = 'identity_logins' ORDER BY 1""")
                .param(APP_ROLE).query(String.class).list();

        assertThat(tableGrants).containsExactly("DELETE", "SELECT");
        assertThat(columnGrants).containsExactly("SELECT");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "INSERT INTO identity_logins (identity_id, tenant_id, issuer, subject, linked_at)"
                    + " SELECT identity_id, tenant_id, issuer, subject || '-copy', linked_at FROM identity_logins",
            "UPDATE identity_logins SET subject = subject",
            "TRUNCATE identity_logins"})
    void theApplicationRoleCannotWriteALinkItself(String sql) {
        Linked linked = linked();

        assertThatThrownBy(() -> scope.run(linked.tenant(), () -> jdbc.sql(sql).update()))
                .rootCause().hasMessageContaining("permission denied");
    }

    @Test
    void eachTenantSeesAndDeletesOnlyItsOwnLinks() {
        Linked first = linked();
        Linked second = linked();

        for (Linked own : List.of(first, second)) {
            scope.run(own.tenant(), () -> assertThat(jdbc.sql("SELECT DISTINCT tenant_id FROM identity_logins")
                    .query(UUID.class).list()).containsExactly(own.tenant()));
        }
        assertThat(jdbc.sql("SELECT count(*) FROM identity_logins").query(Long.class).single()).isZero();
        assertThat(scope.call(first.tenant(), () -> jdbc.sql("DELETE FROM identity_logins WHERE identity_id = ?")
                .param(second.identity()).update())).isZero();
        assertThat(ownerJdbc().sql("SELECT count(*) FROM identity_logins WHERE identity_id = ?")
                .param(second.identity()).query(Long.class).single()).isOne();
    }

    @Test
    void theLinkFunctionIsAVolatileDefinerFunctionWithAFixedSearchPath() {
        Map<String, Object> function = ownerJdbc().sql("""
                        SELECT prosecdef, provolatile, array_to_string(proconfig, ';') AS config,
                               pg_get_userbyid(proowner) AS owner, l.lanname AS language
                        FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang
                        WHERE proname = 'witnyx_login'""")
                .query().singleRow();

        assertThat(function)
                .containsEntry("prosecdef", true)
                .containsEntry("provolatile", "v")
                .containsEntry("config", "search_path=pg_catalog, public, pg_temp")
                .containsEntry("owner", "witnyx_definer")
                .containsEntry("language", "plpgsql");
    }

    /** No EXECUTE for PUBLIC: only the owner and the application may call the function. */
    @Test
    void onlyTheOwnerAndTheApplicationRoleMayCallTheLinkFunction() {
        JdbcClient owner = ownerJdbc();
        String probe = "probe_" + UUID.randomUUID().toString().replace("-", "");
        owner.sql("CREATE ROLE " + probe + " NOLOGIN").update();
        try {
            assertThat(mayCall(owner, probe)).isFalse();
            assertThat(mayCall(owner, APP_ROLE)).isTrue();
        } finally {
            owner.sql("DROP ROLE " + probe).update();
        }
        List<String> grantees = owner.sql("""
                        SELECT coalesce(r.rolname, 'PUBLIC') FROM pg_proc p
                        CROSS JOIN LATERAL aclexplode(p.proacl) a
                        LEFT JOIN pg_roles r ON r.oid = a.grantee
                        WHERE p.proname = 'witnyx_login' AND a.privilege_type = 'EXECUTE'""")
                .query(String.class).list();
        assertThat(grantees).containsExactlyInAnyOrder("witnyx_definer", APP_ROLE);
    }

    /** With no scope the application sees no link, yet the function finds one. */
    @Test
    void theApplicationRoleFindsALinkItCannotSee() {
        UUID tenant = directory.createTenant("Sign-in schema " + UUID.randomUUID()).id();
        String email = "unseen-" + UUID.randomUUID() + "@example.com";
        UUID identity = UUID.fromString(identities.create(tenant, "Schema Person", email).substring(5));
        String subject = "unseen-" + UUID.randomUUID();
        links.link("https://idp.example.com", subject, email, AT);

        Map<String, Object> found = jdbc.sql("SELECT identity_id, tenant_id FROM witnyx_login(?, ?, NULL, ?)")
                .params("https://idp.example.com", subject, OffsetDateTime.ofInstant(AT, ZoneOffset.UTC))
                .query().singleRow();

        assertThat(found).containsEntry("identity_id", identity).containsEntry("tenant_id", tenant);
        assertThat(jdbc.sql("SELECT count(*) FROM identity_logins WHERE identity_id = ?").param(identity)
                .query(Long.class).single()).isZero();
    }

    private static boolean mayCall(JdbcClient owner, String role) {
        return owner.sql("SELECT has_function_privilege(?, ?, 'EXECUTE')")
                .params(role, "witnyx_login(text, text, text, timestamptz)").query(Boolean.class).single();
    }
}
