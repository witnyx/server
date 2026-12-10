package com.witnyx.cloud.tenant;

import com.witnyx.cloud.DatabaseTest;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.output.MigrateResult;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The role that owns the nine {@code SECURITY DEFINER} functions (plan C5B1, ruling 13 and amendment A25; the fifth
 * is plan M7's, and the last four plan M9b's, ruling M9b-2). It cannot
 * log in, bypasses row-level security so the functions still read across tenants, has no member and belongs to no
 * role, owns those nine functions and nothing else, and holds only the table rights their bodies need. Migration V10
 * makes it. The test database starts without it, so the migration's {@code CREATE} branch, which is the path of a
 * server upgraded in place, is the one that runs here.
 */
class DefinerRoleTest extends DatabaseTest {

    private static final String DEFINER = "witnyx_definer";
    private static final String ATTRIBUTES = """
            SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls,
                   rolpassword IS NULL AS no_password
            FROM pg_authid WHERE rolname = ?""";
    private static final Map<String, Object> EXPECTED_ATTRIBUTES = Map.of(
            "rolcanlogin", false, "rolsuper", false, "rolcreatedb", false, "rolcreaterole", false,
            "rolreplication", false, "rolbypassrls", true, "no_password", true);

    @Test
    void theTestDatabaseStartsWithoutTheRoleSoTheMigrationMakesIt() throws IOException {
        String init = Files.readString(Path.of("src/test/resources/db/test-init.sql"), StandardCharsets.UTF_8)
                .lines().filter(line -> !line.strip().startsWith("--")).collect(Collectors.joining("\n"));

        assertThat(init).doesNotContain(DEFINER);
        assertThat(ownerJdbc().sql("SELECT count(*) FROM pg_roles WHERE rolname = ?").param(DEFINER)
                .query(Long.class).single()).isOne();
    }

    @Test
    void theRoleCannotLogInAndOnlyBypassesRowLevelSecurity() {
        assertThat(ownerJdbc().sql(ATTRIBUTES).param(DEFINER).query().singleRow())
                .containsExactlyInAnyOrderEntriesOf(EXPECTED_ATTRIBUTES);
    }

    @Test
    void theRoleHasNoMemberAndBelongsToNoRole() {
        assertThat(ownerJdbc().sql("""
                        SELECT count(*) FROM pg_auth_members
                        WHERE roleid = ?::regrole OR member = ?::regrole""")
                .params(DEFINER, DEFINER).query(Long.class).single()).isZero();
    }

    /** On a connection of its own, so a pooled connection never changes role, even if this test failed. */
    @Test
    void theApplicationRoleCannotBecomeTheDefiner() {
        JdbcClient app = JdbcClient.create(new DriverManagerDataSource(POSTGRES.getJdbcUrl(), APP_ROLE, APP_PASSWORD));

        assertThat(app.sql("SELECT pg_has_role(current_user, ?, 'MEMBER') OR pg_has_role(current_user, ?, 'SET')")
                .params(DEFINER, DEFINER).query(Boolean.class).single()).isFalse();
        assertThatThrownBy(() -> app.sql("SET ROLE " + DEFINER).update())
                .rootCause().hasMessageContaining("permission denied to set role");
    }

    /**
     * Ownership is read from {@code pg_shdepend}, which covers every database of the server and every kind of object,
     * and every {@code SECURITY DEFINER} function of the schema is one of the nine. The databases the demo's tests
     * make in this server ({@link DatabaseTest#ownDatabase}, plan M9c) are left out: the same migrations made the same
     * nine functions there.
     */
    @Test
    void theRoleOwnsTheNineDefinerFunctionsAndNothingElse() {
        List<String> owned = ownerJdbc().sql("""
                        SELECT CASE WHEN d.dbid = (SELECT oid FROM pg_database WHERE datname = current_database())
                                    THEN pg_describe_object(d.classid, d.objid, d.objsubid)
                                    ELSE 'an object in another database' END
                        FROM pg_shdepend d
                        WHERE d.refclassid = 'pg_authid'::regclass AND d.refobjid = ?::regrole AND d.deptype = 'o'
                          AND d.dbid NOT IN (SELECT oid FROM pg_database WHERE datname = ANY (?))""")
                .params(DEFINER, ownDatabases().toArray(String[]::new)).query(String.class).list();
        List<String> definerFunctions = ownerJdbc().sql("""
                        SELECT proname || ' ' || pg_get_userbyid(proowner) FROM pg_proc
                        WHERE pronamespace = 'public'::regnamespace AND prosecdef""")
                .query(String.class).list();

        assertThat(owned).containsExactlyInAnyOrder(
                "function witnyx_api_key(text)",
                "function witnyx_production_purls(text[])",
                "function witnyx_tenant_ids()",
                "function witnyx_login(text,text,text,timestamp with time zone)",
                "function witnyx_sign_up(text,text,text,text,text,text,text,timestamp with time zone,integer,integer)",
                "function witnyx_anchor_heads(boolean)",
                "function witnyx_anchor_add(timestamp with time zone,text,text,boolean,timestamp with time zone,text,"
                        + "text,bigint[],bigint[],text[])",
                "function witnyx_anchor_tree(bigint)",
                "function witnyx_chain_tenants()");
        assertThat(definerFunctions).containsExactlyInAnyOrder(
                "witnyx_api_key " + DEFINER, "witnyx_production_purls " + DEFINER,
                "witnyx_tenant_ids " + DEFINER, "witnyx_login " + DEFINER, "witnyx_sign_up " + DEFINER,
                "witnyx_anchor_heads " + DEFINER, "witnyx_anchor_add " + DEFINER, "witnyx_anchor_tree " + DEFINER,
                "witnyx_chain_tenants " + DEFINER);
    }

    /**
     * What each function's body reads or writes: {@code witnyx_api_key} reads {@code api_keys};
     * {@code witnyx_production_purls} reads {@code deploys} and {@code deploy_components};
     * {@code witnyx_tenant_ids} reads {@code tenants}; {@code witnyx_login} reads {@code identity_logins}
     * and {@code identities} and adds a row to {@code identity_logins}; {@code witnyx_sign_up} also reads and adds
     * {@code evidence_chains} and {@code document_acceptances} and adds {@code tenants} and {@code identities}. No column grant, no sequence, no view.
     * Plan M9b's four (ruling M9b-2): {@code witnyx_anchor_heads} reads {@code evidence_chains},
     * {@code evidence_entries}, {@code anchors} and {@code anchor_leaves}; {@code witnyx_anchor_add} reads
     * {@code evidence_entries} and {@code evidence_chains} and adds {@code anchors} (reading back its id) and
     * {@code anchor_leaves};
     * {@code witnyx_anchor_tree} reads {@code anchor_leaves} and {@code evidence_entries}; {@code witnyx_chain_tenants}
     * reads {@code evidence_chains}.
     */
    @Test
    void theRoleHoldsOnlyTheTableRightsTheFunctionsNeed() {
        List<String> rights = ownerJdbc().sql("""
                        SELECT c.relname || ':' || a.privilege_type FROM pg_class c
                        CROSS JOIN LATERAL aclexplode(c.relacl) a
                        WHERE a.grantee = ?::regrole""")
                .param(DEFINER).query(String.class).list();
        long columnRights = ownerJdbc().sql("""
                        SELECT count(*) FROM pg_attribute t CROSS JOIN LATERAL aclexplode(t.attacl) a
                        WHERE a.grantee = ?::regrole""")
                .param(DEFINER).query(Long.class).single();

        assertThat(rights).containsExactlyInAnyOrder(
                "api_keys:SELECT", "deploys:SELECT", "deploy_components:SELECT", "tenants:SELECT",
                "identity_logins:SELECT", "identity_logins:INSERT", "identities:SELECT",
                "evidence_chains:SELECT", "evidence_chains:INSERT", "tenants:INSERT", "identities:INSERT",
                "document_acceptances:SELECT", "document_acceptances:INSERT",
                "evidence_entries:SELECT", "anchors:SELECT", "anchors:INSERT", "anchor_leaves:SELECT",
                "anchor_leaves:INSERT");
        assertThat(columnRights).isZero();
    }

    /** The functions' fixed search path names {@code public}; the role may look there and may create nothing. */
    @Test
    void theRoleMayUseThePublicSchemaAndCreateNothing() {
        Map<String, Object> rights = ownerJdbc().sql("""
                        SELECT has_schema_privilege(?, 'public', 'USAGE') AS usage,
                               has_schema_privilege(?, 'public', 'CREATE') AS create_in_schema,
                               has_database_privilege(?, current_database(), 'CREATE') AS create_in_database,
                               has_database_privilege(?, current_database(), 'TEMPORARY') AS temporary""")
                .params(DEFINER, DEFINER, DEFINER, DEFINER).query().singleRow();
        List<String> granted = ownerJdbc().sql("""
                        SELECT a.privilege_type FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a
                        WHERE n.nspname = 'public' AND a.grantee = ?::regrole""")
                .param(DEFINER).query(String.class).list();

        assertThat(rights).containsExactlyInAnyOrderEntriesOf(Map.of(
                "usage", true, "create_in_schema", false, "create_in_database", false, "temporary", false));
        assertThat(granted).containsExactly("USAGE");
    }

    /**
     * A fresh server's path: {@code deploy/db-init} made the role before Flyway ran, so V10 finds it. Here the role
     * exists with every attribute wrong, and V10, run into a second database of the same server, keeps the role and
     * sets its attributes again. The {@code finally} block puts them right even if the migration fails.
     */
    @Test
    void theMigrationKeepsARoleThatExistsAndSetsItsAttributesAgain() {
        JdbcClient owner = ownerJdbc();
        String database = "definer_" + UUID.randomUUID().toString().replace("-", "");
        owner.sql("CREATE DATABASE " + database).update();
        try {
            owner.sql("ALTER ROLE " + DEFINER + " LOGIN SUPERUSER CREATEDB CREATEROLE REPLICATION NOBYPASSRLS")
                    .update();

            MigrateResult result = Flyway.configure()
                    .dataSource("jdbc:postgresql://" + POSTGRES.getHost() + ":" + POSTGRES.getMappedPort(5432) + "/"
                            + database, POSTGRES.getUsername(), POSTGRES.getPassword())
                    .locations("classpath:db/migration")
                    .placeholders(Map.of("app_role", APP_ROLE))
                    .load()
                    .migrate();

            assertThat(result.success).isTrue();
            assertThat(owner.sql(ATTRIBUTES).param(DEFINER).query().singleRow())
                    .containsExactlyInAnyOrderEntriesOf(EXPECTED_ATTRIBUTES);
        } finally {
            owner.sql("ALTER ROLE " + DEFINER + " NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS")
                    .update();
            owner.sql("DROP DATABASE " + database + " WITH (FORCE)").update();
        }
    }
}
