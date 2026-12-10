package com.witnyx.cloud.evidence;

import com.witnyx.cloud.DatabaseTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The evidence tables refuse change (spec section 7, "Tamper attempt in the database"): the owner is stopped by
 * triggers, the application role by missing grants. The entry trigger is statement-level, so a statement is
 * refused even when no row matches it.
 */
class EvidenceSchemaTest extends DatabaseTest {

    @Autowired
    JdbcClient jdbc;

    @Test
    void theMigrationCreatesExactlyOneSystemChain() {
        List<Object> tenants = ownerJdbc().sql("SELECT tenant_id FROM evidence_chains WHERE kind = 'system'")
                .query((rs, n) -> rs.getObject("tenant_id")).list();
        assertThat(tenants).hasSize(1).containsOnlyNulls();
    }

    @Test
    void aSecondSystemChainIsRefused() {
        assertThatThrownBy(() -> ownerJdbc()
                .sql("INSERT INTO evidence_chains (kind, created_at) VALUES ('system', now())").update())
                .rootCause().hasMessageContaining("evidence_chains_one_system");
    }

    @Test
    void aTenantChainNeedsATenantAndTheSystemChainHasNone() {
        assertThatThrownBy(() -> ownerJdbc()
                .sql("INSERT INTO evidence_chains (kind, created_at) VALUES ('tenant', now())").update())
                .rootCause().hasMessageContaining("evidence_chains_tenant_matches_kind");
        assertThatThrownBy(() -> ownerJdbc()
                .sql("INSERT INTO evidence_chains (kind, tenant_id, created_at) VALUES ('system', gen_random_uuid(), now())")
                .update())
                .rootCause().hasMessageContaining("evidence_chains_tenant_matches_kind");
    }

    @Test
    void chainRowsAreChecked() {
        assertThatThrownBy(() -> ownerJdbc().sql(
                        "INSERT INTO evidence_chains (kind, tenant_id, created_at) VALUES ('other', gen_random_uuid(), now())")
                .update())
                .rootCause().hasMessageContaining("violates check constraint");
    }

    /**
     * A chain starts empty: an INSERT trigger refuses any other head before the check constraints run, so a chain
     * can never begin at an invented entry.
     */
    @ParameterizedTest
    @ValueSource(strings = {
            "INSERT INTO evidence_chains (kind, tenant_id, created_at, head_seq) VALUES ('tenant', gen_random_uuid(), now(), 1)",
            "INSERT INTO evidence_chains (kind, tenant_id, created_at, head_hash) "
                    + "VALUES ('tenant', gen_random_uuid(), now(), repeat('a', 64))",
            "INSERT INTO evidence_chains (kind, tenant_id, created_at, head_seq, head_hash) "
                    + "VALUES ('tenant', gen_random_uuid(), now(), 1, repeat('A', 64))",
            "INSERT INTO evidence_chains (kind, tenant_id, created_at, head_seq, head_hash) "
                    + "VALUES ('tenant', gen_random_uuid(), now(), 7, repeat('a', 64))",
            "INSERT INTO evidence_chains (kind, tenant_id, created_at, head_seq) VALUES ('tenant', gen_random_uuid(), now(), -1)"})
    void theOwnerCannotStartAChainWithAHead(String sql) {
        assertThatThrownBy(() -> ownerJdbc().sql(sql).update())
                .rootCause().hasMessageContaining("a new chain starts with no head");
    }

    @Test
    void theApplicationRoleCannotStartAChainWithAHead() {
        assertThatThrownBy(() -> jdbc.sql("INSERT INTO evidence_chains (kind, tenant_id, created_at, head_seq, head_hash) "
                        + "VALUES ('tenant', gen_random_uuid(), now(), 7, repeat('a', 64))").update())
                .rootCause().hasMessageContaining("a new chain starts with no head");
    }

    @Test
    void theApplicationRoleCannotCreateTemporaryTables() {
        assertThatThrownBy(() -> jdbc.sql("CREATE TEMP TABLE evidence_entries (chain_id bigint, seq bigint, hash text)")
                .update())
                .rootCause().hasMessageContaining("permission denied");
    }

    /**
     * The head check reads {@code public.evidence_entries} with a fixed search path, so a temporary table of the
     * same name cannot stand in for it. The owner may create temporary tables, so it makes the attempt; the whole
     * attempt is one statement because each {@code ownerJdbc()} statement gets a new connection.
     */
    @Test
    void aTemporaryTableCannotStandInForTheEntriesInTheHeadCheck() {
        assertThatThrownBy(() -> ownerJdbc().sql("""
                        DO $$
                        BEGIN
                            CREATE TEMP TABLE evidence_entries (chain_id bigint, seq bigint, hash text);
                            INSERT INTO evidence_entries
                                SELECT id, head_seq + 1, repeat('b', 64) FROM public.evidence_chains WHERE kind = 'system';
                            UPDATE public.evidence_chains SET head_seq = head_seq + 1, head_hash = repeat('b', 64)
                                WHERE kind = 'system';
                        END
                        $$""").update())
                .rootCause().hasMessageContaining("the head must be an existing entry");
    }

    /** Each case gives seq, hash and prev_hash; the other columns are valid. */
    @ParameterizedTest
    @ValueSource(strings = {
            "0, repeat('a', 64), repeat('0', 64)",
            "1, repeat('A', 64), repeat('0', 64)",
            "1, repeat('a', 63), repeat('0', 64)",
            "1, repeat('a', 64), repeat('0', 65)"})
    void entryRowsAreChecked(String seqHashPrev) {
        long chain = ownerJdbc().sql("INSERT INTO evidence_chains (kind, tenant_id, created_at) "
                        + "VALUES ('tenant', gen_random_uuid(), now()) RETURNING id")
                .query(Long.class).single();
        String sql = "INSERT INTO evidence_entries (chain_id, seq, hash, prev_hash, type, recorded_at, canonical) "
                + "VALUES (?, " + seqHashPrev + ", 'source_snapshot', now(), '{}')";

        assertThatThrownBy(() -> ownerJdbc().sql(sql).param(chain).update())
                .rootCause().hasMessageContaining("violates check constraint");
    }

    @Test
    void anEntryNeedsAnExistingChain() {
        assertThatThrownBy(() -> ownerJdbc().sql(
                        "INSERT INTO evidence_entries (chain_id, seq, hash, prev_hash, type, recorded_at, canonical) "
                                + "VALUES (-1, 1, repeat('c', 64), repeat('0', 64), 'source_snapshot', now(), '{}')")
                .update())
                .rootCause().hasMessageContaining("violates foreign key constraint");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "UPDATE evidence_entries SET type = type WHERE chain_id = (SELECT id FROM evidence_chains WHERE kind = 'system')",
            "DELETE FROM evidence_entries WHERE chain_id = (SELECT id FROM evidence_chains WHERE kind = 'system')",
            "TRUNCATE evidence_entries",
            "DELETE FROM evidence_chains WHERE kind = 'tenant' AND head_seq = 0",
            "TRUNCATE evidence_chains CASCADE"})
    void theOwnerCannotChangeOrRemoveEvidence(String sql) {
        assertThatThrownBy(() -> ownerJdbc().sql(sql).update())
                .rootCause().hasMessageContaining("refused: evidence is append-only");
    }

    @Test
    void theOwnerCannotChangeAChainOtherThanByMovingItsHead() {
        assertThatThrownBy(() -> ownerJdbc().sql(
                "UPDATE evidence_chains SET created_at = created_at - interval '1 day' WHERE kind = 'system'").update())
                .rootCause().hasMessageContaining("only the head may change");
    }

    @Test
    void theHeadMovesForwardOneEntryAtATime() {
        assertThatThrownBy(() -> ownerJdbc().sql(
                "UPDATE evidence_chains SET head_seq = head_seq + 2 WHERE kind = 'system'").update())
                .rootCause().hasMessageContaining("the head moves forward one entry at a time");
    }

    @Test
    void theHeadMustBeAnExistingEntry() {
        assertThatThrownBy(() -> ownerJdbc().sql(
                "UPDATE evidence_chains SET head_seq = head_seq + 1, head_hash = repeat('b', 64) WHERE kind = 'system'")
                .update())
                .rootCause().hasMessageContaining("the head must be an existing entry");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "UPDATE evidence_entries SET type = type",
            "DELETE FROM evidence_entries",
            "TRUNCATE evidence_entries",
            "UPDATE evidence_chains SET kind = kind",
            "DELETE FROM evidence_chains",
            "TRUNCATE evidence_chains CASCADE"})
    void theApplicationRoleLacksThePermission(String sql) {
        assertThatThrownBy(() -> jdbc.sql(sql).update())
                .rootCause().hasMessageContaining("permission denied");
    }

    @Test
    void theApplicationRoleHasExactlyTheGrantsItNeeds() {
        List<String> tableGrants = ownerJdbc().sql("""
                        SELECT table_name || ':' || privilege_type FROM information_schema.table_privileges
                        WHERE grantee = ? AND table_name LIKE 'evidence%' ORDER BY 1""")
                .param(APP_ROLE).query(String.class).list();
        List<String> columnGrants = ownerJdbc().sql("""
                        SELECT table_name || '.' || column_name || ':' || privilege_type
                        FROM information_schema.column_privileges
                        WHERE grantee = ? AND table_name LIKE 'evidence%' AND privilege_type <> 'SELECT'
                          AND privilege_type <> 'INSERT' ORDER BY 1""")
                .param(APP_ROLE).query(String.class).list();

        assertThat(tableGrants).containsExactly(
                "evidence_chains:INSERT", "evidence_chains:SELECT",
                "evidence_entries:INSERT", "evidence_entries:SELECT");
        assertThat(columnGrants).containsExactly(
                "evidence_chains.head_hash:UPDATE", "evidence_chains.head_seq:UPDATE");
    }
}
