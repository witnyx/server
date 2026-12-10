package com.witnyx.cloud.anchor;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.crypto.Hex;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.tenant.TenantScope;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.SqlTypeValue;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The anchor tables are append-only like the evidence they prove (spec section 7): the owner is stopped by
 * triggers, the application role by missing grants. The triggers are statement-level, so a statement is refused
 * even when no row matches it. The application role only reads the tables; it appends an anchor and its leaves
 * through the definer function {@code witnyx_anchor_add} (ruling M9b-2), which takes as a leaf only a stored entry or
 * its chain's recorded head. The tenant chains are made and appended to in their tenants' scopes, and the leaves the
 * function wrote, of several tenants' chains, are read by the owner (ruling M9b-1).
 */
class AnchorSchemaTest extends DatabaseTest {

    private static final String VALID_ANCHOR = "INSERT INTO anchors "
            + "(created_at, root, tree_size, provider, qualified, gen_time, token_sha256) "
            + "VALUES (now(), repeat('a', 64), 1, 'schema-test', false, now(), repeat('b', 64)) RETURNING id";
    /** The root, then the leaves' chains, seqs and hashes. */
    private static final String ADD_ANCHOR = "SELECT witnyx_anchor_add(now(), ?, 'schema-test', false, now(), "
            + "repeat('b', 64), NULL, ?, ?, ?)";

    @Autowired
    JdbcClient jdbc;

    @Autowired
    EvidenceLog log;

    @Autowired
    TenantScope scope;

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "UPDATE anchors SET qualified = qualified    | UPDATE on anchors refused: evidence is append-only",
            "DELETE FROM anchors                         | DELETE on anchors refused: evidence is append-only",
            "TRUNCATE anchors CASCADE                    | TRUNCATE on anchors refused: evidence is append-only",
            "UPDATE anchor_leaves SET seq = seq          | UPDATE on anchor_leaves refused: evidence is append-only",
            "DELETE FROM anchor_leaves                   | DELETE on anchor_leaves refused: evidence is append-only",
            "TRUNCATE anchor_leaves                      | TRUNCATE on anchor_leaves refused: evidence is append-only"})
    void theOwnerCannotChangeOrRemoveAnchors(String sql, String message) {
        assertThatThrownBy(() -> ownerJdbc().sql(sql).update())
                .rootCause().hasMessageContaining(message);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "UPDATE anchors SET qualified = qualified",
            "DELETE FROM anchors",
            "TRUNCATE anchors CASCADE",
            "UPDATE anchor_leaves SET seq = seq",
            "DELETE FROM anchor_leaves",
            "TRUNCATE anchor_leaves"})
    void theApplicationRoleLacksThePermission(String sql) {
        assertThatThrownBy(() -> jdbc.sql(sql).update())
                .rootCause().hasMessageContaining("permission denied");
    }

    /** No {@code INSERT}, and no right on the identity column's sequence. */
    @Test
    void theApplicationRoleOnlyReadsAnchors() {
        List<String> tableGrants = ownerJdbc().sql("""
                        SELECT table_name || ':' || privilege_type FROM information_schema.table_privileges
                        WHERE grantee = ? AND table_name LIKE 'anchor%' ORDER BY 1""")
                .param(APP_ROLE).query(String.class).list();
        List<String> otherColumnGrants = ownerJdbc().sql("""
                        SELECT table_name || '.' || column_name || ':' || privilege_type
                        FROM information_schema.column_privileges
                        WHERE grantee = ? AND table_name LIKE 'anchor%' AND privilege_type <> 'SELECT'""")
                .param(APP_ROLE).query(String.class).list();

        assertThat(tableGrants).containsExactly("anchor_leaves:SELECT", "anchors:SELECT");
        assertThat(otherColumnGrants).isEmpty();
        assertThatThrownBy(() -> jdbc.sql("SELECT nextval(pg_get_serial_sequence('anchors', 'id'))")
                .query(Long.class).single())
                .rootCause().hasMessageContaining("permission denied for sequence");
    }

    /**
     * Two stored entries, of two chains, given in the arrays in the opposite order of their chains: each leaf's index
     * is its position in the arrays, and the tree size their length. The application role calls the function.
     */
    @Test
    void theDefinerAppendsAnAnchorAndItsLeavesInOneCall() {
        long first = tenantChain();
        String firstHash = entryIn(first);
        long second = tenantChain();
        String secondHash = entryIn(second);
        String root = Hex.of(MerkleTree.root(List.of(Hex.parse(secondHash), Hex.parse(firstHash))));

        long anchor = jdbc.sql(ADD_ANCHOR).params(root, array("bigint", second, first), array("bigint", 1L, 1L),
                array("text", secondHash, firstHash)).query(Long.class).single();

        assertThat(jdbc.sql("SELECT root, tree_size FROM anchors WHERE id = ?").param(anchor).query().singleRow())
                .containsExactlyInAnyOrderEntriesOf(Map.of("root", root, "tree_size", 2));
        assertThat(ownerJdbc().sql("SELECT leaf_index, chain_id, seq, entry_hash FROM anchor_leaves "
                        + "WHERE anchor_id = ? ORDER BY leaf_index").param(anchor)
                .query((rs, n) -> List.<Object>of(rs.getInt(1), rs.getLong(2), rs.getLong(3), rs.getString(4)))
                .list())
                .containsExactly(List.of(0, second, 1L, secondHash), List.of(1, first, 1L, firstHash));
    }

    /**
     * A leaf names its chain, seq and hash, and must be a stored entry or its chain's recorded head: the hash of
     * another chain's entry, of no entry, or of the head at another seq is refused, and nothing is written.
     */
    @Test
    void theDefinerRefusesALeafThatIsNotAStoredEntry() {
        long chain = tenantChain();
        String head = entryIn(chain);
        String other = entryIn(tenantChain());

        assertThatThrownBy(() -> jdbc.sql(ADD_ANCHOR).params("a".repeat(64), array("bigint", chain),
                array("bigint", 1L), array("text", other)).query(Long.class).single())
                .rootCause().hasMessageContaining("a leaf is not a stored evidence entry");
        assertThatThrownBy(() -> jdbc.sql(ADD_ANCHOR).params("a".repeat(64), array("bigint", chain),
                array("bigint", 1L), array("text", "c".repeat(64))).query(Long.class).single())
                .rootCause().hasMessageContaining("a leaf is not a stored evidence entry");
        assertThatThrownBy(() -> jdbc.sql(ADD_ANCHOR).params("a".repeat(64), array("bigint", chain),
                array("bigint", 2L), array("text", head)).query(Long.class).single())
                .rootCause().hasMessageContaining("a leaf is not a stored evidence entry");
        assertThat(ownerJdbc().sql("SELECT count(*) FROM anchor_leaves WHERE chain_id = ?").param(chain)
                .query(Long.class).single()).isZero();
    }

    /**
     * Ruling 9: a damaged chain is anchored as it stands. The owner deletes one chain's head entry and rehashes
     * another's, as {@code EvidenceVerifyTest} does, so neither recorded head is a stored entry any more; the function
     * takes each as a leaf all the same, because it is its chain's recorded head.
     */
    @Test
    void theDefinerAnchorsADamagedChainsRecordedHeadAsItStands() throws SQLException {
        long deleted = tenantChain();
        entryIn(deleted);
        String deletedHead = entryIn(deleted);
        long rehashed = tenantChain();
        entryIn(rehashed);
        String rehashedHead = entryIn(rehashed);
        tamper("DELETE FROM evidence_entries WHERE chain_id = ? AND seq = 2", deleted);
        tamper("UPDATE evidence_entries SET hash = encode(sha256(convert_to(gen_random_uuid()::text, 'UTF8')), 'hex') "
                + "WHERE chain_id = ? AND seq = 2", rehashed);
        String root = Hex.of(MerkleTree.root(List.of(Hex.parse(deletedHead), Hex.parse(rehashedHead))));

        long anchor = jdbc.sql(ADD_ANCHOR).params(root, array("bigint", deleted, rehashed), array("bigint", 2L, 2L),
                array("text", deletedHead, rehashedHead)).query(Long.class).single();

        assertThat(ownerJdbc().sql("SELECT count(*) FROM evidence_entries WHERE hash IN (?, ?)")
                .params(deletedHead, rehashedHead).query(Long.class).single()).isZero();
        assertThat(ownerJdbc().sql("SELECT chain_id, seq, entry_hash FROM anchor_leaves WHERE anchor_id = ? "
                        + "ORDER BY leaf_index").param(anchor)
                .query((rs, n) -> List.<Object>of(rs.getLong(1), rs.getLong(2), rs.getString(3))).list())
                .containsExactly(List.of(deleted, 2L, deletedHead), List.of(rehashed, 2L, rehashedHead));
    }

    @Test
    void theDefinerRefusesArraysOfUnequalOrNoLength() {
        long chain = tenantChain();
        String hash = entryIn(chain);

        assertThatThrownBy(() -> jdbc.sql(ADD_ANCHOR).params("a".repeat(64), array("bigint", chain),
                array("bigint", 1L, 1L), array("text", hash)).query(Long.class).single())
                .rootCause().hasMessageContaining("the leaves' arrays must be of one length, at least 1");
        assertThatThrownBy(() -> jdbc.sql(ADD_ANCHOR).params("a".repeat(64), array("bigint", chain),
                array("bigint", 1L), array("text")).query(Long.class).single())
                .rootCause().hasMessageContaining("the leaves' arrays must be of one length, at least 1");
        assertThatThrownBy(() -> jdbc.sql(ADD_ANCHOR).params("a".repeat(64), array("bigint"), array("bigint"),
                array("text")).query(Long.class).single())
                .rootCause().hasMessageContaining("the leaves' arrays must be of one length, at least 1");
        assertThat(ownerJdbc().sql("SELECT count(*) FROM anchor_leaves WHERE chain_id = ?").param(chain)
                .query(Long.class).single()).isZero();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "repeat('A', 64), 1, 'schema-test', repeat('b', 64)",
            "repeat('a', 63), 1, 'schema-test', repeat('b', 64)",
            "repeat('a', 64), 0, 'schema-test', repeat('b', 64)",
            "repeat('a', 64), 1, 'Schema Test', repeat('b', 64)",
            "repeat('a', 64), 1, '', repeat('b', 64)",
            "repeat('a', 64), 1, 'schema-test', repeat('b', 65)"})
    void anchorRowsAreChecked(String rootSizeProviderToken) {
        String sql = "INSERT INTO anchors (root, tree_size, provider, token_sha256, created_at, qualified, gen_time) "
                + "VALUES (" + rootSizeProviderToken + ", now(), false, now())";

        assertThatThrownBy(() -> ownerJdbc().sql(sql).update())
                .rootCause().hasMessageContaining("violates check constraint");
    }

    @Test
    void theTrustBundleIsOptionalButHexWhenPresent() {
        ownerJdbc().sql(anchorWithTrust("NULL")).update();
        ownerJdbc().sql(anchorWithTrust("repeat('c', 64)")).update();

        assertThatThrownBy(() -> ownerJdbc().sql(anchorWithTrust("repeat('C', 64)")).update())
                .rootCause().hasMessageContaining("anchors_trust_sha256_check");
        assertThatThrownBy(() -> ownerJdbc().sql(anchorWithTrust("repeat('c', 63)")).update())
                .rootCause().hasMessageContaining("anchors_trust_sha256_check");
    }

    /** Each case gives leaf_index, seq and entry_hash; the other columns are valid. */
    @ParameterizedTest
    @ValueSource(strings = {
            "-1, 1, repeat('c', 64)",
            "0, 0, repeat('c', 64)",
            "0, 1, repeat('C', 64)",
            "0, 1, repeat('c', 63)"})
    void leafRowsAreChecked(String indexSeqHash) {
        long anchor = ownerJdbc().sql(VALID_ANCHOR).query(Long.class).single();
        String sql = "INSERT INTO anchor_leaves (anchor_id, chain_id, leaf_index, seq, entry_hash) "
                + "VALUES (?, ?, " + indexSeqHash + ")";

        assertThatThrownBy(() -> ownerJdbc().sql(sql).params(anchor, ownerChain()).update())
                .rootCause().hasMessageContaining("violates check constraint");
    }

    @Test
    void aLeafNeedsAnExistingAnchorAndAnExistingChain() {
        long anchor = ownerJdbc().sql(VALID_ANCHOR).query(Long.class).single();
        String sql = "INSERT INTO anchor_leaves (anchor_id, leaf_index, chain_id, seq, entry_hash) "
                + "VALUES (?, 0, ?, 1, repeat('c', 64))";

        assertThatThrownBy(() -> ownerJdbc().sql(sql).params(-1, ownerChain()).update())
                .rootCause().hasMessageContaining("anchor_leaves_anchor_id_fkey");
        assertThatThrownBy(() -> ownerJdbc().sql(sql).params(anchor, -1).update())
                .rootCause().hasMessageContaining("anchor_leaves_chain_id_fkey");
    }

    @Test
    void anAnchorHasOneLeafPerIndexAndPerChain() {
        long anchor = ownerJdbc().sql(VALID_ANCHOR).query(Long.class).single();
        long chain = ownerChain();
        String sql = "INSERT INTO anchor_leaves (anchor_id, leaf_index, chain_id, seq, entry_hash) "
                + "VALUES (?, ?, ?, 1, repeat('c', 64))";
        ownerJdbc().sql(sql).params(anchor, 0, chain).update();

        assertThatThrownBy(() -> ownerJdbc().sql(sql).params(anchor, 0, ownerChain()).update())
                .rootCause().hasMessageContaining("anchor_leaves_pkey");
        assertThatThrownBy(() -> ownerJdbc().sql(sql).params(anchor, 1, chain).update())
                .rootCause().hasMessageContaining("anchor_leaves_one_per_chain");
    }

    private static String anchorWithTrust(String trustSha256) {
        return "INSERT INTO anchors "
                + "(created_at, root, tree_size, provider, qualified, gen_time, token_sha256, trust_sha256) "
                + "VALUES (now(), repeat('a', 64), 1, 'schema-test', false, now(), repeat('b', 64), "
                + trustSha256 + ")";
    }

    /** A new tenant chain, made in its tenant's scope. */
    private long tenantChain() {
        UUID tenant = UUID.randomUUID();
        return scope.call(tenant, () -> log.createTenantChain(tenant));
    }

    /** Appends one entry to {@code chain}, in its tenant's scope, and returns its hash. */
    private String entryIn(long chain) {
        UUID tenant = ownerJdbc().sql("SELECT tenant_id FROM evidence_chains WHERE id = ?").param(chain)
                .query(UUID.class).single();
        return scope.call(tenant, () -> log.append(chain, EvidenceType.SOURCE_SNAPSHOT,
                Map.of("source", "schema-test"), List.of(), "system")).hash();
    }

    /**
     * As the owner, in one transaction, as {@code EvidenceVerifyTest} does: disable the append-only trigger, run
     * {@code sql} on exactly one row, enable it again.
     */
    private static void tamper(String sql, Object... params) throws SQLException {
        try (Connection connection = DriverManager.getConnection(
                POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword())) {
            connection.setAutoCommit(false);
            try (Statement statement = connection.createStatement()) {
                statement.execute("ALTER TABLE evidence_entries DISABLE TRIGGER evidence_entries_append_only");
            }
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                for (int i = 0; i < params.length; i++) {
                    statement.setObject(i + 1, params[i]);
                }
                assertThat(statement.executeUpdate()).isEqualTo(1);
            }
            try (Statement statement = connection.createStatement()) {
                statement.execute("ALTER TABLE evidence_entries ENABLE TRIGGER evidence_entries_append_only");
            }
            connection.commit();
        }
    }

    /** A PostgreSQL array parameter. */
    private static SqlTypeValue array(String elementType, Object... elements) {
        return (ps, index, sqlType, typeName) ->
                ps.setArray(index, ps.getConnection().createArrayOf(elementType, elements));
    }

    /** A tenant chain without entries, made by the owner: it is never pending, so its leaves disturb no anchor. */
    private static long ownerChain() {
        return ownerJdbc().sql("INSERT INTO evidence_chains (kind, tenant_id, created_at) "
                        + "VALUES ('tenant', gen_random_uuid(), now()) RETURNING id")
                .query(Long.class).single();
    }
}
