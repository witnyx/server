package com.witnyx.cloud.apikey;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * A key's revocation is final in the database (plan C5B1, ruling 13): the trigger {@code api_keys_revocation_final}
 * refuses changing {@code revoked_at} once it is set and refuses setting it back to {@code NULL}, for the application
 * role and the owner alike, and also under {@code session_replication_role = replica}. {@code ApiKeys} revokes only
 * a key whose {@code revoked_at} is still {@code NULL}, so its revocations never meet the trigger's refusal.
 */
class ApiKeyRevocationTest extends DatabaseTest {

    private static final String REFUSED = "UPDATE on api_keys refused: a revocation is final";

    @Autowired
    ApiKeys keys;

    @Autowired
    TenantDirectory directory;

    @Autowired
    TenantScope scope;

    @Autowired
    JdbcClient jdbc;

    /** A key of a new tenant's only service. */
    private record Key(UUID tenant, UUID service, NewApiKey key) {
    }

    private Key newKey() {
        TenantInfo tenant = directory.createTenant("Key revocation " + UUID.randomUUID());
        UUID service = directory.createService(tenant.id(), "api").id();
        return new Key(tenant.id(), service, keys.create(tenant.id(), service));
    }

    private Key revokedKey() {
        Key revoked = newKey();
        assertThat(keys.revoke(revoked.tenant(), revoked.key().prefix())).isTrue();
        return revoked;
    }

    private static Optional<Timestamp> revokedAt(Key key) {
        return ownerJdbc().sql("SELECT revoked_at FROM api_keys WHERE id = ?").param(key.key().id())
                .query((row, number) -> Optional.ofNullable(row.getTimestamp("revoked_at"))).single();
    }

    @Test
    void aKeyIsRevokedOnceAndRevokingItAgainChangesNothing() {
        Key key = newKey();
        assertThat(revokedAt(key)).isEmpty();

        assertThat(keys.revoke(key.tenant(), key.key().prefix())).isTrue();
        Optional<Timestamp> first = revokedAt(key);

        assertThat(first).isPresent();
        assertThat(keys.revoke(key.tenant(), key.key().prefix())).isFalse();
        assertThat(keys.revoke(key.tenant(), key.service(), key.key().prefix())).isFalse();
        assertThat(revokedAt(key)).isEqualTo(first);
        assertThat(keys.authenticate("Bearer " + key.key().key())).isEmpty();
    }

    @Test
    void theServicesRevocationStillRevokesAnActiveKey() {
        Key key = newKey();

        assertThat(keys.revoke(key.tenant(), key.service(), key.key().prefix())).isTrue();

        assertThat(revokedAt(key)).isPresent();
        assertThat(keys.authenticate("Bearer " + key.key().key())).isEmpty();
    }

    /** The application role may update {@code revoked_at} of its tenant's keys, and still cannot undo a revocation. */
    @ParameterizedTest
    @ValueSource(strings = {
            "UPDATE api_keys SET revoked_at = NULL WHERE id = ?",
            "UPDATE api_keys SET revoked_at = revoked_at + interval '1 second' WHERE id = ?"})
    void theApplicationCannotUndoOrMoveARevocation(String sql) {
        Key key = revokedKey();
        Optional<Timestamp> revoked = revokedAt(key);

        assertThatThrownBy(() -> scope.run(key.tenant(), () -> jdbc.sql(sql).param(key.key().id()).update()))
                .rootCause().hasMessageContaining(REFUSED);

        assertThat(revokedAt(key)).isEqualTo(revoked);
        assertThat(keys.authenticate("Bearer " + key.key().key())).isEmpty();
    }

    /** The owner bypasses row-level security and every grant, and the trigger binds it too. */
    @ParameterizedTest
    @ValueSource(strings = {
            "UPDATE api_keys SET revoked_at = NULL WHERE id = ?",
            "UPDATE api_keys SET revoked_at = revoked_at - interval '1 day' WHERE id = ?"})
    void theOwnerCannotUndoOrMoveARevocationEither(String sql) {
        Key key = revokedKey();
        Optional<Timestamp> revoked = revokedAt(key);

        assertThatThrownBy(() -> ownerJdbc().sql(sql).param(key.key().id()).update())
                .rootCause().hasMessageContaining(REFUSED);

        assertThat(revokedAt(key)).isEqualTo(revoked);
    }

    @Test
    void writingTheSameTimeAgainIsAllowed() {
        Key key = revokedKey();
        Optional<Timestamp> revoked = revokedAt(key);

        assertThat(ownerJdbc().sql("UPDATE api_keys SET revoked_at = revoked_at WHERE id = ?")
                .param(key.key().id()).update()).isOne();

        assertThat(revokedAt(key)).isEqualTo(revoked);
    }

    /** A superuser may set {@code session_replication_role = replica} to skip ordinary triggers; not this one. */
    @Test
    void theTriggerAlsoFiresForAReplica() throws SQLException {
        Key key = revokedKey();

        try (Connection connection = DriverManager.getConnection(
                POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword())) {
            try (Statement statement = connection.createStatement()) {
                statement.execute("SET session_replication_role = replica");
                try (ResultSet role = statement.executeQuery("SHOW session_replication_role")) {
                    assertThat(role.next()).isTrue();
                    assertThat(role.getString(1)).isEqualTo("replica");
                }
            }
            try (PreparedStatement statement = connection.prepareStatement(
                    "UPDATE api_keys SET revoked_at = NULL WHERE id = ?")) {
                statement.setObject(1, key.key().id());
                assertThatThrownBy(statement::executeUpdate).hasMessageContaining(REFUSED);
            }
        }

        assertThat(revokedAt(key)).isPresent();
    }

    @Test
    void theTriggerIsEnabledAlwaysAndItsFunctionHasAFixedSearchPath() {
        Map<String, Object> trigger = ownerJdbc().sql("""
                        SELECT t.tgname, t.tgenabled, p.proname, p.prosecdef,
                               array_to_string(p.proconfig, ';') AS config
                        FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid
                        WHERE t.tgrelid = 'api_keys'::regclass AND NOT t.tgisinternal""")
                .query().singleRow();

        assertThat(trigger).containsExactlyInAnyOrderEntriesOf(Map.of(
                "tgname", "api_keys_revocation_final", "tgenabled", "A", "proname", "api_keys_check_revocation",
                "prosecdef", false, "config", "search_path=pg_catalog, public, pg_temp"));
    }
}
