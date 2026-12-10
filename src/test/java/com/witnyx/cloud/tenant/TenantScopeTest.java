package com.witnyx.cloud.tenant;

import com.witnyx.cloud.DatabaseTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The tenant setting lives exactly as long as the scope's transaction, and one transaction serves one tenant. */
class TenantScopeTest extends DatabaseTest {

    @Autowired
    TenantScope scope;

    @Autowired
    TenantDirectory directory;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    DataSource dataSource;

    private String currentTenant() {
        return jdbc.sql("SELECT coalesce(witnyx_current_tenant()::text, 'none')").query(String.class).single();
    }

    private long transactionId() {
        return jdbc.sql("SELECT txid_current()").query(Long.class).single();
    }

    @Test
    void theTenantIsSetInsideTheScopeAndGoneAfterIt() {
        UUID tenant = UUID.randomUUID();

        String inside = scope.call(tenant, this::currentTenant);

        assertThat(inside).isEqualTo(tenant.toString());
        assertThat(currentTenant()).isEqualTo("none");
    }

    @Test
    void runScopesItsWorkToo() {
        UUID tenant = UUID.randomUUID();
        AtomicReference<String> inside = new AtomicReference<>();

        scope.run(tenant, () -> inside.set(currentTenant()));

        assertThat(inside).hasValue(tenant.toString());
    }

    /**
     * Why {@code witnyx_current_tenant()} has NULLIF: once a transaction that set the value ends, the same
     * connection reads the empty string, not NULL.
     */
    @Test
    void afterTheTransactionTheConnectionReadsTheEmptyStringAndTheFunctionNull() throws SQLException {
        try (Connection connection = dataSource.getConnection(); Statement statement = connection.createStatement()) {
            connection.setAutoCommit(true);
            statement.execute("SELECT set_config('witnyx.tenant', '" + UUID.randomUUID() + "', true)");
            try (ResultSet rs = statement.executeQuery(
                    "SELECT current_setting('witnyx.tenant', true), witnyx_current_tenant()")) {
                assertThat(rs.next()).isTrue();
                assertThat(rs.getString(1)).isEmpty();
                assertThat(rs.getObject(2)).isNull();
            }
        }
    }

    @Test
    void aNestedScopeForTheSameTenantJoinsTheTransaction() {
        UUID tenant = UUID.randomUUID();

        long[] ids = scope.call(tenant, () -> new long[]{transactionId(), scope.call(tenant, this::transactionId)});

        assertThat(ids[1]).isEqualTo(ids[0]);
    }

    @Test
    void aNestedScopeForAnotherTenantIsRefusedAndTheOuterWorkRolledBack() {
        TenantInfo a = directory.createTenant("Scope A " + UUID.randomUUID());
        TenantInfo b = directory.createTenant("Scope B " + UUID.randomUUID());

        assertThatThrownBy(() -> scope.run(a.id(), () -> {
            directory.createService(a.id(), "before-refusal");
            scope.run(b.id(), () -> directory.createService(b.id(), "inside-refusal"));
        }))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("the transaction is already scoped to another tenant");

        assertThat(directory.services(a.id())).isEmpty();
        assertThat(directory.services(b.id())).isEmpty();
    }

    /** Ruling M9b-3: a snapshot is a new read-only REPEATABLE READ transaction, scoped as {@code call} scopes one. */
    @Test
    void aSnapshotIsReadOnlyRepeatableReadAndScoped() {
        UUID tenant = UUID.randomUUID();

        List<String> inside = scope.callInSnapshot(tenant, () -> List.of(
                jdbc.sql("SHOW transaction_isolation").query(String.class).single(),
                jdbc.sql("SHOW transaction_read_only").query(String.class).single(),
                jdbc.sql("SELECT current_setting('witnyx.tenant')").query(String.class).single()));

        assertThat(inside).containsExactly("repeatable read", "on", tenant.toString());
        assertThat(currentTenant()).isEqualTo("none");
    }

    @Test
    void aSnapshotRefusesAnOpenTransaction() {
        UUID tenant = UUID.randomUUID();

        assertThatThrownBy(() -> scope.call(tenant, () -> scope.callInSnapshot(tenant, this::currentTenant)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("a snapshot needs a transaction of its own");
    }

    @Test
    void anExceptionRollsBackTheScopedWork() {
        TenantInfo tenant = directory.createTenant("Rollback " + UUID.randomUUID());

        assertThatThrownBy(() -> scope.run(tenant.id(), () -> {
            directory.createService(tenant.id(), "rolled-back");
            throw new IllegalStateException("work failed");
        }))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("work failed");

        assertThat(directory.services(tenant.id())).isEmpty();
        assertThat(currentTenant()).isEqualTo("none");
    }
}
