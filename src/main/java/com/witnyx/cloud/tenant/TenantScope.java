package com.witnyx.cloud.tenant;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.Objects;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Runs work for one tenant (spec section 8, ruling 6). The work runs in a transaction, joining one already open,
 * after {@code set_config('witnyx.tenant', <tenant>, true)}. Row-level security then shows only that tenant's
 * rows. The setting lasts until the transaction ends, so a transaction that a scope joins stays scoped to that
 * tenant, and a scope for another tenant inside it is refused. {@link #callInSnapshot} runs work in a snapshot of
 * its own instead, scoped the same way (plan M9b, ruling M9b-3).
 */
@Component
public class TenantScope {

    private final TransactionTemplate transactions;
    private final TransactionTemplate snapshots;
    private final JdbcClient jdbc;

    public TenantScope(PlatformTransactionManager transactionManager, JdbcClient jdbc) {
        this.transactions = new TransactionTemplate(transactionManager);
        this.transactions.setPropagationBehavior(TransactionTemplate.PROPAGATION_REQUIRED);
        this.snapshots = new TransactionTemplate(transactionManager);
        this.snapshots.setPropagationBehavior(TransactionTemplate.PROPAGATION_REQUIRED);
        this.snapshots.setIsolationLevel(TransactionTemplate.ISOLATION_REPEATABLE_READ);
        this.snapshots.setReadOnly(true);
        this.jdbc = jdbc;
    }

    /**
     * Runs {@code work} scoped to {@code tenant} and returns its result. An exception from the work rolls the
     * transaction back, the whole of it when the scope joined one.
     *
     * @throws IllegalStateException when the open transaction is already scoped to another tenant; that
     *                               transaction is rolled back
     */
    public <T> T call(UUID tenant, Supplier<T> work) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(work, "work");
        return transactions.execute(status -> {
            enter(tenant);
            return work.get();
        });
    }

    /** As {@link #call}, for work without a result. */
    public void run(UUID tenant, Runnable work) {
        Objects.requireNonNull(work, "work");
        call(tenant, () -> {
            work.run();
            return null;
        });
    }

    /**
     * Runs {@code work} scoped to {@code tenant} in a new read-only {@code REPEATABLE READ} transaction, so every
     * read sees one snapshot of the database, and returns its result. {@code EvidenceLog.verify} needs one; a scope
     * inside it for the same tenant joins it.
     *
     * @throws IllegalStateException when a transaction is already open: the snapshot would join it, and see that
     *                               transaction's snapshot instead
     */
    public <T> T callInSnapshot(UUID tenant, Supplier<T> work) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(work, "work");
        if (TransactionSynchronizationManager.isActualTransactionActive()) {
            throw new IllegalStateException("a snapshot needs a transaction of its own");
        }
        return snapshots.execute(status -> {
            enter(tenant);
            return work.get();
        });
    }

    /** Sets the open transaction's tenant, or checks that it is already this one. */
    private void enter(UUID tenant) {
        String wanted = tenant.toString();
        String current = jdbc.sql("SELECT coalesce(current_setting('witnyx.tenant', true), '')")
                .query(String.class).single();
        if (current.isEmpty()) {
            jdbc.sql("SELECT set_config('witnyx.tenant', ?, true)").param(wanted).query(String.class).single();
        } else if (!current.equals(wanted)) {
            throw new IllegalStateException("the transaction is already scoped to another tenant");
        }
    }
}
