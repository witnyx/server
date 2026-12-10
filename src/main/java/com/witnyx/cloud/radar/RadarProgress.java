package com.witnyx.cloud.radar;

import com.witnyx.cloud.tenant.TenantScope;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Objects;
import java.util.UUID;

/**
 * Remediation's cursor, one {@code radar_progress} row per tenant (plan C3, ruling 8): the evidence seq of the last
 * production deploy that remediation has processed. Both methods run in {@link TenantScope#call}, so they join the
 * caller's scope of the same tenant: remediation moves the cursor in the same transaction as the deploy's entries.
 */
@Repository
public class RadarProgress {

    private static final String READ = "SELECT deploy_seq FROM radar_progress WHERE tenant_id = ?";

    /** Inserts the row, or moves it forward; a seq that is not higher changes nothing, not even the time. */
    private static final String ADVANCE = """
            INSERT INTO radar_progress (tenant_id, deploy_seq, updated_at) VALUES (?, ?, ?)
            ON CONFLICT (tenant_id) DO UPDATE
            SET deploy_seq = excluded.deploy_seq, updated_at = excluded.updated_at
            WHERE radar_progress.deploy_seq < excluded.deploy_seq
            """;

    private final JdbcClient jdbc;
    private final TenantScope scope;
    private final Clock clock;

    public RadarProgress(JdbcClient jdbc, TenantScope scope, Clock clock) {
        this.jdbc = jdbc;
        this.scope = scope;
        this.clock = clock;
    }

    /** The evidence seq of the last deploy processed, or 0 when the tenant has no row yet. */
    public long deploySeq(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        return scope.call(tenant, () -> jdbc.sql(READ).param(tenant).query(Long.class).optional().orElse(0L));
    }

    /**
     * Moves the cursor to {@code seq}, with the clock's time as {@code updated_at}. The cursor never moves back: a seq
     * not above the stored one changes nothing.
     *
     * @throws IllegalArgumentException when {@code seq} is negative
     */
    public void advance(UUID tenant, long seq) {
        Objects.requireNonNull(tenant, "tenant");
        if (seq < 0) {
            throw new IllegalArgumentException("seq must not be negative");
        }
        OffsetDateTime now = OffsetDateTime.ofInstant(clock.instant().truncatedTo(ChronoUnit.MILLIS), ZoneOffset.UTC);
        scope.run(tenant, () -> jdbc.sql(ADVANCE).params(tenant, seq, now).update());
    }
}
