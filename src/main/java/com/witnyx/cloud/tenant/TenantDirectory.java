package com.witnyx.cloud.tenant;

import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.web.LimitProperties;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Tenants and their services (rulings 6 and 7). Every read and write runs in the tenant's {@link TenantScope}, so
 * row-level security applies to it, except {@link #tenantIds()}, which lists tenant IDs through a definer function.
 * Names are customer text: exception messages never quote them.
 */
@Service
public class TenantDirectory {

    /** The longest tenant name, and display name, in characters (code points). */
    public static final int MAX_NAME = 200;
    /**
     * The first key of the advisory lock {@code pg_advisory_xact_lock(LOCK_SERVICES, tenant.hashCode())} that
     * {@link #createService} takes, so two requests cannot both pass the count (plan M9d, scan F13). The two-key form
     * is a key space of its own: it never meets the single key {@code 7316800001} of {@code witnyx_sign_up}.
     */
    public static final int LOCK_SERVICES = 73168002;
    private static final Pattern SERVICE_NAME = Pattern.compile("[a-z0-9][a-z0-9-]{0,62}");

    private static final RowMapper<TenantInfo> TENANT_ROW = (rs, n) -> new TenantInfo(
            rs.getObject("id", UUID.class),
            rs.getString("name"),
            rs.getLong("evidence_chain_id"),
            rs.getObject("created_at", OffsetDateTime.class).toInstant());
    private static final RowMapper<ServiceInfo> SERVICE_ROW = (rs, n) -> new ServiceInfo(
            rs.getObject("id", UUID.class),
            rs.getObject("tenant_id", UUID.class),
            rs.getString("name"),
            rs.getObject("created_at", OffsetDateTime.class).toInstant());

    private final JdbcClient jdbc;
    private final EvidenceLog evidence;
    private final TenantScope scope;
    private final Clock clock;
    private final LimitProperties limits;

    public TenantDirectory(JdbcClient jdbc, EvidenceLog evidence, TenantScope scope, Clock clock,
                           LimitProperties limits) {
        this.jdbc = jdbc;
        this.evidence = evidence;
        this.scope = scope;
        this.clock = clock;
        this.limits = limits;
    }

    /**
     * Creates a tenant under a new random ID, with its evidence chain, in one transaction.
     *
     * @throws IllegalArgumentException for a name that is blank, longer than 200 characters or holds a control,
     *                                  format or separator character
     */
    public TenantInfo createTenant(String name) {
        if (!isPlainText(name, MAX_NAME)) {
            throw new IllegalArgumentException(
                    "tenant name must be 1 to 200 characters, not blank, without control characters");
        }
        UUID id = UUID.randomUUID();
        Instant createdAt = now(clock);
        return scope.call(id, () -> {
            long chain = evidence.createTenantChain(id);
            jdbc.sql("INSERT INTO tenants (id, name, evidence_chain_id, created_at) VALUES (?, ?, ?, ?)")
                    .params(id, name, chain, OffsetDateTime.ofInstant(createdAt, ZoneOffset.UTC))
                    .update();
            return new TenantInfo(id, name, chain, createdAt);
        });
    }

    /**
     * Creates a service of {@code tenant}.
     *
     * @throws IllegalArgumentException for a name not matching {@code ^[a-z0-9][a-z0-9-]{0,62}$}, a name the
     *                                  tenant already uses, or an unknown tenant; nothing is written then
     * @throws LimitReachedException    when the tenant already has {@code witnyx.limits.services-per-tenant}
     *                                  services (plan M9d, scan F13); nothing is written then. The advisory lock
     *                                  {@link #LOCK_SERVICES} on the tenant, held to the end of the transaction,
     *                                  makes the count and the insert one step: the application role cannot lock
     *                                  the {@code services} or {@code tenants} rows, and two requests at the limit
     *                                  would otherwise both pass the count
     */
    public ServiceInfo createService(UUID tenant, String name) {
        Objects.requireNonNull(tenant, "tenant");
        if (name == null || !SERVICE_NAME.matcher(name).matches()) {
            throw new IllegalArgumentException("service name must match ^[a-z0-9][a-z0-9-]{0,62}$");
        }
        UUID id = UUID.randomUUID();
        Instant createdAt = now(clock);
        return scope.call(tenant, () -> {
            requireTenant(jdbc, tenant);
            jdbc.sql("SELECT pg_advisory_xact_lock(?, ?)").params(LOCK_SERVICES, tenant.hashCode())
                    .query().singleRow();
            // the tenant's own services by the query too, so the count holds under a role that bypasses
            // row-level security
            long have = jdbc.sql("SELECT count(*) FROM services WHERE tenant_id = ?").param(tenant)
                    .query(Long.class).single();
            if (have >= limits.servicesPerTenant()) {
                throw new LimitReachedException("this workspace has reached its limit of "
                        + limits.servicesPerTenant() + " services", "witnyx.limits.services-per-tenant", tenant, have,
                        limits.servicesPerTenant());
            }
            int added = jdbc.sql("""
                            INSERT INTO services (id, tenant_id, name, created_at) VALUES (?, ?, ?, ?)
                            ON CONFLICT (tenant_id, name) DO NOTHING""")
                    .params(id, tenant, name, OffsetDateTime.ofInstant(createdAt, ZoneOffset.UTC))
                    .update();
            if (added == 0) {
                throw new IllegalArgumentException("the tenant already has a service of that name");
            }
            return new ServiceInfo(id, tenant, name, createdAt);
        });
    }

    /** The tenant, or empty when there is none with that ID. */
    public Optional<TenantInfo> tenant(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        return scope.call(tenant, () -> jdbc.sql(
                        "SELECT id, name, evidence_chain_id, created_at FROM tenants WHERE id = ?")
                .param(tenant).query(TENANT_ROW).optional());
    }

    /** The tenant's service with that ID, or empty. Another tenant's service is not found. */
    public Optional<ServiceInfo> service(UUID tenant, UUID service) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(service, "service");
        return scope.call(tenant, () -> jdbc.sql(
                        "SELECT id, tenant_id, name, created_at FROM services WHERE tenant_id = ? AND id = ?")
                .params(tenant, service).query(SERVICE_ROW).optional());
    }

    /** The tenant's services, ordered by name (byte order, so a hyphen sorts the same in every locale). */
    public List<ServiceInfo> services(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        return scope.call(tenant, () -> jdbc.sql("""
                        SELECT id, tenant_id, name, created_at FROM services
                        WHERE tenant_id = ? ORDER BY name COLLATE "C"
                        """)
                .param(tenant).query(SERVICE_ROW).list());
    }

    /**
     * Every tenant's ID, in the database's ID order (byte order, as the IDs' text sorts), read through the definer
     * function {@code witnyx_tenant_ids()} (ruling 2). The function runs as its owner, so row-level security
     * does not apply and no scope is needed: a job that serves every tenant calls this outside any scope, then opens
     * one scope per tenant. Inside a scope it gives the same answer.
     */
    public List<UUID> tenantIds() {
        return jdbc.sql("SELECT tenant_id FROM witnyx_tenant_ids()").query(UUID.class).list();
    }

    /** Inside a scope for {@code tenant}: refuses an unknown tenant. */
    static void requireTenant(JdbcClient jdbc, UUID tenant) {
        boolean known = jdbc.sql("SELECT EXISTS (SELECT 1 FROM tenants WHERE id = ?)")
                .param(tenant).query(Boolean.class).single();
        if (!known) {
            throw new IllegalArgumentException("unknown tenant");
        }
    }

    /**
     * True for 1 to {@code max} characters (code points, as PostgreSQL's {@code char_length} counts them), not
     * all white space, with no control, format, line or paragraph separator character and no lone surrogate.
     */
    public static boolean isPlainText(String text, int max) {
        if (text == null || text.isBlank() || text.codePointCount(0, text.length()) > max) {
            return false;
        }
        return text.codePoints().noneMatch(cp -> switch (Character.getType(cp)) {
            case Character.CONTROL, Character.FORMAT, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR,
                 Character.SURROGATE -> true;
            default -> false;
        });
    }

    /** Stored times have millisecond precision, as evidence times do. */
    static Instant now(Clock clock) {
        return clock.instant().truncatedTo(ChronoUnit.MILLIS);
    }
}
