package com.witnyx.cloud.alert;

import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantScope;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Who gets alert emails (ruling 9): a person of the tenant, named by the actor {@code user:<uuid>}, for one service
 * or, with no service, for all of them. Every method runs in {@link TenantScope#call}, so it joins the caller's
 * scope of the same tenant. Erasing a person removes their rows (the table's foreign key cascades), and evidence
 * keeps only the actor. Messages never quote an actor, a name or an address.
 */
@Repository
public class AlertRecipients {

    private static final String ACTOR_PREFIX = "user:";

    private final JdbcClient jdbc;
    private final TenantScope scope;
    private final IdentityDirectory identities;
    private final TenantDirectory directory;
    private final Clock clock;

    public AlertRecipients(JdbcClient jdbc, TenantScope scope, IdentityDirectory identities,
                           TenantDirectory directory, Clock clock) {
        this.jdbc = jdbc;
        this.scope = scope;
        this.identities = identities;
        this.directory = directory;
        this.clock = clock;
    }

    /**
     * Makes the person a recipient for {@code service}, or for all services when it is null. Adding the same row
     * twice is not an error and changes nothing.
     *
     * @throws IllegalArgumentException for an unknown tenant, an identity the tenant does not have (an erased one
     *                                  included, and anything that is not {@code user:<uuid>}), or a service the
     *                                  tenant does not have; nothing is written then
     */
    public void add(UUID tenant, String actor, UUID service) {
        Objects.requireNonNull(tenant, "tenant");
        OffsetDateTime createdAt = OffsetDateTime.ofInstant(clock.instant().truncatedTo(ChronoUnit.MILLIS),
                ZoneOffset.UTC);
        scope.run(tenant, () -> {
            if (directory.tenant(tenant).isEmpty()) {
                throw new IllegalArgumentException("unknown tenant");
            }
            if (identities.resolve(tenant, actor).isEmpty()) {
                throw new IllegalArgumentException("unknown identity");
            }
            if (service != null && directory.service(tenant, service).isEmpty()) {
                throw new IllegalArgumentException("unknown service");
            }
            jdbc.sql("""
                            INSERT INTO alert_recipients (tenant_id, identity_id, service_id, created_at)
                            VALUES (?, ?, ?, ?)
                            ON CONFLICT DO NOTHING""")
                    .params(tenant, identity(actor), service, createdAt)
                    .update();
        });
    }

    /**
     * Removes the person as a recipient for {@code service} (null: the all-services row); false when there was none,
     * or the actor is not one of the tenant's.
     */
    public boolean remove(UUID tenant, String actor, UUID service) {
        Objects.requireNonNull(tenant, "tenant");
        return scope.call(tenant, () -> identities.resolve(tenant, actor).isPresent()
                && jdbc.sql("""
                                DELETE FROM alert_recipients
                                WHERE tenant_id = ? AND identity_id = ? AND service_id IS NOT DISTINCT FROM ?""")
                .params(tenant, identity(actor), service)
                .update() > 0);
    }

    /** The actors who get alerts about {@code service}: its own recipients and those for all services; sorted. */
    public List<String> forService(UUID tenant, UUID service) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(service, "service");
        return scope.call(tenant, () -> jdbc.sql("""
                                SELECT DISTINCT identity_id FROM alert_recipients
                                WHERE tenant_id = ? AND (service_id IS NULL OR service_id = ?)""")
                        .params(tenant, service)
                        .query(UUID.class)
                        .list())
                .stream()
                .map(id -> ACTOR_PREFIX + id)
                .sorted()
                .toList();
    }

    /**
     * True when the person has a row for {@code service} itself, which {@link #remove} with that service takes
     * away. A row for all services does not count here: {@link #isRecipientForAll} answers for it (plan C5A, ruling
     * 16). False for an actor that is not one of the tenant's people.
     */
    public boolean isRecipient(UUID tenant, String actor, UUID service) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(service, "service");
        return scope.call(tenant, () -> identities.resolve(tenant, actor).isPresent()
                && jdbc.sql("""
                                SELECT EXISTS (SELECT 1 FROM alert_recipients
                                WHERE tenant_id = ? AND identity_id = ? AND service_id = ?)""")
                .params(tenant, identity(actor), service)
                .query(Boolean.class)
                .single());
    }

    /**
     * True when the person has the row for all services, which only the admin commands take away (plan C5A, ruling
     * 16). False for an actor that is not one of the tenant's people.
     */
    public boolean isRecipientForAll(UUID tenant, String actor) {
        Objects.requireNonNull(tenant, "tenant");
        return scope.call(tenant, () -> identities.resolve(tenant, actor).isPresent()
                && jdbc.sql("""
                                SELECT EXISTS (SELECT 1 FROM alert_recipients
                                WHERE tenant_id = ? AND identity_id = ? AND service_id IS NULL)""")
                .params(tenant, identity(actor))
                .query(Boolean.class)
                .single());
    }

    /** The identity's ID; only called for an actor that {@link IdentityDirectory#resolve} found. */
    private static UUID identity(String actor) {
        return UUID.fromString(actor.substring(ACTOR_PREFIX.length()));
    }
}
