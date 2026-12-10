package com.witnyx.cloud.summary;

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
 * Who gets a tenant's monthly summary by email (plan C5B2, ruling 4): people of the tenant, named by the actor
 * {@code user:<uuid>}, one row each, and nobody by default. The owner adds and removes people with the admin
 * commands, and a signed-in person switches it on or off for themself in the web app; both write the same row.
 * Every method runs in its own {@link TenantScope#call}, so it joins the caller's scope of the same tenant. Erasing a
 * person removes their row (the table's foreign key cascades); unlinking their sign-in does not, so they still get
 * the summary, as with alerts. Messages never quote an actor, a name or an address.
 */
@Repository
public class SummaryRecipients {

    private static final String ACTOR_PREFIX = "user:";

    private final JdbcClient jdbc;
    private final TenantScope scope;
    private final IdentityDirectory identities;
    private final TenantDirectory directory;
    private final Clock clock;

    public SummaryRecipients(JdbcClient jdbc, TenantScope scope, IdentityDirectory identities,
                             TenantDirectory directory, Clock clock) {
        this.jdbc = jdbc;
        this.scope = scope;
        this.identities = identities;
        this.directory = directory;
        this.clock = clock;
    }

    /**
     * Makes the person a recipient. Adding a person twice is not an error and changes nothing: the first row and its
     * time stay.
     *
     * @throws IllegalArgumentException for an unknown tenant, or an identity the tenant does not have (an erased one
     *                                  included, and anything that is not {@code user:<uuid>}); nothing is written
     *                                  then
     */
    public void add(UUID tenant, String actor) {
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
            jdbc.sql("""
                            INSERT INTO summary_recipients (tenant_id, identity_id, created_at)
                            VALUES (?, ?, ?)
                            ON CONFLICT DO NOTHING""")
                    .params(tenant, identity(actor), createdAt)
                    .update();
        });
    }

    /** Takes the person off; false when they were not a recipient, or the actor is not one of the tenant's people. */
    public boolean remove(UUID tenant, String actor) {
        Objects.requireNonNull(tenant, "tenant");
        return scope.call(tenant, () -> identities.resolve(tenant, actor).isPresent()
                && jdbc.sql("DELETE FROM summary_recipients WHERE tenant_id = ? AND identity_id = ?")
                .params(tenant, identity(actor))
                .update() > 0);
    }

    /**
     * The tenant's recipients, as actors, sorted.
     *
     * @throws IllegalArgumentException for an unknown tenant
     */
    public List<String> list(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        return scope.call(tenant, () -> {
                    if (directory.tenant(tenant).isEmpty()) {
                        throw new IllegalArgumentException("unknown tenant");
                    }
                    return jdbc.sql("SELECT identity_id FROM summary_recipients WHERE tenant_id = ?")
                            .param(tenant)
                            .query(UUID.class)
                            .list();
                })
                .stream()
                .map(id -> ACTOR_PREFIX + id)
                .sorted()
                .toList();
    }

    /**
     * True when the person is a recipient: what the web app's switch shows (ruling 11). False for an actor that is not
     * one of the tenant's people, an erased one included, and for an unknown tenant.
     */
    public boolean isRecipient(UUID tenant, String actor) {
        Objects.requireNonNull(tenant, "tenant");
        return scope.call(tenant, () -> identities.resolve(tenant, actor).isPresent()
                && jdbc.sql("""
                                SELECT EXISTS (SELECT 1 FROM summary_recipients
                                WHERE tenant_id = ? AND identity_id = ?)""")
                .params(tenant, identity(actor))
                .query(Boolean.class)
                .single());
    }

    /** The identity's ID; only called for an actor that {@link IdentityDirectory#resolve} found. */
    private static UUID identity(String actor) {
        return UUID.fromString(actor.substring(ACTOR_PREFIX.length()));
    }
}
