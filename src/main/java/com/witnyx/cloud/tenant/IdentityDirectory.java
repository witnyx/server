package com.witnyx.cloud.tenant;

import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The identity table (spec section 6.4, ruling 31): maps a tenant's pseudonymous actor {@code user:<uuid>} to a
 * display name and an email address. Evidence holds only the actor, so erasing a person deletes the row here and
 * leaves every chain intact. Names and addresses are personal data: exception messages never quote them.
 */
@Service
public class IdentityDirectory {

    private static final int MAX_EMAIL = 254;
    private static final Pattern EMAIL = Pattern.compile("[^\\s@]+@[^\\s@]+");
    private static final Pattern ACTOR =
            Pattern.compile("user:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})");

    private static final RowMapper<Identity> IDENTITY_ROW = (rs, n) -> new Identity(
            actor(rs.getObject("id", UUID.class)),
            rs.getObject("tenant_id", UUID.class),
            rs.getString("display_name"),
            rs.getString("email"),
            rs.getObject("created_at", OffsetDateTime.class).toInstant());

    private final JdbcClient jdbc;
    private final TenantScope scope;
    private final Clock clock;

    public IdentityDirectory(JdbcClient jdbc, TenantScope scope, Clock clock) {
        this.jdbc = jdbc;
        this.scope = scope;
        this.clock = clock;
    }

    /**
     * Records a person of {@code tenant} under a new random ID and returns the actor, {@code user:<uuid>}.
     *
     * @throws IllegalArgumentException for a display name that is blank, longer than 200 characters or holds a
     *                                  control character; an email address longer than 254 characters, without
     *                                  exactly one {@code @}, or with white space or a control character; or an
     *                                  unknown tenant
     */
    public String create(UUID tenant, String displayName, String email) {
        Objects.requireNonNull(tenant, "tenant");
        if (!TenantDirectory.isPlainText(displayName, TenantDirectory.MAX_NAME)) {
            throw new IllegalArgumentException(
                    "display name must be 1 to 200 characters, not blank, without control characters");
        }
        if (!isEmail(email)) {
            throw new IllegalArgumentException(
                    "email must be at most 254 characters: one @, no white space, no control characters");
        }
        UUID id = UUID.randomUUID();
        Instant createdAt = TenantDirectory.now(clock);
        scope.run(tenant, () -> {
            TenantDirectory.requireTenant(jdbc, tenant);
            jdbc.sql("INSERT INTO identities (id, tenant_id, display_name, email, created_at) VALUES (?, ?, ?, ?, ?)")
                    .params(id, tenant, displayName, email, OffsetDateTime.ofInstant(createdAt, ZoneOffset.UTC))
                    .update();
        });
        return actor(id);
    }

    /**
     * True for an address {@link #create} takes: at most 254 characters, exactly one {@code @} with text on both sides,
     * no white space and no control, format or separator character (plan M7 checks a sign-up's address with it).
     */
    public static boolean isEmail(String email) {
        return TenantDirectory.isPlainText(email, MAX_EMAIL) && EMAIL.matcher(email).matches();
    }

    /**
     * The person behind {@code actor} in {@code tenant}. Empty for another tenant's actor, an erased one, and
     * anything that is not {@code user:<uuid>}, such as {@code system}.
     */
    public Optional<Identity> resolve(UUID tenant, String actor) {
        Objects.requireNonNull(tenant, "tenant");
        Optional<UUID> id = idOf(actor);
        if (id.isEmpty()) {
            return Optional.empty();
        }
        return scope.call(tenant, () -> jdbc.sql("""
                        SELECT id, tenant_id, display_name, email, created_at FROM identities
                        WHERE tenant_id = ? AND id = ?""")
                .params(tenant, id.get()).query(IDENTITY_ROW).optional());
    }

    /**
     * Deletes the person behind {@code actor} in {@code tenant}; false when there was none. Evidence is untouched.
     * Their sign-in link goes with them (plan C5A, ruling 9), so a signed-in session of theirs ends at its next
     * request.
     */
    public boolean erase(UUID tenant, String actor) {
        Objects.requireNonNull(tenant, "tenant");
        Optional<UUID> id = idOf(actor);
        if (id.isEmpty()) {
            return false;
        }
        return scope.call(tenant, () -> jdbc.sql("DELETE FROM identities WHERE tenant_id = ? AND id = ?")
                .params(tenant, id.get()).update() == 1);
    }

    /**
     * Every person of {@code tenant}, oldest first, and whether each has signed in (plan C5A, ruling 22).
     *
     * @throws IllegalArgumentException for an unknown tenant
     */
    public List<IdentityStatus> list(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        return scope.call(tenant, () -> {
            TenantDirectory.requireTenant(jdbc, tenant);
            return jdbc.sql("""
                            SELECT i.id, i.created_at, l.identity_id IS NOT NULL AS linked
                            FROM identities i LEFT JOIN identity_logins l ON l.identity_id = i.id
                            WHERE i.tenant_id = ?
                            ORDER BY i.created_at, i.id""")
                    .param(tenant)
                    .query((rs, n) -> new IdentityStatus(actor(rs.getObject("id", UUID.class)),
                            rs.getBoolean("linked"), rs.getObject("created_at", OffsetDateTime.class).toInstant()))
                    .list();
        });
    }

    /**
     * Deletes the sign-in link of the person behind {@code actor} in {@code tenant} (plan C5A, amendment A23), so
     * their next sign-in links a provider account again by its verified email address. The person stays; a session
     * they hold ends at its next request to the API (plan C5B1, ruling 10). False when the person has no link.
     */
    public boolean unlink(UUID tenant, String actor) {
        Objects.requireNonNull(tenant, "tenant");
        Optional<UUID> id = idOf(actor);
        if (id.isEmpty()) {
            return false;
        }
        return scope.call(tenant, () -> jdbc.sql(
                        "DELETE FROM identity_logins WHERE tenant_id = ? AND identity_id = ?")
                .params(tenant, id.get()).update() == 1);
    }

    private static String actor(UUID id) {
        return "user:" + id;
    }

    private static Optional<UUID> idOf(String actor) {
        if (actor == null) {
            return Optional.empty();
        }
        Matcher matcher = ACTOR.matcher(actor);
        return matcher.matches() ? Optional.of(UUID.fromString(matcher.group(1))) : Optional.empty();
    }
}
