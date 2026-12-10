package com.witnyx.cloud.apikey;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.tenant.LimitReachedException;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.web.LimitProperties;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Per-service API keys (spec section 8, ruling 9). A key is {@code wxk_} and the base64url encoding, without
 * padding, of 32 random bytes: 47 characters. The table holds only its SHA-256 and its prefix, the first 12
 * characters. A key belongs to one service of one tenant and may only upload. Keys are secrets: nothing here logs
 * one or puts one in an exception message.
 */
@Service
public class ApiKeys {

    /**
     * The first key of the advisory lock {@code pg_advisory_xact_lock(LOCK_KEYS, tenant.hashCode())} that
     * {@link #create} takes, one per tenant: it serializes the count of a service's active keys and the count of the
     * tenant's new keys (plan M9d, scan F14). It is distinct from {@code TenantDirectory.LOCK_SERVICES} and from the
     * single key {@code 7316800001} of {@code witnyx_sign_up}.
     */
    public static final int LOCK_KEYS = 73168003;
    /** How many revoked keys {@link #list} adds to the active ones, the most recently revoked first. */
    public static final int LISTED_REVOKED = 50;

    private static final int RANDOM_BYTES = 32;
    private static final int PREFIX_LENGTH = 12;
    private static final int ATTEMPTS = 5;
    private static final String SCHEME = "Bearer";
    private static final Pattern KEY = Pattern.compile("wxk_[A-Za-z0-9_-]{43}");
    private static final Pattern PREFIX = Pattern.compile("wxk_[A-Za-z0-9_-]{8}");
    private static final Base64.Encoder BASE64URL = Base64.getUrlEncoder().withoutPadding();

    private static final RowMapper<ApiKeyPrincipal> PRINCIPAL_ROW = (rs, n) -> new ApiKeyPrincipal(
            rs.getObject("key_id", UUID.class),
            rs.getString("prefix"),
            rs.getObject("tenant_id", UUID.class),
            rs.getObject("service_id", UUID.class));

    private static final RowMapper<ApiKeyView> VIEW_ROW = (rs, n) -> {
        OffsetDateTime revokedAt = rs.getObject("revoked_at", OffsetDateTime.class);
        return new ApiKeyView(
                rs.getString("prefix"),
                rs.getObject("created_at", OffsetDateTime.class).toInstant(),
                revokedAt == null ? null : revokedAt.toInstant());
    };

    private final JdbcClient jdbc;
    private final TenantScope scope;
    private final TenantDirectory directory;
    private final Clock clock;
    private final SecureRandom random;
    private final LimitProperties limits;

    @Autowired
    public ApiKeys(JdbcClient jdbc, TenantScope scope, TenantDirectory directory, Clock clock,
                   LimitProperties limits) {
        this(jdbc, scope, directory, clock, limits, new SecureRandom());
    }

    /** As the public constructor, with the random source given; tests use it to make prefixes collide. */
    ApiKeys(JdbcClient jdbc, TenantScope scope, TenantDirectory directory, Clock clock, LimitProperties limits,
            SecureRandom random) {
        this.jdbc = jdbc;
        this.scope = scope;
        this.directory = directory;
        this.clock = clock;
        this.random = random;
        this.limits = limits;
    }

    /**
     * Makes a key for {@code service} of {@code tenant}. The result is the only place the key itself appears.
     * Prefixes are unique across tenants; a new key whose prefix is taken is replaced by another, up to 5 times.
     *
     * @throws IllegalArgumentException when the tenant has no such service, or there is no such tenant
     * @throws LimitReachedException     when the service already has {@code witnyx.limits.active-keys-per-service}
     *                                   keys that are not revoked, or the tenant made
     *                                   {@code witnyx.limits.new-keys-per-day} keys in the 24 hours before now (the
     *                                   injected clock's); nothing is written then (plan M9d, scan F14). The advisory
     *                                   lock {@link #LOCK_KEYS} on the tenant, held to the end of the transaction,
     *                                   makes the counts and the insert one step
     * @throws IllegalStateException    when 5 keys in a row had a prefix already taken; with 48 random bits per
     *                                  prefix that does not happen in practice
     */
    public NewApiKey create(UUID tenant, UUID service) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(service, "service");
        OffsetDateTime createdAt = now();
        return scope.call(tenant, () -> {
            if (directory.service(tenant, service).isEmpty()) {
                throw new IllegalArgumentException("unknown service");
            }
            jdbc.sql("SELECT pg_advisory_xact_lock(?, ?)").params(LOCK_KEYS, tenant.hashCode())
                    .query().singleRow();
            // the tenant's own keys by the query too, so the counts hold under a role that bypasses row-level security
            long active = jdbc.sql("""
                            SELECT count(*) FROM api_keys
                            WHERE tenant_id = ? AND service_id = ? AND revoked_at IS NULL""")
                    .params(tenant, service).query(Long.class).single();
            if (active >= limits.activeKeysPerService()) {
                throw new LimitReachedException("this service has reached its limit of "
                        + limits.activeKeysPerService() + " active keys", "witnyx.limits.active-keys-per-service",
                        tenant, active, limits.activeKeysPerService());
            }
            long recent = jdbc.sql("SELECT count(*) FROM api_keys WHERE tenant_id = ? AND created_at > ?")
                    .params(tenant, createdAt.minusHours(24)).query(Long.class).single();
            if (recent >= limits.newKeysPerDay()) {
                throw new LimitReachedException("this workspace has reached its limit of "
                        + limits.newKeysPerDay() + " new keys in 24 hours", "witnyx.limits.new-keys-per-day", tenant,
                        recent, limits.newKeysPerDay());
            }
            for (int attempt = 0; attempt < ATTEMPTS; attempt++) {
                String key = newKey();
                String prefix = key.substring(0, PREFIX_LENGTH);
                UUID id = UUID.randomUUID();
                int added = jdbc.sql("""
                                INSERT INTO api_keys (id, tenant_id, service_id, prefix, key_sha256, created_at)
                                VALUES (?, ?, ?, ?, ?, ?)
                                ON CONFLICT DO NOTHING""")
                        .params(id, tenant, service, prefix, sha256(key), createdAt)
                        .update();
                if (added == 1) {
                    return new NewApiKey(id, prefix, key, createdAt.toInstant());
                }
            }
            throw new IllegalStateException("no unused key prefix after " + ATTEMPTS + " attempts");
        });
    }

    /**
     * Revokes the tenant's active key with that prefix. False when the tenant has no active key with it, which
     * includes another tenant's key and a malformed prefix. A revoked key stays in the table.
     */
    public boolean revoke(UUID tenant, String prefix) {
        Objects.requireNonNull(tenant, "tenant");
        if (prefix == null || !PREFIX.matcher(prefix).matches()) {
            return false;
        }
        OffsetDateTime revokedAt = now();
        return scope.call(tenant, () -> jdbc.sql("""
                        UPDATE api_keys SET revoked_at = ?
                        WHERE tenant_id = ? AND prefix = ? AND revoked_at IS NULL""")
                .params(revokedAt, tenant, prefix)
                .update() == 1);
    }

    /**
     * The keys of {@code service}: every active key and the {@link #LISTED_REVOKED} most recently revoked ones,
     * newest first; keys made in the same millisecond by prefix, in byte order. Revoked rows are never deleted, so
     * the older ones are left out (plan M9d, scan F14). For the web app's keys page (plan C5A, ruling 15).
     *
     * @throws IllegalArgumentException when the tenant has no such service, which includes another tenant's
     */
    public List<ApiKeyView> list(UUID tenant, UUID service) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(service, "service");
        return scope.call(tenant, () -> {
            if (directory.service(tenant, service).isEmpty()) {
                throw new IllegalArgumentException("unknown service");
            }
            return jdbc.sql("""
                            SELECT prefix, created_at, revoked_at FROM (
                                (SELECT prefix, created_at, revoked_at FROM api_keys
                                 WHERE tenant_id = ? AND service_id = ? AND revoked_at IS NULL)
                                UNION ALL
                                (SELECT prefix, created_at, revoked_at FROM api_keys
                                 WHERE tenant_id = ? AND service_id = ? AND revoked_at IS NOT NULL
                                 ORDER BY revoked_at DESC, created_at DESC, prefix COLLATE "C"
                                 LIMIT ?)) listed
                            ORDER BY created_at DESC, prefix COLLATE "C"
                            """)
                    .params(tenant, service, tenant, service, LISTED_REVOKED)
                    .query(VIEW_ROW)
                    .list();
        });
    }

    /**
     * Revokes the active key with that prefix of {@code service} only (plan C5A, ruling 15). False when the service
     * has no active key with it, which includes a key of another service or tenant, a key already revoked and a
     * malformed prefix. A revoked key stays in the table.
     */
    public boolean revoke(UUID tenant, UUID service, String prefix) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(service, "service");
        if (prefix == null || !PREFIX.matcher(prefix).matches()) {
            return false;
        }
        OffsetDateTime revokedAt = now();
        return scope.call(tenant, () -> jdbc.sql("""
                        UPDATE api_keys SET revoked_at = ?
                        WHERE tenant_id = ? AND service_id = ? AND prefix = ? AND revoked_at IS NULL""")
                .params(revokedAt, tenant, service, prefix)
                .update() == 1);
    }

    /**
     * The active key that an {@code Authorization} header names, as {@code Bearer <key>}: the scheme in any case,
     * exactly one space, and a key of the right shape. Empty for anything else, and for a key that is unknown or
     * revoked; the caller answers all of these the same way.
     *
     * <p>No tenant is known until the key is found, and with no tenant set, row-level security hides every key. So
     * the lookup goes through the definer function {@code witnyx_api_key}, by the key's hash; the key itself
     * never reaches the database.
     */
    public Optional<ApiKeyPrincipal> authenticate(String authorizationHeader) {
        return bearerKey(authorizationHeader).flatMap(key -> jdbc.sql("""
                        SELECT key_id, prefix, tenant_id, service_id FROM witnyx_api_key(?)
                        WHERE NOT revoked""")
                .param(sha256(key))
                .query(PRINCIPAL_ROW)
                .optional());
    }

    /**
     * The key that an {@code Authorization} header names, as {@link #authenticate} reads it: {@code Bearer <key>}, the
     * scheme in any case, exactly one space, and a key of the right shape. Empty for anything else. It reads no
     * database, so it tells a well-formed key from a malformed one before any lookup (plan C5B1, amendment A8: only a
     * well-formed key that is unknown or revoked counts against the client's address). The key is a secret: the
     * caller keeps at most its {@link #sha256}.
     */
    public static Optional<String> bearerKey(String authorizationHeader) {
        if (authorizationHeader == null
                || authorizationHeader.length() <= SCHEME.length()
                || !authorizationHeader.regionMatches(true, 0, SCHEME, 0, SCHEME.length())
                || authorizationHeader.charAt(SCHEME.length()) != ' ') {
            return Optional.empty();
        }
        String key = authorizationHeader.substring(SCHEME.length() + 1);
        return KEY.matcher(key).matches() ? Optional.of(key) : Optional.empty();
    }

    /** The lowercase hex SHA-256 of the key's UTF-8 bytes, as the table stores it. */
    public static String sha256(String key) {
        Objects.requireNonNull(key, "key");
        return Sha256.hex(key.getBytes(StandardCharsets.UTF_8));
    }

    private String newKey() {
        byte[] bytes = new byte[RANDOM_BYTES];
        random.nextBytes(bytes);
        return "wxk_" + BASE64URL.encodeToString(bytes);
    }

    /** Stored times have millisecond precision, as evidence times do. */
    private OffsetDateTime now() {
        return OffsetDateTime.ofInstant(clock.instant().truncatedTo(ChronoUnit.MILLIS), ZoneOffset.UTC);
    }
}
