package com.witnyx.cloud.apikey;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.web.LimitProperties;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Base64;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * API keys (spec section 8, ruling 9): their shape, what the table holds, how an {@code Authorization} header is
 * authenticated, and revocation. Each test makes its own tenant.
 */
class ApiKeysTest extends DatabaseTest {

    private static final String KEY = "wxk_[A-Za-z0-9_-]{43}";
    private static final String PREFIX = "wxk_[A-Za-z0-9_-]{8}";
    private static final SecureRandom RANDOM = new SecureRandom();

    @Autowired
    ApiKeys keys;

    @Autowired
    TenantDirectory directory;

    @Autowired
    TenantScope scope;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    MutableClock clock;

    @Autowired
    LimitProperties limits;

    private record Service(UUID tenant, UUID id) {
    }

    private Service newService() {
        TenantInfo tenant = directory.createTenant("Keys " + UUID.randomUUID());
        return new Service(tenant.id(), directory.createService(tenant.id(), "api").id());
    }

    private NewApiKey newKey(Service service) {
        return keys.create(service.tenant(), service.id());
    }

    @Test
    void aKeyIsRlkAndTheBase64urlOf32BytesAndItsPrefixIsItsFirst12Characters() {
        Service service = newService();

        NewApiKey key = newKey(service);
        NewApiKey other = newKey(service);

        assertThat(key.key()).hasSize(47).matches(KEY);
        assertThat(Base64.getUrlDecoder().decode(key.key().substring(4))).hasSize(32);
        assertThat(key.prefix()).isEqualTo(key.key().substring(0, 12)).matches(PREFIX);
        assertThat(other.key()).isNotEqualTo(key.key());
        assertThat(other.id()).isNotEqualTo(key.id());
    }

    @Test
    void theTableHoldsThePrefixAndTheHashButNoMoreOfTheKey() {
        clock.set(Instant.parse("2026-11-16T10:00:00.123456789Z"));
        Service service = newService();

        NewApiKey key = newKey(service);

        Map<String, Object> row = ownerJdbc().sql("""
                        SELECT tenant_id, service_id, prefix, key_sha256, created_at, revoked_at
                        FROM api_keys WHERE id = ?""")
                .param(key.id()).query().singleRow();
        assertThat(row)
                .containsEntry("tenant_id", service.tenant())
                .containsEntry("service_id", service.id())
                .containsEntry("prefix", key.prefix())
                .containsEntry("key_sha256", ApiKeys.sha256(key.key()))
                .containsEntry("revoked_at", null);
        assertThat(((Timestamp) row.get("created_at")).toInstant()).isEqualTo("2026-11-16T10:00:00.123Z");
        long rowsHoldingTheRest = ownerJdbc()
                .sql("SELECT count(*) FROM api_keys WHERE strpos(row_to_json(api_keys)::text, ?) > 0")
                .param(key.key().substring(12)).query(Long.class).single();
        assertThat(rowsHoldingTheRest).isZero();
    }

    @Test
    void theHashIsTheLowercaseHexSha256OfTheKeysUtf8Bytes() {
        // Computed independently: hashlib.sha256(key.encode()).hexdigest() in Python.
        assertThat(ApiKeys.sha256("wxk_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"))
                .isEqualTo("a0cc5912cfbf4c499bba47037d8c73226c217296dd22e704c3f13863a28f7856");
    }

    @Test
    void aNewKeyNeverShowsTheKeyInItsString() {
        String key = "wxk_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
        UUID id = UUID.randomUUID();

        String shown = new NewApiKey(id, key.substring(0, 12), key, TEST_START).toString();

        assertThat(shown).contains(id.toString()).contains("wxk_AAECAwQF").doesNotContain(key.substring(12));
    }

    @Test
    void aNewKeyCarriesItsCreationTimeAsTheTableStoresIt() {
        clock.set(Instant.parse("2026-11-16T10:00:00.123456789Z"));
        Service service = newService();

        NewApiKey key = newKey(service);

        assertThat(key.createdAt()).isEqualTo("2026-11-16T10:00:00.123Z");
        Timestamp stored = ownerJdbc().sql("SELECT created_at FROM api_keys WHERE id = ?")
                .param(key.id()).query(Timestamp.class).single();
        assertThat(stored.toInstant()).isEqualTo(key.createdAt());
    }

    @Test
    void aServicesKeysAreListedNewestFirstWithTheirRevocationAndNoMore() {
        Service service = newService();
        Service sibling = new Service(service.tenant(),
                directory.createService(service.tenant(), "web").id());
        clock.set(Instant.parse("2026-11-16T10:00:00Z"));
        NewApiKey oldest = newKey(service);
        clock.set(Instant.parse("2026-11-16T11:00:00Z"));
        NewApiKey revoked = newKey(service);
        newKey(sibling);
        clock.set(Instant.parse("2026-11-16T12:00:00Z"));
        NewApiKey newest = newKey(service);
        clock.set(Instant.parse("2026-11-16T13:00:00Z"));
        keys.revoke(service.tenant(), service.id(), revoked.prefix());

        List<ApiKeyView> listed = keys.list(service.tenant(), service.id());

        assertThat(listed).containsExactly(
                new ApiKeyView(newest.prefix(), Instant.parse("2026-11-16T12:00:00Z"), null),
                new ApiKeyView(revoked.prefix(), Instant.parse("2026-11-16T11:00:00Z"),
                        Instant.parse("2026-11-16T13:00:00Z")),
                new ApiKeyView(oldest.prefix(), Instant.parse("2026-11-16T10:00:00Z"), null));
    }

    @Test
    void keysMadeInTheSameMillisecondAreListedByPrefix() {
        Service service = newService();
        newKey(service);
        newKey(service);
        newKey(service);

        List<ApiKeyView> listed = keys.list(service.tenant(), service.id());

        assertThat(listed).extracting(ApiKeyView::prefix).isSorted().hasSize(3);
    }

    @Test
    void aServiceWithoutKeysListsNone() {
        Service service = newService();

        assertThat(keys.list(service.tenant(), service.id())).isEmpty();
    }

    @Test
    void listingAServiceOfAnotherTenantOrAnUnknownServiceIsRefused() {
        Service own = newService();
        Service other = newService();
        newKey(other);

        for (UUID service : List.of(other.id(), UUID.randomUUID())) {
            assertThatThrownBy(() -> keys.list(own.tenant(), service))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("unknown service");
        }
    }

    @Test
    void revokingByServiceRevokesThatServicesKeyOnce() {
        Service service = newService();
        NewApiKey key = newKey(service);
        clock.set(Instant.parse("2026-11-16T11:00:00.987654Z"));

        assertThat(keys.revoke(service.tenant(), service.id(), key.prefix())).isTrue();
        assertThat(keys.authenticate("Bearer " + key.key())).isEmpty();
        assertThat(keys.revoke(service.tenant(), service.id(), key.prefix())).isFalse();
        assertThat(keys.list(service.tenant(), service.id())).extracting(ApiKeyView::revokedAt)
                .containsExactly(Instant.parse("2026-11-16T11:00:00.987Z"));
    }

    @Test
    void revokingByServiceLeavesAKeyOfAnotherServiceOrTenantActive() {
        Service service = newService();
        Service sibling = new Service(service.tenant(),
                directory.createService(service.tenant(), "web").id());
        Service other = newService();
        NewApiKey siblings = newKey(sibling);
        NewApiKey others = newKey(other);

        assertThat(keys.revoke(service.tenant(), service.id(), siblings.prefix())).isFalse();
        assertThat(keys.revoke(service.tenant(), other.id(), others.prefix())).isFalse();
        assertThat(keys.revoke(service.tenant(), service.id(), others.prefix())).isFalse();
        assertThat(keys.authenticate("Bearer " + siblings.key())).isPresent();
        assertThat(keys.authenticate("Bearer " + others.key())).isPresent();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"wxk_", "wxk_unknown1", "wxk_abc' OR '1'='1"})
    void revokingByServiceAnUnknownOrMalformedPrefixRevokesNothing(String prefix) {
        Service service = newService();

        assertThat(keys.revoke(service.tenant(), service.id(), prefix)).isFalse();
    }

    @Test
    void theKeyAuthenticatesAsItsTenantAndService() {
        Service service = newService();
        NewApiKey key = newKey(service);

        assertThat(keys.authenticate("Bearer " + key.key()))
                .contains(new ApiKeyPrincipal(key.id(), key.prefix(), service.tenant(), service.id()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"bearer", "BEARER", "bEaReR"})
    void theSchemeIsCaseInsensitive(String scheme) {
        Service service = newService();
        NewApiKey key = newKey(service);

        assertThat(keys.authenticate(scheme + " " + key.key())).map(ApiKeyPrincipal::keyId).contains(key.id());
    }

    @Test
    void noHeaderIsRefused() {
        assertThat(keys.authenticate(null)).isEmpty();
    }

    /** Each header is built around a valid, active key, so only its form can be why it is refused. */
    @ParameterizedTest
    @MethodSource("otherForms")
    void anyOtherFormOfTheHeaderIsRefused(UnaryOperator<String> header) {
        Service service = newService();
        NewApiKey key = newKey(service);

        assertThat(keys.authenticate(header.apply(key.key()))).isEmpty();
    }

    static Stream<Named<UnaryOperator<String>>> otherForms() {
        return Stream.of(
                Named.of("empty", key -> ""),
                Named.of("the scheme alone", key -> "Bearer "),
                Named.of("the key alone", key -> key),
                Named.of("no space", key -> "Bearer" + key),
                Named.of("two spaces", key -> "Bearer  " + key),
                Named.of("a tab", key -> "Bearer\t" + key),
                Named.of("a leading space", key -> " Bearer " + key),
                Named.of("a trailing space", key -> "Bearer " + key + " "),
                Named.of("a trailing line break", key -> "Bearer " + key + "\n"),
                Named.of("scheme Basic", key -> "Basic " + key),
                Named.of("scheme Token", key -> "Token " + key),
                Named.of("scheme Bearers", key -> "Bearers " + key),
                Named.of("one character more", key -> "Bearer " + key + "A"),
                Named.of("one character less", key -> "Bearer " + key.substring(0, 46)),
                Named.of("padding", key -> "Bearer " + key + "="),
                Named.of("standard base64", key -> "Bearer " + key.substring(0, 46) + "+"),
                Named.of("WXK_ in capitals", key -> "Bearer WXK_" + key.substring(4)),
                Named.of("another start", key -> "Bearer rlx_" + key.substring(4)));
    }

    @Test
    void aWellFormedKeyThatWasNeverIssuedIsRefused() {
        assertThat(keys.authenticate("Bearer " + encoded(randomBytes()))).isEmpty();
    }

    @Test
    void aRevokedKeyIsRefusedAndStaysRevoked() {
        Service service = newService();
        NewApiKey key = newKey(service);
        clock.set(Instant.parse("2026-11-16T11:00:00.987654Z"));

        assertThat(keys.revoke(service.tenant(), key.prefix())).isTrue();
        assertThat(keys.authenticate("Bearer " + key.key())).isEmpty();
        assertThat(keys.revoke(service.tenant(), key.prefix())).isFalse();

        Timestamp revokedAt = ownerJdbc().sql("SELECT revoked_at FROM api_keys WHERE id = ?")
                .param(key.id()).query(Timestamp.class).single();
        assertThat(revokedAt.toInstant()).isEqualTo("2026-11-16T11:00:00.987Z");
    }

    @Test
    void revokingOneKeyLeavesTheServicesOtherKeys() {
        Service service = newService();
        NewApiKey revoked = newKey(service);
        NewApiKey kept = newKey(service);

        keys.revoke(service.tenant(), revoked.prefix());

        assertThat(keys.authenticate("Bearer " + kept.key())).map(ApiKeyPrincipal::keyId).contains(kept.id());
    }

    @Test
    void anotherTenantCannotRevokeTheKey() {
        Service owner = newService();
        Service other = newService();
        NewApiKey key = newKey(owner);

        assertThat(keys.revoke(other.tenant(), key.prefix())).isFalse();
        assertThat(keys.authenticate("Bearer " + key.key())).isPresent();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"wxk_", "wxk_unknown1", "wxk_abc' OR '1'='1"})
    void revokingAnUnknownOrMalformedPrefixRevokesNothing(String prefix) {
        Service service = newService();

        assertThat(keys.revoke(service.tenant(), prefix)).isFalse();
    }

    @Test
    void aServiceOfAnotherTenantOrAnUnknownServiceIsRefused() {
        Service own = newService();
        Service other = newService();

        for (UUID service : List.of(other.id(), UUID.randomUUID())) {
            assertThatThrownBy(() -> keys.create(own.tenant(), service))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("unknown service");
        }
        assertThatThrownBy(() -> keys.create(UUID.randomUUID(), own.id()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unknown service");
        assertThat(keyCount(own.tenant())).isZero();
    }

    /**
     * The prefix is unique across tenants. A prefix already taken (here by another tenant's key) is retried with
     * new random bytes. The colliding attempt shares only the first six bytes, the eight characters after
     * {@code wxk_}, so it is the prefix that collides, not the whole key.
     */
    @Test
    void aPrefixAlreadyTakenIsRetriedWithNewRandomBytes() {
        byte[] first = randomBytes();
        byte[] samePrefix = randomBytes();
        System.arraycopy(first, 0, samePrefix, 0, 6);
        byte[] fresh = randomBytes();
        ApiKeys issuing = new ApiKeys(jdbc, scope, directory, clock, limits, randomReturning(first, samePrefix, fresh));
        Service a = newService();
        Service b = newService();

        NewApiKey taken = issuing.create(a.tenant(), a.id());
        NewApiKey retried = issuing.create(b.tenant(), b.id());

        assertThat(taken.key()).isEqualTo(encoded(first));
        assertThat(encoded(samePrefix)).startsWith(taken.prefix()).isNotEqualTo(taken.key());
        assertThat(retried.key()).isEqualTo(encoded(fresh));
        assertThat(keys.authenticate("Bearer " + retried.key())).map(ApiKeyPrincipal::tenantId).contains(b.tenant());
        assertThat(keyCount(b.tenant())).isOne();
    }

    @Test
    void afterFiveTakenPrefixesCreateGivesUpAndWritesNothing() {
        byte[] first = randomBytes();
        ApiKeys issuing = new ApiKeys(jdbc, scope, directory, clock, limits,
                randomReturning(first, first, first, first, first, first));
        Service a = newService();
        Service b = newService();
        issuing.create(a.tenant(), a.id());

        assertThatThrownBy(() -> issuing.create(b.tenant(), b.id()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("no unused key prefix after 5 attempts");
        assertThat(keyCount(b.tenant())).isZero();
    }

    private long keyCount(UUID tenant) {
        return ownerJdbc().sql("SELECT count(*) FROM api_keys WHERE tenant_id = ?")
                .param(tenant).query(Long.class).single();
    }

    private static byte[] randomBytes() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private static String encoded(byte[] random) {
        return "wxk_" + Base64.getUrlEncoder().withoutPadding().encodeToString(random);
    }

    /** A random source that hands out the given values in turn. */
    private static SecureRandom randomReturning(byte[]... values) {
        Deque<byte[]> queue = new ArrayDeque<>(List.of(values));
        return new SecureRandom() {
            @Override
            public void nextBytes(byte[] bytes) {
                byte[] next = queue.removeFirst();
                System.arraycopy(next, 0, bytes, 0, bytes.length);
            }
        };
    }
}
