package com.witnyx.cloud.tenant;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Tenants with their chains, services, and the list of tenants. Each test makes its own tenant under a random name. */
class TenantDirectoryTest extends DatabaseTest {

    private static final String BAD_TENANT_NAME =
            "tenant name must be 1 to 200 characters, not blank, without control characters";
    private static final String BAD_SERVICE_NAME = "service name must match ^[a-z0-9][a-z0-9-]{0,62}$";

    @Autowired
    TenantDirectory directory;

    @Autowired
    TenantScope scope;

    @Autowired
    MutableClock clock;

    @BeforeEach
    void resetClock() {
        clock.set(TEST_START);
    }

    private TenantInfo newTenant() {
        return directory.createTenant("Tenant " + UUID.randomUUID());
    }

    /**
     * Blank, too long, or holding a control, format, line or paragraph separator character, or a lone surrogate.
     * Null and the empty string come from {@code @NullAndEmptySource}.
     */
    static Stream<String> badNames() {
        return Stream.of(
                " ", "  ", "a".repeat(201),
                "Acme" + (char) 0x0A + "Ltd", "Acme" + (char) 0x00, "Acme" + (char) 0x1B + "[31m",
                "Acme" + (char) 0x202E + "dtL", "Acme" + (char) 0x200B, "Acme" + (char) 0x2028, "Acme" + (char) 0x2029,
                "Acme" + (char) 0xD800);
    }

    @Test
    void createTenantMakesTheTenantAndItsEmptyChainAtTheClocksTime() {
        clock.set(Instant.parse("2026-11-20T10:00:00.123456Z"));
        String name = "Acme GmbH " + UUID.randomUUID();

        TenantInfo tenant = directory.createTenant(name);

        assertThat(tenant.name()).isEqualTo(name);
        assertThat(tenant.createdAt()).isEqualTo(Instant.parse("2026-11-20T10:00:00.123Z"));
        Map<String, Object> chain = ownerJdbc().sql(
                        "SELECT kind, tenant_id, head_seq FROM evidence_chains WHERE id = ?")
                .param(tenant.evidenceChainId()).query().singleRow();
        assertThat(chain).containsEntry("kind", "tenant")
                .containsEntry("tenant_id", tenant.id())
                .containsEntry("head_seq", 0L);
        assertThat(directory.tenant(tenant.id())).contains(tenant);
    }

    @Test
    void eachTenantGetsItsOwnIdAndChain() {
        TenantInfo first = directory.createTenant("Same name");
        TenantInfo second = directory.createTenant("Same name");

        assertThat(second.id()).isNotEqualTo(first.id());
        assertThat(second.evidenceChainId()).isNotEqualTo(first.evidenceChainId());
    }

    @Test
    void namesKeepTheirCharactersAndCountCodePoints() {
        String twoHundredEmoji = Character.toString(0x1F600).repeat(200);
        String accented = "Z" + (char) 0x00FC + "rich Daten AG " + UUID.randomUUID();

        assertThat(directory.createTenant(twoHundredEmoji).name()).isEqualTo(twoHundredEmoji);
        TenantInfo tenant = directory.createTenant(accented);
        assertThat(directory.tenant(tenant.id())).hasValueSatisfying(t -> assertThat(t.name()).isEqualTo(accented));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @MethodSource("badNames")
    void badTenantNamesAreRefusedWithoutQuotingThem(String name) {
        assertThatThrownBy(() -> directory.createTenant(name))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage(BAD_TENANT_NAME);
    }

    @Test
    void anUnknownTenantIsNotFound() {
        UUID unknown = UUID.randomUUID();

        assertThat(directory.tenant(unknown)).isEmpty();
        assertThat(directory.services(unknown)).isEmpty();
    }

    /**
     * Services come in byte order: {@code api-z} before {@code apia}. The test image's default collation sorts
     * that way too; {@code COLLATE "C"} keeps it so on a database created with a locale that ignores hyphens.
     */
    @Test
    void servicesAreCreatedListedByNameAndLookedUp() {
        clock.set(Instant.parse("2026-11-20T11:00:00Z"));
        TenantInfo tenant = newTenant();

        ServiceInfo web = directory.createService(tenant.id(), "web");
        ServiceInfo apia = directory.createService(tenant.id(), "apia");
        ServiceInfo apiZ = directory.createService(tenant.id(), "api-z");
        ServiceInfo api = directory.createService(tenant.id(), "api");

        assertThat(web.tenantId()).isEqualTo(tenant.id());
        assertThat(web.createdAt()).isEqualTo(Instant.parse("2026-11-20T11:00:00Z"));
        assertThat(directory.services(tenant.id())).containsExactly(api, apiZ, apia, web);
        assertThat(directory.service(tenant.id(), web.id())).contains(web);
        assertThat(directory.service(tenant.id(), UUID.randomUUID())).isEmpty();
    }

    @Test
    void aServiceNameIsUsedOncePerTenant() {
        TenantInfo tenant = newTenant();
        TenantInfo other = newTenant();
        ServiceInfo first = directory.createService(tenant.id(), "checkout");

        assertThatThrownBy(() -> directory.createService(tenant.id(), "checkout"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("the tenant already has a service of that name");
        assertThat(directory.services(tenant.id())).containsExactly(first);
        assertThat(directory.createService(other.id(), "checkout").name()).isEqualTo("checkout");
    }

    @Test
    void anotherTenantsServiceIsNotFound() {
        TenantInfo tenant = newTenant();
        TenantInfo other = newTenant();
        ServiceInfo service = directory.createService(tenant.id(), "billing");

        assertThat(directory.service(other.id(), service.id())).isEmpty();
    }

    @Test
    void aServiceOfAnUnknownTenantIsRefused() {
        assertThatThrownBy(() -> directory.createService(UUID.randomUUID(), "api"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unknown tenant");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"-api", "Api", "api_v2", "api v2", "api.v2", "api/v2", "caf" + (char) 0x00E9,
            "api" + (char) 0x0A, "a123456789012345678901234567890123456789012345678901234567890123"})
    void badServiceNamesAreRefused(String name) {
        TenantInfo tenant = newTenant();

        assertThatThrownBy(() -> directory.createService(tenant.id(), name))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage(BAD_SERVICE_NAME);
        assertThat(directory.services(tenant.id())).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"0", "a-", "9-lives", "a12345678901234567890123456789012345678901234567890123456789012"})
    void serviceNamesUpToSixtyThreeCharactersAreAccepted(String name) {
        TenantInfo tenant = newTenant();

        assertThat(directory.createService(tenant.id(), name).name()).isEqualTo(name);
    }

    /**
     * Ruling 2: the radar lists every tenant outside any scope, through the definer function. Other classes' tenants
     * are listed too, so the test looks only for its own two, and checks the order: the database's, which is the
     * order of the IDs' text (byte order), not {@link UUID#compareTo}.
     */
    @Test
    void tenantIdsListsEveryTenantInIdOrderOutsideAnyScope() {
        TenantInfo first = newTenant();
        TenantInfo second = newTenant();

        List<UUID> ids = directory.tenantIds();

        assertThat(ids).contains(first.id(), second.id())
                .doesNotHaveDuplicates()
                .isSortedAccordingTo(Comparator.comparing(UUID::toString));
    }

    /** The definer function ignores the tenant setting: inside one tenant's scope it still lists the other. */
    @Test
    void tenantIdsIgnoresAScope() {
        TenantInfo first = newTenant();
        TenantInfo second = newTenant();

        assertThat(scope.call(first.id(), directory::tenantIds)).contains(first.id(), second.id());
    }
}
