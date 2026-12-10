package com.witnyx.cloud.web;

import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.tenant.LimitReachedException;
import com.witnyx.cloud.tenant.TenantDirectory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;

import java.net.http.HttpResponse;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The caps of plan M9d (scan F13 and F14) through the web app, with small limits: 3 services per tenant, 2 active
 * keys per service and 4 new keys per tenant in 24 hours. The database holds the counts, so a tenant's own rows are
 * the only ones each test reads.
 */
@ExtendWith(OutputCaptureExtension.class)
@TestPropertySource(properties = {
        "witnyx.limits.services-per-tenant=3",
        "witnyx.limits.active-keys-per-service=2",
        "witnyx.limits.new-keys-per-day=4"})
class LimitReachedTest extends WebTest {

    private static final String SERVICES_FULL = "{\"error\":{\"code\":\"limit_reached\",\"message\":\"this workspace "
            + "has reached its limit of 3 services\"}}";
    private static final String ACTIVE_FULL = "{\"error\":{\"code\":\"limit_reached\",\"message\":\"this service has "
            + "reached its limit of 2 active keys\"}}";
    private static final String DAY_FULL = "{\"error\":{\"code\":\"limit_reached\",\"message\":\"this workspace has "
            + "reached its limit of 4 new keys in 24 hours\"}}";

    @Autowired
    ApiKeys keys;

    private static String keysPath(UUID service) {
        return "/api/v1/services/" + service + "/keys";
    }

    @Test
    void theServiceOverTheCapIs409LimitReachedAndAddsNothing() {
        SignedIn person = signedIn();
        for (String name : List.of("one", "two", "three")) {
            assertThat(person.session().send("POST", "/api/v1/services", "{\"name\":\"" + name + "\"}")
                    .statusCode()).isEqualTo(201);
        }

        HttpResponse<String> refused = person.session().send("POST", "/api/v1/services", "{\"name\":\"four\"}");

        assertThat(refused.statusCode()).isEqualTo(409);
        assertThat(refused.body()).isEqualTo(SERVICES_FULL);
        assertThat(directory.services(person.tenant())).hasSize(3);
        assertThat(signedIn().session().send("POST", "/api/v1/services", "{\"name\":\"one\"}").statusCode())
                .as("another tenant has its own count").isEqualTo(201);
    }

    /** The refusal writes its own paced line, with the tenant's id, the count, the limit and the setting. */
    @Test
    void theRefusalWritesOnePacedLineWithTheTenantsIdTheNumbersAndTheSetting(CapturedOutput output) {
        SignedIn person = signedIn();
        for (String name : List.of("one", "two", "three")) {
            person.session().send("POST", "/api/v1/services", "{\"name\":\"" + name + "\"}");
        }
        // the pacer belongs to the shared application, which earlier tests refused through
        clock.advance(Duration.ofMinutes(2));
        int before = output.getAll().length();

        person.session().send("POST", "/api/v1/services", "{\"name\":\"four\"}");
        person.session().send("POST", "/api/v1/services", "{\"name\":\"five\"}");

        assertThat(output.getAll().substring(before).lines()
                .filter(line -> line.contains("requests answered 409 limit_reached")).toList())
                .singleElement().asString().contains(" WARN ").containsPattern("web: tenant " + person.tenant()
                        + " has 3 of the 3 its limit allows \\(witnyx.limits.services-per-tenant\\); requests "
                        + "answered 409 limit_reached since the last such line: [1-9][0-9]*$")
                .doesNotContain("four").doesNotContain("five");
    }

    @Test
    void theAdminPathIsBoundToo() {
        UUID tenant = newTenant().id();
        for (String name : List.of("one", "two", "three")) {
            directory.createService(tenant, name);
        }

        assertThatThrownBy(() -> directory.createService(tenant, "four"))
                .isInstanceOf(LimitReachedException.class)
                .hasMessage("this workspace has reached its limit of 3 services");
        assertThat(directory.services(tenant)).hasSize(3);
    }

    /**
     * Two requests at 2 of 3 services, both held at the tenant's advisory lock until the test lets them go: without
     * the lock both pass the count and the tenant has 4 services.
     */
    @Test
    void twoCreatesAtTheCapLeaveExactlyTheCap() throws Exception {
        SignedIn person = signedIn();
        directory.createService(person.tenant(), "one");
        directory.createService(person.tenant(), "two");

        try (Connection holder = DriverManager.getConnection(POSTGRES.getJdbcUrl(), APP_ROLE, APP_PASSWORD)) {
            holdLock(holder, TenantDirectory.LOCK_SERVICES, person.tenant());
            CompletableFuture<HttpResponse<String>> first = CompletableFuture.supplyAsync(() ->
                    person.session().send("POST", "/api/v1/services", "{\"name\":\"three\"}"));
            CompletableFuture<HttpResponse<String>> second = CompletableFuture.supplyAsync(() ->
                    person.session().send("POST", "/api/v1/services", "{\"name\":\"four\"}"));
            awaitSessionsWaitingForALock(2, first, second);
            holder.commit();

            List<Integer> statuses = List.of(first.get(30, TimeUnit.SECONDS).statusCode(),
                    second.get(30, TimeUnit.SECONDS).statusCode());
            assertThat(statuses).containsExactlyInAnyOrder(201, 409);
        }
        assertThat(directory.services(person.tenant())).hasSize(3);
    }

    @Test
    void theKeyOverTheActiveCapIs409AndARevokeFreesAPlace() {
        SignedIn person = signedIn();
        UUID service = directory.createService(person.tenant(), "shop-api").id();
        NewApiKey first = keys.create(person.tenant(), service);
        keys.create(person.tenant(), service);

        HttpResponse<String> refused = person.session().send("POST", keysPath(service), null);

        assertThat(refused.statusCode()).isEqualTo(409);
        assertThat(refused.body()).isEqualTo(ACTIVE_FULL);
        assertThat(refused.headers().firstValue("Cache-Control")).hasValueSatisfying(value -> assertThat(value)
                .contains("no-store"));
        assertThat(keyRows(person.tenant())).isEqualTo(2);

        assertThat(keys.revoke(person.tenant(), service, first.prefix())).isTrue();

        assertThat(person.session().send("POST", keysPath(service), null).statusCode()).isEqualTo(201);
        assertThat(keyRows(person.tenant())).isEqualTo(3);
    }

    @Test
    void anotherServiceOfTheTenantHasItsOwnActiveCount() {
        SignedIn person = signedIn();
        UUID full = directory.createService(person.tenant(), "full").id();
        UUID other = directory.createService(person.tenant(), "other").id();
        keys.create(person.tenant(), full);
        keys.create(person.tenant(), full);

        assertThat(person.session().send("POST", keysPath(other), null).statusCode()).isEqualTo(201);
    }

    @Test
    void theKeyOverTheDayCapIs409UntilTheOldestIsAMoreThanADayOld() {
        SignedIn person = signedIn();
        UUID service = directory.createService(person.tenant(), "shop-api").id();
        UUID other = directory.createService(person.tenant(), "other").id();
        for (int i = 0; i < 4; i++) {
            NewApiKey made = keys.create(person.tenant(), i % 2 == 0 ? service : other);
            assertThat(keys.revoke(person.tenant(), made.prefix())).isTrue();
        }

        HttpResponse<String> refused = person.session().send("POST", keysPath(service), null);

        assertThat(refused.statusCode()).isEqualTo(409);
        assertThat(refused.body()).isEqualTo(DAY_FULL);
        clock.advance(Duration.ofHours(23).plusMinutes(59));
        assertThat(person.session().send("POST", keysPath(other), null).statusCode())
                .as("the count is the tenant's, not the service's").isEqualTo(409);
        clock.advance(Duration.ofMinutes(1));
        assertThat(person.session().send("POST", keysPath(service), null).statusCode())
                .as("keys exactly 24 hours old are not counted").isEqualTo(201);
        assertThat(signedIn().session().send("POST", "/api/v1/services", "{\"name\":\"shop-api\"}")
                .statusCode()).as("another tenant's count is its own").isEqualTo(201);
    }

    @Test
    void twoKeysAtTheActiveCapLeaveExactlyTheCap() throws Exception {
        SignedIn person = signedIn();
        UUID service = directory.createService(person.tenant(), "shop-api").id();
        keys.create(person.tenant(), service);

        try (Connection holder = DriverManager.getConnection(POSTGRES.getJdbcUrl(), APP_ROLE, APP_PASSWORD)) {
            holdLock(holder, ApiKeys.LOCK_KEYS, person.tenant());
            CompletableFuture<HttpResponse<String>> first = CompletableFuture.supplyAsync(() ->
                    person.session().send("POST", keysPath(service), null));
            CompletableFuture<HttpResponse<String>> second = CompletableFuture.supplyAsync(() ->
                    person.session().send("POST", keysPath(service), null));
            awaitSessionsWaitingForALock(2, first, second);
            holder.commit();

            List<Integer> statuses = List.of(first.get(30, TimeUnit.SECONDS).statusCode(),
                    second.get(30, TimeUnit.SECONDS).statusCode());
            assertThat(statuses).containsExactlyInAnyOrder(201, 409);
        }
        assertThat(keyRows(person.tenant())).isEqualTo(2);
    }

    private static void holdLock(Connection holder, int lockClass, UUID tenant) throws Exception {
        holder.setAutoCommit(false);
        try (PreparedStatement lock = holder.prepareStatement("SELECT pg_advisory_xact_lock(?, ?)")) {
            lock.setInt(1, lockClass);
            lock.setInt(2, tenant.hashCode());
            try (ResultSet ignored = lock.executeQuery()) {
                assertThat(ignored.next()).isTrue();
            }
        }
    }

    private static long keyRows(UUID tenant) {
        return ownerJdbc().sql("SELECT count(*) FROM api_keys WHERE tenant_id = ?")
                .param(tenant).query(Long.class).single();
    }

    /** Waits, without sleeping, until {@code count} sessions of the application role wait for a lock. */
    private static void awaitSessionsWaitingForALock(int count, CompletableFuture<?>... requests) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        while (ownerJdbc().sql("""
                        SELECT count(*) FROM pg_stat_activity WHERE usename = ? AND wait_event_type = 'Lock'""")
                .param(APP_ROLE).query(Long.class).single() < count) {
            for (CompletableFuture<?> request : requests) {
                assertThat(request).as("a request ended before it waited").isNotDone();
            }
            assertThat(System.nanoTime()).as("the requests never waited").isLessThan(deadline);
            Thread.onSpinWait();
        }
    }
}
