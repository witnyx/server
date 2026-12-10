package com.witnyx.cloud.web;

import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeyView;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A service's upload keys through the web app's API (plan C5A, ruling 15 and interface 4): the list, a key made and
 * shown once, revocation, and the tenant's own services only.
 */
@ExtendWith(OutputCaptureExtension.class)
class KeysControllerTest extends WebTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String KEY = "wxk_[A-Za-z0-9_-]{43}";
    private static final String PREFIX = "wxk_[A-Za-z0-9_-]{8}";

    @Autowired
    ApiKeys keys;

    @Autowired
    EvidenceLog evidenceLog;

    private UUID service(UUID tenant) {
        return directory.createService(tenant, "shop-api").id();
    }

    private static String keys(UUID service) {
        return "/api/v1/services/" + service + "/keys";
    }

    private static JsonNode json(HttpResponse<String> response) {
        return JSON.readTree(response.body());
    }

    private Optional<EvidenceEntry> head(UUID tenant) {
        long chain = directory.tenant(tenant).orElseThrow().evidenceChainId();
        return scope.call(tenant, () -> evidenceLog.head(chain));
    }

    /** Plan M9d (F14): revoked rows are never deleted, so the list shows the active keys and the 50 latest revoked. */
    @Test
    void theListHoldsTheActiveKeysAndOnlyTheFiftyMostRecentlyRevoked() {
        SignedIn person = signedIn();
        UUID service = service(person.tenant());
        Instant start = Instant.parse("2026-11-10T00:00:00Z");
        for (int i = 0; i < 60; i++) {
            ownerJdbc().sql("""
                            INSERT INTO api_keys (id, tenant_id, service_id, prefix, key_sha256, created_at, revoked_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?)""")
                    .params(UUID.randomUUID(), person.tenant(), service, String.format("wxk_old%05d", i),
                            ApiKeys.sha256("old-" + i), java.sql.Timestamp.from(start.plusSeconds(i)),
                            java.sql.Timestamp.from(start.plusSeconds(1000 + i)))
                    .update();
        }
        clock.set(Instant.parse("2026-11-16T00:00:00Z"));
        NewApiKey active = keys.create(person.tenant(), service);

        JsonNode listed = json(person.session().get(keys(service))).get("keys");

        assertThat(listed).hasSize(51);
        assertThat(listed.get(0).get("prefix").asString()).isEqualTo(active.prefix());
        assertThat(listed.get(0).get("revokedAt").isNull()).isTrue();
        assertThat(listed.get(1).get("prefix").asString()).isEqualTo("wxk_old00059");
        assertThat(listed.get(50).get("prefix").asString()).isEqualTo("wxk_old00010");
        assertThat(listed.toString()).doesNotContain("wxk_old00009");
    }

    @Test
    void aServicesKeysAreListedNewestFirstWithTheirTimesAndNeverTheKey() {
        SignedIn person = signedIn();
        UUID service = service(person.tenant());
        clock.set(Instant.parse("2026-11-16T10:00:00Z"));
        NewApiKey older = keys.create(person.tenant(), service);
        clock.set(Instant.parse("2026-11-16T11:00:00.250Z"));
        NewApiKey newer = keys.create(person.tenant(), service);
        clock.set(Instant.parse("2026-11-16T12:00:00Z"));
        keys.revoke(person.tenant(), older.prefix());

        HttpResponse<String> listed = person.session().get(keys(service));

        assertThat(listed.statusCode()).isEqualTo(200);
        assertThat(listed.headers().firstValue("Content-Type")).hasValue("application/json");
        assertThat(listed.headers().firstValue("Cache-Control")).hasValueSatisfying(value -> assertThat(value)
                .contains("no-store"));
        assertThat(listed.body()).isEqualTo("{\"keys\":["
                + "{\"prefix\":\"" + newer.prefix() + "\",\"createdAt\":\"2026-11-16T11:00:00.250Z\","
                + "\"revokedAt\":null},"
                + "{\"prefix\":\"" + older.prefix() + "\",\"createdAt\":\"2026-11-16T10:00:00.000Z\","
                + "\"revokedAt\":\"2026-11-16T12:00:00.000Z\"}]}");
    }

    @Test
    void aServiceWithoutKeysListsNone() {
        SignedIn person = signedIn();

        HttpResponse<String> listed = person.session().get(keys(service(person.tenant())));

        assertThat(listed.statusCode()).isEqualTo(200);
        assertThat(listed.body()).isEqualTo("{\"keys\":[]}");
    }

    /**
     * Ruling 15: the key is in the one answer that makes it, {@code 201} with {@code Cache-Control: no-store}. It
     * uploads for the service, the list shows only its prefix, no log line holds it, and no evidence is written.
     */
    @Test
    void makingAKeyAnswersItOnceWithNoStore(CapturedOutput output) {
        SignedIn person = signedIn();
        UUID service = service(person.tenant());
        Optional<EvidenceEntry> before = head(person.tenant());

        HttpResponse<String> made = person.session().send("POST", keys(service), null);

        assertThat(made.statusCode()).isEqualTo(201);
        assertThat(made.headers().firstValue("Content-Type")).hasValue("application/json");
        assertThat(made.headers().allValues("Cache-Control")).containsExactly("no-store");
        JsonNode body = json(made);
        assertThat(body.propertyNames()).containsExactly("prefix", "key", "createdAt");
        String key = body.get("key").asString();
        assertThat(key).matches(KEY);
        assertThat(body.get("prefix").asString()).matches(PREFIX).isEqualTo(key.substring(0, 12));
        assertThat(body.get("createdAt").asString()).isEqualTo("2026-11-16T07:15:00.000Z");
        assertThat(keys.authenticate("Bearer " + key)).map(ApiKeyPrincipal::serviceId).contains(service);
        assertThat(keys.authenticate("Bearer " + key)).map(ApiKeyPrincipal::tenantId).contains(person.tenant());
        HttpResponse<String> listed = person.session().get(keys(service));
        assertThat(listed.body()).contains(key.substring(0, 12)).doesNotContain(key.substring(12));
        assertThat(output.getAll()).doesNotContain(key.substring(12));
        assertThat(head(person.tenant())).isEqualTo(before);
    }

    @Test
    void revokingAKeyAnswers204AndTheKeyNoLongerUploads() {
        SignedIn person = signedIn();
        UUID service = service(person.tenant());
        NewApiKey key = keys.create(person.tenant(), service);
        Optional<EvidenceEntry> before = head(person.tenant());
        clock.set(Instant.parse("2026-11-16T09:30:00Z"));

        HttpResponse<String> revoked = person.session().send("DELETE", keys(service) + "/" + key.prefix(), null);

        assertThat(revoked.statusCode()).isEqualTo(204);
        assertThat(revoked.body()).isEmpty();
        assertThat(keys.authenticate("Bearer " + key.key())).isEmpty();
        assertThat(keys.list(person.tenant(), service))
                .containsExactly(new ApiKeyView(key.prefix(), TEST_START, Instant.parse("2026-11-16T09:30:00Z")));
        assertThat(head(person.tenant())).isEqualTo(before);
    }

    @Test
    void revokingAgainOrAPrefixTheServiceDoesNotHaveIs404() {
        SignedIn person = signedIn();
        UUID service = service(person.tenant());
        NewApiKey key = keys.create(person.tenant(), service);
        assertThat(person.session().send("DELETE", keys(service) + "/" + key.prefix(), null).statusCode())
                .isEqualTo(204);

        for (String prefix : new String[] {key.prefix(), "wxk_unknown1", "not-a-prefix"}) {
            HttpResponse<String> answer = person.session().send("DELETE", keys(service) + "/" + prefix, null);

            assertThat(answer.statusCode()).as(prefix).isEqualTo(404);
            assertThat(answer.body()).isEqualTo(WebSecurityTest.NOT_FOUND);
        }
    }

    /** Ruling 15: revoking is per service; a key of the tenant's other service is not found through this one. */
    @Test
    void aKeyOfTheTenantsOtherServiceIs404AndStaysActive() {
        SignedIn person = signedIn();
        UUID service = service(person.tenant());
        UUID other = directory.createService(person.tenant(), "web").id();
        NewApiKey others = keys.create(person.tenant(), other);

        HttpResponse<String> answer = person.session().send("DELETE", keys(service) + "/" + others.prefix(), null);

        assertThat(answer.statusCode()).isEqualTo(404);
        assertThat(keys.authenticate("Bearer " + others.key())).isPresent();
    }

    /** A service of another tenant answers exactly as one that does not exist, and nothing changes there. */
    @Test
    void anotherTenantsServiceOrAnUnknownOneIs404() {
        SignedIn person = signedIn();
        UUID tenant = newTenant().id();
        UUID theirs = service(tenant);
        NewApiKey theirKey = keys.create(tenant, theirs);

        for (UUID service : new UUID[] {theirs, UUID.randomUUID()}) {
            HttpResponse<String> listed = person.session().get(keys(service));
            HttpResponse<String> made = person.session().send("POST", keys(service), null);
            HttpResponse<String> revoked = person.session().send("DELETE",
                    keys(service) + "/" + theirKey.prefix(), null);

            for (HttpResponse<String> answer : List.of(listed, made, revoked)) {
                assertThat(answer.statusCode()).isEqualTo(404);
                assertThat(answer.body()).isEqualTo(WebSecurityTest.NOT_FOUND);
            }
        }
        assertThat(keys.list(tenant, theirs)).extracting(ApiKeyView::prefix).containsExactly(theirKey.prefix());
        assertThat(keys.authenticate("Bearer " + theirKey.key())).isPresent();
    }

    @Test
    void aServiceIdThatIsNotAnIdIs400() {
        SignedIn person = signedIn();

        HttpResponse<String> answer = person.session().get("/api/v1/services/not-an-id/keys");

        assertThat(answer.statusCode()).isEqualTo(400);
        assertThat(json(answer).get("error").get("code").asString()).isEqualTo("bad_request");
    }

    /** Ruling 5: making or revoking a key needs the CSRF token; without it nothing changes. */
    @Test
    void makingOrRevokingAKeyWithoutTheCsrfTokenIs403() {
        SignedIn person = signedIn();
        UUID service = service(person.tenant());
        NewApiKey key = keys.create(person.tenant(), service);

        HttpResponse<String> made = WithoutCsrf.send(port, person.session(), "POST", keys(service), null, "");
        HttpResponse<String> revoked = WithoutCsrf.send(port, person.session(), "DELETE",
                keys(service) + "/" + key.prefix(), null, "");

        for (HttpResponse<String> answer : List.of(made, revoked)) {
            assertThat(answer.statusCode()).isEqualTo(403);
            assertThat(answer.body()).isEqualTo(WebSecurityTest.CSRF_REFUSED);
        }
        assertThat(keys.list(person.tenant(), service)).containsExactly(new ApiKeyView(key.prefix(), TEST_START,
                null));
    }

    @Test
    void signedOutTheKeysAre401() {
        UUID service = service(newTenant().id());

        HttpResponse<String> answer = WebSession.signedOut(port).get(keys(service));

        assertThat(answer.statusCode()).isEqualTo(401);
        assertThat(answer.body()).isEqualTo(WebSecurityTest.SIGNED_OUT);
    }
}
