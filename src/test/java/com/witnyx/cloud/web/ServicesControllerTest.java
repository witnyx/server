package com.witnyx.cloud.web;

import com.witnyx.cloud.alert.AlertRecipients;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.radar.Finding;
import com.witnyx.cloud.tenant.ServiceInfo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.http.HttpResponse;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

import static com.witnyx.cloud.web.ApiRequests.accepting;
import static com.witnyx.cloud.web.ApiRequests.json;
import static com.witnyx.cloud.web.ApiRequests.time;
import static com.witnyx.cloud.web.ApiRequests.withoutCsrfHeader;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The services, the alert switch and a service's timeline (plan C5A, interface 4, rulings 13 and 16 and amendments
 * A12, A33 and A35), through {@link WebSession} against real evidence written by {@link EvidenceFixtures}.
 */
class ServicesControllerTest extends WebTest {

    private static final String BAD_NAME = "{\"error\":{\"code\":\"bad_request\",\"message\":\"service name must "
            + "match ^[a-z0-9][a-z0-9-]{0,62}$\"}}";
    private static final String NAME_TAKEN = "{\"error\":{\"code\":\"name_taken\",\"message\":\"the name is already "
            + "taken\"}}";
    private static final String NOT_VALID = "{\"error\":{\"code\":\"bad_request\",\"message\":\"the request is not "
            + "valid\"}}";
    private static final String PURL = "pkg:npm/services-controller-test@1.0.0";
    private static final String COMMIT = "4f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39";
    private static final Instant REPORTED_AT = Instant.parse("2026-11-16T07:10:00.250Z");

    @Autowired
    AlertRecipients recipients;

    @Autowired
    EvidenceLog evidence;

    private FindingEvidence events;

    @BeforeEach
    void setUp() {
        events = new FindingEvidence(evidence, directory, scope);
    }

    @Test
    void theListHoldsTheTenantsServicesByNameWithOpenFindingsAndTheLatestDeployOfEachEnvironment() {
        SignedIn person = signedIn();
        UUID tenant = person.tenant();
        UUID shop = directory.createService(tenant, "shop-api").id();
        UUID billing = directory.createService(tenant, "billing").id();
        UUID quiet = directory.createService(tenant, "zz-quiet").id();
        UUID other = newTenant().id();
        fixtures.deploy(other, directory.createService(other, "aa-theirs").id(), "production", PURL);

        DeployReceipt first = at(60, () -> fixtures.deploy(tenant, shop, "production", PURL));
        DeployReceipt staging = at(120, () -> fixtures.deploy(tenant, shop, "staging", PURL));
        DeployReceipt latest = at(180, () -> fixtures.deploy(tenant, shop, "production", PURL));
        at(240, () -> fixtures.upload(tenant, shop, metadata("production", "release"), EvidenceFixtures.sbom(PURL),
                null));
        at(300, () -> fixtures.upload(tenant, shop, metadata("preview", "release"), EvidenceFixtures.sbom(PURL),
                null));
        DeployReceipt billed = at(360, () -> fixtures.deploy(tenant, billing, "production", PURL));
        fixtures.openFinding(tenant, shop, "production", first.deployId(), 0, "CVE-2026-1001");
        Finding fixed = fixtures.openFinding(tenant, shop, "production", first.deployId(), 0, "CVE-2026-1002");
        events.closed(tenant, fixed.id(), latest.deployId(), EvidenceType.FIXED);
        Finding notAffected = fixtures.openFinding(tenant, shop, "production", first.deployId(), 0, "CVE-2026-1003");
        events.notAffected(tenant, notAffected.id(), latest.deployId());
        Finding acknowledged = fixtures.openFinding(tenant, shop, "production", first.deployId(), 0,
                "CVE-2026-1004");
        UUID message = events.alert(tenant, person.actor(), "accepted", "new", acknowledged.id());
        events.acknowledged(tenant, acknowledged.id(), message, person.actor());
        fixtures.openFinding(tenant, billing, "production", billed.deployId(), 0, "CVE-2026-1005");

        HttpResponse<String> answer = person.session().get("/api/v1/services");

        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(answer.headers().firstValue("Content-Type")).hasValue("application/json");
        assertThat(answer.headers().firstValue("Cache-Control")).hasValueSatisfying(value -> assertThat(value)
                .contains("no-store"));
        assertThat(answer.body()).isEqualTo("{\"services\":["
                + "{\"id\":\"" + billing + "\",\"name\":\"billing\",\"createdAt\":\"" + time(TEST_START)
                + "\",\"openFindings\":1,\"environments\":[" + environment("production", billed) + "]},"
                + "{\"id\":\"" + shop + "\",\"name\":\"shop-api\",\"createdAt\":\"" + time(TEST_START)
                + "\",\"openFindings\":2,\"environments\":[" + environment("production", latest) + ","
                + environment("staging", staging) + "]},"
                + "{\"id\":\"" + quiet + "\",\"name\":\"zz-quiet\",\"createdAt\":\"" + time(TEST_START)
                + "\",\"openFindings\":0,\"environments\":[]}]}");
    }

    @Test
    void aNewTenantHasNoServices() {
        SignedIn person = signedIn();

        assertThat(person.session().get("/api/v1/services").body()).isEqualTo("{\"services\":[]}");
    }

    @Test
    void addingAServiceAnswers201WithItAndTheListThenHoldsIt() {
        SignedIn person = signedIn();
        clock.set(TEST_START.plusMillis(1234));

        HttpResponse<String> answer = person.session().send("POST", "/api/v1/services", "{\"name\":\"shop-api\"}");

        ServiceInfo added = directory.services(person.tenant()).getFirst();
        assertThat(answer.statusCode()).isEqualTo(201);
        assertThat(answer.headers().firstValue("Content-Type")).hasValue("application/json");
        assertThat(answer.body()).isEqualTo("{\"id\":\"" + added.id() + "\",\"name\":\"shop-api\",\"createdAt\":\""
                + time(TEST_START.plusMillis(1234)) + "\",\"openFindings\":0,\"environments\":[]}");
        assertThat(json(person.session().get("/api/v1/services")).get("services").get(0).get("id").asString())
                .isEqualTo(added.id().toString());
    }

    @Test
    void aNameTheTenantAlreadyUsesIs409AndAnotherTenantMayUseIt() {
        SignedIn person = signedIn();
        SignedIn other = signedIn();
        directory.createService(person.tenant(), "shop-api");

        HttpResponse<String> taken = person.session().send("POST", "/api/v1/services", "{\"name\":\"shop-api\"}");
        HttpResponse<String> theirs = other.session().send("POST", "/api/v1/services", "{\"name\":\"shop-api\"}");

        assertThat(taken.statusCode()).isEqualTo(409);
        assertThat(taken.body()).isEqualTo(NAME_TAKEN);
        assertThat(directory.services(person.tenant())).hasSize(1);
        assertThat(theirs.statusCode()).isEqualTo(201);
    }

    @Test
    void aNameThePatternRefusesAMissingNameOrABodyThatIsNotJsonIs400AndAddsNothing() {
        SignedIn person = signedIn();

        for (String body : List.of("{\"name\":\"\"}", "{\"name\":\"Shop\"}", "{\"name\":\"-shop\"}",
                "{\"name\":\"shop_api\"}", "{\"name\":\"shop api\"}", "{\"name\":\"" + "a".repeat(64) + "\"}",
                "{}", "{\"name\":null}")) {
            HttpResponse<String> answer = person.session().send("POST", "/api/v1/services", body);

            assertThat(answer.statusCode()).as(body).isEqualTo(400);
            assertThat(answer.body()).as(body).isEqualTo(BAD_NAME);
        }
        for (String body : List.of("not json", "[\"shop-api\"]", "null")) {
            HttpResponse<String> answer = person.session().send("POST", "/api/v1/services", body);

            assertThat(answer.statusCode()).as(body).isEqualTo(400);
            assertThat(answer.body()).as(body).isEqualTo(NOT_VALID);
        }
        assertThat(directory.services(person.tenant())).isEmpty();
    }

    /**
     * Amendment A35: another transaction holds the same name, not yet committed. The request's insert waits for it,
     * and once it commits the name is taken.
     */
    @Test
    void aNameAnotherRequestIsAddingAtTheSameMomentIs409() throws Exception {
        SignedIn person = signedIn();

        try (Connection first = DriverManager.getConnection(POSTGRES.getJdbcUrl(), APP_ROLE, APP_PASSWORD)) {
            first.setAutoCommit(false);
            try (PreparedStatement scope = first.prepareStatement("SELECT set_config('witnyx.tenant', ?, true)");
                 PreparedStatement insert = first.prepareStatement(
                         "INSERT INTO services (id, tenant_id, name, created_at) VALUES (?, ?, 'shop-api', ?)")) {
                scope.setString(1, person.tenant().toString());
                try (ResultSet ignored = scope.executeQuery()) {
                    insert.setObject(1, UUID.randomUUID());
                    insert.setObject(2, person.tenant());
                    insert.setObject(3, OffsetDateTime.ofInstant(TEST_START, ZoneOffset.UTC));
                    assertThat(insert.executeUpdate()).isEqualTo(1);
                }
            }
            CompletableFuture<HttpResponse<String>> second = CompletableFuture.supplyAsync(() ->
                    person.session().send("POST", "/api/v1/services", "{\"name\":\"shop-api\"}"));
            awaitOneSessionWaitingForALock(second);
            first.commit();

            HttpResponse<String> answer = second.get(30, TimeUnit.SECONDS);
            assertThat(answer.statusCode()).isEqualTo(409);
            assertThat(answer.body()).isEqualTo(NAME_TAKEN);
        }
        assertThat(directory.services(person.tenant())).hasSize(1);
    }

    @Test
    void oneServiceAnswersItsDetailsAndThePersonsAlertSwitch() {
        SignedIn person = signedIn();
        UUID shop = directory.createService(person.tenant(), "shop-api").id();
        DeployReceipt deploy = at(60, () -> fixtures.deploy(person.tenant(), shop, "production", PURL));
        fixtures.openFinding(person.tenant(), shop, "production", deploy.deployId(), 0, "CVE-2026-2001");

        HttpResponse<String> answer = person.session().get("/api/v1/services/" + shop);

        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(answer.body()).isEqualTo("{\"id\":\"" + shop + "\",\"name\":\"shop-api\",\"createdAt\":\""
                + time(TEST_START) + "\",\"openFindings\":1,\"environments\":[" + environment("production", deploy)
                + "],\"alerts\":\"off\"}");
    }

    @Test
    void anotherTenantsServiceOrAnUnknownIdIs404AndAMalformedIdIs400() {
        SignedIn person = signedIn();
        SignedIn other = signedIn();
        UUID theirs = directory.createService(other.tenant(), "shop-api").id();
        fixtures.deploy(other.tenant(), theirs, "production", PURL);

        for (UUID service : List.of(theirs, UUID.randomUUID())) {
            for (String path : List.of("/api/v1/services/" + service, "/api/v1/services/" + service + "/timeline")) {
                HttpResponse<String> answer = person.session().get(path);

                assertThat(answer.statusCode()).as(path).isEqualTo(404);
                assertThat(answer.body()).as(path).isEqualTo(WebSecurityTest.NOT_FOUND);
            }
            for (String method : List.of("PUT", "DELETE")) {
                HttpResponse<String> answer = person.session().send(method,
                        "/api/v1/services/" + service + "/alert-subscription", null);

                assertThat(answer.statusCode()).as(method).isEqualTo(404);
                assertThat(answer.body()).as(method).isEqualTo(WebSecurityTest.NOT_FOUND);
            }
        }
        for (String path : List.of("/api/v1/services/not-a-uuid", "/api/v1/services/not-a-uuid/timeline")) {
            HttpResponse<String> answer = person.session().get(path);

            assertThat(answer.statusCode()).as(path).isEqualTo(400);
            assertThat(answer.body()).as(path).isEqualTo(NOT_VALID);
        }
        assertThat(recipients.forService(other.tenant(), theirs)).isEmpty();
    }

    @Test
    void theAlertSwitchTurnsThePersonsOwnAlertsForTheServiceOnAndOff() {
        SignedIn person = signedIn();
        UUID shop = directory.createService(person.tenant(), "shop-api").id();
        UUID billing = directory.createService(person.tenant(), "billing").id();
        String switchPath = "/api/v1/services/" + shop + "/alert-subscription";

        HttpResponse<String> on = person.session().send("PUT", switchPath, null);
        HttpResponse<String> again = person.session().send("PUT", switchPath, null);

        assertThat(on.statusCode()).isEqualTo(204);
        assertThat(on.body()).isEmpty();
        assertThat(again.statusCode()).isEqualTo(204);
        assertThat(alerts(person, shop)).isEqualTo("on");
        assertThat(alerts(person, billing)).isEqualTo("off");
        assertThat(recipients.forService(person.tenant(), shop)).containsExactly(person.actor());
        assertThat(recipients.forService(person.tenant(), billing)).isEmpty();

        HttpResponse<String> off = person.session().send("DELETE", switchPath, null);
        HttpResponse<String> offAgain = person.session().send("DELETE", switchPath, null);

        assertThat(off.statusCode()).isEqualTo(204);
        assertThat(offAgain.statusCode()).isEqualTo(204);
        assertThat(alerts(person, shop)).isEqualTo("off");
        assertThat(recipients.forService(person.tenant(), shop)).isEmpty();
    }

    /** Ruling 16: a row for every service shows as such, and only the admin commands take it away. */
    @Test
    void aRecipientForAllServicesShowsAllServicesAndTurningTheServiceOffLeavesIt() {
        SignedIn person = signedIn();
        UUID shop = directory.createService(person.tenant(), "shop-api").id();
        recipients.add(person.tenant(), person.actor(), null);

        assertThat(alerts(person, shop)).isEqualTo("all-services");
        assertThat(person.session().send("PUT", "/api/v1/services/" + shop + "/alert-subscription", null)
                .statusCode()).isEqualTo(204);
        assertThat(person.session().send("DELETE", "/api/v1/services/" + shop + "/alert-subscription", null)
                .statusCode()).isEqualTo(204);

        assertThat(alerts(person, shop)).isEqualTo("all-services");
        assertThat(recipients.forService(person.tenant(), shop)).containsExactly(person.actor());
        assertThat(recipients.isRecipient(person.tenant(), person.actor(), shop)).isFalse();
    }

    @Test
    void anotherPersonsSwitchIsTheirOwn() {
        SignedIn person = signedIn();
        SignedIn colleague = signedIn(person.tenant());
        UUID shop = directory.createService(person.tenant(), "shop-api").id();

        person.session().send("PUT", "/api/v1/services/" + shop + "/alert-subscription", null);

        assertThat(alerts(person, shop)).isEqualTo("on");
        assertThat(alerts(colleague, shop)).isEqualTo("off");
        assertThat(colleague.session().send("DELETE", "/api/v1/services/" + shop + "/alert-subscription", null)
                .statusCode()).isEqualTo(204);
        assertThat(recipients.forService(person.tenant(), shop)).containsExactly(person.actor());
    }

    @Test
    void theTimelineListsTheServicesDeploysAndUploadGapsNewestFirst() {
        SignedIn person = signedIn();
        UUID tenant = person.tenant();
        UUID shop = directory.createService(tenant, "shop-api").id();
        UUID billing = directory.createService(tenant, "billing").id();
        Instant failedAt = TEST_START.minus(Duration.ofHours(1));

        DeployReceipt reported = at(60, () -> fixtures.upload(tenant, shop, "{\"uploadVersion\":1,\"environment\":"
                + "\"production\",\"event\":\"deploy\",\"commit\":\"" + COMMIT + "\",\"reportedAt\":\""
                + REPORTED_AT + "\",\"client\":{\"name\":\"witnyx\",\"version\":\"0.1.0\"}}",
                resource("cyclonedx-small.json"), resource("cyclonedx-small-report.json")));
        at(90, () -> fixtures.deploy(tenant, billing, "production", PURL));
        DeployReceipt afterGap = at(120, () -> fixtures.gap(tenant, shop, "staging", "timeout", failedAt, PURL));
        DeployReceipt release = at(180, () -> fixtures.upload(tenant, shop, metadata("production", "release"),
                resource("spdx-2.3-small.json"), null));
        String prefix = fixtures.key(tenant, shop).prefix();

        HttpResponse<String> answer = person.session().get("/api/v1/services/" + shop + "/timeline");

        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(answer.body()).isEqualTo("{\"events\":["
                + deployEvent(release, "production", "release", null, null, "spdx", false, prefix) + ","
                + deployEvent(afterGap, "staging", "deploy", null, null, "cyclonedx", false, prefix) + ","
                + "{\"seq\":" + (afterGap.evidenceSeq() - 1) + ",\"recordedAt\":\"" + time(afterGap.receivedAt())
                + "\",\"kind\":\"upload_gap\",\"deploy\":null,\"gap\":{\"environment\":\"staging\",\"event\":"
                + "\"deploy\",\"commit\":null,\"failedAt\":\"" + time(failedAt) + "\",\"reason\":\"timeout\"}},"
                + deployEvent(reported, "production", "deploy", COMMIT, REPORTED_AT, "cyclonedx", true, prefix)
                + "],\"nextBefore\":null}");
    }

    @Test
    void theTimelineComesInPagesBelowBefore() {
        SignedIn person = signedIn();
        UUID shop = directory.createService(person.tenant(), "shop-api").id();
        List<Long> seqs = new ArrayList<>();
        for (int i = 1; i <= 5; i++) {
            seqs.add(at(60 * i, () -> fixtures.deploy(person.tenant(), shop, "production", PURL)).evidenceSeq());
        }
        String path = "/api/v1/services/" + shop + "/timeline";

        assertThat(page(person, path + "?limit=2")).isEqualTo(new Page(List.of(seqs.get(4), seqs.get(3)),
                seqs.get(3)));
        assertThat(page(person, path + "?limit=2&before=" + seqs.get(3))).isEqualTo(new Page(
                List.of(seqs.get(2), seqs.get(1)), seqs.get(1)));
        assertThat(page(person, path + "?limit=2&before=" + seqs.get(1))).isEqualTo(new Page(List.of(seqs.get(0)),
                null));
        assertThat(page(person, path + "?limit=5")).isEqualTo(new Page(seqs.reversed(), null));
        assertThat(page(person, path)).isEqualTo(new Page(seqs.reversed(), null));
        assertThat(page(person, path + "?before=" + seqs.get(0))).isEqualTo(new Page(List.of(), null));
    }

    @Test
    void aLimitOutside1To200OrABeforeBelow1Is400() {
        SignedIn person = signedIn();
        UUID shop = directory.createService(person.tenant(), "shop-api").id();
        String path = "/api/v1/services/" + shop + "/timeline";

        for (String query : List.of("?limit=0", "?limit=201", "?limit=-1")) {
            HttpResponse<String> answer = person.session().get(path + query);

            assertThat(answer.statusCode()).as(query).isEqualTo(400);
            assertThat(answer.body()).as(query).isEqualTo("{\"error\":{\"code\":\"bad_request\",\"message\":"
                    + "\"limit must be 1 to 200\"}}");
        }
        for (String query : List.of("?before=0", "?before=-5")) {
            HttpResponse<String> answer = person.session().get(path + query);

            assertThat(answer.statusCode()).as(query).isEqualTo(400);
            assertThat(answer.body()).as(query).isEqualTo("{\"error\":{\"code\":\"bad_request\",\"message\":"
                    + "\"before must be 1 or more\"}}");
        }
        for (String query : List.of("?limit=ten", "?before=x")) {
            HttpResponse<String> answer = person.session().get(path + query);

            assertThat(answer.statusCode()).as(query).isEqualTo(400);
            assertThat(answer.body()).as(query).isEqualTo(NOT_VALID);
        }
        assertThat(page(person, path + "?limit=1")).isEqualTo(new Page(List.of(), null));
        assertThat(page(person, path + "?limit=200")).isEqualTo(new Page(List.of(), null));
    }

    @Test
    void signedOutEveryAddressIs401AndChangesNothing() {
        SignedIn person = signedIn();
        UUID shop = directory.createService(person.tenant(), "shop-api").id();
        WebSession out = WebSession.signedOut(port);

        for (String path : List.of("/api/v1/services", "/api/v1/services/" + shop,
                "/api/v1/services/" + shop + "/timeline")) {
            HttpResponse<String> answer = out.get(path);

            assertThat(answer.statusCode()).as(path).isEqualTo(401);
            assertThat(answer.body()).as(path).isEqualTo(WebSecurityTest.SIGNED_OUT);
        }
        assertThat(out.cookie(WebSecurity.CSRF_COOKIE)).as("the CSRF cookie, from the answers above").isNotNull();
        for (String[] change : List.of(new String[] {"POST", "/api/v1/services", "{\"name\":\"billing\"}"},
                new String[] {"PUT", "/api/v1/services/" + shop + "/alert-subscription", null},
                new String[] {"DELETE", "/api/v1/services/" + shop + "/alert-subscription", null})) {
            HttpResponse<String> answer = out.send(change[0], change[1], change[2]);

            assertThat(answer.statusCode()).as(change[0]).isEqualTo(401);
            assertThat(answer.body()).as(change[0]).isEqualTo(WebSecurityTest.SIGNED_OUT);
        }
        assertThat(directory.services(person.tenant())).extracting(ServiceInfo::name).containsExactly("shop-api");
    }

    @Test
    void everyChangeNeedsTheCsrfTokenAndChangesNothingWithoutIt() {
        SignedIn person = signedIn();
        UUID shop = directory.createService(person.tenant(), "shop-api").id();
        recipients.add(person.tenant(), person.actor(), shop);

        for (String[] change : List.of(new String[] {"POST", "/api/v1/services", "{\"name\":\"billing\"}"},
                new String[] {"PUT", "/api/v1/services/" + shop + "/alert-subscription", null},
                new String[] {"DELETE", "/api/v1/services/" + shop + "/alert-subscription", null})) {
            HttpResponse<String> answer = withoutCsrfHeader(port, person.session(), change[0], change[1], change[2]);

            assertThat(answer.statusCode()).as(change[0]).isEqualTo(403);
            assertThat(answer.body()).as(change[0]).isEqualTo(WebSecurityTest.CSRF_REFUSED);
        }
        assertThat(directory.services(person.tenant())).extracting(ServiceInfo::name).containsExactly("shop-api");
        assertThat(recipients.isRecipient(person.tenant(), person.actor(), shop)).isTrue();
    }

    /** Amendment A2, signed in: a method an address does not take is the API's own {@code 405}. */
    @Test
    void aMethodTheAddressDoesNotTakeIs405() {
        SignedIn person = signedIn();
        UUID shop = directory.createService(person.tenant(), "shop-api").id();

        for (String[] request : List.of(new String[] {"PATCH", "/api/v1/services"},
                new String[] {"DELETE", "/api/v1/services/" + shop},
                new String[] {"POST", "/api/v1/services/" + shop + "/timeline"},
                new String[] {"GET", "/api/v1/services/" + shop + "/alert-subscription"})) {
            HttpResponse<String> answer = person.session().send(request[0], request[1], null);

            assertThat(answer.statusCode()).as(request[0] + " " + request[1]).isEqualTo(405);
            assertThat(answer.body()).as(request[1]).isEqualTo("{\"error\":{\"code\":\"method_not_allowed\","
                    + "\"message\":\"this method is not allowed at this address\"}}");
        }
    }

    /** Ruling 12: the API answers JSON only, and asking for anything else is the API's own {@code 406}. */
    @Test
    void askingForAnythingButJsonIs406() {
        SignedIn person = signedIn();
        UUID shop = directory.createService(person.tenant(), "shop-api").id();

        for (String path : List.of("/api/v1/services", "/api/v1/services/" + shop,
                "/api/v1/services/" + shop + "/timeline")) {
            HttpResponse<String> answer = accepting(port, person.session(), path, "text/html");

            assertThat(answer.statusCode()).as(path).isEqualTo(406);
            assertThat(answer.headers().firstValue("Content-Type")).as(path).hasValue("application/json");
            assertThat(answer.body()).as(path).isEqualTo("{\"error\":{\"code\":\"not_acceptable\",\"message\":"
                    + "\"this address answers application/json only\"}}");
        }
    }

    /** What the timeline's pages hold: the events' seqs and the next page's {@code before}. */
    private record Page(List<Long> seqs, Long nextBefore) {
    }

    private Page page(SignedIn person, String path) {
        HttpResponse<String> answer = person.session().get(path);
        assertThat(answer.statusCode()).as(path).isEqualTo(200);
        List<Long> seqs = new ArrayList<>();
        json(answer).get("events").forEach(event -> seqs.add(event.get("seq").asLong()));
        JsonNode next = json(answer).get("nextBefore");
        return new Page(seqs, next.isNull() ? null : next.asLong());
    }

    private String alerts(SignedIn person, UUID service) {
        return json(person.session().get("/api/v1/services/" + service)).get("alerts").asString();
    }

    /** Runs {@code upload} with the clock {@code seconds} after the test's start. */
    private <T> T at(int seconds, Supplier<T> upload) {
        clock.set(TEST_START.plusSeconds(seconds));
        return upload.get();
    }

    private static String metadata(String environment, String event) {
        return "{\"uploadVersion\":1,\"environment\":\"" + environment + "\",\"event\":\"" + event + "\"}";
    }

    private static String environment(String name, DeployReceipt deploy) {
        return "{\"name\":\"" + name + "\",\"lastDeployAt\":\"" + time(deploy.receivedAt()) + "\",\"lastDeploySeq\":"
                + deploy.evidenceSeq() + "}";
    }

    private static String deployEvent(DeployReceipt deploy, String environment, String event, String commit,
                                      Instant reportedAt, String format, boolean report, String prefix) {
        return "{\"seq\":" + deploy.evidenceSeq() + ",\"recordedAt\":\"" + time(deploy.receivedAt())
                + "\",\"kind\":\"deploy\",\"deploy\":{\"id\":\"" + deploy.deployId() + "\",\"environment\":\""
                + environment + "\",\"event\":\"" + event + "\",\"commit\":"
                + (commit == null ? "null" : "\"" + commit + "\"") + ",\"reportedAt\":"
                + (reportedAt == null ? "null" : "\"" + time(reportedAt) + "\"") + ",\"sbomFormat\":\"" + format
                + "\",\"components\":" + deploy.components() + ",\"report\":" + report + ",\"apiKeyPrefix\":\""
                + prefix + "\"},\"gap\":null}";
    }

    private static byte[] resource(String name) {
        try (InputStream in = ServicesControllerTest.class.getResourceAsStream("/sbom/" + name)) {
            if (in == null) {
                throw new IllegalStateException("no test resource " + name);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Waits, without sleeping, until one session of the application role waits for a lock. */
    private static void awaitOneSessionWaitingForALock(CompletableFuture<?> waiter) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        while (ownerJdbc().sql("""
                        SELECT count(*) FROM pg_stat_activity WHERE usename = ? AND wait_event_type = 'Lock'""")
                .param(APP_ROLE).query(Long.class).single() == 0) {
            assertThat(waiter).as("the second request ended before it waited").isNotDone();
            assertThat(System.nanoTime()).as("the second request never waited").isLessThan(deadline);
            Thread.onSpinWait();
        }
    }
}
