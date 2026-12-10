package com.witnyx.cloud.web;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.ledger.LedgerStore;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.radar.Finding;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.core.report.TerminalText;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.JsonNode;

import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.Supplier;

import static com.witnyx.cloud.ledger.Observation.OBSERVED;
import static com.witnyx.cloud.ledger.Observation.RECONSTRUCTED;
import static com.witnyx.cloud.web.ApiRequests.json;
import static com.witnyx.cloud.web.ApiRequests.time;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The findings (plan C5A, interface 4, rulings 13 and 14 and amendments A11, A12 and A33), through
 * {@link WebSession} against real evidence: deploys and findings written by {@link EvidenceFixtures}, their later
 * entries by {@link FindingEvidence}, and ledger rows of this test's own packages and identifiers for known-when.
 * Its system entries name the source {@code findings-controller-test}, which no ledger parser reads and no coverage
 * counts; the artefacts they name are not stored, since known-when reads hashes only.
 */
class FindingsControllerTest extends WebTest {

    private static final String SOURCE = "findings-controller-test";
    private static final Instant OSV_AT = Instant.parse("2026-11-02T02:50:12.345Z");
    /** A pre-2025 KEV {@code dateAdded}: a calendar date, stored as 00:00 UTC. */
    private static final Instant DATE_ADDED = Instant.parse("2021-12-10T00:00:00Z");
    private static final String KEV_REF = "cisa-kev:dateAdded@2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f";
    /** Every version before 2.0.0. */
    private static final Map<String, Object> BEFORE_2 = Map.of("ranges", List.of(Map.of("type", "SEMVER",
            "events", List.of(Map.of("introduced", "0"), Map.of("fixed", "2.0.0")))), "versions", List.of());
    private static final String NOT_VALID = "{\"error\":{\"code\":\"bad_request\",\"message\":\"the request is not "
            + "valid\"}}";

    @Autowired
    EvidenceLog evidence;

    @Autowired
    FindingStore findingStore;

    @Autowired
    LedgerStore ledger;

    private FindingEvidence events;

    @BeforeEach
    void setUp() {
        events = new FindingEvidence(evidence, directory, scope);
    }

    @Test
    void theListHoldsTheOpenFindingsNewestOpenedFirstAndTheStateFilterTheOthers() {
        SignedIn person = signedIn();
        UUID tenant = person.tenant();
        UUID shop = directory.createService(tenant, "shop-api").id();
        UUID billing = directory.createService(tenant, "billing").id();
        String purl = purl();
        DeployReceipt shopDeploy = at(60, () -> fixtures.deploy(tenant, shop, "production", purl));
        DeployReceipt billingDeploy = at(60, () -> fixtures.deploy(tenant, billing, "staging", null, purl));
        Finding open = at(120, () -> fixtures.openFinding(tenant, shop, "production", shopDeploy.deployId(), 0,
                "CVE-2026-3001", "GHSA-aaaa-bbbb-cccc"));
        Finding exploited = at(180, () -> fixtures.openFinding(tenant, billing, "staging",
                billingDeploy.deployId(), 0, true, List.of("CVE-2026-3002")));
        Finding fixed = at(240, () -> fixtures.openFinding(tenant, shop, "production", shopDeploy.deployId(), 0,
                "CVE-2026-3003"));
        DeployReceipt closing = at(300, () -> fixtures.deploy(tenant, shop, "production", purl));
        at(310, () -> events.closed(tenant, fixed.id(), closing.deployId(), EvidenceType.FIXED));
        Finding acknowledged = at(360, () -> fixtures.openFinding(tenant, shop, "production",
                shopDeploy.deployId(), 0, "CVE-2026-3004"));
        UUID message = events.alert(tenant, person.actor(), "accepted", "new", acknowledged.id());
        events.acknowledged(tenant, acknowledged.id(), message, person.actor());
        Finding notAffected = at(420, () -> fixtures.openFinding(tenant, shop, "production",
                shopDeploy.deployId(), 0, "CVE-2026-3005"));
        events.notAffected(tenant, notAffected.id(), shopDeploy.deployId());
        Finding removed = at(480, () -> fixtures.openFinding(tenant, billing, "staging",
                billingDeploy.deployId(), 1, "CVE-2026-3006"));
        DeployReceipt removing = at(540, () -> fixtures.deploy(tenant, billing, "staging", purl));
        events.closed(tenant, removed.id(), removing.deployId(), EvidenceType.REMOVED);
        String shopName = "shop-api";

        HttpResponse<String> answer = person.session().get("/api/v1/findings");

        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(answer.headers().firstValue("Content-Type")).hasValue("application/json");
        assertThat(answer.body()).isEqualTo("{\"findings\":["
                + summary(notAffected, shopName, purl, "open", false, true, null) + ","
                + summary(acknowledged, shopName, purl, "acknowledged", false, false, null) + ","
                + summary(exploited, "billing", null, "open", true, false, null) + ","
                + summary(open, shopName, purl, "open", false, false, null) + "]}");
        assertThat(ids(person, "/api/v1/findings?state=open")).containsExactly(notAffected.id(), acknowledged.id(),
                exploited.id(), open.id());
        assertThat(person.session().get("/api/v1/findings?state=closed").body()).isEqualTo("{\"findings\":["
                + summary(removed, "billing", purl, "removed", false, false, removing.receivedAt()) + ","
                + summary(fixed, shopName, purl, "fixed", false, false, closing.receivedAt()) + "]}");
        assertThat(ids(person, "/api/v1/findings?state=all")).containsExactly(removed.id(), notAffected.id(),
                acknowledged.id(), fixed.id(), exploited.id(), open.id());
        assertThat(ids(person, "/api/v1/findings?service=" + shop)).containsExactly(notAffected.id(),
                acknowledged.id(), open.id());
        assertThat(ids(person, "/api/v1/findings?service=" + billing + "&state=all")).containsExactly(removed.id(),
                exploited.id());
    }

    /** Amendment A12: the radar marks a finding exploited after it opened, which no evidence entry records. */
    @Test
    void exploitedComesFromTheFindingsProjectionAtEachAnswer() {
        SignedIn person = signedIn();
        UUID shop = directory.createService(person.tenant(), "shop-api").id();
        DeployReceipt deploy = at(60, () -> fixtures.deploy(person.tenant(), shop, "production", purl()));
        Finding finding = at(120, () -> fixtures.openFinding(person.tenant(), shop, "production",
                deploy.deployId(), 0, "CVE-2026-3101"));

        boolean before = json(person.session().get("/api/v1/findings")).get("findings").get(0).get("exploited")
                .asBoolean();
        findingStore.markExploited(person.tenant(), finding.id(), TEST_START.plusSeconds(600), "cisa-kev");

        assertThat(before).isFalse();
        assertThat(json(person.session().get("/api/v1/findings")).get("findings").get(0).get("exploited")
                .asBoolean()).isTrue();
        assertThat(json(person.session().get("/api/v1/findings/" + finding.id())).get("finding").get("exploited")
                .asBoolean()).isTrue();
    }

    @Test
    void aStateOtherThanOpenClosedOrAllIs400AndAnotherTenantsServiceIs404() {
        SignedIn person = signedIn();
        SignedIn other = signedIn();
        UUID theirs = directory.createService(other.tenant(), "shop-api").id();
        DeployReceipt deploy = fixtures.deploy(other.tenant(), theirs, "production", purl());
        fixtures.openFinding(other.tenant(), theirs, "production", deploy.deployId(), 0, "CVE-2026-3201");

        for (String state : List.of("fixed", "OPEN", "any")) {
            HttpResponse<String> answer = person.session().get("/api/v1/findings?state=" + state);

            assertThat(answer.statusCode()).as(state).isEqualTo(400);
            assertThat(answer.body()).as(state).isEqualTo("{\"error\":{\"code\":\"bad_request\",\"message\":"
                    + "\"state must be open, closed or all\"}}");
        }
        for (UUID service : List.of(theirs, UUID.randomUUID())) {
            HttpResponse<String> answer = person.session().get("/api/v1/findings?service=" + service);

            assertThat(answer.statusCode()).isEqualTo(404);
            assertThat(answer.body()).isEqualTo(WebSecurityTest.NOT_FOUND);
        }
        HttpResponse<String> malformed = person.session().get("/api/v1/findings?service=shop-api");
        assertThat(malformed.statusCode()).isEqualTo(400);
        assertThat(malformed.body()).isEqualTo(NOT_VALID);
        assertThat(person.session().get("/api/v1/findings?state=all").body()).isEqualTo("{\"findings\":[]}");
    }

    @Test
    void oneFindingAnswersItsEntriesOldestFirstWithPeopleKnownWhenAndResponseTimes() {
        SignedIn person = signedIn();
        UUID tenant = person.tenant();
        UUID shop = directory.createService(tenant, "shop-api").id();
        String ana = identities.create(tenant, "Ana Lima", newEmail());
        String ben = identities.create(tenant, "Ben Okafor", newEmail());
        Vulnerable vulnerable = Vulnerable.next();
        vulnerable.record(this);
        DeployReceipt deploy = at(0, () -> fixtures.deploy(tenant, shop, "production", vulnerable.purl()));
        Finding finding = at(60, () -> fixtures.openFinding(tenant, shop, "production", deploy.deployId(), 0,
                true, List.of(vulnerable.cve())));
        clock.set(TEST_START.plus(Duration.ofMinutes(10)));
        UUID message = events.alert(tenant, ana, "accepted", "new", finding.id());
        events.alert(tenant, ben, "refused", "new", finding.id());
        EvidenceEntry acknowledged = at(40 * 60, () -> events.acknowledged(tenant, finding.id(), message, ana));
        EvidenceEntry notAffected = at(60 * 60, () -> events.notAffected(tenant, finding.id(), deploy.deployId()));
        DeployReceipt closing = at(120 * 60, () -> fixtures.deploy(tenant, shop, "production", vulnerable.purl()));
        EvidenceEntry fixed = at(121 * 60, () -> events.closed(tenant, finding.id(), closing.deployId(),
                EvidenceType.FIXED));
        long opened = finding.openedSeq();
        Instant alertedAt = TEST_START.plus(Duration.ofMinutes(10));

        HttpResponse<String> answer = person.session().get("/api/v1/findings/" + finding.id());

        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(answer.headers().firstValue("Content-Type")).hasValue("application/json");
        assertThat(answer.body()).isEqualTo("{\"finding\":"
                + summary(finding, "shop-api", vulnerable.purl(), "fixed", true, true, closing.receivedAt())
                + ",\"events\":["
                + event(opened, finding.openedAt(), "finding_opened", "system", null, "exploited when opened") + ","
                + event(opened + 1, alertedAt, "alert_sent", "person", "Ana Lima", "delivery accepted, reason new")
                + ","
                + event(opened + 2, alertedAt, "alert_sent", "person", "Ben Okafor", "delivery refused, reason new")
                + ","
                + event(acknowledged.seq(), acknowledged.recordedAt(), "alert_acknowledged", "person", "Ana Lima",
                        null) + ","
                + event(notAffected.seq(), notAffected.recordedAt(), "not_affected_recorded", "system", null,
                        "the report of deploy " + deploy.deployId() + " marks it not affected") + ","
                + event(fixed.seq(), fixed.recordedAt(), "fixed", "system", null, "by deploy " + closing.deployId())
                + "],\"knownWhen\":["
                + "{\"source\":\"cisa-kev\",\"kind\":\"listed\",\"at\":\"" + time(DATE_ADDED)
                + "\",\"dayPrecision\":true,\"grade\":\"reconstructed\"},"
                + "{\"source\":\"osv\",\"kind\":\"listed\",\"at\":\"" + time(OSV_AT)
                + "\",\"dayPrecision\":false,\"grade\":\"observed\"},"
                + "{\"source\":\"cisa-kev\",\"kind\":\"exploited\",\"at\":\"" + time(DATE_ADDED)
                + "\",\"dayPrecision\":true,\"grade\":\"reconstructed\"}],"
                + "\"response\":{\"firstAlertAt\":\"" + time(alertedAt) + "\",\"acknowledgedAt\":\""
                + time(acknowledged.recordedAt()) + "\",\"closedAt\":\"" + time(closing.receivedAt())
                + "\",\"timeToAcknowledge\":\"PT30M\",\"timeToFix\":\"PT1H50M\"}}");
    }

    @Test
    void anOpenFindingWithoutAlertsOrALedgerAnswerHasNullTimesAndNoKnownWhen() {
        SignedIn person = signedIn();
        UUID shop = directory.createService(person.tenant(), "shop-api").id();
        DeployReceipt deploy = fixtures.deploy(person.tenant(), shop, "production", (String) null);
        Finding finding = fixtures.openFinding(person.tenant(), shop, "production", deploy.deployId(), 0,
                "CVE-2026-3301");

        JsonNode answer = json(person.session().get("/api/v1/findings/" + finding.id()));

        assertThat(answer.get("finding").get("packageUrl").isNull()).isTrue();
        assertThat(answer.get("finding").get("closedAt").isNull()).isTrue();
        assertThat(answer.get("events")).hasSize(1);
        assertThat(answer.get("events").get(0).get("detail").isNull()).isTrue();
        assertThat(answer.get("knownWhen")).isEmpty();
        assertThat(answer.get("response").toString()).isEqualTo("{\"firstAlertAt\":null,\"acknowledgedAt\":null,"
                + "\"closedAt\":null,\"timeToAcknowledge\":null,\"timeToFix\":null}");
    }

    /**
     * Amendment A11: the kept history holds no names. Erasing a person writes no evidence, so the history is not read
     * again (the package URL changed under it still shows the old one), yet the next answer shows the person erased.
     */
    @Test
    void anErasedPersonShowsAsErasedAtTheNextAnswerWhileTheHistoryIsKept() {
        SignedIn person = signedIn();
        UUID tenant = person.tenant();
        UUID shop = directory.createService(tenant, "shop-api").id();
        String ana = identities.create(tenant, "Ana Lima", newEmail());
        String purl = purl();
        DeployReceipt deploy = fixtures.deploy(tenant, shop, "production", purl);
        Finding finding = fixtures.openFinding(tenant, shop, "production", deploy.deployId(), 0, "CVE-2026-3401");
        UUID message = events.alert(tenant, ana, "accepted", "new", finding.id());
        events.acknowledged(tenant, finding.id(), message, ana);
        String path = "/api/v1/findings/" + finding.id();

        JsonNode named = json(person.session().get(path));
        changePackageUrl(deploy.deployId(), "pkg:npm/changed-under-the-history@9.9.9");
        assertThat(identities.erase(tenant, ana)).isTrue();
        JsonNode erased = json(person.session().get(path));

        for (JsonNode event : List.of(named.get("events").get(1), named.get("events").get(2))) {
            assertThat(event.get("actorKind").asString()).isEqualTo("person");
            assertThat(event.get("actorName").asString()).isEqualTo("Ana Lima");
        }
        assertThat(erased.get("finding").get("packageUrl").asString()).isEqualTo(purl);
        for (JsonNode event : List.of(erased.get("events").get(1), erased.get("events").get(2))) {
            assertThat(event.get("actorKind").asString()).isEqualTo("erased");
            assertThat(event.get("actorName").isNull()).isTrue();
        }
        assertThat(erased.toString()).doesNotContain("Ana Lima");
    }

    /**
     * Ruling 13: the history is kept while the chain's head stays. A package URL changed under it is not seen until
     * an entry is appended, which makes the next answer read the chain again.
     */
    @Test
    void theHistoryIsReadAgainAfterAnAppendAndNotOtherwise() {
        SignedIn person = signedIn();
        UUID tenant = person.tenant();
        UUID shop = directory.createService(tenant, "shop-api").id();
        String purl = purl();
        String changed = purl();
        DeployReceipt deploy = fixtures.deploy(tenant, shop, "production", purl);
        fixtures.openFinding(tenant, shop, "production", deploy.deployId(), 0, "CVE-2026-3501");

        String first = packageUrlOfTheFirstFinding(person);
        changePackageUrl(deploy.deployId(), changed);
        String unchangedHead = packageUrlOfTheFirstFinding(person);
        signedIn(tenant);
        String afterASignIn = packageUrlOfTheFirstFinding(person);
        fixtures.deploy(tenant, shop, "staging", purl);
        String afterAnAppend = packageUrlOfTheFirstFinding(person);

        assertThat(first).isEqualTo(purl);
        assertThat(unchangedHead).isEqualTo(purl);
        assertThat(afterASignIn).isEqualTo(purl);
        assertThat(afterAnAppend).isEqualTo(changed);
    }

    @Test
    void anotherTenantsFindingOrAnUnknownIdIs404AndItsFindingsNeverShow() {
        SignedIn person = signedIn();
        SignedIn other = signedIn();
        UUID mine = directory.createService(person.tenant(), "shop-api").id();
        UUID theirs = directory.createService(other.tenant(), "shop-api").id();
        DeployReceipt myDeploy = fixtures.deploy(person.tenant(), mine, "production", purl());
        DeployReceipt theirDeploy = fixtures.deploy(other.tenant(), theirs, "production", purl());
        Finding myFinding = fixtures.openFinding(person.tenant(), mine, "production", myDeploy.deployId(), 0,
                "CVE-2026-3601");
        Finding theirFinding = fixtures.openFinding(other.tenant(), theirs, "production", theirDeploy.deployId(), 0,
                "CVE-2026-3602");

        for (UUID finding : List.of(theirFinding.id(), UUID.randomUUID())) {
            HttpResponse<String> answer = person.session().get("/api/v1/findings/" + finding);

            assertThat(answer.statusCode()).isEqualTo(404);
            assertThat(answer.body()).isEqualTo(WebSecurityTest.NOT_FOUND);
        }
        HttpResponse<String> malformed = person.session().get("/api/v1/findings/CVE-2026-3602");
        assertThat(malformed.statusCode()).isEqualTo(400);
        assertThat(malformed.body()).isEqualTo(NOT_VALID);
        assertThat(ids(person, "/api/v1/findings?state=all")).containsExactly(myFinding.id());
        assertThat(ids(other, "/api/v1/findings?state=all")).containsExactly(theirFinding.id());
    }

    @Test
    void signedOutTheFindingsAre401() {
        SignedIn person = signedIn();
        UUID shop = directory.createService(person.tenant(), "shop-api").id();
        DeployReceipt deploy = fixtures.deploy(person.tenant(), shop, "production", purl());
        Finding finding = fixtures.openFinding(person.tenant(), shop, "production", deploy.deployId(), 0,
                "CVE-2026-3701");
        WebSession out = WebSession.signedOut(port);

        for (String path : List.of("/api/v1/findings", "/api/v1/findings?state=all",
                "/api/v1/findings/" + finding.id())) {
            HttpResponse<String> answer = out.get(path);

            assertThat(answer.statusCode()).as(path).isEqualTo(401);
            assertThat(answer.body()).as(path).isEqualTo(WebSecurityTest.SIGNED_OUT);
        }
    }

    /** Amendment A2, signed in: the findings are read only, and a change is the API's own {@code 405}. */
    @Test
    void aChangeToTheFindingsIs405() {
        SignedIn person = signedIn();

        for (String[] request : List.of(new String[] {"POST", "/api/v1/findings"},
                new String[] {"DELETE", "/api/v1/findings/" + UUID.randomUUID()})) {
            HttpResponse<String> answer = person.session().send(request[0], request[1], null);

            assertThat(answer.statusCode()).as(request[0]).isEqualTo(405);
            assertThat(answer.body()).as(request[0]).isEqualTo("{\"error\":{\"code\":\"method_not_allowed\","
                    + "\"message\":\"this method is not allowed at this address\"}}");
        }
    }

    /** Global Constraints: a person's name is outside text, so it passes {@code TerminalText.safe}. */
    @Test
    void aPersonsNameIsMadeSafeAsTerminalText() {
        SignedIn person = signedIn();
        UUID shop = directory.createService(person.tenant(), "shop-api").id();
        String raw = "::warning::Ana";
        String actor = identities.create(person.tenant(), raw, newEmail());
        DeployReceipt deploy = fixtures.deploy(person.tenant(), shop, "production", purl());
        Finding finding = fixtures.openFinding(person.tenant(), shop, "production", deploy.deployId(), 0,
                "CVE-2026-3801");
        events.alert(person.tenant(), actor, "accepted", "new", finding.id());

        JsonNode alert = json(person.session().get("/api/v1/findings/" + finding.id())).get("events").get(1);

        assertThat(alert.get("actorName").asString()).isEqualTo(TerminalText.safe(raw)).isNotEqualTo(raw);
    }

    private String packageUrlOfTheFirstFinding(SignedIn person) {
        return json(person.session().get("/api/v1/findings")).get("findings").get(0).get("packageUrl").asString();
    }

    /** Changes a deploy's stored package URL as the owner, under the history: no entry is appended. */
    private static void changePackageUrl(UUID deploy, String purl) {
        assertThat(ownerJdbc().sql("UPDATE deploy_components SET purl = ? WHERE deploy_id = ? AND position = 0")
                .params(purl, deploy).update()).isEqualTo(1);
    }

    private List<UUID> ids(SignedIn person, String path) {
        HttpResponse<String> answer = person.session().get(path);
        assertThat(answer.statusCode()).as(path).isEqualTo(200);
        List<UUID> ids = new ArrayList<>();
        json(answer).get("findings").forEach(finding -> ids.add(UUID.fromString(finding.get("id").asString())));
        return ids;
    }

    /** Runs {@code work} with the clock {@code seconds} after the test's start. */
    private <T> T at(int seconds, Supplier<T> work) {
        clock.set(TEST_START.plusSeconds(seconds));
        return work.get();
    }

    private static String summary(Finding finding, String serviceName, String purl, String state, boolean exploited,
                                  boolean notAffected, Instant closedAt) {
        StringBuilder ids = new StringBuilder();
        for (String id : finding.ids()) {
            ids.append(ids.isEmpty() ? "" : ",").append('"').append(id).append('"');
        }
        return "{\"id\":\"" + finding.id() + "\",\"serviceId\":\"" + finding.serviceId() + "\",\"serviceName\":\""
                + serviceName + "\",\"environment\":\"" + finding.environment() + "\",\"ids\":[" + ids
                + "],\"packageUrl\":" + (purl == null ? "null" : "\"" + purl + "\"") + ",\"state\":\"" + state
                + "\",\"exploited\":" + exploited + ",\"notAffected\":" + notAffected + ",\"openedAt\":\""
                + time(finding.openedAt()) + "\",\"closedAt\":"
                + (closedAt == null ? "null" : "\"" + time(closedAt) + "\"") + "}";
    }

    private static String event(long seq, Instant recordedAt, String type, String actorKind, String actorName,
                                String detail) {
        return "{\"seq\":" + seq + ",\"recordedAt\":\"" + time(recordedAt) + "\",\"type\":\"" + type
                + "\",\"actorKind\":\"" + actorKind + "\",\"actorName\":"
                + (actorName == null ? "null" : "\"" + actorName + "\"") + ",\"detail\":"
                + (detail == null ? "null" : "\"" + detail + "\"") + "}";
    }

    /** A package URL no other test uses. */
    private static String purl() {
        return "pkg:npm/findings-controller-" + UUID.randomUUID() + "@1.3.0";
    }

    /**
     * A vulnerability of a package of this test's own: an OSV record listing it before 2.0.0, and the CISA list's
     * pre-2025 date that marks it exploited.
     */
    private record Vulnerable(String name, String cve, String record) {

        static Vulnerable next() {
            return new Vulnerable("findings-controller-" + UUID.randomUUID(),
                    "CVE-2095-" + ThreadLocalRandom.current().nextLong(100_000_000_000_000L, 1_000_000_000_000_000L),
                    "FCT-" + UUID.randomUUID());
        }

        String purl() {
            return "pkg:npm/" + name + "@1.3.0";
        }

        /** Writes the two ledger rows, each behind a system entry of a batch run of its own. */
        void record(FindingsControllerTest test) {
            test.insert(new Observation("osv", OBSERVED, record, List.of(cve), "npm:" + name, BEFORE_2, false, OSV_AT,
                    sha256(), null));
            test.insert(new Observation("cisa-kev", RECONSTRUCTED, cve, List.of(), null, null, true, DATE_ADDED,
                    sha256(), KEV_REF));
        }
    }

    /** Appends a system entry shaped as a batch run (with a manifest) and records the observation behind it. */
    private void insert(Observation observation) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("source", SOURCE);
        subject.put("url", "http://127.0.0.1/findings-controller");
        subject.put("items", 1);
        subject.put("stored", 1);
        subject.put("failed", 0);
        subject.put("validation", "ok");
        long systemSeq = evidence.append(evidence.systemChainId(), EvidenceType.SOURCE_SNAPSHOT, subject,
                List.of(new ArtefactRef("manifest", sha256())), "system").seq();
        long input = ledger.recordInput(SOURCE + ":" + UUID.randomUUID(), "document", SOURCE, systemSeq, null, 1);
        assertThat(ledger.insert(input, systemSeq, List.of(observation))).isEqualTo(1);
    }

    private static String sha256() {
        return Sha256.hex(UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8));
    }
}
