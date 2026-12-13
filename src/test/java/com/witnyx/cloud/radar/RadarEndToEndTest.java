package com.witnyx.cloud.radar;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.alert.AckTokens;
import com.witnyx.cloud.alert.AlertDispatcher;
import com.witnyx.cloud.alert.AlertMailer;
import com.witnyx.cloud.alert.AlertProperties;
import com.witnyx.cloud.alert.AlertRecipients;
import com.witnyx.cloud.alert.DispatchResult;
import com.witnyx.cloud.alert.EnabledAckTokens;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.evidence.ChainVerification;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.SbomIntake;
import com.witnyx.cloud.ingest.UploadMetadata;
import com.witnyx.cloud.ledger.KnownWhenService;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.ledger.LedgerStore;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.LoopbackSmtp;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mail.javamail.JavaMailSenderImpl;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static com.witnyx.cloud.ledger.Observation.OBSERVED;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Spec section 11's acceptance path, as far as plan C3 reaches (the export and {@code verify.sh} come with plan C4):
 * a deploy whose SBOM holds a vulnerable component, the ledger's observations of that vulnerability, the radar job's
 * run opening the finding and sending the alert, the acknowledgement through the acknowledge endpoint with the link
 * from that email, a deploy of the fixed version, the next run recording the fix, the response clock, and the
 * tenant's chain, in order and intact.
 *
 * <p>Everything is the test's own: a tenant, the package {@code npm:radar-e2e-<uuid>}, the record ID
 * {@code RDE-<uuid>}, a CVE ID {@code CVE-2095-} with 15 random digits, and the environment {@code radar-e2e}, which
 * no ledger setting names. The steps and the job are built here with that environment as the only production one,
 * and the dispatcher with alerts on and a sender to a {@link LoopbackSmtp}. The test calls the job's run for its
 * own tenant only, so no other test's tenant is touched. {@link EnabledAckTokens} gives the test server's
 * acknowledge endpoint a key, and the dispatcher signs its links with that same bean.
 */
@Import(EnabledAckTokens.class)
class RadarEndToEndTest extends DatabaseTest {

    private static final String ENVIRONMENT = "radar-e2e";
    private static final LedgerProperties LEDGER = new LedgerProperties(false, "-", "-", Duration.ofHours(1),
            List.of(ENVIRONMENT));
    private static final String FROM = "alerts@witnyx.example";
    private static final String LINK = "Acknowledge: http://127.0.0.1/ack/";
    private static final Instant OSV_SEEN = Instant.parse("2026-11-01T06:00:00Z");
    private static final Instant KEV_SEEN = Instant.parse("2026-11-10T14:30:00Z");
    private static final Instant DEPLOYED = Instant.parse("2026-11-16T08:30:00Z");
    private static final Instant RUN = Instant.parse("2026-11-16T09:55:00Z");
    private static final Instant ACKNOWLEDGED = Instant.parse("2026-11-16T10:20:30.456Z");
    private static final Instant FIX_DEPLOYED = Instant.parse("2026-11-17T08:30:00.250Z");
    private static final Instant NEXT_RUN = Instant.parse("2026-11-17T08:55:00Z");

    @LocalServerPort
    int port;

    @Autowired
    ProductionDeploys deploys;

    @Autowired
    FindingStore findings;

    @Autowired
    KnownWhenService knownWhen;

    @Autowired
    EvidenceLog evidence;

    @Autowired
    TenantDirectory directory;

    @Autowired
    TenantScope scope;

    @Autowired
    ArtefactStore artefacts;

    @Autowired
    RadarProgress progress;

    @Autowired
    AlertRecipients recipients;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    AckTokens tokens;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    ApiKeys keys;

    @Autowired
    LedgerStore ledger;

    @Autowired
    ResponseClock responseClock;

    @Autowired
    MutableClock clock;

    private LoopbackSmtp smtp;
    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    @BeforeEach
    void startTheMailServer() {
        smtp = LoopbackSmtp.start();
    }

    @AfterEach
    void stopTheMailServerAndTheClient() {
        smtp.close();
        http.close();
    }

    /** The job as the application builds it, with this test's environment and a sender to the loopback server. */
    private RadarJob job() {
        Radar radar = new Radar(deploys, findings, knownWhen, evidence, directory, scope, artefacts, LEDGER);
        Remediation remediation = new Remediation(deploys, findings, knownWhen, evidence, directory, scope, progress,
                LEDGER);
        AlertProperties alerts = new AlertProperties(true, FROM, URI.create("http://127.0.0.1"), randomKey(),
                Duration.ofDays(30), 24, 50);
        JavaMailSenderImpl sender = new JavaMailSenderImpl();
        sender.setHost("127.0.0.1");
        sender.setPort(smtp.port());
        Properties timeouts = new Properties();
        timeouts.setProperty("mail.smtp.connectiontimeout", "5000");
        timeouts.setProperty("mail.smtp.timeout", "5000");
        sender.setJavaMailProperties(timeouts);
        AlertDispatcher dispatcher = new AlertDispatcher(alerts, recipients, findings, deploys, identities, directory,
                scope, evidence, tokens, new AlertMailer(sender, clock), jdbc, LEDGER, clock);
        return new RadarJob(new RadarProperties(true, "-", Duration.ofMinutes(50)), directory, remediation, radar,
                dispatcher, clock);
    }

    @Test
    void aVulnerableDeployIsFoundAlertedAcknowledgedAndFixedOnTheRecord() throws Exception {
        String name = "radar-e2e-" + UUID.randomUUID();
        String record = "RDE-" + UUID.randomUUID();
        String cve = "CVE-2095-" + ThreadLocalRandom.current().nextLong(100_000_000_000_000L, 1_000_000_000_000_000L);
        // what OSV says (every version before 2.0.0 is affected), and that CISA's catalog lists the CVE as exploited
        insert(171, new Observation("osv", OBSERVED, record, List.of(cve), "npm:" + name,
                Map.of("ranges", List.of(Map.of("type", "SEMVER",
                        "events", List.of(Map.of("introduced", "0"), Map.of("fixed", "2.0.0")))), "versions", List.of()),
                false, OSV_SEEN, "e".repeat(64), null));
        insert(172, new Observation("cisa-kev", OBSERVED, cve, List.of(), null, null, true, KEV_SEEN, "f".repeat(64),
                null));
        TenantInfo tenant = directory.createTenant("Radar end to end " + UUID.randomUUID());
        UUID service = directory.createService(tenant.id(), "shop-api").id();
        NewApiKey key = keys.create(tenant.id(), service);
        ApiKeyPrincipal principal = new ApiKeyPrincipal(key.id(), key.prefix(), tenant.id(), service);
        String dana = identities.create(tenant.id(), "Dana Example", "dana@example.com");
        recipients.add(tenant.id(), dana, null);
        RadarJob job = job();

        // 1. the deploy of a vulnerable version, then the hourly run
        clock.set(DEPLOYED);
        DeployReceipt vulnerable = deploy(principal, "pkg:npm/" + name + "@1.17.3");
        clock.set(RUN);

        RadarJob.TenantRun first = job.runTenant(tenant.id());

        assertThat(first).isEqualTo(new RadarJob.TenantRun(new RemediationResult(1, 0, 0, 0),
                new RadarResult(1, 1, 0, 1, 0, 0), new DispatchResult(1, 1, 0, 0, 0)));
        Finding finding = findings.open(tenant.id()).getFirst();
        assertThat(finding.ids()).containsExactly(cve, record);
        assertThat(finding.openedDeploy()).isEqualTo(vulnerable.deployId());
        assertThat(finding.exploitedAsOf()).isEqualTo(KEV_SEEN);

        // 2. the alert email: to Dana, the finding exploited, one acknowledge link
        assertThat(smtp.messages()).hasSize(1);
        LoopbackSmtp.Message email = smtp.messages().getFirst();
        assertThat(email.recipients()).containsExactly("dana@example.com");
        assertThat(email.body()).contains("Reason: now known exploited\r\n", "Service: shop-api\r\n",
                "Environment: radar-e2e\r\n", "Package: pkg:npm/" + name + "@1.17.3\r\n");
        List<String> links = email.body().lines().filter(line -> line.startsWith(LINK)).toList();
        assertThat(links).hasSize(1);
        String token = links.getFirst().substring(LINK.length());

        // 3. Dana presses the button on the page the link opens
        clock.set(ACKNOWLEDGED);
        HttpResponse<String> page = http.send(HttpRequest.newBuilder(
                        URI.create("http://localhost:" + port + "/ack/" + token))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.noBody())
                .build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));

        assertThat(page.statusCode()).isEqualTo(200);
        assertThat(page.body()).contains("<h1>Acknowledgement recorded</h1>");

        // 4. the deploy of the fixed version, then the next run
        clock.set(FIX_DEPLOYED);
        DeployReceipt fix = deploy(principal, "pkg:npm/" + name + "@2.4.1");
        clock.set(NEXT_RUN);

        RadarJob.TenantRun second = job.runTenant(tenant.id());

        assertThat(second).isEqualTo(new RadarJob.TenantRun(new RemediationResult(1, 1, 0, 0),
                new RadarResult(1, 1, 0, 0, 0, 0), new DispatchResult(0, 0, 0, 0, 0)));
        assertThat(findings.open(tenant.id())).isEmpty();
        assertThat(smtp.messages()).hasSize(1);

        // 5. the response clock: alert sent, acknowledged by Dana, fixed at the deploy's arrival
        assertThat(responseClock.timeline(tenant.id(), finding.id())).contains(new FindingTimeline(finding.id(),
                service, ENVIRONMENT, List.of(cve, record), LocalDate.of(2026, 11, 10), RUN, RUN, ACKNOWLEDGED, dana,
                "fixed", FIX_DEPLOYED, Duration.ofMinutes(25).plusSeconds(30).plusMillis(456),
                Duration.ofHours(22).plusMinutes(35).plusMillis(250), "alert"));

        // 6. the chain, in order: what was deployed, found, sent, acknowledged and fixed
        List<EvidenceEntry> chain = scope.call(tenant.id(), () -> evidence.entries(tenant.evidenceChainId(), 1, 1000));
        assertThat(chain).extracting(EvidenceEntry::type).containsExactly(EvidenceType.DEPLOY,
                EvidenceType.FINDING_OPENED, EvidenceType.ALERT_SENT, EvidenceType.ALERT_ACKNOWLEDGED,
                EvidenceType.DEPLOY, EvidenceType.FIXED);
        assertThat(chain).extracting(EvidenceEntry::recordedAt)
                .containsExactly(DEPLOYED, RUN, RUN, ACKNOWLEDGED, FIX_DEPLOYED, NEXT_RUN);
        String findingId = finding.id().toString();
        assertThat(chain.get(0).subject()).containsEntry("deploy", vulnerable.deployId().toString());
        assertThat(chain.get(1).subject()).containsEntry("finding", findingId)
                .containsEntry("deploy", vulnerable.deployId().toString())
                .containsEntry("component", 0L)
                .containsEntry("vulnerability", List.of(cve, record))
                .containsEntry("exploited", true);
        Map<String, Object> sent = chain.get(2).subject();
        assertThat(sent).containsEntry("recipient", dana)
                .containsEntry("delivery", "accepted")
                .containsEntry("findings", List.of(Map.of("finding", findingId, "reason", "exploited")));
        assertThat(chain.get(3).actor()).isEqualTo(dana);
        assertThat(chain.get(3).subject()).isEqualTo(Map.of("finding", findingId, "message", sent.get("message")));
        assertThat(chain.get(4).subject()).containsEntry("deploy", fix.deployId().toString());
        assertThat(chain.get(5).subject()).isEqualTo(Map.of("finding", findingId, "deploy", fix.deployId().toString()));
        assertThat(chain).allSatisfy(entry -> assertThat(entry.canonical())
                .doesNotContain("Dana", "dana@example.com", name, "1.17.3", "2.4.1"));
        ChainVerification verification = scope.callInSnapshot(tenant.id(),
                () -> evidence.verify(tenant.evidenceChainId()));
        assertThat(verification.intact()).isTrue();
        assertThat(verification.entriesChecked()).isEqualTo(6);
    }

    /** A deploy of {@code shop-api} in {@code radar-e2e}, through the recorder, with one component. */
    private DeployReceipt deploy(ApiKeyPrincipal principal, String purl) {
        byte[] sbom = ("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"serialNumber\":\"urn:uuid:"
                + UUID.randomUUID() + "\",\"version\":1,\"components\":[{\"type\":\"library\",\"name\":\"component-0\","
                + "\"version\":\"" + purl.substring(purl.lastIndexOf('@') + 1) + "\",\"purl\":\"" + purl + "\"}]}")
                .getBytes(StandardCharsets.UTF_8);
        byte[] metadata = ("{\"uploadVersion\":1,\"environment\":\"" + ENVIRONMENT + "\",\"event\":\"deploy\"}")
                .getBytes(StandardCharsets.UTF_8);
        return recorder.record(principal, UploadMetadata.parse(metadata), metadata, SbomIntake.read(sbom), sbom,
                null);
    }

    /** Records one document input and inserts the observation for it, as the ledger builder does. */
    private void insert(long systemSeq, Observation observation) {
        long input = ledger.recordInput("radar-e2e-test:" + UUID.randomUUID(), "document", "radar-e2e-test",
                systemSeq, null, 1);
        assertThat(ledger.insert(input, systemSeq, List.of(observation))).isEqualTo(1);
    }

    private static String randomKey() {
        byte[] key = new byte[AlertProperties.MIN_KEY_BYTES];
        new SecureRandom().nextBytes(key);
        return Base64.getEncoder().encodeToString(key);
    }
}
