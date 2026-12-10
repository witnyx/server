package com.witnyx.cloud.alert;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.alert.AckTokens.Status;
import com.witnyx.cloud.alert.AckTokens.Verification;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.ParsedSbom;
import com.witnyx.cloud.ingest.UploadMetadata;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.radar.Finding;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.cloud.radar.ProductionDeploys;
import com.witnyx.cloud.testing.LoopbackSmtp;
import com.witnyx.cloud.testing.LoopbackSmtp.Stage;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

/**
 * Alert emails end to end against a {@link LoopbackSmtp} (rulings 3, 9, 10, 11 and 13). The dispatcher is built here
 * with alerts on, a key of the test's own, a sender to the loopback server and {@code alert-dispatch} as its only
 * production environment, which no ledger setting names. Each test makes its own tenant, people, deploys (through
 * {@link DeployRecorder}, with SBOM rows of the test's own) and findings ({@link FindingStore#insert}).
 */
class AlertDispatcherTest extends DatabaseTest {

    private static final String ENVIRONMENT = "alert-dispatch";
    private static final Instant RUN = Instant.parse("2026-11-16T09:55:00Z");
    private static final Instant KEV_DAY = Instant.parse("2021-12-10T00:00:00Z");
    private static final String FROM = "alerts@witnyx.example";
    private static final String KEY = Base64.getEncoder()
            .encodeToString("the alert dispatcher test's own key".getBytes(StandardCharsets.US_ASCII));
    private static final Duration VALID_FOR = Duration.ofDays(30);

    @Autowired
    AlertRecipients recipients;

    @Autowired
    FindingStore findings;

    @Autowired
    ProductionDeploys deploys;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    TenantDirectory directory;

    @Autowired
    TenantScope scope;

    @Autowired
    EvidenceLog evidence;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    MutableClock clock;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    ApiKeys keys;

    private LoopbackSmtp smtp;
    private RecordingSender sender;

    @BeforeEach
    void setUp() {
        clock.set(RUN);
        smtp = LoopbackSmtp.start();
        sender = new RecordingSender(smtp.port());
    }

    @AfterEach
    void stopServer() {
        smtp.close();
    }

    /** Plain SMTP to the loopback server (tests only); notes whether a transaction was open at each send. */
    private static final class RecordingSender extends JavaMailSenderImpl {

        final List<Boolean> transactionOpen = new CopyOnWriteArrayList<>();

        RecordingSender(int port) {
            setHost("127.0.0.1");
            setPort(port);
            Properties properties = new Properties();
            properties.setProperty("mail.smtp.connectiontimeout", "5000");
            properties.setProperty("mail.smtp.timeout", "5000");
            setJavaMailProperties(properties);
        }

        @Override
        protected void doSend(MimeMessage[] messages, Object[] originals) {
            transactionOpen.add(TransactionSynchronizationManager.isActualTransactionActive());
            super.doSend(messages, originals);
        }
    }

    private static AlertProperties alerts(int maxAttempts, int maxFindingsPerMessage) {
        return new AlertProperties(true, FROM, URI.create("https://app.example.com"), KEY, VALID_FOR, maxAttempts,
                maxFindingsPerMessage);
    }

    private AlertDispatcher dispatcher() {
        return dispatcher(alerts(24, 50));
    }

    private AlertDispatcher dispatcher(AlertProperties properties) {
        return new AlertDispatcher(properties, recipients, findings, deploys, identities, directory, scope, evidence,
                new AckTokens(properties, clock), new AlertMailer(sender, clock), jdbc,
                new LedgerProperties(false, "-", "-", Duration.ofHours(1), List.of(ENVIRONMENT)), clock);
    }

    /** A tenant with two services. */
    private final class Tenant {
        final TenantInfo info = directory.createTenant("Alert dispatch " + UUID.randomUUID());
        final UUID id = info.id();
        final UUID shop = directory.createService(id, "shop-api").id();
        final UUID billing = directory.createService(id, "billing").id();
        final Map<String, String> addresses = new HashMap<>();
        private final Map<UUID, ApiKeyPrincipal> keyOf = new HashMap<>();
        private int findingsMade;

        /** A new person who gets alerts about {@code service} (null: all services). */
        String recipient(String name, UUID service) {
            String address = "person-" + UUID.randomUUID() + "@example.com";
            String actor = identities.create(id, name + " Example", address);
            addresses.put(actor, address);
            recipients.add(id, actor, service);
            return actor;
        }

        /** A deploy of {@code service} to the test's environment, whose SBOM has these package URLs in order. */
        DeployReceipt deploy(UUID service, String... purls) {
            ApiKeyPrincipal key = keyOf.computeIfAbsent(service, s -> {
                NewApiKey created = keys.create(id, s);
                return new ApiKeyPrincipal(created.id(), created.prefix(), id, s);
            });
            List<ParsedSbom.ComponentRow> rows = new ArrayList<>();
            for (int i = 0; i < purls.length; i++) {
                rows.add(new ParsedSbom.ComponentRow(i, purls[i], "alert-test", "1.0.0"));
            }
            byte[] sbomBytes = ("sbom " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8);
            ParsedSbom sbom = new ParsedSbom(Sha256.hex(sbomBytes), "cyclonedx", "1.6", purls.length, purls.length,
                    rows);
            byte[] metadata = ("{\"uploadVersion\": 1, \"environment\": \"" + ENVIRONMENT
                    + "\", \"event\": \"deploy\"}").getBytes(StandardCharsets.UTF_8);
            return recorder.record(key, UploadMetadata.parse(metadata), metadata, sbom, sbomBytes, null);
        }

        /** A deploy of {@code service} with {@code count} components of their own. */
        DeployReceipt deploy(UUID service, int count) {
            return deploy(service, IntStream.range(0, count).mapToObj(i -> purl()).toArray(String[]::new));
        }

        Finding finding(DeployReceipt deploy, int position) {
            return finding(deploy, position, null);
        }

        /**
         * An open finding of the deploy's component at {@code position}, exploited as of the instant if given. Its
         * opened seq is the deploy's plus the number of findings made so far, so findings of one deploy open in the
         * order they are made.
         */
        Finding finding(DeployReceipt deploy, int position, Instant exploitedAsOf) {
            findingsMade++;
            Finding finding = new Finding(UUID.randomUUID(), id, deploy.serviceId(), ENVIRONMENT,
                    "npm:alert-test-" + UUID.randomUUID(), List.of("ALRT-" + UUID.randomUUID()), deploy.deployId(),
                    position, deploy.evidenceSeq() + findingsMade, RUN, exploitedAsOf,
                    exploitedAsOf == null ? null : "cisa-kev", null, null, null, null, null, null, null, null, null);
            findings.insert(finding);
            return finding;
        }

        List<EvidenceEntry> alerts() {
            return scope.call(id, () -> evidence.entries(info.evidenceChainId(), 1, 1000)).stream()
                    .filter(entry -> entry.type() == EvidenceType.ALERT_SENT)
                    .toList();
        }

        long headSeq() {
            return scope.call(id, () -> evidence.head(info.evidenceChainId())).orElseThrow().seq();
        }

        /** The finding IDs that the alert emails to {@code actor} listed, email after email. */
        List<UUID> sentTo(String actor) {
            return alerts().stream()
                    .filter(entry -> entry.subject().get("recipient").equals(actor))
                    .flatMap(entry -> findingIds(entry).stream())
                    .toList();
        }

        List<Delivered> deliveries() {
            return ownerJdbc().sql("""
                            SELECT message_id, finding_id, recipient, reason, delivery, alert_seq, attempted_at
                            FROM alert_deliveries WHERE tenant_id = ? ORDER BY id""")
                    .param(id)
                    .query((rs, n) -> new Delivered(rs.getObject("message_id", UUID.class),
                            rs.getObject("finding_id", UUID.class), rs.getString("recipient"),
                            rs.getString("reason"), rs.getString("delivery"), rs.getLong("alert_seq"),
                            rs.getObject("attempted_at", OffsetDateTime.class).toInstant()))
                    .list();
        }
    }

    /** One row of {@code alert_deliveries}. */
    private record Delivered(UUID message, UUID finding, String recipient, String reason, String delivery,
                             long alertSeq, Instant attemptedAt) {
    }

    private static String purl() {
        return "pkg:npm/alert-test-" + UUID.randomUUID() + "@1.0.0";
    }

    @SuppressWarnings("unchecked")
    private static List<UUID> findingIds(EvidenceEntry entry) {
        return ((List<Map<String, Object>>) entry.subject().get("findings")).stream()
                .map(item -> UUID.fromString((String) item.get("finding")))
                .toList();
    }

    @SuppressWarnings("unchecked")
    private static List<String> reasons(EvidenceEntry entry) {
        return ((List<Map<String, Object>>) entry.subject().get("findings")).stream()
                .map(item -> (String) item.get("reason"))
                .toList();
    }

    /** The tokens of the acknowledge links in a body, in order. */
    private static List<String> tokens(String body) {
        return body.lines()
                .filter(line -> line.startsWith("Acknowledge: https://app.example.com/ack/"))
                .map(line -> line.substring("Acknowledge: https://app.example.com/ack/".length()))
                .toList();
    }

    @Test
    void eachRecipientGetsOneEmailWithOneValidLinkPerFinding() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana", null);
        String first = purl();
        String second = purl();
        DeployReceipt deploy = tenant.deploy(tenant.shop, first, second);
        Finding one = tenant.finding(deploy, 0);
        Finding two = tenant.finding(deploy, 1);

        DispatchResult result = dispatcher().dispatchTenant(tenant.id);

        assertThat(result).isEqualTo(new DispatchResult(1, 1, 0, 0, 0));
        EvidenceEntry sent = tenant.alerts().getFirst();
        UUID message = UUID.fromString((String) sent.subject().get("message"));
        assertThat(smtp.messages()).hasSize(1);
        LoopbackSmtp.Message email = smtp.messages().getFirst();
        assertThat(email.from()).isEqualTo(FROM);
        assertThat(email.recipients()).containsExactly(tenant.addresses.get(dana));
        assertThat(email.headers())
                .contains("To: " + tenant.addresses.get(dana) + "\r\n")
                .contains("Message-ID: <" + message + "@witnyx.example>\r\n")
                .contains("Subject: Witnyx alert: 2 vulnerability findings to acknowledge\r\n");
        assertThat(email.body())
                .contains("Service: shop-api\r\nEnvironment: alert-dispatch\r\nVulnerability: " + one.ids().getFirst())
                .contains("Package: " + first + "\r\n", "Package: " + second + "\r\n");

        AckTokens verifier = new AckTokens(alerts(24, 50), clock);
        UUID identity = UUID.fromString(dana.substring("user:".length()));
        List<String> tokens = tokens(email.body());
        assertThat(tokens).hasSize(2);
        List<Finding> listed = List.of(one, two);
        for (int i = 0; i < 2; i++) {
            Verification verification = verifier.verify(tokens.get(i));
            assertThat(verification.status()).isEqualTo(Status.VALID);
            assertThat(verification.token()).isEqualTo(
                    new AckToken(tenant.id, listed.get(i).id(), identity, message, RUN.plus(VALID_FOR)));
        }
        assertThat(tenant.deliveries()).containsExactly(
                new Delivered(message, one.id(), dana, "new", "accepted", sent.seq(), RUN),
                new Delivered(message, two.id(), dana, "new", "accepted", sent.seq(), RUN));
    }

    @Test
    void aRecipientForOneServiceGetsOnlyItsFindings() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana", tenant.shop);
        String erik = tenant.recipient("Erik", null);
        Finding shop = tenant.finding(tenant.deploy(tenant.shop, 1), 0);
        Finding billing = tenant.finding(tenant.deploy(tenant.billing, 1), 0);

        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(2, 2, 0, 0, 0));

        assertThat(tenant.sentTo(dana)).containsExactly(shop.id());
        assertThat(tenant.sentTo(erik)).containsExactly(shop.id(), billing.id());
        assertThat(smtp.messages()).extracting(email -> email.recipients().getFirst())
                .containsExactlyInAnyOrder(tenant.addresses.get(dana), tenant.addresses.get(erik));
    }

    @Test
    void aNewFindingIsSentOnceAndThenNotAgain() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana", null);
        Finding finding = tenant.finding(tenant.deploy(tenant.shop, 1), 0);

        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 1, 0, 0, 0));
        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(0, 0, 0, 0, 0));

        assertThat(smtp.messages()).hasSize(1);
        assertThat(tenant.sentTo(dana)).containsExactly(finding.id());
        assertThat(reasons(tenant.alerts().getFirst())).containsExactly("new");
    }

    @Test
    void aFindingThatBecomesExploitedIsSentOnceMore() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana", null);
        Finding finding = tenant.finding(tenant.deploy(tenant.shop, 1), 0);
        dispatcher().dispatchTenant(tenant.id);

        findings.markExploited(tenant.id, finding.id(), KEV_DAY, "cisa-kev");
        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 1, 0, 0, 0));
        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(0, 0, 0, 0, 0));

        assertThat(tenant.alerts()).extracting(AlertDispatcherTest::reasons)
                .containsExactly(List.of("new"), List.of("exploited"));
        assertThat(tenant.sentTo(dana)).containsExactly(finding.id(), finding.id());
        assertThat(smtp.messages().get(1).body())
                .contains("Reason: now known exploited\r\n")
                .contains("Known exploited: yes, since 2021-12-10 (cisa-kev)\r\n");
    }

    @Test
    void aFindingThatOpensExploitedIsSentOnceWithThatReason() {
        Tenant tenant = new Tenant();
        tenant.recipient("Dana", null);
        tenant.finding(tenant.deploy(tenant.shop, 1), 0, KEV_DAY);

        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 1, 0, 0, 0));
        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(0, 0, 0, 0, 0));

        assertThat(tenant.alerts()).extracting(AlertDispatcherTest::reasons).containsExactly(List.of("exploited"));
    }

    /**
     * An acknowledged and not exploited, or closed, finding is never alerted. Nor is one whose mark names the latest deploy of its
     * service; a mark that names an older deploy no longer counts.
     */
    @Test
    void acknowledgedClosedAndNotAffectedFindingsAreSkipped() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana", null);
        DeployReceipt older = tenant.deploy(tenant.shop, 5);
        DeployReceipt latest = tenant.deploy(tenant.shop, 1);
        Finding open = tenant.finding(older, 0);
        Finding acknowledged = tenant.finding(older, 1);
        Finding closed = tenant.finding(older, 2);
        Finding notAffected = tenant.finding(older, 3);
        Finding notAffectedBefore = tenant.finding(older, 4);
        findings.markAcknowledged(tenant.id, acknowledged.id(), latest.evidenceSeq(), dana, RUN);
        findings.close(tenant.id, closed.id(), "fixed", latest.deployId(), latest.evidenceSeq(), RUN);
        findings.markNotAffected(tenant.id, notAffected.id(), latest.deployId(), latest.evidenceSeq());
        findings.markNotAffected(tenant.id, notAffectedBefore.id(), older.deployId(), older.evidenceSeq());

        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 1, 0, 0, 0));

        assertThat(tenant.sentTo(dana)).containsExactly(open.id(), notAffectedBefore.id());
    }

    @Test
    void aFindingAcknowledgedThenExploitedGetsOneExploitedAlert() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana", null);
        DeployReceipt deploy = tenant.deploy(tenant.shop, 1);
        Finding finding = tenant.finding(deploy, 0);
        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 1, 0, 0, 0));
        findings.markAcknowledged(tenant.id, finding.id(), deploy.evidenceSeq(), dana, RUN);
        findings.markExploited(tenant.id, finding.id(), KEV_DAY, "cisa-kev");

        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 1, 0, 0, 0));
        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(0, 0, 0, 0, 0));

        assertThat(smtp.messages()).hasSize(2);
        LoopbackSmtp.Message email = smtp.messages().get(1);
        assertThat(email.headers())
                .contains("Subject: Witnyx alert: 1 acknowledged finding is now known exploited\r\n");
        assertThat(email.body()).contains("Acknowledged: 2026-11-16\r\n").contains("Package: pkg:")
                .doesNotContain("Acknowledge: http");
        assertThat(tenant.alerts()).extracting(AlertDispatcherTest::reasons)
                .containsExactly(List.of("new"), List.of("exploited"));
        assertThat(tenant.sentTo(dana)).containsExactly(finding.id(), finding.id());
    }

    @Test
    void anAcknowledgementAfterTheExploitedAlertEndsTheAlerts() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana", null);
        DeployReceipt deploy = tenant.deploy(tenant.shop, 1);
        Finding finding = tenant.finding(deploy, 0, KEV_DAY);
        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 1, 0, 0, 0));
        findings.markAcknowledged(tenant.id, finding.id(), deploy.evidenceSeq(), dana, RUN);

        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(0, 0, 0, 0, 0));

        assertThat(smtp.messages()).hasSize(1);
    }

    @Test
    void anExploitedAlertThatHasNotReachedTheRecipientStillGoesOutAfterAnAcknowledgement() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana", null);
        DeployReceipt deploy = tenant.deploy(tenant.shop, 1);
        Finding finding = tenant.finding(deploy, 0, KEV_DAY);
        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 1, 0, 0, 0));
        findings.markAcknowledged(tenant.id, finding.id(), deploy.evidenceSeq(), dana, RUN);
        String erik = tenant.recipient("Erik", null);

        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 1, 0, 0, 0));

        assertThat(smtp.messages()).hasSize(2);
        assertThat(smtp.messages().get(1).recipients()).containsExactly(tenant.addresses.get(erik));
        assertThat(smtp.messages().get(1).headers())
                .contains("Subject: Witnyx alert: 1 acknowledged finding is now known exploited\r\n");
        assertThat(smtp.messages().get(1).body()).doesNotContain("Acknowledge: http");
        assertThat(tenant.sentTo(erik)).containsExactly(finding.id());
        assertThat(tenant.deliveries()).filteredOn(d -> d.recipient().equals(erik))
                .extracting(Delivered::reason).containsExactly("exploited");
        assertThat(tenant.sentTo(dana)).containsExactly(finding.id());
    }

    @Test
    void openAndAcknowledgedFindingsGoInSeparateAlerts() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana", null);
        DeployReceipt deploy = tenant.deploy(tenant.shop, 2);
        Finding open = tenant.finding(deploy, 0);
        Finding acknowledged = tenant.finding(deploy, 1, KEV_DAY);
        findings.markAcknowledged(tenant.id, acknowledged.id(), deploy.evidenceSeq(), dana, RUN);

        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(2, 2, 0, 0, 0));

        assertThat(smtp.messages()).extracting(LoopbackSmtp.Message::headers)
                .anyMatch(h -> h.contains("Subject: Witnyx alert: 1 vulnerability finding to acknowledge\r\n"))
                .anyMatch(h -> h.contains(
                        "Subject: Witnyx alert: 1 acknowledged finding is now known exploited\r\n"));
        assertThat(tenant.sentTo(dana)).containsExactlyInAnyOrder(open.id(), acknowledged.id());
        assertThat(tenant.alerts()).hasSize(2);
        assertThat(tenant.alerts()).extracting(entry -> findingIds(entry).size()).containsExactly(1, 1);
    }

    @Test
    void aFailedEmailIsSentAgainInTheNextRunUntilAccepted() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana", null);
        Finding finding = tenant.finding(tenant.deploy(tenant.shop, 1), 0);
        smtp.answer(Stage.RCPT, 451, "4.2.1 mailbox busy");

        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 0, 0, 1, 0));
        smtp.accept();
        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 1, 0, 0, 0));
        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(0, 0, 0, 0, 0));

        assertThat(tenant.alerts()).extracting(entry -> entry.subject().get("delivery"))
                .containsExactly("failed", "accepted");
        assertThat(tenant.deliveries()).extracting(Delivered::finding, Delivered::recipient, Delivered::delivery)
                .containsExactly(tuple(finding.id(), dana, "failed"), tuple(finding.id(), dana, "accepted"));
    }

    @Test
    void aFailedEmailIsTriedAtMostMaxAttemptsTimes() {
        Tenant tenant = new Tenant();
        tenant.recipient("Dana", null);
        tenant.finding(tenant.deploy(tenant.shop, 1), 0);
        AlertDispatcher twice = dispatcher(alerts(2, 50));
        smtp.answer(Stage.RCPT, 451, "4.2.1 mailbox busy");

        assertThat(twice.dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 0, 0, 1, 0));
        assertThat(twice.dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 0, 0, 1, 0));
        assertThat(twice.dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(0, 0, 0, 0, 0));
        smtp.accept();
        assertThat(twice.dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(0, 0, 0, 0, 0));

        assertThat(tenant.deliveries()).extracting(Delivered::delivery).containsExactly("failed", "failed");
        assertThat(smtp.messages()).isEmpty();
    }

    /** A refusal holds for that finding, recipient and reason only: a later finding is still sent. */
    @Test
    void aRefusedEmailIsNotTriedAgain() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana", null);
        DeployReceipt deploy = tenant.deploy(tenant.shop, 2);
        Finding refused = tenant.finding(deploy, 0);
        smtp.answer(Stage.RCPT, 550, "5.1.1 no such mailbox");

        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 0, 1, 0, 0));
        smtp.accept();
        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(0, 0, 0, 0, 0));
        Finding later = tenant.finding(deploy, 1);
        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 1, 0, 0, 0));

        assertThat(tenant.sentTo(dana)).containsExactly(refused.id(), later.id());
        assertThat(tenant.deliveries()).extracting(Delivered::delivery).containsExactly("refused", "accepted");
    }

    /** Exploited findings first, then in the order they opened; the rest wait for the next run. */
    @Test
    void anEmailHoldsAtMostMaxFindingsPerMessageAndTheRestWait() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana", null);
        DeployReceipt deploy = tenant.deploy(tenant.shop, 3);
        Finding first = tenant.finding(deploy, 0);
        Finding second = tenant.finding(deploy, 1);
        Finding exploited = tenant.finding(deploy, 2, KEV_DAY);
        AlertDispatcher two = dispatcher(alerts(24, 2));

        assertThat(two.dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 1, 0, 0, 1));
        assertThat(tenant.sentTo(dana)).containsExactly(exploited.id(), first.id());
        assertThat(smtp.messages().getFirst().body()).contains("\r\n1 more finding will follow in a later alert.\r\n");

        assertThat(two.dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 1, 0, 0, 0));
        assertThat(tenant.sentTo(dana)).containsExactly(exploited.id(), first.id(), second.id());
    }

    @Test
    void anErasedPersonGetsNothing() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana", null);
        String erik = tenant.recipient("Erik", null);
        Finding finding = tenant.finding(tenant.deploy(tenant.shop, 1), 0);
        identities.erase(tenant.id, dana);

        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(1, 1, 0, 0, 0));

        assertThat(smtp.messages()).extracting(email -> email.recipients().getFirst())
                .containsExactly(tenant.addresses.get(erik));
        assertThat(tenant.sentTo(erik)).containsExactly(finding.id());
        assertThat(tenant.sentTo(dana)).isEmpty();
    }

    @Test
    void withAlertsDisabledNothingHappens() {
        Tenant tenant = new Tenant();
        tenant.recipient("Dana", null);
        tenant.finding(tenant.deploy(tenant.shop, 1), 0);
        long head = tenant.headSeq();
        AlertDispatcher disabled = dispatcher(new AlertProperties(false, "", null, "", VALID_FOR, 24, 50));

        assertThat(disabled.dispatchTenant(tenant.id)).isEqualTo(DispatchResult.NONE);
        assertThat(disabled.dispatchTenant(UUID.randomUUID())).isEqualTo(DispatchResult.NONE);

        assertThat(smtp.messages()).isEmpty();
        assertThat(tenant.headSeq()).isEqualTo(head);
        assertThat(tenant.deliveries()).isEmpty();
    }

    /** The entry names the email, the actor, the outcome and the findings: no address, name or package URL. */
    @Test
    void theAlertSentEntryHoldsIdentifiersOnly() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana", null);
        String purl = purl();
        Finding finding = tenant.finding(tenant.deploy(tenant.shop, purl), 0);

        dispatcher().dispatchTenant(tenant.id);

        EvidenceEntry sent = tenant.alerts().getFirst();
        String message = (String) sent.subject().get("message");
        assertThat(sent.subject()).isEqualTo(Map.of(
                "message", message,
                "recipient", dana,
                "delivery", "accepted",
                "findings", List.of(Map.of("finding", finding.id().toString(), "reason", "new"))));
        assertThat(UUID.fromString(message).toString()).isEqualTo(message);
        assertThat(sent.actor()).isEqualTo("system");
        assertThat(sent.artefacts()).isEmpty();
        assertThat(sent.recordedAt()).isEqualTo(RUN);
        assertThat(sent.canonical())
                .doesNotContain(tenant.addresses.get(dana), "@example.com", "Dana", purl, "alert-test-", "shop-api");
    }

    @Test
    void twoTenantsAreKeptApart() {
        Tenant mine = new Tenant();
        Tenant theirs = new Tenant();
        String dana = mine.recipient("Dana", null);
        String erik = theirs.recipient("Erik", null);
        Finding ours = mine.finding(mine.deploy(mine.shop, 1), 0);
        Finding others = theirs.finding(theirs.deploy(theirs.shop, 1), 0);

        assertThat(dispatcher().dispatchTenant(mine.id)).isEqualTo(new DispatchResult(1, 1, 0, 0, 0));

        assertThat(smtp.messages()).extracting(email -> email.recipients().getFirst())
                .containsExactly(mine.addresses.get(dana));
        assertThat(mine.sentTo(dana)).containsExactly(ours.id());
        assertThat(theirs.alerts()).isEmpty();
        assertThat(theirs.deliveries()).isEmpty();

        assertThat(dispatcher().dispatchTenant(theirs.id)).isEqualTo(new DispatchResult(1, 1, 0, 0, 0));
        assertThat(theirs.sentTo(erik)).containsExactly(others.id());
        assertThat(mine.alerts()).hasSize(1);
    }

    /** The sender notes the transaction state on the thread that talks to the server. */
    @Test
    void noTransactionIsOpenWhileTheServerIsTalkedTo() {
        Tenant tenant = new Tenant();
        tenant.recipient("Dana", null);
        tenant.recipient("Erik", tenant.shop);
        tenant.finding(tenant.deploy(tenant.shop, 1), 0);

        assertThat(dispatcher().dispatchTenant(tenant.id)).isEqualTo(new DispatchResult(2, 2, 0, 0, 0));

        assertThat(sender.transactionOpen).containsExactly(false, false);
    }

    @Test
    void aRunInsideATransactionIsRefusedBeforeAnythingIsSent() {
        Tenant tenant = new Tenant();
        tenant.recipient("Dana", null);
        tenant.finding(tenant.deploy(tenant.shop, 1), 0);

        assertThatThrownBy(() -> scope.run(tenant.id, () -> dispatcher().dispatchTenant(tenant.id)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("alerts are sent outside any transaction");

        assertThat(smtp.messages()).isEmpty();
        assertThat(sender.transactionOpen).isEmpty();
    }

    @Test
    void anUnknownTenantIsRefused() {
        assertThatThrownBy(() -> dispatcher().dispatchTenant(UUID.randomUUID()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unknown tenant");
    }
}
