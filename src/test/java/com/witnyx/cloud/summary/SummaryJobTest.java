package com.witnyx.cloud.summary;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.alert.AlertMailer;
import com.witnyx.cloud.alert.AlertProperties;
import com.witnyx.cloud.alert.Delivery;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.dossier.KnownWhenCitations;
import com.witnyx.cloud.dossier.SourceCoverage;
import com.witnyx.cloud.dossier.SourceCoverageReader;
import com.witnyx.cloud.dossier.TenantHistoryReader;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.cloud.radar.ProductionDeploys;
import com.witnyx.cloud.summary.SummaryJob.SummaryResult;
import com.witnyx.cloud.tenant.Identity;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.LoopbackSmtp;
import com.witnyx.cloud.testing.LoopbackSmtp.Stage;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.web.EvidenceFixtures;
import com.witnyx.cloud.web.LimitProperties;
import com.witnyx.cloud.web.WebProperties;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.channels.ClosedByInterruptException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.YearMonth;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.TimeZone;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Sending the monthly summary (plan C5B2, rulings 3, 8, 9 and 16, amendments A2, A8, A9, A11, A12, A13 and A16)
 * against a {@link LoopbackSmtp}. The job is built here, with the summary and alerts on, a sender to the loopback
 * server and a tenant list of the test's own tenants only, so a run never touches another test's. The summaries and
 * the coverage reader are the real ones, wrapped to count each history and coverage read and to fail on demand.
 */
@ExtendWith(OutputCaptureExtension.class)
class SummaryJobTest extends DatabaseTest {

    private static final YearMonth OCTOBER = YearMonth.of(2026, 10);
    private static final YearMonth NOVEMBER = YearMonth.of(2026, 11);
    private static final YearMonth DECEMBER = YearMonth.of(2026, 12);
    private static final Instant DECEMBER_1 = Instant.parse("2026-12-01T06:05:00Z");
    /** When a test's tenants are created, unless it says otherwise: before every month the tests send. */
    private static final Instant CREATED = Instant.parse("2026-10-05T09:00:00Z");
    private static final String WEST = "America/Los_Angeles";
    private static final String EAST = "Asia/Tokyo";
    private static final Duration DAY = Duration.ofDays(1);
    private static final String FROM = "summaries@witnyx.example";
    private static final String KEY = Base64.getEncoder()
            .encodeToString("the summary job test's own acknowledge key".getBytes(StandardCharsets.US_ASCII));
    private static final SummaryProperties SUMMARY_ON = new SummaryProperties(true, "0 5 6 * * *", 7);
    private static final AlertProperties ALERTS_ON = new AlertProperties(true, FROM,
            URI.create("https://app.example.com"), KEY, Duration.ofDays(30), 24, 50);
    private static final AlertProperties ALERTS_OFF = new AlertProperties(false, "", null, "", Duration.ofDays(30),
            24, 50);
    private static final WebProperties.Oidc OIDC = new WebProperties.Oidc("https://idp.example.com/realms/rl",
            URI.create("https://idp.example.com/auth"), URI.create("https://idp.example.com/token"),
            URI.create("https://idp.example.com/jwks"), null, "witnyx", "client-secret", null, null);
    private static final WebProperties WEB = new WebProperties(true, URI.create("https://app.example.com"), OIDC,
            false, URI.create("https://www.example.com"), null);
    private static final WebProperties WEB_OFF = new WebProperties(false, null, null, false, null, null);
    private static final URI WEB_APP = URI.create("https://app.example.com/");
    private static final URI PRIVACY_NOTICE = URI.create("https://app.example.com/legal/privacy");
    private static final String SECRET = "relation summary_deliveries: " + UUID.randomUUID();

    @Autowired
    LimitProperties limits;

    @Autowired
    TenantDirectory directory;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    SummaryRecipients recipients;

    @Autowired
    SummaryDeliveries deliveries;

    @Autowired
    MonthlySummaries summaries;

    @Autowired
    TenantHistoryReader histories;

    @Autowired
    KnownWhenCitations knownWhen;

    @Autowired
    LedgerProperties ledger;

    @Autowired
    SourceCoverageReader coverage;

    @Autowired
    EvidenceLog evidence;

    @Autowired
    ArtefactStore store;

    @Autowired
    TenantScope scope;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    ApiKeys keys;

    @Autowired
    FindingStore findings;

    @Autowired
    ProductionDeploys productionDeploys;

    @Autowired
    MutableClock clock;

    private LoopbackSmtp smtp;
    private RecordingSender sender;
    private Tenants tenants;
    private CountingSummaries built;
    private CountingCoverage sources;

    @BeforeEach
    void setUp() {
        clock.set(DECEMBER_1);
        smtp = LoopbackSmtp.start();
        sender = new RecordingSender(smtp.port());
        tenants = new Tenants();
        built = new CountingSummaries();
        sources = new CountingCoverage();
    }

    @AfterEach
    void tearDown() {
        smtp.close();
        clock.set(TEST_START);
        Thread.interrupted();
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

    /** The tenant list: this test's tenants only, in the order they were made. It can fail, or wait to be released. */
    private final class Tenants extends TenantDirectory {

        final List<UUID> ids = new CopyOnWriteArrayList<>();
        final AtomicInteger reads = new AtomicInteger();
        volatile RuntimeException failure;
        volatile CountDownLatch inside;
        volatile CountDownLatch release;

        Tenants() {
            super(jdbc, evidence, scope, clock, limits);
        }

        @Override
        public List<UUID> tenantIds() {
            reads.incrementAndGet();
            if (failure != null) {
                throw failure;
            }
            if (release != null) {
                inside.countDown();
                try {
                    assertThat(release.await(10, TimeUnit.SECONDS)).isTrue();
                } catch (InterruptedException e) {
                    throw new IllegalStateException(e);
                }
            }
            return List.copyOf(ids);
        }
    }

    /** The real summaries, noting each tenant whose history is read; they fail for the tenants in {@code failing}. */
    private final class CountingSummaries extends MonthlySummaries {

        final List<UUID> tenants = new CopyOnWriteArrayList<>();
        final Set<UUID> failing = ConcurrentHashMap.newKeySet();

        CountingSummaries() {
            super(histories, knownWhen, ledger, clock);
        }

        @Override
        public MonthlySummary build(UUID tenant, YearMonth month, Instant to, List<SourceCoverage> coverage) {
            tenants.add(tenant);
            if (failing.contains(tenant)) {
                throw new IllegalStateException(SECRET);
            }
            return super.build(tenant, month, to, coverage);
        }
    }

    /** The real coverage reader, noting each period it reads as {@code [from, to]}; it fails while {@code failing}. */
    private final class CountingCoverage extends SourceCoverageReader {

        final List<List<Instant>> periods = new CopyOnWriteArrayList<>();
        volatile boolean failing;

        CountingCoverage() {
            super(evidence, store);
        }

        @Override
        public List<SourceCoverage> coverage(Instant from, Instant to) {
            periods.add(List.of(from, to));
            if (failing) {
                throw new IllegalStateException(SECRET);
            }
            return super.coverage(from, to);
        }
    }

    /**
     * The delivery rows, which interrupt the thread at the first attempt they record: after writing its row, or, with
     * {@code before}, just before, in which case the write fails as an interrupt-closed connection does (it is
     * simulated, not left to the driver: see the test that uses it).
     */
    private final class InterruptingDeliveries extends SummaryDeliveries {

        final boolean before;
        final AtomicInteger records = new AtomicInteger();

        InterruptingDeliveries(boolean before) {
            super(jdbc, scope, clock);
            this.before = before;
        }

        @Override
        public void record(UUID tenant, YearMonth month, String recipient, UUID messageId, Delivery delivery) {
            boolean first = records.incrementAndGet() == 1;
            if (first && before) {
                Thread.currentThread().interrupt();
                throw new DataAccessResourceFailureException("connection closed by an interrupt",
                        new ClosedByInterruptException());
            }
            super.record(tenant, month, recipient, messageId, delivery);
            if (first) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /** The people, whose second address look-up fails, as a database that goes away mid-run would. */
    private final class FailingOnTheSecondLookUp extends IdentityDirectory {

        final AtomicInteger lookUps = new AtomicInteger();

        FailingOnTheSecondLookUp() {
            super(jdbc, scope, clock);
        }

        @Override
        public Optional<Identity> resolve(UUID tenant, String actor) {
            if (lookUps.incrementAndGet() == 2) {
                throw new DataAccessResourceFailureException(SECRET);
            }
            return identities.resolve(tenant, actor);
        }
    }

    /** The people, with one erased after the recipients were read: their address is no longer found. */
    private final class ErasedDuringTheRun extends IdentityDirectory {

        final String erased;

        ErasedDuringTheRun(String erased) {
            super(jdbc, scope, clock);
            this.erased = erased;
        }

        @Override
        public Optional<Identity> resolve(UUID tenant, String actor) {
            return actor.equals(erased) ? Optional.empty() : identities.resolve(tenant, actor);
        }
    }

    private SummaryJob job() {
        return job(SUMMARY_ON, ALERTS_ON, WEB);
    }

    private SummaryJob job(SummaryProperties summary, AlertProperties alerts, WebProperties web) {
        return job(summary, alerts, web, deliveries, identities);
    }

    private SummaryJob job(SummaryProperties summary, AlertProperties alerts, WebProperties web,
                           SummaryDeliveries rows, IdentityDirectory people) {
        return new SummaryJob(summary, alerts, web, tenants, recipients, rows, people, built, sources,
                new AlertMailer(sender, clock), clock);
    }

    /** One delivery row, as the table holds it. */
    private record Row(LocalDate month, String recipient, UUID message, String delivery) {
    }

    /** A tenant of this test's own, on the job's tenant list. */
    private final class Tenant {

        final String name = "Summary job " + UUID.randomUUID();
        final UUID id;
        final Map<String, String> addresses = new HashMap<>();

        /** A tenant created on {@link #CREATED}. */
        Tenant() {
            this(CREATED);
        }

        /** A tenant created at {@code createdAt}; the clock is set back afterwards. */
        Tenant(Instant createdAt) {
            Instant now = clock.instant();
            clock.set(createdAt);
            try {
                id = directory.createTenant(name).id();
            } finally {
                clock.set(now);
            }
            tenants.ids.add(id);
        }

        String person(String first) {
            String address = first.toLowerCase(Locale.ROOT) + "-" + UUID.randomUUID() + "@example.com";
            String actor = identities.create(id, first + " Example", address);
            addresses.put(actor, address);
            return actor;
        }

        String recipient(String first) {
            String actor = person(first);
            recipients.add(id, actor);
            return actor;
        }

        List<Row> rows() {
            return ownerJdbc().sql("""
                            SELECT month, recipient, message_id, delivery FROM summary_deliveries
                            WHERE tenant_id = ? ORDER BY id""")
                    .param(id)
                    .query((rs, n) -> new Row(rs.getObject("month", LocalDate.class), rs.getString("recipient"),
                            rs.getObject("message_id", UUID.class), rs.getString("delivery")))
                    .list();
        }

        /** The emails the server accepted for {@code actor}. */
        List<LoopbackSmtp.Message> sentTo(String actor) {
            return smtp.messages().stream()
                    .filter(message -> message.recipients().equals(List.of(addresses.get(actor))))
                    .toList();
        }
    }

    private static Row row(YearMonth month, String recipient, String delivery) {
        return new Row(month.atDay(1), recipient, null, delivery);
    }

    /** The rows without their message IDs, to compare with {@link #row}. */
    private static List<Row> withoutIds(List<Row> rows) {
        return rows.stream().map(row -> new Row(row.month(), row.recipient(), null, row.delivery())).toList();
    }

    /** The body the job sends for the tenant's month, as the summary reads now, with lines ending in CRLF. */
    private String body(UUID tenant, YearMonth month, URI webApp, URI privacyNotice) {
        Instant from = MonthlySummaries.start(month);
        Instant to = MonthlySummaries.end(month);
        return SummaryText.body(summaries.build(tenant, month, to, coverage.coverage(from, to)), webApp,
                privacyNotice).replace("\n", "\r\n");
    }

    private static List<String> linesContaining(CapturedOutput output, String text) {
        return output.getAll().lines().filter(line -> line.contains(text)).toList();
    }

    /** Runs {@code work} with the JVM's default zone set to {@code zone}, and sets the old one back. */
    private static void inZone(String zone, Runnable work) {
        TimeZone saved = TimeZone.getDefault();
        TimeZone.setDefault(TimeZone.getTimeZone(zone));
        try {
            work.run();
        } finally {
            TimeZone.setDefault(saved);
        }
    }

    /** Runs the job on a virtual thread, as Spring's scheduler does with virtual threads on, and waits for it. */
    private static void runOnAVirtualThread(SummaryJob job) throws InterruptedException {
        Thread runner = Thread.ofVirtual().start(job::run);
        assertThat(runner.join(Duration.ofSeconds(60))).isTrue();
    }

    @Test
    void theScheduleComesFromConfigurationAndRunsInUtc() throws NoSuchMethodException {
        Scheduled scheduled = SummaryJob.class.getMethod("run").getAnnotation(Scheduled.class);

        assertThat(scheduled).isNotNull();
        assertThat(scheduled.cron()).isEqualTo("${witnyx.summary.cron}");
        assertThat(scheduled.zone()).isEqualTo("UTC");
    }

    /**
     * On the first send day each recipient of each tenant gets last month's summary of their own tenant, once, with
     * the links to the web app and its privacy notice. A person who is not a recipient gets nothing. The coverage is
     * read once for both tenants, and the information line holds counts only.
     */
    @Test
    void eachRecipientOfEachTenantGetsLastMonthsSummaryOnce(CapturedOutput output) {
        Tenant mine = new Tenant();
        Tenant theirs = new Tenant();
        String dana = mine.recipient("Dana");
        String erik = mine.recipient("Erik");
        String gustav = mine.person("Gustav");
        String fatima = theirs.recipient("Fatima");

        job().run();

        assertThat(smtp.messages()).hasSize(3);
        for (String actor : List.of(dana, erik)) {
            LoopbackSmtp.Message email = mine.sentTo(actor).getFirst();
            assertThat(mine.sentTo(actor)).hasSize(1);
            assertThat(email.from()).isEqualTo(FROM);
            assertThat(email.headers())
                    .contains("Subject: Witnyx monthly summary: November 2026\r\n")
                    .contains("To: " + mine.addresses.get(actor) + "\r\n")
                    .contains("Auto-Submitted: auto-generated\r\n")
                    .contains("Content-Type: text/plain; charset=UTF-8\r\n");
            assertThat(email.body()).isEqualTo(body(mine.id, NOVEMBER, WEB_APP, PRIVACY_NOTICE))
                    .contains("Organisation: " + mine.name + "\r\n")
                    .doesNotContain(theirs.name);
        }
        assertThat(mine.sentTo(gustav)).isEmpty();
        assertThat(theirs.sentTo(fatima).getFirst().body())
                .isEqualTo(body(theirs.id, NOVEMBER, WEB_APP, PRIVACY_NOTICE))
                .contains("Organisation: " + theirs.name + "\r\n")
                .endsWith("\r\n\r\nWeb app: https://app.example.com/\r\n"
                        + "Privacy notice: https://app.example.com/legal/privacy\r\n")
                .doesNotContain(mine.name);

        assertThat(withoutIds(mine.rows())).containsExactlyInAnyOrder(row(NOVEMBER, dana, "accepted"),
                row(NOVEMBER, erik, "accepted"));
        assertThat(withoutIds(theirs.rows())).containsExactly(row(NOVEMBER, fatima, "accepted"));
        for (Row row : mine.rows()) {
            assertThat(mine.sentTo(row.recipient()).getFirst().headers())
                    .contains("Message-ID: <" + row.message() + "@witnyx.example>\r\n");
        }
        assertThat(built.tenants).containsExactly(mine.id, theirs.id);
        assertThat(sources.periods).containsExactly(List.of(Instant.parse("2026-11-01T00:00:00Z"),
                Instant.parse("2026-12-01T00:00:00Z")));
        assertThat(linesContaining(output, "summary: ")).singleElement().asString()
                .containsPattern("\\bINFO\\b")
                .endsWith("summary: 2 tenants (0 stopped) for 2026-11: 3 emails (3 accepted, 0 refused, 0 failed)");
        assertThat(output.getAll()).doesNotContain(mine.name, theirs.name, "@example.com", "Dana", "Fatima");

        job().run();
        clock.advance(DAY);
        job().run();

        assertThat(smtp.messages()).hasSize(3);
        assertThat(mine.rows()).hasSize(2);
        assertThat(built.tenants).hasSize(2);
        assertThat(sources.periods).hasSize(1);
        assertThat(linesContaining(output, "summary: 2 tenants (0 stopped) for 2026-11: 0 emails (0 accepted, "
                + "0 refused, 0 failed)")).hasSize(2);
    }

    /** {@code runTenant} sends the month and the coverage it is given, and reports what the server answered. */
    @Test
    void runTenantSendsTheMonthItIsGivenWithTheCoverageItIsGiven() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana");
        List<SourceCoverage> given = List.of(new SourceCoverage("osv", null, null, 0, List.of()));

        assertThat(job().runTenant(tenant.id, OCTOBER, given)).isEqualTo(new SummaryResult(1, 0, 0));
        assertThat(job().runTenant(tenant.id, OCTOBER, given)).isEqualTo(SummaryResult.NONE);

        String expected = SummaryText.body(summaries.build(tenant.id, OCTOBER, MonthlySummaries.end(OCTOBER), given),
                WEB_APP, PRIVACY_NOTICE).replace("\n", "\r\n");
        assertThat(tenant.sentTo(dana)).singleElement().satisfies(email -> {
            assertThat(email.headers()).contains("Subject: Witnyx monthly summary: October 2026\r\n");
            assertThat(email.body()).isEqualTo(expected);
        });
        assertThat(withoutIds(tenant.rows())).containsExactly(row(OCTOBER, dana, "accepted"));
        assertThat(built.tenants).containsExactly(tenant.id);
        assertThat(sources.periods).isEmpty();
        assertThat(new SummaryResult(2, 3, 4).emails()).isEqualTo(9);
    }

    /**
     * Amendment A12: the web app's address only when the web is on and its settings pass the check, and the privacy
     * notice's only when, in addition, a website address is set. A refused setting is not logged here.
     */
    @Test
    void theLinksNeedTheWebOnWithSettingsThatPassAndThePrivacyNoticeAWebsite(CapturedOutput output) {
        assertThat(SummaryJob.webApp(WEB)).isEqualTo(WEB_APP);
        assertThat(SummaryJob.privacyNotice(WEB)).isEqualTo(PRIVACY_NOTICE);

        WebProperties trailingSlash = new WebProperties(true, URI.create("HTTPS://app.example.com:8443/"), OIDC,
                false, URI.create("https://www.example.com/"), null);
        assertThat(SummaryJob.webApp(trailingSlash)).isEqualTo(URI.create("https://app.example.com:8443/"));
        assertThat(SummaryJob.privacyNotice(trailingSlash))
                .isEqualTo(URI.create("https://app.example.com:8443/legal/privacy"));

        WebProperties noWebsite = new WebProperties(true, URI.create("https://app.example.com"), OIDC, false, null, null);
        assertThat(SummaryJob.webApp(noWebsite)).isEqualTo(WEB_APP);
        assertThat(SummaryJob.privacyNotice(noWebsite)).isNull();

        assertThat(SummaryJob.webApp(WEB_OFF)).isNull();
        assertThat(SummaryJob.privacyNotice(WEB_OFF)).isNull();
        WebProperties offWithAddresses = new WebProperties(false, URI.create("https://app.example.com"), OIDC, false,
                URI.create("https://www.example.com"), null);
        assertThat(SummaryJob.webApp(offWithAddresses)).isNull();
        assertThat(SummaryJob.privacyNotice(offWithAddresses)).isNull();

        WebProperties.Oidc noSecret = new WebProperties.Oidc(OIDC.issuer(), OIDC.authorizationUri(),
                OIDC.tokenUri(), OIDC.jwkSetUri(), null, OIDC.clientId(), "", null, null);
        WebProperties refused = new WebProperties(true, URI.create("https://app.example.com"), noSecret, false,
                URI.create("https://www.example.com"), null);
        assertThat(SummaryJob.webApp(refused)).isNull();
        assertThat(SummaryJob.privacyNotice(refused)).isNull();
        new SummaryJob(SUMMARY_ON, ALERTS_ON, refused, tenants, recipients, deliveries, identities, built, sources,
                new AlertMailer(sender, clock), clock);
        assertThat(output.getAll()).doesNotContain("client-secret must be set");
    }

    @Test
    void withTheWebOffTheEmailHasNoLinks() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana");

        job(SUMMARY_ON, ALERTS_ON, WEB_OFF).run();

        assertThat(tenant.sentTo(dana)).singleElement().satisfies(email -> assertThat(email.body())
                .isEqualTo(body(tenant.id, NOVEMBER, null, null))
                .doesNotContain("Web app:", "Privacy notice:", "https://"));
    }

    /** An erased person's row is gone with them (the foreign key cascades), so they get nothing. */
    @Test
    void anErasedRecipientGetsNothing() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana");
        String erik = tenant.recipient("Erik");
        identities.erase(tenant.id, dana);

        job().run();

        assertThat(smtp.messages()).extracting(email -> email.recipients().getFirst())
                .containsExactly(tenant.addresses.get(erik));
        assertThat(withoutIds(tenant.rows())).containsExactly(row(NOVEMBER, erik, "accepted"));
    }

    /** The address is read at sending time: a person erased since the recipients were read gets nothing, no row. */
    @Test
    void aPersonErasedAfterTheRecipientsWereReadGetsNothingAndNoRow() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana");
        String erik = tenant.recipient("Erik");

        job(SUMMARY_ON, ALERTS_ON, WEB, deliveries, new ErasedDuringTheRun(dana)).run();

        assertThat(tenant.sentTo(dana)).isEmpty();
        assertThat(tenant.sentTo(erik)).hasSize(1);
        assertThat(withoutIds(tenant.rows())).containsExactly(row(NOVEMBER, erik, "accepted"));
    }

    /**
     * Ruling 8 and amendments A13 and A16: a refused address gets nothing more for the month; a failed email is tried
     * again at the next send day, until accepted, and its failure is logged as an alert's is, by its ID.
     */
    @Test
    void aRefusedRecipientGetsNothingMoreAndAFailedOneIsTriedAgainTheNextSendDay(CapturedOutput output) {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana");
        smtp.answer(Stage.RCPT, 550, "5.1.1 no such mailbox");

        job().run();
        String erik = tenant.recipient("Erik");
        smtp.answer(Stage.RCPT, 451, "4.2.1 mailbox busy");
        clock.advance(DAY);
        job().run();
        smtp.accept();
        clock.advance(DAY);
        job().run();
        clock.advance(DAY);
        job().run();

        assertThat(withoutIds(tenant.rows())).containsExactly(row(NOVEMBER, dana, "refused"),
                row(NOVEMBER, erik, "failed"), row(NOVEMBER, erik, "accepted"));
        assertThat(smtp.messages()).extracting(email -> email.recipients().getFirst())
                .containsExactly(tenant.addresses.get(erik));
        List<Row> rows = tenant.rows();
        assertThat(linesContaining(output, "alerts: email " + rows.get(0).message() + " refused ("))
                .singleElement().asString().containsPattern("\\bWARN\\b");
        assertThat(linesContaining(output, "alerts: email " + rows.get(1).message() + " failed ("))
                .singleElement().asString().containsPattern("\\bWARN\\b");
        assertThat(linesContaining(output, "summary: ")).extracting(line -> line.substring(line.indexOf("summary: ")))
                .containsExactly(
                        "summary: 1 tenants (0 stopped) for 2026-11: 1 emails (0 accepted, 1 refused, 0 failed)",
                        "summary: 1 tenants (0 stopped) for 2026-11: 1 emails (0 accepted, 0 refused, 1 failed)",
                        "summary: 1 tenants (0 stopped) for 2026-11: 1 emails (1 accepted, 0 refused, 0 failed)",
                        "summary: 1 tenants (0 stopped) for 2026-11: 0 emails (0 accepted, 0 refused, 0 failed)");
        assertThat(output.getAll()).doesNotContain("@example.com");
    }

    /**
     * Ruling 3 and amendment A8: only days 1 to send-days send, and then last month's summary. A run on another day
     * reads nothing and writes no line; a month the service missed on all its send days is not sent late. The days
     * are UTC days whatever the JVM's zone (R31): each run here is at a time when it is still the day before west of
     * UTC.
     */
    @Test
    void aRunAfterTheSendDaysSendsNothingAndAMissedMonthIsNotSentLate(CapturedOutput output) {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana");

        inZone(WEST, () -> {
            clock.set(Instant.parse("2026-12-08T03:00:00Z"));
            job().run();
            clock.set(Instant.parse("2026-12-02T01:00:00Z"));
            job(new SummaryProperties(true, "0 5 6 * * *", 1), ALERTS_ON, WEB).run();
        });

        assertThat(tenants.reads).hasValue(0);
        assertThat(smtp.messages()).isEmpty();
        assertThat(linesContaining(output, "summary: ")).isEmpty();

        inZone(WEST, () -> {
            clock.set(Instant.parse("2027-01-01T02:00:00Z"));
            job().run();
        });

        assertThat(tenant.sentTo(dana)).singleElement().satisfies(email -> assertThat(email.headers())
                .contains("Subject: Witnyx monthly summary: December 2026\r\n"));
        assertThat(withoutIds(tenant.rows())).containsExactly(row(DECEMBER, dana, "accepted"));
    }

    /**
     * The first and the last send days are UTC days whatever the JVM's zone (R31): at 02:00 UTC on the 1st it is still
     * 30 November west of UTC, and at 23:59:59 UTC on the 7th it is already the 8th east of it.
     */
    @Test
    void theFirstAndTheLastSendDaysAreUtcDaysWhateverTheJvmsZone() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana");

        inZone(WEST, () -> {
            clock.set(Instant.parse("2026-12-01T02:00:00Z"));
            job().run();
        });
        String erik = tenant.recipient("Erik");
        inZone(EAST, () -> {
            clock.set(Instant.parse("2026-12-07T23:59:59Z"));
            job().run();
        });

        assertThat(withoutIds(tenant.rows())).containsExactly(row(NOVEMBER, dana, "accepted"),
                row(NOVEMBER, erik, "accepted"));
    }

    /** Ruling 9: both switches must be on. The run then reads nothing at all. */
    @Test
    void withAlertsOffOrTheSummaryOffNothingIsSent() {
        Tenant tenant = new Tenant();
        tenant.recipient("Dana");

        job(SUMMARY_ON, ALERTS_OFF, WEB).run();
        job(new SummaryProperties(false, "0 5 6 * * *", 7), ALERTS_ON, WEB).run();

        assertThat(tenants.reads).hasValue(0);
        assertThat(smtp.messages()).isEmpty();
        assertThat(tenant.rows()).isEmpty();
    }

    /**
     * Amendment A2: a tenant whose run stops writes one error line with its ID and the exception's class, never the
     * message, and the next tenant still gets its summary. Here it stops before any email, so no row stops the next
     * day's run from trying again.
     */
    @Test
    void aFailingTenantDoesNotStopTheNextOneAndIsTriedAgainTheNextDay(CapturedOutput output) {
        Tenant failing = new Tenant();
        Tenant next = new Tenant();
        String dana = failing.recipient("Dana");
        String erik = next.recipient("Erik");
        built.failing.add(failing.id);

        job().run();

        assertThat(failing.rows()).isEmpty();
        assertThat(withoutIds(next.rows())).containsExactly(row(NOVEMBER, erik, "accepted"));
        assertThat(linesContaining(output, "summary: the run for tenant " + failing.id
                + " stopped (java.lang.IllegalStateException); the emails it sent before are counted, and its other "
                + "recipients are tried at a later run")).singleElement().asString()
                .containsPattern("\\bERROR\\b");
        assertThat(linesContaining(output, "summary: 2 tenants (1 stopped) for 2026-11: 1 emails (1 accepted, "
                + "0 refused, 0 failed)")).hasSize(1);
        assertThat(output.getAll()).doesNotContain(SECRET);

        built.failing.clear();
        clock.advance(DAY);
        job().run();

        assertThat(withoutIds(failing.rows())).containsExactly(row(NOVEMBER, dana, "accepted"));
        assertThat(next.rows()).hasSize(1);
        assertThat(smtp.messages()).hasSize(2);
    }

    /**
     * Plan M9d, scan F1: a tenant whose chain is over {@code witnyx.limits.max-history-entries} (2 here) is skipped
     * with one warning that names the tenant, its entries and the setting. It is not a failure: no error line, the
     * run's count of stopped tenants stays 0, and the next tenant still gets its summary.
     */
    @Test
    void aTenantWhoseHistoryIsOverTheLimitIsSkippedWithOneWarningAndTheNextOneIsSent(CapturedOutput output) {
        Tenant big = new Tenant();
        Tenant next = new Tenant();
        big.recipient("Dana");
        String erik = next.recipient("Erik");
        EvidenceFixtures fixtures = new EvidenceFixtures(recorder, keys, evidence, findings, directory, scope);
        clock.set(Instant.parse("2026-11-10T10:00:00Z"));
        UUID service = directory.createService(big.id, "shop-api").id();
        for (int i = 0; i < 3; i++) {
            fixtures.deploy(big.id, service, "production", "pkg:npm/left-pad@1.3." + i);
        }
        fixtures.deploy(next.id, directory.createService(next.id, "shop-api").id(), "production",
                "pkg:npm/left-pad@1.3.0");
        clock.set(DECEMBER_1);
        TenantHistoryReader small = new TenantHistoryReader(evidence, directory, identities, productionDeploys, scope,
                new LimitProperties(20, 20, 1, 5_000, 10_000, 1_000, 100, 5, 50, 5, 2));
        SummaryJob limited = new SummaryJob(SUMMARY_ON, ALERTS_ON, WEB, tenants, recipients, deliveries, identities,
                new MonthlySummaries(small, knownWhen, ledger, clock), sources, new AlertMailer(sender, clock), clock);

        limited.run();

        assertThat(big.rows()).isEmpty();
        assertThat(withoutIds(next.rows())).containsExactly(row(NOVEMBER, erik, "accepted"));
        assertThat(linesContaining(output, "summary: tenant " + big.id + " skipped: its history has 3 entries, more "
                + "than witnyx.limits.max-history-entries (2)")).singleElement().asString()
                .containsPattern("\\bWARN\\b");
        assertThat(linesContaining(output, "summary: 2 tenants (0 stopped) for 2026-11: 1 emails (1 accepted, "
                + "0 refused, 0 failed)")).hasSize(1);
        assertThat(linesContaining(output, "summary: the run for tenant " + big.id)).isEmpty();
    }

    /** An unknown tenant on the list stops alone, like any other tenant whose run stops. */
    @Test
    void aTenantThatNoLongerExistsStopsAloneAndTheOthersAreSent(CapturedOutput output) {
        UUID unknown = UUID.randomUUID();
        tenants.ids.add(unknown);
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana");

        job().run();

        assertThat(withoutIds(tenant.rows())).containsExactly(row(NOVEMBER, dana, "accepted"));
        assertThat(linesContaining(output, "summary: the run for tenant " + unknown
                + " stopped (java.lang.IllegalArgumentException)")).hasSize(1);
    }

    /**
     * The controller's ruling R25: a tenant whose run stops after an email went out counts that email in the
     * information line, and its error line says the run stopped. The recipient it reached has a row and is not sent
     * again; the other is tried at the next run.
     */
    @Test
    void aTenantThatStopsAfterAnEmailWentOutCountsItAndTriesTheOthersLater(CapturedOutput output) {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana");
        String erik = tenant.recipient("Erik");

        job(SUMMARY_ON, ALERTS_ON, WEB, deliveries, new FailingOnTheSecondLookUp()).run();

        assertThat(tenant.rows()).hasSize(1);
        String reached = tenant.rows().getFirst().recipient();
        String other = reached.equals(dana) ? erik : dana;
        assertThat(withoutIds(tenant.rows())).containsExactly(row(NOVEMBER, reached, "accepted"));
        assertThat(smtp.messages()).extracting(email -> email.recipients().getFirst())
                .containsExactly(tenant.addresses.get(reached));
        assertThat(linesContaining(output, "summary: the run for tenant " + tenant.id
                + " stopped (org.springframework.dao.DataAccessResourceFailureException); the emails it sent before "
                + "are counted, and its other recipients are tried at a later run")).singleElement().asString()
                .containsPattern("\\bERROR\\b");
        assertThat(linesContaining(output, "summary: 1 tenants (1 stopped) for 2026-11: 1 emails (1 accepted, "
                + "0 refused, 0 failed)")).hasSize(1);
        assertThat(output.getAll()).doesNotContain(SECRET);

        clock.advance(DAY);
        job().run();

        assertThat(withoutIds(tenant.rows())).containsExactly(row(NOVEMBER, reached, "accepted"),
                row(NOVEMBER, other, "accepted"));
        assertThat(smtp.messages()).hasSize(2);
    }

    /**
     * The controller's ruling R28: a tenant created at or after a month's end gets no summary of that month and costs
     * no history or coverage read; one created before it, even on its last second, gets its first summary of that
     * (partial) month. The creation time is the tenant's own row's.
     */
    @Test
    void aTenantCreatedAtOrAfterTheMonthsEndGetsNoSummaryOfIt(CapturedOutput output) {
        clock.set(Instant.parse("2026-12-02T06:05:00Z"));
        Tenant during = new Tenant(Instant.parse("2026-12-02T05:00:00Z"));
        Tenant atTheEnd = new Tenant(Instant.parse("2026-12-01T00:00:00Z"));
        Tenant before = new Tenant(Instant.parse("2026-11-30T23:59:59Z"));
        String dana = during.recipient("Dana");
        String erik = atTheEnd.recipient("Erik");
        String fatima = before.recipient("Fatima");

        job().run();

        assertThat(during.rows()).isEmpty();
        assertThat(atTheEnd.rows()).isEmpty();
        assertThat(withoutIds(before.rows())).containsExactly(row(NOVEMBER, fatima, "accepted"));
        assertThat(built.tenants).containsExactly(before.id);
        assertThat(sources.periods).hasSize(1);
        assertThat(linesContaining(output, "summary: 3 tenants (0 stopped) for 2026-11: 1 emails (1 accepted, "
                + "0 refused, 0 failed)")).hasSize(1);

        clock.set(Instant.parse("2027-01-01T06:05:00Z"));
        job().run();

        assertThat(withoutIds(during.rows())).containsExactly(row(DECEMBER, dana, "accepted"));
        assertThat(withoutIds(atTheEnd.rows())).containsExactly(row(DECEMBER, erik, "accepted"));
        assertThat(withoutIds(before.rows())).containsExactly(row(NOVEMBER, fatima, "accepted"),
                row(DECEMBER, fatima, "accepted"));
    }

    /**
     * The controller's ruling R29: whatever the cron, a recipient is tried at most once a UTC day, and a day with no
     * one to try reads no history. Hourly runs that fail try once; the next UTC day tries again, even while it is
     * still the same day west of UTC.
     */
    @Test
    void aRecipientIsTriedAtMostOnceAUtcDayWhateverTheCron() {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana");
        SummaryProperties hourly = new SummaryProperties(true, "0 5 * * * *", 7);
        smtp.answer(Stage.RCPT, 451, "4.2.1 mailbox busy");

        inZone(WEST, () -> {
            for (int run = 0; run < 5; run++) {
                job(hourly, ALERTS_ON, WEB).run();
                clock.advance(Duration.ofHours(1));
            }
            clock.set(Instant.parse("2026-12-01T23:59:59Z"));
            job(hourly, ALERTS_ON, WEB).run();
        });

        assertThat(withoutIds(tenant.rows())).containsExactly(row(NOVEMBER, dana, "failed"));
        assertThat(built.tenants).hasSize(1);

        smtp.accept();
        inZone(WEST, () -> {
            clock.set(Instant.parse("2026-12-02T00:00:00Z"));
            job(hourly, ALERTS_ON, WEB).run();
            clock.advance(Duration.ofHours(1));
            job(hourly, ALERTS_ON, WEB).run();
        });

        assertThat(withoutIds(tenant.rows())).containsExactly(row(NOVEMBER, dana, "failed"),
                row(NOVEMBER, dana, "accepted"));
        assertThat(smtp.messages()).hasSize(1);
        assertThat(built.tenants).hasSize(2);
    }

    /** Amendment A2: without the tenant list nothing is sent that day; the next send day tries again. */
    @Test
    void aTenantListThatCannotBeReadSendsNothingThatDay(CapturedOutput output) {
        Tenant tenant = new Tenant();
        String dana = tenant.recipient("Dana");
        tenants.failure = new DataAccessResourceFailureException(SECRET);

        job().run();

        assertThat(smtp.messages()).isEmpty();
        assertThat(built.tenants).isEmpty();
        assertThat(linesContaining(output, "summary: ")).singleElement().asString()
                .containsPattern("\\bERROR\\b")
                .endsWith("summary: the tenant list could not be read "
                        + "(org.springframework.dao.DataAccessResourceFailureException); nothing is sent today");
        assertThat(output.getAll()).doesNotContain(SECRET);

        tenants.failure = null;
        clock.advance(DAY);
        job().run();

        assertThat(withoutIds(tenant.rows())).containsExactly(row(NOVEMBER, dana, "accepted"));
    }

    /**
     * Amendments A2 and A11: a summary never goes out without its coverage. When the coverage cannot be read, nothing
     * is sent that day and no history is read; the next send day reads it again, once for every tenant.
     */
    @Test
    void withoutTheSourcesCoverageNothingIsSentThatDay(CapturedOutput output) {
        Tenant mine = new Tenant();
        Tenant theirs = new Tenant();
        String dana = mine.recipient("Dana");
        String erik = theirs.recipient("Erik");
        sources.failing = true;

        job().run();

        assertThat(smtp.messages()).isEmpty();
        assertThat(mine.rows()).isEmpty();
        assertThat(theirs.rows()).isEmpty();
        assertThat(built.tenants).isEmpty();
        assertThat(sources.periods).hasSize(1);
        assertThat(linesContaining(output, "summary: ")).singleElement().asString()
                .containsPattern("\\bERROR\\b")
                .endsWith("summary: the sources' coverage could not be read (java.lang.IllegalStateException); "
                        + "nothing is sent today");
        assertThat(output.getAll()).doesNotContain(SECRET);

        sources.failing = false;
        clock.advance(DAY);
        job().run();

        assertThat(withoutIds(mine.rows())).containsExactly(row(NOVEMBER, dana, "accepted"));
        assertThat(withoutIds(theirs.rows())).containsExactly(row(NOVEMBER, erik, "accepted"));
        assertThat(sources.periods).hasSize(2);
    }

    /**
     * Amendment A11: a tenant's history is read only when someone is still to get its summary, and the coverage only
     * when some tenant needs it. A tenant without recipients, one whose recipient's email was accepted and one whose
     * recipient's address was refused cost neither; a recipient whose attempts all failed is still to get it.
     */
    @Test
    void historiesAndTheCoverageAreReadOnlyWhenSomeoneIsStillToGetTheSummary(CapturedOutput output) {
        Tenant nobody = new Tenant();
        nobody.person("Dana");
        Tenant accepted = new Tenant();
        deliveries.record(accepted.id, NOVEMBER, accepted.recipient("Erik"), UUID.randomUUID(), Delivery.ACCEPTED);
        Tenant refused = new Tenant();
        deliveries.record(refused.id, NOVEMBER, refused.recipient("Fatima"), UUID.randomUUID(), Delivery.REFUSED);

        job().run();

        assertThat(built.tenants).isEmpty();
        assertThat(sources.periods).isEmpty();
        assertThat(smtp.messages()).isEmpty();
        assertThat(linesContaining(output, "summary: 3 tenants (0 stopped) for 2026-11: 0 emails (0 accepted, "
                + "0 refused, 0 failed)")).hasSize(1);

        Tenant failedBefore = new Tenant();
        String gustav = failedBefore.recipient("Gustav");
        deliveries.record(failedBefore.id, NOVEMBER, gustav, UUID.randomUUID(), Delivery.FAILED);
        clock.advance(DAY);
        job().run();

        assertThat(built.tenants).containsExactly(failedBefore.id);
        assertThat(sources.periods).hasSize(1);
        assertThat(withoutIds(failedBefore.rows())).containsExactly(row(NOVEMBER, gustav, "failed"),
                row(NOVEMBER, gustav, "accepted"));
    }

    /** The sender notes the transaction state on the thread that talks to the server. */
    @Test
    void noTransactionIsOpenWhileTheServerIsTalkedTo() {
        Tenant tenant = new Tenant();
        tenant.recipient("Dana");
        tenant.recipient("Erik");

        job().run();

        assertThat(sender.transactionOpen).containsExactly(false, false);
    }

    @Test
    void aRunInsideATransactionIsRefusedBeforeAnythingIsSent() {
        Tenant tenant = new Tenant();
        tenant.recipient("Dana");
        SummaryJob job = job();

        assertThatThrownBy(() -> scope.run(tenant.id, () -> job.runTenant(tenant.id, NOVEMBER, List.of())))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("summaries are sent outside any transaction");
        assertThatThrownBy(() -> scope.run(tenant.id, job::run))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("summaries are sent outside any transaction");

        assertThat(smtp.messages()).isEmpty();
        assertThat(sender.transactionOpen).isEmpty();
        assertThat(tenant.rows()).isEmpty();
        assertThat(built.tenants).isEmpty();
    }

    /**
     * An interrupted run (the scheduler interrupts one still going at shutdown) stops before its next recipient and
     * its next tenant, with the warning line and no error line, and counts the email that went out. On a virtual
     * thread, as production runs the job (R26).
     */
    @Test
    void anInterruptedRunStopsBeforeItsNextRecipientAndTenant(CapturedOutput output) throws InterruptedException {
        Tenant first = new Tenant();
        Tenant second = new Tenant();
        first.recipient("Dana");
        first.recipient("Erik");
        second.recipient("Fatima");

        runOnAVirtualThread(job(SUMMARY_ON, ALERTS_ON, WEB, new InterruptingDeliveries(false), identities));

        assertThat(withoutIds(first.rows())).singleElement().extracting(Row::delivery).isEqualTo("accepted");
        assertThat(second.rows()).isEmpty();
        assertThat(smtp.messages()).hasSize(1);
        assertThat(linesContaining(output, "summary: interrupted; the run stops after 1 of 2 tenants"))
                .singleElement().asString().containsPattern("\\bWARN\\b");
        assertThat(linesContaining(output, "summary: the run for tenant")).isEmpty();
        assertThat(linesContaining(output, "summary: 1 tenants (0 stopped) for 2026-11: 1 emails (1 accepted, "
                + "0 refused, 0 failed)")).hasSize(1);
    }

    /**
     * The controller's ruling R36: a run interrupted between two recipients of its last tenant also ends with the
     * warning line, and no error line. On a virtual thread, as production runs the job. The two recipients it did not
     * reach have no row and get the summary at the next run.
     */
    @Test
    void anInterruptInTheLastTenantEndsTheRunWithTheWarningLine(CapturedOutput output) throws InterruptedException {
        Tenant tenant = new Tenant();
        tenant.recipient("Anna");
        tenant.recipient("Bert");
        tenant.recipient("Cleo");

        runOnAVirtualThread(job(SUMMARY_ON, ALERTS_ON, WEB, new InterruptingDeliveries(false), identities));

        assertThat(smtp.messages()).hasSize(1);
        assertThat(tenant.rows()).hasSize(1);
        assertThat(linesContaining(output, "summary: interrupted; the run stops after 1 of 1 tenants"))
                .singleElement().asString().containsPattern("\\bWARN\\b");
        assertThat(linesContaining(output, "summary: the run for tenant")).isEmpty();
        assertThat(linesContaining(output, "summary: 1 tenants (0 stopped) for 2026-11: 1 emails (1 accepted, "
                + "0 refused, 0 failed)")).hasSize(1);

        clock.advance(DAY);
        job().run();

        assertThat(smtp.messages()).hasSize(3);
        assertThat(tenant.rows()).hasSize(3);
    }

    /**
     * The controller's ruling R37: on a platform thread, where the database and the mail server do not notice an
     * interrupt, the run checks the flag itself before each recipient, so no email goes out after the interrupt.
     */
    @Test
    void anInterruptedRunOnAPlatformThreadSendsNoFurtherEmail(CapturedOutput output) {
        Tenant tenant = new Tenant();
        tenant.recipient("Anna");
        tenant.recipient("Bert");
        tenant.recipient("Cleo");

        job(SUMMARY_ON, ALERTS_ON, WEB, new InterruptingDeliveries(false), identities).run();
        assertThat(Thread.interrupted()).as("the interrupt is still the thread's").isTrue();

        assertThat(smtp.messages()).hasSize(1);
        assertThat(sender.transactionOpen).hasSize(1);
        assertThat(tenant.rows()).hasSize(1);
        assertThat(linesContaining(output, "summary: interrupted; the run stops after 1 of 1 tenants"))
                .singleElement().asString().containsPattern("\\bWARN\\b");
        assertThat(linesContaining(output, "summary: the run for tenant")).isEmpty();
    }

    /**
     * The controller's ruling R26: an interrupt closes a virtual thread's database connection, so the write that
     * follows it fails. That ends the run with the warning line, never the tenant's error line, and the email that
     * went out is counted. Its row could not be written, so it goes out again at the next run (A9). The failure is
     * simulated here: the real driver fails only when it waits on the socket, and when PostgreSQL's reply is already
     * there it never parks and the write succeeds, which made this test flaky on CI.
     */
    @Test
    void anExceptionAnInterruptCausesEndsTheRunWithTheWarningLine(CapturedOutput output) throws InterruptedException {
        Tenant first = new Tenant();
        Tenant second = new Tenant();
        String dana = first.recipient("Dana");
        second.recipient("Fatima");

        runOnAVirtualThread(job(SUMMARY_ON, ALERTS_ON, WEB, new InterruptingDeliveries(true), identities));

        assertThat(first.rows()).isEmpty();
        assertThat(second.rows()).isEmpty();
        assertThat(first.sentTo(dana)).hasSize(1);
        assertThat(smtp.messages()).hasSize(1);
        assertThat(linesContaining(output, "summary: interrupted; the run stops after 1 of 2 tenants"))
                .singleElement().asString().containsPattern("\\bWARN\\b");
        assertThat(linesContaining(output, "summary: the run for tenant")).isEmpty();
        assertThat(linesContaining(output, "summary: 1 tenants (0 stopped) for 2026-11: 1 emails (1 accepted, "
                + "0 refused, 0 failed)")).hasSize(1);
    }

    /** Only an interrupt counts: the thread's flag, or an interrupt among an exception's causes. */
    @Test
    void anExceptionIsAnInterruptOnlyWithTheFlagOrAnInterruptAmongItsCauses() {
        assertThat(SummaryJob.interrupted(new IllegalStateException(SECRET))).isFalse();
        assertThat(SummaryJob.interrupted(new IllegalStateException(SECRET,
                new RuntimeException(new InterruptedException())))).isTrue();
        assertThat(SummaryJob.interrupted(new DataAccessResourceFailureException(SECRET,
                new UncheckedIOException(new ClosedByInterruptException())))).isTrue();
        Thread.currentThread().interrupt();
        try {
            assertThat(SummaryJob.interrupted(new IllegalStateException(SECRET))).isTrue();
        } finally {
            assertThat(Thread.interrupted()).isTrue();
        }
    }

    /** Ruling 16: runs never overlap. A run that finds another in progress is skipped; once it ends, the next runs. */
    @Test
    void aRunIsSkippedWithAWarningWhileAnotherIsInProgress(CapturedOutput output) throws InterruptedException {
        SummaryJob job = job();
        tenants.inside = new CountDownLatch(1);
        tenants.release = new CountDownLatch(1);
        Thread runner = Thread.ofVirtual().start(job::run);
        assertThat(tenants.inside.await(10, TimeUnit.SECONDS)).isTrue();

        job.run();
        assertThat(tenants.reads).hasValue(1);

        tenants.release.countDown();
        runner.join(10_000);
        tenants.release = null;
        job.run();

        assertThat(tenants.reads).hasValue(2);
        assertThat(linesContaining(output, "summary: a run is still in progress; the run is skipped"))
                .singleElement().asString().containsPattern("\\bWARN\\b");
    }
}
