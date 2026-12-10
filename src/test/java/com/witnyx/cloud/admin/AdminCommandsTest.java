package com.witnyx.cloud.admin;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.alert.AlertRecipients;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.dossier.DossierExporter;
import com.witnyx.cloud.dossier.DossierScope;
import com.witnyx.cloud.dossier.ExportResult;
import com.witnyx.cloud.dossier.HistoryTooLargeException;
import com.witnyx.cloud.dossier.SourceCoverage;
import com.witnyx.cloud.dossier.SourceCoverageReader;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.ChainVerification;
import com.witnyx.cloud.evidence.EvidenceIntegrity;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.evidence.IntegrityReport;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.ParsedSbom;
import com.witnyx.cloud.ingest.UploadMetadata;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.radar.Finding;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.cloud.radar.ResponseClock;
import com.witnyx.cloud.summary.MonthlySummaries;
import com.witnyx.cloud.summary.MonthlySummary;
import com.witnyx.cloud.summary.SummaryRecipients;
import com.witnyx.cloud.summary.SummaryText;
import com.witnyx.cloud.tenant.Identity;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.ServiceInfo;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.web.LoginLinks;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import java.util.stream.Stream;
import java.util.zip.ZipInputStream;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The one-shot admin commands (ruling 8) against the test database. The bean exists only under the {@code admin}
 * profile, so each test builds the commands from the test context's beans. Every check on standard output and
 * standard error is exact, so it also proves that no name or email address is printed back.
 */
class AdminCommandsTest extends DatabaseTest {

    private static final String ID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
    private static final String NL = System.lineSeparator();
    /** A period of the dossier-export tests, in the two shapes a time may take. */
    private static final String FROM = "2026-11-01T00:00:00Z";
    private static final String TO = "2026-11-02T00:00:00.000Z";

    @Autowired
    TenantDirectory directory;

    @Autowired
    ApiKeys keys;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    AlertRecipients recipients;

    @Autowired
    SummaryRecipients summaryRecipients;

    @Autowired
    MonthlySummaries summaries;

    @Autowired
    SourceCoverageReader coverage;

    @Autowired
    ResponseClock responseClock;

    @Autowired
    FindingStore findings;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    TenantScope scope;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    ApplicationContext context;

    @Autowired
    EvidenceIntegrity integrity;

    @Autowired
    EvidenceLog log;

    @Autowired
    DossierExporter exporter;

    @Autowired
    MutableClock clock;

    @Autowired
    LoginLinks links;

    @TempDir
    Path temp;

    private AdminCommands commands;

    @BeforeEach
    void buildTheCommands() {
        clock.set(TEST_START);
        commands = new AdminCommands(directory, keys, identities, recipients, summaryRecipients, summaries, coverage,
                responseClock, integrity, exporter, clock);
    }

    /** The commands with {@code check} as their integrity check. */
    private AdminCommands commandsWith(EvidenceIntegrity check) {
        return new AdminCommands(directory, keys, identities, recipients, summaryRecipients, summaries, coverage,
                responseClock, check, exporter, clock);
    }

    /** The commands with {@code export} as their exporter. */
    private AdminCommands commandsWith(DossierExporter export) {
        return new AdminCommands(directory, keys, identities, recipients, summaryRecipients, summaries, coverage,
                responseClock, integrity, export, clock);
    }

    /** The commands with {@code made} as the monthly summaries. */
    private AdminCommands commandsWith(MonthlySummaries made) {
        return new AdminCommands(directory, keys, identities, recipients, summaryRecipients, made, coverage,
                responseClock, integrity, exporter, clock);
    }

    /** One run: its exit code and the lines it printed. */
    private record Result(int code, List<String> out, String err) {
    }

    private Result run(String... args) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = commands.run(List.of(args), new PrintStream(out, true, UTF_8), new PrintStream(err, true, UTF_8));
        return new Result(code, out.toString(UTF_8).lines().toList(), err.toString(UTF_8));
    }

    /** Runs a command that must succeed, and returns its standard output. */
    private List<String> done(String... args) {
        Result result = run(args);
        assertThat(result.code()).as("exit code").isZero();
        assertThat(result.err()).as("standard error").isEmpty();
        return result.out();
    }

    private static String valueOf(String line, String label) {
        assertThat(line).startsWith(label + " ");
        return line.substring(label.length() + 1);
    }

    private TenantInfo newTenant() {
        return directory.createTenant("Admin " + UUID.randomUUID());
    }

    @Test
    void tenantCreatePrintsOnlyTheNewTenantsId() {
        String name = "Admin GmbH " + UUID.randomUUID();

        List<String> out = done("tenant-create", name);

        assertThat(out).singleElement().asString().matches("tenant " + ID);
        UUID tenant = UUID.fromString(valueOf(out.getFirst(), "tenant"));
        assertThat(directory.tenant(tenant)).map(TenantInfo::name).contains(name);
    }

    @Test
    void serviceCreatePrintsOnlyTheNewServicesId() {
        TenantInfo tenant = newTenant();

        List<String> out = done("service-create", tenant.id().toString().toUpperCase(Locale.ROOT), "checkout-api");

        assertThat(out).singleElement().asString().matches("service " + ID);
        UUID service = UUID.fromString(valueOf(out.getFirst(), "service"));
        assertThat(directory.service(tenant.id(), service)).map(ServiceInfo::name).contains("checkout-api");
    }

    @Test
    void keyCreatePrintsTheKeyThenItsPrefix() {
        TenantInfo tenant = newTenant();
        UUID service = directory.createService(tenant.id(), "api").id();

        List<String> out = done("key-create", tenant.id().toString(), service.toString());

        assertThat(out).hasSize(2);
        String key = valueOf(out.get(0), "key");
        assertThat(key).matches("wxk_[A-Za-z0-9_-]{43}");
        assertThat(out.get(1)).isEqualTo("prefix " + key.substring(0, 12));
        assertThat(keys.authenticate("Bearer " + key)).map(ApiKeyPrincipal::serviceId).contains(service);
    }

    /** The caps of plan M9d (scan F13 and F14) bind the operator too: a refusal, a clear line, exit code 1. */
    @Test
    void serviceCreateAtTheLimitIsRefusedNamingTheLimitAndItsSetting() {
        TenantInfo tenant = newTenant();
        for (int i = 0; i < 100; i++) {
            directory.createService(tenant.id(), "service-" + i);
        }

        Result result = run("service-create", tenant.id().toString(), "one-more");

        assertThat(result.code()).isEqualTo(1);
        assertThat(result.out()).isEmpty();
        assertThat(result.err()).isEqualTo("this workspace has reached its limit of 100 services "
                + "(witnyx.limits.services-per-tenant)" + NL);
        assertThat(directory.services(tenant.id())).hasSize(100);
    }

    @Test
    void keyCreateAtTheActiveLimitIsRefusedAndARevokeFreesAPlace() {
        TenantInfo tenant = newTenant();
        UUID service = directory.createService(tenant.id(), "api").id();
        List<String> prefixes = new java.util.ArrayList<>();
        for (int i = 0; i < 5; i++) {
            prefixes.add(valueOf(done("key-create", tenant.id().toString(), service.toString()).get(1), "prefix"));
        }

        Result result = run("key-create", tenant.id().toString(), service.toString());

        assertThat(result.code()).isEqualTo(1);
        assertThat(result.out()).isEmpty();
        assertThat(result.err()).isEqualTo("this service has reached its limit of 5 active keys "
                + "(witnyx.limits.active-keys-per-service)" + NL);
        done("key-revoke", tenant.id().toString(), prefixes.getFirst());
        assertThat(done("key-create", tenant.id().toString(), service.toString())).hasSize(2);
    }

    /** A key that was made but not shown is lost, so the run must not look like a success. */
    @Test
    void aResultThatCannotBeWrittenExitsWithOneAndAFixedMessage() {
        TenantInfo tenant = newTenant();
        UUID service = directory.createService(tenant.id(), "unwritable-api").id();
        PrintStream brokenOut = new PrintStream(new java.io.OutputStream() {
            @Override
            public void write(int b) throws java.io.IOException {
                throw new java.io.IOException("closed");
            }
        }, true, UTF_8);
        ByteArrayOutputStream err = new ByteArrayOutputStream();

        int code = commands.run(List.of("key-create", tenant.id().toString(), service.toString()), brokenOut,
                new PrintStream(err, true, UTF_8));

        assertThat(code).isEqualTo(1);
        assertThat(err.toString(UTF_8)).isEqualTo("the result could not be written" + NL);
    }

    @Test
    void keyRevokeRevokesTheKeyAndPrintsItsPrefix() {
        TenantInfo tenant = newTenant();
        UUID service = directory.createService(tenant.id(), "api").id();
        NewApiKey key = keys.create(tenant.id(), service);

        assertThat(done("key-revoke", tenant.id().toString(), key.prefix())).containsExactly("revoked " + key.prefix());
        assertThat(keys.authenticate("Bearer " + key.key())).isEmpty();
    }

    @Test
    void keyRevokeOfARevokedOrUnknownPrefixFails() {
        TenantInfo tenant = newTenant();
        UUID service = directory.createService(tenant.id(), "api").id();
        NewApiKey key = keys.create(tenant.id(), service);
        keys.revoke(tenant.id(), key.prefix());

        for (String prefix : List.of(key.prefix(), "wxk_unknown1", "not a prefix")) {
            Result result = run("key-revoke", tenant.id().toString(), prefix);
            assertThat(result.code()).isEqualTo(1);
            assertThat(result.out()).isEmpty();
            assertThat(result.err()).isEqualTo("no active key with that prefix" + NL);
        }
    }

    @Test
    void identityCreatePrintsOnlyTheActor() {
        TenantInfo tenant = newTenant();

        List<String> out = done("identity-create", tenant.id().toString(), "Jane Doe", "jane.doe@example.com");

        assertThat(out).singleElement().asString().matches("identity user:" + ID);
        String actor = valueOf(out.getFirst(), "identity");
        assertThat(identities.resolve(tenant.id(), actor)).map(Identity::email).contains("jane.doe@example.com");
    }

    @Test
    void identityEraseErasesThePersonOnce() {
        TenantInfo tenant = newTenant();
        String actor = identities.create(tenant.id(), "Jane Doe", "jane.doe@example.com");

        assertThat(done("identity-erase", tenant.id().toString(), actor)).containsExactly("erased " + actor);
        assertThat(identities.resolve(tenant.id(), actor)).isEmpty();

        for (String gone : List.of(actor, "system", "user:not-an-id")) {
            Result again = run("identity-erase", tenant.id().toString(), gone);
            assertThat(again.code()).isEqualTo(1);
            assertThat(again.out()).isEmpty();
            assertThat(again.err()).isEqualTo("no identity with that actor" + NL);
        }
    }

    /** Plan C5A, ruling 22: one line per person, oldest first, with no name or email address. */
    @Test
    void identityListPrintsEachPersonInvitedOrLinked() {
        TenantInfo tenant = newTenant();
        String invited = identities.create(tenant.id(), "Jane Doe", "jane.doe@example.com");
        clock.set(TEST_START.plusMillis(1500));
        String email = "admin-list-" + UUID.randomUUID() + "@example.com";
        String linked = identities.create(tenant.id(), "John Roe", email);
        links.link("https://idp.example.com", "admin-list-" + UUID.randomUUID(), email, TEST_START);

        assertThat(done("identity-list", tenant.id().toString())).containsExactly(
                "identity " + invited + " invited 2026-11-16T07:15:00.000Z",
                "identity " + linked + " linked 2026-11-16T07:15:01.500Z");
        assertThat(done("identity-list", newTenant().id().toString())).isEmpty();
    }

    /** Plan C5A, amendment A23: the person stays; only their sign-in link goes, once. */
    @Test
    void identityUnlinkDeletesTheLinkOnce() {
        TenantInfo tenant = newTenant();
        String email = "admin-unlink-" + UUID.randomUUID() + "@example.com";
        String actor = identities.create(tenant.id(), "Jane Doe", email);
        links.link("https://idp.example.com", "admin-unlink-" + UUID.randomUUID(), email, TEST_START);

        assertThat(done("identity-unlink", tenant.id().toString(), actor)).containsExactly("unlinked " + actor);
        assertThat(done("identity-list", tenant.id().toString())).singleElement().asString().contains(" invited ");

        for (String gone : List.of(actor, "system", "user:not-an-id")) {
            Result again = run("identity-unlink", tenant.id().toString(), gone);
            assertThat(again.code()).isEqualTo(1);
            assertThat(again.out()).isEmpty();
            assertThat(again.err()).isEqualTo("no sign-in link for that actor" + NL);
        }
    }

    @Test
    void alertRecipientAddPrintsTheActorAndItsServiceOrAll() {
        TenantInfo tenant = newTenant();
        UUID api = directory.createService(tenant.id(), "api").id();
        UUID web = directory.createService(tenant.id(), "web").id();
        String dana = identities.create(tenant.id(), "Dana Example", "dana@example.com");
        String erik = identities.create(tenant.id(), "Erik Example", "erik@example.com");

        assertThat(done("alert-recipient-add", tenant.id().toString(), dana)).containsExactly("recipient " + dana + " all");
        assertThat(done("alert-recipient-add", tenant.id().toString(), erik, api.toString().toUpperCase(Locale.ROOT)))
                .containsExactly("recipient " + erik + " " + api);
        // adding the same row again changes nothing and is no error
        assertThat(done("alert-recipient-add", tenant.id().toString(), dana)).containsExactly("recipient " + dana + " all");

        assertThat(recipients.forService(tenant.id(), api)).containsExactlyInAnyOrder(dana, erik);
        assertThat(recipients.forService(tenant.id(), web)).containsExactly(dana);
    }

    @Test
    void alertRecipientRemoveRemovesOneRowOnce() {
        TenantInfo tenant = newTenant();
        UUID api = directory.createService(tenant.id(), "api").id();
        String dana = identities.create(tenant.id(), "Dana Example", "dana@example.com");
        recipients.add(tenant.id(), dana, null);
        recipients.add(tenant.id(), dana, api);

        assertThat(done("alert-recipient-remove", tenant.id().toString(), dana, api.toString()))
                .containsExactly("removed " + dana + " " + api);
        assertThat(recipients.forService(tenant.id(), api)).containsExactly(dana);
        assertThat(done("alert-recipient-remove", tenant.id().toString(), dana)).containsExactly("removed " + dana + " all");
        assertThat(recipients.forService(tenant.id(), api)).isEmpty();

        String others = identities.create(newTenant().id(), "Other Person", "other@example.com");
        for (String gone : List.of(dana, "system", "user:not-an-id", "user:" + UUID.randomUUID(), others)) {
            Result again = run("alert-recipient-remove", tenant.id().toString(), gone);
            assertThat(again.code()).isEqualTo(1);
            assertThat(again.out()).isEmpty();
            assertThat(again.err()).isEqualTo("no such recipient" + NL);
        }
    }

    /** Plan C5B2, ruling 10: the actor only, once added; adding again changes nothing and is no error. */
    @Test
    void summaryRecipientAddPrintsTheActor() {
        TenantInfo tenant = newTenant();
        String dana = identities.create(tenant.id(), "Dana Example", "dana@example.com");

        assertThat(done("summary-recipient-add", tenant.id().toString(), dana))
                .containsExactly("summary-recipient " + dana);
        assertThat(done("summary-recipient-add", tenant.id().toString().toUpperCase(Locale.ROOT), dana))
                .containsExactly("summary-recipient " + dana);

        assertThat(summaryRecipients.list(tenant.id())).containsExactly(dana);
        assertThat(recipients.isRecipientForAll(tenant.id(), dana)).as("an alert recipient too").isFalse();
    }

    @Test
    void summaryRecipientRemoveRemovesThePersonOnce() {
        TenantInfo tenant = newTenant();
        String dana = identities.create(tenant.id(), "Dana Example", "dana@example.com");
        String erik = identities.create(tenant.id(), "Erik Example", "erik@example.com");
        summaryRecipients.add(tenant.id(), dana);
        summaryRecipients.add(tenant.id(), erik);

        assertThat(done("summary-recipient-remove", tenant.id().toString(), dana))
                .containsExactly("removed summary-recipient " + dana);
        assertThat(summaryRecipients.list(tenant.id())).containsExactly(erik);

        TenantInfo other = newTenant();
        String others = identities.create(other.id(), "Other Person", "other@example.com");
        summaryRecipients.add(other.id(), others);
        String gone = identities.create(tenant.id(), "Gone Person", "gone@example.com");
        summaryRecipients.add(tenant.id(), gone);
        identities.erase(tenant.id(), gone);
        for (String actor : List.of(dana, gone, others, "system", "user:not-an-id", "user:" + UUID.randomUUID())) {
            Result again = run("summary-recipient-remove", tenant.id().toString(), actor);
            assertThat(again.code()).isEqualTo(1);
            assertThat(again.out()).isEmpty();
            assertThat(again.err()).isEqualTo("no such summary recipient" + NL);
        }
        Result unknownTenant = run("summary-recipient-remove", UUID.randomUUID().toString(), erik);
        assertThat(unknownTenant.code()).isEqualTo(1);
        assertThat(unknownTenant.err()).isEqualTo("no such summary recipient" + NL);
        assertThat(summaryRecipients.list(tenant.id())).containsExactly(erik);
        assertThat(summaryRecipients.list(other.id())).containsExactly(others);
    }

    /** One line per recipient, sorted by actor, with no name or email address; none for a tenant without any. */
    @Test
    void summaryRecipientListPrintsEachRecipient() {
        TenantInfo tenant = newTenant();
        String dana = identities.create(tenant.id(), "Dana Example", "dana@example.com");
        String erik = identities.create(tenant.id(), "Erik Example", "erik@example.com");
        identities.create(tenant.id(), "Fatima Example", "fatima@example.com");
        summaryRecipients.add(tenant.id(), erik);
        summaryRecipients.add(tenant.id(), dana);

        assertThat(done("summary-recipient-list", tenant.id().toString())).containsExactlyElementsOf(
                Stream.of(dana, erik).sorted().map(actor -> "summary-recipient " + actor).toList());
        assertThat(done("summary-recipient-list", newTenant().id().toString())).isEmpty();
    }

    /**
     * Plan C5B2, ruling 10: the subject, a blank line and the body that the month's summary would have, with no links,
     * as the job would make it for that month. The body names the tenant and its services, which the owner knows,
     * and no person. Nothing is sent and nothing is written: no delivery row, no evidence entry.
     */
    @Test
    void summaryPreviewPrintsTheSubjectABlankLineAndTheBodyWithoutLinks() {
        TenantInfo tenant = newTenant();
        UUID service = directory.createService(tenant.id(), "api").id();
        clock.set(Instant.parse("2026-10-20T10:00:00Z"));
        deploy(tenant.id(), service);
        clock.set(TEST_START);
        String dana = identities.create(tenant.id(), "Dana Example", "dana@example.com");
        summaryRecipients.add(tenant.id(), dana);
        long head = scope.call(tenant.id(), () -> log.head(tenant.evidenceChainId())).orElseThrow().seq();
        YearMonth october = YearMonth.of(2026, 10);
        Instant from = MonthlySummaries.start(october);
        Instant to = MonthlySummaries.end(october);

        List<String> out = done("summary-preview", tenant.id().toString(), "2026-10");

        String body = SummaryText.body(summaries.build(tenant.id(), october, to, coverage.coverage(from, to)), null,
                null);
        assertThat(out).containsExactlyElementsOf(
                Stream.concat(Stream.of("Witnyx monthly summary: October 2026", ""), body.lines()).toList());
        assertThat(out).contains("Organisation: " + tenant.name(), "Deploys recorded: 1", "  api, admin-findings: 1")
                .noneMatch(line -> line.startsWith("Web app:") || line.startsWith("Privacy notice:"))
                .noneMatch(line -> line.contains("Dana") || line.contains("@example.com"));
        assertThat(scope.call(tenant.id(), () -> log.head(tenant.evidenceChainId())).orElseThrow().seq())
                .isEqualTo(head);
        assertThat(ownerJdbc().sql("SELECT count(*) FROM summary_deliveries WHERE tenant_id = ?")
                .param(tenant.id()).query(Integer.class).single()).isZero();
    }

    /**
     * The current month's summary runs up to now, and the current month is the UTC one whatever the JVM's zone (the
     * controller's ruling R32): at 23:30 UTC on 30 November it is already December east of UTC, and at 02:00 UTC on
     * 1 December it is still November west of it.
     */
    @Test
    void summaryPreviewOfTheCurrentMonthEndsNowAndTheMonthIsTheUtcOne() {
        TenantInfo tenant = newTenant();
        String id = tenant.id().toString();
        YearMonth november = YearMonth.of(2026, 11);
        Instant lateNovember = Instant.parse("2026-11-30T23:30:00Z");
        TimeZone saved = TimeZone.getDefault();
        try {
            TimeZone.setDefault(TimeZone.getTimeZone("Asia/Tokyo"));
            clock.set(lateNovember);

            List<String> out = done("summary-preview", id, "2026-11");
            Result december = run("summary-preview", id, "2026-12");

            String body = SummaryText.body(summaries.build(tenant.id(), november, lateNovember,
                    coverage.coverage(MonthlySummaries.start(november), lateNovember)), null, null);
            assertThat(out).containsExactlyElementsOf(Stream.concat(
                    Stream.of("Witnyx monthly summary: November 2026", ""), body.lines()).toList());
            assertThat(String.join(" ", out)).contains("from 2026-11-01 00:00 UTC up to 2026-11-30 23:30 UTC");
            assertThat(december.code()).isEqualTo(1);
            assertThat(december.out()).isEmpty();
            assertThat(december.err()).isEqualTo("the month must not be after the current one" + NL);

            TimeZone.setDefault(TimeZone.getTimeZone("America/Los_Angeles"));
            clock.set(Instant.parse("2026-12-01T02:00:00Z"));

            assertThat(String.join(" ", done("summary-preview", id, "2026-12")))
                    .contains("from 2026-12-01 00:00 UTC up to 2026-12-01 02:00 UTC");
            assertThat(String.join(" ", done("summary-preview", id, "2026-11")))
                    .contains("from 2026-11-01 00:00 UTC up to 2026-12-01 00:00 UTC");
        } finally {
            TimeZone.setDefault(saved);
        }
    }

    /** A chain or a ledger that does not read as written prints fixed text, never the exception's message. */
    @Test
    void summaryPreviewOfARecordThatDoesNotReadPrintsFixedText() {
        TenantInfo tenant = newTenant();
        commands = commandsWith(new MonthlySummaries(null, null, new LedgerProperties(false, "-", "-",
                Duration.ofHours(23), List.of("production")), clock) {
            @Override
            public MonthlySummary build(UUID tenant, YearMonth month, Instant to, List<SourceCoverage> coverage) {
                throw new IllegalStateException("chain 7 does not read as written at seq 3: secret@example.com");
            }
        });

        Result result = run("summary-preview", tenant.id().toString(), "2026-10");

        assertThat(result.code()).isEqualTo(1);
        assertThat(result.out()).isEmpty();
        assertThat(result.err()).isEqualTo("the summary could not be made" + NL);
    }

    /**
     * A history over {@code witnyx.limits.max-history-entries} (plan M9d, scan F1): one line with the entries, the
     * limit and the setting, a non-zero exit and nothing on standard output; the workspace's id is not printed.
     */
    @Test
    void summaryPreviewOfAHistoryTooLargeNamesTheEntriesTheLimitAndTheSettingAndExitsOne() {
        TenantInfo tenant = newTenant();
        commands = commandsWith(new MonthlySummaries(null, null, new LedgerProperties(false, "-", "-",
                Duration.ofHours(23), List.of("production")), clock) {
            @Override
            public MonthlySummary build(UUID tenant, YearMonth month, Instant to, List<SourceCoverage> coverage) {
                throw new HistoryTooLargeException(tenant, 120_001, 100_000);
            }
        });

        Result result = run("summary-preview", tenant.id().toString(), "2026-10");

        assertThat(result.code()).isEqualTo(1);
        assertThat(result.out()).isEmpty();
        assertThat(result.err()).isEqualTo("the history of this workspace has 120001 entries, more than the limit of "
                + "100000 (witnyx.limits.max-history-entries)" + NL);
    }

    /**
     * One line per finding, in opened order: the state word, the response clock in the evidence format, the exploited
     * day as a date and the time to fix as an ISO-8601 duration. No person, address or package is ever printed.
     */
    @Test
    void findingListPrintsTheResponseClockOfEachFinding() {
        TenantInfo tenant = newTenant();
        UUID service = directory.createService(tenant.id(), "api").id();
        UUID deploy = deploy(tenant.id(), service);
        Instant opened = Instant.parse("2026-11-16T09:55:00.120Z");
        Instant alerted = Instant.parse("2026-11-16T09:55:01.250Z");
        String dana = identities.create(tenant.id(), "Dana Example", "dana@example.com");
        Finding open = finding(tenant.id(), service, deploy, 1, opened, List.of("CVE-2095-000000000000901"));
        Finding acknowledged = finding(tenant.id(), service, deploy, 2, opened,
                List.of("CVE-2095-000000000000902", "GHSA-adm1-adm1-adm1"));
        findings.markExploited(tenant.id(), acknowledged.id(), Instant.parse("2021-12-10T00:00:00Z"), "cisa-kev");
        delivery(tenant.id(), acknowledged, "accepted", alerted);
        findings.markAcknowledged(tenant.id(), acknowledged.id(), 3, dana, alerted.plus(Duration.ofMinutes(9)));
        Finding fixed = finding(tenant.id(), service, deploy, 4, opened, List.of("CVE-2095-000000000000903"));
        delivery(tenant.id(), fixed, "accepted", alerted);
        findings.close(tenant.id(), fixed.id(), "fixed", deploy, 5, alerted.plus(Duration.ofHours(26)));
        Finding removed = finding(tenant.id(), service, deploy, 6, opened, List.of("CVE-2095-000000000000904"));
        delivery(tenant.id(), removed, "failed", alerted);
        findings.close(tenant.id(), removed.id(), "removed", deploy, 7, opened.plus(Duration.ofHours(3)));

        List<String> out = done("finding-list", tenant.id().toString());

        String where = " service=" + service + " env=admin-findings ids=";
        assertThat(out).containsExactly(
                "finding " + open.id() + " open" + where + "CVE-2095-000000000000901 exploited=-"
                        + " opened=2026-11-16T09:55:00.120Z alerted=- acknowledged=- closed=- time-to-fix=-",
                "finding " + acknowledged.id() + " acknowledged" + where
                        + "CVE-2095-000000000000902,GHSA-adm1-adm1-adm1 exploited=2021-12-10"
                        + " opened=2026-11-16T09:55:00.120Z alerted=2026-11-16T09:55:01.250Z"
                        + " acknowledged=2026-11-16T10:04:01.250Z closed=- time-to-fix=-",
                "finding " + fixed.id() + " fixed" + where + "CVE-2095-000000000000903 exploited=-"
                        + " opened=2026-11-16T09:55:00.120Z alerted=2026-11-16T09:55:01.250Z acknowledged=-"
                        + " closed=2026-11-17T11:55:01.250Z time-to-fix=PT26H",
                "finding " + removed.id() + " removed" + where + "CVE-2095-000000000000904 exploited=-"
                        + " opened=2026-11-16T09:55:00.120Z alerted=- acknowledged=-"
                        + " closed=2026-11-16T12:55:00.120Z time-to-fix=PT3H");
        assertThat(done("finding-list", newTenant().id().toString())).isEmpty();
    }

    /** A deploy of an SBOM without components, in an environment no ledger setting names. */
    private UUID deploy(UUID tenant, UUID service) {
        NewApiKey key = keys.create(tenant, service);
        byte[] sbomBytes = ("sbom " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8);
        ParsedSbom sbom = new ParsedSbom(Sha256.hex(sbomBytes), "cyclonedx", "1.6", 0, 0, List.of());
        byte[] metadata = "{\"uploadVersion\": 1, \"environment\": \"admin-findings\", \"event\": \"deploy\"}"
                .getBytes(StandardCharsets.UTF_8);
        return recorder.record(new ApiKeyPrincipal(key.id(), key.prefix(), tenant, service),
                UploadMetadata.parse(metadata), metadata, sbom, sbomBytes, null).deployId();
    }

    private Finding finding(UUID tenant, UUID service, UUID deploy, long openedSeq, Instant openedAt,
                            List<String> ids) {
        Finding finding = new Finding(UUID.randomUUID(), tenant, service, "admin-findings",
                "npm:admin-test-" + UUID.randomUUID(), ids, deploy, 0, openedSeq, openedAt, null, null, null, null,
                null, null, null, null, null, null, null);
        findings.insert(finding);
        return finding;
    }

    /** One row of an alert email about {@code finding}, as the dispatcher records it. */
    private void delivery(UUID tenant, Finding finding, String delivery, Instant attemptedAt) {
        scope.run(tenant, () -> jdbc.sql("""
                        INSERT INTO alert_deliveries
                            (tenant_id, message_id, finding_id, recipient, reason, delivery, alert_seq, attempted_at)
                        VALUES (?, ?, ?, ?, 'new', ?, 1, ?)""")
                .params(tenant, UUID.randomUUID(), finding.id(), "user:" + UUID.randomUUID(), delivery,
                        OffsetDateTime.ofInstant(attemptedAt, ZoneOffset.UTC))
                .update());
    }

    @Test
    void evidenceCheckPrintsEveryChainThenEachFailedAnchorThenTheProblemCount() {
        commands = commandsWith(reporting(
                new IntegrityReport(List.of(
                        new ChainVerification(1, true, 12, null, null),
                        new ChainVerification(7, false, 3, 4L, "prev mismatch"),
                        new ChainVerification(9, true, 0, null, null)),
                        List.of(new IntegrityReport.AnchorProblem(5, "token missing"),
                                new IntegrityReport.AnchorProblem(8, "imprint mismatch")),
                        10)));

        Result result = run("evidence-check");

        assertThat(result.code()).isEqualTo(1);
        assertThat(result.out()).containsExactly(
                "chain 1 intact 12",
                "chain 7 BROKEN at 4: prev mismatch",
                "chain 9 intact 0",
                "anchor 5 FAILED: token missing",
                "anchor 8 FAILED: imprint mismatch",
                "evidence FAILED: 3 problems");
        assertThat(result.err()).isEmpty();
    }

    @Test
    void evidenceCheckOfAnIntactStorePrintsTheCountsAndExitsWithZero() {
        commands = commandsWith(reporting(
                new IntegrityReport(List.of(
                        new ChainVerification(1, true, 12, null, null),
                        new ChainVerification(9, true, 0, null, null)),
                        List.of(), 10)));

        assertThat(done("evidence-check")).containsExactly(
                "chain 1 intact 12",
                "chain 9 intact 0",
                "evidence ok: 2 chains, 10 anchors");
    }

    /** The real check over the shared database, which other tests damage on purpose: only the shape is certain. */
    @Test
    void evidenceCheckRunsTheCheckOverEveryChain() {
        TenantInfo tenant = newTenant();
        scope.run(tenant.id(),
                () -> log.append(tenant.evidenceChainId(), EvidenceType.SOURCE_SNAPSHOT, Map.of("n", 1), List.of(),
                        "system"));
        int chains = ownerJdbc().sql("SELECT count(*) FROM evidence_chains").query(Integer.class).single();

        Result result = run("evidence-check");

        assertThat(result.out()).contains("chain " + tenant.evidenceChainId() + " intact 1");
        assertThat(result.out().stream().filter(line -> line.startsWith("chain "))).hasSize(chains);
        assertThat(result.out()).allMatch(line -> line.matches("chain \\d+ (intact \\d+|BROKEN at \\d+: [a-z ]+)")
                || line.matches("anchor \\d+ FAILED: [a-z ]+")
                || line.matches("evidence (ok: \\d+ chains, \\d+ anchors|FAILED: \\d+ problems)"));
        assertThat(result.out().getLast()).startsWith("evidence ");
        assertThat(result.code()).isEqualTo(result.out().getLast().startsWith("evidence ok: ") ? 0 : 1);
        assertThat(result.err()).isEmpty();
    }

    /** An integrity check that returns {@code report} without reading anything. */
    private EvidenceIntegrity reporting(IntegrityReport report) {
        return new EvidenceIntegrity(log, jdbc, null, null) {
            @Override
            public IntegrityReport check() {
                return report;
            }
        };
    }

    /**
     * What a refusal can be about: a tenant with a service called {@code api} and a person, and another tenant's
     * service.
     */
    private record Fixture(UUID tenant, String person, UUID othersService) {
    }

    /** The directories' fixed messages, printed as they are; the input that caused them never is. */
    @ParameterizedTest
    @MethodSource("refusals")
    void aRefusalPrintsItsFixedMessageAndExitsWithOne(Function<Fixture, List<String>> args, String message) {
        TenantInfo tenant = newTenant();
        directory.createService(tenant.id(), "api");
        String person = identities.create(tenant.id(), "Secret Person", "secret@example.com");
        TenantInfo other = newTenant();
        Fixture fixture = new Fixture(tenant.id(), person, directory.createService(other.id(), "api").id());

        Result result = run(args.apply(fixture).toArray(String[]::new));

        assertThat(result.code()).isEqualTo(1);
        assertThat(result.out()).isEmpty();
        assertThat(result.err()).isEqualTo(message + NL);
    }

    static Stream<Arguments> refusals() {
        String unknown = UUID.randomUUID().toString();
        return Stream.of(
                refusal("a blank tenant name", f -> List.of("tenant-create", "   "),
                        "tenant name must be 1 to 200 characters, not blank, without control characters"),
                refusal("a tenant name with an invisible character",
                        f -> List.of("tenant-create", "Secret" + (char) 0x202E + "Name"),
                        "tenant name must be 1 to 200 characters, not blank, without control characters"),
                refusal("a bad service name", f -> List.of("service-create", f.tenant().toString(), "Secret Name"),
                        "service name must match ^[a-z0-9][a-z0-9-]{0,62}$"),
                refusal("a used service name", f -> List.of("service-create", f.tenant().toString(), "api"),
                        "the tenant already has a service of that name"),
                refusal("a service for an unknown tenant", f -> List.of("service-create", unknown, "api"),
                        "unknown tenant"),
                refusal("a key for another tenant's service",
                        f -> List.of("key-create", f.tenant().toString(), f.othersService().toString()),
                        "unknown service"),
                refusal("a key for an unknown service", f -> List.of("key-create", f.tenant().toString(), unknown),
                        "unknown service"),
                refusal("a blank display name",
                        f -> List.of("identity-create", f.tenant().toString(), " ", "secret@example.com"),
                        "display name must be 1 to 200 characters, not blank, without control characters"),
                refusal("a bad email address",
                        f -> List.of("identity-create", f.tenant().toString(), "Secret Person", "secret.example.com"),
                        "email must be at most 254 characters: one @, no white space, no control characters"),
                refusal("a person for an unknown tenant",
                        f -> List.of("identity-create", unknown, "Secret Person", "secret@example.com"),
                        "unknown tenant"),
                refusal("a recipient for an unknown tenant",
                        f -> List.of("alert-recipient-add", unknown, f.person()),
                        "unknown tenant"),
                refusal("a recipient who is not one of the tenant's people",
                        f -> List.of("alert-recipient-add", f.tenant().toString(), "user:" + unknown),
                        "unknown identity"),
                refusal("a recipient who is not a person",
                        f -> List.of("alert-recipient-add", f.tenant().toString(), "system"),
                        "unknown identity"),
                refusal("a recipient for another tenant's service",
                        f -> List.of("alert-recipient-add", f.tenant().toString(), f.person(),
                                f.othersService().toString()),
                        "unknown service"),
                refusal("a summary recipient for an unknown tenant",
                        f -> List.of("summary-recipient-add", unknown, f.person()),
                        "unknown tenant"),
                refusal("a summary recipient who is not one of the tenant's people",
                        f -> List.of("summary-recipient-add", f.tenant().toString(), "user:" + unknown),
                        "unknown identity"),
                refusal("a summary recipient who is not a person",
                        f -> List.of("summary-recipient-add", f.tenant().toString(), "Secret <secret@example.com>"),
                        "unknown identity"),
                refusal("the summary recipients of an unknown tenant", f -> List.of("summary-recipient-list", unknown),
                        "unknown tenant"),
                refusal("a summary preview of an unknown tenant", f -> List.of("summary-preview", unknown, "2026-10"),
                        "unknown tenant"),
                refusal("a summary preview of a month after the current one",
                        f -> List.of("summary-preview", f.tenant().toString(), "2026-12"),
                        "the month must not be after the current one"),
                refusal("a summary preview of a month after the current one, for an unknown tenant",
                        f -> List.of("summary-preview", unknown, "2027-01"),
                        "the month must not be after the current one"),
                refusal("a summary preview of month 13",
                        f -> List.of("summary-preview", f.tenant().toString(), "2026-13"), "bad month"),
                refusal("a summary preview of a month without its leading zero",
                        f -> List.of("summary-preview", f.tenant().toString(), "2026-1"), "bad month"),
                refusal("a summary preview of a month by name",
                        f -> List.of("summary-preview", f.tenant().toString(), "November"), "bad month"),
                refusal("a summary preview of a day", f -> List.of("summary-preview", f.tenant().toString(),
                        "2026-10-01"), "bad month"),
                refusal("the findings of an unknown tenant", f -> List.of("finding-list", unknown),
                        "unknown tenant"),
                refusal("the people of an unknown tenant", f -> List.of("identity-list", unknown),
                        "unknown tenant"));
    }

    private static Arguments refusal(String name, Function<Fixture, List<String>> args, String message) {
        return Arguments.of(Named.of(name, args), message);
    }

    /** Usage errors are found before anything is looked up or written, and print only the fixed usage text. */
    @ParameterizedTest
    @MethodSource("usageErrors")
    void aUsageErrorPrintsTheUsageAndExitsWithTwo(List<String> args) {
        Result result = run(args.toArray(String[]::new));

        assertThat(result.code()).isEqualTo(2);
        assertThat(result.out()).isEmpty();
        assertThat(result.err()).isEqualTo(AdminCommands.USAGE_TEXT);
    }

    static Stream<Named<List<String>>> usageErrors() {
        String id = UUID.randomUUID().toString();
        return Stream.of(
                Named.of("no command", List.of()),
                Named.of("an unknown command", List.of("help")),
                Named.of("a command in capitals", List.of("TENANT-CREATE", "Acme")),
                Named.of("tenant-create without a name", List.of("tenant-create")),
                Named.of("tenant-create with two names", List.of("tenant-create", "Acme", "GmbH")),
                Named.of("service-create without a name", List.of("service-create", id)),
                Named.of("service-create with a malformed tenant", List.of("service-create", "acme", "api")),
                Named.of("service-create with a short UUID", List.of("service-create", "1-1-1-1-1", "api")),
                Named.of("key-create without a service", List.of("key-create", id)),
                Named.of("key-create with a malformed service", List.of("key-create", id, "api")),
                Named.of("key-revoke without a prefix", List.of("key-revoke", id)),
                Named.of("key-revoke with a malformed tenant", List.of("key-revoke", "acme", "wxk_abcdefgh")),
                Named.of("identity-create without an email", List.of("identity-create", id, "Jane Doe")),
                Named.of("identity-create with a malformed tenant",
                        List.of("identity-create", "acme", "Jane Doe", "jane@example.com")),
                Named.of("identity-erase without an actor", List.of("identity-erase", id)),
                Named.of("identity-erase with a malformed tenant", List.of("identity-erase", "acme", "user:" + id)),
                Named.of("identity-list without a tenant", List.of("identity-list")),
                Named.of("identity-list with a malformed tenant", List.of("identity-list", "acme")),
                Named.of("identity-list with two tenants", List.of("identity-list", id, id)),
                Named.of("identity-unlink without an actor", List.of("identity-unlink", id)),
                Named.of("identity-unlink with a malformed tenant",
                        List.of("identity-unlink", "acme", "user:" + id)),
                Named.of("alert-recipient-add without an actor", List.of("alert-recipient-add", id)),
                Named.of("alert-recipient-add with a malformed service",
                        List.of("alert-recipient-add", id, "user:" + id, "api")),
                Named.of("alert-recipient-add with two services",
                        List.of("alert-recipient-add", id, "user:" + id, id, id)),
                Named.of("alert-recipient-remove without an actor", List.of("alert-recipient-remove", id)),
                Named.of("alert-recipient-remove with a malformed tenant",
                        List.of("alert-recipient-remove", "acme", "user:" + id)),
                Named.of("summary-recipient-add without an actor", List.of("summary-recipient-add", id)),
                Named.of("summary-recipient-add with a malformed tenant",
                        List.of("summary-recipient-add", "acme", "user:" + id)),
                Named.of("summary-recipient-add with a service",
                        List.of("summary-recipient-add", id, "user:" + id, id)),
                Named.of("summary-recipient-remove without an actor", List.of("summary-recipient-remove", id)),
                Named.of("summary-recipient-remove with a malformed tenant",
                        List.of("summary-recipient-remove", "acme", "user:" + id)),
                Named.of("summary-recipient-remove with a service",
                        List.of("summary-recipient-remove", id, "user:" + id, id)),
                Named.of("summary-recipient-list without a tenant", List.of("summary-recipient-list")),
                Named.of("summary-recipient-list with a malformed tenant", List.of("summary-recipient-list", "acme")),
                Named.of("summary-recipient-list with two tenants", List.of("summary-recipient-list", id, id)),
                Named.of("summary-preview without a month", List.of("summary-preview", id)),
                Named.of("summary-preview with a malformed tenant", List.of("summary-preview", "acme", "2026-10")),
                Named.of("summary-preview with two months", List.of("summary-preview", id, "2026-10", "2026-11")),
                Named.of("finding-list without a tenant", List.of("finding-list")),
                Named.of("finding-list with a malformed tenant", List.of("finding-list", "acme")),
                Named.of("finding-list with two tenants", List.of("finding-list", id, id)),
                Named.of("evidence-check with an argument", List.of("evidence-check", id)),
                Named.of("dossier-export without arguments", List.of("dossier-export")),
                Named.of("dossier-export without a form", List.of("dossier-export", id)),
                Named.of("dossier-export with an unknown form",
                        List.of("dossier-export", id, "tenant", id, "/witnyx-usage/dossier.zip")),
                Named.of("dossier-export with a form in capitals",
                        List.of("dossier-export", id, "VULNERABILITY", "CVE-2021-44228", "/witnyx-usage/d.zip")),
                Named.of("dossier-export with a malformed tenant",
                        List.of("dossier-export", "acme", "vulnerability", "CVE-2021-44228",
                                "/witnyx-usage/dossier.zip")),
                Named.of("dossier-export of a service without the out-file",
                        List.of("dossier-export", id, "service", id, FROM, TO)),
                Named.of("dossier-export of a service with a malformed service",
                        List.of("dossier-export", id, "service", "api", FROM, TO, "/witnyx-usage/dossier.zip")),
                Named.of("dossier-export of a service without a period",
                        List.of("dossier-export", id, "service", id, "/witnyx-usage/dossier.zip")),
                Named.of("dossier-export of a vulnerability with a period",
                        List.of("dossier-export", id, "vulnerability", "CVE-2021-44228", FROM, TO,
                                "/witnyx-usage/dossier.zip")),
                Named.of("dossier-export to a relative path",
                        List.of("dossier-export", id, "vulnerability", "CVE-2021-44228", "dossier.zip")),
                Named.of("dossier-export to a file not ending .zip",
                        List.of("dossier-export", id, "vulnerability", "CVE-2021-44228",
                                "/witnyx-usage/dossier.tar")),
                Named.of("dossier-export to the root folder",
                        List.of("dossier-export", id, "vulnerability", "CVE-2021-44228", "/")),
                Named.of("dossier-export to a path with a NUL character",
                        List.of("dossier-export", id, "vulnerability", "CVE-2021-44228",
                                "/witnyx-usage/secret" + (char) 0 + ".zip")));
    }

    /**
     * A service dossier goes to the new file, and the one line names its folder, the {@code export} entry, and the
     * zip's SHA-256 and size. The times parse in both shapes; the entry's actor is {@code system}.
     */
    @Test
    void dossierExportOfAServicePeriodWritesANewZipAndPrintsOneLine() throws IOException {
        TenantInfo tenant = newTenant();
        UUID service = directory.createService(tenant.id(), "api").id();
        Path file = temp.resolve("exports").resolve("api.zip");
        Files.createDirectories(file.getParent());

        List<String> out = done("dossier-export", tenant.id().toString(), "service", service.toString(), FROM, TO,
                file.toString());

        byte[] zip = Files.readAllBytes(file);
        String folder = "dossier-" + service + "-2026-11-01-2026-11-02";
        assertThat(out).containsExactly(
                "exported " + folder + " seq=1 sha256=" + Sha256.hex(zip) + " bytes=" + zip.length);
        assertThat(firstEntry(zip)).isEqualTo(folder + "/");
        EvidenceEntry export = scope.call(tenant.id(), () -> log.head(tenant.evidenceChainId())).orElseThrow();
        assertThat(export.type()).isEqualTo(EvidenceType.EXPORT);
        assertThat(export.actor()).isEqualTo("system");
        assertThat(export.subject())
                .containsEntry("service", service.toString())
                .containsEntry("from", "2026-11-01T00:00:00.000Z")
                .containsEntry("to", "2026-11-02T00:00:00.000Z");
    }

    /** The new file is readable and writable by its owner only. */
    @Test
    void theOutFileIsOwnerOnly() throws IOException {
        TenantInfo tenant = newTenant();
        Path file = temp.resolve("private.zip");

        done("dossier-export", tenant.id().toString(), "vulnerability", "CVE-2021-44228", file.toString());

        assertThat(Files.getPosixFilePermissions(file))
                .isEqualTo(java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
    }

    /** A vulnerability dossier's folder is named by the identifier in lowercase and the day of the export. */
    @Test
    void dossierExportOfAVulnerabilityWritesANewZipAndPrintsOneLine() throws IOException {
        TenantInfo tenant = newTenant();
        Path file = temp.resolve("log4shell.zip");

        List<String> out = done("dossier-export", tenant.id().toString(), "vulnerability", "CVE-2021-44228",
                file.toString());

        byte[] zip = Files.readAllBytes(file);
        assertThat(out).containsExactly("exported dossier-cve-2021-44228-2026-11-16 seq=1 sha256=" + Sha256.hex(zip)
                + " bytes=" + zip.length);
        assertThat(scope.call(tenant.id(), () -> log.head(tenant.evidenceChainId())).orElseThrow().subject())
                .containsEntry("scope", "vulnerability")
                .containsEntry("vulnerability", "CVE-2021-44228");
    }

    /**
     * What a dossier export can be refused for: a tenant with a service, another tenant's service, a new file in a
     * folder that exists, and a file that exists.
     */
    private record ExportFixture(String tenant, String service, String othersService, String file,
                                 String existing) {
    }

    /**
     * Each refusal prints one fixed line, never the path or another argument, appends nothing to the tenant's
     * chain, writes no file and leaves an existing file as it was.
     */
    @ParameterizedTest
    @MethodSource("exportRefusals")
    void aDossierExportRefusalPrintsItsFixedLineAndLeavesNoFile(Function<ExportFixture, List<String>> args,
                                                                String message) throws IOException {
        TenantInfo tenant = newTenant();
        UUID service = directory.createService(tenant.id(), "api").id();
        UUID othersService = directory.createService(newTenant().id(), "api").id();
        Path file = temp.resolve("dossier.zip");
        Path existing = Files.writeString(temp.resolve("existing.zip"), "the owner's earlier export");
        ExportFixture fixture = new ExportFixture(tenant.id().toString(), service.toString(), othersService.toString(),
                file.toString(), existing.toString());

        Result result = run(args.apply(fixture).toArray(String[]::new));

        assertThat(result.code()).isEqualTo(1);
        assertThat(result.out()).isEmpty();
        assertThat(result.err()).isEqualTo(message + NL);
        assertThat(file).doesNotExist();
        assertThat(existing).hasContent("the owner's earlier export");
        assertThat(scope.call(tenant.id(), () -> log.head(tenant.evidenceChainId()))).isEmpty();
    }

    static Stream<Arguments> exportRefusals() {
        String unknown = UUID.randomUUID().toString();
        return Stream.of(
                exportRefusal("an unknown tenant",
                        f -> List.of("dossier-export", unknown, "service", f.service(), FROM, TO, f.file()),
                        "unknown tenant"),
                exportRefusal("an unknown service",
                        f -> List.of("dossier-export", f.tenant(), "service", unknown, FROM, TO, f.file()),
                        "unknown service"),
                exportRefusal("another tenant's service",
                        f -> List.of("dossier-export", f.tenant(), "service", f.othersService(), FROM, TO, f.file()),
                        "unknown service"),
                exportRefusal("a period that does not run forward",
                        f -> List.of("dossier-export", f.tenant(), "service", f.service(), TO,
                                "2026-11-02T00:00:00Z", f.file()),
                        "from must be before to"),
                exportRefusal("a period that ends after now",
                        f -> List.of("dossier-export", f.tenant(), "service", f.service(), FROM,
                                "2999-01-01T00:00:00Z", f.file()),
                        "to must not be after now"),
                exportRefusal("a vulnerability that is not an identifier",
                        f -> List.of("dossier-export", f.tenant(), "vulnerability", "2021-44228", f.file()),
                        "vulnerability must be an identifier"),
                exportRefusal("a file that exists",
                        f -> List.of("dossier-export", f.tenant(), "vulnerability", "CVE-2021-44228", f.existing()),
                        "file exists"),
                exportRefusal("a folder that does not exist",
                        f -> List.of("dossier-export", f.tenant(), "vulnerability", "CVE-2021-44228",
                                f.file().replace("dossier.zip", "missing/dossier.zip")),
                        "the result could not be written"),
                exportRefusal("a time without seconds",
                        f -> List.of("dossier-export", f.tenant(), "service", f.service(), "2026-11-01T00:00Z", TO,
                                f.file()),
                        "bad time"),
                exportRefusal("a time with an offset",
                        f -> List.of("dossier-export", f.tenant(), "service", f.service(), FROM,
                                "2026-11-02T01:00:00+01:00", f.file()),
                        "bad time"),
                exportRefusal("a time with microseconds",
                        f -> List.of("dossier-export", f.tenant(), "service", f.service(),
                                "2026-11-01T00:00:00.000001Z", TO, f.file()),
                        "bad time"),
                exportRefusal("a day without a time",
                        f -> List.of("dossier-export", f.tenant(), "service", f.service(), "2026-11-01", TO,
                                f.file()),
                        "bad time"),
                exportRefusal("hour 24",
                        f -> List.of("dossier-export", f.tenant(), "service", f.service(), "2026-11-01T24:00:00Z", TO,
                                f.file()),
                        "bad time"),
                exportRefusal("second 60",
                        f -> List.of("dossier-export", f.tenant(), "service", f.service(), FROM,
                                "2026-11-01T23:59:60Z", f.file()),
                        "bad time"),
                exportRefusal("a day that does not exist",
                        f -> List.of("dossier-export", f.tenant(), "service", f.service(), "2026-02-30T00:00:00Z",
                                TO, f.file()),
                        "bad time"));
    }

    private static Arguments exportRefusal(String name, Function<ExportFixture, List<String>> args, String message) {
        return Arguments.of(Named.of(name, args), message);
    }

    /** A refusal after some bytes were written (the exporter's own): the half-written file is removed. */
    @Test
    void aRefusalDuringTheExportRemovesTheHalfWrittenFile() {
        Path file = temp.resolve("dossier.zip");
        AtomicLong written = new AtomicLong();
        commands = commandsWith(failingAfterSomeBytes(new IllegalArgumentException("unknown service"), file,
                written));

        Result result = run("dossier-export", newTenant().id().toString(), "vulnerability", "CVE-2021-44228",
                file.toString());

        assertThat(written).hasValue(4);
        assertThat(result.code()).isEqualTo(1);
        assertThat(result.out()).isEmpty();
        assertThat(result.err()).isEqualTo("unknown service" + NL);
        assertThat(file).doesNotExist();
    }

    /**
     * The out-file's stream fails (closed under the command, standing in for a full disk): the half-written file is
     * removed, and the line is the fixed one.
     */
    @Test
    void aFileThatCannotBeWrittenIsRemovedWithAFixedLine() {
        Path file = temp.resolve("dossier.zip");
        AtomicLong written = new AtomicLong();
        commands = commandsWith(failingToWrite(file, written));

        Result result = run("dossier-export", newTenant().id().toString(), "vulnerability", "CVE-2021-44228",
                file.toString());

        assertThat(written).hasValue(4);
        assertThat(result.code()).isEqualTo(1);
        assertThat(result.out()).isEmpty();
        assertThat(result.err()).isEqualTo("the result could not be written" + NL);
        assertThat(file).doesNotExist();
    }

    /**
     * Any other failure after some bytes were written, such as a missing artefact or a store that cannot be read:
     * the half-written file is removed, and the line is {@code export failed}, never the exception's message.
     */
    @ParameterizedTest
    @MethodSource("exportFailures")
    void anyOtherFailurePrintsExportFailedAndRemovesTheHalfWrittenFile(RuntimeException failure) {
        Path file = temp.resolve("dossier.zip");
        AtomicLong written = new AtomicLong();
        commands = commandsWith(failingAfterSomeBytes(failure, file, written));

        Result result = run("dossier-export", newTenant().id().toString(), "vulnerability", "CVE-2021-44228",
                file.toString());

        assertThat(written).hasValue(4);
        assertThat(result.code()).isEqualTo(1);
        assertThat(result.out()).isEmpty();
        assertThat(result.err()).isEqualTo("export failed" + NL);
        assertThat(file).doesNotExist();
    }

    /**
     * A history over {@code witnyx.limits.max-history-entries} (plan M9d, scan F1): one line with the entries, the
     * limit and the setting, a non-zero exit, no file and no tenant id, and the half-written file is removed.
     */
    @Test
    void aHistoryTooLargeToExportNamesTheEntriesTheLimitAndTheSettingAndExitsNonZero() {
        Path file = temp.resolve("dossier.zip");
        AtomicLong written = new AtomicLong();
        TenantInfo tenant = newTenant();
        commands = commandsWith(failingAfterSomeBytes(new HistoryTooLargeException(tenant.id(), 120_001, 100_000),
                file, written));

        Result result = run("dossier-export", tenant.id().toString(), "vulnerability", "CVE-2021-44228",
                file.toString());

        assertThat(written).hasValue(4);
        assertThat(result.code()).isEqualTo(1);
        assertThat(result.out()).isEmpty();
        assertThat(result.err()).isEqualTo("the history of this workspace has 120001 entries, more than the limit of "
                + "100000 (witnyx.limits.max-history-entries)" + NL);
        assertThat(file).doesNotExist();
    }

    static Stream<Named<RuntimeException>> exportFailures() {
        return Stream.of(
                Named.of("a missing artefact", new IllegalStateException("artefact missing")),
                Named.of("an illegal argument that is not the assembler's refusal",
                        new IllegalArgumentException("secret detail from /somewhere")),
                Named.of("a store that cannot be read", new UncheckedIOException("cannot read /secret/artefacts",
                        new IOException("/secret/artefacts: Input/output error"))));
    }

    /**
     * An exporter that writes four bytes to the zip and flushes them, records the size of {@code file} in
     * {@code written}, then fails with {@code failure}.
     */
    private static DossierExporter failingAfterSomeBytes(RuntimeException failure, Path file, AtomicLong written) {
        return new DossierExporter(null, null, null, null, null) {
            @Override
            public ExportResult export(UUID tenant, DossierScope scope, String actor, OutputStream zip) {
                try {
                    zip.write(new byte[] {'P', 'K', 3, 4});
                    zip.flush();
                    written.set(Files.size(file));
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
                throw failure;
            }
        };
    }

    /**
     * An exporter that writes four bytes to the zip and flushes them, records the size of {@code file} in
     * {@code written}, then closes the zip's stream and writes again, so the out-file's own stream fails; it wraps
     * that failure as the real exporter does.
     */
    private static DossierExporter failingToWrite(Path file, AtomicLong written) {
        return new DossierExporter(null, null, null, null, null) {
            @Override
            public ExportResult export(UUID tenant, DossierScope scope, String actor, OutputStream zip) {
                try {
                    zip.write(new byte[] {'P', 'K', 3, 4});
                    zip.flush();
                    written.set(Files.size(file));
                    zip.close();
                    zip.write('P');
                    zip.flush();
                } catch (IOException e) {
                    throw new UncheckedIOException("the dossier zip could not be written", e);
                }
                throw new IllegalStateException("the closed out-file took more bytes");
            }
        };
    }

    /** The name of the zip's first entry. */
    private static String firstEntry(byte[] zip) throws IOException {
        try (ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(zip), StandardCharsets.UTF_8)) {
            return in.getNextEntry().getName();
        }
    }

    @Test
    void theCommandsExistOnlyUnderTheAdminProfile() {
        assertThat(AdminCommands.class.getAnnotation(Profile.class).value()).containsExactly("admin");
        assertThat(context.getBeansOfType(AdminCommands.class)).isEmpty();
    }
}
