package com.witnyx.cloud.alert;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.ParsedSbom;
import com.witnyx.cloud.ingest.UploadMetadata;
import com.witnyx.cloud.radar.Finding;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.entry;

/**
 * Reading and recording acknowledgements (rulings 12 and 14), as the application role. Findings are added through
 * {@link FindingStore#insert}, opened from deploys recorded with SBOMs without components, in an environment no
 * ledger setting names. Tokens are built here unsigned: {@link Acknowledgements} takes a token already verified.
 */
class AcknowledgementsTest extends DatabaseTest {

    private static final String ENVIRONMENT = "ack-page";
    private static final Instant OPENED = Instant.parse("2026-11-16T08:55:00.123Z");
    private static final Instant NOW = Instant.parse("2026-11-16T10:20:30.456789Z");
    private static final List<String> IDS = List.of("CVE-2097-000000000000701", "GHSA-ackp-ackp-ackp");

    @Autowired
    Acknowledgements acknowledgements;

    @Autowired
    FindingStore findings;

    @Autowired
    TenantDirectory directory;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    ApiKeys keys;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    EvidenceLog evidence;

    @Autowired
    TenantScope scope;

    @Autowired
    MutableClock clock;

    @BeforeEach
    void setClock() {
        clock.set(NOW);
    }

    /** A tenant with one service and one recorded deploy, which its findings were opened from. */
    private final class Tenant {
        final TenantInfo info = directory.createTenant("Acknowledgements " + UUID.randomUUID());
        final UUID id = info.id();
        final UUID service = directory.createService(id, "shop-api").id();
        final UUID deploy;

        Tenant() {
            NewApiKey key = keys.create(id, service);
            deploy = deploy(new ApiKeyPrincipal(key.id(), key.prefix(), id, service));
        }

        /** A new person of this tenant, as their actor. */
        String person() {
            return identities.create(id, "Dana Example", "dana@example.com");
        }

        Finding open() {
            return insert(null, null, null, null);
        }

        Finding closed() {
            return insert(null, null, "fixed", OPENED.plusSeconds(60));
        }

        Finding acknowledgedAndClosed(String actor) {
            return insert(4L, actor, "removed", OPENED.plusSeconds(60));
        }

        private Finding insert(Long acknowledgedSeq, String acknowledgedBy, String closedAs, Instant closedAt) {
            Finding finding = new Finding(UUID.randomUUID(), id, service, ENVIRONMENT, "npm:ack-" + UUID.randomUUID(),
                    IDS, deploy, 0, 3, OPENED, null, null, null, null, acknowledgedSeq, acknowledgedBy,
                    acknowledgedBy == null ? null : OPENED.plusSeconds(30), closedAs,
                    closedAs == null ? null : deploy, closedAs == null ? null : 5L, closedAt);
            findings.insert(finding);
            return finding;
        }

        /** A token for this tenant's finding, sent to {@code actor} in a new message. */
        AckToken token(Finding finding, String actor) {
            return new AckToken(id, finding.id(), identity(actor), UUID.randomUUID(), NOW.plus(Duration.ofDays(30)));
        }

        long head() {
            return scope.call(id, () -> evidence.head(info.evidenceChainId())).map(EvidenceEntry::seq).orElse(0L);
        }

        Finding reload(Finding finding) {
            return findings.find(id, finding.id()).orElseThrow();
        }
    }

    private UUID deploy(ApiKeyPrincipal key) {
        byte[] sbomBytes = ("sbom " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8);
        ParsedSbom sbom = new ParsedSbom(Sha256.hex(sbomBytes), "cyclonedx", "1.6", 0, 0, List.of());
        byte[] metadata = ("{\"uploadVersion\": 1, \"environment\": \"" + ENVIRONMENT + "\", \"event\": \"deploy\"}")
                .getBytes(StandardCharsets.UTF_8);
        return recorder.record(key, UploadMetadata.parse(metadata), metadata, sbom, sbomBytes, null).deployId();
    }

    private static UUID identity(String actor) {
        return UUID.fromString(actor.substring("user:".length()));
    }

    @Test
    void anOpenFindingIsAcknowledgedWithOneEntryAndItsMark() {
        Tenant tenant = new Tenant();
        Finding finding = tenant.open();
        String person = tenant.person();
        AckToken token = tenant.token(finding, person);
        long before = tenant.head();

        assertThat(acknowledgements.acknowledge(token)).isEqualTo(AckOutcome.ACKNOWLEDGED);

        EvidenceEntry entry = scope.call(tenant.id, () -> evidence.head(tenant.info.evidenceChainId())).orElseThrow();
        assertThat(entry.seq()).isEqualTo(before + 1);
        assertThat(entry.type()).isEqualTo(EvidenceType.ALERT_ACKNOWLEDGED);
        assertThat(entry.actor()).isEqualTo(person);
        assertThat(entry.subject()).containsExactly(
                entry("finding", finding.id().toString()), entry("message", token.message().toString()));
        assertThat(entry.artefacts()).isEmpty();
        assertThat(entry.recordedAt()).isEqualTo(Instant.parse("2026-11-16T10:20:30.456Z"));
        assertThat(entry.canonical()).doesNotContain("Dana", "dana@example.com", "npm:");

        Finding marked = tenant.reload(finding);
        assertThat(marked.acknowledgedSeq()).isEqualTo(entry.seq());
        assertThat(marked.acknowledgedBy()).isEqualTo(person);
        assertThat(marked.acknowledgedAt()).isEqualTo(entry.recordedAt());
        assertThat(marked.open()).isTrue();
    }

    /** A second press of the same link, or another person's link, records nothing and keeps the first mark. */
    @Test
    void aSecondAcknowledgementRecordsNothing() {
        Tenant tenant = new Tenant();
        Finding finding = tenant.open();
        String first = tenant.person();
        AckToken token = tenant.token(finding, first);
        acknowledgements.acknowledge(token);
        Finding marked = tenant.reload(finding);
        long before = tenant.head();
        clock.advance(Duration.ofMinutes(5));

        assertThat(acknowledgements.acknowledge(token)).isEqualTo(AckOutcome.ALREADY_ACKNOWLEDGED);
        assertThat(acknowledgements.acknowledge(tenant.token(finding, tenant.person())))
                .isEqualTo(AckOutcome.ALREADY_ACKNOWLEDGED);

        assertThat(tenant.head()).isEqualTo(before);
        assertThat(tenant.reload(finding)).isEqualTo(marked);
    }

    @Test
    void aClosedFindingIsNotAcknowledged() {
        Tenant tenant = new Tenant();
        Finding finding = tenant.closed();
        AckToken token = tenant.token(finding, tenant.person());
        long before = tenant.head();

        assertThat(acknowledgements.acknowledge(token)).isEqualTo(AckOutcome.CLOSED);

        assertThat(tenant.head()).isEqualTo(before);
        assertThat(tenant.reload(finding).acknowledgedSeq()).isNull();
    }

    /** Acknowledged before it closed: the person learns it was acknowledged, which is also true. */
    @Test
    void anAcknowledgedClosedFindingAnswersAlreadyAcknowledged() {
        Tenant tenant = new Tenant();
        Finding finding = tenant.acknowledgedAndClosed(tenant.person());
        long before = tenant.head();

        assertThat(acknowledgements.acknowledge(tenant.token(finding, tenant.person())))
                .isEqualTo(AckOutcome.ALREADY_ACKNOWLEDGED);

        assertThat(tenant.head()).isEqualTo(before);
    }

    @Test
    void anUnknownFindingIsGone() {
        Tenant tenant = new Tenant();
        String person = tenant.person();
        AckToken token = new AckToken(tenant.id, UUID.randomUUID(), identity(person), UUID.randomUUID(), NOW);
        long before = tenant.head();

        assertThat(acknowledgements.acknowledge(token)).isEqualTo(AckOutcome.GONE);
        assertThat(acknowledgements.view(token)).isEmpty();

        assertThat(tenant.head()).isEqualTo(before);
    }

    /** An erased person's link stops working: the evidence would name an actor nobody can be traced to. */
    @Test
    void anErasedPersonIsGone() {
        Tenant tenant = new Tenant();
        Finding finding = tenant.open();
        String person = tenant.person();
        AckToken token = tenant.token(finding, person);
        assertThat(identities.erase(tenant.id, person)).isTrue();
        long before = tenant.head();

        assertThat(acknowledgements.view(token)).isEmpty();
        assertThat(acknowledgements.acknowledge(token)).isEqualTo(AckOutcome.GONE);

        assertThat(tenant.head()).isEqualTo(before);
        assertThat(tenant.reload(finding).acknowledgedSeq()).isNull();
    }

    /**
     * A token signed for tenant B that names tenant A's finding and a person of B: in B's scope the finding is not
     * there, so nothing in either chain changes.
     */
    @Test
    void anotherTenantsFindingIsGone() {
        Tenant owner = new Tenant();
        Tenant other = new Tenant();
        Finding finding = owner.open();
        AckToken token = new AckToken(other.id, finding.id(), identity(other.person()), UUID.randomUUID(),
                NOW.plus(Duration.ofDays(30)));
        long ownerBefore = owner.head();
        long otherBefore = other.head();

        assertThat(acknowledgements.view(token)).isEmpty();
        assertThat(acknowledgements.acknowledge(token)).isEqualTo(AckOutcome.GONE);

        assertThat(owner.head()).isEqualTo(ownerBefore);
        assertThat(other.head()).isEqualTo(otherBefore);
        assertThat(owner.reload(finding).acknowledgedSeq()).isNull();
    }

    /** The finding's own tenant, but a person of another tenant: that person does not resolve here. */
    @Test
    void aPersonOfAnotherTenantIsGone() {
        Tenant owner = new Tenant();
        Tenant other = new Tenant();
        Finding finding = owner.open();
        AckToken token = owner.token(finding, other.person());
        long before = owner.head();

        assertThat(acknowledgements.view(token)).isEmpty();
        assertThat(acknowledgements.acknowledge(token)).isEqualTo(AckOutcome.GONE);

        assertThat(owner.head()).isEqualTo(before);
    }

    @Test
    void theViewShowsTheFindingAndItsStateAndRecordsNothing() {
        Tenant tenant = new Tenant();
        Finding open = tenant.open();
        Finding closed = tenant.closed();
        String person = tenant.person();
        Finding acknowledgedAndClosed = tenant.acknowledgedAndClosed(person);
        AckToken token = tenant.token(open, person);
        long before = tenant.head();

        assertThat(acknowledgements.view(token))
                .contains(new AckView("shop-api", ENVIRONMENT, IDS, true, false));
        assertThat(acknowledgements.view(tenant.token(closed, person)))
                .contains(new AckView("shop-api", ENVIRONMENT, IDS, false, false));
        assertThat(acknowledgements.view(tenant.token(acknowledgedAndClosed, person)))
                .contains(new AckView("shop-api", ENVIRONMENT, IDS, false, true));
        assertThat(tenant.head()).isEqualTo(before);

        acknowledgements.acknowledge(token);
        assertThat(acknowledgements.view(token)).contains(new AckView("shop-api", ENVIRONMENT, IDS, true, true));
    }

    /**
     * The first acknowledgement holds its transaction open until the second one waits on the finding's row lock,
     * then commits. The second then reads the finding acknowledged: exactly one entry.
     */
    @Test
    void twoAcknowledgementsAtOnceRecordExactlyOneEntry() throws Exception {
        Tenant tenant = new Tenant();
        Finding finding = tenant.open();
        String first = tenant.person();
        String second = tenant.person();
        long before = tenant.head();
        CountDownLatch recorded = new CountDownLatch(1);

        AckOutcome holding;
        AckOutcome waiting;
        try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<AckOutcome> holder = pool.submit(() -> scope.call(tenant.id, () -> {
                AckOutcome outcome = acknowledgements.acknowledge(tenant.token(finding, first));
                recorded.countDown();
                awaitWaiterOnFindingLock();
                return outcome;
            }));
            assertThat(recorded.await(60, TimeUnit.SECONDS)).isTrue();
            Future<AckOutcome> waiter = pool.submit(() -> acknowledgements.acknowledge(tenant.token(finding, second)));
            holding = holder.get(60, TimeUnit.SECONDS);
            waiting = waiter.get(60, TimeUnit.SECONDS);
        }

        assertThat(holding).isEqualTo(AckOutcome.ACKNOWLEDGED);
        assertThat(waiting).isEqualTo(AckOutcome.ALREADY_ACKNOWLEDGED);
        List<EvidenceEntry> entries = scope.call(tenant.id,
                () -> evidence.entries(tenant.info.evidenceChainId(), before + 1, 1000));
        assertThat(entries).singleElement().satisfies(entry -> {
            assertThat(entry.type()).isEqualTo(EvidenceType.ALERT_ACKNOWLEDGED);
            assertThat(entry.actor()).isEqualTo(first);
        });
        assertThat(tenant.reload(finding).acknowledgedBy()).isEqualTo(first);
    }

    /** Waits until another session waits for a lock in {@code FindingStore.lock}'s statement. */
    private static void awaitWaiterOnFindingLock() {
        JdbcClient owner = ownerJdbc();
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        while (owner.sql("""
                        SELECT count(*) FROM pg_stat_activity
                        WHERE wait_event_type = 'Lock' AND query LIKE '%FROM findings%FOR NO KEY UPDATE'""")
                .query(Long.class).single() == 0) {
            assertThat(System.nanoTime()).as("the second acknowledgement waits for the row lock").isLessThan(deadline);
            Thread.onSpinWait();
        }
    }
}
