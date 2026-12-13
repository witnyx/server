package com.witnyx.cloud.radar;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.ParsedSbom;
import com.witnyx.cloud.ingest.UploadMetadata;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The response clock (ruling 18) from {@code findings} and {@code alert_deliveries} rows written here directly: each
 * test makes its own tenant, one deploy in the environment {@code response-clock} (an SBOM without components, so
 * the ledger's production list does not change), findings through {@link FindingStore} and deliveries as the
 * dispatcher writes them.
 */
class ResponseClockTest extends DatabaseTest {

    private static final String ENVIRONMENT = "response-clock";
    private static final Instant OPENED = Instant.parse("2026-11-16T09:55:00.120Z");
    private static final Instant ALERTED = Instant.parse("2026-11-16T09:55:01.250Z");
    private static final String ACTOR = "user:" + UUID.randomUUID();

    @Autowired
    ResponseClock responseClock;

    @Autowired
    FindingStore findings;

    @Autowired
    TenantDirectory directory;

    @Autowired
    ApiKeys keys;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    TenantScope scope;

    @Autowired
    JdbcClient jdbc;

    /** A tenant with one service and one deploy, which every finding here names as its opening and closing deploy. */
    private final class Tenant {
        final TenantInfo info = directory.createTenant("Response clock " + UUID.randomUUID());
        final UUID id = info.id();
        final UUID service = directory.createService(id, "shop-api").id();
        final UUID deploy = deploy();
        private long seq = 1;

        /** An open finding, opened at {@code openedAt}, with the next opened seq. */
        Finding finding(Instant openedAt) {
            return finding(openedAt, seq++);
        }

        Finding finding(Instant openedAt, long openedSeq) {
            Finding finding = new Finding(UUID.randomUUID(), id, service, ENVIRONMENT,
                    "npm:response-clock-" + UUID.randomUUID(), List.of("CVE-2095-000000000000801", "GHSA-rspc-rspc-rspc"),
                    deploy, 0, openedSeq, openedAt, null, null, null, null, null, null, null, null, null, null, null);
            findings.insert(finding);
            return finding;
        }

        /** One row of an email about {@code finding}, as the dispatcher records it. */
        void delivery(Finding finding, String delivery, Instant attemptedAt) {
            scope.run(id, () -> jdbc.sql("""
                            INSERT INTO alert_deliveries
                                (tenant_id, message_id, finding_id, recipient, reason, delivery, alert_seq, attempted_at)
                            VALUES (?, ?, ?, ?, 'new', ?, 1, ?)""")
                    .params(id, UUID.randomUUID(), finding.id(), "user:" + UUID.randomUUID(), delivery,
                            OffsetDateTime.ofInstant(attemptedAt, ZoneOffset.UTC))
                    .update());
        }

        FindingTimeline timeline(Finding finding) {
            return responseClock.timeline(id, finding.id()).orElseThrow();
        }

        private UUID deploy() {
            NewApiKey key = keys.create(id, service);
            byte[] sbomBytes = ("sbom " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8);
            ParsedSbom sbom = new ParsedSbom(Sha256.hex(sbomBytes), "cyclonedx", "1.6", 0, 0, List.of());
            byte[] metadata = ("{\"uploadVersion\": 1, \"environment\": \"" + ENVIRONMENT + "\", \"event\": \"deploy\"}")
                    .getBytes(StandardCharsets.UTF_8);
            return recorder.record(new ApiKeyPrincipal(key.id(), key.prefix(), id, service),
                    UploadMetadata.parse(metadata), metadata, sbom, sbomBytes, null).deployId();
        }
    }

    @Test
    void anOpenFindingThatNoAlertReachedHasOnlyItsOpening() {
        Tenant tenant = new Tenant();
        Finding finding = tenant.finding(OPENED);
        tenant.delivery(finding, "refused", ALERTED);
        tenant.delivery(finding, "failed", ALERTED.plusSeconds(3600));

        assertThat(tenant.timeline(finding)).isEqualTo(new FindingTimeline(finding.id(), tenant.service, ENVIRONMENT,
                List.of("CVE-2095-000000000000801", "GHSA-rspc-rspc-rspc"), null, OPENED, null, null, null, null,
                null, null, null, null));
    }

    /** Refused and failed emails reached no one; the earliest accepted one, to any recipient, starts both clocks. */
    @Test
    void theFirstAcceptedAlertStartsTheTimeToAcknowledgeAndTheTimeToFix() {
        Tenant tenant = new Tenant();
        Finding finding = tenant.finding(OPENED);
        tenant.delivery(finding, "refused", ALERTED.minusSeconds(60));
        tenant.delivery(finding, "failed", ALERTED.minusSeconds(30));
        tenant.delivery(finding, "accepted", ALERTED.plusSeconds(3600));
        tenant.delivery(finding, "accepted", ALERTED);
        Instant acknowledged = ALERTED.plus(Duration.ofMinutes(25)).plusMillis(205);
        Instant deployed = ALERTED.plus(Duration.ofHours(26));
        findings.markAcknowledged(tenant.id, finding.id(), 7, ACTOR, acknowledged);
        findings.close(tenant.id, finding.id(), "fixed", tenant.deploy, 8, deployed);

        FindingTimeline timeline = tenant.timeline(finding);

        assertThat(timeline.firstAlertAt()).isEqualTo(ALERTED);
        assertThat(timeline.acknowledgedAt()).isEqualTo(acknowledged);
        assertThat(timeline.acknowledgedBy()).isEqualTo(ACTOR);
        assertThat(timeline.closedAs()).isEqualTo("fixed");
        assertThat(timeline.closedAt()).isEqualTo(deployed);
        assertThat(timeline.timeToAcknowledge()).isEqualTo(Duration.ofMinutes(25).plusMillis(205));
        assertThat(timeline.timeToFix()).isEqualTo(Duration.ofHours(26));
        assertThat(timeline.fixMeasuredFrom()).isEqualTo("alert");
    }

    /** Alerts off, no recipient, or every email failed: the time to fix runs from the opening, and says so. */
    @Test
    void withoutAnAcceptedAlertTheTimeToFixRunsFromTheOpening() {
        Tenant tenant = new Tenant();
        Finding finding = tenant.finding(OPENED);
        tenant.delivery(finding, "failed", ALERTED);
        Instant acknowledged = OPENED.plus(Duration.ofHours(1));
        Instant deployed = OPENED.plus(Duration.ofHours(3)).plusMillis(500);
        findings.markAcknowledged(tenant.id, finding.id(), 7, ACTOR, acknowledged);
        findings.close(tenant.id, finding.id(), "removed", tenant.deploy, 8, deployed);

        FindingTimeline timeline = tenant.timeline(finding);

        assertThat(timeline.firstAlertAt()).isNull();
        assertThat(timeline.acknowledgedAt()).isEqualTo(acknowledged);
        assertThat(timeline.timeToAcknowledge()).isNull();
        assertThat(timeline.closedAs()).isEqualTo("removed");
        assertThat(timeline.timeToFix()).isEqualTo(Duration.ofHours(3).plusMillis(500));
        assertThat(timeline.fixMeasuredFrom()).isEqualTo("opened");
    }

    /** A {@code not_applicable} close keeps its time but is not a fix: no time to fix (issue #16). */
    @Test
    void aNotApplicableCloseMeasuresNoTimeToFix() {
        Tenant tenant = new Tenant();
        Finding finding = tenant.finding(OPENED);
        tenant.delivery(finding, "accepted", ALERTED);
        Instant deployed = OPENED.plus(Duration.ofHours(3));
        findings.close(tenant.id, finding.id(), "not_applicable", tenant.deploy, 8, deployed);

        FindingTimeline timeline = tenant.timeline(finding);

        assertThat(timeline.closedAs()).isEqualTo("not_applicable");
        assertThat(timeline.closedAt()).isEqualTo(deployed);
        assertThat(timeline.timeToFix()).isNull();
        assertThat(timeline.fixMeasuredFrom()).isNull();
    }

    /**
     * A deploy can arrive while the run that opens a finding from the deploy before it is going on, and the alert of
     * that run comes after it. The fix was in production when the alert went out: zero, with both times kept. So is
     * an acknowledgement before the first accepted alert, through an email counted failed that arrived after all.
     */
    @Test
    void aFixOrAnAcknowledgementBeforeTheFirstAlertTakesZeroTime() {
        Tenant tenant = new Tenant();
        Finding finding = tenant.finding(OPENED);
        tenant.delivery(finding, "accepted", ALERTED);
        Instant deployed = ALERTED.minusMillis(900);
        findings.markAcknowledged(tenant.id, finding.id(), 7, ACTOR, ALERTED.minusMillis(1));
        findings.close(tenant.id, finding.id(), "fixed", tenant.deploy, 8, deployed);

        FindingTimeline timeline = tenant.timeline(finding);

        assertThat(timeline.firstAlertAt()).isEqualTo(ALERTED);
        assertThat(timeline.closedAt()).isEqualTo(deployed);
        assertThat(timeline.timeToFix()).isZero();
        assertThat(timeline.fixMeasuredFrom()).isEqualTo("alert");
        assertThat(timeline.timeToAcknowledge()).isZero();
    }

    /** An exploited sighting can be a KEV dateAdded that names only the day, so it is a date, never an instant. */
    @Test
    void theExploitedSightingIsItsDayInUtc() {
        Tenant tenant = new Tenant();
        Finding kevDay = tenant.finding(OPENED);
        Finding lateInTheDay = tenant.finding(OPENED);
        findings.markExploited(tenant.id, kevDay.id(), Instant.parse("2021-12-10T00:00:00Z"), "cisa-kev");
        findings.markExploited(tenant.id, lateInTheDay.id(), Instant.parse("2026-11-15T23:59:59.999Z"), "enisa-kev");

        assertThat(tenant.timeline(kevDay).exploitedOn()).isEqualTo(LocalDate.of(2021, 12, 10));
        assertThat(tenant.timeline(lateInTheDay).exploitedOn()).isEqualTo(LocalDate.of(2026, 11, 15));
    }

    @Test
    void timelinesListTheTenantsOwnFindingsOpenAndClosedInOpenedOrder() {
        Tenant tenant = new Tenant();
        Finding later = tenant.finding(OPENED.plusSeconds(60), 9);
        Finding earlier = tenant.finding(OPENED, 4);
        findings.close(tenant.id, earlier.id(), "removed", tenant.deploy, 10, OPENED.plusSeconds(120));
        Tenant other = new Tenant();
        Finding theirs = other.finding(OPENED);

        assertThat(responseClock.timelines(tenant.id)).extracting(FindingTimeline::finding)
                .containsExactly(earlier.id(), later.id());
        assertThat(responseClock.timeline(tenant.id, theirs.id())).isEmpty();
        assertThat(responseClock.timeline(tenant.id, UUID.randomUUID())).isEmpty();
        assertThat(responseClock.timelines(other.id)).extracting(FindingTimeline::finding)
                .containsExactly(theirs.id());
        assertThat(responseClock.timelines(new Tenant().id)).isEmpty();
    }

    @Test
    void anUnknownTenantIsRefused() {
        UUID unknown = UUID.randomUUID();

        assertThatThrownBy(() -> responseClock.timelines(unknown))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unknown tenant");
        assertThatThrownBy(() -> responseClock.timeline(unknown, UUID.randomUUID()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unknown tenant");
    }
}
