package com.witnyx.cloud.radar;

import com.witnyx.cloud.alert.AlertDispatcher;
import com.witnyx.cloud.alert.DispatchResult;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InOrder;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.scheduling.annotation.Scheduled;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The radar job's loop over every tenant (plan C3, rulings 3 and 16), with stubs for the tenant list and the three
 * steps: no database, so the loop never touches another test's tenants. {@code RadarEndToEndTest} runs the real
 * steps for one tenant of its own.
 */
@ExtendWith(OutputCaptureExtension.class)
class RadarJobTest {

    private static final Duration STALE_AFTER = Duration.ofMinutes(50);
    private static final UUID FIRST = UUID.fromString("00000000-0000-4000-8000-000000000001");
    private static final UUID SECOND = UUID.fromString("00000000-0000-4000-8000-000000000002");
    private static final UUID THIRD = UUID.fromString("00000000-0000-4000-8000-000000000003");

    private final TenantDirectory directory = mock(TenantDirectory.class);
    private final Remediation remediation = mock(Remediation.class);
    private final Radar radar = mock(Radar.class);
    private final AlertDispatcher alerts = mock(AlertDispatcher.class);
    private final MutableClock clock = new MutableClock(Instant.parse("2026-11-16T09:55:00Z"));

    @AfterEach
    void clearTheInterruptFlag() {
        Thread.interrupted();
    }

    private RadarJob job(boolean enabled) {
        return new RadarJob(new RadarProperties(enabled, "0 55 * * * *", STALE_AFTER), directory, remediation, radar,
                alerts, clock);
    }

    /** Every step of {@code tenant} answers these counts. */
    private void answer(UUID tenant, RemediationResult remediated, RadarResult matched, DispatchResult sent) {
        when(remediation.processTenant(tenant)).thenReturn(remediated);
        when(radar.matchTenant(tenant)).thenReturn(matched);
        when(alerts.dispatchTenant(tenant)).thenReturn(sent);
    }

    private void answerZeros(UUID tenant) {
        answer(tenant, new RemediationResult(0, 0, 0, 0), new RadarResult(0, 0, 0, 0, 0, 0), DispatchResult.NONE);
    }

    @Test
    void theScheduleComesFromConfigurationAndRunsInUtc() throws NoSuchMethodException {
        Scheduled scheduled = RadarJob.class.getMethod("run").getAnnotation(Scheduled.class);

        assertThat(scheduled).isNotNull();
        assertThat(scheduled.cron()).isEqualTo("${witnyx.radar.cron}");
        assertThat(scheduled.zone()).isEqualTo("UTC");
    }

    @Test
    void aDisabledJobDoesNothing() {
        job(false).run();

        verifyNoInteractions(directory, remediation, radar, alerts);
    }

    @Test
    void eachTenantGetsRemediationThenMatchingThenAlertsInTheListsOrder() {
        when(directory.tenantIds()).thenReturn(List.of(FIRST, SECOND));
        answerZeros(FIRST);
        answerZeros(SECOND);

        job(true).run();

        InOrder order = inOrder(remediation, radar, alerts);
        order.verify(remediation).processTenant(FIRST);
        order.verify(radar).matchTenant(FIRST);
        order.verify(alerts).dispatchTenant(FIRST);
        order.verify(remediation).processTenant(SECOND);
        order.verify(radar).matchTenant(SECOND);
        order.verify(alerts).dispatchTenant(SECOND);
        order.verifyNoMoreInteractions();
    }

    @Test
    void oneSummaryLineSumsTheCountsOfEveryTenant(CapturedOutput output) {
        when(directory.tenantIds()).thenReturn(List.of(FIRST, SECOND));
        answer(FIRST, new RemediationResult(1, 2, 3, 4), new RadarResult(5, 6, 8, 9, 10, 12),
                new DispatchResult(15, 17, 20, 21, 22));
        answer(SECOND, new RemediationResult(2, 3, 4, 7), new RadarResult(6, 7, 9, 10, 13, 17),
                new DispatchResult(16, 20, 21, 22, 25));

        job(true).run();

        assertThat(linesContaining(output, "radar: ")).singleElement().asString()
                .containsPattern("\\bINFO\\b")
                .endsWith("radar: 2 tenants (0 steps failed); remediation: 3 deploys, 5 fixed, 7 removed, "
                        + "11 not applicable; "
                        + "matching: 11 deploys, 13 components, 17 skipped, 19 opened, 23 not affected, "
                        + "29 newly exploited; alerts: 31 emails, 37 accepted, 41 refused, 43 failed, 47 findings waiting");
    }

    /**
     * Ruling 3: the steps run independently. Silence is worse than an alert about a finding that the failed
     * remediation would have closed, so matching and alerts still run. The error names the step, the tenant and the
     * exception's class, never its message.
     */
    @Test
    void aTenantWhoseRemediationFailsStillGetsMatchingAndAlerts(CapturedOutput output) {
        String secret = "relation radar_progress: " + UUID.randomUUID();
        when(remediation.processTenant(FIRST)).thenThrow(new DataAccessResourceFailureException(secret));
        when(radar.matchTenant(FIRST)).thenReturn(new RadarResult(1, 3, 0, 1, 0, 0));
        when(alerts.dispatchTenant(FIRST)).thenReturn(new DispatchResult(1, 1, 0, 0, 0));

        RadarJob.TenantRun run = job(true).runTenant(FIRST);

        InOrder order = inOrder(remediation, radar, alerts);
        order.verify(remediation).processTenant(FIRST);
        order.verify(radar).matchTenant(FIRST);
        order.verify(alerts).dispatchTenant(FIRST);
        assertThat(run).isEqualTo(new RadarJob.TenantRun(null, new RadarResult(1, 3, 0, 1, 0, 0),
                new DispatchResult(1, 1, 0, 0, 0)));
        assertThat(run.failedSteps()).isEqualTo(1);
        assertThat(lineContaining(output, "radar: the remediation step for tenant " + FIRST + " failed "
                + "(org.springframework.dao.DataAccessResourceFailureException)"))
                .containsPattern("\\bERROR\\b");
        assertThat(output.getAll()).doesNotContain(secret);
    }

    @Test
    void aTenantWhoseMatchingFailsStillGetsAlerts(CapturedOutput output) {
        when(remediation.processTenant(FIRST)).thenReturn(new RemediationResult(0, 0, 0, 0));
        when(radar.matchTenant(FIRST)).thenThrow(new IllegalStateException("matching"));
        when(alerts.dispatchTenant(FIRST)).thenReturn(new DispatchResult(1, 1, 0, 0, 0));

        RadarJob.TenantRun run = job(true).runTenant(FIRST);

        verify(alerts).dispatchTenant(FIRST);
        assertThat(run).isEqualTo(new RadarJob.TenantRun(new RemediationResult(0, 0, 0, 0), null,
                new DispatchResult(1, 1, 0, 0, 0)));
        assertThat(lineContaining(output, "radar: the matching step for tenant " + FIRST + " failed "
                + "(java.lang.IllegalStateException)")).containsPattern("\\bERROR\\b");
    }

    @Test
    void aFailedAlertStepIsLoggedAsTheAlertsStep(CapturedOutput output) {
        answerZeros(FIRST);
        when(alerts.dispatchTenant(FIRST)).thenThrow(new IllegalArgumentException("unknown tenant"));

        RadarJob.TenantRun run = job(true).runTenant(FIRST);

        assertThat(run).isEqualTo(new RadarJob.TenantRun(new RemediationResult(0, 0, 0, 0),
                new RadarResult(0, 0, 0, 0, 0, 0), null));
        assertThat(run.failedSteps()).isEqualTo(1);
        assertThat(lineContaining(output, "radar: the alerts step for tenant " + FIRST
                + " failed (java.lang.IllegalArgumentException)")).containsPattern("\\bERROR\\b");
    }

    /** Every failed step is counted; the steps that finished count too, and the next tenant still runs. */
    @Test
    void failedStepsAreCountedAndTheNextTenantStillRuns(CapturedOutput output) {
        String secret = "relation findings: " + UUID.randomUUID();
        when(directory.tenantIds()).thenReturn(List.of(FIRST, SECOND, THIRD));
        when(remediation.processTenant(FIRST)).thenReturn(new RemediationResult(1, 1, 0, 0));
        when(radar.matchTenant(FIRST)).thenThrow(new DataAccessResourceFailureException(secret));
        when(alerts.dispatchTenant(FIRST)).thenReturn(new DispatchResult(1, 1, 0, 0, 0));
        when(remediation.processTenant(SECOND)).thenThrow(new IllegalStateException(secret));
        when(radar.matchTenant(SECOND)).thenThrow(new IllegalStateException(secret));
        when(alerts.dispatchTenant(SECOND)).thenReturn(DispatchResult.NONE);
        answer(THIRD, new RemediationResult(1, 0, 0, 0), new RadarResult(1, 5, 0, 1, 0, 0),
                new DispatchResult(1, 1, 0, 0, 0));

        job(true).run();

        verify(alerts).dispatchTenant(FIRST);
        verify(alerts).dispatchTenant(SECOND);
        verify(alerts).dispatchTenant(THIRD);
        assertThat(linesContaining(output, " step for tenant ")).hasSize(3)
                .allMatch(line -> line.matches(".*\\bERROR\\b.*"));
        assertThat(lineContaining(output, "radar: 3 tenants (3 steps failed)"))
                .endsWith("radar: 3 tenants (3 steps failed); remediation: 2 deploys, 1 fixed, 0 removed, "
                        + "0 not applicable; "
                        + "matching: 1 deploys, 5 components, 0 skipped, 1 opened, 0 not affected, "
                        + "0 newly exploited; alerts: 2 emails, 2 accepted, 0 refused, 0 failed, 0 findings waiting");
        assertThat(output.getAll()).doesNotContain(secret);
    }

    @Test
    void aTenantListThatCannotBeReadSkipsTheRun(CapturedOutput output) {
        when(directory.tenantIds()).thenThrow(new DataAccessResourceFailureException("connection refused"));

        job(true).run();

        verifyNoInteractions(remediation, radar, alerts);
        assertThat(lineContaining(output, "radar: the tenant list could not be read "
                + "(org.springframework.dao.DataAccessResourceFailureException); the run is skipped"))
                .containsPattern("\\bERROR\\b");
        assertThat(output.getAll()).doesNotContain("connection refused");
    }

    /** An interrupted run stops before its next tenant, instead of failing each one that is left. */
    @Test
    void anInterruptedRunStopsBeforeItsNextTenant(CapturedOutput output) {
        when(directory.tenantIds()).thenReturn(List.of(FIRST, SECOND, THIRD));
        answerZeros(FIRST);
        when(alerts.dispatchTenant(FIRST)).thenAnswer(invocation -> {
            Thread.currentThread().interrupt();
            return DispatchResult.NONE;
        });

        job(true).run();

        verify(remediation, times(1)).processTenant(any());
        assertThat(lineContaining(output, "radar: interrupted; the run stops after 1 of 3 tenants"))
                .containsPattern("\\bWARN\\b");
        assertThat(output.getAll()).contains("radar: 1 tenants (0 steps failed)");
    }

    /** A run as old as {@code stale-after} is not stale yet: a warning only. Once it ends, the lock is free. */
    @Test
    void aRunIsSkippedWithAWarningWhileAnotherIsInProgressAndTheNextRunHappens(CapturedOutput output)
            throws InterruptedException {
        RadarJob job;
        try (BlockedRun blocked = new BlockedRun()) {
            job = blocked.job;
            clock.advance(STALE_AFTER);
            job.run();
            verify(remediation, times(1)).processTenant(FIRST);
        }
        job.run();

        verify(remediation, times(2)).processTenant(FIRST);
        assertThat(lineContaining(output, "radar: a run is still in progress; the run is skipped"))
                .containsPattern("\\bWARN\\b");
        assertThat(output.getAll().lines().filter(line -> line.contains("radar:")))
                .noneMatch(line -> line.matches(".*\\bERROR\\b.*"));
    }

    @Test
    void aRunSkippedBehindARunOlderThanStaleAfterLogsOneError(CapturedOutput output) throws InterruptedException {
        try (BlockedRun blocked = new BlockedRun()) {
            clock.advance(STALE_AFTER.plusMinutes(1));
            blocked.job.run();
        }

        assertThat(lineContaining(output,
                "radar: the run in progress started 51 minutes ago and has not finished; the run is skipped"))
                .containsPattern("\\bERROR\\b");
        assertThat(output.getAll()).doesNotContain("radar: a run is still in progress");
    }

    private static List<String> linesContaining(CapturedOutput output, String text) {
        return output.getAll().lines().filter(line -> line.contains(text)).toList();
    }

    /** The last line of output that contains {@code text}. */
    private static String lineContaining(CapturedOutput output, String text) {
        return output.getAll().lines().filter(line -> line.contains(text)).reduce((first, second) -> second)
                .orElseThrow(() -> new AssertionError("no output line contains: " + text));
    }

    /** A run on another thread that has begun at the clock's time and stays in its first tenant until closed. */
    private final class BlockedRun implements AutoCloseable {

        final RadarJob job = job(true);
        private final CountDownLatch release = new CountDownLatch(1);
        private final Thread runner;

        BlockedRun() throws InterruptedException {
            CountDownLatch inside = new CountDownLatch(1);
            when(directory.tenantIds()).thenReturn(List.of(FIRST));
            answerZeros(FIRST);
            when(remediation.processTenant(FIRST)).thenAnswer(invocation -> {
                inside.countDown();
                release.await(10, TimeUnit.SECONDS);
                return new RemediationResult(0, 0, 0, 0);
            });
            runner = Thread.ofVirtual().start(job::run);
            assertThat(inside.await(10, TimeUnit.SECONDS)).isTrue();
        }

        @Override
        public void close() throws InterruptedException {
            release.countDown();
            runner.join(10_000);
        }
    }
}
