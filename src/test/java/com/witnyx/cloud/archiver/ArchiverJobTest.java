package com.witnyx.cloud.archiver;

import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.TaskScheduler;
import org.springframework.scheduling.Trigger;
import org.springframework.scheduling.annotation.Scheduled;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** When the archiver runs: on the UTC schedule, once at startup, and never twice at the same time. */
class ArchiverJobTest {

    private static final Duration STALE_AFTER = Duration.ofHours(6);

    private final Archiver archiver = mock(Archiver.class);
    private final MutableClock clock = new MutableClock(Instant.parse("2026-11-16T07:15:00Z"));
    /**
     * The scheduler's own clock, 90 seconds behind the job's (plan C5B1, amendment A27): a start time taken from the
     * job's clock shows as the wrong instant.
     */
    private final Clock schedulerClock = Clock.fixed(Instant.parse("2026-11-16T07:13:30Z"), ZoneOffset.UTC);
    private final RecordingScheduler scheduler = new RecordingScheduler(schedulerClock);

    @Test
    void theScheduleComesFromConfigurationAndRunsInUtc() throws NoSuchMethodException {
        Scheduled scheduled = ArchiverJob.class.getMethod("scheduledRun").getAnnotation(Scheduled.class);

        assertThat(scheduled).isNotNull();
        assertThat(scheduled.cron()).isEqualTo("${witnyx.archiver.cron}");
        assertThat(scheduled.zone()).isEqualTo("UTC");
    }

    @Test
    void theStartupRunListensForApplicationReady() throws NoSuchMethodException {
        EventListener listener = ArchiverJob.class.getMethod("onApplicationReady").getAnnotation(EventListener.class);

        assertThat(listener).isNotNull();
        assertThat(listener.value()).containsExactly(ApplicationReadyEvent.class);
    }

    @Test
    void aScheduledCallRunsEverySourceWhenEnabled() {
        ArchiverJob job = new ArchiverJob(properties(true, false), archiver, clock, scheduler);

        job.scheduledRun();

        verify(archiver, times(1)).runAll();
    }

    @Test
    void aScheduledCallDoesNothingWhenDisabled() {
        ArchiverJob job = new ArchiverJob(properties(false, true), archiver, clock, scheduler);

        job.scheduledRun();

        verifyNoInteractions(archiver);
    }

    @Test
    void applicationReadyRunsOnceWhenEnabledAndRunOnStart() {
        ArchiverJob job = new ArchiverJob(properties(true, true), archiver, clock, scheduler);

        job.onApplicationReady();
        scheduler.runTheTask();

        verify(archiver, times(1)).runAll();
    }

    @ParameterizedTest
    @CsvSource({"true, false", "false, true", "false, false"})
    void applicationReadyDoesNothingUnlessEnabledAndRunOnStart(boolean enabled, boolean runOnStart) {
        ArchiverJob job = new ArchiverJob(properties(enabled, runOnStart), archiver, clock, scheduler);

        job.onApplicationReady();

        assertThat(scheduler.tasks).isEmpty();
        verifyNoInteractions(archiver);
    }

    /**
     * Plan C5B1, ruling 14 and amendment A27: the startup run goes to the scheduler, once, to start now as the
     * scheduler's own clock counts time, not the job's. The event's thread returns without running it, and no thread
     * of the job's own runs it.
     */
    @Test
    void theStartupRunIsScheduledOnceOnTheSchedulerToStartNow() {
        ArchiverJob job = new ArchiverJob(properties(true, true), archiver, clock, scheduler);

        job.onApplicationReady();

        verifyNoInteractions(archiver);
        assertThat(scheduler.tasks).hasSize(1);
        assertThat(scheduler.startTimes).containsExactly(schedulerClock.instant()).doesNotContain(clock.instant());
        scheduler.runTheTask();
        verify(archiver, times(1)).runAll();
    }

    @Test
    void aScheduledCallIsSkippedWhileAnotherRunIsInProgress() throws InterruptedException {
        CountDownLatch inside = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        when(archiver.runAll()).thenAnswer(invocation -> {
            inside.countDown();
            release.await(10, TimeUnit.SECONDS);
            return List.of();
        });
        ArchiverJob job = new ArchiverJob(properties(true, true), archiver, clock, scheduler);

        job.onApplicationReady();
        Thread startup = scheduler.startTheTask();
        assertThat(inside.await(10, TimeUnit.SECONDS)).isTrue();
        job.scheduledRun();
        verify(archiver, times(1)).runAll();

        release.countDown();
        startup.join(10_000);
        job.scheduledRun();
        verify(archiver, times(2)).runAll();
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aRunSkippedWhileTheRunInProgressIsYoungerThanStaleAfterLogsAWarningOnly(CapturedOutput output)
            throws InterruptedException {
        try (BlockedRun blocked = new BlockedRun()) {
            clock.advance(STALE_AFTER);
            blocked.job.scheduledRun();
        }

        assertThat(lineContaining(output, "archiver: a run is still in progress; the scheduled run is skipped"))
                .containsPattern("\\bWARN\\b");
        assertThat(output.getAll().lines().filter(line -> line.contains("archiver:")))
                .noneMatch(line -> line.matches(".*\\bERROR\\b.*"));
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aRunSkippedWhileTheRunInProgressIsOlderThanStaleAfterLogsOneError(CapturedOutput output)
            throws InterruptedException {
        try (BlockedRun blocked = new BlockedRun()) {
            clock.advance(STALE_AFTER.plusMinutes(1));
            blocked.job.scheduledRun();
        }

        assertThat(lineContaining(output,
                "archiver: the run in progress started 361 minutes ago and has not finished; "
                        + "the scheduled run is skipped"))
                .containsPattern("\\bERROR\\b");
        assertThat(output.getAll()).doesNotContain("archiver: a run is still in progress");
        assertThat(output.getAll().lines().filter(line -> line.contains("has not finished"))).hasSize(1);
    }

    @Test
    void aFailedRunDoesNotEscapeAndTheNextRunStillHappens() {
        when(archiver.runAll()).thenThrow(new IllegalStateException("database down"));
        ArchiverJob job = new ArchiverJob(properties(true, false), archiver, clock, scheduler);

        job.scheduledRun();
        job.scheduledRun();

        verify(archiver, times(2)).runAll();
    }

    private static ArchiverProperties properties(boolean enabled, boolean runOnStart) {
        return new ArchiverProperties(enabled, runOnStart, "0 15 1,7,13,19 * * *", STALE_AFTER, 3,
                Duration.ofMinutes(1), "witnyx-archiver/0.1 (+https://witnyx.dev)", List.of());
    }

    /** The last line of output that contains {@code text}. */
    private static String lineContaining(CapturedOutput output, String text) {
        return output.getAll().lines().filter(line -> line.contains(text)).reduce((first, second) -> second)
                .orElseThrow(() -> new AssertionError("no output line contains: " + text));
    }

    /** A startup run that has begun at the clock's time and stays in progress until closed. */
    private final class BlockedRun implements AutoCloseable {

        final ArchiverJob job;
        private final CountDownLatch release = new CountDownLatch(1);
        private final Thread startup;

        BlockedRun() throws InterruptedException {
            CountDownLatch inside = new CountDownLatch(1);
            when(archiver.runAll()).thenAnswer(invocation -> {
                inside.countDown();
                release.await(10, TimeUnit.SECONDS);
                return List.of();
            });
            job = new ArchiverJob(properties(true, true), archiver, clock, scheduler);
            job.onApplicationReady();
            startup = scheduler.startTheTask();
            assertThat(inside.await(10, TimeUnit.SECONDS)).isTrue();
        }

        @Override
        public void close() throws InterruptedException {
            release.countDown();
            startup.join(10_000);
        }
    }

    /**
     * A {@link TaskScheduler} that keeps each task given to {@link #schedule(Runnable, Instant)} with its start time
     * and runs it only when the test says. Its clock is its own, not the job's. The job uses no other kind of
     * scheduling.
     */
    private static final class RecordingScheduler implements TaskScheduler {

        final List<Runnable> tasks = new ArrayList<>();
        final List<Instant> startTimes = new ArrayList<>();
        private final Clock clock;

        RecordingScheduler(Clock clock) {
            this.clock = clock;
        }

        @Override
        public Clock getClock() {
            return clock;
        }

        /** Keeps {@code task}; the job ignores the future, so there is none. */
        @Override
        public ScheduledFuture<?> schedule(Runnable task, Instant startTime) {
            tasks.add(task);
            startTimes.add(startTime);
            return null;
        }

        /** Runs the one task scheduled, on this thread. */
        void runTheTask() {
            assertThat(tasks).hasSize(1);
            tasks.getFirst().run();
        }

        /** Starts the one task scheduled on a new virtual thread, as the managed scheduler would. */
        Thread startTheTask() {
            assertThat(tasks).hasSize(1);
            return Thread.ofVirtual().start(tasks.getFirst());
        }

        @Override
        public ScheduledFuture<?> schedule(Runnable task, Trigger trigger) {
            throw new UnsupportedOperationException("the archiver job schedules once, at an instant");
        }

        @Override
        public ScheduledFuture<?> scheduleAtFixedRate(Runnable task, Instant startTime, Duration period) {
            throw new UnsupportedOperationException("the archiver job schedules once, at an instant");
        }

        @Override
        public ScheduledFuture<?> scheduleAtFixedRate(Runnable task, Duration period) {
            throw new UnsupportedOperationException("the archiver job schedules once, at an instant");
        }

        @Override
        public ScheduledFuture<?> scheduleWithFixedDelay(Runnable task, Instant startTime, Duration delay) {
            throw new UnsupportedOperationException("the archiver job schedules once, at an instant");
        }

        @Override
        public ScheduledFuture<?> scheduleWithFixedDelay(Runnable task, Duration delay) {
            throw new UnsupportedOperationException("the archiver job schedules once, at an instant");
        }
    }
}
