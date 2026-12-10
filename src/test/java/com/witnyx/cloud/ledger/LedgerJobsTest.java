package com.witnyx.cloud.ledger;

import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.scheduling.annotation.Scheduled;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * When the ledger jobs run: the hourly build, the daily snapshots in order, and never two runs at once (ruling 33).
 * The snapshot run waits for a build in progress; these tests give it a short wait instead of 30 minutes.
 */
class LedgerJobsTest {

    private static final Duration STALE_AFTER = Duration.ofHours(23);
    private static final String SECRET = "SECRET-FEED-TEXT";
    private static final Duration SHORT_WAIT = Duration.ofMillis(200);

    private final LedgerBuilder builder = mock(LedgerBuilder.class);
    private final MutableClock clock = new MutableClock(Instant.parse("2026-11-16T02:50:00Z"));
    private final List<String> calls = new CopyOnWriteArrayList<>();
    /** How long the snapshot run of {@link #jobs} waits for the lock. */
    private Duration snapshotWait = SHORT_WAIT;

    @Test
    void theBuildScheduleComesFromConfigurationAndRunsInUtc() throws NoSuchMethodException {
        Scheduled scheduled = LedgerJobs.class.getMethod("build").getAnnotation(Scheduled.class);

        assertThat(scheduled).isNotNull();
        assertThat(scheduled.cron()).isEqualTo("${witnyx.ledger.build-cron}");
        assertThat(scheduled.zone()).isEqualTo("UTC");
    }

    @Test
    void theSnapshotScheduleComesFromConfigurationAndRunsInUtc() throws NoSuchMethodException {
        Scheduled scheduled = LedgerJobs.class.getMethod("snapshot").getAnnotation(Scheduled.class);

        assertThat(scheduled).isNotNull();
        assertThat(scheduled.cron()).isEqualTo("${witnyx.ledger.snapshot-cron}");
        assertThat(scheduled.zone()).isEqualTo("UTC");
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aBuildRunsTheBuilderOnce(CapturedOutput output) {
        when(builder.buildPending()).thenReturn(7);

        jobs(true, snapshotter("osv", 10)).build();

        verify(builder, times(1)).buildPending();
        assertThat(calls).isEmpty();
        assertThat(output.getAll()).contains("ledger: the build run added 7 observations");
    }

    @Test
    void aSnapshotRunsEverySnapshotterInOrderThenOneBuild() {
        recordBuilds();
        LedgerJobs jobs = jobs(true, snapshotter("kev-history", 50), snapshotter("osv", 10),
                snapshotter("nvd", 30), snapshotter("ghsa-history", 40), snapshotter("euvd", 20));

        jobs.snapshot();

        assertThat(calls).containsExactly("osv", "euvd", "nvd", "ghsa-history", "kev-history", "build");
    }

    @Test
    void snapshottersOfTheSameOrderRunByName() {
        recordBuilds();
        LedgerJobs jobs = jobs(true, snapshotter("b", 10), snapshotter("c", 5), snapshotter("a", 10));

        jobs.snapshot();

        assertThat(calls).containsExactly("c", "a", "b", "build");
    }

    @Test
    void aSnapshotRunWithoutSnapshottersStillBuilds() {
        recordBuilds();

        jobs(true).snapshot();

        assertThat(calls).containsExactly("build");
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aFailingSnapshotterIsLoggedByClassNameAndTheOthersAndTheBuildStillRun(CapturedOutput output) {
        recordBuilds();
        LedgerJobs jobs = jobs(true,
                snapshotter("osv", 10, () -> {
                    throw new IllegalStateException(SECRET);
                }),
                snapshotter("euvd", 20));

        jobs.snapshot();

        assertThat(calls).containsExactly("euvd", "build");
        assertThat(lineContaining(output,
                "ledger: snapshotter osv failed (java.lang.IllegalStateException); continuing with the next one"))
                .containsPattern("\\bERROR\\b");
        assertThat(output.getAll()).doesNotContain(SECRET);
    }

    /** An interrupt (the application is stopping) ends the run: no further snapshotter, no build. */
    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void anInterruptedSnapshotterStopsTheRun(CapturedOutput output) {
        recordBuilds();
        LedgerJobs jobs = jobs(true,
                snapshotter("osv", 10, () -> {
                    throw new CancellationException("ledger batch interrupted");
                }),
                snapshotter("euvd", 20));

        jobs.snapshot();

        assertThat(calls).isEmpty();
        verify(builder, never()).buildPending();
        assertThat(lineContaining(output, "ledger: interrupted during snapshotter osv; the snapshot run stops"))
                .containsPattern("\\bWARN\\b");
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aFailedBuildIsLoggedByClassNameAndTheNextRunStillHappens(CapturedOutput output) {
        when(builder.buildPending()).thenThrow(new IllegalStateException(SECRET));
        LedgerJobs jobs = jobs(true);

        jobs.build();
        jobs.snapshot();
        jobs.build();

        verify(builder, times(3)).buildPending();
        assertThat(output.getAll().lines()
                .filter(line -> line.contains("ledger: the build failed (java.lang.IllegalStateException)")))
                .hasSize(3)
                .allMatch(line -> line.matches(".*\\bERROR\\b.*"));
        assertThat(output.getAll()).doesNotContain(SECRET);
    }

    @Test
    void nothingRunsWhenTheLedgerIsDisabled() {
        LedgerJobs jobs = new LedgerJobs(properties(false), builder, List.of(snapshotter("osv", 10)), clock);

        jobs.build();
        jobs.snapshot();

        verifyNoInteractions(builder);
        assertThat(calls).isEmpty();
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aBuildDuringASnapshotRunIsSkippedWithAWarningWhileTheRunIsYoungerThanStaleAfter(CapturedOutput output)
            throws InterruptedException {
        try (Blocked blocked = Blocked.inSnapshot(this)) {
            clock.advance(STALE_AFTER);
            blocked.jobs.build();
            verify(builder, never()).buildPending();
        }

        verify(builder, times(1)).buildPending();
        assertThat(lineContaining(output, "ledger: a run is still in progress; the build run is skipped"))
                .containsPattern("\\bWARN\\b");
        assertThat(output.getAll().lines().filter(line -> line.contains("ledger:")))
                .noneMatch(line -> line.matches(".*\\bERROR\\b.*"));
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aSnapshotDuringABuildOlderThanStaleAfterIsSkippedWithOneError(CapturedOutput output)
            throws InterruptedException {
        try (Blocked blocked = Blocked.inBuild(this)) {
            clock.advance(STALE_AFTER.plusMinutes(1));
            blocked.jobs.snapshot();
        }

        assertThat(calls).isEmpty();
        assertThat(lineContaining(output, "ledger: the run in progress started 1381 minutes ago and has not "
                + "finished; the snapshot run is skipped")).containsPattern("\\bERROR\\b");
        assertThat(output.getAll()).doesNotContain("ledger: a run is still in progress");
        assertThat(output.getAll().lines().filter(line -> line.contains("has not finished"))).hasSize(1);
    }

    @Test
    void theSnapshotRunWaitsUpToThirtyMinutesForTheLock() {
        assertThat(LedgerJobs.SNAPSHOT_LOCK_WAIT).isEqualTo(Duration.ofMinutes(30));
    }

    /** The default crons put the daily snapshot at 02:50, ten minutes after a build; a build may still be going. */
    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aSnapshotStartedDuringABuildWaitsForItAndThenRuns(CapturedOutput output) throws InterruptedException {
        snapshotWait = Duration.ofSeconds(10);
        Thread snapshot;
        try (Blocked blocked = Blocked.inBuild(this)) {
            snapshot = Thread.ofVirtual().start(blocked.jobs::snapshot);
            awaitParked(snapshot);
            assertThat(calls).isEmpty();
        }

        assertThat(snapshot.join(Duration.ofSeconds(10))).isTrue();
        assertThat(calls).containsExactly("osv");
        verify(builder, times(2)).buildPending();
        assertThat(output.getAll()).doesNotContain("is skipped");
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aSnapshotThatCannotGetTheLockWithinItsWaitIsSkippedWithAWarning(CapturedOutput output)
            throws InterruptedException {
        try (Blocked blocked = Blocked.inBuild(this)) {
            blocked.jobs.snapshot();
            assertThat(calls).isEmpty();
        }

        assertThat(calls).isEmpty();
        verify(builder, times(1)).buildPending();
        assertThat(lineContaining(output, "minutes for the run in progress to end; the snapshot run is skipped"))
                .contains("ledger: the snapshot run waited 0 minutes").containsPattern("\\bWARN\\b");
        assertThat(output.getAll().lines().filter(line -> line.contains("ledger:")))
                .noneMatch(line -> line.matches(".*\\bERROR\\b.*"));
    }

    /** An interrupt while waiting (the application is stopping) skips the run and keeps the interrupt flag. */
    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void anInterruptWhileWaitingForTheLockSkipsTheSnapshotRun(CapturedOutput output) throws InterruptedException {
        snapshotWait = Duration.ofSeconds(10);
        AtomicBoolean interruptedAfter = new AtomicBoolean();
        try (Blocked blocked = Blocked.inBuild(this)) {
            Thread snapshot = Thread.ofVirtual().start(() -> {
                blocked.jobs.snapshot();
                interruptedAfter.set(Thread.currentThread().isInterrupted());
            });
            awaitParked(snapshot);
            snapshot.interrupt();
            assertThat(snapshot.join(Duration.ofSeconds(10))).isTrue();
        }

        assertThat(interruptedAfter).isTrue();
        assertThat(calls).isEmpty();
        verify(builder, times(1)).buildPending();
        assertThat(lineContaining(output,
                "ledger: interrupted while waiting for the run in progress; the snapshot run is skipped"))
                .containsPattern("\\bWARN\\b");
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aBuildDuringABuildIsStillSkippedAtOnce(CapturedOutput output) throws InterruptedException {
        snapshotWait = Duration.ofSeconds(10);
        try (Blocked blocked = Blocked.inBuild(this)) {
            blocked.jobs.build();
            verify(builder, times(1)).buildPending();
        }

        assertThat(lineContaining(output, "ledger: a run is still in progress; the build run is skipped"))
                .containsPattern("\\bWARN\\b");
    }

    @Test
    void aRunAfterTheBlockingOneEndsRunsAsUsual() throws InterruptedException {
        LedgerJobs jobs;
        try (Blocked blocked = Blocked.inBuild(this)) {
            jobs = blocked.jobs;
            jobs.build();
        }
        verify(builder, times(1)).buildPending();

        jobs.build();

        verify(builder, times(2)).buildPending();
    }

    private void recordBuilds() {
        when(builder.buildPending()).thenAnswer(invocation -> {
            calls.add("build");
            return 0;
        });
    }

    private LedgerJobs jobs(boolean enabled, LedgerSnapshotter... snapshotters) {
        return new LedgerJobs(properties(enabled), builder, List.of(snapshotters), clock, snapshotWait);
    }

    private static LedgerProperties properties(boolean enabled) {
        return new LedgerProperties(enabled, "0 40 * * * *", "0 50 2 * * *", STALE_AFTER, List.of("production"));
    }

    /** Waits until {@code thread} is parked with a timeout, as it is while it waits for the lock. */
    private static void awaitParked(Thread thread) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (thread.getState() != Thread.State.TIMED_WAITING) {
            assertThat(System.nanoTime()).as("the thread waits for the lock").isLessThan(deadline);
            Thread.onSpinWait();
        }
    }

    private LedgerSnapshotter snapshotter(String name, int order) {
        return snapshotter(name, order, () -> calls.add(name));
    }

    private static LedgerSnapshotter snapshotter(String name, int order, Runnable work) {
        return new LedgerSnapshotter() {
            @Override
            public String name() {
                return name;
            }

            @Override
            public int order() {
                return order;
            }

            @Override
            public void snapshot() {
                work.run();
            }
        };
    }

    /** The last line of output that contains {@code text}. */
    private static String lineContaining(CapturedOutput output, String text) {
        return output.getAll().lines().filter(line -> line.contains(text)).reduce((first, second) -> second)
                .orElseThrow(() -> new AssertionError("no output line contains: " + text));
    }

    /** A run that has begun at the clock's time on its own thread and stays in progress until closed. */
    private static final class Blocked implements AutoCloseable {

        final LedgerJobs jobs;
        private final CountDownLatch release = new CountDownLatch(1);
        private final Thread thread;

        private Blocked(LedgerJobsTest test, boolean inSnapshot) throws InterruptedException {
            CountDownLatch inside = new CountDownLatch(1);
            Runnable block = () -> {
                inside.countDown();
                try {
                    release.await(10, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            };
            if (inSnapshot) {
                jobs = test.jobs(true, snapshotter("osv", 10, block));
                thread = Thread.ofVirtual().start(jobs::snapshot);
            } else {
                when(test.builder.buildPending()).thenAnswer(invocation -> {
                    block.run();
                    return 0;
                });
                jobs = test.jobs(true, test.snapshotter("osv", 10));
                thread = Thread.ofVirtual().start(jobs::build);
            }
            assertThat(inside.await(10, TimeUnit.SECONDS)).isTrue();
        }

        static Blocked inSnapshot(LedgerJobsTest test) throws InterruptedException {
            return new Blocked(test, true);
        }

        static Blocked inBuild(LedgerJobsTest test) throws InterruptedException {
            return new Blocked(test, false);
        }

        @Override
        public void close() throws InterruptedException {
            release.countDown();
            thread.join(10_000);
        }
    }
}
