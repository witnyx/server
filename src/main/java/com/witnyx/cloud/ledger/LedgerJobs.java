package com.witnyx.cloud.ledger;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Runs the ledger (ruling 33) when {@code witnyx.ledger.enabled} is true:
 * <ul>
 *   <li>{@link #build()} on {@code build-cron} (hourly at :40 UTC by default, after the archiver at :15 and the
 *       anchor at :20) derives observations from what was recorded since the last build;</li>
 *   <li>{@link #snapshot()} on {@code snapshot-cron} (daily at 02:50 UTC by default, ten minutes after a build) runs
 *       every {@link LedgerSnapshotter} by {@link LedgerSnapshotter#order()} (then name), each in its own try, then
 *       one build.</li>
 * </ul>
 * The two share one lock, so they never overlap. A build that finds a run in progress is skipped at once: the next
 * hour's build, or the snapshot run's own, takes what it left. A snapshot run waits up to
 * {@link #SNAPSHOT_LOCK_WAIT} for the run in progress, because a day's snapshot that is skipped can never be taken
 * later; it is skipped only when the wait runs out, or when it is interrupted while waiting. A skipped run is logged
 * as a warning, or as one error when the run in progress started more than {@code stale-after} ago (as the
 * archiver's job does). Exceptions are logged by class name only.
 */
@Component
public class LedgerJobs {

    /** How long the daily snapshot run waits for a run in progress before it is skipped. */
    static final Duration SNAPSHOT_LOCK_WAIT = Duration.ofMinutes(30);

    private static final Logger LOG = LoggerFactory.getLogger(LedgerJobs.class);

    private final LedgerProperties properties;
    private final LedgerBuilder builder;
    private final List<LedgerSnapshotter> snapshotters;
    private final Clock clock;
    private final Duration snapshotLockWait;
    private final ReentrantLock running = new ReentrantLock();

    /** When the run in progress started; null between runs. Written only while holding {@link #running}. */
    private volatile Instant runStartedAt;

    @Autowired
    public LedgerJobs(LedgerProperties properties, LedgerBuilder builder, List<LedgerSnapshotter> snapshotters,
                      Clock clock) {
        this(properties, builder, snapshotters, clock, SNAPSHOT_LOCK_WAIT);
    }

    /** For tests: {@code snapshotLockWait} replaces the snapshot run's 30 minutes. */
    LedgerJobs(LedgerProperties properties, LedgerBuilder builder, List<LedgerSnapshotter> snapshotters, Clock clock,
               Duration snapshotLockWait) {
        this.properties = Objects.requireNonNull(properties, "properties");
        this.builder = Objects.requireNonNull(builder, "builder");
        this.snapshotters = snapshotters.stream()
                .sorted(Comparator.comparingInt(LedgerSnapshotter::order).thenComparing(LedgerSnapshotter::name))
                .toList();
        this.clock = Objects.requireNonNull(clock, "clock");
        this.snapshotLockWait = Objects.requireNonNull(snapshotLockWait, "snapshotLockWait");
    }

    @Scheduled(cron = "${witnyx.ledger.build-cron}", zone = "UTC")
    public void build() {
        if (!properties.enabled()) {
            return;
        }
        if (!running.tryLock()) {
            logSkipped("build", Duration.ZERO);
            return;
        }
        runLocked(() -> buildPending("build"));
    }

    @Scheduled(cron = "${witnyx.ledger.snapshot-cron}", zone = "UTC")
    public void snapshot() {
        if (!properties.enabled()) {
            return;
        }
        boolean locked;
        try {
            locked = running.tryLock(snapshotLockWait.toNanos(), TimeUnit.NANOSECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            LOG.warn("ledger: interrupted while waiting for the run in progress; the snapshot run is skipped");
            return;
        }
        if (!locked) {
            logSkipped("snapshot", snapshotLockWait);
            return;
        }
        runLocked(this::snapshotAll);
    }

    /** Runs {@code work} while holding {@link #running}, which the caller has just taken, and releases it. */
    private void runLocked(Runnable work) {
        try {
            runStartedAt = clock.instant();
            work.run();
        } finally {
            runStartedAt = null;
            running.unlock();
        }
    }

    private void snapshotAll() {
        for (LedgerSnapshotter snapshotter : snapshotters) {
            try {
                snapshotter.snapshot();
            } catch (CancellationException e) {
                LOG.warn("ledger: interrupted during snapshotter {}; the snapshot run stops", snapshotter.name());
                return;
            } catch (RuntimeException e) {
                LOG.error("ledger: snapshotter {} failed ({}); continuing with the next one",
                        snapshotter.name(), e.getClass().getName());
            }
        }
        buildPending("snapshot");
    }

    private void buildPending(String job) {
        try {
            int added = builder.buildPending();
            LOG.info("ledger: the {} run added {} observations", job, added);
        } catch (RuntimeException e) {
            LOG.error("ledger: the build failed ({})", e.getClass().getName());
        }
    }

    /**
     * A warning, or one error when the run in progress started more than {@code stale-after} ago.
     *
     * @param waited how long the skipped run waited for the lock; zero when it did not wait
     */
    private void logSkipped(String job, Duration waited) {
        Instant startedAt = runStartedAt;
        Duration age = startedAt == null ? Duration.ZERO : Duration.between(startedAt, clock.instant());
        if (age.compareTo(properties.staleAfter()) > 0) {
            LOG.error("ledger: the run in progress started {} minutes ago and has not finished; "
                    + "the {} run is skipped", age.toMinutes(), job);
        } else if (waited.isZero()) {
            LOG.warn("ledger: a run is still in progress; the {} run is skipped", job);
        } else {
            LOG.warn("ledger: the {} run waited {} minutes for the run in progress to end; the {} run is skipped",
                    job, waited.toMinutes(), job);
        }
    }
}
