package com.witnyx.cloud.archiver;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.TaskScheduler;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Runs the archiver on the {@code witnyx.archiver.cron} schedule in UTC (by default 01:15, 07:15, 13:15 and
 * 19:15) and, when {@code run-on-start} is set, once at startup (ruling 12). {@code enabled: false} turns off both.
 * <ul>
 *   <li>The startup run is scheduled once, to start at once, on Spring's managed {@link TaskScheduler}, the one that
 *       runs the cron firings (plan C5B1, ruling 14). Spring Boot marks the application ready to accept traffic only
 *       after the {@link ApplicationReadyEvent} listeners return, so a run on the event's thread would hold
 *       {@code /actuator/health} at {@code OUT_OF_SERVICE} for as long as the sources take. On the managed scheduler,
 *       the shutdown's wait for running jobs ({@code spring.task.scheduling.shutdown}) covers it too.</li>
 *   <li>Runs never overlap. With virtual threads on, Spring Boot's scheduler hands each cron firing to a new
 *       thread without waiting for the previous one, and the startup run can still be going at the first firing.
 *       A run that finds another one in progress is skipped and logged as a warning; if the run in progress started
 *       more than {@code stale-after} ago (by the injected clock), as one error line with its age in minutes, since
 *       it is probably stuck (spec section 7: nothing stops silently).</li>
 *   <li>A run that throws is logged by exception class only; the next firing runs as usual.</li>
 * </ul>
 */
@Component
public class ArchiverJob {

    private static final Logger LOG = LoggerFactory.getLogger(ArchiverJob.class);

    private final ArchiverProperties properties;
    private final Archiver archiver;
    private final Clock clock;
    private final TaskScheduler scheduler;
    private final ReentrantLock running = new ReentrantLock();

    /** When the run in progress started; null between runs. Written only while holding {@link #running}. */
    private volatile Instant runStartedAt;

    /** {@code scheduler} is Spring's managed scheduler, the one the startup run goes to. */
    public ArchiverJob(ArchiverProperties properties, Archiver archiver, Clock clock, TaskScheduler scheduler) {
        this.properties = Objects.requireNonNull(properties, "properties");
        this.archiver = Objects.requireNonNull(archiver, "archiver");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.scheduler = Objects.requireNonNull(scheduler, "scheduler");
    }

    @Scheduled(cron = "${witnyx.archiver.cron}", zone = "UTC")
    public void scheduledRun() {
        if (properties.enabled()) {
            run("scheduled");
        }
    }

    /**
     * Schedules the startup run once, to start now as the scheduler counts time, and returns at once. The start time
     * comes from the scheduler's own clock, against which it measures the delay, never from the injected clock, which
     * a test may have moved (amendment A27).
     */
    @EventListener(ApplicationReadyEvent.class)
    public void onApplicationReady() {
        if (properties.enabled() && properties.runOnStart()) {
            scheduler.schedule(() -> run("startup"), scheduler.getClock().instant());
        }
    }

    private void run(String trigger) {
        if (!running.tryLock()) {
            logSkipped(trigger);
            return;
        }
        try {
            runStartedAt = clock.instant();
            int entries = archiver.runAll().size();
            LOG.info("archiver: the {} run finished with {} entries", trigger, entries);
        } catch (RuntimeException e) {
            LOG.error("archiver: the {} run failed ({})", trigger, e.getClass().getName());
        } finally {
            runStartedAt = null;
            running.unlock();
        }
    }

    /** A warning, or one error when the run in progress started more than {@code stale-after} ago. */
    private void logSkipped(String trigger) {
        Instant startedAt = runStartedAt;
        Duration age = startedAt == null ? Duration.ZERO : Duration.between(startedAt, clock.instant());
        if (age.compareTo(properties.staleAfter()) > 0) {
            LOG.error("archiver: the run in progress started {} minutes ago and has not finished; "
                    + "the {} run is skipped", age.toMinutes(), trigger);
        } else {
            LOG.warn("archiver: a run is still in progress; the {} run is skipped", trigger);
        }
    }
}
