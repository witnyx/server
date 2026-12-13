package com.witnyx.cloud.radar;

import com.witnyx.cloud.alert.AlertDispatcher;
import com.witnyx.cloud.alert.DispatchResult;
import com.witnyx.cloud.tenant.TenantDirectory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * Runs the radar on {@code witnyx.radar.cron} in UTC (hourly at :55 by default, after the ledger build at :40)
 * when {@code witnyx.radar.enabled} is true (spec section 5; plan C3, rulings 3 and 16). For each tenant of
 * {@link TenantDirectory#tenantIds()}, in that order:
 * <ol>
 *   <li>{@link Remediation#processTenant}: the production deploys recorded since the last run close the findings
 *       they fixed or removed, or that no longer apply to the version they run;</li>
 *   <li>{@link Radar#matchTenant}: each service's latest production deploy is matched against the ledger, and
 *       findings open;</li>
 *   <li>{@link AlertDispatcher#dispatchTenant}: the alert emails, none while alerts are off.</li>
 * </ol>
 * Each step opens its own tenant scopes; the job holds no transaction, so the emails go out with none open. The
 * three steps run independently (ruling 3): a step that throws is logged as one error with the step, the tenant's ID
 * and the exception's class name, never its message, and the tenant's next step still runs, then the next tenant.
 * Silence is worse than an alert about a finding that a failed remediation would have closed. One information line
 * per run sums the counts.
 *
 * <p>Runs never overlap. The lock is per JVM, like the ledger's: the service runs as one instance (ruling 16). A run
 * that finds another in progress is skipped with a warning, or with one error when the run in progress started more
 * than {@code stale-after} ago, since it is probably stuck (spec section 7: nothing stops silently). A run whose
 * thread is interrupted stops before its next tenant, instead of failing each one that is left.
 */
@Component
public class RadarJob {

    private static final Logger LOG = LoggerFactory.getLogger(RadarJob.class);

    private final RadarProperties properties;
    private final TenantDirectory directory;
    private final Remediation remediation;
    private final Radar radar;
    private final AlertDispatcher alerts;
    private final Clock clock;
    private final ReentrantLock running = new ReentrantLock();

    /** When the run in progress started; null between runs. Written only while holding {@link #running}. */
    private volatile Instant runStartedAt;

    public RadarJob(RadarProperties properties, TenantDirectory directory, Remediation remediation, Radar radar,
                    AlertDispatcher alerts, Clock clock) {
        this.properties = Objects.requireNonNull(properties, "properties");
        this.directory = Objects.requireNonNull(directory, "directory");
        this.remediation = Objects.requireNonNull(remediation, "remediation");
        this.radar = Objects.requireNonNull(radar, "radar");
        this.alerts = Objects.requireNonNull(alerts, "alerts");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Scheduled(cron = "${witnyx.radar.cron}", zone = "UTC")
    public void run() {
        if (!properties.enabled()) {
            return;
        }
        if (!running.tryLock()) {
            logSkipped();
            return;
        }
        try {
            runStartedAt = clock.instant();
            runAll();
        } finally {
            runStartedAt = null;
            running.unlock();
        }
    }

    private void runAll() {
        List<UUID> tenants;
        try {
            tenants = directory.tenantIds();
        } catch (RuntimeException e) {
            LOG.error("radar: the tenant list could not be read ({}); the run is skipped", e.getClass().getName());
            return;
        }
        Totals totals = new Totals();
        for (UUID tenant : tenants) {
            if (Thread.currentThread().isInterrupted()) {
                LOG.warn("radar: interrupted; the run stops after {} of {} tenants", totals.tenants, tenants.size());
                break;
            }
            totals.add(runTenant(tenant));
        }
        LOG.info("radar: {} tenants ({} steps failed); remediation: {} deploys, {} fixed, {} removed, "
                        + "{} not applicable; matching: {} deploys, {} components, {} skipped, {} opened, "
                        + "{} not affected, {} newly exploited; alerts: {} emails, {} accepted, {} refused, "
                        + "{} failed, {} findings waiting",
                totals.tenants, totals.failedSteps, totals.remediatedDeploys, totals.fixed, totals.removed,
                totals.notApplicable, totals.matchedDeploys, totals.components, totals.skipped, totals.opened,
                totals.notAffected, totals.newlyExploited, totals.emails, totals.accepted, totals.refused,
                totals.emailsFailed, totals.waiting);
    }

    /**
     * The three steps for one tenant, as a run does them, without the lock or the enabled check; tests call it for a
     * tenant of their own. Each step runs whether or not the one before it failed.
     */
    TenantRun runTenant(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        RemediationResult remediated = step("remediation", tenant, () -> remediation.processTenant(tenant));
        RadarResult matched = step("matching", tenant, () -> radar.matchTenant(tenant));
        DispatchResult sent = step("alerts", tenant, () -> alerts.dispatchTenant(tenant));
        return new TenantRun(remediated, matched, sent);
    }

    /** Runs one step; null when it throws, after one error line with the step, the tenant and the class name. */
    private static <T> T step(String name, UUID tenant, Supplier<T> work) {
        try {
            return work.get();
        } catch (RuntimeException e) {
            LOG.error("radar: the {} step for tenant {} failed ({})", name, tenant, e.getClass().getName());
            return null;
        }
    }

    /** What one tenant's steps did; a step that failed has null. */
    record TenantRun(RemediationResult remediation, RadarResult matching, DispatchResult alerts) {

        /** How many of the three steps failed. */
        int failedSteps() {
            return (remediation == null ? 1 : 0) + (matching == null ? 1 : 0) + (alerts == null ? 1 : 0);
        }
    }

    /** The run's counts, summed over its tenants for the summary line. */
    private static final class Totals {

        int tenants;
        int failedSteps;
        int remediatedDeploys;
        int fixed;
        int removed;
        int notApplicable;
        int matchedDeploys;
        int components;
        int skipped;
        int opened;
        int notAffected;
        int newlyExploited;
        int emails;
        int accepted;
        int refused;
        int emailsFailed;
        int waiting;

        void add(TenantRun run) {
            tenants++;
            failedSteps += run.failedSteps();
            if (run.remediation() != null) {
                remediatedDeploys += run.remediation().deploys();
                fixed += run.remediation().fixed();
                removed += run.remediation().removed();
                notApplicable += run.remediation().notApplicable();
            }
            if (run.matching() != null) {
                matchedDeploys += run.matching().deploys();
                components += run.matching().components();
                skipped += run.matching().skipped();
                opened += run.matching().opened();
                notAffected += run.matching().notAffected();
                newlyExploited += run.matching().newlyExploited();
            }
            if (run.alerts() != null) {
                emails += run.alerts().messages();
                accepted += run.alerts().accepted();
                refused += run.alerts().refused();
                emailsFailed += run.alerts().failed();
                waiting += run.alerts().waiting();
            }
        }
    }

    /** A warning, or one error when the run in progress started more than {@code stale-after} ago. */
    private void logSkipped() {
        Instant startedAt = runStartedAt;
        Duration age = startedAt == null ? Duration.ZERO : Duration.between(startedAt, clock.instant());
        if (age.compareTo(properties.staleAfter()) > 0) {
            LOG.error("radar: the run in progress started {} minutes ago and has not finished; the run is skipped",
                    age.toMinutes());
        } else {
            LOG.warn("radar: a run is still in progress; the run is skipped");
        }
    }
}
