package com.witnyx.cloud.summary;

import com.witnyx.cloud.alert.AlertMailer;
import com.witnyx.cloud.alert.AlertProperties;
import com.witnyx.cloud.alert.Delivery;
import com.witnyx.cloud.dossier.HistoryTooLargeException;
import com.witnyx.cloud.dossier.SourceCoverage;
import com.witnyx.cloud.dossier.SourceCoverageReader;
import com.witnyx.cloud.tenant.Identity;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.web.LegalPages;
import com.witnyx.cloud.web.WebProperties;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.net.URI;
import java.nio.channels.ClosedByInterruptException;
import java.time.Clock;
import java.time.LocalDate;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Sends the monthly summary by email (plan C5B2, rulings 3, 8, 9 and 16, amendments A2, A8, A9, A11, A12, A13 and
 * A16, and the controller's rulings R25, R26, R28 and R29). It runs on {@code witnyx.summary.cron} in UTC
 * (daily at 06:05 by default) and sends only while both {@code witnyx.summary.enabled} and
 * {@code witnyx.alerts.enabled} are true: the alerts' switch is the one that checks the mail settings and gives
 * the sender address. A run sends only on days 1 to {@code send-days} of a month (UTC), and then the previous month's
 * summary, from its first day at 00:00 UTC to the next month's. A month the service missed on all those days is not
 * sent late, and a tenant created at or after the month's end gets no summary of it: its first summary is of the
 * month it was created in, even a part of one (its creation time is read from its own row in {@code tenants}).
 *
 * <p>A run reads the tenant list first. For each tenant it reads the recipients, the tenant's own row and the
 * month's delivery rows, and only when someone is still to get the summary does it read the tenant's history and
 * build the summary. Still to get it means: no accepted or refused email for that month, and no attempt on this UTC
 * day, so a recipient is tried at most once a day whatever the cron. The sources' coverage is read once per run, only
 * when the first such tenant needs it, and a summary never goes out without it. If the tenant list or the coverage
 * cannot be read, the run writes one error line naming the exception's class and sends nothing that day; the next
 * run within the send days tries again. A tenant whose run stops on an exception writes one error line with its ID
 * and the class, never a message, and the next tenant still runs. The emails it sent before the exception are
 * counted, and those with a row are not sent again; its other recipients are tried at a later run. A tenant whose
 * chain is longer than {@code witnyx.limits.max-history-entries} is not a failure: it is skipped with one warning that
 * names its ID, its entry count and the setting, it is not counted as stopped, and the next tenant still runs.
 *
 * <p>Each email goes out with no transaction open, since an SMTP exchange can take a while: the person's address is
 * read at that moment ({@link IdentityDirectory#resolve}, so a person erased since gets nothing), the email is sent
 * through {@link AlertMailer} and counted at once, and the attempt is recorded in a scope of its own
 * ({@link SummaryDeliveries}). A failed email logs as an alert's does, by its ID only. An email the server accepted
 * whose row could not be written, because the service stopped or the database failed in between, goes out again at
 * the next run, as with alerts. A run on a send day that reaches its end writes one information line of fixed text
 * and counts: never a tenant's name, a person or an address. A run on another day reads nothing and writes nothing.
 *
 * <p>The summary links to the web app only when the web is on and its settings pass {@link WebProperties#check()},
 * and to the privacy notice ({@link LegalPages#PRIVACY} on the web app) only when, in addition, the website address
 * is set. A refused setting already has its own line at start, so it is not logged again here.
 *
 * <p>Runs never overlap. The lock is per JVM, like the radar's: the service runs as one instance. A run whose thread
 * is interrupted (at shutdown, the scheduler interrupts a run still going) stops before its next recipient or
 * tenant, and writes the warning line once, even when the tenant it stopped in is the last one. An exception that
 * the interrupt causes, on the virtual thread where a run goes (a database or mail connection closed by it), ends the
 * run the same way, with the warning line, never a tenant's error line.
 */
@Component
public class SummaryJob {

    private static final Logger LOG = LoggerFactory.getLogger(SummaryJob.class);
    /** How many causes {@link #interrupted} looks at. */
    private static final int MAX_CHAIN = 10;

    private final SummaryProperties properties;
    private final AlertProperties alerts;
    private final TenantDirectory directory;
    private final SummaryRecipients recipients;
    private final SummaryDeliveries deliveries;
    private final IdentityDirectory identities;
    private final MonthlySummaries summaries;
    private final SourceCoverageReader coverage;
    private final AlertMailer mailer;
    private final Clock clock;
    private final @Nullable URI webApp;
    private final @Nullable URI privacyNotice;
    private final ReentrantLock running = new ReentrantLock();

    public SummaryJob(SummaryProperties properties, AlertProperties alerts, WebProperties web,
                      TenantDirectory directory, SummaryRecipients recipients, SummaryDeliveries deliveries,
                      IdentityDirectory identities, MonthlySummaries summaries, SourceCoverageReader coverage,
                      AlertMailer mailer, Clock clock) {
        this.properties = Objects.requireNonNull(properties, "properties");
        this.alerts = Objects.requireNonNull(alerts, "alerts");
        this.directory = Objects.requireNonNull(directory, "directory");
        this.recipients = Objects.requireNonNull(recipients, "recipients");
        this.deliveries = Objects.requireNonNull(deliveries, "deliveries");
        this.identities = Objects.requireNonNull(identities, "identities");
        this.summaries = Objects.requireNonNull(summaries, "summaries");
        this.coverage = Objects.requireNonNull(coverage, "coverage");
        this.mailer = Objects.requireNonNull(mailer, "mailer");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.webApp = webApp(web);
        this.privacyNotice = privacyNotice(web);
    }

    /**
     * Sends last month's summaries on a send day; nothing while the summary or alerts are off.
     *
     * @throws IllegalStateException when called inside a transaction: summaries are sent outside any
     */
    @Scheduled(cron = "${witnyx.summary.cron}", zone = "UTC")
    public void run() {
        if (!properties.enabled() || !alerts.enabled()) {
            return;
        }
        requireNoTransaction();
        if (!running.tryLock()) {
            LOG.warn("summary: a run is still in progress; the run is skipped");
            return;
        }
        try {
            runAll();
        } finally {
            running.unlock();
        }
    }

    private void runAll() {
        LocalDate today = LocalDate.ofInstant(clock.instant(), ZoneOffset.UTC);
        if (today.getDayOfMonth() > properties.sendDays()) {
            return;
        }
        YearMonth month = YearMonth.from(today).minusMonths(1);
        List<UUID> tenants;
        try {
            tenants = directory.tenantIds();
        } catch (RuntimeException e) {
            LOG.error("summary: the tenant list could not be read ({}); nothing is sent today",
                    e.getClass().getName());
            return;
        }
        List<SourceCoverage> sources = null;
        int reached = 0;
        int stopped = 0;
        boolean cutShort = false;
        Counts emails = new Counts();
        for (UUID tenant : tenants) {
            if (Thread.currentThread().isInterrupted()) {
                cutShort = true;
                break;
            }
            reached++;
            try {
                List<String> pending = pending(tenant, month, today);
                if (pending.isEmpty()) {
                    continue;
                }
                if (sources == null) {
                    sources = coverage(month);
                    if (sources == null) {
                        return;
                    }
                }
                send(tenant, month, pending, sources, emails);
            } catch (HistoryTooLargeException e) {
                // not a failure: the tenant's chain is longer than one read takes, so it gets no summary (scan F1)
                LOG.warn("summary: tenant {} skipped: its history has {} entries, more than {} ({})", tenant,
                        e.entries(), HistoryTooLargeException.SETTING, e.limit());
            } catch (RuntimeException e) {
                if (interrupted(e)) {
                    cutShort = true;
                    break;
                }
                stopped++;
                LOG.error("summary: the run for tenant {} stopped ({}); the emails it sent before are counted, and "
                        + "its other recipients are tried at a later run", tenant, e.getClass().getName());
            }
        }
        // The flag also stops the last tenant's sends between two recipients (send returns), with no exception.
        if (cutShort || Thread.currentThread().isInterrupted()) {
            LOG.warn("summary: interrupted; the run stops after {} of {} tenants", reached, tenants.size());
        }
        LOG.info("summary: {} tenants ({} stopped) for {}: {} emails ({} accepted, {} refused, {} failed)",
                reached, stopped, month, emails.emails(), emails.accepted, emails.refused, emails.failed);
    }

    /**
     * The sources' coverage of {@code month}; null after one error line when it cannot be read. An exception that an
     * interrupt caused goes on to the caller, which ends the run with the interrupted line.
     */
    private @Nullable List<SourceCoverage> coverage(YearMonth month) {
        try {
            return coverage.coverage(MonthlySummaries.start(month), MonthlySummaries.end(month));
        } catch (RuntimeException e) {
            if (interrupted(e)) {
                throw e;
            }
            LOG.error("summary: the sources' coverage could not be read ({}); nothing is sent today",
                    e.getClass().getName());
            return null;
        }
    }

    /**
     * Sends the tenant's summary of {@code month} to each recipient still to get it today, as a run does, without the
     * switches, the send days or the lock; tests call it for a tenant of their own. It reads the tenant's history
     * only when someone is still to get the summary.
     *
     * @param coverage the sources' coverage of {@code month}, as the run read it
     * @throws IllegalStateException    when called inside a transaction, or when the chain or the ledger does not
     *                                  read as written
     * @throws IllegalArgumentException for an unknown tenant
     */
    SummaryResult runTenant(UUID tenant, YearMonth month, List<SourceCoverage> coverage) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(month, "month");
        Objects.requireNonNull(coverage, "coverage");
        requireNoTransaction();
        Counts counts = new Counts();
        send(tenant, month, pending(tenant, month, LocalDate.ofInstant(clock.instant(), ZoneOffset.UTC)), coverage,
                counts);
        return new SummaryResult(counts.accepted, counts.refused, counts.failed);
    }

    /**
     * Builds the tenant's summary and sends it to each of {@code pending}, outside any transaction: each email is
     * counted in {@code counts} as soon as the server has answered, then recorded in a scope of its own. Nothing, and
     * no history read, when {@code pending} is empty. Stops before the next recipient when the thread is interrupted.
     */
    private void send(UUID tenant, YearMonth month, List<String> pending, List<SourceCoverage> coverage,
                      Counts counts) {
        if (pending.isEmpty()) {
            return;
        }
        MonthlySummary summary = summaries.build(tenant, month, MonthlySummaries.end(month), coverage);
        String subject = SummaryText.subject(month);
        String body = SummaryText.body(summary, webApp, privacyNotice);
        for (String actor : pending) {
            if (Thread.currentThread().isInterrupted()) {
                return;
            }
            Optional<Identity> person = identities.resolve(tenant, actor);
            if (person.isEmpty()) {
                continue;
            }
            UUID id = UUID.randomUUID();
            Delivery delivery = mailer.send(alerts.from(), person.get().email(), subject, body, id);
            counts.add(delivery);
            deliveries.record(tenant, month, actor, id, delivery);
        }
    }

    /**
     * The tenant's recipients still to get its summary of {@code month}, sorted: none for a tenant created at or
     * after the month's end; otherwise those with no accepted or refused email for the month and no attempt on
     * {@code today}.
     */
    private List<String> pending(UUID tenant, YearMonth month, LocalDate today) {
        List<String> people = recipients.list(tenant);
        if (people.isEmpty()) {
            return List.of();
        }
        TenantInfo info = directory.tenant(tenant).orElseThrow(() -> new IllegalArgumentException("unknown tenant"));
        if (!info.createdAt().isBefore(MonthlySummaries.end(month))) {
            return List.of();
        }
        Map<String, SummaryDeliveries.Attempts> attempts = deliveries.attempts(tenant, month);
        return people.stream()
                .filter(actor -> {
                    SummaryDeliveries.Attempts tried = attempts.getOrDefault(actor, SummaryDeliveries.Attempts.NONE);
                    return !tried.settled() && !tried.triedOn(today);
                })
                .toList();
    }

    /**
     * True when the thread is interrupted, or when an {@link InterruptedException} or a
     * {@link ClosedByInterruptException} is among the first causes of {@code e}: an exception that an interrupt
     * caused, not a failure of the tenant.
     */
    static boolean interrupted(Throwable e) {
        if (Thread.currentThread().isInterrupted()) {
            return true;
        }
        Set<Throwable> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        for (Throwable cause = e; cause != null && seen.size() < MAX_CHAIN && seen.add(cause);
             cause = cause.getCause()) {
            if (cause instanceof InterruptedException || cause instanceof ClosedByInterruptException) {
                return true;
            }
        }
        return false;
    }

    private static void requireNoTransaction() {
        if (TransactionSynchronizationManager.isActualTransactionActive()) {
            throw new IllegalStateException("summaries are sent outside any transaction");
        }
    }

    /**
     * The web app's address, {@code <base-url>/}, or null when the web is off or its settings fail
     * {@link WebProperties#check()} (amendment A12). The failure is not logged here: the web's own start check logs it.
     */
    static @Nullable URI webApp(WebProperties web) {
        String origin = origin(web);
        return origin == null ? null : URI.create(origin + "/");
    }

    /**
     * The privacy notice's address on the web app, {@code <base-url>/legal/privacy}, which redirects to the website,
     * or null when there is no web app link or no website address.
     */
    static @Nullable URI privacyNotice(WebProperties web) {
        String origin = origin(web);
        return origin == null || web.websiteUrl() == null ? null : URI.create(origin + LegalPages.PRIVACY);
    }

    /** The web app's scheme and authority, or null when the web is off or its settings are refused. */
    private static @Nullable String origin(WebProperties web) {
        if (!web.enabled()) {
            return null;
        }
        try {
            web.check();
        } catch (IllegalStateException refused) {
            return null;
        }
        return web.baseUrl().getScheme().toLowerCase(Locale.ROOT) + "://" + web.baseUrl().getRawAuthority();
    }

    /**
     * What one tenant's run sent: how many emails the mail server accepted, refused (the address not existing) and
     * failed.
     */
    record SummaryResult(int accepted, int refused, int failed) {

        static final SummaryResult NONE = new SummaryResult(0, 0, 0);

        /** How many emails were tried. */
        int emails() {
            return accepted + refused + failed;
        }
    }

    /** The emails tried so far, counted as the server answers each one. */
    private static final class Counts {

        int accepted;
        int refused;
        int failed;

        void add(Delivery delivery) {
            switch (delivery) {
                case ACCEPTED -> accepted++;
                case REFUSED -> refused++;
                case FAILED -> failed++;
            }
        }

        int emails() {
            return accepted + refused + failed;
        }
    }
}
