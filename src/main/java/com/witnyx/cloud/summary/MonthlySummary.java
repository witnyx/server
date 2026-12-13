package com.witnyx.cloud.summary;

import com.witnyx.cloud.dossier.SourceCoverage;
import org.jspecify.annotations.Nullable;

import java.time.Duration;
import java.time.Instant;
import java.time.YearMonth;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * What one tenant's monthly summary says (plan C5B2, rulings 5 and 6, amendments A1, A6 and A7), read from the
 * tenant's evidence chain and the sources' coverage by {@link MonthlySummaries}, never from the {@code deploys},
 * {@code findings} or {@code alert_deliveries} projections. The period is [{@code from}, {@code to}): {@code from} is
 * the month's first day at 00:00 UTC, and {@code to} the next month's, or an earlier time for the current month.
 * Names are customer text as recorded; {@link SummaryText} makes them safe for an email.
 *
 * @param tenant         the tenant's id
 * @param tenantName     the tenant's current name (customer text)
 * @param month          the calendar month, in UTC
 * @param from           the period's start, included
 * @param to             the period's end, excluded
 * @param madeAt         when the summary was made: the numbers are as the chain stood then
 * @param deploys        {@code deploy} events recorded in the period, per service and environment
 * @param releases       {@code release} events recorded in the period, per service and environment
 * @param findings       the findings opened, closed and marked, and those still open at the period's end
 * @param response       alert emails, acknowledgements and the median time to fix
 * @param uploadFailures {@code upload_gap_reported} entries recorded in the period, per service and environment
 * @param withoutDeploy  each production environment of each service with a {@code deploy} event recorded before
 *                       {@code to} that had no {@code deploy} event in the period
 * @param coverage       each source's coverage of the period, as {@code SourceCoverageReader} gave it
 */
public record MonthlySummary(
        UUID tenant,
        String tenantName,
        YearMonth month,
        Instant from,
        Instant to,
        Instant madeAt,
        List<PlaceCount> deploys,
        List<PlaceCount> releases,
        Findings findings,
        Response response,
        List<PlaceCount> uploadFailures,
        List<Place> withoutDeploy,
        List<SourceCoverage> coverage) {

    public MonthlySummary {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(tenantName, "tenantName");
        Objects.requireNonNull(month, "month");
        Objects.requireNonNull(from, "from");
        Objects.requireNonNull(to, "to");
        Objects.requireNonNull(madeAt, "madeAt");
        deploys = List.copyOf(deploys);
        releases = List.copyOf(releases);
        Objects.requireNonNull(findings, "findings");
        Objects.requireNonNull(response, "response");
        uploadFailures = List.copyOf(uploadFailures);
        withoutDeploy = List.copyOf(withoutDeploy);
        coverage = List.copyOf(coverage);
        if (to.isBefore(from)) {
            throw new IllegalArgumentException("to must not be before from");
        }
    }

    /**
     * One service in one environment.
     *
     * @param service     the service's id
     * @param serviceName the service's name, from its {@code deploy} entries (customer text)
     * @param environment the environment (customer text)
     */
    public record Place(UUID service, String serviceName, String environment) {

        public Place {
            Objects.requireNonNull(service, "service");
            Objects.requireNonNull(serviceName, "serviceName");
            Objects.requireNonNull(environment, "environment");
        }
    }

    /**
     * How many entries of one kind one service recorded in one environment.
     *
     * @param place where
     * @param count how many; at least one
     */
    public record PlaceCount(Place place, int count) {

        public PlaceCount {
            Objects.requireNonNull(place, "place");
            if (count < 1) {
                throw new IllegalArgumentException("a count is at least one");
            }
        }
    }

    /**
     * The findings (ruling 5). A finding is closed at its closing deploy's own entry time, as in a dossier.
     *
     * @param opened             {@code finding_opened} entries recorded in the period
     * @param fixed              findings closed as fixed in the period
     * @param removed            findings closed as removed in the period
     * @param notApplicable      findings closed as not applicable in the period: a later deploy still ran the
     *                           version the finding was opened on, which the ledger no longer read as affected
     *                           (issue #16)
     * @param notAffected        findings whose first {@code not_affected_recorded} entry was recorded in the period:
     *                           findings, not entries, and a decision recorded again for a later deploy does not
     *                           count again (review ruling R2)
     * @param open               findings opened before {@code to}, not closed before it, and with no not-affected
     *                           entry recorded before it
     * @param openKnownExploited of {@code open}, those whose {@code finding_opened} entry says exploited, or whose
     *                           ledger answer has an exploited sighting before {@code to} (amendment A1, as
     *                           ruled)
     */
    public record Findings(int opened, int fixed, int removed, int notApplicable, int notAffected, int open,
                           int openKnownExploited) {

        public Findings {
            if (opened < 0 || fixed < 0 || removed < 0 || notApplicable < 0 || notAffected < 0 || open < 0
                    || openKnownExploited < 0 || openKnownExploited > open) {
                throw new IllegalArgumentException("finding counts must not be negative or exceed the open ones");
            }
        }
    }

    /**
     * The response (rulings 5 and 6).
     *
     * @param alertsAccepted   {@code alert_sent} entries recorded in the period whose email the mail server accepted
     * @param acknowledgements findings whose acknowledgement (their first {@code alert_acknowledged} entry) was
     *                         recorded in the period
     * @param medianTimeToFix  the median time to fix of the findings closed in the period, leaving out those marked
     *                         not affected before their close (review ruling R10) and those closed as not
     *                         applicable, which were never fixed, or null when none is left
     * @param closed           how many findings closed in the period the median is taken over
     * @param fromAlert        of those, how many were measured from the first accepted alert
     * @param fromOpening      of those, how many were measured from the opening, since no alert was accepted
     */
    public record Response(int alertsAccepted, int acknowledgements, @Nullable Duration medianTimeToFix, int closed,
                           int fromAlert, int fromOpening) {

        public Response {
            if (alertsAccepted < 0 || acknowledgements < 0 || fromAlert < 0 || fromOpening < 0
                    || closed != fromAlert + fromOpening || (closed == 0) != (medianTimeToFix == null)) {
                throw new IllegalArgumentException("a median goes with the count of findings it is taken over");
            }
        }
    }
}
