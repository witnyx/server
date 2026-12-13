package com.witnyx.cloud.radar;

import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantScope;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * The response clock (spec section 3, item 3; plan C3, ruling 18): alert sent, acknowledged by a named person, fixed
 * deploy, per finding. Each method reads in the tenant's own scope:
 * <ul>
 *   <li>opened, exploited, acknowledged (time and actor) and closed (as what, and the closing deploy's
 *       {@code received_at}) from the finding's {@code findings} row, which recorded them when they happened;</li>
 *   <li>the first alert from {@code alert_deliveries}: the earliest {@code attempted_at} of a delivery the mail
 *       server {@code accepted}, to any recipient. Refused and failed emails reached no one, so they never start the
 *       clock.</li>
 * </ul>
 * The time to acknowledge runs from the first accepted alert to the acknowledgement. The time to fix runs from the
 * first accepted alert to the closing deploy or, when no alert was accepted (alerts off, no recipient, every email
 * failed), from the opening, and says which. A duration is never negative: a closing deploy that arrived before the
 * first alert (during the run that opened the finding) gives zero, as does an acknowledgement through an email that
 * was counted failed although it arrived. The times themselves stay as they are, in the timeline and in the evidence.
 * A finding closed as {@code not_applicable} was never fixed: it keeps its close time and has no time to fix.
 */
@Service
public class ResponseClock {

    /** {@link FindingTimeline#fixMeasuredFrom()}: from the first accepted alert. */
    public static final String FROM_ALERT = "alert";
    /** {@link FindingTimeline#fixMeasuredFrom()}: from the opening, when no alert was accepted. */
    public static final String FROM_OPENED = "opened";

    private static final String NOT_APPLICABLE = EvidenceType.NOT_APPLICABLE.wireName();

    private static final String SELECT = """
            SELECT f.id, f.service_id, f.environment, f.ids, f.exploited_as_of, f.opened_at, f.acknowledged_at,
                   f.acknowledged_by, f.closed_as, f.closed_at,
                   (SELECT min(d.attempted_at) FROM alert_deliveries d
                    WHERE d.tenant_id = f.tenant_id AND d.finding_id = f.id AND d.delivery = 'accepted')
                       AS first_alert_at
            FROM findings f
            """;

    private final JdbcClient jdbc;
    private final TenantScope scope;
    private final TenantDirectory directory;

    public ResponseClock(JdbcClient jdbc, TenantScope scope, TenantDirectory directory) {
        this.jdbc = jdbc;
        this.scope = scope;
        this.directory = directory;
    }

    /**
     * Every finding of the tenant, open and closed, in the order they opened (their {@code finding_opened} seq).
     *
     * @throws IllegalArgumentException for an unknown tenant
     */
    public List<FindingTimeline> timelines(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        return scope.call(tenant, () -> {
            requireTenant(tenant);
            return jdbc.sql(SELECT + "WHERE f.tenant_id = ? ORDER BY f.opened_seq, f.id")
                    .param(tenant)
                    .query(ResponseClock::timeline)
                    .list();
        });
    }

    /**
     * One finding of the tenant; empty when the tenant has no such finding (another tenant's included).
     *
     * @throws IllegalArgumentException for an unknown tenant
     */
    public Optional<FindingTimeline> timeline(UUID tenant, UUID finding) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(finding, "finding");
        return scope.call(tenant, () -> {
            requireTenant(tenant);
            return jdbc.sql(SELECT + "WHERE f.tenant_id = ? AND f.id = ?")
                    .params(tenant, finding)
                    .query(ResponseClock::timeline)
                    .optional();
        });
    }

    private void requireTenant(UUID tenant) {
        if (directory.tenant(tenant).isEmpty()) {
            throw new IllegalArgumentException("unknown tenant");
        }
    }

    private static FindingTimeline timeline(ResultSet rs, int row) throws SQLException {
        Instant exploitedAsOf = instant(rs, "exploited_as_of");
        Instant openedAt = instant(rs, "opened_at");
        Instant firstAlertAt = instant(rs, "first_alert_at");
        Instant acknowledgedAt = instant(rs, "acknowledged_at");
        Instant closedAt = instant(rs, "closed_at");
        String closedAs = rs.getString("closed_as");
        Duration timeToAcknowledge = firstAlertAt == null || acknowledgedAt == null
                ? null : between(firstAlertAt, acknowledgedAt);
        // a not_applicable close is not a fix (issue #16)
        boolean fixed = closedAt != null && !NOT_APPLICABLE.equals(closedAs);
        String fixMeasuredFrom = !fixed ? null : firstAlertAt != null ? FROM_ALERT : FROM_OPENED;
        Duration timeToFix = !fixed ? null : between(firstAlertAt != null ? firstAlertAt : openedAt, closedAt);
        return new FindingTimeline(
                rs.getObject("id", UUID.class),
                rs.getObject("service_id", UUID.class),
                rs.getString("environment"),
                List.of((String[]) rs.getArray("ids").getArray()),
                exploitedAsOf == null ? null : LocalDate.ofInstant(exploitedAsOf, ZoneOffset.UTC),
                openedAt,
                firstAlertAt,
                acknowledgedAt,
                rs.getString("acknowledged_by"),
                closedAs,
                closedAt,
                timeToAcknowledge,
                timeToFix,
                fixMeasuredFrom);
    }

    /** From {@code start} to {@code end}, or zero when {@code end} came first. */
    private static Duration between(Instant start, Instant end) {
        Duration duration = Duration.between(start, end);
        return duration.isNegative() ? Duration.ZERO : duration;
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        OffsetDateTime value = rs.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }
}
