package com.witnyx.cloud.summary;

import com.witnyx.cloud.alert.Delivery;
import com.witnyx.cloud.tenant.TenantScope;
import org.jspecify.annotations.Nullable;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.UUID;

/**
 * The attempts to send a tenant's monthly summary (plan C5B2, ruling 8, amendments A9 and A16): one row in
 * {@code summary_deliveries} per email tried, with the month, the recipient's actor ({@code user:<uuid>}), the
 * email's ID and what the mail server answered. The table is append-only, like {@code alert_deliveries}: a row is
 * never changed or removed. A recipient whose email for a month was accepted or refused gets nothing more for that
 * month; one whose attempts all failed is tried again on a later day within the send days, at most once a UTC day
 * whatever the cron (the controller's ruling R29). The rows are not evidence: the summary is a view of the record,
 * not an event in it. Each method runs in its own {@link TenantScope#call}.
 */
@Repository
public class SummaryDeliveries {

    private static final String INSERT = """
            INSERT INTO summary_deliveries (tenant_id, month, recipient, message_id, delivery, attempted_at)
            VALUES (?, ?, ?, ?, ?, ?)""";

    private static final String ATTEMPTS = """
            SELECT recipient,
                   count(*) FILTER (WHERE delivery = 'accepted') AS accepted,
                   count(*) FILTER (WHERE delivery = 'refused') AS refused,
                   count(*) FILTER (WHERE delivery = 'failed') AS failed,
                   max(attempted_at) AS last_attempt
            FROM summary_deliveries
            WHERE tenant_id = ? AND month = ?
            GROUP BY recipient""";

    private final JdbcClient jdbc;
    private final TenantScope scope;
    private final Clock clock;

    public SummaryDeliveries(JdbcClient jdbc, TenantScope scope, Clock clock) {
        this.jdbc = jdbc;
        this.scope = scope;
        this.clock = clock;
    }

    /**
     * How the emails of one month to one recipient went.
     *
     * @param accepted    how many the mail server accepted
     * @param refused     how many it refused, the address not existing
     * @param failed      how many failed otherwise, to be tried again
     * @param lastAttempt when the last one was tried, or null when none was
     */
    public record Attempts(int accepted, int refused, int failed, @Nullable Instant lastAttempt) {

        /** No email tried. */
        public static final Attempts NONE = new Attempts(0, 0, 0, null);

        /** True when the recipient gets nothing more for the month: an email was accepted, or the address refused. */
        public boolean settled() {
            return accepted > 0 || refused > 0;
        }

        /** True when the last email was tried on {@code day}, a UTC date. */
        public boolean triedOn(LocalDate day) {
            return lastAttempt != null && LocalDate.ofInstant(lastAttempt, ZoneOffset.UTC).equals(day);
        }
    }

    /**
     * Records one attempt, at the clock's time to the millisecond.
     *
     * @param recipient the recipient's actor, {@code user:<uuid>}
     * @param messageId the email's ID, new for every attempt
     */
    public void record(UUID tenant, YearMonth month, String recipient, UUID messageId, Delivery delivery) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(month, "month");
        Objects.requireNonNull(recipient, "recipient");
        Objects.requireNonNull(messageId, "messageId");
        Objects.requireNonNull(delivery, "delivery");
        OffsetDateTime attemptedAt = OffsetDateTime.ofInstant(clock.instant().truncatedTo(ChronoUnit.MILLIS),
                ZoneOffset.UTC);
        scope.run(tenant, () -> jdbc.sql(INSERT)
                .params(tenant, month.atDay(1), recipient, messageId, delivery.wireName(), attemptedAt)
                .update());
    }

    /** Each recipient tried for the tenant's summary of {@code month}, by actor, with their attempts. */
    public Map<String, Attempts> attempts(UUID tenant, YearMonth month) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(month, "month");
        return scope.call(tenant, () -> {
            Map<String, Attempts> attempts = new TreeMap<>();
            jdbc.sql(ATTEMPTS).params(tenant, month.atDay(1)).query(rs -> {
                attempts.put(rs.getString("recipient"),
                        new Attempts(rs.getInt("accepted"), rs.getInt("refused"), rs.getInt("failed"),
                                rs.getObject("last_attempt", OffsetDateTime.class).toInstant()));
            });
            return Map.copyOf(attempts);
        });
    }
}
