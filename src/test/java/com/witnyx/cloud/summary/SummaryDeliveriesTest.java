package com.witnyx.cloud.summary;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.alert.Delivery;
import com.witnyx.cloud.summary.SummaryDeliveries.Attempts;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.YearMonth;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The attempts to send a monthly summary (plan C5B2, ruling 8, amendment A16), through {@link SummaryDeliveries}. */
class SummaryDeliveriesTest extends DatabaseTest {

    private static final YearMonth OCTOBER = YearMonth.of(2026, 10);
    private static final YearMonth NOVEMBER = YearMonth.of(2026, 11);
    private static final Instant RUN = Instant.parse("2026-12-01T06:05:00.123456Z");
    /** {@link #RUN} to the millisecond, as a row holds it. */
    private static final Instant RECORDED = Instant.parse("2026-12-01T06:05:00.123Z");

    @Autowired
    SummaryDeliveries deliveries;

    @Autowired
    TenantDirectory directory;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    MutableClock clock;

    @BeforeEach
    void setTheClock() {
        clock.set(RUN);
    }

    @AfterEach
    void resetTheClock() {
        clock.set(TEST_START);
    }

    /** A tenant of its own. */
    private final class Tenant {
        final UUID id = directory.createTenant("Summary deliveries " + UUID.randomUUID()).id();

        String person(String name) {
            return identities.create(id, name + " Example", "person-" + UUID.randomUUID() + "@example.com");
        }
    }

    @Test
    void aMonthWithNoAttemptHasNoRecipients() {
        Tenant tenant = new Tenant();

        assertThat(deliveries.attempts(tenant.id, NOVEMBER)).isEmpty();
        assertThat(deliveries.attempts(UUID.randomUUID(), NOVEMBER)).isEmpty();
    }

    @Test
    void eachRecipientsAttemptsAreCountedForTheirMonthOnly() {
        Tenant tenant = new Tenant();
        String dana = tenant.person("Dana");
        String erik = tenant.person("Erik");

        deliveries.record(tenant.id, NOVEMBER, dana, UUID.randomUUID(), Delivery.FAILED);
        deliveries.record(tenant.id, NOVEMBER, erik, UUID.randomUUID(), Delivery.REFUSED);
        deliveries.record(tenant.id, OCTOBER, dana, UUID.randomUUID(), Delivery.ACCEPTED);
        clock.set(RUN.plus(Duration.ofDays(1)));
        deliveries.record(tenant.id, NOVEMBER, dana, UUID.randomUUID(), Delivery.FAILED);
        deliveries.record(tenant.id, NOVEMBER, dana, UUID.randomUUID(), Delivery.ACCEPTED);

        Instant nextDay = RECORDED.plus(Duration.ofDays(1));
        assertThat(deliveries.attempts(tenant.id, NOVEMBER)).isEqualTo(Map.of(
                dana, new Attempts(1, 0, 2, nextDay),
                erik, new Attempts(0, 1, 0, RECORDED)));
        assertThat(deliveries.attempts(tenant.id, OCTOBER)).isEqualTo(Map.of(dana, new Attempts(1, 0, 0, RECORDED)));
        assertThat(deliveries.attempts(tenant.id, YearMonth.of(2026, 12))).isEmpty();
    }

    /** Ruling 8 and A16: accepted or refused ends the month for the recipient; failed attempts alone do not. */
    @Test
    void aRecipientIsSettledOnceAnEmailWasAcceptedOrTheAddressRefused() {
        assertThat(Attempts.NONE.settled()).isFalse();
        assertThat(new Attempts(0, 0, 3, RECORDED).settled()).isFalse();
        assertThat(new Attempts(1, 0, 0, RECORDED).settled()).isTrue();
        assertThat(new Attempts(0, 1, 2, RECORDED).settled()).isTrue();
    }

    /**
     * The controller's ruling R29: the day of the last attempt, in UTC whatever the JVM's zone, so the job tries a
     * recipient at most once a UTC day.
     */
    @Test
    void theLastAttemptsDayIsAUtcDay() {
        Attempts late = new Attempts(0, 0, 1, Instant.parse("2026-12-01T23:59:59Z"));
        Attempts early = new Attempts(0, 0, 1, Instant.parse("2026-12-02T00:00:00Z"));
        TimeZone saved = TimeZone.getDefault();
        for (String zone : List.of("America/Los_Angeles", "Asia/Tokyo")) {
            TimeZone.setDefault(TimeZone.getTimeZone(zone));
            try {
                assertThat(late.triedOn(LocalDate.of(2026, 12, 1))).isTrue();
                assertThat(late.triedOn(LocalDate.of(2026, 12, 2))).isFalse();
                assertThat(early.triedOn(LocalDate.of(2026, 12, 1))).isFalse();
                assertThat(early.triedOn(LocalDate.of(2026, 12, 2))).isTrue();
            } finally {
                TimeZone.setDefault(saved);
            }
        }
        assertThat(Attempts.NONE.triedOn(LocalDate.of(2026, 12, 1))).isFalse();
    }

    @Test
    void aRowHoldsTheMonthsFirstDayTheRecipientTheEmailTheAnswerAndTheClocksTime() {
        Tenant tenant = new Tenant();
        String dana = tenant.person("Dana");
        UUID message = UUID.randomUUID();

        deliveries.record(tenant.id, NOVEMBER, dana, message, Delivery.REFUSED);

        Row row = ownerJdbc().sql("""
                        SELECT month, recipient, message_id, delivery, attempted_at
                        FROM summary_deliveries WHERE tenant_id = ?""")
                .param(tenant.id)
                .query((rs, n) -> new Row(rs.getObject("month", LocalDate.class), rs.getString("recipient"),
                        rs.getObject("message_id", UUID.class), rs.getString("delivery"),
                        rs.getObject("attempted_at", OffsetDateTime.class).toInstant()))
                .single();
        assertThat(row).isEqualTo(new Row(LocalDate.of(2026, 11, 1), dana, message, "refused", RECORDED));
    }

    private record Row(LocalDate month, String recipient, UUID message, String delivery, Instant attemptedAt) {
    }

    @Test
    void anotherTenantsAttemptsAreNotCounted() {
        Tenant mine = new Tenant();
        Tenant theirs = new Tenant();
        String dana = mine.person("Dana");
        String erik = theirs.person("Erik");

        deliveries.record(mine.id, NOVEMBER, dana, UUID.randomUUID(), Delivery.ACCEPTED);
        deliveries.record(theirs.id, NOVEMBER, erik, UUID.randomUUID(), Delivery.FAILED);

        assertThat(deliveries.attempts(mine.id, NOVEMBER)).isEqualTo(Map.of(dana, new Attempts(1, 0, 0, RECORDED)));
        assertThat(deliveries.attempts(theirs.id, NOVEMBER)).isEqualTo(Map.of(erik, new Attempts(0, 0, 1, RECORDED)));
    }

    /** The table refuses what is not an attempt: the same email twice, or a recipient that is not an actor. */
    @Test
    void theSameEmailCannotBeRecordedTwiceNorARecipientThatIsNotAnActor() {
        Tenant tenant = new Tenant();
        String dana = tenant.person("Dana");
        UUID message = UUID.randomUUID();
        deliveries.record(tenant.id, NOVEMBER, dana, message, Delivery.FAILED);

        assertThatThrownBy(() -> deliveries.record(tenant.id, NOVEMBER, dana, message, Delivery.ACCEPTED))
                .isInstanceOf(RuntimeException.class);
        assertThatThrownBy(() -> deliveries.record(tenant.id, NOVEMBER, "dana@example.com", UUID.randomUUID(),
                Delivery.ACCEPTED))
                .isInstanceOf(RuntimeException.class);

        assertThat(deliveries.attempts(tenant.id, NOVEMBER)).isEqualTo(Map.of(dana, new Attempts(0, 0, 1, RECORDED)));
    }
}
