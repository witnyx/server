package com.witnyx.cloud.dossier;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** Ruling 11: the response clock from a finding's entries, each rule on its own. */
class EvidenceClockTest {

    private static final Instant OPENED = Instant.parse("2026-11-10T08:00:00.000Z");
    private static final String ANA = "user:a1a1a1a1-0000-4000-8000-000000000001";
    private static final String HASH = "ab".repeat(32);

    private static Instant at(int minutes) {
        return OPENED.plus(Duration.ofMinutes(minutes));
    }

    private static EntryRef entry(long seq, Instant recordedAt) {
        return new EntryRef(7, seq, HASH, recordedAt);
    }

    private static AlertRecord alert(int minutes, String delivery) {
        return new AlertRecord(entry(10 + minutes, at(minutes)), UUID.randomUUID(), ANA, "Ana Lima", "new", delivery);
    }

    private static AckRecord ack(int minutes) {
        return new AckRecord(entry(500, at(minutes)), UUID.randomUUID(), ANA, "Ana Lima");
    }

    /** A close whose own entry comes an hour after the closing deploy's entry, which gives its time. */
    private static CloseRecord close(int minutes) {
        return new CloseRecord(entry(900, at(minutes + 60)), "fixed", UUID.randomUUID(), at(minutes));
    }

    @Test
    void anOpenFindingWithoutAlertsHasOnlyItsOpening() {
        assertThat(EvidenceClock.of(OPENED, List.of(), null, null))
                .isEqualTo(new ClockRecord(OPENED, null, null, null, null, null, null));
    }

    @Test
    void theFirstAcceptedAlertIsTheEarliestAcceptedOne() {
        List<AlertRecord> alerts = List.of(alert(5, "refused"), alert(40, "accepted"), alert(10, "failed"),
                alert(25, "accepted"));

        assertThat(EvidenceClock.of(OPENED, alerts, null, null).firstAcceptedAlert()).isEqualTo(at(25));
    }

    @Test
    void refusedAndFailedAlertsNeverStartTheClock() {
        ClockRecord clock = EvidenceClock.of(OPENED, List.of(alert(5, "refused"), alert(10, "failed")), ack(30),
                null);

        assertThat(clock).isEqualTo(new ClockRecord(OPENED, null, at(30), null, null, null, null));
    }

    @Test
    void theTimeToAcknowledgeRunsFromTheFirstAcceptedAlert() {
        ClockRecord clock = EvidenceClock.of(OPENED, List.of(alert(20, "accepted")), ack(95), null);

        assertThat(clock).isEqualTo(new ClockRecord(OPENED, at(20), at(95), null, Duration.ofMinutes(75), null,
                null));
    }

    @Test
    void theTimeToFixRunsFromTheFirstAcceptedAlert() {
        ClockRecord clock = EvidenceClock.of(OPENED, List.of(alert(20, "accepted")), ack(95), close(1460));

        assertThat(clock).isEqualTo(new ClockRecord(OPENED, at(20), at(95), at(1460), Duration.ofMinutes(75),
                Duration.ofMinutes(1440), ClockRecord.FROM_ALERT));
    }

    @Test
    void theTimeToFixRunsFromTheOpeningWhenNoAlertWasAccepted() {
        ClockRecord clock = EvidenceClock.of(OPENED, List.of(alert(20, "failed")), null, close(300));

        assertThat(clock).isEqualTo(new ClockRecord(OPENED, null, null, at(300), null, Duration.ofMinutes(300),
                ClockRecord.FROM_OPENED));
    }

    @Test
    void aDurationIsNeverNegativeAndTheTimesStayAsRecorded() {
        ClockRecord clock = EvidenceClock.of(OPENED, List.of(alert(60, "accepted")), ack(45), close(30));

        assertThat(clock).isEqualTo(new ClockRecord(OPENED, at(60), at(45), at(30), Duration.ZERO, Duration.ZERO,
                ClockRecord.FROM_ALERT));
    }

    @Test
    void aCloseBeforeTheOpeningAlsoGivesZero() {
        ClockRecord clock = EvidenceClock.of(OPENED, List.of(), null, close(-10));

        assertThat(clock.timeToFix()).isEqualTo(Duration.ZERO);
        assertThat(clock.closed()).isEqualTo(at(-10));
        assertThat(clock.fixMeasuredFrom()).isEqualTo(ClockRecord.FROM_OPENED);
    }

    /** A {@code not_applicable} close keeps its time but is not a fix: no time to fix (issue #16). */
    @Test
    void aNotApplicableCloseMeasuresNoTimeToFix() {
        CloseRecord closed = new CloseRecord(entry(900, at(90)), "not_applicable", UUID.randomUUID(), at(90));

        ClockRecord clock = EvidenceClock.of(OPENED, List.of(), null, closed);

        assertThat(clock.closed()).isEqualTo(at(90));
        assertThat(clock.timeToFix()).isNull();
        assertThat(clock.fixMeasuredFrom()).isNull();
    }

    @Test
    void theOpeningIsCutToMillisecondsBeforeTheDurationsAreMeasured() {
        Instant opened = Instant.parse("2026-11-10T08:00:00.123999999Z");
        CloseRecord closed = new CloseRecord(entry(900, at(90)), "removed", UUID.randomUUID(),
                Instant.parse("2026-11-10T08:00:01.123Z"));

        ClockRecord clock = EvidenceClock.of(opened, List.of(), null, closed);

        assertThat(clock.opened()).isEqualTo(Instant.parse("2026-11-10T08:00:00.123Z"));
        assertThat(clock.timeToFix()).isEqualTo(Duration.ofSeconds(1));
    }
}
