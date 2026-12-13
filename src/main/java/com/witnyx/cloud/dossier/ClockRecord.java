package com.witnyx.cloud.dossier;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * A finding's response clock from its evidence entries (ruling 11). {@code EvidenceClock} never makes a negative
 * duration; this record does not check it. The raw times stay beside it.
 *
 * @param opened             the {@code finding_opened} entry's time
 * @param firstAcceptedAlert the time of the earliest {@code alert_sent} entry with {@code delivery} {@code accepted}
 *                           that lists the finding, or null
 * @param acknowledged       the {@code alert_acknowledged} entry's time, or null
 * @param closed             the closing deploy's entry time, or null while open
 * @param timeToAcknowledge  from {@code firstAcceptedAlert} to {@code acknowledged}, or null
 * @param timeToFix          from {@code firstAcceptedAlert}, or from {@code opened} when no alert was accepted, to
 *                           {@code closed}; null while open, and for a {@code not_applicable} close
 * @param fixMeasuredFrom    {@link #FROM_ALERT} or {@link #FROM_OPENED}; null when {@code timeToFix} is
 */
public record ClockRecord(
        Instant opened,
        Instant firstAcceptedAlert,
        Instant acknowledged,
        Instant closed,
        Duration timeToAcknowledge,
        Duration timeToFix,
        String fixMeasuredFrom) {

    /** {@code timeToFix} runs from the first accepted alert. */
    public static final String FROM_ALERT = "alert";

    /** {@code timeToFix} runs from the opening, since no alert was accepted. */
    public static final String FROM_OPENED = "opened";

    public ClockRecord {
        opened = Dossier.millis(Objects.requireNonNull(opened, "opened"));
        firstAcceptedAlert = Dossier.millis(firstAcceptedAlert);
        acknowledged = Dossier.millis(acknowledged);
        closed = Dossier.millis(closed);
    }
}
