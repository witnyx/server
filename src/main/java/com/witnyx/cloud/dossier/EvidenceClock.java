package com.witnyx.cloud.dossier;

import com.witnyx.cloud.alert.Delivery;
import com.witnyx.cloud.evidence.EvidenceType;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * A finding's response clock from its evidence entries (ruling 11; plan C3, ruling 18), never from the
 * {@code findings} or {@code alert_deliveries} tables:
 * <ul>
 *   <li>{@code opened}: the {@code finding_opened} entry's time;</li>
 *   <li>{@code firstAcceptedAlert}: the earliest time of an {@code alert_sent} entry with delivery
 *       {@code accepted} that lists the finding. A refused or failed email reached no one, so it never starts the
 *       clock;</li>
 *   <li>{@code acknowledged}: the {@code alert_acknowledged} entry's time;</li>
 *   <li>{@code closed}: the time of the closing deploy's own entry ({@link CloseRecord#at()}).</li>
 * </ul>
 * The time to acknowledge runs from the first accepted alert, so it is null without one. The time to fix runs from
 * the first accepted alert or, when no alert was accepted, from the opening, and says which; both are null while
 * the finding is open, and for a {@code not_applicable} close, which is not a fix (issue #16). A duration is never
 * negative: an end before its start gives zero, and the times themselves stay as they are.
 */
public final class EvidenceClock {

    private static final String ACCEPTED = Delivery.ACCEPTED.wireName();
    private static final String NOT_APPLICABLE = EvidenceType.NOT_APPLICABLE.wireName();

    private EvidenceClock() {
    }

    /**
     * The clock of one finding. Times are cut to milliseconds before the durations are measured, so every duration
     * is the difference of the times written beside it.
     *
     * @param opened       the {@code finding_opened} entry's time
     * @param alerts       the alerts that list the finding, in any order
     * @param acknowledged the acknowledgement, or null
     * @param closed       the close, or null while open
     */
    public static ClockRecord of(Instant opened, List<AlertRecord> alerts, AckRecord acknowledged,
                                 CloseRecord closed) {
        Instant start = Dossier.millis(Objects.requireNonNull(opened, "opened"));
        Objects.requireNonNull(alerts, "alerts");
        Instant firstAcceptedAlert = alerts.stream()
                .filter(alert -> ACCEPTED.equals(alert.delivery()))
                .map(alert -> alert.entry().recordedAt())
                .min(Instant::compareTo)
                .orElse(null);
        Instant acknowledgedAt = acknowledged == null ? null : acknowledged.entry().recordedAt();
        Instant closedAt = closed == null ? null : closed.at();
        Duration timeToAcknowledge = firstAcceptedAlert == null || acknowledgedAt == null
                ? null : between(firstAcceptedAlert, acknowledgedAt);
        boolean fixed = closed != null && !NOT_APPLICABLE.equals(closed.as());
        Duration timeToFix = !fixed
                ? null : between(firstAcceptedAlert != null ? firstAcceptedAlert : start, closedAt);
        String fixMeasuredFrom = !fixed
                ? null : firstAcceptedAlert != null ? ClockRecord.FROM_ALERT : ClockRecord.FROM_OPENED;
        return new ClockRecord(start, firstAcceptedAlert, acknowledgedAt, closedAt, timeToAcknowledge, timeToFix,
                fixMeasuredFrom);
    }

    /** From {@code start} to {@code end}, or zero when {@code end} came first. */
    private static Duration between(Instant start, Instant end) {
        Duration duration = Duration.between(start, end);
        return duration.isNegative() ? Duration.ZERO : duration;
    }
}
