package com.witnyx.cloud.radar;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * The response clock of one finding (spec section 3, item 3; plan C3, ruling 18): when it opened, when an alert
 * about it first reached a mail server, when and by whom it was acknowledged, and when a later deploy closed it,
 * with the time to acknowledge and the time to fix. {@link ResponseClock} reads it from the {@code findings} and
 * {@code alert_deliveries} rows; the evidence holds the same times.
 *
 * @param finding           the finding's ID
 * @param service           its service's ID
 * @param environment       its production environment
 * @param ids               its vulnerability identifiers, sorted
 * @param exploitedOn       the day (UTC) of the exploited sighting it was marked with; null when not known
 *                          exploited. A calendar date, never an instant: the sighting can be a KEV {@code dateAdded}
 *                          that names only the day
 * @param openedAt          when the radar opened it: the time of its {@code finding_opened} entry
 * @param firstAlertAt      when the first alert email about it that a mail server accepted was sent, to any
 *                          recipient; null when none was
 * @param acknowledgedAt    when a person acknowledged it; null while no one has
 * @param acknowledgedBy    who acknowledged it, as the actor {@code user:<uuid>}; null while no one has
 * @param closedAs          {@code fixed}, {@code removed} or {@code not_applicable}; null while open
 * @param closedAt          the {@code received_at} of the deploy that closed it; null while open
 * @param timeToAcknowledge from {@code firstAlertAt} to {@code acknowledgedAt}, never negative; null unless both are
 *                          set
 * @param timeToFix         from {@code firstAlertAt}, or from {@code openedAt} when no alert was accepted, to
 *                          {@code closedAt}, never negative; null while open, and for {@code not_applicable},
 *                          which is not a fix
 * @param fixMeasuredFrom   where {@code timeToFix} starts: {@code alert} or {@code opened}; null when it is
 */
public record FindingTimeline(UUID finding, UUID service, String environment, List<String> ids,
                              LocalDate exploitedOn, Instant openedAt, Instant firstAlertAt, Instant acknowledgedAt,
                              String acknowledgedBy, String closedAs, Instant closedAt, Duration timeToAcknowledge,
                              Duration timeToFix, String fixMeasuredFrom) {

    public FindingTimeline {
        Objects.requireNonNull(finding, "finding");
        Objects.requireNonNull(service, "service");
        Objects.requireNonNull(environment, "environment");
        ids = List.copyOf(ids);
        Objects.requireNonNull(openedAt, "openedAt");
    }
}
