package com.witnyx.cloud.web;

import org.jspecify.annotations.Nullable;

import java.time.Instant;

/**
 * A finding's response clock, from its evidence entries as the dossier measures it (plan C5A, interface 4).
 *
 * @param firstAlertAt      the earliest accepted {@code alert_sent} entry that lists it, or null
 * @param acknowledgedAt    its {@code alert_acknowledged} entry's time, or null
 * @param closedAt          when it closed (the closing deploy's entry time), or null while open
 * @param timeToAcknowledge from {@code firstAlertAt} to {@code acknowledgedAt}, an ISO-8601 duration; or null
 * @param timeToFix         from {@code firstAlertAt}, or from the opening when no alert was accepted, to
 *                          {@code closedAt}, an ISO-8601 duration; null while open
 */
public record ResponseView(@Nullable Instant firstAlertAt, @Nullable Instant acknowledgedAt,
                           @Nullable Instant closedAt, @Nullable String timeToAcknowledge,
                           @Nullable String timeToFix) {
}
