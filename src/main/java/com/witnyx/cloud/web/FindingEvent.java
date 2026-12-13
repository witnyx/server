package com.witnyx.cloud.web;

import org.jspecify.annotations.Nullable;

import java.time.Instant;

/**
 * One evidence entry about a finding (plan C5A, interface 4 and amendment A33).
 *
 * @param seq        the entry's seq in the tenant chain
 * @param recordedAt the entry's {@code recordedAt}
 * @param type       the entry's type, by its wire name: {@code finding_opened}, {@code not_affected_recorded},
 *                   {@code alert_sent}, {@code alert_acknowledged}, {@code fixed}, {@code removed} or
 *                   {@code not_applicable}
 * @param actorKind  who the entry names: {@code person} or {@code erased} for the person who acknowledged, or for
 *                   the person an alert went to; {@code system} for everything else
 * @param actorName  the person's display name, outside text, through {@code TerminalText.safe}, while the person
 *                   exists; null for {@code system} and {@code erased}
 * @param detail     fixed words, with ids only, such as {@code delivery accepted, reason new}; or null
 */
public record FindingEvent(long seq, Instant recordedAt, String type, String actorKind, @Nullable String actorName,
                           @Nullable String detail) {
}
