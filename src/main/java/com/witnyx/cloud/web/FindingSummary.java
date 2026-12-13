package com.witnyx.cloud.web;

import org.jspecify.annotations.Nullable;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * One finding (plan C5A, interface 4 and amendments A12 and A33), from the tenant chain except {@code exploited}.
 *
 * @param id          the finding's id
 * @param serviceId   its service's id
 * @param serviceName its service's name as the opening deploy uploaded it, through {@code TerminalText.safe}
 * @param environment the environment it was found in, through {@code TerminalText.safe}
 * @param ids         the vulnerability's identifiers, as the {@code finding_opened} entry names them
 * @param packageUrl  the component's package URL, outside text, through {@code TerminalText.safe}; or null
 * @param state       {@code open}, {@code acknowledged}, {@code fixed}, {@code removed} or {@code not_applicable}
 * @param exploited   true when the radar has marked it exploited (the {@code findings} projection), at its opening
 *                    or later
 * @param notAffected true when a deploy's report marked it not affected
 * @param openedAt    its {@code finding_opened} entry's time
 * @param closedAt    when it closed (the closing deploy's entry time); null while open
 */
public record FindingSummary(UUID id, UUID serviceId, String serviceName, String environment, List<String> ids,
                             @Nullable String packageUrl, String state, boolean exploited, boolean notAffected,
                             Instant openedAt, @Nullable Instant closedAt) {
}
