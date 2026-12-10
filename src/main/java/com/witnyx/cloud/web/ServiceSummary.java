package com.witnyx.cloud.web;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * One service in the list, and the answer to adding one (plan C5A, interface 4).
 *
 * @param id           the service's id
 * @param name         the service's name, outside text, through {@code TerminalText.safe}
 * @param createdAt    when it was added
 * @param openFindings its findings that are neither closed nor marked not affected (amendment A33)
 * @param environments the latest {@code deploy} event of each environment, ordered by name
 */
public record ServiceSummary(UUID id, String name, Instant createdAt, int openFindings,
                             List<EnvironmentView> environments) {
}
