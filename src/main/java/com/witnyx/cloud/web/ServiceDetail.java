package com.witnyx.cloud.web;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * {@code GET /api/v1/services/{serviceId}}: one service, and whether the signed-in person gets its alert emails
 * (plan C5A, interface 4 and ruling 16).
 *
 * @param id           the service's id
 * @param name         the service's name, outside text, through {@code TerminalText.safe}
 * @param createdAt    when it was added
 * @param openFindings its findings that are neither closed nor marked not affected (amendment A33)
 * @param environments the latest {@code deploy} event of each environment, ordered by name
 * @param alerts       {@code on} (the person's own row for this service), {@code all-services} (the person's row for
 *                     every service, which only the admin commands change) or {@code off}
 */
public record ServiceDetail(UUID id, String name, Instant createdAt, int openFindings,
                            List<EnvironmentView> environments, String alerts) {
}
