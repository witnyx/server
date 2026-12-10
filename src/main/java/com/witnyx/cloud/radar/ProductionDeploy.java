package com.witnyx.cloud.radar;

import java.time.Instant;
import java.util.UUID;

/**
 * One {@code deploy} event of a service in a production environment, as the radar reads it (plan C3, ruling 1).
 *
 * @param evidenceSeq  the seq of the deploy entry on the tenant's chain, which is the order of arrival
 * @param receivedAt   the deploy entry's recorded time
 * @param reportSha256 the stored CLI report's SHA-256, or null when the upload had no report
 */
public record ProductionDeploy(UUID deployId, UUID serviceId, String serviceName, String environment,
                               long evidenceSeq, Instant receivedAt, String reportSha256) {
}
