package com.witnyx.cloud.ingest;

import java.time.Instant;
import java.util.UUID;

/**
 * What a recorded upload answers (the contract's success response).
 *
 * @param deployId           the new deploy's ID
 * @param serviceId          the key's service
 * @param receivedAt         the deploy entry's {@code recordedAt}: authoritative, unlike the CI's {@code reportedAt}
 * @param evidenceSeq        the deploy entry's seq in the tenant's chain
 * @param evidenceHash       the deploy entry's hash
 * @param sbomSha256         the SBOM artefact's SHA-256
 * @param sbomFormat         {@code cyclonedx} or {@code spdx}
 * @param components         the SBOM's component count
 * @param componentsWithPurl the components with a versioned package URL
 * @param reportSha256       the report artefact's SHA-256, or null when no report was sent
 * @param gapsRecorded       the {@code upload_gap_reported} entries written before the deploy entry
 */
public record DeployReceipt(UUID deployId, UUID serviceId, Instant receivedAt, long evidenceSeq, String evidenceHash,
                            String sbomSha256, String sbomFormat, int components, int componentsWithPurl,
                            String reportSha256, int gapsRecorded) {
}
