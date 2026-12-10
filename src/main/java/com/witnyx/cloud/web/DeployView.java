package com.witnyx.cloud.web;

import org.jspecify.annotations.Nullable;

import java.time.Instant;
import java.util.UUID;

/**
 * One upload in a service's timeline (plan C5A, interface 4 and amendment A12). The id, environment and event come
 * from its {@code deploy} entry; the rest from its {@code deploys} row and the key that uploaded it.
 *
 * @param id           the deploy's id
 * @param environment  the environment, outside text, through {@code TerminalText.safe}
 * @param event        {@code deploy} or {@code release}
 * @param commit       the commit, outside text, through {@code TerminalText.safe}; or null
 * @param reportedAt   the CI's time, reported by customer; or null
 * @param sbomFormat   {@code cyclonedx} or {@code spdx}
 * @param components   the SBOM's component count
 * @param report       true when the upload carried a report
 * @param apiKeyPrefix the prefix of the upload key it came with
 */
public record DeployView(UUID id, String environment, String event, @Nullable String commit,
                         @Nullable Instant reportedAt, String sbomFormat, int components, boolean report,
                         String apiKeyPrefix) {
}
