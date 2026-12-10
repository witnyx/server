package com.witnyx.cloud.ingest;

import java.time.Instant;

/**
 * An earlier upload that failed in the CI, as the next upload reports it (spec sections 7 and 9). Every value has
 * passed the contract's rules in {@link UploadMetadata#parse}.
 *
 * @param failedAt    when the CI's upload failed, by the CI's clock: reported by customer
 * @param environment the failed upload's environment
 * @param event       {@code deploy} or {@code release}
 * @param commit      the failed upload's commit, or null
 * @param reason      {@code network}, {@code timeout}, {@code http_status}, {@code rate_limited}, {@code rejected}
 *                    or {@code other}
 */
public record UploadGap(Instant failedAt, String environment, String event, String commit, String reason) {
}
