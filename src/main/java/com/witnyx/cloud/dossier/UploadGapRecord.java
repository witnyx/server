package com.witnyx.cloud.dossier;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * One {@code upload_gap_reported} entry: an upload that failed in the customer's CI, reported by a later one.
 *
 * @param entry       the {@code upload_gap_reported} entry
 * @param service     the service's id
 * @param environment the environment (customer text)
 * @param event       {@code deploy} or {@code release}, as reported (customer text)
 * @param commit      the commit (customer text), or null
 * @param failedAt    when the CI says the upload failed, reported by customer, or null
 * @param reason      the reason the CI gave (customer text), or null
 */
public record UploadGapRecord(
        EntryRef entry,
        UUID service,
        String environment,
        String event,
        String commit,
        Instant failedAt,
        String reason) {

    public UploadGapRecord {
        Objects.requireNonNull(entry, "entry");
        Objects.requireNonNull(service, "service");
        Objects.requireNonNull(environment, "environment");
        Objects.requireNonNull(event, "event");
        failedAt = Dossier.millis(failedAt);
    }
}
