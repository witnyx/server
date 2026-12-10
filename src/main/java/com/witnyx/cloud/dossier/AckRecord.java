package com.witnyx.cloud.dossier;

import java.util.Objects;
import java.util.UUID;

/**
 * The {@code alert_acknowledged} entry of a finding: who acknowledged it, through which email, and when.
 *
 * @param entry   the {@code alert_acknowledged} entry
 * @param message the email whose link was used
 * @param actor   the person's actor, {@code user:<uuid>}
 * @param name    the person's display name while their identity exists (customer text), or null once erased
 */
public record AckRecord(EntryRef entry, UUID message, String actor, String name) {

    public AckRecord {
        Objects.requireNonNull(entry, "entry");
        Objects.requireNonNull(message, "message");
        Objects.requireNonNull(actor, "actor");
    }
}
