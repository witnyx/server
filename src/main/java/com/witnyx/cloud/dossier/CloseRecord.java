package com.witnyx.cloud.dossier;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * The {@code fixed} or {@code removed} entry that closed a finding.
 *
 * @param entry  the {@code fixed} or {@code removed} entry
 * @param as     {@code fixed} or {@code removed}
 * @param deploy the deploy that closed it
 * @param at     the time of that deploy's own entry, when the finding counts as closed (ruling 11)
 */
public record CloseRecord(EntryRef entry, String as, UUID deploy, Instant at) {

    public CloseRecord {
        Objects.requireNonNull(entry, "entry");
        Objects.requireNonNull(as, "as");
        Objects.requireNonNull(deploy, "deploy");
        at = Dossier.millis(Objects.requireNonNull(at, "at"));
    }
}
