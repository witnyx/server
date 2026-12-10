package com.witnyx.cloud.dossier;

import java.util.Objects;
import java.util.UUID;

/**
 * One {@code not_affected_recorded} entry: a deploy's report marked the finding not affected.
 *
 * @param entry         the {@code not_affected_recorded} entry
 * @param deploy        the deploy whose report holds the decision
 * @param report        the SHA-256 of that report artefact
 * @param reportFinding the decision's index among the report's findings
 */
public record NotAffectedRecord(EntryRef entry, UUID deploy, String report, int reportFinding) {

    public NotAffectedRecord {
        Objects.requireNonNull(entry, "entry");
        Objects.requireNonNull(deploy, "deploy");
        Objects.requireNonNull(report, "report");
    }
}
