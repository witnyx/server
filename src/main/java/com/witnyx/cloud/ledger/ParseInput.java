package com.witnyx.cloud.ledger;

import java.time.Instant;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * One stored document of a recorded snapshot, as {@link LedgerBuilder} hands it to a {@link SourceParser}.
 *
 * @param snapshotSource the entry's {@code source}, such as {@code cisa-kev} or {@code kev-history}
 * @param systemSeq      the entry's seq on the system chain
 * @param recordedAt     the entry's {@code recordedAt}: when the snapshot was recorded, the {@code as_of} of an
 *                       observed row
 * @param artefactSha256 the document's SHA-256 in the artefact store
 * @param body           the document's bytes, outside text
 * @param itemKey        the manifest item's {@code key}, or null for a single-body snapshot
 * @param itemAt         the manifest item's {@code at}, or null (always null for a single-body snapshot)
 * @param context        the manifest's {@code context} in name order; empty for a single-body snapshot
 */
public record ParseInput(
        String snapshotSource,
        long systemSeq,
        Instant recordedAt,
        String artefactSha256,
        byte[] body,
        String itemKey,
        String itemAt,
        Map<String, String> context) {

    public ParseInput {
        Objects.requireNonNull(snapshotSource, "snapshotSource");
        Objects.requireNonNull(recordedAt, "recordedAt");
        Objects.requireNonNull(artefactSha256, "artefactSha256");
        Objects.requireNonNull(body, "body");
        context = context == null ? Map.of() : Collections.unmodifiableMap(new TreeMap<>(context));
    }
}
