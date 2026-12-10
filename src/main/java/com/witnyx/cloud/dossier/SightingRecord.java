package com.witnyx.cloud.dossier;

import java.time.Instant;
import java.util.Objects;

/**
 * One ledger sighting a dossier cites, with the system entry and the artefact behind it (ruling 6).
 *
 * @param source       the ledger source, such as {@code cisa-kev} or {@code osv}
 * @param record       the source's record id
 * @param grade        {@code observed} or {@code reconstructed}
 * @param asOf         the "known no later than" time; for a day-precision sighting, 00:00 UTC of its date
 * @param dayPrecision the source states a calendar date only: {@code asOf} is written and shown as that date,
 *                     never as an instant
 * @param historyRef   where in a history the date was found, or null
 * @param document     the SHA-256 of the document the sighting was derived from
 * @param systemSeq    the system-chain entry that recorded the document
 * @param via          {@code body} (the entry's artefact is the document) or {@code manifest} (the entry's manifest
 *                     lists it)
 * @param viaSha256    the SHA-256 of that artefact; for {@code body}, the document's own
 */
public record SightingRecord(
        String source,
        String record,
        String grade,
        Instant asOf,
        boolean dayPrecision,
        String historyRef,
        String document,
        long systemSeq,
        String via,
        String viaSha256) {

    public SightingRecord {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(record, "record");
        Objects.requireNonNull(grade, "grade");
        asOf = Dossier.millis(Objects.requireNonNull(asOf, "asOf"));
        Objects.requireNonNull(document, "document");
        Objects.requireNonNull(via, "via");
        Objects.requireNonNull(viaSha256, "viaSha256");
    }
}
