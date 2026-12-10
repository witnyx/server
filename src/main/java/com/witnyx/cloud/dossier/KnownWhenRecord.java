package com.witnyx.cloud.dossier;

import java.util.List;
import java.util.Objects;

/**
 * Today's ledger answer for a finding (ruling 7): the first vulnerability of the answer that shares an identifier
 * with the finding.
 *
 * @param ids       the vulnerability's identifiers, as the ledger gives them
 * @param listed    the earliest sighting per source, in the ledger's source order
 * @param exploited the earliest sighting that marks it exploited, or null when none does
 */
public record KnownWhenRecord(List<String> ids, List<SightingRecord> listed, SightingRecord exploited) {

    public KnownWhenRecord {
        ids = List.copyOf(Objects.requireNonNull(ids, "ids"));
        listed = List.copyOf(Objects.requireNonNull(listed, "listed"));
    }
}
