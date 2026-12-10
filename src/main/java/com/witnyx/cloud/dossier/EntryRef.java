package com.witnyx.cloud.dossier;

import java.time.Instant;
import java.util.Objects;

/**
 * One evidence entry a statement cites.
 *
 * @param chain      the chain's id
 * @param seq        the entry's seq in that chain
 * @param hash       the entry's hash
 * @param recordedAt the entry's {@code recordedAt}, the service's own time
 */
public record EntryRef(long chain, long seq, String hash, Instant recordedAt) {

    public EntryRef {
        Objects.requireNonNull(hash, "hash");
        recordedAt = Dossier.millis(Objects.requireNonNull(recordedAt, "recordedAt"));
    }
}
