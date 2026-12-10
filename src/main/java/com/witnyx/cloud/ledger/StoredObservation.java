package com.witnyx.cloud.ledger;

import java.util.Objects;

/**
 * An observation as the ledger holds it.
 *
 * @param id          the row's ID; among rows of equal {@code asOf}, the one written first has the lower ID
 * @param observation what was said
 * @param systemSeq   the system-chain entry it was derived from
 */
public record StoredObservation(long id, Observation observation, long systemSeq) {

    public StoredObservation {
        Objects.requireNonNull(observation, "observation");
    }
}
