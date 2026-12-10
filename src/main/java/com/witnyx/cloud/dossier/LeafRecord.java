package com.witnyx.cloud.dossier;

import java.util.List;
import java.util.Objects;

/**
 * One leaf of an anchor: a chain's head when the anchor was made, and its Merkle proof. A proof carries hashes
 * only (spec section 6.2).
 *
 * @param chain     the chain's id
 * @param seq       the head's seq
 * @param entryHash the head's hash
 * @param index     the leaf's index in the tree
 * @param proof     the inclusion proof's hashes, in order
 */
public record LeafRecord(long chain, long seq, String entryHash, int index, List<String> proof) {

    public LeafRecord {
        Objects.requireNonNull(entryHash, "entryHash");
        proof = List.copyOf(Objects.requireNonNull(proof, "proof"));
    }
}
