package com.witnyx.cloud.anchor;

/**
 * One leaf of an anchor's Merkle tree: the head of one chain when the anchor was made (ruling 7). The leaf data is
 * the 32 bytes of {@code entryHash}.
 *
 * @param index     the leaf's position in the tree; leaves are ordered by chain ID
 * @param chainId   the evidence chain
 * @param seq       the chain's head seq
 * @param entryHash the hash of the entry at {@code seq}, as 64 lowercase hex characters
 */
public record AnchorLeaf(int index, long chainId, long seq, String entryHash) {
}
