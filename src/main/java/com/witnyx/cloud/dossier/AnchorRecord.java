package com.witnyx.cloud.dossier;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * One anchor a dossier names (ruling 5), with the leaves of the chains the dossier holds.
 *
 * @param id        the anchor's id
 * @param root      the Merkle root the token timestamps
 * @param treeSize  the tree size, from {@code anchors.tree_size}
 * @param provider  the timestamp provider's name
 * @param qualified that provider's {@code qualified} flag
 * @param genTime   the token's time
 * @param token     the SHA-256 of the DER-encoded token
 * @param trust     the SHA-256 of the provider's certificate chain, or null when the anchor has none
 * @param leaves    the leaves of the dossier's chains, in index order, each with its proof
 */
public record AnchorRecord(
        long id,
        String root,
        int treeSize,
        String provider,
        boolean qualified,
        Instant genTime,
        String token,
        String trust,
        List<LeafRecord> leaves) {

    public AnchorRecord {
        Objects.requireNonNull(root, "root");
        Objects.requireNonNull(provider, "provider");
        genTime = Dossier.millis(Objects.requireNonNull(genTime, "genTime"));
        Objects.requireNonNull(token, "token");
        leaves = List.copyOf(Objects.requireNonNull(leaves, "leaves"));
    }
}
