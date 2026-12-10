package com.witnyx.cloud.anchor;

import java.time.Instant;
import java.util.List;

/**
 * One anchor (spec section 6.2): an RFC 9162 Merkle tree over chain heads, and an RFC 3161 token on its root.
 * Every entry of a leaf's chain up to the leaf's seq existed no later than {@code genTime}.
 *
 * @param id          the anchor's ID; anchors are numbered in the order they were written
 * @param createdAt   this server's clock when the anchor was written
 * @param root        the tree hash, as 64 lowercase hex characters; the token's message imprint is these 32 bytes
 * @param treeSize    the number of leaves. Proofs take it from here, because an inclusion proof does not bind it.
 * @param provider    the name of the provider that signed the token
 * @param qualified   that provider's {@code qualified} flag
 * @param genTime     the token's {@code genTime}
 * @param tokenSha256 the artefact that holds the DER-encoded token
 * @param trustSha256 the artefact that holds the provider's {@code trust-pem} bytes as configured when the token
 *                    was checked (the certificates a verifier passes to {@code openssl ts -verify -CAfile}), or
 *                    {@code null} when the provider had no {@code trust-pem}
 * @param leaves      the leaves the caller can see, ordered by index: inside a tenant's scope, its own chain's and the
 *                    system chain's
 */
public record Anchor(
        long id, Instant createdAt, String root, int treeSize, String provider, boolean qualified, Instant genTime,
        String tokenSha256, String trustSha256, List<AnchorLeaf> leaves) {

    public Anchor {
        leaves = List.copyOf(leaves);
    }
}
