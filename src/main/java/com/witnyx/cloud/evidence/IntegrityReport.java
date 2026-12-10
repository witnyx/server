package com.witnyx.cloud.evidence;

import java.util.List;
import java.util.Objects;

/**
 * The result of {@link EvidenceIntegrity#check()} (plan C4, ruling 15).
 *
 * @param chains         one verification per chain of {@code evidence_chains}, in chain ID order
 * @param anchors        the first problem of each anchor that failed, in anchor ID order; empty when none failed
 * @param anchorsChecked the number of anchors checked, failed or not
 */
public record IntegrityReport(List<ChainVerification> chains, List<AnchorProblem> anchors, int anchorsChecked) {

    public IntegrityReport {
        chains = List.copyOf(chains);
        anchors = List.copyOf(anchors);
    }

    /** True when every chain is intact and no anchor failed. */
    public boolean ok() {
        return anchors.isEmpty() && chains.stream().allMatch(ChainVerification::intact);
    }

    /**
     * The first problem found with one anchor. {@code problem} is one of these fixed words, checked in this order:
     * <ul>
     *   <li>{@code leaves do not give the root}: the leaves are not numbered 0 to {@code tree_size - 1}, or their
     *       tree hash is not the stored root;</li>
     *   <li>{@code leaf entry missing}: no stored entry at a leaf's chain and seq;</li>
     *   <li>{@code leaf hash mismatch}: that entry's stored hash is not the leaf's;</li>
     *   <li>{@code token missing}: the artefact {@code token_sha256} names is absent;</li>
     *   <li>{@code token unreadable}: it does not hash to its name, or does not parse as an RFC 3161 token;</li>
     *   <li>{@code imprint mismatch}: the token's message imprint is not the stored root as a SHA-256 imprint;</li>
     *   <li>{@code gen time mismatch}: the token's {@code genTime} is not the stored {@code gen_time};</li>
     *   <li>{@code signature invalid}: the token carries no readable signer certificate, that certificate lacks
     *       the critical timeStamping extended key usage, or the token's signature does not verify with it;</li>
     *   <li>{@code certificate chain missing}: {@code trust_sha256} is set and its artefact is absent;</li>
     *   <li>{@code certificate not trusted}: the signer certificate does not chain to a certificate of that
     *       artefact at the token's {@code genTime}, or the artefact holds none it can read.</li>
     * </ul>
     */
    public record AnchorProblem(long anchor, String problem) {

        public AnchorProblem {
            Objects.requireNonNull(problem, "problem");
        }
    }
}
