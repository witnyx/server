package com.witnyx.cloud.dossier;

/**
 * The anchors that cover one cited entry (ruling 5); the two may be the same anchor.
 *
 * @param chain           the entry's chain
 * @param seq             the entry's seq
 * @param anchor          the first anchor covering the entry, or null when none covers it yet
 * @param qualifiedAnchor the first qualified anchor covering the entry, or null when none does
 */
public record EntryAnchoring(long chain, long seq, Long anchor, Long qualifiedAnchor) {
}
