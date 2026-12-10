package com.witnyx.cloud.dossier;

/**
 * The head of the tenant chain a dossier describes: the last entry before the dossier's own {@code export} entry.
 *
 * @param chain    the chain's id
 * @param headSeq  the head's seq; 0 for an empty chain
 * @param headHash the head's hash; null only when {@code headSeq} is 0
 */
public record ChainRef(long chain, long headSeq, String headHash) {
}
