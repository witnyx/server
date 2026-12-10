package com.witnyx.cloud.evidence;

/**
 * The result of {@link EvidenceLog#verify(long)}.
 *
 * <p>{@code entriesChecked} counts the entries that passed every check before the first problem (all of them
 * when intact). {@code firstBadSeq} and {@code problem} are null when intact. {@code problem} is one of these
 * fixed strings, checked in this order for each entry:
 * <ul>
 *   <li>{@code seq gap}: the next stored entry is not the next seq; {@code firstBadSeq} is the missing seq;</li>
 *   <li>{@code hash mismatch}: the stored hash is not the SHA-256 of the stored canonical text;</li>
 *   <li>{@code not canonical}: the stored text is not JSON, or not in RFC 8785 form;</li>
 *   <li>{@code field mismatch}: the text lacks or adds a key, or disagrees with the chain or a stored column
 *       (seq, type, recorded_at, prev_hash);</li>
 *   <li>{@code prev mismatch}: the entry's prev is not the previous entry's hash (64 zeros for seq 1);</li>
 *   <li>{@code head mismatch}, after the last entry: the chain row's head is not the last entry;
 *       {@code firstBadSeq} is the first seq at which they disagree.</li>
 * </ul>
 */
public record ChainVerification(long chainId, boolean intact, long entriesChecked, Long firstBadSeq, String problem) {
}
