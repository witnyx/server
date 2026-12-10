package com.witnyx.cloud.evidence;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * One entry of an evidence chain (spec section 6.1, ruling 5). {@code canonical} is the exact RFC 8785 text that
 * was hashed: an object with the keys {@code v} (always 1), {@code chain}, {@code tenant}, {@code seq},
 * {@code type}, {@code recordedAt}, {@code actor}, {@code subject}, {@code artefacts} and {@code prev}, and
 * {@code hash = Sha256.hex(UTF-8 bytes of canonical)}. {@code tenant} is null on the system chain, otherwise a
 * lowercase UUID. {@code subject} and {@code artefacts} are read back from the canonical text, so integers in the
 * subject are {@link Long}.
 */
public record EvidenceEntry(
        long chainId,
        String tenant,
        long seq,
        EvidenceType type,
        Instant recordedAt,
        String actor,
        Map<String, Object> subject,
        List<ArtefactRef> artefacts,
        String prevHash,
        String hash,
        String canonical) {

    /** The {@code prev} of every chain's first entry: 64 zeros. */
    public static final String GENESIS_PREV = "0".repeat(64);

    public EvidenceEntry {
        subject = Collections.unmodifiableMap(new LinkedHashMap<>(subject));
        artefacts = List.copyOf(artefacts);
    }
}
