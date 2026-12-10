package com.witnyx.cloud.artefact;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.util.Optional;

/**
 * A content-addressed, write-once store for artefacts (spec section 5, ruling 4): raw feed bodies and timestamp
 * tokens, named by their SHA-256 as 64 lowercase hex characters. {@link IllegalArgumentException} when a
 * {@code sha256} argument is not such a value.
 */
public interface ArtefactStore {

    /**
     * Stores {@code content} and returns its SHA-256. Idempotent: if the artefact exists, its stored bytes must
     * hash to the same value, otherwise {@link ArtefactCorruptedException}.
     */
    String put(byte[] content);

    /** The artefact's bytes, checked against the hash on every read; empty when absent. */
    Optional<byte[]> get(String sha256);

    boolean exists(String sha256);

    /**
     * The artefact's bytes as a stream, for a reader that must not hold a large artefact in memory (plan C5A,
     * amendment A13); empty when absent. The caller closes the stream and checks the bytes against {@code sha256} as
     * it reads them: a store may stream them unchecked. This default reads the whole artefact through {@link #get},
     * so it is checked first but held in memory; {@link FileArtefactStore} streams from the file.
     */
    default Optional<InputStream> open(String sha256) {
        return get(sha256).map(ByteArrayInputStream::new);
    }
}
