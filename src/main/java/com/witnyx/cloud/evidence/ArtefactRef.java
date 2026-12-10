package com.witnyx.cloud.evidence;

import com.witnyx.cloud.crypto.Sha256;

import java.util.regex.Pattern;

/** One artefact an evidence entry refers to: a short name and the SHA-256 of its bytes in the artefact store. */
public record ArtefactRef(String name, String sha256) {

    private static final Pattern NAME = Pattern.compile("[a-z0-9][a-z0-9_.-]{0,63}");

    public ArtefactRef {
        if (name == null || !NAME.matcher(name).matches()) {
            throw new IllegalArgumentException("artefact name must match [a-z0-9][a-z0-9_.-]{0,63}");
        }
        if (!Sha256.isHex(sha256)) {
            throw new IllegalArgumentException("artefact sha256 must be 64 lowercase hex characters");
        }
    }
}
