package com.witnyx.cloud.artefact;

/** A stored artefact's bytes no longer hash to its name. The message names the hash only, never the content. */
public class ArtefactCorruptedException extends RuntimeException {

    public ArtefactCorruptedException(String message) {
        super(message);
    }
}
