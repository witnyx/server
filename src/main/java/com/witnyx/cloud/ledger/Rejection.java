package com.witnyx.cloud.ledger;

/**
 * Why the ledger did not use a recorded input whose bytes exist (ruling 13; a fetch that produced no bytes is a
 * {@code feeds.Failure} instead). The reason goes into {@code ledger_inputs.reason}; reasons never change.
 */
public enum Rejection {

    /** Not one JSON value in UTF-8, as {@link LedgerJson} reads it. */
    NOT_JSON("not json"),

    /** An object holds the same member twice (ruling 15). */
    DUPLICATE_MEMBER("duplicate member"),

    /** JSON, but not the shape the source's parser reads. */
    UNEXPECTED_SHAPE("unexpected shape"),

    /** A single-body snapshot whose {@code validation} is not {@code ok}. */
    SNAPSHOT_NOT_OK("snapshot not ok"),

    /** An artefact the entry or its manifest names is not in the store. */
    MISSING_ARTEFACT("missing artefact");

    private final String reason;

    Rejection(String reason) {
        this.reason = reason;
    }

    /** The fixed text written to {@code ledger_inputs.reason}. */
    public String reason() {
        return reason;
    }
}
