package com.witnyx.cloud.ingest;

import java.util.Objects;

/**
 * An upload refused with one of the contract's error codes. The message is fixed text written in code, never
 * anything the customer sent, and the exception has no cause, so no other message (such as the core's, which can
 * quote the SBOM) travels with it. {@code field} names a metadata member from the contract's list and is set only
 * for {@link IngestError#METADATA_INVALID}.
 */
public class IngestException extends RuntimeException {

    private final IngestError error;
    private final String field;

    /** The error with its default message and no field. */
    public IngestException(IngestError error) {
        this(error, null, Objects.requireNonNull(error, "error").message());
    }

    /**
     * The error with a message written for one rule or part.
     *
     * @throws IllegalArgumentException for a field on any error but {@link IngestError#METADATA_INVALID}
     */
    public IngestException(IngestError error, String field, String message) {
        super(Objects.requireNonNull(message, "message"));
        this.error = Objects.requireNonNull(error, "error");
        if (field != null && error != IngestError.METADATA_INVALID) {
            throw new IllegalArgumentException("only metadata_invalid names a field");
        }
        this.field = field;
    }

    public IngestError error() {
        return error;
    }

    /** The metadata member that broke a rule, such as {@code gaps[3].reason}, or null. */
    public String field() {
        return field;
    }
}
