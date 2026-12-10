package com.witnyx.cloud.ingest;

/**
 * The error codes of the upload contract (version 1), with their HTTP status and a fixed message. Codes are wire
 * format: plan U's CLI reads them, so they never change. A message is fixed text written here; it never quotes what
 * the customer sent (ruling 11). {@link #METADATA_INVALID} and {@link #TOO_LARGE} are also thrown with a message
 * written for the rule or the part (see {@link IngestException}). {@link #RATE_LIMITED}'s own message is for the key's
 * hourly uploads; its two other causes, the client's address and the server's upload cap, have messages of their own
 * in {@link IngestErrors} (plan C5B1, amendment A9).
 */
public enum IngestError {

    UNAUTHORIZED(401, "unauthorized", "a valid API key is required: Authorization: Bearer <key>"),
    NOT_MULTIPART(415, "not_multipart", "the request must be multipart/form-data"),
    UNKNOWN_PART(400, "unknown_part", "only the parts metadata, sbom and report are accepted"),
    METADATA_MISSING(400, "metadata_missing", "the metadata part is required"),
    SBOM_MISSING(400, "sbom_missing", "the sbom part is required"),
    METADATA_INVALID(400, "metadata_invalid", "the metadata part breaks a rule of the upload contract"),
    SBOM_NOT_PARSED(400, "sbom_not_parsed", "the SBOM could not be parsed"),
    SBOM_UNSUPPORTED(400, "sbom_unsupported",
            "the SBOM is not CycloneDX (JSON or XML) or SPDX 2.2 or 2.3 JSON"),
    SBOM_EMPTY(400, "sbom_empty", "the SBOM lists no components"),
    REPORT_NOT_JSON(400, "report_not_json", "the report is not one JSON value in UTF-8 without duplicate members"),
    REPORT_NOT_V1(400, "report_not_v1", "the report is not a witnyx report v1"),
    REPORT_SBOM_MISMATCH(400, "report_sbom_mismatch",
            "the report's sbom.sha256 is not the SHA-256 of the uploaded SBOM"),
    TOO_LARGE(413, "too_large", "a part is larger than its cap"),
    RATE_LIMITED(429, "rate_limited", "this API key has reached its uploads for the last hour"),
    INTERNAL(500, "internal", "an internal error stopped the upload; nothing was recorded");

    private final int status;
    private final String code;
    private final String message;

    IngestError(int status, String code, String message) {
        this.status = status;
        this.code = code;
        this.message = message;
    }

    /** The HTTP status of the error response. */
    public int status() {
        return status;
    }

    /** The {@code error.code} of the error response. */
    public String code() {
        return code;
    }

    /** The default {@code error.message}: fixed text. */
    public String message() {
        return message;
    }
}
