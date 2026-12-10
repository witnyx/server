package com.witnyx.cloud.ingest;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The upload contract's error answers for {@link DeployController}:
 * {@code {"error": {"code": ..., "message": ..., "field": ...}}} as {@code application/json}. The code and the
 * message are fixed text from {@link IngestError} or the throwing code, and {@code field} is a member name from the
 * contract's list or null, so no answer quotes what the client sent (ruling 11).
 *
 * <p>Anything but an {@link IngestException} is {@code 500 internal}. It is logged by its class name only: a
 * message, a cause or a stack trace could quote the upload.
 */
@RestControllerAdvice(assignableTypes = DeployController.class)
public class IngestErrors {

    /**
     * The message of a {@code 429} when the client's address sent too many unknown or revoked keys in its hour
     * (plan C5B1, ruling 6 and amendment A9).
     */
    static final String ADDRESS_LIMITED =
            "too many uploads from this address had an unknown or revoked API key in the last hour";

    /**
     * The message of a {@code 429} when the server already receives or parses as many uploads as it allows at once,
     * or this tenant's share of them, or when key lookups in progress from the client's address fill its count of
     * refused keys (plan C5B1, ruling 7, amendments A9 and A10 and review rulings R6 and R14).
     */
    static final String UPLOADS_BUSY = "the server is busy with other uploads; try again in a few seconds";

    /**
     * The messages of a {@code 413 too_large} for a part that holds more values than the service accepts, whatever
     * its size in bytes (plan C5B1, rulings W15 and W20). Each names its part; {@code field} stays null, as the
     * contract has it for every code but {@code metadata_invalid}.
     */
    static final String METADATA_TOO_MANY_VALUES = "the metadata holds more values than the service accepts";
    static final String SBOM_TOO_MANY_VALUES = "the SBOM holds more values than the service accepts";
    static final String REPORT_TOO_MANY_VALUES = "the report holds more values than the service accepts";

    private static final Logger log = LoggerFactory.getLogger(IngestErrors.class);

    /** A refusal with one of the contract's codes. */
    @ExceptionHandler(IngestException.class)
    ResponseEntity<Map<String, Object>> refused(IngestException e) {
        return response(e);
    }

    /** Anything else. It may fail before or after the upload was recorded (a client that hung up), so the log claims neither. */
    @ExceptionHandler(Exception.class)
    ResponseEntity<Map<String, Object>> failed(Exception e) {
        log.error("ingest: an upload failed with {}; answered internal", e.getClass().getName());
        return response(new IngestException(IngestError.INTERNAL));
    }

    /** {@code 429 rate_limited} with {@code Retry-After}, the whole seconds until the key may upload again. */
    static ResponseEntity<Map<String, Object>> rateLimited(long retryAfterSeconds) {
        return rateLimited(retryAfterSeconds, IngestError.RATE_LIMITED.message());
    }

    /**
     * {@code 429 rate_limited} with {@code Retry-After} in whole seconds and the fixed {@code message} of its cause:
     * {@link IngestError#RATE_LIMITED}'s own for the key's hourly uploads, {@link #ADDRESS_LIMITED} or
     * {@link #UPLOADS_BUSY} (plan C5B1, amendment A9). The same code and the same shape as every other refusal.
     */
    static ResponseEntity<Map<String, Object>> rateLimited(long retryAfterSeconds, String message) {
        return ResponseEntity.status(IngestError.RATE_LIMITED.status())
                .header(HttpHeaders.RETRY_AFTER, Long.toString(retryAfterSeconds))
                .contentType(MediaType.APPLICATION_JSON)
                .body(body(new IngestException(IngestError.RATE_LIMITED, null, message)));
    }

    /**
     * The refusal of a part ({@code metadata}, {@code sbom} or {@code report}) that holds more values than the
     * service accepts: {@code 413 too_large} with the part's own message and no {@code field}.
     */
    static IngestException tooManyValues(String part) {
        String message = switch (part) {
            case DeployController.METADATA -> METADATA_TOO_MANY_VALUES;
            case DeployController.SBOM -> SBOM_TOO_MANY_VALUES;
            case DeployController.REPORT -> REPORT_TOO_MANY_VALUES;
            default -> throw new IllegalArgumentException("not a part of the upload");
        };
        return new IngestException(IngestError.TOO_LARGE, null, message);
    }

    /** The error's answer; a {@code 401} also names the scheme it wants, as HTTP requires. */
    static ResponseEntity<Map<String, Object>> response(IngestException e) {
        ResponseEntity.BodyBuilder answer = ResponseEntity.status(e.error().status())
                .contentType(MediaType.APPLICATION_JSON);
        if (e.error() == IngestError.UNAUTHORIZED) {
            answer.header(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        }
        return answer.body(body(e));
    }

    private static Map<String, Object> body(IngestException e) {
        Map<String, Object> error = new LinkedHashMap<>();
        error.put("code", e.error().code());
        error.put("message", e.getMessage());
        error.put("field", e.field());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", error);
        return body;
    }
}
