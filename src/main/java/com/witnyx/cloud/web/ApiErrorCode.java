package com.witnyx.cloud.web;

/**
 * The error codes of the web app's API under {@code /api/v1} (plan C5A, ruling 12 and amendment A17), with their
 * HTTP status and a fixed message. Codes are wire format: the web app reads them. A message is fixed text written
 * here; it never names outside text. The upload endpoint, {@code POST /api/v1/deploys}, keeps its own codes
 * ({@code IngestError}).
 */
public enum ApiErrorCode {

    UNAUTHENTICATED(401, "unauthenticated", "sign in first: this address needs a signed-in session"),
    CSRF(403, "csrf", "the request's CSRF token is missing or does not match its cookie"),
    NOT_FOUND(404, "not_found", "nothing is here"),
    METHOD_NOT_ALLOWED(405, "method_not_allowed", "this method is not allowed at this address"),
    NOT_ACCEPTABLE(406, "not_acceptable", "this address answers application/json only"),
    BAD_REQUEST(400, "bad_request", "the request is not valid"),
    NAME_TAKEN(409, "name_taken", "the name is already taken"),
    BETA_FULL(409, "beta_full", "the beta is full for now"),
    LIMIT_REACHED(409, "limit_reached", "a limit of this server is reached"),
    SIGN_IN_AGAIN(409, "sign_in_again", "this account can sign in: sign in again"),
    VERSIONS_CHANGED(409, "versions_changed", "the documents' versions changed: read them again"),
    BUSY(503, "busy", "the service is busy; try again shortly"),
    HISTORY_TOO_LARGE(503, "history_too_large", "this workspace's history is larger than this server reads at once; "
            + "the operator can raise witnyx.limits.max-history-entries"),
    INTEGRITY(503, "integrity", "the evidence did not pass its integrity check, so nothing was done"),
    INTERNAL(500, "internal", "an internal error stopped the request");

    private final int status;
    private final String code;
    private final String message;

    ApiErrorCode(int status, String code, String message) {
        this.status = status;
        this.code = code;
        this.message = message;
    }

    /** The HTTP status of the error answer. */
    public int status() {
        return status;
    }

    /** The {@code error.code} of the error answer. */
    public String code() {
        return code;
    }

    /** The default {@code error.message}: fixed text. */
    public String message() {
        return message;
    }

    /**
     * The code for an HTTP status that Spring MVC or Tomcat chose: {@code 401}, {@code 404}, {@code 405},
     * {@code 406} and {@code 503} keep their own code, any other client error is {@link #BAD_REQUEST} and anything
     * else is {@link #INTERNAL}.
     */
    public static ApiErrorCode forStatus(int status) {
        return switch (status) {
            case 401 -> UNAUTHENTICATED;
            case 404 -> NOT_FOUND;
            case 405 -> METHOD_NOT_ALLOWED;
            case 406 -> NOT_ACCEPTABLE;
            case 503 -> BUSY;
            default -> status >= 400 && status < 500 ? BAD_REQUEST : INTERNAL;
        };
    }
}
