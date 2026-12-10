package com.witnyx.cloud.web;

import java.util.Objects;

/**
 * A refusal by an API controller, answered by {@link ApiErrors} with its code's status and its message (plan C5A,
 * amendment A20). Only the factories make one, so every message is fixed text: it never names outside text.
 */
public class ApiException extends RuntimeException {

    private final ApiErrorCode code;

    private ApiException(ApiErrorCode code, String message) {
        super(Objects.requireNonNull(message, "message"));
        this.code = Objects.requireNonNull(code, "code");
    }

    /** {@code 404 not_found}: no such thing in the session's tenant, which is also the answer for another tenant's. */
    public static ApiException notFound() {
        return new ApiException(ApiErrorCode.NOT_FOUND, ApiErrorCode.NOT_FOUND.message());
    }

    /**
     * {@code 400 bad_request}, with a message written for the rule the request broke.
     *
     * @param fixedMessage fixed text naming the rule; never what the request sent
     */
    public static ApiException badRequest(String fixedMessage) {
        return new ApiException(ApiErrorCode.BAD_REQUEST, fixedMessage);
    }

    /** {@code 409 name_taken}: the tenant already has something by that name. */
    public static ApiException nameTaken() {
        return new ApiException(ApiErrorCode.NAME_TAKEN, ApiErrorCode.NAME_TAKEN.message());
    }

    /** {@code 409 beta_full}: a sign-up found a cap reached (plan M7). */
    public static ApiException betaFull() {
        return new ApiException(ApiErrorCode.BETA_FULL, ApiErrorCode.BETA_FULL.message());
    }

    /** {@code 409 sign_in_again}: a sign-up found the account linked, or the address invited (plan M7). */
    public static ApiException signInAgain() {
        return new ApiException(ApiErrorCode.SIGN_IN_AGAIN, ApiErrorCode.SIGN_IN_AGAIN.message());
    }

    /** {@code 409 versions_changed}: a sign-up accepted versions other than the current ones (plan M7). */
    public static ApiException versionsChanged() {
        return new ApiException(ApiErrorCode.VERSIONS_CHANGED, ApiErrorCode.VERSIONS_CHANGED.message());
    }

    /** {@code 503 busy}: the request may succeed if it is sent again shortly. */
    public static ApiException busy() {
        return new ApiException(ApiErrorCode.BUSY, ApiErrorCode.BUSY.message());
    }

    /** {@code 503 integrity}: the evidence did not pass its check, so the request did nothing. */
    public static ApiException integrity() {
        return new ApiException(ApiErrorCode.INTEGRITY, ApiErrorCode.INTEGRITY.message());
    }

    /** The code, which also gives the HTTP status. */
    public ApiErrorCode code() {
        return code;
    }
}
