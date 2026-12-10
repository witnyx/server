package com.witnyx.cloud.web;

/**
 * The body of every error answer under {@code /api/v1} (plan C5A, ruling 12):
 * {@code {"error":{"code":"...","message":"..."}}}. Both members are fixed text from {@link ApiErrorCode} or an
 * {@link ApiException}'s factory.
 *
 * @param error the code and its message
 */
public record ApiError(Body error) {

    /**
     * @param code    one of the codes of {@link ApiErrorCode}
     * @param message fixed text; never outside text
     */
    public record Body(String code, String message) {
    }
}
