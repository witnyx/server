package com.witnyx.cloud.web;

import com.witnyx.cloud.dossier.HistoryTooLargeException;
import com.witnyx.cloud.tenant.LimitReachedException;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.TypeMismatchException;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.csrf.CsrfException;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.util.UriUtils;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;

/**
 * The JSON errors of the web app's API (plan C5A, ruling 12): {@link ApiError}, with {@code Cache-Control: no-store}.
 * No answer under {@code /api/v1} is Spring Boot's own error answer, except the upload's (amendment A2). Four ways
 * in:
 * <ul>
 *   <li>a failure in a controller of this package, as the controller advice;</li>
 *   <li>a request the web chain does not let through, as its entry point ({@link #commence}): {@code 401
 *       unauthenticated} under {@code /api/v1}, never a redirect, and {@code 404 not_found} anywhere else;</li>
 *   <li>a request the web chain refuses, as its access-denied handler ({@link #handle}): {@code 403 csrf} for a
 *       missing or wrong CSRF token, {@code 404 not_found} for anything else;</li>
 *   <li>an error that Spring MVC or Tomcat hands to Spring Boot's error page ({@link #answerErrorDispatch}).</li>
 * </ul>
 * A failure is logged by its class name only: a message, a cause or a stack trace could quote outside text. An
 * address is always read decoded, as Spring MVC routes it and the web chain's rules match it ({@link #path}).
 */
@RestControllerAdvice(basePackages = "com.witnyx.cloud.web")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class ApiErrors implements AuthenticationEntryPoint, AccessDeniedHandler {

    /** The upload contract's endpoint keeps its own errors and, outside them, Spring Boot's (plan C2). */
    static final String UPLOAD_PATH = "/api/v1/deploys";

    private static final String API_PATH = "/api/v1";
    private static final Logger log = LoggerFactory.getLogger(ApiErrors.class);

    /** The shortest time between two lines about one kind of refusal. */
    static final Duration REFUSAL_LOG_INTERVAL = Duration.ofMinutes(1);

    private final JsonMapper json;
    private final LogPacer historyRefusals;
    private final LogPacer limitRefusals;

    /**
     * @param json  the JSON mapper
     * @param clock the injected clock, which spaces the log lines of the two refusals that have one
     */
    public ApiErrors(JsonMapper json, Clock clock) {
        this.json = json;
        this.historyRefusals = new LogPacer(clock, REFUSAL_LOG_INTERVAL);
        this.limitRefusals = new LogPacer(clock, REFUSAL_LOG_INTERVAL);
    }

    /** A refusal with one of the API's codes. */
    @ExceptionHandler(ApiException.class)
    ResponseEntity<ApiError> refused(ApiException e) {
        return answer(e.code(), e.getMessage());
    }

    /**
     * A history over {@code witnyx.limits.max-history-entries}, refused by the reader before it read anything (plan
     * M9d, scan F1): {@code 503 history_too_large} on every route that reads the history. The log line is paced, at
     * most one a minute with the count since the last, and holds the tenant's id and numbers only, as the review of
     * the scan asked.
     */
    @ExceptionHandler(HistoryTooLargeException.class)
    ResponseEntity<ApiError> historyTooLarge(HistoryTooLargeException e) {
        long refused = historyRefusals.tick();
        if (refused > 0) {
            log.warn("web: the history of tenant {} has {} entries, more than witnyx.limits.max-history-entries ({}); "
                    + "requests answered 503 history_too_large since the last such line: {}",
                    e.tenant(), e.entries(), e.limit(), refused);
        }
        return answer(ApiErrorCode.HISTORY_TOO_LARGE, ApiErrorCode.HISTORY_TOO_LARGE.message());
    }

    /**
     * A cap of {@code witnyx.limits} that a services or keys request found reached (plan M9d, scan F13 and F14):
     * {@code 409 limit_reached}, with the exception's fixed message. The log line is paced like the one above and
     * holds the tenant's id, the count, the limit and the setting only.
     */
    @ExceptionHandler(LimitReachedException.class)
    ResponseEntity<ApiError> limitReached(LimitReachedException e) {
        long refused = limitRefusals.tick();
        if (refused > 0) {
            log.warn("web: tenant {} has {} of the {} its limit allows ({}); requests answered 409 limit_reached "
                    + "since the last such line: {}", e.tenant(), e.count(), e.limit(), e.setting(), refused);
        }
        return answer(ApiErrorCode.LIMIT_REACHED, e.getMessage());
    }

    /** A body or a parameter that cannot be read as what the controller takes. */
    @ExceptionHandler({HttpMessageNotReadableException.class, TypeMismatchException.class})
    ResponseEntity<ApiError> unreadable(Exception e) {
        return answer(ApiErrorCode.BAD_REQUEST, ApiErrorCode.BAD_REQUEST.message());
    }

    /** A sign-in that is no longer valid, found by a controller. */
    @ExceptionHandler(AuthenticationException.class)
    ResponseEntity<ApiError> unauthenticated(AuthenticationException e) {
        return answer(ApiErrorCode.UNAUTHENTICATED, ApiErrorCode.UNAUTHENTICATED.message());
    }

    /** A refusal found by a controller: answered as the web chain answers it. */
    @ExceptionHandler(AccessDeniedException.class)
    ResponseEntity<ApiError> denied(AccessDeniedException e) {
        ApiErrorCode code = e instanceof CsrfException ? ApiErrorCode.CSRF : ApiErrorCode.NOT_FOUND;
        return answer(code, code.message());
    }

    /**
     * Anything else. Spring MVC's own refusals carry their status ({@link ErrorResponse}), which keeps its code; any
     * other failure is {@code 500 internal}, logged by its class name.
     */
    @ExceptionHandler(Exception.class)
    ResponseEntity<ApiError> failed(Exception e) {
        if (e instanceof ErrorResponse refusal) {
            ApiErrorCode code = ApiErrorCode.forStatus(refusal.getStatusCode().value());
            return answer(code, code.message());
        }
        log.error("web: a request failed with {}; answered internal", e.getClass().getName());
        return answer(ApiErrorCode.INTERNAL, ApiErrorCode.INTERNAL.message());
    }

    /** The web chain's entry point: {@code 401} under {@code /api/v1}, never a redirect; {@code 404} elsewhere. */
    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException authException) throws IOException {
        write(response, isApi(path(request)) ? ApiErrorCode.UNAUTHENTICATED : ApiErrorCode.NOT_FOUND);
    }

    /** The web chain's access-denied handler: {@code 403 csrf} for the CSRF check, {@code 404} for anything else. */
    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response,
                       AccessDeniedException accessDeniedException) throws IOException {
        write(response, accessDeniedException instanceof CsrfException ? ApiErrorCode.CSRF : ApiErrorCode.NOT_FOUND);
    }

    /**
     * Answers an error dispatch for an address under {@code /api/v1} (other than the upload's) with the code for its
     * status, in place of Spring Boot's error answer: Spring MVC's refusals before a controller is chosen (an unknown
     * address, a method the address does not take) and Tomcat's (such as {@code TRACE}). The failed request's
     * address is the raw one Tomcat keeps for the error page, so it is decoded first.
     *
     * @return true when it answered; false leaves the request to Spring Boot's error answer
     */
    boolean answerErrorDispatch(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (request.getDispatcherType() != DispatcherType.ERROR
                || !(request.getAttribute(RequestDispatcher.ERROR_REQUEST_URI) instanceof String uri)
                || !uri.startsWith(request.getContextPath())
                || !isApi(decoded(uri.substring(request.getContextPath().length())))) {
            return false;
        }
        Object status = request.getAttribute(RequestDispatcher.ERROR_STATUS_CODE);
        write(response, ApiErrorCode.forStatus(status instanceof Integer code ? code : 500));
        return true;
    }

    /** Writes the error for {@code code} with its own message, unless the answer has already begun. */
    void write(HttpServletResponse response, ApiErrorCode code) throws IOException {
        if (response.isCommitted()) {
            return;
        }
        byte[] body = json.writeValueAsBytes(new ApiError(new ApiError.Body(code.code(), code.message())));
        response.setStatus(code.status());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setHeader(HttpHeaders.CACHE_CONTROL, CacheControl.noStore().getHeaderValue());
        response.setContentLength(body.length);
        response.getOutputStream().write(body);
    }

    /**
     * The address of {@code request} within the application, decoded: the servlet path and the path info, as Spring
     * MVC routes the request and the web chain's rules match it. Never the raw request URI, in which
     * {@code /%61pi/v1/services} is not the API although it reaches the API's controllers (plan C5A, R1).
     */
    static String path(HttpServletRequest request) {
        String info = request.getPathInfo();
        return request.getServletPath() + (info == null ? "" : info);
    }

    /**
     * True for {@code /api/v1} and every address under it, except the upload's, given a decoded address. Path
     * parameters (from a semicolon to the next slash) are ignored, as Tomcat ignores them: {@code /api/v1/deploys;x}
     * is the upload's address too.
     */
    static boolean isApi(String path) {
        String bare = path.replaceAll(";[^/]*", "");
        return !bare.equals(UPLOAD_PATH) && (bare.equals(API_PATH) || bare.startsWith(API_PATH + "/"));
    }

    /** {@code raw} with its percent signs decoded as UTF-8; unchanged when it is not a valid encoding. */
    private static String decoded(String raw) {
        try {
            return UriUtils.decode(raw, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException notEncoded) {
            return raw;
        }
    }

    private static ResponseEntity<ApiError> answer(ApiErrorCode code, String message) {
        return ResponseEntity.status(code.status())
                .contentType(MediaType.APPLICATION_JSON)
                .cacheControl(CacheControl.noStore())
                .body(new ApiError(new ApiError.Body(code.code(), message)));
    }
}
