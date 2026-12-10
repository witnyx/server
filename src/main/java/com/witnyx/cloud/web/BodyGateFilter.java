package com.witnyx.cloud.web;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterProperties;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * The body gate (plan C5B1, review rulings R2 and R22): no filter reads a body that its address does not take, and a
 * form body is read only when it is small and says so. Tomcat reads a request's whole body as soon as anything asks
 * for a parameter: it spools a {@code multipart/*} body to the temporary disk and holds a form body
 * ({@code application/x-www-form-urlencoded}) in memory, at its declared length, while the request waits for it.
 * Spring Security's CSRF check and its sign-in filters ask, before any limit has run. So this filter, before every
 * other filter that does any work, lets a body of either kind through only where the application takes one:
 * <ul>
 *   <li>a {@code multipart/*} body only on {@code POST /api/v1/deploys}, the upload (plan C2);</li>
 *   <li>a form body on {@code POST /api/v1/deploys}, where the upload answers {@code 415 not_multipart} itself
 *       without reading it, so the upload contract's answers do not change;</li>
 *   <li>a form body on {@code POST /api/v1/exports}, the web app's export form (plan C5A, ruling 17), only while
 *       {@code witnyx.web.exports-enabled} is on; on {@code POST /ack/{token}}, whose page's button sends an
 *       empty form (plan C3); and, in the demo only, on {@code POST /demo/oidc/authorize} and
 *       {@code POST /demo/oidc/token}, the demo's provider's code form and token request (plan M9c, ruling
 *       M9c-4). On all of these, only a body that declares a {@code Content-Length} of at most
 *       {@value #MAX_FORM_BYTES} bytes. The export form's largest body is under 500 bytes.</li>
 * </ul>
 * Any other body type passes: nothing reads it before the controller that takes it. A body refused here is never
 * touched, and the answer comes at once:
 * <ul>
 *   <li>{@code 415} for a body of either kind where none is taken;</li>
 *   <li>{@code 413} for a form body, where one is taken, that declares more than {@value #MAX_FORM_BYTES} bytes,
 *       or no length at all ({@code Transfer-Encoding: chunked}).</li>
 * </ul>
 * Under {@code /api/v1} other than the upload, the answer is ruling 12's JSON error with {@code bad_request} (the code
 * C5A gives a {@code 415}) and a message of its own; elsewhere, a short plain page. Both carry
 * {@code Cache-Control: no-store}.
 *
 * <p>It decides by the method, the decoded address as {@link ApiErrors#path} gives it with any path parameters left
 * out (as the per-address limits match it), the {@code Content-Type}, read as Tomcat reads it (the part before any
 * {@code ;}, in any case, without the spaces Tomcat skips), and the declared length. A type that only resembles one
 * of the two counts as it, so the gate refuses at least what Tomcat would read. A request with neither a
 * {@code Content-Length} nor a {@code Transfer-Encoding} has no body, and Tomcat reads none.
 *
 * <p>The refusals are logged at most once a minute per status, with their count (amendment A29); never the address,
 * the type or the length.
 *
 * <p>{@link WebSecurity} registers it, at {@link #ORDER}, for requests only, and tells it whether the demo runs.
 */
final class BodyGateFilter implements Filter {

    /** Before the per-address limits (-102), the session cap (-101) and Spring Security (-100). */
    static final int ORDER = SecurityFilterProperties.DEFAULT_FILTER_ORDER - 3;

    /** The longest form body taken anywhere, as its declared length: 4 KiB. */
    static final long MAX_FORM_BYTES = 4096;

    /** The page that answers a body of a type the address does not take, outside the web app's API. */
    static final String REFUSED_PAGE = "This address does not take a body of this content type.\n";

    /** The message of the API's error for a body of a type the address does not take: fixed text. */
    static final String REFUSED_MESSAGE = "this address does not take a body of this content type";

    /** The page that answers a form body that is too long or does not declare its length, outside the API. */
    static final String TOO_LONG_PAGE = "A form body here must declare a Content-Length of at most 4096 bytes.\n";

    /** The message of the API's error for a form body that is too long or does not declare its length. */
    static final String TOO_LONG_MESSAGE = "a form body here must declare a Content-Length of at most 4096 bytes";

    /** The shortest time between two lines about one kind of refusal. */
    static final Duration REFUSAL_LOG_INTERVAL = Duration.ofMinutes(1);

    /** The export form's address ({@link ExportsController#PATH}). */
    private static final String EXPORTS_PATH = ExportsController.PATH;

    /** The acknowledge links' addresses, each {@code /ack/} and one token ({@code AckController}). */
    private static final String ACK_PREFIX = "/ack/";

    /**
     * The demo's provider's code form ({@code DemoOidcController.AUTHORIZE_PATH}): its own copy, since nothing outside
     * the demo's package names that package (plan M9c, ruling M9c-1). {@code BodyGateFilterTest} keeps them equal.
     */
    static final String DEMO_AUTHORIZE_PATH = "/demo/oidc/authorize";

    /** The demo's provider's token request ({@code DemoOidcController.TOKEN_PATH}), as {@link #DEMO_AUTHORIZE_PATH}. */
    static final String DEMO_TOKEN_PATH = "/demo/oidc/token";

    private static final String MULTIPART = "multipart/";
    private static final String FORM = MediaType.APPLICATION_FORM_URLENCODED_VALUE;
    private static final Pattern PATH_PARAMETERS = Pattern.compile(";[^/]*");
    private static final Pattern SPACES = Pattern.compile("[ \t]+");

    private static final Logger log = LoggerFactory.getLogger(BodyGateFilter.class);

    /** What the gate does with a request. */
    enum Verdict {

        /** It passes on: no body of either kind, or one its address takes. */
        PASS,

        /** {@code 415}: a body of either kind where none is taken. */
        TYPE_NOT_TAKEN,

        /** {@code 413}: a form body where one is taken, but longer than allowed or of no declared length. */
        TOO_LONG
    }

    private final boolean exportsEnabled;
    private final boolean demoForms;
    private final byte[] typeError;
    private final byte[] lengthError;
    private final LogPacer typeRefusals;
    private final LogPacer lengthRefusals;

    /**
     * @param json           the application's mapper, which writes the API's error as {@link ApiErrors} does
     * @param clock          the injected clock, which spaces the log lines
     * @param exportsEnabled {@code witnyx.web.exports-enabled}: whether the export address takes a form
     * @param demoForms      whether the demo runs: then its provider's two form addresses take a form
     */
    BodyGateFilter(JsonMapper json, Clock clock, boolean exportsEnabled, boolean demoForms) {
        this.exportsEnabled = exportsEnabled;
        this.demoForms = demoForms;
        this.typeError = json.writeValueAsBytes(
                new ApiError(new ApiError.Body(ApiErrorCode.BAD_REQUEST.code(), REFUSED_MESSAGE)));
        this.lengthError = json.writeValueAsBytes(
                new ApiError(new ApiError.Body(ApiErrorCode.BAD_REQUEST.code(), TOO_LONG_MESSAGE)));
        this.typeRefusals = new LogPacer(clock, REFUSAL_LOG_INTERVAL);
        this.lengthRefusals = new LogPacer(clock, REFUSAL_LOG_INTERVAL);
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest http = (HttpServletRequest) request;
        String path = PATH_PARAMETERS.matcher(ApiErrors.path(http)).replaceAll("");
        Verdict verdict = verdict(http.getMethod(), path, http.getContentType(), http.getContentLengthLong(),
                http.getHeader(HttpHeaders.TRANSFER_ENCODING) != null);
        boolean api = ApiErrors.isApi(path);
        switch (verdict) {
            case PASS -> chain.doFilter(request, response);
            case TYPE_NOT_TAKEN -> {
                long refused = typeRefusals.tick();
                if (refused > 0) {
                    log.warn("web: requests refused 415 with a multipart or form body where none is taken since the "
                            + "last such line: {}", refused);
                }
                refuse((HttpServletResponse) response, HttpStatus.UNSUPPORTED_MEDIA_TYPE,
                        api ? typeError : bytes(REFUSED_PAGE), api);
            }
            case TOO_LONG -> {
                long refused = lengthRefusals.tick();
                if (refused > 0) {
                    log.warn("web: requests refused 413 with a form body over {} bytes or of no declared length since "
                            + "the last such line: {}", MAX_FORM_BYTES, refused);
                }
                refuse((HttpServletResponse) response, HttpStatus.CONTENT_TOO_LARGE,
                        api ? lengthError : bytes(TOO_LONG_PAGE), api);
            }
        }
    }

    /**
     * What the gate does with a request of this method, address (decoded, without path parameters), {@code
     * Content-Type}, declared length ({@code -1} when none is declared) and {@code Transfer-Encoding} (present or
     * not).
     */
    Verdict verdict(String method, String path, String contentType, long contentLength, boolean chunked) {
        String type = typeOnly(contentType);
        boolean multipart = type.startsWith(MULTIPART);
        boolean form = type.startsWith(FORM);
        if (!multipart && !form) {
            return Verdict.PASS;
        }
        if (!"POST".equals(method)) {
            return Verdict.TYPE_NOT_TAKEN;
        }
        if (path.equals(ApiErrors.UPLOAD_PATH)) {
            return Verdict.PASS;
        }
        boolean takesForm = (exportsEnabled && path.equals(EXPORTS_PATH)) || isAckToken(path)
                || (demoForms && (path.equals(DEMO_AUTHORIZE_PATH) || path.equals(DEMO_TOKEN_PATH)));
        if (multipart || !takesForm) {
            return Verdict.TYPE_NOT_TAKEN;
        }
        return chunked || contentLength > MAX_FORM_BYTES ? Verdict.TOO_LONG : Verdict.PASS;
    }

    /** The media type without its parameters, in lower case, without spaces or tabs; empty when there is none. */
    private static String typeOnly(String contentType) {
        if (contentType == null) {
            return "";
        }
        int semicolon = contentType.indexOf(';');
        String type = semicolon < 0 ? contentType : contentType.substring(0, semicolon);
        return SPACES.matcher(type).replaceAll("").toLowerCase(Locale.ROOT);
    }

    /** True for {@code /ack/} and one token, as {@code POST /ack/{token}} matches. */
    private static boolean isAckToken(String path) {
        if (!path.startsWith(ACK_PREFIX)) {
            return false;
        }
        String token = path.substring(ACK_PREFIX.length());
        return !token.isEmpty() && token.indexOf('/') < 0;
    }

    private static byte[] bytes(String page) {
        return page.getBytes(StandardCharsets.UTF_8);
    }

    private static void refuse(HttpServletResponse response, HttpStatus status, byte[] body, boolean api)
            throws IOException {
        response.setStatus(status.value());
        response.setContentType(api ? MediaType.APPLICATION_JSON_VALUE : "text/plain;charset=UTF-8");
        response.setHeader(HttpHeaders.CACHE_CONTROL, CacheControl.noStore().getHeaderValue());
        response.setContentLength(body.length);
        response.getOutputStream().write(body);
    }
}
