package com.witnyx.cloud.demo;

import com.witnyx.cloud.demo.DemoOidcProvider.Approval;
import com.witnyx.cloud.demo.DemoOidcProvider.Begin;
import com.witnyx.cloud.demo.DemoOidcProvider.TokenAnswer;
import com.witnyx.cloud.web.WebProperties;
import org.jspecify.annotations.Nullable;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;

import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * The demo's OIDC provider at its own addresses (plan M9c, rulings M9c-2 and M9c-4): the form that asks for the code,
 * the code posted to it, the token request and the key set. It turns {@link DemoOidcProvider}'s answers into pages and
 * responses.
 * <ul>
 *   <li>A request the sign-in sends gets the form, which holds only the request's id. A wrong code gets the form
 *       again with a notice; the right one a redirect to the exact redirect address, with {@code code} and
 *       {@code state}. A bad request, and one that is unknown, used or expired, gets {@code 400} and a page with a
 *       link to the demo, never a redirect to its {@code redirect_uri}. Too many waiting gets {@code 503}.</li>
 *   <li>The pages are plain HTML with no script and no style; the only text in them that is not fixed is the request's
 *       id and the base URL, both escaped.</li>
 *   <li>Every answer is written here, never through an exception or an error dispatch, so the demo's chain
 *       ({@link DemoWebConfig#demoChain}) gives each one its headers and none sets a cookie.</li>
 * </ul>
 * It logs nothing about a request, and never passes a request id, a code or a token to a log or an exception.
 */
@RestController
@Profile("demo")
public class DemoOidcController {

    /** The form that asks for the code ({@code GET}), and where it is posted ({@code POST}). */
    public static final String AUTHORIZE_PATH = "/demo/oidc/authorize";

    /** The token request, from the server's own sign-in. */
    public static final String TOKEN_PATH = "/demo/oidc/token";

    /** The key that signs the ID tokens. */
    public static final String JWKS_PATH = "/demo/oidc/jwks";

    static final String TITLE = "Witnyx demo: sign in";
    static final String INSTRUCTIONS = "Enter the sign-in code from the demo's log. It is on the line that starts "
            + "with \"demo: sign in with code\".";
    static final String CODE_LABEL = "Sign-in code";
    static final String BUTTON = "Sign in";
    static final String WRONG_CODE = "That code is not right. Copy it from the demo's log and try again.";
    static final String EXPIRED = "This sign-in has expired.";
    static final String NOT_STARTED = "This is not a sign-in the demo started.";
    static final String BUSY = "Too many sign-ins are waiting. Wait 3 minutes, then";

    private static final MediaType HTML = new MediaType(MediaType.TEXT_HTML, StandardCharsets.UTF_8);

    private final DemoOidcProvider provider;
    private final String demo;

    public DemoOidcController(DemoOidcProvider provider, WebProperties web) {
        this.provider = provider;
        this.demo = HtmlUtils.htmlEscape(web.baseUrl().toString());
    }

    /** The form, for a request as the sign-in sends it. */
    @GetMapping(AUTHORIZE_PATH)
    ResponseEntity<String> authorize(@RequestParam Map<String, String> query) {
        return switch (provider.begin(query)) {
            case Begin.Begun begun -> page(HttpStatus.OK, form(begun.requestId(), false));
            case Begin.Invalid _ -> page(HttpStatus.BAD_REQUEST, wayBack(NOT_STARTED, "Go back to the demo"));
            case Begin.Busy _ -> page(HttpStatus.SERVICE_UNAVAILABLE, wayBack(BUSY, "go back to the demo"));
        };
    }

    /** The code, posted with the request's id. */
    @PostMapping(AUTHORIZE_PATH)
    ResponseEntity<String> approve(@RequestParam(name = "request", required = false) @Nullable String request,
                                   @RequestParam(name = "code", required = false) @Nullable String code) {
        if (request == null) {
            return expired();
        }
        return switch (provider.approve(request, code)) {
            case Approval.Approved approved -> ResponseEntity.status(HttpStatus.FOUND)
                    .location(approved.location()).build();
            case Approval.WrongCode _ -> page(HttpStatus.OK, form(request, true));
            case Approval.Expired _ -> expired();
        };
    }

    /** The token request: {@code client_secret_basic} and a form, as the sign-in sends it. */
    @PostMapping(TOKEN_PATH)
    ResponseEntity<String> token(@RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false)
                                 @Nullable String authorization, @RequestParam Map<String, String> form) {
        TokenAnswer answer = provider.token(authorization, form);
        return ResponseEntity.status(answer.status()).contentType(MediaType.APPLICATION_JSON).body(answer.json());
    }

    /** The public key, as a JWK set. */
    @GetMapping(JWKS_PATH)
    ResponseEntity<String> jwks() {
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(provider.jwks());
    }

    private ResponseEntity<String> expired() {
        return page(HttpStatus.BAD_REQUEST, wayBack(EXPIRED, "Go back to the demo"));
    }

    /** The form, with the notice of a wrong code above it when {@code wrongCode}. */
    private static String form(String requestId, boolean wrongCode) {
        return (wrongCode ? "<p role=\"alert\">" + WRONG_CODE + "</p>\n" : "")
                + "<form method=\"post\" action=\"" + AUTHORIZE_PATH + "\">\n"
                + "<p>" + INSTRUCTIONS + "</p>\n"
                + "<label for=\"code\">" + CODE_LABEL + "</label>\n"
                + "<input id=\"code\" name=\"code\" type=\"text\" autocomplete=\"off\" autofocus required>\n"
                + "<input type=\"hidden\" name=\"request\" value=\"" + HtmlUtils.htmlEscape(requestId) + "\">\n"
                + "<button type=\"submit\">" + BUTTON + "</button>\n"
                + "</form>\n";
    }

    /** {@code notice}, then {@code link}, a link to the demo's address, then "and sign in again." */
    private String wayBack(String notice, String link) {
        return "<p>" + notice + " <a href=\"" + demo + "\">" + link + "</a> and sign in again.</p>\n";
    }

    private static ResponseEntity<String> page(HttpStatus status, String main) {
        return ResponseEntity.status(status).contentType(HTML).body("<!DOCTYPE html>\n"
                + "<html lang=\"en\">\n"
                + "<head>\n"
                + "<meta charset=\"utf-8\">\n"
                + "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
                + "<title>" + TITLE + "</title>\n"
                + "</head>\n"
                + "<body>\n"
                + "<main>\n"
                + "<h1>" + TITLE + "</h1>\n"
                + main
                + "</main>\n"
                + "</body>\n"
                + "</html>\n");
    }
}
