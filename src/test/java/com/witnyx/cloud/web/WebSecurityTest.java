package com.witnyx.cloud.web;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.ingest.StrictJson;
import com.witnyx.cloud.testing.Multipart;
import jakarta.servlet.Filter;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.SessionCookieConfig;
import jakarta.servlet.SessionTrackingMode;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.Part;
import org.apache.catalina.Context;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.tomcat.TomcatWebServer;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ApplicationContext;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.DynamicPropertySource;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The four security filter chains with the web on (plan C5A, rulings 4 to 6, amendments A1 to A3 and A6). No one
 * signs in here: the provider's settings point at a closed loopback port, and nothing asks it (ruling 7); a test that
 * needs a signed-in session's context builds it by hand. The web app is a small temporary folder.
 */
@ExtendWith(OutputCaptureExtension.class)
class WebSecurityTest extends DatabaseTest {

    static final String INDEX = "<!doctype html><title>Witnyx</title><div id=\"root\"></div>";
    static final String SIGNED_OUT = "{\"error\":{\"code\":\"unauthenticated\",\"message\":\"sign in first: this "
            + "address needs a signed-in session\"}}";
    static final String CSRF_REFUSED = "{\"error\":{\"code\":\"csrf\",\"message\":\"the request's CSRF token is "
            + "missing or does not match its cookie\"}}";
    static final String NOT_FOUND = "{\"error\":{\"code\":\"not_found\",\"message\":\"nothing is here\"}}";
    static final String BAD_REQUEST = "{\"error\":{\"code\":\"bad_request\",\"message\":\"the request is not "
            + "valid\"}}";

    /** How Tomcat writes a cookie's max-age of 0: an expiry long past, which makes the browser drop the cookie. */
    static final String EXPIRED = "Thu, 01 Jan 1970 00:00:10 GMT";

    /** What the web chain adds to an answer, and the open chains never do. */
    static final List<String> SECURITY_HEADERS = List.of("Content-Security-Policy", "Referrer-Policy",
            "X-Content-Type-Options", "X-Frame-Options", "X-XSS-Protection", "Cache-Control", "Pragma", "Expires",
            "Strict-Transport-Security", "Set-Cookie");

    private static final Path APP = webApp();

    @LocalServerPort
    int port;

    @Autowired
    ApplicationContext context;

    @Autowired
    @Qualifier("uploadChain")
    SecurityFilterChain uploadChain;

    @Autowired
    @Qualifier("ackChain")
    SecurityFilterChain ackChain;

    @Autowired
    @Qualifier("healthChain")
    SecurityFilterChain healthChain;

    @Autowired
    @Qualifier("webChain")
    SecurityFilterChain webChain;

    @Autowired
    Clock clock;

    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    @DynamicPropertySource
    static void webOnProperties(DynamicPropertyRegistry registry) {
        webOn(registry, APP);
    }

    /** The web on, with a provider at a closed loopback port and the web app at {@code app}. */
    static void webOn(DynamicPropertyRegistry registry, Path app) {
        registry.add("witnyx.web.enabled", () -> "true");
        registry.add("witnyx.web.base-url", () -> "http://localhost:1");
        registry.add("witnyx.web.oidc.issuer", () -> "http://localhost:1/issuer");
        registry.add("witnyx.web.oidc.authorization-uri", () -> "http://localhost:1/authorize");
        registry.add("witnyx.web.oidc.token-uri", () -> "http://localhost:1/token");
        registry.add("witnyx.web.oidc.jwk-set-uri", () -> "http://localhost:1/jwks");
        registry.add("witnyx.web.oidc.client-id", () -> "witnyx-test");
        registry.add("witnyx.web.oidc.client-secret", () -> "web-security-test-secret");
        registry.add("witnyx.web.app-location", () -> app.toUri().toString());
    }

    @AfterEach
    void closeClient() {
        http.close();
    }

    @Test
    void theChainsAreMatchedUploadAckHealthThenWeb() {
        FilterChainProxy proxy = context.getBean(FilterChainProxy.class);

        assertThat(proxy.getFilterChains()).containsExactly(uploadChain, ackChain, healthChain, webChain);
    }

    /** No session, CSRF, request cache, security context or header filter runs on the three open chains. */
    @Test
    void theOpenChainsRunOnlyThePermittingFilters() {
        for (SecurityFilterChain chain : List.of(uploadChain, ackChain, healthChain)) {
            assertThat(chain.getFilters()).extracting(filter -> filter.getClass().getSimpleName())
                    .containsExactly("WebAsyncManagerIntegrationFilter", "AuthorizationFilter");
        }
    }

    @Test
    void anUploadAnswerHasNoSecurityHeadersAndNeedsNoCsrfToken() throws Exception {
        Multipart upload = new Multipart().part("metadata", "{}".getBytes(StandardCharsets.UTF_8));

        HttpResponse<String> response = send("POST", "/api/v1/deploys", upload.body(),
                "Content-Type", upload.contentType());

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.body()).isEqualTo("{\"error\":{\"code\":\"unauthorized\",\"message\":\"a valid API key "
                + "is required: Authorization: Bearer <key>\",\"field\":null}}");
        assertThat(response.headers().allValues("WWW-Authenticate")).containsExactly("Bearer");
        assertNoSecurityHeaders(response);
    }

    /** Spring MVC refuses the method; the answer stays Spring Boot's own, still without the web chain's headers. */
    @Test
    void anUploadMethodSpringRefusesKeepsBootsAnswer() throws Exception {
        HttpResponse<String> response = send("GET", "/api/v1/deploys", null);

        assertThat(response.statusCode()).isEqualTo(405);
        assertThat(List.copyOf(StrictJson.read(response.body().getBytes(StandardCharsets.UTF_8)).propertyNames()))
                .containsExactlyInAnyOrder("timestamp", "status", "error");
        assertNoSecurityHeaders(response);
    }

    /** The link's token is the capability: a POST without a CSRF token reaches the page, with only its headers. */
    @Test
    void anAcknowledgePostNeedsNoCsrfToken() throws Exception {
        HttpResponse<String> response = send("POST", "/ack/not-a-token", "",
                "Content-Type", "application/x-www-form-urlencoded");

        assertThat(response.statusCode()).isEqualTo(404);
        assertThat(response.body()).contains("<h1>Link not valid</h1>");
        HttpHeaders headers = response.headers();
        assertThat(headers.allValues("Content-Security-Policy"))
                .containsExactly("default-src 'none'; form-action 'self'; frame-ancestors 'none'");
        assertThat(headers.allValues("Cache-Control")).containsExactly("no-store");
        assertThat(headers.allValues("X-Content-Type-Options")).containsExactly("nosniff");
        assertThat(headers.allValues("Referrer-Policy")).containsExactly("no-referrer");
        assertThat(headers.map().keySet()).map(name -> name.toLowerCase(Locale.ROOT))
                .doesNotContain("x-frame-options", "x-xss-protection", "pragma", "expires", "set-cookie");
    }

    @Test
    void healthAnswersSignedOutWithNothingAdded() throws Exception {
        HttpResponse<String> response = send("GET", "/actuator/health", null);

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("\"status\":\"UP\"");
        assertNoSecurityHeaders(response);
    }

    /** Ruling 4 and amendment A3: 401 JSON, never a redirect, and no session for a signed-out request. */
    @ParameterizedTest
    @ValueSource(strings = {"/api/v1/me", "/api/v1/services/2b0c7f3e-0d4a-4d36-9a3e-3d6f1f2c9b10", "/api/v1/nope",
            "/api/v1", "/api/v1/deploys/"})
    void theApiAnswers401JsonWithoutASessionAndStartsNone(String path) throws Exception {
        HttpResponse<String> response = send("GET", path, null);

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.body()).isEqualTo(SIGNED_OUT);
        assertThat(response.headers().firstValue("Content-Type")).hasValue("application/json");
        assertThat(response.headers().allValues("Cache-Control")).containsExactly("no-store");
        assertThat(response.headers().firstValue("Location")).isEmpty();
        assertThat(setCookie(response, WebSecurity.SESSION_COOKIE)).isNull();
    }

    @Test
    void aChangeWithoutTheCsrfTokenIs403AndWithItStill401() throws Exception {
        String token = csrfToken();

        HttpResponse<String> without = send("POST", "/api/v1/services", "{\"name\":\"shop-api\"}",
                "Content-Type", "application/json", "Cookie", WebSecurity.CSRF_COOKIE + "=" + token);
        HttpResponse<String> wrong = send("POST", "/api/v1/services", "{\"name\":\"shop-api\"}",
                "Content-Type", "application/json", "Cookie", WebSecurity.CSRF_COOKIE + "=" + token,
                WebSecurity.CSRF_HEADER, token + "x");
        HttpResponse<String> with = send("POST", "/api/v1/services", "{\"name\":\"shop-api\"}",
                "Content-Type", "application/json", "Cookie", WebSecurity.CSRF_COOKIE + "=" + token,
                WebSecurity.CSRF_HEADER, token);

        assertThat(without.statusCode()).isEqualTo(403);
        assertThat(without.body()).isEqualTo(CSRF_REFUSED);
        assertThat(wrong.statusCode()).isEqualTo(403);
        assertThat(wrong.body()).isEqualTo(CSRF_REFUSED);
        assertThat(with.statusCode()).isEqualTo(401);
        assertThat(with.body()).isEqualTo(SIGNED_OUT);
    }

    /** Ruling 5 and amendment A6: the first answer to a browser without the cookie sets it, readable by the page. */
    @ParameterizedTest
    @ValueSource(strings = {"/", "/services/abc", "/api/v1/me", "/nope"})
    void anyWebAnswerSetsTheCsrfCookieWhenTheBrowserHasNone(String path) throws Exception {
        HttpResponse<String> first = send("GET", path, null);
        Map<String, String> cookie = setCookie(first, WebSecurity.CSRF_COOKIE);

        assertThat(cookie).isNotNull();
        assertThat(cookie.get("value")).matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
        assertThat(cookie).containsEntry("path", "/").containsEntry("secure", "").containsEntry("samesite", "Lax")
                .doesNotContainKeys("httponly", "domain", "max-age", "expires");

        HttpResponse<String> next = send("GET", path, null,
                "Cookie", WebSecurity.CSRF_COOKIE + "=" + cookie.get("value"));
        assertThat(next.headers().allValues("Set-Cookie")).isEmpty();
    }

    /** A hashed file's answer may sit in a shared cache for a year, so it never sets a cookie. */
    @Test
    void aHashedFileNeverSetsTheCsrfCookie() throws Exception {
        HttpResponse<String> file = send("GET", "/assets/app-1a2b3c.js", null);

        assertThat(file.statusCode()).isEqualTo(200);
        assertThat(file.headers().allValues("Set-Cookie")).isEmpty();
    }

    @Test
    void signingOutNeedsTheCsrfTokenAndClearsBothCookies() throws Exception {
        String token = csrfToken();

        HttpResponse<String> refused = send("POST", "/logout", null, "Cookie", WebSecurity.CSRF_COOKIE + "=" + token);
        HttpResponse<String> done = send("POST", "/logout", null,
                "Cookie", WebSecurity.CSRF_COOKIE + "=" + token, WebSecurity.CSRF_HEADER, token);

        assertThat(refused.statusCode()).isEqualTo(403);
        assertThat(refused.body()).isEqualTo(CSRF_REFUSED);
        assertThat(done.statusCode()).isEqualTo(204);
        assertThat(done.body()).isEmpty();
        assertThat(setCookie(done, WebSecurity.SESSION_COOKIE)).containsEntry("value", "")
                .containsEntry("expires", EXPIRED).containsEntry("path", "/").containsEntry("secure", "")
                .containsEntry("httponly", "").containsEntry("samesite", "Lax").doesNotContainKey("domain");
        assertThat(setCookie(done, WebSecurity.CSRF_COOKIE)).containsEntry("value", "")
                .containsEntry("expires", EXPIRED).containsEntry("path", "/").containsEntry("secure", "")
                .containsEntry("samesite", "Lax").doesNotContainKeys("httponly", "domain");
    }

    /**
     * Amendment A6's form field counts only in the export form, and only while exports are on (plan C5B1, review
     * rulings R2 and R22; {@code ExportsControllerTest} posts it). They are off here, their default, so the body gate
     * refuses the form before the CSRF check reads it, whatever its field.
     */
    @Test
    void whileExportsAreOffTheExportFormIsRefusedBeforeItsCsrfFieldIsRead() throws Exception {
        String token = csrfToken();

        HttpResponse<String> right = send("POST", "/api/v1/exports", WebSecurity.CSRF_FIELD + "=" + token,
                "Content-Type", "application/x-www-form-urlencoded", "Cookie", WebSecurity.CSRF_COOKIE + "=" + token);
        HttpResponse<String> wrong = send("POST", "/api/v1/exports", WebSecurity.CSRF_FIELD + "=" + token + "x",
                "Content-Type", "application/x-www-form-urlencoded", "Cookie", WebSecurity.CSRF_COOKIE + "=" + token);

        assertThat(right.statusCode()).isEqualTo(415);
        assertThat(wrong.statusCode()).isEqualTo(415);
        assertThat(right.body()).isEqualTo(wrong.body()).isEqualTo("{\"error\":{\"code\":\"bad_request\",\"message\":"
                + "\"this address does not take a body of this content type\"}}");
    }

    /**
     * Amendment A6 and plan C5B1, rulings R2 and R22: the export form posts the cookie's raw value as {@code _csrf}
     * (ruling 17), and the field counts only for a signed-in session, whose security context, loaded from the session
     * before the CSRF check, holds a {@link WebUser}. There the right field passes the CSRF check, and the field is
     * the one thing asked for; the API's rule then refuses the person, who does not exist in this test, with
     * {@code 401}. A wrong field is the CSRF check's {@code 403}. Without a session the same form is refused at once,
     * unread ({@link #withoutTheHeaderAChangeIsRefusedWithoutReadingItsBody}). The requests go through the web chain's
     * own filters, so the proof does not rest on anything in front of them: there, the body gate refuses the form
     * while exports are off, as they are here
     * ({@link #whileExportsAreOffTheExportFormIsRefusedBeforeItsCsrfFieldIsRead}).
     */
    @Test
    void onlyASignedInExportFormMayCarryTheCookiesRawValueAsTheCsrfField() throws Exception {
        String token = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
        SignedInExportForm right = new SignedInExportForm(token, token, clock.instant());
        SignedInExportForm wrong = new SignedInExportForm(token, token + "x", clock.instant());
        MockHttpServletResponse rightAnswer = new MockHttpServletResponse();
        MockHttpServletResponse wrongAnswer = new MockHttpServletResponse();

        new MockFilterChain(new HttpServlet() { }, webChain.getFilters().toArray(Filter[]::new))
                .doFilter(right, rightAnswer);
        new MockFilterChain(new HttpServlet() { }, webChain.getFilters().toArray(Filter[]::new))
                .doFilter(wrong, wrongAnswer);

        assertThat(right.asked).containsExactly(WebSecurity.CSRF_FIELD);
        assertThat(rightAnswer.getStatus()).isEqualTo(401);
        assertThat(rightAnswer.getContentAsString()).isEqualTo(SIGNED_OUT);
        assertThat(wrong.asked).containsExactly(WebSecurity.CSRF_FIELD);
        assertThat(wrongAnswer.getStatus()).isEqualTo(403);
        assertThat(wrongAnswer.getContentAsString()).isEqualTo(CSRF_REFUSED);
    }

    /**
     * Plan C5B1, rulings R2 and R22: anywhere but a signed-in session's export form, the CSRF token comes from the
     * header only, and nothing reads the body to look for the field. Reading it would make Tomcat read the whole body
     * first, a form into the heap and a multipart body into the temporary folder, before any limit, and a request
     * held in that read costs its parked thread too. So a change without the header is refused at once, whatever body
     * it declares, the anonymous export form included. Here the body never arrives, and the request fails the test if
     * anything asks for it, its parts or its parameters. The requests go through the web chain's own filters, so the
     * proof does not rest on anything in front of them.
     */
    @ParameterizedTest
    @MethodSource("bodiesNeverRead")
    void withoutTheHeaderAChangeIsRefusedWithoutReadingItsBody(String method, String path, String contentType)
            throws Exception {
        UnreadBody request = new UnreadBody(method, path, contentType);
        request.setCookies(new Cookie(WebSecurity.CSRF_COOKIE, "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"));
        MockHttpServletResponse response = new MockHttpServletResponse();

        new MockFilterChain(new HttpServlet() { }, webChain.getFilters().toArray(Filter[]::new))
                .doFilter(request, response);

        assertThat(response.getStatus()).isEqualTo(403);
        assertThat(response.getContentAsString()).isEqualTo(CSRF_REFUSED);
    }

    static Stream<Arguments> bodiesNeverRead() {
        String multipart = "multipart/form-data; boundary=witnyx";
        String form = "application/x-www-form-urlencoded";
        return Stream.of(
                Arguments.of("POST", "/api/v1/services", multipart),
                Arguments.of("POST", "/api/v1/deploys/x", multipart),
                Arguments.of("POST", "/api/v1/exports", multipart),
                Arguments.of("POST", "/api/v1/exports", form),
                Arguments.of("POST", "/api/v1/services", form),
                Arguments.of("POST", "/logout", form),
                Arguments.of("PUT", "/api/v1/exports", form));
    }

    /** Ruling 4: nothing but the API, the sign-in and sign-out and the web app's files; anything else is 404. */
    @ParameterizedTest
    @MethodSource("otherAddresses")
    void everyOtherAddressIs404(String method, String path) throws Exception {
        String token = csrfToken();

        HttpResponse<String> response = send(method, path, null,
                "Cookie", WebSecurity.CSRF_COOKIE + "=" + token, WebSecurity.CSRF_HEADER, token);

        assertThat(response.statusCode()).isEqualTo(404);
        assertThat(response.body()).isEqualTo(NOT_FOUND);
        assertThat(setCookie(response, WebSecurity.SESSION_COOKIE)).isNull();
    }

    static Stream<Arguments> otherAddresses() {
        return Stream.of(
                Arguments.of("GET", "/actuator"),
                Arguments.of("GET", "/actuator/info"),
                Arguments.of("GET", "/error"),
                Arguments.of("GET", "/nope"),
                Arguments.of("GET", "/api"),
                Arguments.of("GET", "/api/v2/services"),
                Arguments.of("GET", "/login"),
                Arguments.of("GET", "/logout"),
                Arguments.of("POST", "/"),
                Arguments.of("PUT", "/index.html"),
                Arguments.of("DELETE", "/services/abc"),
                Arguments.of("POST", "/assets/app-1a2b3c.js"));
    }

    @Test
    void aMissingWebAppFileIs404() throws Exception {
        assertThat(send("GET", "/missing.txt", null).statusCode()).isEqualTo(404);
        assertThat(send("GET", "/assets/missing.js", null).statusCode()).isEqualTo(404);
    }

    /**
     * Plan C5B2, ruling 12: with the web on and no website address, as here, the legal pages' addresses answer
     * {@code 404} like an unknown address, with no redirect, no session and no cookie ({@code LegalPagesTest} has a
     * website address).
     */
    @ParameterizedTest
    @ValueSource(strings = {"/legal/privacy", "/legal/processing-agreement", "/legal/sub-processors"})
    void withoutAWebsiteAddressTheLegalPagesAre404(String path) throws Exception {
        HttpResponse<String> get = send("GET", path, null);
        HttpResponse<String> head = send("HEAD", path, null);

        assertThat(get.statusCode()).isEqualTo(404);
        assertThat(get.body()).isEqualTo(NOT_FOUND);
        assertThat(get.headers().allValues("Cache-Control")).containsExactly("no-store");
        assertThat(head.statusCode()).isEqualTo(404);
        for (HttpResponse<String> response : List.of(get, head)) {
            assertThat(response.headers().firstValue("Location")).isEmpty();
            assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
        }
    }

    /** Ruling 4: the web app's files hold no data, so they are open to everyone. */
    @ParameterizedTest
    @ValueSource(strings = {"/", "/index.html", "/favicon.svg", "/assets/app-1a2b3c.js", "/services/abc",
            "/findings/abc"})
    void theWebAppsFilesAreOpenToEveryone(String path) throws Exception {
        assertThat(send("GET", path, null).statusCode()).isEqualTo(200);
        assertThat(send("HEAD", path, null).statusCode()).isEqualTo(200);
    }

    /** Ruling 6 on every answer of the web chain: the page, a file and an API refusal. */
    @ParameterizedTest
    @ValueSource(strings = {"/", "/assets/app-1a2b3c.js", "/api/v1/me", "/nope"})
    void theWebChainSendsTheHeadersOfRuling6(String path) throws Exception {
        HttpHeaders headers = send("GET", path, null).headers();

        assertThat(headers.allValues("Content-Security-Policy")).containsExactly(WebSecurity.CONTENT_SECURITY_POLICY);
        assertThat(WebSecurity.CONTENT_SECURITY_POLICY).isEqualTo("default-src 'self'; script-src 'self'; "
                + "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; "
                + "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
        assertThat(headers.allValues("Referrer-Policy")).containsExactly("same-origin");
        assertThat(headers.allValues("X-Content-Type-Options")).containsExactly("nosniff");
        assertThat(headers.allValues("X-Frame-Options")).containsExactly("DENY");
    }

    /**
     * Amendment A2: what Spring MVC, Tomcat or the firewall refuses under {@code /api/v1} is the API's JSON, never
     * Spring Boot's answer; elsewhere, and for the upload, Spring Boot's answer stays.
     */
    @Test
    void refusalsUnderTheApiAreItsJsonAndElsewhereBoots() throws Exception {
        HttpResponse<String> trace = send("TRACE", "/api/v1/services", null);
        HttpResponse<String> semicolon = send("GET", "/api/v1/services;x=1", null);
        HttpResponse<String> traceUpload = send("TRACE", "/api/v1/deploys", null);
        HttpResponse<String> semicolonUpload = send("POST", "/api/v1/deploys;x=1", null);
        HttpResponse<String> tracePage = send("TRACE", "/index.html", null);

        assertThat(trace.statusCode()).isEqualTo(405);
        assertThat(trace.body()).isEqualTo("{\"error\":{\"code\":\"method_not_allowed\",\"message\":\"this method "
                + "is not allowed at this address\"}}");
        assertThat(trace.headers().allValues("Cache-Control")).containsExactly("no-store");
        assertThat(semicolon.statusCode()).isEqualTo(400);
        assertThat(semicolon.body()).isEqualTo("{\"error\":{\"code\":\"bad_request\",\"message\":\"the request is "
                + "not valid\"}}");
        for (HttpResponse<String> boots : List.of(traceUpload, semicolonUpload, tracePage)) {
            assertThat(boots.statusCode()).isEqualTo(boots == semicolonUpload ? 400 : 405);
            assertThat(List.copyOf(StrictJson.read(boots.body().getBytes(StandardCharsets.UTF_8)).propertyNames()))
                    .containsExactlyInAnyOrder("timestamp", "status", "error");
        }
        assertNoSecurityHeaders(semicolonUpload);
    }

    /**
     * Amendment A1 and R1: the firewall checks every chain. A percent sign passes under {@code /ack} only (plan C3's
     * acknowledge tests send encoded characters), and an address that is not normalised passes nowhere.
     */
    @Test
    void theFirewallRefusesAPercentSignOutsideAckAndATraversalEverywhere() throws Exception {
        HttpResponse<String> api = send("GET", "/api/v1/services/a%25b", null);
        HttpResponse<String> route = send("GET", "/services/a%25b", null);
        HttpResponse<String> ack = send("GET", "/ack/a%25b", null);
        HttpResponse<String> ackLetter = send("GET", "/ack/a%62c", null);
        HttpResponse<String> traversal = send("GET", "/ack/x/../../api/v1/services", null);

        assertThat(api.statusCode()).isEqualTo(400);
        assertThat(api.body()).isEqualTo(BAD_REQUEST);
        assertThat(route.statusCode()).isEqualTo(400);
        for (HttpResponse<String> link : List.of(ack, ackLetter)) {
            assertThat(link.statusCode()).isEqualTo(404);
            assertThat(link.body()).contains("<h1>Link not valid</h1>");
        }
        assertThat(traversal.statusCode()).isEqualTo(400);
    }

    /**
     * R1: an address under the API with an encoded character, which Spring MVC would route to a controller, is
     * refused before any rule reads it, with the API's own {@code 400} (amendment A2): never a {@code 401} or
     * {@code 404} that a rule reading the raw address would give, and never Spring Boot's answer.
     */
    @ParameterizedTest
    @MethodSource("encodedApiAddresses")
    void anEncodedApiAddressIsRefusedWithTheApisBadRequest(String method, String path) throws Exception {
        String token = csrfToken();

        HttpResponse<String> response = send(method, path, null,
                "Cookie", WebSecurity.CSRF_COOKIE + "=" + token, WebSecurity.CSRF_HEADER, token);

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.body()).isEqualTo(BAD_REQUEST);
        assertThat(response.headers().allValues("Cache-Control")).containsExactly("no-store");
        assertThat(setCookie(response, WebSecurity.SESSION_COOKIE)).isNull();
    }

    static Stream<Arguments> encodedApiAddresses() {
        String service = "/services/2b0c7f3e-0d4a-4d36-9a3e-3d6f1f2c9b10";
        return Stream.of(
                Arguments.of("GET", "/%61pi/v1/services"),
                Arguments.of("GET", "/api/v%31/services"),
                Arguments.of("GET", "/api/v1/%73ervices"),
                Arguments.of("GET", "/%61pi/v1/me"),
                Arguments.of("GET", "/%61pi/v1/nope"),
                Arguments.of("GET", "/api/v1/services/%32b0c7f3e-0d4a-4d36-9a3e-3d6f1f2c9b10"),
                Arguments.of("POST", "/%61pi/v1" + service + "/keys"),
                Arguments.of("DELETE", "/api/v%31" + service + "/alert-subscription"));
    }

    /**
     * R1: an encoded character is refused everywhere outside {@code /ack}: in the web app's addresses, the upload's
     * and the health check's. Those keep Spring Boot's answer.
     */
    @ParameterizedTest
    @MethodSource("encodedOtherAddresses")
    void anEncodedAddressOutsideTheApiIsRefusedWithBootsAnswer(String method, String path) throws Exception {
        HttpResponse<String> response = send(method, path, null);

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(List.copyOf(StrictJson.read(response.body().getBytes(StandardCharsets.UTF_8)).propertyNames()))
                .containsExactlyInAnyOrder("timestamp", "status", "error");
        assertThat(setCookie(response, WebSecurity.SESSION_COOKIE)).isNull();
    }

    static Stream<Arguments> encodedOtherAddresses() {
        return Stream.of(
                Arguments.of("GET", "/%69ndex.html"),
                Arguments.of("GET", "/services/%61bc"),
                Arguments.of("GET", "/%61ssets/app-1a2b3c.js"),
                Arguments.of("GET", "/actuator/%68ealth"),
                Arguments.of("POST", "/api/v1/%64eploys"),
                Arguments.of("POST", "/%6Cogout"));
    }

    /**
     * Ruling 4: a header value with a C1 control character leaves the upload's answer as plan C2 made it. Tomcat
     * refuses the C0 control bytes in a header but reads the bytes 0x80 to 0x9F as ISO-8859-1, that is as the C1
     * control characters. The firewall leaves header names and values alone, so the controller reads the key and
     * refuses it with the contract's {@code 401}, never a {@code 500} with an ERROR line.
     */
    @Test
    void aC1ControlCharacterInAnUploadHeaderKeepsTheContractsAnswer(CapturedOutput output) throws Exception {
        int before = output.getAll().length();

        String key = withC1Byte("POST", "/api/v1/deploys", "Authorization: Bearer abc");
        String accept = withC1Byte("POST", "/api/v1/deploys", "Accept: application/json");

        for (String answer : List.of(key, accept)) {
            assertThat(answer).startsWith("HTTP/1.1 401 ").contains("WWW-Authenticate: Bearer")
                    .contains("{\"error\":{\"code\":\"unauthorized\",\"message\":\"a valid API key is required: "
                            + "Authorization: Bearer <key>\",\"field\":null}}");
        }
        assertThat(output.getAll().substring(before)).doesNotContain(" ERROR ").doesNotContain("RequestRejected");
    }

    /** Ruling 4, as above for an acknowledge link: the link's own {@code 404} page, never an empty {@code 400}. */
    @Test
    void aC1ControlCharacterInAnAcknowledgeHeaderKeepsTheLinksPage(CapturedOutput output) throws Exception {
        int before = output.getAll().length();

        String answer = withC1Byte("GET", "/ack/not-a-token", "Accept: text/html");

        assertThat(answer).startsWith("HTTP/1.1 404 ").contains("<h1>Link not valid</h1>");
        assertThat(output.getAll().substring(before)).doesNotContain(" ERROR ").doesNotContain("RequestRejected");
    }

    /**
     * Ruling 5: the session cookie's name and attributes, cookie-only tracking and the 8-hour idle timeout. Spring
     * Boot gives Tomcat the {@code SameSite} attribute through its cookie processor, which writes every cookie of
     * that name. No request here starts a session: no one signs in.
     */
    @Test
    void theSessionCookieFollowsRuling5() {
        ServletWebServerApplicationContext web = (ServletWebServerApplicationContext) context;
        ServletContext servlet = web.getServletContext();
        SessionCookieConfig cookie = servlet.getSessionCookieConfig();
        Context tomcat = (Context) ((TomcatWebServer) web.getWebServer()).getTomcat().getHost().findChildren()[0];

        assertThat(cookie.getName()).isEqualTo("__Host-witnyx").isEqualTo(WebSecurity.SESSION_COOKIE);
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.isSecure()).isTrue();
        assertThat(cookie.getPath()).isEqualTo("/");
        assertThat(cookie.getDomain()).isNull();
        assertThat(tomcat.getCookieProcessor().generateHeader(new Cookie(WebSecurity.SESSION_COOKIE, "id"),
                new MockHttpServletRequest())).contains("; SameSite=Lax");
        assertThat(servlet.getEffectiveSessionTrackingModes()).containsExactly(SessionTrackingMode.COOKIE);
        assertThat(servlet.getSessionTimeout()).isEqualTo(8 * 60);
    }

    /**
     * Plan C5B1, amendment A17: the TLS proxy is the one source of {@code Strict-Transport-Security}. The web chain
     * writes none, even for a request that arrived over HTTPS, as every request through the proxy does, and still
     * writes its other headers.
     */
    @Test
    void theWebChainLeavesStrictTransportSecurityToTheProxy() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/");
        request.setScheme("https");
        request.setSecure(true);
        request.setServerPort(443);
        MockHttpServletResponse response = new MockHttpServletResponse();
        HttpServlet page = new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                res.getWriter().write(INDEX);
            }
        };

        new MockFilterChain(page, webChain.getFilters().toArray(Filter[]::new)).doFilter(request, response);

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderNames()).doesNotContain("Strict-Transport-Security");
        assertThat(response.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
        assertThat(response.getHeader("Content-Security-Policy")).isEqualTo(WebSecurity.CONTENT_SECURITY_POLICY);
    }

    /** No password sign-in exists, so Spring Boot's generated user, whose password it would log, is left out. */
    @Test
    void nothingSignsInWithAPassword() {
        assertThat(context.getBeanNamesForType(UserDetailsService.class)).isEmpty();
    }

    /** A token the server set, read from the first answer of the web chain. */
    private String csrfToken() throws Exception {
        Map<String, String> cookie = setCookie(send("GET", "/api/v1/me", null), WebSecurity.CSRF_COOKIE);
        assertThat(cookie).isNotNull();
        return cookie.get("value");
    }

    private HttpResponse<String> send(String method, String path, Object body, String... headers) throws Exception {
        HttpRequest.BodyPublisher publisher = body == null ? HttpRequest.BodyPublishers.noBody()
                : body instanceof byte[] bytes ? HttpRequest.BodyPublishers.ofByteArray(bytes)
                : HttpRequest.BodyPublishers.ofString((String) body);
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .method(method, publisher);
        if (headers.length > 0) {
            request.headers(headers);
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    /**
     * One request written byte for byte on a new connection, whose {@code header} line ends in the byte 0x85, and
     * the whole answer read as ISO-8859-1. The JDK's client refuses to send such a header.
     */
    private String withC1Byte(String method, String path, String header) throws IOException {
        ByteArrayOutputStream request = new ByteArrayOutputStream();
        request.writeBytes((method + " " + path + " HTTP/1.1\r\nHost: localhost:" + port + "\r\n" + header)
                .getBytes(StandardCharsets.US_ASCII));
        request.write(0x85);
        request.writeBytes("\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
            socket.setSoTimeout(10_000);
            OutputStream out = socket.getOutputStream();
            out.write(request.toByteArray());
            out.flush();
            return new String(socket.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
        }
    }

    /**
     * The export form of a session signed in at {@code signedInAt}, as Tomcat gives it once its body is read: its one
     * parameter is {@code _csrf}. It records the parameters asked for; asking for the body itself or its parts fails
     * the test.
     */
    private static final class SignedInExportForm extends MockHttpServletRequest {

        private final List<String> asked = new ArrayList<>();

        SignedInExportForm(String cookie, String field, Instant signedInAt) {
            super("POST", ExportsController.PATH);
            setServletPath(ExportsController.PATH);
            setContentType("application/x-www-form-urlencoded");
            setCookies(new Cookie(WebSecurity.CSRF_COOKIE, cookie));
            addParameter(WebSecurity.CSRF_FIELD, field);
            MockHttpSession session = new MockHttpSession();
            session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                    new SecurityContextImpl(new WebAuthentication(new WebUser(UUID.randomUUID(), UUID.randomUUID()),
                            signedInAt, signedInAt)));
            setSession(session);
        }

        @Override
        public String getParameter(String name) {
            asked.add(name);
            return super.getParameter(name);
        }

        @Override
        public Map<String, String[]> getParameterMap() {
            asked.add("*");
            return super.getParameterMap();
        }

        @Override
        public ServletInputStream getInputStream() {
            throw new AssertionError("the body was read");
        }

        @Override
        public BufferedReader getReader() {
            throw new AssertionError("the body was read");
        }

        @Override
        public Collection<Part> getParts() {
            throw new AssertionError("the body's parts were read");
        }
    }

    /**
     * A request that declares a body of 10 MiB that never arrives. Asking for the body, its parts or its parameters
     * fails the test.
     */
    private static final class UnreadBody extends MockHttpServletRequest {

        UnreadBody(String method, String path, String contentType) {
            super(method, path);
            setServletPath(path);
            setContentType(contentType);
            addHeader("Content-Length", 10 * 1024 * 1024);
        }

        @Override
        public ServletInputStream getInputStream() {
            throw new AssertionError("the body was read");
        }

        @Override
        public BufferedReader getReader() {
            throw new AssertionError("the body was read");
        }

        @Override
        public Collection<Part> getParts() {
            throw new AssertionError("the body's parts were read");
        }

        @Override
        public Part getPart(String name) {
            throw new AssertionError("the body's parts were read");
        }

        @Override
        public String getParameter(String name) {
            throw new AssertionError("a parameter was read");
        }

        @Override
        public Map<String, String[]> getParameterMap() {
            throw new AssertionError("a parameter was read");
        }

        @Override
        public Enumeration<String> getParameterNames() {
            throw new AssertionError("a parameter was read");
        }

        @Override
        public String[] getParameterValues(String name) {
            throw new AssertionError("a parameter was read");
        }
    }

    static void assertNoSecurityHeaders(HttpResponse<String> response) {
        Set<String> names = response.headers().map().keySet();
        assertThat(names).map(name -> name.toLowerCase(Locale.ROOT))
                .doesNotContainAnyElementsOf(SECURITY_HEADERS.stream().map(name -> name.toLowerCase(Locale.ROOT))
                        .toList());
    }

    /**
     * The attributes of the one {@code Set-Cookie} for {@code name}, by lower-case attribute name: {@code value}
     * for its value, an empty string for a flag such as {@code secure}. Null when the answer sets no such cookie.
     */
    static Map<String, String> setCookie(HttpResponse<?> response, String name) {
        List<String> matching = response.headers().allValues("Set-Cookie").stream()
                .filter(header -> header.startsWith(name + "="))
                .toList();
        assertThat(matching).hasSizeLessThanOrEqualTo(1);
        if (matching.isEmpty()) {
            return null;
        }
        String[] parts = matching.getFirst().split(";");
        Map<String, String> attributes = new LinkedHashMap<>();
        attributes.put("value", parts[0].substring(name.length() + 1));
        for (int i = 1; i < parts.length; i++) {
            String part = parts[i].trim();
            int equals = part.indexOf('=');
            String attribute = (equals < 0 ? part : part.substring(0, equals)).toLowerCase(Locale.ROOT);
            assertThat(attributes.put(attribute, equals < 0 ? "" : part.substring(equals + 1)))
                    .as("the attribute %s is written once", attribute).isNull();
        }
        return attributes;
    }

    private static Path webApp() {
        try {
            Path app = Files.createTempDirectory("witnyx-web-security-test");
            Files.writeString(app.resolve("index.html"), INDEX);
            Files.writeString(app.resolve("favicon.svg"), "<svg xmlns=\"http://www.w3.org/2000/svg\"/>");
            Files.createDirectories(app.resolve("assets"));
            Files.writeString(app.resolve("assets/app-1a2b3c.js"), "document.title = 'Witnyx';");
            return app;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
