package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The legal pages' addresses (plan C5B2, ruling 12, interface 6 and amendment A12), with the web on and a website
 * address that ends with a slash: each answers {@code 302} to its page on the website, signed out or in, for
 * {@code GET} and {@code HEAD}, with an address built from the setting alone, and starts no session and sets no
 * cookie. Any other method gets what an unknown address gets. Nothing fetches the website. {@code WebSecurityTest}
 * shows the {@code 404} without a website address, {@code WebOffTest} the {@code 404} with the web off, and
 * {@code WebsiteUrlRefusedTest} the web turned off by a website address that fails its check.
 */
class LegalPagesTest extends WebTest {

    private static final String WEBSITE = "https://www.example.com/";

    /** An address under {@code /legal} that is not one of the three. */
    private static final String UNKNOWN = "/legal/terms";

    @DynamicPropertySource
    static void aWebsite(DynamicPropertyRegistry registry) {
        registry.add("witnyx.web.website-url", () -> WEBSITE);
    }

    @Test
    void theThreeAddressesAreFixed() {
        assertThat(List.of(LegalPages.PRIVACY, LegalPages.PROCESSING_AGREEMENT, LegalPages.SUB_PROCESSORS))
                .containsExactly("/legal/privacy", "/legal/processing-agreement", "/legal/sub-processors")
                .isEqualTo(LegalPages.PATHS);
    }

    @ParameterizedTest
    @CsvSource({
            "/legal/privacy, https://www.example.com/service-privacy.html",
            "/legal/processing-agreement, https://www.example.com/processing-agreement.html",
            "/legal/sub-processors, https://www.example.com/sub-processors.html"})
    void signedOutEachAddressRedirectsToItsPageOnTheWebsiteWithNoCookie(String path, String page) {
        for (String method : List.of("GET", "HEAD")) {
            HttpResponse<String> response = WebSession.signedOut(port).send(method, path, null);

            assertThat(response.statusCode()).as(method + " " + path).isEqualTo(302);
            assertThat(response.headers().allValues("Location")).containsExactly(page);
            assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
            assertThat(response.body()).isEmpty();
        }
    }

    /** Nothing of the request's query reaches the redirect's address. */
    @ParameterizedTest
    @ValueSource(strings = {"?next=https://elsewhere.example.com/x", "?/l3gal/x", "?page=../admin"})
    void theRedirectsAddressComesFromTheSettingAlone(String query) {
        HttpResponse<String> response = WebSession.signedOut(port).get(LegalPages.PRIVACY + query);

        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(response.headers().allValues("Location"))
                .containsExactly("https://www.example.com/service-privacy.html");
        assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    }

    /**
     * Review ruling R8: an address that only starts or ends like a legal page's is none: a path after the name, a
     * file name, another case, or an encoded character ({@code 400} from the firewall, which refuses every percent
     * sign outside {@code /ack}). None of them redirects anywhere.
     */
    @ParameterizedTest
    @CsvSource({
            "/legal/privacy/, 404",
            "/legal/privacy/service-privacy.html, 404",
            "/legal/privacy.html, 404",
            "/legal/Privacy, 404",
            "/legal/privacy%2Fx, 400",
            "/legal/%70rivacy, 400"})
    void aPathThatOnlyLooksLikeALegalPageRedirectsNowhere(String path, int status) {
        for (String method : List.of("GET", "HEAD")) {
            HttpResponse<String> response = WebSession.signedOut(port).send(method, path, null);

            assertThat(response.statusCode()).as(method + " " + path).isEqualTo(status);
            assertThat(response.headers().firstValue("Location")).isEmpty();
        }
    }

    /**
     * Review ruling R8: the request's host, however it is given, never reaches the redirect's address: the
     * {@code Host} header, an absolute address in the request line, and {@code X-Forwarded-Host}, which Tomcat
     * believes only from the proxy and there is none here. The requests are written by hand: the JDK's client sets
     * {@code Host} itself.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "/legal/privacy | Host: elsewhere.example.net",
            "http://elsewhere.example.net/legal/privacy | Host: elsewhere.example.net",
            "/legal/privacy | X-Forwarded-Host: elsewhere.example.net"})
    void theRequestsHostNeverReachesTheRedirect(String target, String header) throws IOException {
        String answer = raw(target, header);

        assertThat(answer).startsWith("HTTP/1.1 302 ");
        assertThat(answer.lines().filter(line -> line.toLowerCase(Locale.ROOT).startsWith("location:")))
                .containsExactly("Location: https://www.example.com/service-privacy.html");
        assertThat(answer.toLowerCase(Locale.ROOT)).doesNotContain("set-cookie:").doesNotContain("elsewhere");
    }

    /** Amendment A12: no address under {@code /legal/} sets the CSRF cookie, not even an unknown one. */
    @Test
    void anUnknownAddressUnderLegalIs404AndSetsNoCookie() {
        HttpResponse<String> response = WebSession.signedOut(port).get(UNKNOWN);

        assertThat(response.statusCode()).isEqualTo(404);
        assertThat(response.body()).isEqualTo(WebSecurityTest.NOT_FOUND);
        assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    }

    @Test
    void signedInTheAddressesRedirectTooAndTheSessionGoesOnUnchanged() {
        WebSession session = signedIn().session();
        String sessionId = session.cookie(WebSecurity.SESSION_COOKIE);
        String token = session.cookie(WebSecurity.CSRF_COOKIE);

        for (String path : LegalPages.PATHS) {
            for (String method : List.of("GET", "HEAD")) {
                HttpResponse<String> response = session.send(method, path, null);

                assertThat(response.statusCode()).as(method + " " + path).isEqualTo(302);
                assertThat(response.headers().firstValue("Location")).hasValueSatisfying(
                        location -> assertThat(location).startsWith("https://www.example.com/").endsWith(".html"));
                assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
            }
        }

        assertThat(session.cookie(WebSecurity.SESSION_COOKIE)).isNotNull().isEqualTo(sessionId);
        assertThat(session.cookie(WebSecurity.CSRF_COOKIE)).isNotNull().isEqualTo(token);
        assertThat(session.get("/api/v1/me").statusCode()).isEqualTo(200);
    }

    /**
     * Only {@code GET} and {@code HEAD}: any other method gets exactly the answer of an unknown address, without the
     * CSRF token (a new browser each time), with it, and signed in.
     */
    @ParameterizedTest
    @ValueSource(strings = {"POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
    void anyOtherMethodGetsWhatAnUnknownAddressGets(String method) {
        WebSession withToken = WebSession.signedOut(port);
        withToken.get("/");
        assertThat(withToken.cookie(WebSecurity.CSRF_COOKIE)).isNotNull();
        WebSession signedIn = signedIn().session();

        for (String path : LegalPages.PATHS) {
            sameAnswer(WebSession.signedOut(port).send(method, path, null),
                    WebSession.signedOut(port).send(method, UNKNOWN, null));
            sameAnswer(withToken.send(method, path, null), withToken.send(method, UNKNOWN, null));
            sameAnswer(signedIn.send(method, path, null), signedIn.send(method, UNKNOWN, null));
        }
    }

    @ParameterizedTest
    @CsvSource({
            "https://www.example.com, https://www.example.com/service-privacy.html",
            "https://www.example.com/, https://www.example.com/service-privacy.html",
            "HTTPS://www.example.com:8443/, https://www.example.com:8443/service-privacy.html",
            "http://127.0.0.1:8081, http://127.0.0.1:8081/service-privacy.html"})
    void thePageHasOneSlashBeforeItAndTheSchemeInLowerCase(String website, String page) {
        assertThat(LegalPages.page(URI.create(website), "service-privacy.html")).isEqualTo(URI.create(page));
    }

    /**
     * {@code GET target} with {@code header}, written as is on a new connection with {@code Host: localhost} unless
     * {@code header} is a {@code Host} line, and the whole answer read as ISO-8859-1.
     */
    private String raw(String target, String header) throws IOException {
        String host = header.startsWith("Host:") ? "" : "Host: localhost:" + port + "\r\n";
        String request = "GET " + target + " HTTP/1.1\r\n" + host + header + "\r\nConnection: close\r\n\r\n";
        try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
            socket.setSoTimeout(10_000);
            socket.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
            return new String(socket.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
        }
    }

    private static void sameAnswer(HttpResponse<String> legal, HttpResponse<String> unknown) {
        assertThat(legal.statusCode()).as(legal.request().method() + " " + legal.uri().getPath())
                .isEqualTo(unknown.statusCode()).isIn(403, 404);
        assertThat(legal.body()).isEqualTo(unknown.body());
        assertThat(legal.headers().firstValue("Location")).isEmpty();
    }
}
