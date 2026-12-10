package com.witnyx.cloud.web;

import com.witnyx.cloud.DatabaseTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The web off, as the test profile and a fresh install have it (plan C5A, ruling 7): the web chain answers
 * {@code 404} for every request, with no session and no CSRF cookie, and no sign-in or sign-out address exists. The
 * other three chains answer as before; their own tests are unchanged. A website address is set (plan C5B2, review
 * ruling R1), so the legal pages' {@code 404} here is the web chain's: without one, {@code LegalPages} would answer
 * the same {@code 404} itself.
 */
class WebOffTest extends DatabaseTest {

    /** The website of {@link #aWebsiteAddress}. */
    private static final String WEBSITE = "https://www.example.com/";

    @LocalServerPort
    int port;

    @Autowired
    WebProperties web;

    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    @DynamicPropertySource
    static void aWebsiteAddress(DynamicPropertyRegistry registry) {
        registry.add("witnyx.web.website-url", () -> WEBSITE);
    }

    @AfterEach
    void closeClient() {
        http.close();
    }

    @Test
    void theTestProfileHasTheWebOff() {
        assertThat(web.enabled()).isFalse();
        assertThat(web.websiteUrl()).isEqualTo(URI.create(WEBSITE));
    }

    /**
     * Plan C5B2, ruling 12 and review ruling R1: with the web off, the legal pages' addresses are {@code 404} for
     * {@code GET} and {@code HEAD} although a website address is set: no redirect, no session and no cookie.
     */
    @ParameterizedTest
    @ValueSource(strings = {"/legal/privacy", "/legal/processing-agreement", "/legal/sub-processors"})
    void theLegalPagesAre404ForGetAndHeadThoughAWebsiteIsSet(String path) throws Exception {
        for (String method : List.of("GET", "HEAD")) {
            HttpResponse<String> response = send(method, path);

            assertThat(response.statusCode()).as(method + " " + path).isEqualTo(404);
            assertThat(response.headers().firstValue("Location")).isEmpty();
            assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
            assertThat(response.headers().allValues("Cache-Control")).containsExactly("no-store");
        }
    }

    @ParameterizedTest
    @MethodSource("webAddresses")
    void everyAddressOfTheWebChainIs404(String method, String path) throws Exception {
        HttpResponse<String> response = send(method, path,
                "Cookie", WebSecurity.CSRF_COOKIE + "=t", WebSecurity.CSRF_HEADER, "t");

        assertThat(response.statusCode()).isEqualTo(404);
        assertThat(response.body()).isEqualTo(WebSecurityTest.NOT_FOUND);
        assertThat(response.headers().allValues("Cache-Control")).containsExactly("no-store");
        assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
        assertThat(response.headers().firstValue("Location")).isEmpty();
    }

    static Stream<Arguments> webAddresses() {
        return Stream.of(
                Arguments.of("GET", "/"),
                Arguments.of("GET", "/index.html"),
                Arguments.of("GET", "/services/abc"),
                Arguments.of("GET", "/findings/abc"),
                Arguments.of("GET", "/assets/app.js"),
                Arguments.of("GET", "/api/v1/me"),
                Arguments.of("POST", "/api/v1/services"),
                Arguments.of("GET", "/oauth2/authorization/oidc"),
                Arguments.of("GET", "/login/oauth2/code/oidc?code=c0de&state=st4te"),
                Arguments.of("GET", "/login"),
                Arguments.of("POST", "/logout"),
                Arguments.of("GET", "/actuator"),
                Arguments.of("GET", "/error"),
                Arguments.of("GET", "/legal/privacy"),
                Arguments.of("GET", "/legal/processing-agreement"),
                Arguments.of("GET", "/legal/sub-processors"));
    }

    /** No CSRF check runs while the web is off: a change without a token is the same 404. */
    @Test
    void aChangeWithoutATokenIsThe404Too() throws Exception {
        HttpResponse<String> response = send("POST", "/logout");

        assertThat(response.statusCode()).isEqualTo(404);
        assertThat(response.body()).isEqualTo(WebSecurityTest.NOT_FOUND);
    }

    /**
     * Amendment A1: "404 while off" holds for requests. What Tomcat refuses before any filter runs keeps its status,
     * and under {@code /api/v1} it is still the API's JSON (amendment A2).
     */
    @Test
    void aRefusalByTomcatUnderTheApiKeepsItsStatusAsTheApisJson() throws Exception {
        HttpResponse<String> response = send("TRACE", "/api/v1/me");

        assertThat(response.statusCode()).isEqualTo(405);
        assertThat(response.body()).isEqualTo("{\"error\":{\"code\":\"method_not_allowed\",\"message\":\"this "
                + "method is not allowed at this address\"}}");
    }

    @Test
    void theUploadTheAcknowledgePagesAndTheHealthCheckStillAnswer() throws Exception {
        HttpResponse<String> upload = send("POST", "/api/v1/deploys");
        HttpResponse<String> ack = send("GET", "/ack/not-a-token");
        HttpResponse<String> health = send("GET", "/actuator/health");

        assertThat(upload.statusCode()).isEqualTo(401);
        assertThat(upload.body()).contains("\"code\":\"unauthorized\"");
        assertThat(ack.statusCode()).isEqualTo(404);
        assertThat(ack.body()).contains("<h1>Link not valid</h1>");
        assertThat(health.statusCode()).isEqualTo(200);
        for (HttpResponse<String> response : List.of(upload, ack, health)) {
            assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
            assertThat(response.headers().firstValue("X-Frame-Options")).isEmpty();
        }
    }

    private HttpResponse<String> send(String method, String path, String... headers) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .method(method, HttpRequest.BodyPublishers.noBody());
        if (headers.length > 0) {
            request.headers(headers);
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }
}
