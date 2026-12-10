package com.witnyx.cloud.demo;

import com.witnyx.cloud.web.WebProperties;
import com.witnyx.cloud.web.WebSession;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The sign-in through the demo's own provider (plan M9c, rulings M9c-2 to M9c-4), as a browser on the demo's address
 * makes it: the code from the log is the only gate, the browser keeps the production cookies (decision 9), the
 * demo's addresses set no cookie and carry their own headers, and a page asked for on {@code localhost} moves to the
 * demo's address. Also the timestamp authority's address (ruling M9c-5).
 */
class DemoSignInTest extends DemoTest {

    private static final String CONTENT_SECURITY_POLICY =
            "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
    private static final String FORM = "application/x-www-form-urlencoded";
    private static final String TIMESTAMP_QUERY = "application/timestamp-query";
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    @Autowired
    private WebProperties web;

    @Test
    void theCodeSignsInAndTheBrowserKeepsOnlyTheTwoCookies() {
        WebSession browser = WebSession.signedOut(URI.create(baseUrl()));

        URI landing = DemoSignIn.signIn(browser, code());
        HttpResponse<String> me = browser.get("/api/v1/me");

        assertThat(landing).isEqualTo(URI.create("/"));
        assertThat(me.statusCode()).isEqualTo(200);
        JsonNode person = JSON.readTree(me.body());
        assertThat(person.get("displayName").asString()).isEqualTo("Demo person");
        assertThat(person.get("tenant").get("name").asString()).isEqualTo("Demo workspace");
        assertThat(browser.cookieNames()).containsExactlyInAnyOrder("__Host-witnyx", "__Host-XSRF-TOKEN");
    }

    @Test
    void theInstanceSaysDemo() {
        HttpResponse<String> response = WebSession.signedOut(URI.create(baseUrl())).get("/api/v1/instance");

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo("{\"operatorContact\":null,\"legalPages\":false,\"demo\":true}");
    }

    @Test
    void withoutTheCodeNoSessionIsMade() {
        WebSession browser = WebSession.signedOut(URI.create(baseUrl()));

        HttpResponse<String> form = DemoSignIn.form(browser);
        HttpResponse<byte[]> refused = DemoSignIn.submit(browser, form, DemoSignIn.wrongCode(code()));

        assertThat(form.statusCode()).isEqualTo(200);
        assertThat(form.headers().firstValue("Content-Type")).hasValue("text/html;charset=UTF-8");
        assertThat(form.body())
                .contains("<title>Witnyx demo: sign in</title>", "<h1>Witnyx demo: sign in</h1>",
                        "<p>Enter the sign-in code from the demo's log. It is on the line that starts with "
                                + "\"demo: sign in with code\".</p>",
                        "<label for=\"code\">Sign-in code</label>",
                        "<input id=\"code\" name=\"code\" type=\"text\" autocomplete=\"off\"",
                        "<button type=\"submit\">Sign in</button>")
                .doesNotContain("role=\"alert\"", "<script", "<style", "style=");
        assertThat(refused.statusCode()).isEqualTo(200);
        assertThat(refused.headers().firstValue("Location")).isEmpty();
        String again = new String(refused.body(), StandardCharsets.UTF_8);
        assertThat(again).contains(
                "<p role=\"alert\">That code is not right. Copy it from the demo's log and try again.</p>");
        assertThat(DemoSignIn.requestId(again)).isEqualTo(DemoSignIn.requestId(form.body()));
        assertThat(browser.get("/api/v1/me").statusCode()).isEqualTo(401);
    }

    /** A request used up, unknown or not made by the sign-in: {@code 400}, a page and a way back, never a redirect. */
    @Test
    void anExpiredOrBadSignInIs400WithTheWayBack() {
        WebSession browser = WebSession.signedOut(URI.create(baseUrl()));
        HttpResponse<String> form = DemoSignIn.form(browser);
        DemoSignIn.submit(browser, form, code());

        HttpResponse<byte[]> used = DemoSignIn.submit(browser, form, code());
        HttpResponse<byte[]> unknown = browser.postForm(DemoOidcController.AUTHORIZE_PATH,
                Map.of("request", "not-a-request", "code", code()));
        HttpResponse<String> bad = browser.get(DemoOidcController.AUTHORIZE_PATH
                + "?response_type=code&client_id=witnyx-demo&redirect_uri=http%3A%2F%2Fexample.com%2F&scope=openid"
                + "&state=s&nonce=n&code_challenge=c&code_challenge_method=S256");

        for (HttpResponse<byte[]> expired : List.of(used, unknown)) {
            assertThat(expired.statusCode()).isEqualTo(400);
            assertThat(expired.headers().firstValue("Location")).isEmpty();
            assertThat(new String(expired.body(), StandardCharsets.UTF_8)).contains(
                    "<p>This sign-in has expired. <a href=\"" + baseUrl() + "\">Go back to the demo</a> and sign in "
                            + "again.</p>").doesNotContain("<form");
        }
        assertThat(bad.statusCode()).isEqualTo(400);
        assertThat(bad.headers().firstValue("Location")).isEmpty();
        assertThat(bad.body()).contains("<a href=\"" + baseUrl() + "\">").doesNotContain("example.com", "<form");
    }

    @Test
    void theDemoAddressesSetNoCookie() throws Exception {
        WebSession browser = WebSession.signedOut(URI.create(baseUrl()));
        List<HttpResponse<?>> answers = new ArrayList<>();
        HttpResponse<String> form = DemoSignIn.form(browser);
        answers.add(form);
        answers.add(DemoSignIn.submit(browser, form, DemoSignIn.wrongCode(code())));
        answers.add(DemoSignIn.submit(browser, form, code()));
        answers.add(DemoSignIn.submit(browser, form, code()));
        answers.add(browser.get(DemoOidcController.AUTHORIZE_PATH + "?response_type=token"));
        answers.add(token(clientCredentials(), Map.of("grant_type", "authorization_code", "code", "made-up")));
        answers.add(token(null, Map.of("grant_type", "authorization_code", "code", "made-up")));
        answers.add(send("GET", DemoOidcController.JWKS_PATH, null, null));
        answers.add(send("POST", DemoTimestampController.PATH, TIMESTAMP_QUERY, timestampQuery()));
        answers.add(send("POST", DemoTimestampController.PATH, TIMESTAMP_QUERY, new byte[4097]));
        answers.add(send("GET", DemoTimestampController.PATH, null, null));
        answers.add(send("PUT", DemoOidcController.AUTHORIZE_PATH, null, null));
        answers.add(send("HEAD", DemoOidcController.JWKS_PATH, null, null));
        answers.add(send("GET", "/demo/oidc/userinfo", null, null));
        answers.add(send("GET", "/demo", null, null));

        assertThat(answers).extracting(HttpResponse::statusCode)
                .containsExactly(200, 200, 302, 400, 400, 400, 401, 200, 200, 413, 404, 404, 404, 404, 404);
        for (HttpResponse<?> answer : answers) {
            assertThat(answer.headers().allValues("Set-Cookie")).as(answer.request().uri().getPath()).isEmpty();
            assertThat(answer.headers().allValues("Content-Security-Policy")).as(answer.request().uri().getPath())
                    .containsExactly(CONTENT_SECURITY_POLICY);
            assertThat(answer.headers().allValues("Cache-Control")).as(answer.request().uri().getPath())
                    .containsExactly("no-store");
            assertThat(answer.headers().allValues("Referrer-Policy")).as(answer.request().uri().getPath())
                    .containsExactly("no-referrer");
        }
    }

    /** Ruling M9c-5: a query of at most 4096 bytes, as {@code application/timestamp-query}; the reply as DER. */
    @Test
    void theTimestampAuthorityAnswersAQueryAndRefusesOneTooLong() throws Exception {
        byte[] query = timestampQuery();

        HttpResponse<byte[]> granted = send("POST", DemoTimestampController.PATH, TIMESTAMP_QUERY, query);
        HttpResponse<byte[]> declaredTooLong = send("POST", DemoTimestampController.PATH, TIMESTAMP_QUERY,
                new byte[DemoTimestampAuthority.MAX_QUERY_BYTES + 1]);
        HttpResponse<byte[]> chunkedTooLong = HTTP.send(HttpRequest.newBuilder(
                        URI.create(baseUrl() + DemoTimestampController.PATH))
                .header("Content-Type", TIMESTAMP_QUERY)
                .POST(HttpRequest.BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(new byte[100_000])))
                .build(), HttpResponse.BodyHandlers.ofByteArray());
        HttpResponse<byte[]> otherType = send("POST", DemoTimestampController.PATH, "application/octet-stream", query);

        assertThat(granted.statusCode()).isEqualTo(200);
        assertThat(granted.headers().firstValue("Content-Type")).hasValue("application/timestamp-reply");
        TimeStampResponse reply = new TimeStampResponse(granted.body());
        reply.validate(new TimeStampRequest(query));
        assertThat(reply.getStatus()).isEqualTo(PKIStatus.GRANTED);
        assertThat(declaredTooLong.statusCode()).isEqualTo(413);
        assertThat(chunkedTooLong.statusCode()).isEqualTo(413);
        assertThat(otherType.statusCode()).isEqualTo(415);
    }

    @Test
    void aPageOnLocalhostMovesTo127001() throws Exception {
        URI page = URI.create("http://localhost:" + port() + "/services?x=1");

        HttpResponse<byte[]> moved = HTTP.send(HttpRequest.newBuilder(page).GET().build(),
                HttpResponse.BodyHandlers.ofByteArray());
        HttpResponse<byte[]> movedHead = HTTP.send(HttpRequest.newBuilder(page).HEAD().build(),
                HttpResponse.BodyHandlers.ofByteArray());
        HttpResponse<byte[]> posted = HTTP.send(HttpRequest.newBuilder(page)
                .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofByteArray());

        assertThat(moved.statusCode()).isEqualTo(302);
        assertThat(moved.headers().firstValue("Location")).hasValue(baseUrl() + "/services?x=1");
        assertThat(moved.headers().allValues("Set-Cookie")).isEmpty();
        assertThat(movedHead.statusCode()).isEqualTo(302);
        assertThat(movedHead.headers().firstValue("Location")).hasValue(baseUrl() + "/services?x=1");
        assertThat(posted.statusCode()).isNotEqualTo(302);
    }

    @Test
    void theReadinessProbeOnLocalhostIsNotMoved() throws Exception {
        HttpResponse<String> probe = HTTP.send(HttpRequest.newBuilder(
                        URI.create("http://localhost:" + port() + "/actuator/health/readiness")).GET().build(),
                HttpResponse.BodyHandlers.ofString());

        assertThat(probe.request().uri().getHost()).isEqualTo("localhost");
        assertThat(probe.statusCode()).isEqualTo(200);
    }

    /** {@code Basic} with the demo's client id and secret, as the sign-in sends them. */
    private String clientCredentials() {
        return "Basic " + Base64.getEncoder().encodeToString((web.oidc().clientId() + ":" + web.oidc().clientSecret())
                .getBytes(StandardCharsets.UTF_8));
    }

    private HttpResponse<byte[]> token(@Nullable String authorization, Map<String, String> fields)
            throws IOException, InterruptedException {
        StringBuilder form = new StringBuilder();
        fields.forEach((name, value) -> form.append(form.isEmpty() ? "" : "&").append(name).append('=').append(value));
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(baseUrl() + DemoOidcController.TOKEN_PATH))
                .header("Content-Type", FORM)
                .POST(HttpRequest.BodyPublishers.ofString(form.toString()));
        if (authorization != null) {
            request.header("Authorization", authorization);
        }
        return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private HttpResponse<byte[]> send(String method, String path, @Nullable String contentType,
                                      byte @Nullable [] body) throws IOException, InterruptedException {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(baseUrl() + path)).method(method,
                body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(body));
        if (contentType != null) {
            request.header("Content-Type", contentType);
        }
        return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    /** A query for a SHA-256 imprint, as the demo's timestamp client sends it. */
    private static byte[] timestampQuery() throws IOException {
        TimeStampRequestGenerator generator = new TimeStampRequestGenerator();
        generator.setCertReq(true);
        return generator.generate(TSPAlgorithms.SHA256, new byte[32]).getEncoded();
    }
}
