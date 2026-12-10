package com.witnyx.cloud.web;

import org.jspecify.annotations.Nullable;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.StringJoiner;

/**
 * Helpers for tests of the web app's API answers (plan C5A, Task 3): reading an answer as JSON, writing a time as the
 * API writes it, a change sent with the session's cookies but without the CSRF header, as a page of another site
 * could send it, and a request that asks for something other than JSON.
 */
final class ApiRequests {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    private ApiRequests() {
    }

    /** The answer's body as JSON. */
    static JsonNode json(HttpResponse<String> response) {
        return JSON.readTree(response.body());
    }

    /** A time as the API writes it: {@code uuuu-MM-dd'T'HH:mm:ss.SSS'Z'}. */
    static String time(Instant instant) {
        return ApiJson.INSTANT.format(instant);
    }

    /**
     * {@code method path} with the session's cookie and its CSRF cookie, but no {@code X-XSRF-TOKEN} header, and
     * {@code json} as an {@code application/json} body (none when null).
     */
    static HttpResponse<String> withoutCsrfHeader(int port, WebSession session, String method, String path,
                                                  @Nullable String json) {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .method(method, json == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8));
        if (json != null) {
            request.header("Content-Type", "application/json");
        }
        return exchange(request, session);
    }

    /** {@code GET path} with the session's cookies, asking for {@code accept} only. */
    static HttpResponse<String> accepting(int port, WebSession session, String path, String accept) {
        return exchange(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).GET()
                .header("Accept", accept), session);
    }

    private static HttpResponse<String> exchange(HttpRequest.Builder request, WebSession session) {
        StringJoiner cookies = new StringJoiner("; ");
        for (String name : new String[] {WebSecurity.SESSION_COOKIE, WebSecurity.CSRF_COOKIE}) {
            String value = session.cookie(name);
            if (value != null) {
                cookies.add(name + "=" + value);
            }
        }
        if (cookies.length() > 0) {
            request.header("Cookie", cookies.toString());
        }
        try {
            return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted", e);
        }
    }
}
