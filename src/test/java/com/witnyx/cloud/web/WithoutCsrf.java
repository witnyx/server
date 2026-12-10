package com.witnyx.cloud.web;

import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.StringJoiner;

/**
 * A change sent with a signed-in session's cookies and no CSRF token, neither {@code X-XSRF-TOKEN} nor
 * {@code _csrf}: what a page of another site could make a browser send. For tests that the web chain refuses it
 * (plan C5A, ruling 5).
 */
final class WithoutCsrf {

    private static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    private WithoutCsrf() {
    }

    /**
     * {@code method path} on the application at {@code port}, with {@code session}'s session and CSRF cookies.
     *
     * @param contentType the body's type, or null for no body
     * @param body        the body; ignored when {@code contentType} is null
     */
    static HttpResponse<String> send(int port, WebSession session, String method, String path,
                                     @Nullable String contentType, String body) {
        StringJoiner cookies = new StringJoiner("; ");
        for (String name : List.of(WebSecurity.SESSION_COOKIE, WebSecurity.CSRF_COOKIE)) {
            String value = session.cookie(name);
            if (value != null) {
                cookies.add(name + "=" + value);
            }
        }
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("Cookie", cookies.toString())
                .method(method, contentType == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        if (contentType != null) {
            request.header("Content-Type", contentType);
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
