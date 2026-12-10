package com.witnyx.cloud.web;

import com.witnyx.cloud.testing.TestOidcProvider;
import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.StringJoiner;

/**
 * A browser's session with the application, for tests (plan C5A, interface 3 and amendment A8): the JDK's HTTP
 * client with a cookie jar of its own. The JDK's {@code CookieManager} drops a {@code Secure} cookie over
 * {@code http}, and every cookie of the web chain is {@code Secure}, so this jar keeps cookies by name, sends them
 * back to the application only (never to the provider) and drops one that expires. It keeps them over plain
 * {@code http} at its address, {@code http://localhost:<port>} or the one {@link #signedOut(URI)} is given, as
 * Chromium does on a loopback address such as {@code http://127.0.0.1:<port>} (plan M9c). It never follows a
 * redirect by itself; {@link #signIn} follows the sign-in's whole chain, through the provider, as a browser does.
 */
public final class WebSession {

    /** One client for every session: it holds no cookie itself. */
    private static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    /** The most redirects a sign-in may take: the provider and back, then the landing page. */
    private static final int MAX_REDIRECTS = 10;

    private final URI base;
    private final Map<String, String> cookies = new LinkedHashMap<>();
    private final List<HttpResponse<String>> chain = new ArrayList<>();
    private @Nullable URI landing;

    private WebSession(URI base) {
        this.base = base;
    }

    /** A session that has not signed in: an empty cookie jar. */
    public static WebSession signedOut(int port) {
        return new WebSession(URI.create("http://localhost:" + port));
    }

    /**
     * A session that has not signed in, at {@code base}, such as {@code http://127.0.0.1:<port>}: an empty cookie
     * jar, which keeps the application's {@code Secure} cookies there as Chromium does (plan M9c, decision 9).
     */
    public static WebSession signedOut(URI base) {
        return new WebSession(base);
    }

    /**
     * Signs in as the provider's current person ({@link TestOidcProvider#signInAs}): starts at
     * {@code /oauth2/authorization/oidc} and follows every redirect, to the provider and back, until an answer that
     * is not a redirect. Where that was is {@link #landing()}: {@code /} after a sign-in, or
     * {@code /?signin=not-invited} or {@code /?signin=failed}.
     *
     * @throws IllegalStateException when the provider refuses a request, or the chain does not end
     */
    public static WebSession signIn(int port, TestOidcProvider provider) {
        WebSession session = signedOut(port);
        return session.signInAgain(provider);
    }

    /** As {@link #signIn}, in this session's own cookie jar: a second sign-in in the same browser. */
    public WebSession signInAgain(TestOidcProvider provider) {
        WebSession session = this;
        session.chain.clear();
        URI next = session.base.resolve(SignIn.START);
        for (int i = 0; i < MAX_REDIRECTS; i++) {
            boolean ours = session.ours(next);
            HttpResponse<String> response = session.exchange(HttpRequest.newBuilder(next).GET(), ours,
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            session.chain.add(response);
            String location = response.headers().firstValue("Location").orElse(null);
            if (response.statusCode() / 100 != 3 || location == null) {
                if (!ours) {
                    throw new IllegalStateException("the test provider refused a request: "
                            + response.statusCode() + " " + response.body());
                }
                session.landing = URI.create(next.getRawPath()
                        + (next.getRawQuery() == null ? "" : "?" + next.getRawQuery()));
                return session;
            }
            next = next.resolve(location);
        }
        throw new IllegalStateException("the sign-in took more than " + MAX_REDIRECTS + " redirects");
    }

    /** Where the sign-in's chain ended, as a path and query on the application; null before a sign-in. */
    public @Nullable URI landing() {
        return landing;
    }

    /** Every answer of the sign-in's chain, in order: the application's and the provider's. */
    public List<HttpResponse<String>> chain() {
        return List.copyOf(chain);
    }

    /** The value of the cookie {@code name} in the jar, or null. */
    public @Nullable String cookie(String name) {
        return cookies.get(name);
    }

    /** The names of the cookies in the jar. */
    public Set<String> cookieNames() {
        return Set.copyOf(cookies.keySet());
    }

    /** {@code GET path}, with the jar's cookies. */
    public HttpResponse<String> get(String path) {
        return exchange(HttpRequest.newBuilder(base.resolve(path)).GET(), true,
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    /**
     * {@code method path} as the web app sends a change: the jar's cookies, the CSRF cookie's value as
     * {@code X-XSRF-TOKEN}, and {@code json} as an {@code application/json} body, or no body when null.
     */
    public HttpResponse<String> send(String method, String path, @Nullable String json) {
        HttpRequest.Builder request = HttpRequest.newBuilder(base.resolve(path)).method(method,
                json == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8));
        if (json != null) {
            request.header("Content-Type", "application/json");
        }
        String token = cookies.get(WebSecurity.CSRF_COOKIE);
        if (token != null) {
            request.header(WebSecurity.CSRF_HEADER, token);
        }
        return exchange(request, true, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    /**
     * A form submission, as the export form sends it (ruling 17): {@code fields} and the CSRF cookie's value as
     * {@code _csrf}, {@code application/x-www-form-urlencoded}. The answer's body is kept as bytes.
     */
    public HttpResponse<byte[]> postForm(String path, Map<String, String> fields) {
        StringJoiner body = new StringJoiner("&");
        Map<String, String> all = new LinkedHashMap<>(fields);
        String token = cookies.get(WebSecurity.CSRF_COOKIE);
        if (token != null) {
            all.put(WebSecurity.CSRF_FIELD, token);
        }
        all.forEach((name, value) -> body.add(URLEncoder.encode(name, StandardCharsets.UTF_8) + "="
                + URLEncoder.encode(value, StandardCharsets.UTF_8)));
        HttpRequest.Builder request = HttpRequest.newBuilder(base.resolve(path))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString(), StandardCharsets.UTF_8));
        return exchange(request, true, HttpResponse.BodyHandlers.ofByteArray());
    }

    /** {@code POST /logout} with the CSRF header, as the web app signs out. */
    public HttpResponse<String> logout() {
        return send("POST", "/logout", null);
    }

    private boolean ours(URI address) {
        return base.getHost().equals(address.getHost()) && base.getPort() == address.getPort();
    }

    /** Sends {@code request}: with the jar's cookies when it goes to the application, whose cookies it keeps. */
    private <T> HttpResponse<T> exchange(HttpRequest.Builder request, boolean ours,
                                         HttpResponse.BodyHandler<T> body) {
        if (ours && !cookies.isEmpty()) {
            StringJoiner header = new StringJoiner("; ");
            cookies.forEach((name, value) -> header.add(name + "=" + value));
            request.header("Cookie", header.toString());
        }
        HttpResponse<T> response;
        try {
            response = HTTP.send(request.build(), body);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted", e);
        }
        if (ours) {
            response.headers().allValues("Set-Cookie").forEach(this::keep);
        }
        return response;
    }

    /** Keeps a {@code Set-Cookie}, or drops the cookie when it has already expired. */
    private void keep(String setCookie) {
        String[] parts = setCookie.split(";");
        int equals = parts[0].indexOf('=');
        String name = parts[0].substring(0, equals).trim();
        String value = parts[0].substring(equals + 1).trim();
        boolean expired = false;
        for (int i = 1; i < parts.length; i++) {
            String part = parts[i].trim();
            String lower = part.toLowerCase(Locale.ROOT);
            if (lower.startsWith("max-age=")) {
                expired |= Long.parseLong(part.substring("max-age=".length())) <= 0;
            } else if (lower.startsWith("expires=")) {
                expired |= expired(part.substring("expires=".length()));
            }
        }
        if (expired) {
            cookies.remove(name);
        } else {
            cookies.put(name, value);
        }
    }

    private static boolean expired(String date) {
        try {
            return !ZonedDateTime.parse(date, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().isAfter(Instant.now());
        } catch (DateTimeParseException e) {
            return false;
        }
    }
}
