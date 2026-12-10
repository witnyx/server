package com.witnyx.cloud.feeds;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

/**
 * A byte-exact HTTP GET or POST for feed snapshots (ruling 3). It returns exactly the bytes served and never
 * decodes them.
 * <ul>
 *   <li>{@code https} to any host is fetched: feed URLs come only from operator configuration, through
 *       {@link FeedUrls}. Plain {@code http} is fetched only when the fetcher was built with
 *       {@code allowLoopbackHttp} (tests do this; {@link #create(String)} never does) and the host is
 *       {@code localhost}, {@code 127.0.0.1} or {@code ::1}. Any other URL is refused before the network is
 *       touched.</li>
 *   <li>Redirects are never followed: a 3xx is an {@code HTTP_STATUS} failure like any other non-2xx.</li>
 *   <li>The byte cap is enforced while reading: a declared {@code Content-Length} over the cap is refused before
 *       the body is read, and a body without one stops being read one byte past the cap.</li>
 *   <li>The whole exchange, the request body, the headers and the response body, must complete within one
 *       request timeout. Two timers enforce it: the JDK's request timeout (headers, and sometimes the body) and a
 *       watchdog that closes the body stream when the time left runs out. Either may end a stalled read first, so
 *       a read failure after the deadline is always a {@code TIMEOUT}.</li>
 *   <li>Extra request headers carry secrets (an API key, a token). Their values never reach an exception message,
 *       and the fetcher logs nothing. A header the fetcher sets itself ({@code Accept}, {@code User-Agent},
 *       {@code Content-Type}) or that the JDK manages cannot be given as an extra header.</li>
 *   <li>Exception messages are fixed text: never the body, a header, or a lower-level exception's message.</li>
 * </ul>
 */
public final class FeedFetcher {

    /** The largest cap a Java byte array can hold. */
    public static final long MAX_CAP = Integer.MAX_VALUE - 8;

    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]");

    /** An HTTP field name (RFC 9110 section 5.1): a token. */
    private static final Pattern HEADER_NAME = Pattern.compile("[!#$%&'*+.^_`|~0-9A-Za-z-]+");

    /** Set by the fetcher itself, or managed by the JDK client; compared in lower case. */
    private static final Set<String> RESERVED_HEADERS = Set.of(
            "accept", "user-agent", "content-type",
            "connection", "content-length", "expect", "host", "upgrade", "transfer-encoding");

    private final HttpClient client;
    private final String userAgent;
    private final Duration requestTimeout;
    private final boolean allowLoopbackHttp;

    /**
     * {@code client} must not follow redirects. {@code allowLoopbackHttp} lets plain {@code http} reach the loopback
     * hosts, for tests only; production code uses {@link #create(String)}, which leaves it off.
     */
    public FeedFetcher(HttpClient client, String userAgent, Duration requestTimeout, boolean allowLoopbackHttp) {
        this.client = Objects.requireNonNull(client, "client");
        this.userAgent = Objects.requireNonNull(userAgent, "userAgent");
        this.requestTimeout = Objects.requireNonNull(requestTimeout, "requestTimeout");
        this.allowLoopbackHttp = allowLoopbackHttp;
        if (client.followRedirects() != HttpClient.Redirect.NEVER) {
            throw new IllegalArgumentException("the client must not follow redirects");
        }
    }

    /**
     * The production fetcher: {@code https} only, 10 s to connect, 60 s for the whole exchange, no redirects.
     */
    public static FeedFetcher create(String userAgent) {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        return new FeedFetcher(client, userAgent, Duration.ofSeconds(60), false);
    }

    /**
     * GETs {@code uri} with no extra headers and returns the exact bytes of a 2xx response.
     *
     * @throws IllegalArgumentException unless {@code 1 <= maxBytes <= MAX_CAP}
     * @throws FetchException           when the URL is refused or no complete 2xx body of at most {@code maxBytes}
     *                                  bytes arrived
     */
    public FetchResult fetch(URI uri, String accept, long maxBytes) throws FetchException {
        return fetch(uri, accept, maxBytes, Map.of());
    }

    /**
     * GETs {@code uri} with the extra {@code headers} and returns the exact bytes of a 2xx response.
     *
     * @throws IllegalArgumentException unless {@code 1 <= maxBytes <= MAX_CAP}, or for a header name that is not
     *                                  a token or is reserved, or a value outside visible ASCII, space and tab;
     *                                  before any network, and the message never quotes a header
     * @throws FetchException           when the URL is refused or no complete 2xx body of at most {@code maxBytes}
     *                                  bytes arrived
     */
    public FetchResult fetch(URI uri, String accept, long maxBytes, Map<String, String> headers)
            throws FetchException {
        return exchange(uri, accept, maxBytes, headers, null, null);
    }

    /**
     * POSTs {@code body} as {@code contentType} to {@code uri} with the extra {@code headers}, and returns the exact
     * bytes of a 2xx response. The rules are those of {@link #fetch(URI, String, long, Map)}: URL refusal, no
     * redirects, the cap while reading, one deadline for the whole exchange and fixed messages.
     *
     * @throws IllegalArgumentException as for {@link #fetch(URI, String, long, Map)}, and for a content type
     *                                  outside visible ASCII, space and tab
     * @throws FetchException           when the URL is refused or no complete 2xx body of at most {@code maxBytes}
     *                                  bytes arrived
     */
    public FetchResult post(URI uri, String contentType, byte[] body, String accept, long maxBytes,
                            Map<String, String> headers) throws FetchException {
        Objects.requireNonNull(contentType, "contentType");
        Objects.requireNonNull(body, "body");
        return exchange(uri, accept, maxBytes, headers, contentType, body);
    }

    /** One request: a GET when {@code requestBody} is null, otherwise a POST of it. */
    private FetchResult exchange(URI uri, String accept, long maxBytes, Map<String, String> headers,
                                 String contentType, byte[] requestBody) throws FetchException {
        Objects.requireNonNull(uri, "uri");
        Objects.requireNonNull(accept, "accept");
        Objects.requireNonNull(headers, "headers");
        if (maxBytes < 1 || maxBytes > MAX_CAP) {
            throw new IllegalArgumentException("maxBytes must be between 1 and " + MAX_CAP);
        }
        checkValue(accept);
        if (contentType != null) {
            checkValue(contentType);
        }
        checkHeaders(headers);
        refuseUnlessAllowed(uri);
        HttpRequest.Builder builder = HttpRequest.newBuilder(uri)
                .timeout(requestTimeout)
                .header("Accept", accept)
                .header("User-Agent", userAgent);
        if (requestBody == null) {
            builder.GET();
        } else {
            builder.POST(HttpRequest.BodyPublishers.ofByteArray(requestBody)).header("Content-Type", contentType);
        }
        headers.forEach(builder::header);
        HttpRequest request = builder.build();
        long startedNanos = System.nanoTime();
        HttpResponse<InputStream> response = send(request);
        InputStream body = response.body();
        try {
            int status = response.statusCode();
            if (status < 100 || status > 599) {
                // the JDK accepts any 3-digit status; evidence records only 100 to 599, so this is a network fault
                throw new FetchException(FetchException.Kind.NETWORK, "network error (status outside 100 to 599)");
            }
            if (status < 200 || status > 299) {
                throw FetchException.httpStatus(status);
            }
            OptionalLong declared = response.headers().firstValueAsLong("Content-Length");
            if (declared.isPresent() && declared.getAsLong() > maxBytes) {
                throw tooLarge(maxBytes);
            }
            byte[] bytes = readCapped(body, maxBytes, startedNanos);
            String responseType = response.headers().firstValue("Content-Type").orElse(null);
            return new FetchResult(uri, status, responseType, bytes);
        } finally {
            closeQuietly(body);
        }
    }

    /**
     * The JDK's own checks quote a bad name or value in their message, and a value may be a secret, so the
     * fetcher checks first, with fixed messages.
     */
    private static void checkHeaders(Map<String, String> headers) {
        for (Map.Entry<String, String> header : headers.entrySet()) {
            String name = header.getKey();
            if (name == null || !HEADER_NAME.matcher(name).matches()) {
                throw new IllegalArgumentException("a header name is not an HTTP token");
            }
            if (RESERVED_HEADERS.contains(name.toLowerCase(Locale.ROOT))) {
                throw new IllegalArgumentException("a header name is reserved for the fetcher or the client");
            }
            if (header.getValue() == null) {
                throw new IllegalArgumentException("a header value is null");
            }
            checkValue(header.getValue());
        }
    }

    private static void checkValue(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if ((c < 0x20 || c > 0x7E) && c != '\t') {
                throw new IllegalArgumentException("a header value holds a character outside visible ASCII");
            }
        }
    }

    private void refuseUnlessAllowed(URI uri) throws FetchException {
        String host = uri.getHost();
        if (host == null) {
            throw new FetchException(FetchException.Kind.REFUSED_URL, "refused: the URL has no host");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        boolean httpAllowed = allowLoopbackHttp && LOOPBACK_HOSTS.contains(host.toLowerCase(Locale.ROOT));
        if (!scheme.equals("https") && !(scheme.equals("http") && httpAllowed)) {
            throw new FetchException(FetchException.Kind.REFUSED_URL, allowLoopbackHttp
                    ? "refused: only https, or http to localhost, 127.0.0.1 or ::1, is fetched"
                    : "refused: only https is fetched");
        }
    }

    private HttpResponse<InputStream> send(HttpRequest request) throws FetchException {
        try {
            return client.send(request, HttpResponse.BodyHandlers.ofInputStream());
        } catch (HttpTimeoutException e) {
            throw timeout();
        } catch (IOException e) {
            throw network(e);
        } catch (IllegalArgumentException e) {
            // the JDK parser throws this for a malformed header; its message can quote the server, so none is kept
            throw new FetchException(FetchException.Kind.NETWORK, "network error (malformed response header)");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new FetchException(FetchException.Kind.NETWORK, "interrupted while waiting for the response");
        }
    }

    /**
     * Reads at most {@code maxBytes}, then one more byte to prove the body ended. A watchdog closes the stream
     * when the time left of the request timeout (counted from {@code startedNanos}) runs out, which unblocks a
     * read that is waiting. The JDK's own request timer, started at send, can end the read first with a plain
     * {@code IOException}; a failure at or past the deadline is therefore a timeout whichever timer fired.
     */
    private byte[] readCapped(InputStream body, long maxBytes, long startedNanos) throws FetchException {
        long deadlineNanos = requestTimeout.toNanos();
        long leftNanos = Math.max(0, deadlineNanos - (System.nanoTime() - startedNanos));
        AtomicBoolean timedOut = new AtomicBoolean();
        CompletableFuture<Void> watchdog = CompletableFuture.runAsync(() -> {
            timedOut.set(true);
            closeQuietly(body);
        }, CompletableFuture.delayedExecutor(leftNanos, TimeUnit.NANOSECONDS));
        try {
            byte[] bytes = body.readNBytes((int) maxBytes);
            if (body.read() != -1) {
                throw tooLarge(maxBytes);
            }
            return bytes;
        } catch (IOException e) {
            boolean pastDeadline = System.nanoTime() - startedNanos >= deadlineNanos;
            throw timedOut.get() || pastDeadline || e instanceof HttpTimeoutException ? timeout() : network(e);
        } finally {
            watchdog.cancel(false);
        }
    }

    private FetchException timeout() {
        return new FetchException(FetchException.Kind.TIMEOUT, "no complete response within " + requestTimeout);
    }

    private static FetchException tooLarge(long maxBytes) {
        return new FetchException(FetchException.Kind.TOO_LARGE, "the body is larger than " + maxBytes + " bytes");
    }

    /** Names the exception class only: JDK messages can quote the server's status line or headers. */
    private static FetchException network(IOException e) {
        return new FetchException(FetchException.Kind.NETWORK, "network error (" + e.getClass().getSimpleName() + ")");
    }

    private static void closeQuietly(InputStream in) {
        try {
            in.close();
        } catch (IOException ignored) {
            // nothing more to release
        }
    }
}
