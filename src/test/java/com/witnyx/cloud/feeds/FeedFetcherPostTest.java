package com.witnyx.cloud.feeds;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The fetcher's POST and its extra headers (plan C2, Task 8). The GET rules of {@link FeedFetcherTest} hold for
 * both: URL refusal, no redirects, the cap while reading, one deadline, fixed messages. Header values are secrets
 * (an API key, a token), so no message may quote them.
 */
class FeedFetcherPostTest {

    private static final String USER_AGENT = "witnyx-test/1.0 (+https://witnyx.dev)";
    private static final String ACCEPT = "application/json";
    private static final String JSON = "application/json";
    private static final String SECRET = "SECRET-TOKEN-VALUE";
    private static final Duration SHORT = Duration.ofMillis(250);
    private static final byte[] QUERY = "{\"queries\":[{\"package\":{\"purl\":\"pkg:npm/lodash@4.17.20\"}}]}"
            .getBytes(StandardCharsets.UTF_8);

    private final CountDownLatch release = new CountDownLatch(1);
    private final AtomicInteger hits = new AtomicInteger();
    private HttpServer server;
    private ExecutorService handlers;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        handlers = Executors.newVirtualThreadPerTaskExecutor();
        server.setExecutor(handlers);
        server.start();
    }

    @AfterEach
    void stopServer() {
        release.countDown();
        server.stop(0);
        handlers.close();
    }

    @Test
    void aPostSendsTheMethodTheBodyTheContentTypeAndTheHeaders() throws Exception {
        AtomicReference<String> method = new AtomicReference<>();
        AtomicReference<byte[]> received = new AtomicReference<>();
        AtomicReference<Headers> headers = new AtomicReference<>();
        byte[] answer = "{\"results\":[{}]}".getBytes(StandardCharsets.UTF_8);
        server.createContext("/v1/querybatch", exchange -> {
            method.set(exchange.getRequestMethod());
            headers.set(exchange.getRequestHeaders());
            try (InputStream in = exchange.getRequestBody()) {
                received.set(in.readAllBytes());
            }
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            respond(exchange, 200, answer);
        });
        Map<String, String> extra = new LinkedHashMap<>();
        extra.put("Authorization", "Bearer " + SECRET);
        extra.put("apiKey", SECRET);

        FetchResult result = fetcher().post(url("/v1/querybatch"), JSON, QUERY, ACCEPT, 1000, extra);

        assertThat(method.get()).isEqualTo("POST");
        assertThat(received.get()).isEqualTo(QUERY);
        assertThat(headers.get().get("Content-Type")).containsExactly(JSON);
        assertThat(headers.get().get("Accept")).containsExactly(ACCEPT);
        assertThat(headers.get().get("User-Agent")).containsExactly(USER_AGENT);
        assertThat(headers.get().get("Authorization")).containsExactly("Bearer " + SECRET);
        assertThat(headers.get().get("apiKey")).containsExactly(SECRET);
        assertThat(result.status()).isEqualTo(200);
        assertThat(result.body()).isEqualTo(answer);
        assertThat(result.contentType()).isEqualTo("application/json");
        assertThat(result.uri()).isEqualTo(url("/v1/querybatch"));
    }

    @Test
    void aGetSendsTheExtraHeadersAndNoBody() throws Exception {
        AtomicReference<String> method = new AtomicReference<>();
        AtomicReference<byte[]> received = new AtomicReference<>();
        AtomicReference<Headers> headers = new AtomicReference<>();
        server.createContext("/repos", exchange -> {
            method.set(exchange.getRequestMethod());
            headers.set(exchange.getRequestHeaders());
            try (InputStream in = exchange.getRequestBody()) {
                received.set(in.readAllBytes());
            }
            respond(exchange, 200, bytes(3));
        });

        FetchResult result = fetcher().fetch(url("/repos"), ACCEPT, 100,
                Map.of("Authorization", "Bearer " + SECRET));

        assertThat(method.get()).isEqualTo("GET");
        assertThat(received.get()).isEmpty();
        assertThat(headers.get().get("Authorization")).containsExactly("Bearer " + SECRET);
        assertThat(headers.get().get("Accept")).containsExactly(ACCEPT);
        assertThat(headers.get().containsKey("Content-Type")).isFalse();
        assertThat(result.body()).isEqualTo(bytes(3));
    }

    @Test
    void theThreeArgumentFetchSendsNoExtraHeader() throws Exception {
        AtomicReference<Headers> headers = new AtomicReference<>();
        server.createContext("/feed.json", exchange -> {
            headers.set(exchange.getRequestHeaders());
            respond(exchange, 200, bytes(1));
        });

        fetcher().fetch(url("/feed.json"), ACCEPT, 100);

        assertThat(headers.get().keySet()).doesNotContain("Authorization", "Content-type");
    }

    @ParameterizedTest
    @ValueSource(ints = {301, 303, 307, 308})
    void aRedirectAnswerToAPostIsReportedAndNeverFollowed(int status) {
        AtomicInteger targetHits = new AtomicInteger();
        server.createContext("/moved", exchange -> {
            exchange.getRequestBody().readAllBytes();
            exchange.getResponseHeaders().set("Location", url("/target").toString());
            respond(exchange, status, new byte[0]);
        });
        server.createContext("/target", exchange -> {
            targetHits.incrementAndGet();
            respond(exchange, 200, bytes(1));
        });

        FetchException e = postFailure(fetcher(), url("/moved"), 1000, Map.of());

        assertThat(e.kind()).isEqualTo(FetchException.Kind.HTTP_STATUS);
        assertThat(e.status()).isEqualTo(status);
        assertThat(targetHits.get()).isZero();
    }

    @Test
    void aDeclaredLengthOverTheCapIsRefusedForAPost() {
        server.createContext("/feed.json", exchange -> {
            exchange.getRequestBody().readAllBytes();
            exchange.sendResponseHeaders(200, 101);
            exchange.getResponseBody().flush();
            awaitRelease();
            exchange.close();
        });

        FetchException e = postFailure(fetcher(), url("/feed.json"), 100, Map.of());

        assertThat(e.kind()).isEqualTo(FetchException.Kind.TOO_LARGE);
    }

    @Test
    void aChunkedAnswerOverTheCapIsRefusedWhileReadingForAPost() {
        server.createContext("/feed.json", exchange -> {
            exchange.getRequestBody().readAllBytes();
            exchange.sendResponseHeaders(200, 0);
            OutputStream out = exchange.getResponseBody();
            out.write(bytes(101));
            out.flush();
            awaitRelease();
            exchange.close();
        });

        FetchException e = postFailure(fetcher(), url("/feed.json"), 100, Map.of());

        assertThat(e.kind()).isEqualTo(FetchException.Kind.TOO_LARGE);
    }

    @Test
    void anAnswerExactlyAtTheCapIsAcceptedForAPost() throws Exception {
        server.createContext("/feed.json", exchange -> {
            exchange.getRequestBody().readAllBytes();
            respond(exchange, 200, bytes(100));
        });

        FetchResult result = fetcher().post(url("/feed.json"), JSON, QUERY, ACCEPT, 100, Map.of());

        assertThat(result.body()).isEqualTo(bytes(100));
    }

    @Test
    void anAnswerThatStallsAfterTheHeadersIsATimeoutForAPost() {
        server.createContext("/feed.json", exchange -> {
            exchange.getRequestBody().readAllBytes();
            exchange.sendResponseHeaders(200, 100);
            OutputStream out = exchange.getResponseBody();
            out.write(bytes(10));
            out.flush();
            awaitRelease();
            exchange.close();
        });

        FetchException e = postFailure(fetcher(SHORT), url("/feed.json"), 100, Map.of());

        assertThat(e.kind()).isEqualTo(FetchException.Kind.TIMEOUT);
    }

    @Test
    void theProductionFetcherRefusesALoopbackPostWithoutARequest() {
        server.createContext("/", exchange -> {
            hits.incrementAndGet();
            respond(exchange, 200, bytes(1));
        });

        FetchException e = postFailure(FeedFetcher.create(USER_AGENT), url("/"), 100, Map.of());

        assertThat(e.kind()).isEqualTo(FetchException.Kind.REFUSED_URL);
        assertThat(hits.get()).isZero();
    }

    @ParameterizedTest
    @ValueSource(longs = {0, -1, 2147483640L})
    void aPostRefusesACapOutsideTheSupportedRange(long maxBytes) {
        assertThatThrownBy(() -> fetcher().post(url("/feed.json"), JSON, QUERY, ACCEPT, maxBytes, Map.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("maxBytes must be between 1 and 2147483639");
    }

    /** Each failure a fetch can end in, with a secret in a header: no message quotes it. */
    @Test
    void headerValuesNeverAppearInAFailureMessage() throws IOException {
        server.createContext("/missing", exchange -> respond(exchange, 404, secret()));
        server.createContext("/down", exchange -> respond(exchange, 503, secret()));
        server.createContext("/big", exchange -> respond(exchange, 200, bytes(200)));
        server.createContext("/slow", exchange -> {
            awaitRelease();
            respond(exchange, 200, bytes(1));
        });
        Map<String, String> extra = Map.of("Authorization", "Bearer " + SECRET);
        URI closed = URI.create("http://127.0.0.1:" + closedPort() + "/feed.json");

        assertThat(postFailure(fetcher(), url("/missing"), 100, extra).getMessage()).doesNotContain(SECRET);
        assertThat(postFailure(fetcher(), url("/down"), 100, extra).getMessage()).doesNotContain(SECRET);
        assertThat(postFailure(fetcher(), url("/big"), 100, extra).getMessage()).doesNotContain(SECRET);
        assertThat(postFailure(fetcher(SHORT), url("/slow"), 100, extra).getMessage()).doesNotContain(SECRET);
        assertThat(postFailure(fetcher(), closed, 100, extra).getMessage()).doesNotContain(SECRET);
        assertThat(postFailure(fetcher(), URI.create("http://example.com/feed.json"), 100, extra).getMessage())
                .doesNotContain(SECRET);
        assertThat(getFailure(fetcher(), url("/missing"), extra).getMessage()).doesNotContain(SECRET);
    }

    /**
     * The JDK would refuse these too, but its message quotes the name or the value. The fetcher refuses them
     * first, with fixed text, before any request.
     */
    @ParameterizedTest
    @ValueSource(strings = {"cr", "lf", "nul", "del", "non-ascii", "bad-name", "empty-name", "host", "accept",
            "user-agent", "content-type", "content-length", "connection", "expect", "upgrade", "transfer-encoding"})
    void aBadHeaderIsRefusedBeforeAnyRequestWithoutBeingQuoted(String problem) {
        server.createContext("/", exchange -> {
            hits.incrementAndGet();
            respond(exchange, 200, bytes(1));
        });
        Map<String, String> headers = switch (problem) {
            case "cr" -> Map.of("Authorization", "Bearer " + SECRET + "\r");
            case "lf" -> Map.of("Authorization", "Bearer " + SECRET + "\nX-Injected: 1");
            case "nul" -> Map.of("Authorization", SECRET + (char) 0x00);
            case "del" -> Map.of("Authorization", SECRET + (char) 0x7F);
            case "non-ascii" -> Map.of("Authorization", SECRET + (char) 0xE9);
            case "bad-name" -> Map.of(SECRET + " name", "x");
            case "empty-name" -> Map.of("", SECRET);
            case "host" -> Map.of("Host", SECRET);
            case "accept" -> Map.of("ACCEPT", SECRET);
            case "user-agent" -> Map.of("User-Agent", SECRET);
            case "content-type" -> Map.of("content-type", SECRET);
            case "content-length" -> Map.of("Content-Length", "1");
            case "connection" -> Map.of("Connection", "close");
            case "expect" -> Map.of("Expect", "100-continue");
            case "upgrade" -> Map.of("Upgrade", "h2c");
            default -> Map.of("Transfer-Encoding", "chunked");
        };

        assertThatThrownBy(() -> fetcher().post(url("/"), JSON, QUERY, ACCEPT, 100, headers))
                .isInstanceOf(IllegalArgumentException.class)
                .message().doesNotContain(SECRET);
        assertThatThrownBy(() -> fetcher().fetch(url("/"), ACCEPT, 100, headers))
                .isInstanceOf(IllegalArgumentException.class)
                .message().doesNotContain(SECRET);
        assertThat(hits.get()).isZero();
    }

    @Test
    void aNullHeaderValueIsRefused() {
        Map<String, String> headers = new HashMap<>();
        headers.put("Authorization", null);

        assertThatThrownBy(() -> fetcher().fetch(url("/"), ACCEPT, 100, headers))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a header value is null");
    }

    @Test
    void aBadContentTypeOrAcceptIsRefusedWithoutBeingQuoted() {
        assertThatThrownBy(() -> fetcher().post(url("/"), JSON + "\r\n" + SECRET, QUERY, ACCEPT, 100, Map.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a header value holds a character outside visible ASCII");
        assertThatThrownBy(() -> fetcher().fetch(url("/"), ACCEPT + "\n" + SECRET, 100, Map.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a header value holds a character outside visible ASCII");
    }

    private URI url(String path) {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + path);
    }

    private static FeedFetcher fetcher() {
        return fetcher(Duration.ofSeconds(5));
    }

    private static FeedFetcher fetcher(Duration timeout) {
        HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
        return new FeedFetcher(client, USER_AGENT, timeout, true);
    }

    private static FetchException postFailure(FeedFetcher fetcher, URI uri, long maxBytes,
                                              Map<String, String> headers) {
        try {
            FetchResult result = fetcher.post(uri, JSON, QUERY, ACCEPT, maxBytes, headers);
            throw new AssertionError("expected a FetchException, got HTTP " + result.status());
        } catch (FetchException e) {
            return e;
        }
    }

    private static FetchException getFailure(FeedFetcher fetcher, URI uri, Map<String, String> headers) {
        try {
            FetchResult result = fetcher.fetch(uri, ACCEPT, 100, headers);
            throw new AssertionError("expected a FetchException, got HTTP " + result.status());
        } catch (FetchException e) {
            return e;
        }
    }

    private static void respond(HttpExchange exchange, int status, byte[] body) throws IOException {
        exchange.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
        }
    }

    private void awaitRelease() {
        try {
            release.await(10, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** {@code n} bytes counting up from 0, wrapping at 256. */
    private static byte[] bytes(int n) {
        byte[] data = new byte[n];
        for (int i = 0; i < n; i++) {
            data[i] = (byte) i;
        }
        return data;
    }

    private static byte[] secret() {
        return SECRET.getBytes(StandardCharsets.US_ASCII);
    }

    private static int closedPort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            return socket.getLocalPort();
        }
    }
}
