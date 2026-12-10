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
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class FeedFetcherTest {

    private static final String USER_AGENT = "witnyx-test/1.0 (+https://witnyx.dev)";
    private static final String ACCEPT = "application/json";
    private static final String SECRET = "SECRET-FEED-TEXT";
    private static final Duration SHORT = Duration.ofMillis(250);

    private final CountDownLatch release = new CountDownLatch(1);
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
    void returnsExactlyTheBytesServed() throws Exception {
        byte[] body = {
                (byte) 0xEF, (byte) 0xBB, (byte) 0xBF, '{', '"', 'x', '"', ':', '"',
                (byte) 0xC3, (byte) 0x28, (byte) 0xFF, (byte) 0xFE, 0x00, '"', '}', '\r', '\n'};
        server.createContext("/feed.json", exchange -> {
            exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
            respond(exchange, 200, body);
        });

        FetchResult result = fetcher().fetch(url("/feed.json"), ACCEPT, 1000);

        assertThat(result.body()).isEqualTo(body);
        assertThat(result.status()).isEqualTo(200);
        assertThat(result.contentType()).isEqualTo("application/json; charset=utf-8");
        assertThat(result.uri()).isEqualTo(url("/feed.json"));
    }

    @Test
    void contentTypeIsNullWhenTheServerSendsNone() throws Exception {
        server.createContext("/feed.json", exchange -> respond(exchange, 200, bytes(10)));

        FetchResult result = fetcher().fetch(url("/feed.json"), ACCEPT, 1000);

        assertThat(result.contentType()).isNull();
        assertThat(result.body()).isEqualTo(bytes(10));
    }

    @Test
    void sendsAGetWithTheAcceptAndUserAgentHeaders() throws Exception {
        AtomicReference<String> method = new AtomicReference<>();
        AtomicReference<Headers> headers = new AtomicReference<>();
        server.createContext("/feed.json", exchange -> {
            method.set(exchange.getRequestMethod());
            headers.set(exchange.getRequestHeaders());
            respond(exchange, 200, bytes(1));
        });

        fetcher().fetch(url("/feed.json"), ACCEPT, 1000);

        assertThat(method.get()).isEqualTo("GET");
        assertThat(headers.get().get("Accept")).containsExactly(ACCEPT);
        assertThat(headers.get().get("User-Agent")).containsExactly(USER_AGENT);
    }

    @ParameterizedTest
    @ValueSource(ints = {404, 500})
    void statusOutsideTwoHundredsIsHttpStatusWithoutTheBody(int status) {
        server.createContext("/feed.json", exchange -> respond(exchange, status, secretBody()));

        FetchException e = failure(fetcher(), url("/feed.json"), 1000);

        assertThat(e.kind()).isEqualTo(FetchException.Kind.HTTP_STATUS);
        assertThat(e.status()).isEqualTo(status);
        assertThat(e.wireName()).isEqualTo("http_status");
        assertThat(e.getMessage()).doesNotContain(SECRET);
    }

    @Test
    void redirectIsReportedAndNeverFollowed() {
        AtomicInteger targetHits = new AtomicInteger();
        server.createContext("/moved", exchange -> {
            exchange.getResponseHeaders().set("Location", url("/target").toString());
            respond(exchange, 301, new byte[0]);
        });
        server.createContext("/target", exchange -> {
            targetHits.incrementAndGet();
            respond(exchange, 200, bytes(1));
        });

        FetchException e = failure(fetcher(), url("/moved"), 1000);

        assertThat(e.kind()).isEqualTo(FetchException.Kind.HTTP_STATUS);
        assertThat(e.status()).isEqualTo(301);
        assertThat(targetHits.get()).isZero();
    }

    @Test
    void declaredLengthOverTheCapIsRefusedBeforeTheBodyArrives() {
        server.createContext("/feed.json", exchange -> {
            exchange.sendResponseHeaders(200, 101);
            exchange.getResponseBody().flush();
            awaitRelease();
            exchange.close();
        });

        FetchException e = failure(fetcher(), url("/feed.json"), 100);

        assertThat(e.kind()).isEqualTo(FetchException.Kind.TOO_LARGE);
        assertThat(e.status()).isNull();
    }

    @Test
    void chunkedBodyOverTheCapIsRefusedWhileReading() {
        server.createContext("/feed.json", exchange -> {
            exchange.sendResponseHeaders(200, 0);
            OutputStream out = exchange.getResponseBody();
            out.write(secretBody(101));
            out.flush();
            awaitRelease();
            exchange.close();
        });

        FetchException e = failure(fetcher(), url("/feed.json"), 100);

        assertThat(e.kind()).isEqualTo(FetchException.Kind.TOO_LARGE);
        assertThat(e.getMessage()).doesNotContain(SECRET);
    }

    @Test
    void bodyExactlyAtTheCapIsAccepted() throws Exception {
        server.createContext("/feed.json", exchange -> respond(exchange, 200, bytes(100)));

        FetchResult result = fetcher().fetch(url("/feed.json"), ACCEPT, 100);

        assertThat(result.body()).isEqualTo(bytes(100));
    }

    @Test
    void chunkedBodyExactlyAtTheCapIsAccepted() throws Exception {
        server.createContext("/feed.json", exchange -> {
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes(60));
                out.flush();
                out.write(Arrays.copyOfRange(bytes(100), 60, 100));
            }
        });

        FetchResult result = fetcher().fetch(url("/feed.json"), ACCEPT, 100);

        assertThat(result.body()).isEqualTo(bytes(100));
    }

    @Test
    void noResponseWithinTheTimeoutIsATimeout() {
        server.createContext("/feed.json", exchange -> {
            awaitRelease();
            respond(exchange, 200, bytes(1));
        });

        FetchException e = failure(fetcher(SHORT), url("/feed.json"), 100);

        assertThat(e.kind()).isEqualTo(FetchException.Kind.TIMEOUT);
        assertThat(e.wireName()).isEqualTo("timeout");
    }

    @Test
    void aBodyThatStallsAfterTheHeadersIsATimeout() {
        server.createContext("/feed.json", exchange -> {
            exchange.sendResponseHeaders(200, 100);
            OutputStream out = exchange.getResponseBody();
            out.write(secretBody(10));
            out.flush();
            awaitRelease();
            exchange.close();
        });

        FetchException e = failure(fetcher(SHORT), url("/feed.json"), 100);

        assertThat(e.kind()).isEqualTo(FetchException.Kind.TIMEOUT);
        assertThat(e.getMessage()).doesNotContain(SECRET);
    }

    @Test
    void closedPortIsANetworkError() throws IOException {
        URI uri = URI.create("http://127.0.0.1:" + closedPort() + "/feed.json");

        FetchException e = failure(fetcher(), uri, 100);

        assertThat(e.kind()).isEqualTo(FetchException.Kind.NETWORK);
        assertThat(e.status()).isNull();
        assertThat(e.wireName()).isEqualTo("network");
    }

    @Test
    void aGarbledResponseIsANetworkErrorThatCarriesNoResponseText() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            Thread.ofVirtual().start(() -> {
                try (Socket connection = listener.accept()) {
                    connection.getInputStream().read(new byte[4096]);
                    connection.getOutputStream().write(
                            ("HTTP/1.1 2x0 " + SECRET + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    connection.getOutputStream().flush();
                } catch (IOException ignored) {
                    // the client has gone; nothing to do
                }
            });
            URI uri = URI.create("http://127.0.0.1:" + listener.getLocalPort() + "/feed.json");

            FetchException e = failure(fetcher(), uri, 100);

            assertThat(e.kind()).isEqualTo(FetchException.Kind.NETWORK);
            assertThat(e.getMessage()).doesNotContain(SECRET);
            assertThat(e).hasNoCause();
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {600, 999})
    void aFinalStatusOutsideTheHttpRangeIsANetworkErrorWithNoStatus(int status) throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            Thread.ofVirtual().start(() -> {
                try (Socket connection = listener.accept()) {
                    connection.getInputStream().read(new byte[4096]);
                    connection.getOutputStream().write(("HTTP/1.1 " + status + " X\r\nContent-Length: 0\r\n"
                            + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    connection.getOutputStream().flush();
                } catch (IOException ignored) {
                    // the client has gone; nothing to do
                }
            });
            URI uri = URI.create("http://127.0.0.1:" + listener.getLocalPort() + "/feed.json");

            FetchException e = failure(fetcher(), uri, 100);

            assertThat(e.kind()).isEqualTo(FetchException.Kind.NETWORK);
            assertThat(e.status()).isNull();
            assertThat(e.wireName()).isEqualTo("network");
            assertThat(e.getMessage()).doesNotContain(String.valueOf(status));
        }
    }

    @Test
    void aMalformedContentLengthIsANetworkErrorThatCarriesNoHeaderText() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            Thread.ofVirtual().start(() -> {
                try (Socket connection = listener.accept()) {
                    connection.getInputStream().read(new byte[4096]);
                    connection.getOutputStream().write(
                            "HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    connection.getOutputStream().flush();
                } catch (IOException ignored) {
                    // the client has gone; nothing to do
                }
            });
            URI uri = URI.create("http://127.0.0.1:" + listener.getLocalPort() + "/feed.json");

            FetchException e = failure(fetcher(), uri, 100);

            assertThat(e.kind()).isEqualTo(FetchException.Kind.NETWORK);
            assertThat(e.getMessage()).doesNotContain("abc");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "http://example.com/feed.json",
            "http://10.0.0.1/feed.json",
            "ftp://example.com/feed.json",
            "file:///tmp/feed.json",
            "https:///feed.json",
            "https:feed.json",
            "/feed.json"})
    void refusesTheUrlWithoutAnyNetworkAttempt(String url) throws IOException {
        RecordingProxySelector proxies = new RecordingProxySelector(closedAddress());
        FeedFetcher fetcher = new FeedFetcher(proxiedClient(proxies), USER_AGENT, SHORT, true);

        FetchException e = failure(fetcher, URI.create(url), 100);

        assertThat(e.kind()).isEqualTo(FetchException.Kind.REFUSED_URL);
        assertThat(e.wireName()).isEqualTo("refused_url");
        assertThat(proxies.asked()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost:9/feed.json", "http://LOCALHOST:9/feed.json", "http://[::1]:9/feed.json"})
    void allowsPlainHttpToTheOtherLoopbackNamesWhenAllowed(String url) throws Exception {
        server.createContext("/", exchange -> respond(exchange, 200, bytes(3)));
        RecordingProxySelector proxies = new RecordingProxySelector(server.getAddress());
        FeedFetcher fetcher = new FeedFetcher(proxiedClient(proxies), USER_AGENT, Duration.ofSeconds(5), true);

        FetchResult result = fetcher.fetch(URI.create(url), ACCEPT, 100);

        assertThat(result.body()).isEqualTo(bytes(3));
        assertThat(proxies.asked()).containsExactly(URI.create(url));
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://127.0.0.1:9/feed.json", "http://localhost:9/feed.json", "http://[::1]:9/feed.json"})
    void refusesLoopbackHttpUnlessAllowed(String url) throws IOException {
        RecordingProxySelector proxies = new RecordingProxySelector(closedAddress());
        FeedFetcher fetcher = new FeedFetcher(proxiedClient(proxies), USER_AGENT, SHORT, false);

        FetchException e = failure(fetcher, URI.create(url), 100);

        assertThat(e.kind()).isEqualTo(FetchException.Kind.REFUSED_URL);
        assertThat(proxies.asked()).isEmpty();
    }

    @Test
    void theProductionFetcherRefusesLoopbackHttpWithoutARequest() {
        AtomicInteger hits = new AtomicInteger();
        server.createContext("/", exchange -> {
            hits.incrementAndGet();
            respond(exchange, 200, bytes(1));
        });

        FetchException e = failure(FeedFetcher.create(USER_AGENT), url("/"), 100);

        assertThat(e.kind()).isEqualTo(FetchException.Kind.REFUSED_URL);
        assertThat(hits.get()).isZero();
    }

    @Test
    void allowsHttpsToAnyHost() throws IOException {
        URI uri = URI.create("https://feeds.example.org/feed.json");
        RecordingProxySelector proxies = new RecordingProxySelector(closedAddress());
        FeedFetcher fetcher = new FeedFetcher(proxiedClient(proxies), USER_AGENT, SHORT, false);

        FetchException e = failure(fetcher, uri, 100);

        assertThat(e.kind()).isEqualTo(FetchException.Kind.NETWORK);
        assertThat(proxies.asked()).containsExactly(uri);
    }

    @Test
    void refusesAClientThatFollowsRedirects() {
        HttpClient following = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build();

        assertThatThrownBy(() -> new FeedFetcher(following, USER_AGENT, SHORT, true))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("the client must not follow redirects");
    }

    @ParameterizedTest
    @ValueSource(longs = {0, -1, 2147483640L})
    void refusesACapOutsideTheSupportedRange(long maxBytes) {
        assertThatThrownBy(() -> fetcher().fetch(url("/feed.json"), ACCEPT, maxBytes))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("maxBytes must be between 1 and 2147483639");
    }

    @Test
    void wireNameIsTheKindInLowerCase() {
        for (FetchException.Kind kind : FetchException.Kind.values()) {
            FetchException e = kind == FetchException.Kind.HTTP_STATUS
                    ? FetchException.httpStatus(503)
                    : new FetchException(kind, "fixed text");
            assertThat(e.wireName()).isEqualTo(kind.name().toLowerCase(Locale.ROOT));
            assertThat(e.status()).isEqualTo(kind == FetchException.Kind.HTTP_STATUS ? 503 : null);
        }
    }

    @Test
    void onlyTheFactoryMakesAnHttpStatusException() {
        assertThatThrownBy(() -> new FetchException(FetchException.Kind.HTTP_STATUS, "no status"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private URI url(String path) {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + path);
    }

    /** A fetcher for the loopback test server: plain http to loopback allowed, 5 s timeout. */
    private static FeedFetcher fetcher() {
        return fetcher(Duration.ofSeconds(5));
    }

    private static FeedFetcher fetcher(Duration timeout) {
        HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
        return new FeedFetcher(client, USER_AGENT, timeout, true);
    }

    private static HttpClient proxiedClient(ProxySelector proxies) {
        return HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).proxy(proxies).build();
    }

    private static FetchException failure(FeedFetcher fetcher, URI uri, long maxBytes) {
        try {
            FetchResult result = fetcher.fetch(uri, ACCEPT, maxBytes);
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

    private static byte[] secretBody() {
        return secretBody(SECRET.length());
    }

    /** {@code n} bytes of the secret text repeated, so a leak into a message is easy to spot. */
    private static byte[] secretBody(int n) {
        byte[] secret = SECRET.getBytes(StandardCharsets.US_ASCII);
        byte[] data = new byte[n];
        for (int i = 0; i < n; i++) {
            data[i] = secret[i % secret.length];
        }
        return data;
    }

    private static int closedPort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            return socket.getLocalPort();
        }
    }

    private static InetSocketAddress closedAddress() throws IOException {
        return new InetSocketAddress(InetAddress.getByName("127.0.0.1"), closedPort());
    }

    /** Records every URI the client is about to contact and routes it to a loopback address. */
    private static final class RecordingProxySelector extends ProxySelector {

        private final List<URI> asked = new CopyOnWriteArrayList<>();
        private final InetSocketAddress target;

        RecordingProxySelector(InetSocketAddress target) {
            this.target = target;
        }

        @Override
        public List<Proxy> select(URI uri) {
            asked.add(uri);
            return List.of(new Proxy(Proxy.Type.HTTP, target));
        }

        @Override
        public void connectFailed(URI uri, SocketAddress address, IOException e) {
            // nothing to record
        }

        List<URI> asked() {
            return List.copyOf(asked);
        }
    }
}
