package com.witnyx.cloud.demo;

import com.witnyx.cloud.feeds.FeedFetcher;
import com.witnyx.cloud.feeds.FetchException;
import com.witnyx.cloud.feeds.FetchResult;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The replay answers what a real {@link FeedFetcher} reads (plan M9c, ruling M9c-6). */
class ReplayHttpClientTest {

    private static final URI GET_URL = URI.create("https://feeds.example.test/a.json");
    private static final URI POST_URL = URI.create("https://feeds.example.test/query");
    private static final byte[] GET_BODY = FeedSnapshotTest.bytes("{\"hello\":\"world\"}\r\n");
    private static final byte[] POST_BODY = FeedSnapshotTest.bytes("{\"vulns\":[]}");
    private static final byte[] QUERY = FeedSnapshotTest.bytes("{\"package\":\"x\"}");

    @TempDir
    Path directory;

    private FeedSnapshot.Exchange getExchange;
    private FeedSnapshot.Exchange postExchange;

    private ReplayHttpClient replay() throws IOException {
        getExchange = FeedSnapshotTest.exchange("GET", GET_URL.toString(), new byte[0], 200, GET_BODY);
        postExchange = FeedSnapshotTest.exchange("POST", POST_URL.toString(), QUERY, 200, POST_BODY);
        Path folder = directory.resolve("feeds");
        FeedSnapshot.write(folder, Instant.parse("2026-12-05T00:00:00Z"),
                Map.of(getExchange, GET_BODY, postExchange, POST_BODY));
        try (URLClassLoader loader = new URLClassLoader(new URL[] {directory.toUri().toURL()}, null)) {
            return new ReplayHttpClient(FeedSnapshot.load(loader, "feeds/"));
        }
    }

    private static FeedFetcher fetcher(HttpClient client) {
        return new FeedFetcher(client, "ua", Duration.ofSeconds(60), false);
    }

    @Test
    void aRecordedGetIsAnsweredWithItsStatusTypeAndBody() throws Exception {
        FetchResult result = fetcher(replay()).fetch(GET_URL, "application/json", 1024);

        assertThat(result.status()).isEqualTo(200);
        assertThat(result.contentType()).isEqualTo("application/json");
        assertThat(result.body()).isEqualTo(GET_BODY);
    }

    @Test
    void aRecordedErrorStatusIsReportedAsAnHttpStatusFailure() throws Exception {
        byte[] body = FeedSnapshotTest.bytes("nope");
        FeedSnapshot.Exchange missing = FeedSnapshotTest.exchange("GET", "https://feeds.example.test/404", new byte[0],
                404, body);
        FeedSnapshot.write(directory.resolve("e"), Instant.EPOCH, Map.of(missing, body));
        try (URLClassLoader loader = new URLClassLoader(new URL[] {directory.toUri().toURL()}, null)) {
            FeedFetcher fetcher = fetcher(new ReplayHttpClient(FeedSnapshot.load(loader, "e/")));

            assertThatThrownBy(() -> fetcher.fetch(missing.url(), "application/json", 1024))
                    .isInstanceOfSatisfying(FetchException.class,
                            e -> assertThat(e.kind()).isEqualTo(FetchException.Kind.HTTP_STATUS));
        }
    }

    @Test
    void aRecordedPostIsMatchedByItsBodysHash() throws Exception {
        FeedFetcher fetcher = fetcher(replay());

        FetchResult result = fetcher.post(POST_URL, "application/json", QUERY, "application/json", 1024, Map.of());
        assertThat(result.body()).isEqualTo(POST_BODY);

        assertThatThrownBy(() -> fetcher.post(POST_URL, "application/json", FeedSnapshotTest.bytes("{}"),
                "application/json", 1024, Map.of()))
                .isInstanceOfSatisfying(FetchException.class,
                        e -> assertThat(e.kind()).isEqualTo(FetchException.Kind.NETWORK));
    }

    @Test
    void anUnrecordedRequestIsANetworkFailureAndCounted() throws Exception {
        ReplayHttpClient replay = replay();

        assertThatThrownBy(() -> fetcher(replay).fetch(URI.create("https://feeds.example.test/other"),
                "application/json", 1024))
                .isInstanceOfSatisfying(FetchException.class, e -> {
                    assertThat(e.kind()).isEqualTo(FetchException.Kind.NETWORK);
                    assertThat(e.getMessage()).contains("ConnectException");
                });
        assertThat(replay.misses()).isEqualTo(1);
    }

    @Test
    void anUnrecordedMethodIsAMissToo() throws Exception {
        ReplayHttpClient replay = replay();

        assertThatThrownBy(() -> fetcher(replay).post(GET_URL, "application/json", new byte[0], "application/json",
                1024, Map.of())).isInstanceOf(FetchException.class);
        assertThat(replay.misses()).isEqualTo(1);
    }

    @Test
    void answeredHoldsEachExchangeUsed() throws Exception {
        ReplayHttpClient replay = replay();
        FeedFetcher fetcher = fetcher(replay);
        assertThat(replay.answered()).isEmpty();

        fetcher.fetch(GET_URL, "application/json", 1024);
        fetcher.fetch(GET_URL, "application/json", 1024);
        assertThat(replay.answered()).containsExactly(getExchange);

        fetcher.post(POST_URL, "application/json", QUERY, "application/json", 1024, Map.of());
        assertThat(replay.answered()).isEqualTo(Set.of(getExchange, postExchange));
        assertThat(replay.misses()).isZero();
    }

    @Test
    void theReplayNeverFollowsRedirects() throws Exception {
        assertThat(replay().followRedirects()).isEqualTo(HttpClient.Redirect.NEVER);
    }

    @Test
    void whatTheRecordingClientSawIsWhatTheReplayAnswers() throws Exception {
        byte[] served = FeedSnapshotTest.bytes("{\"live\":true}\n");
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/feed", exchange -> {
            byte[] request = exchange.getRequestBody().readAllBytes();
            byte[] answer = request.length == 0 ? served : request;
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        server.start();
        try {
            HttpClient real = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
            RecordingHttpClient recording = new RecordingHttpClient(real);
            FeedFetcher live = new FeedFetcher(recording, "ua", Duration.ofSeconds(60), true);
            URI url = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/feed");

            FetchResult first = live.fetch(url, "application/json", 1024);
            FetchResult second = live.post(url, "text/plain", QUERY, "application/json", 1024, Map.of());
            assertThat(first.body()).isEqualTo(served);
            assertThat(second.body()).isEqualTo(QUERY);
            assertThat(recording.recorded()).hasSize(2);

            FeedSnapshot.write(directory.resolve("rec"), Instant.EPOCH, recording.recorded());
            try (URLClassLoader loader = new URLClassLoader(new URL[] {directory.toUri().toURL()}, null)) {
                FeedFetcher replayed = new FeedFetcher(new ReplayHttpClient(FeedSnapshot.load(loader, "rec/")), "ua",
                        Duration.ofSeconds(60), true);
                assertThat(replayed.fetch(url, "application/json", 1024).body()).isEqualTo(served);
                assertThat(replayed.post(url, "text/plain", QUERY, "application/json", 1024, Map.of()).body())
                        .isEqualTo(QUERY);
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aRepeatedRequestIsAnsweredLiveButOnlyTheFirstAnswerIsRecorded() throws Exception {
        java.util.concurrent.atomic.AtomicInteger count = new java.util.concurrent.atomic.AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/feed", exchange -> {
            byte[] answer = ("{\"n\":" + count.incrementAndGet() + "}").getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        server.start();
        try {
            RecordingHttpClient recording = new RecordingHttpClient(
                    HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build());
            FeedFetcher live = new FeedFetcher(recording, "ua", Duration.ofSeconds(60), true);
            URI url = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/feed");

            FetchResult first = live.fetch(url, "application/json", 1024);
            FetchResult second = live.fetch(url, "application/json", 1024);

            assertThat(first.body()).isEqualTo(FeedSnapshotTest.bytes("{\"n\":1}"));
            assertThat(second.body()).isEqualTo(FeedSnapshotTest.bytes("{\"n\":2}"));
            assertThat(recording.recorded().values()).containsExactly(FeedSnapshotTest.bytes("{\"n\":1}"));
        } finally {
            server.stop(0);
        }
    }
}
