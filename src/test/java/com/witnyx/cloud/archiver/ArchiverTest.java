package com.witnyx.cloud.archiver;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.feeds.FeedFetcher;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.RecordingSleeper;
import com.witnyx.cloud.time.Sleeper;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Snapshots into the real evidence log and artefact store, from a loopback HTTP server. The system chain is shared
 * by every test class, so each test compares with the head it read first.
 */
class ArchiverTest extends DatabaseTest {

    private static final String USER_AGENT = "witnyx-archiver/0.1 (+https://witnyx.dev)";
    private static final Duration RETRY_DELAY = Duration.ofMinutes(1);
    private static final Instant NOW = Instant.parse("2026-11-16T07:15:02.345Z");
    private static final String SECRET = "SECRET-FEED-TEXT";

    @Autowired
    EvidenceLog evidence;

    @Autowired
    ArtefactStore store;

    @Autowired
    MutableClock clock;

    @Autowired
    RecordingSleeper sleeper;

    private final Map<String, AtomicInteger> hits = new ConcurrentHashMap<>();
    private final Map<String, Headers> lastRequest = new ConcurrentHashMap<>();
    private HttpServer server;
    private ExecutorService handlers;
    private long systemChain;

    @BeforeEach
    void setUp() throws IOException {
        clock.set(NOW);
        sleeper.clear();
        systemChain = evidence.systemChainId();
        server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        handlers = Executors.newVirtualThreadPerTaskExecutor();
        server.setExecutor(handlers);
        server.start();
    }

    @AfterEach
    void tearDown() {
        server.stop(0);
        handlers.close();
    }

    @Test
    void aSnapshotStoresTheServedBytesAndAppendsAnEntryToTheSystemChain() {
        byte[] body = SnapshotValidatorTest.cisaKev();
        serve("/kev.json", "application/json", 200, body);
        SourceDefinition source = source("cisa-kev", "/kev.json", "/vulnerabilities", 2);
        long headBefore = headSeq();

        EvidenceEntry entry = archiver(source).snapshot(source);

        assertThat(entry.chainId()).isEqualTo(systemChain);
        assertThat(entry.tenant()).isNull();
        assertThat(entry.seq()).isEqualTo(headBefore + 1);
        assertThat(entry.type()).isEqualTo(EvidenceType.SOURCE_SNAPSHOT);
        assertThat(entry.actor()).isEqualTo("system");
        assertThat(entry.recordedAt()).isEqualTo(NOW);
        Map<String, Object> expected = new LinkedHashMap<>();
        expected.put("source", "cisa-kev");
        expected.put("url", url("/kev.json").toString());
        expected.put("httpStatus", 200L);
        expected.put("contentType", "application/json");
        expected.put("bytes", (long) body.length);
        expected.put("validation", "ok");
        expected.put("itemCount", 2L);
        expected.put("attempts", 1L);
        assertThat(entry.subject()).isEqualTo(expected);
        assertThat(entry.artefacts()).containsExactly(new ArtefactRef("body", Sha256.hex(body)));
        assertThat(store.get(Sha256.hex(body))).hasValueSatisfying(stored -> assertThat(stored).isEqualTo(body));
        assertThat(evidence.head(systemChain)).contains(entry);
        assertThat(hits("/kev.json")).isEqualTo(1);
        assertThat(lastRequest.get("/kev.json").getFirst("Accept")).isEqualTo("application/json");
        assertThat(lastRequest.get("/kev.json").getFirst("User-Agent")).isEqualTo(USER_AGENT);
        assertThat(sleeper.sleeps()).isEmpty();
    }

    @Test
    void theContentTypeIsCutTo200Characters() {
        String contentType = "application/json; profile=" + "x".repeat(300);
        serve("/dump", contentType, 200, SnapshotValidatorTest.enisaDump());
        SourceDefinition source = source("enisa-kev", "/dump", "", 3);

        EvidenceEntry entry = archiver(source).snapshot(source);

        assertThat(entry.subject()).containsEntry("contentType", contentType.substring(0, 200));
    }

    @Test
    void aMissingContentTypeIsRecordedAsNull() {
        serve("/dump", null, 200, SnapshotValidatorTest.enisaDump());
        SourceDefinition source = source("enisa-kev", "/dump", "", 3);

        EvidenceEntry entry = archiver(source).snapshot(source);

        assertThat(entry.subject()).containsKey("contentType");
        assertThat(entry.subject().get("contentType")).isNull();
        assertThat(entry.subject()).containsEntry("validation", "ok");
    }

    @Test
    void aBodyThatFailsValidationIsStillStoredAndRecorded() {
        byte[] body = {'<', 'h', 't', 'm', 'l', '>', (byte) 0xFF, (byte) 0xFE, 0x00, '\r', '\n'};
        serve("/dump", "text/html", 200, body);
        SourceDefinition source = source("enisa-kev", "/dump", "", 3);

        EvidenceEntry entry = archiver(source).snapshot(source);

        assertThat(entry.type()).isEqualTo(EvidenceType.SOURCE_SNAPSHOT);
        assertThat(entry.subject())
                .containsEntry("validation", "invalid: not json")
                .containsEntry("bytes", (long) body.length)
                .containsEntry("contentType", "text/html")
                .containsKey("itemCount");
        assertThat(entry.subject().get("itemCount")).isNull();
        assertThat(entry.artefacts()).containsExactly(new ArtefactRef("body", Sha256.hex(body)));
        assertThat(store.get(Sha256.hex(body))).hasValueSatisfying(stored -> assertThat(stored).isEqualTo(body));
    }

    @Test
    void tooFewItemsIsRecordedWithTheCount() {
        serve("/dump", "application/json", 200, SnapshotValidatorTest.enisaDump());
        SourceDefinition source = source("enisa-kev", "/dump", "", 1000);

        EvidenceEntry entry = archiver(source).snapshot(source);

        assertThat(entry.type()).isEqualTo(EvidenceType.SOURCE_SNAPSHOT);
        assertThat(entry.subject())
                .containsEntry("validation", "invalid: too few items")
                .containsEntry("itemCount", 3L);
        assertThat(entry.artefacts()).hasSize(1);
    }

    @Test
    void aServerErrorOnEveryAttemptIsRecordedAsSourceUnavailable() {
        serve("/kev.json", "text/plain", 500, secret());
        SourceDefinition source = source("cisa-kev", "/kev.json", "/vulnerabilities", 1);
        long headBefore = headSeq();

        EvidenceEntry entry = archiver(source).snapshot(source);

        assertThat(entry.chainId()).isEqualTo(systemChain);
        assertThat(entry.seq()).isEqualTo(headBefore + 1);
        assertThat(entry.type()).isEqualTo(EvidenceType.SOURCE_UNAVAILABLE);
        assertThat(entry.actor()).isEqualTo("system");
        assertThat(entry.subject()).isEqualTo(Map.of(
                "source", "cisa-kev",
                "url", url("/kev.json").toString(),
                "failure", "http_status",
                "httpStatus", 500L,
                "attempts", 3L));
        assertThat(entry.artefacts()).isEmpty();
        assertThat(hits("/kev.json")).isEqualTo(3);
        assertThat(sleeper.sleeps()).containsExactly(RETRY_DELAY, RETRY_DELAY);
    }

    @Test
    void successOnTheSecondAttemptRecordsTwoAttempts() {
        byte[] body = SnapshotValidatorTest.enisaDump();
        AtomicInteger calls = new AtomicInteger();
        server.createContext("/dump", exchange -> {
            count("/dump", exchange);
            if (calls.incrementAndGet() == 1) {
                respond(exchange, null, 503, secret());
            } else {
                respond(exchange, "application/json", 200, body);
            }
        });
        SourceDefinition source = source("enisa-kev", "/dump", "", 3);

        EvidenceEntry entry = archiver(source).snapshot(source);

        assertThat(entry.type()).isEqualTo(EvidenceType.SOURCE_SNAPSHOT);
        assertThat(entry.subject()).containsEntry("attempts", 2L).containsEntry("validation", "ok");
        assertThat(entry.artefacts()).containsExactly(new ArtefactRef("body", Sha256.hex(body)));
        assertThat(hits("/dump")).isEqualTo(2);
        assertThat(sleeper.sleeps()).containsExactly(RETRY_DELAY);
    }

    @Test
    void aClosedPortIsANetworkFailure() throws IOException {
        URI closed = URI.create("http://127.0.0.1:" + closedPort() + "/dump");
        SourceDefinition source = new SourceDefinition("enisa-kev", closed, 1_000_000, "", 1);

        EvidenceEntry entry = archiver(source).snapshot(source);

        Map<String, Object> expected = new LinkedHashMap<>();
        expected.put("source", "enisa-kev");
        expected.put("url", closed.toString());
        expected.put("failure", "network");
        expected.put("httpStatus", null);
        expected.put("attempts", 3L);
        assertThat(entry.type()).isEqualTo(EvidenceType.SOURCE_UNAVAILABLE);
        assertThat(entry.subject()).isEqualTo(expected);
        assertThat(entry.artefacts()).isEmpty();
        assertThat(sleeper.sleeps()).containsExactly(RETRY_DELAY, RETRY_DELAY);
    }

    @Test
    void aRedirectIsAnHttpStatusFailureAndItsTargetIsNeverRequested() {
        server.createContext("/moved", exchange -> {
            count("/moved", exchange);
            exchange.getResponseHeaders().set("Location", url("/target").toString());
            respond(exchange, null, 301, new byte[0]);
        });
        serve("/target", "application/json", 200, SnapshotValidatorTest.enisaDump());
        SourceDefinition source = source("enisa-kev", "/moved", "", 1);

        EvidenceEntry entry = archiver(source).snapshot(source);

        assertThat(entry.type()).isEqualTo(EvidenceType.SOURCE_UNAVAILABLE);
        assertThat(entry.subject())
                .containsEntry("failure", "http_status")
                .containsEntry("httpStatus", 301L)
                .containsEntry("attempts", 3L);
        assertThat(hits("/moved")).isEqualTo(3);
        assertThat(hits("/target")).isZero();
    }

    @Test
    void aBodyOverTheCapIsTooLarge() {
        serve("/dump", "application/json", 200, SnapshotValidatorTest.enisaDump());
        SourceDefinition source = new SourceDefinition("enisa-kev", url("/dump"), 100, "", 1);

        EvidenceEntry entry = archiver(source).snapshot(source);

        assertThat(entry.type()).isEqualTo(EvidenceType.SOURCE_UNAVAILABLE);
        assertThat(entry.subject()).containsEntry("failure", "too_large").containsEntry("attempts", 3L);
        assertThat(entry.subject().get("httpStatus")).isNull();
        assertThat(entry.artefacts()).isEmpty();
    }

    @Test
    void aUrlTheFetcherRefusesIsRecordedAfterOneAttempt() {
        serve("/dump", "application/json", 200, SnapshotValidatorTest.enisaDump());
        SourceDefinition source = source("enisa-kev", "/dump", "", 1);
        FeedFetcher productionFetcher = FeedFetcher.create(USER_AGENT);
        Archiver production = new Archiver(properties(source), productionFetcher, store, evidence, sleeper);

        EvidenceEntry entry = production.snapshot(source);

        assertThat(entry.type()).isEqualTo(EvidenceType.SOURCE_UNAVAILABLE);
        assertThat(entry.subject()).containsEntry("failure", "refused_url").containsEntry("attempts", 1L);
        assertThat(entry.subject().get("httpStatus")).isNull();
        assertThat(hits("/dump")).isZero();
        assertThat(sleeper.sleeps()).isEmpty();
    }

    @Test
    void runAllRecordsEverySourceInOrderAndAFailingSourceDoesNotStopTheNext() {
        serve("/down", "text/plain", 500, secret());
        serve("/dump", "application/json", 200, SnapshotValidatorTest.enisaDump());
        SourceDefinition down = source("down-feed", "/down", "", 1);
        SourceDefinition up = source("enisa-kev", "/dump", "", 3);
        long headBefore = headSeq();

        List<EvidenceEntry> entries = archiver(down, up).runAll();

        assertThat(entries).extracting(EvidenceEntry::type)
                .containsExactly(EvidenceType.SOURCE_UNAVAILABLE, EvidenceType.SOURCE_SNAPSHOT);
        assertThat(entries).extracting(e -> e.subject().get("source")).containsExactly("down-feed", "enisa-kev");
        assertThat(entries).extracting(EvidenceEntry::seq).containsExactly(headBefore + 1, headBefore + 2);
        assertThat(headSeq()).isEqualTo(headBefore + 2);
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void runAllCarriesOnAfterASourceWhoseSnapshotThrows(CapturedOutput output) {
        byte[] poison = "[\"store refuses this body\"]".getBytes(StandardCharsets.UTF_8);
        serve("/poison", "application/json", 200, poison);
        serve("/dump", "application/json", 200, SnapshotValidatorTest.enisaDump());
        ArtefactStore failing = new ArtefactStore() {
            @Override
            public String put(byte[] content) {
                if (Arrays.equals(content, poison)) {
                    throw new UncheckedIOException(new IOException("disk full"));
                }
                return store.put(content);
            }

            @Override
            public Optional<byte[]> get(String sha256) {
                return store.get(sha256);
            }

            @Override
            public boolean exists(String sha256) {
                return store.exists(sha256);
            }
        };
        SourceDefinition broken = source("poison-feed", "/poison", "", 1);
        SourceDefinition up = source("enisa-kev", "/dump", "", 3);
        long headBefore = headSeq();
        Archiver archiver = new Archiver(properties(broken, up), loopbackFetcher(), failing, evidence, sleeper);

        List<EvidenceEntry> entries = archiver.runAll();

        assertThat(entries).extracting(EvidenceEntry::type)
                .containsExactly(EvidenceType.SOURCE_UNAVAILABLE, EvidenceType.SOURCE_SNAPSHOT);
        assertThat(entries).extracting(e -> e.subject().get("source")).containsExactly("poison-feed", "enisa-kev");
        Map<String, Object> unstored = new LinkedHashMap<>();
        unstored.put("source", "poison-feed");
        unstored.put("url", url("/poison").toString());
        unstored.put("failure", "not_stored");
        unstored.put("httpStatus", 200L);
        unstored.put("attempts", 1L);
        assertThat(entries.get(0).subject()).isEqualTo(unstored);
        assertThat(entries.get(0).artefacts()).isEmpty();
        assertThat(headSeq()).isEqualTo(headBefore + 2);
        assertThat(output)
                .contains("archiver: poison-feed snapshot not stored (java.io.UncheckedIOException)")
                .doesNotContain("disk full");
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void anUnexpectedFetchFailureIsRetriedAndRecordedAsNetwork(CapturedOutput output) throws Exception {
        FeedFetcher throwing = mock(FeedFetcher.class);
        when(throwing.fetch(any(), any(), anyLong()))
                .thenThrow(new UncheckedIOException(new IOException("SECRET-FEED-TEXT")));
        SourceDefinition source = source("enisa-kev", "/dump", "", 3);
        long headBefore = headSeq();
        Archiver archiver = new Archiver(properties(source), throwing, store, evidence, sleeper);

        EvidenceEntry entry = archiver.snapshot(source);

        Map<String, Object> expected = new LinkedHashMap<>();
        expected.put("source", "enisa-kev");
        expected.put("url", url("/dump").toString());
        expected.put("failure", "network");
        expected.put("httpStatus", null);
        expected.put("attempts", 3L);
        assertThat(entry.seq()).isEqualTo(headBefore + 1);
        assertThat(entry.type()).isEqualTo(EvidenceType.SOURCE_UNAVAILABLE);
        assertThat(entry.subject()).isEqualTo(expected);
        assertThat(entry.artefacts()).isEmpty();
        assertThat(sleeper.sleeps()).containsExactly(RETRY_DELAY, RETRY_DELAY);
        assertThat(output)
                .contains("archiver: enisa-kev attempt 1 of 3 failed (unexpected java.io.UncheckedIOException)")
                .doesNotContain("SECRET-FEED-TEXT");
    }

    @Test
    void anInterruptedWaitStopsTheRunAndRecordsNothing() {
        serve("/down", "text/plain", 500, secret());
        serve("/dump", "application/json", 200, SnapshotValidatorTest.enisaDump());
        SourceDefinition down = source("down-feed", "/down", "", 1);
        SourceDefinition up = source("enisa-kev", "/dump", "", 3);
        Sleeper interrupted = duration -> {
            throw new InterruptedException("stop");
        };
        long headBefore = headSeq();
        Archiver archiver = new Archiver(properties(down, up), loopbackFetcher(), store, evidence, interrupted);

        List<EvidenceEntry> entries;
        boolean flagSet;
        try {
            entries = archiver.runAll();
        } finally {
            flagSet = Thread.interrupted();
        }

        assertThat(entries).isEmpty();
        assertThat(flagSet).isTrue();
        assertThat(headSeq()).isEqualTo(headBefore);
        assertThat(hits("/down")).isEqualTo(1);
        assertThat(hits("/dump")).isZero();
    }

    @Test
    void aFetchInterruptedBeforeItStartsRecordsNothing() {
        serve("/dump", "application/json", 200, SnapshotValidatorTest.enisaDump());
        SourceDefinition source = source("enisa-kev", "/dump", "", 3);
        Archiver archiver = archiver(source);
        long headBefore = headSeq();

        boolean flagSet;
        try {
            Thread.currentThread().interrupt();
            assertThatThrownBy(() -> archiver.snapshot(source)).isInstanceOf(CancellationException.class);
        } finally {
            flagSet = Thread.interrupted();
        }

        assertThat(flagSet).isTrue();
        assertThat(headSeq()).isEqualTo(headBefore);
        assertThat(hits("/dump")).isZero();
        assertThat(sleeper.sleeps()).isEmpty();
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void logsNeverContainTheBodyOrTheHeaders(CapturedOutput output) {
        serve("/bad", "text/html; marker=" + SECRET, 200, secret());
        serve("/down", "text/plain; marker=" + SECRET, 500, secret());
        SourceDefinition bad = source("bad-feed", "/bad", "", 1);
        SourceDefinition down = source("down-feed", "/down", "", 1);

        List<EvidenceEntry> entries = archiver(bad, down).runAll();

        assertThat(entries).hasSize(2);
        assertThat(output).contains("archiver: bad-feed").contains("archiver: down-feed").doesNotContain(SECRET);
    }

    @Test
    void cuttingNeverSplitsASurrogatePair() {
        String face = new String(Character.toChars(0x1F600));

        assertThat(Archiver.cut(null)).isNull();
        assertThat(Archiver.cut("a".repeat(200))).isEqualTo("a".repeat(200));
        assertThat(Archiver.cut("a".repeat(201))).isEqualTo("a".repeat(200));
        assertThat(Archiver.cut("a".repeat(199) + face + "b")).isEqualTo("a".repeat(199));
        assertThat(Archiver.cut("a".repeat(198) + face + "b")).isEqualTo("a".repeat(198) + face);
    }

    private Archiver archiver(SourceDefinition... sources) {
        return new Archiver(properties(sources), loopbackFetcher(), store, evidence, sleeper);
    }

    private static ArchiverProperties properties(SourceDefinition... sources) {
        return new ArchiverProperties(true, false, "-", Duration.ofHours(6), 3, RETRY_DELAY, USER_AGENT,
                List.of(sources));
    }

    /** The production fetcher refuses plain http, so these tests build one that may reach the loopback server. */
    private static FeedFetcher loopbackFetcher() {
        HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
        return new FeedFetcher(client, USER_AGENT, Duration.ofSeconds(5), true);
    }

    private SourceDefinition source(String id, String path, String itemsPointer, int minItems) {
        return new SourceDefinition(id, url(path), 1_000_000, itemsPointer, minItems);
    }

    private URI url(String path) {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + path);
    }

    private long headSeq() {
        return evidence.head(systemChain).map(EvidenceEntry::seq).orElse(0L);
    }

    private void serve(String path, String contentType, int status, byte[] body) {
        server.createContext(path, exchange -> {
            count(path, exchange);
            respond(exchange, contentType, status, body);
        });
    }

    private void count(String path, HttpExchange exchange) {
        hits.computeIfAbsent(path, p -> new AtomicInteger()).incrementAndGet();
        lastRequest.put(path, exchange.getRequestHeaders());
    }

    private int hits(String path) {
        AtomicInteger count = hits.get(path);
        return count == null ? 0 : count.get();
    }

    private static void respond(HttpExchange exchange, String contentType, int status, byte[] body)
            throws IOException {
        if (contentType != null) {
            exchange.getResponseHeaders().set("Content-Type", contentType);
        }
        exchange.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
        }
    }

    private static byte[] secret() {
        return ("<html>" + SECRET + "</html>").getBytes(StandardCharsets.US_ASCII);
    }

    private static int closedPort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            return socket.getLocalPort();
        }
    }
}
