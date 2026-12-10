package com.witnyx.cloud.ledger;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.feeds.Failure;
import com.witnyx.cloud.feeds.FeedFetcher;
import com.witnyx.cloud.feeds.FeedUrls;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.RecordingSleeper;
import com.witnyx.cloud.time.Sleeper;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.PlatformTransactionManager;

import java.io.IOException;
import java.io.InputStream;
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
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Batch snapshots into the real evidence log, artefact store and ledger tables, from a loopback HTTP server. The
 * system chain and the ledger tables are shared by every test class, so each test compares with the head it read
 * first and uses item keys of its own.
 */
class BatchRecorderTest extends DatabaseTest {

    private static final String USER_AGENT = "witnyx-ledger-test/0.1 (+https://witnyx.dev)";
    private static final String SOURCE = "batch-test";
    private static final Duration INTERVAL = Duration.ofSeconds(2);
    private static final Duration RETRY_DELAY = Duration.ofSeconds(30);
    private static final BatchRecorder.BatchOptions OPTIONS =
            new BatchRecorder.BatchOptions("application/json", 1000, 3, RETRY_DELAY, INTERVAL);
    private static final Instant START = Instant.parse("2026-11-16T02:40:00.123Z");
    private static final String SECRET = "SECRET-FEED-TEXT";
    private static final byte[] QUERY = "{\"queries\":[]}".getBytes(StandardCharsets.UTF_8);

    @Autowired
    EvidenceLog evidence;

    @Autowired
    ArtefactStore store;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    PlatformTransactionManager transactions;

    @Autowired
    MutableClock clock;

    private final RecordingSleeper sleeper = new RecordingSleeper();
    private final Map<String, AtomicInteger> hits = new ConcurrentHashMap<>();
    private final Map<String, Headers> lastHeaders = new ConcurrentHashMap<>();
    private final Map<String, byte[]> lastBodies = new ConcurrentHashMap<>();
    private HttpServer server;
    private ExecutorService handlers;
    private long systemChain;

    @BeforeEach
    void setUp() throws IOException {
        clock.set(START);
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
    void aRunStoresItsItemsAndRecordsOneEntryWithAManifest() {
        byte[] record = "{\"id\":\"A\"}".getBytes(StandardCharsets.UTF_8);
        byte[] answer = "{\"results\":[]}".getBytes(StandardCharsets.UTF_8);
        byte[] flakyRecord = "{\"id\":\"F\"}".getBytes(StandardCharsets.UTF_8);
        serve("/v1/vulns/A", 200, record);
        serve("/v1/querybatch", 200, answer);
        serve("/v1/vulns/missing", 404, secret());
        AtomicInteger flakyCalls = new AtomicInteger();
        server.createContext("/v1/vulns/F", exchange -> {
            hit(exchange);
            respond(exchange, flakyCalls.incrementAndGet() < 3 ? 500 : 200,
                    flakyCalls.get() < 3 ? secret() : flakyRecord);
        });
        String tag = UUID.randomUUID().toString();
        String keyA = "A@" + tag;
        String keyQuery = "query-" + tag;
        String keyMissing = "missing@" + tag;
        String keyFlaky = "F@" + tag;
        Instant fetchedA = START.plusSeconds(1);
        Instant fetchedQuery = START.plusSeconds(2);
        Instant fetchedFlaky = START.plusSeconds(4);
        Instant finishedAt = START.plusSeconds(5);
        long headBefore = headSeq();

        BatchRun run = recorder(store, sleeper).start(SOURCE, base(), OPTIONS);
        run.context("environments", "production");
        run.context("batch", "1");
        clock.set(fetchedA);
        BatchItemResult a = run.get(keyA, vuln("A"), Map.of(), "2024-01-01T00:00:00Z");
        clock.set(fetchedQuery);
        BatchItemResult query = run.post(keyQuery, url("v1", "querybatch"), "application/json", QUERY, Map.of());
        clock.set(START.plusSeconds(3));
        BatchItemResult missing = run.get(keyMissing, vuln("missing"), Map.of(), null);
        clock.set(fetchedFlaky);
        BatchItemResult flaky = run.get(keyFlaky, vuln("F"), Map.of(), null);
        clock.set(finishedAt);
        EvidenceEntry entry = run.finish().orElseThrow();

        assertThat(a).extracting(BatchItemResult::sha256, BatchItemResult::bytes, BatchItemResult::httpStatus,
                BatchItemResult::failure, BatchItemResult::at)
                .containsExactly(Sha256.hex(record), record.length, 200, null, "2024-01-01T00:00:00Z");
        assertThat(a.body()).isEqualTo(record);
        assertThat(query.requestSha256()).isEqualTo(Sha256.hex(QUERY));
        assertThat(query.body()).isEqualTo(answer);
        assertThat(lastBodies.get("/v1/querybatch")).isEqualTo(QUERY);
        assertThat(missing).extracting(BatchItemResult::sha256, BatchItemResult::httpStatus, BatchItemResult::failure)
                .containsExactly(null, 404, Failure.HTTP_STATUS);
        assertThat(missing.body()).isNull();
        assertThat(flaky.sha256()).isEqualTo(Sha256.hex(flakyRecord));
        assertThat(hits("/v1/vulns/missing")).isEqualTo(1);
        assertThat(hits("/v1/vulns/F")).isEqualTo(3);
        assertThat(sleeper.sleeps()).containsExactly(INTERVAL, INTERVAL, INTERVAL, RETRY_DELAY, RETRY_DELAY);

        Map<String, String> context = new LinkedHashMap<>();
        context.put("batch", "1");
        context.put("environments", "production");
        Manifest expected = new Manifest(SOURCE, context, List.of(
                new Manifest.Item(keyA, "GET", vuln("A").toString(), "2024-01-01T00:00:00Z", null,
                        Sha256.hex(record), record.length, 200, null),
                new Manifest.Item(keyQuery, "POST", url("v1", "querybatch").toString(), null, Sha256.hex(QUERY),
                        Sha256.hex(answer), answer.length, 200, null),
                new Manifest.Item(keyMissing, "GET", vuln("missing").toString(), null, null, null, null, 404,
                        "http_status"),
                new Manifest.Item(keyFlaky, "GET", vuln("F").toString(), null, null, Sha256.hex(flakyRecord),
                        flakyRecord.length, 200, null)));
        byte[] manifestBytes = expected.canonical().getBytes(StandardCharsets.UTF_8);
        assertThat(entry.artefacts()).containsExactly(new ArtefactRef("manifest", Sha256.hex(manifestBytes)));
        assertThat(store.get(Sha256.hex(manifestBytes))).hasValueSatisfying(
                stored -> assertThat(stored).isEqualTo(manifestBytes));
        assertThat(store.get(Sha256.hex(QUERY))).hasValueSatisfying(stored -> assertThat(stored).isEqualTo(QUERY));

        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("source", SOURCE);
        subject.put("url", base().toString());
        subject.put("items", 4L);
        subject.put("stored", 3L);
        subject.put("failed", 1L);
        subject.put("validation", "partial");
        assertThat(entry.subject()).isEqualTo(subject);
        assertThat(entry.type()).isEqualTo(EvidenceType.SOURCE_SNAPSHOT);
        assertThat(entry.chainId()).isEqualTo(systemChain);
        assertThat(entry.seq()).isEqualTo(headBefore + 1);
        assertThat(entry.actor()).isEqualTo("system");
        assertThat(entry.recordedAt()).isEqualTo(finishedAt);

        assertThat(fetchRow(keyA)).contains(new FetchRow(Sha256.hex(record), entry.seq(), fetchedA));
        assertThat(fetchRow(keyQuery)).contains(new FetchRow(Sha256.hex(answer), entry.seq(), fetchedQuery));
        assertThat(fetchRow(keyFlaky)).contains(new FetchRow(Sha256.hex(flakyRecord), entry.seq(), fetchedFlaky));
        assertThat(fetchRow(keyMissing)).isEmpty();
    }

    @Test
    void aRunWithNothingFailedIsOk() {
        serve("/v1/vulns/A", 200, bytes(5));
        long headBefore = headSeq();

        BatchRun run = recorder(store, sleeper).start(SOURCE, base(), OPTIONS);
        run.get("A@" + UUID.randomUUID(), vuln("A"), Map.of(), null);
        EvidenceEntry entry = run.finish().orElseThrow();

        assertThat(entry.seq()).isEqualTo(headBefore + 1);
        assertThat(entry.subject()).containsEntry("items", 1L).containsEntry("stored", 1L)
                .containsEntry("failed", 0L).containsEntry("validation", "ok");
        assertThat(sleeper.sleeps()).isEmpty();
    }

    /** The fetcher refuses plain http to a host that is not loopback before the network: an answer, not retried. */
    @Test
    void aRefusedUrlIsAnAnswerAndTheRunIsRecorded() {
        URI elsewhere = URI.create("http://feeds.example.org");
        String key = "refused-" + UUID.randomUUID();

        BatchRun run = recorder(store, sleeper).start(SOURCE, elsewhere, OPTIONS);
        BatchItemResult result = run.get(key, FeedUrls.resolve(elsewhere, List.of("feed"), Map.of()), Map.of(), null);
        EvidenceEntry entry = run.finish().orElseThrow();

        assertThat(result.failure()).isEqualTo(Failure.REFUSED_URL);
        assertThat(result.httpStatus()).isNull();
        assertThat(sleeper.sleeps()).isEmpty();
        assertThat(entry.subject()).containsEntry("url", "http://feeds.example.org").containsEntry("stored", 0L)
                .containsEntry("failed", 1L).containsEntry("validation", "partial");
        assertThat(fetchRow(key)).isEmpty();
    }

    @Test
    void aServerErrorIsTriedAttemptsTimesThenRecorded() {
        serve("/v1/vulns/down", 503, secret());

        BatchRun run = recorder(store, sleeper).start(SOURCE, base(), OPTIONS);
        BatchItemResult result = run.get("down-" + UUID.randomUUID(), vuln("down"), Map.of(), null);

        assertThat(result.failure()).isEqualTo(Failure.HTTP_STATUS);
        assertThat(result.httpStatus()).isEqualTo(503);
        assertThat(hits("/v1/vulns/down")).isEqualTo(3);
        assertThat(sleeper.sleeps()).containsExactly(RETRY_DELAY, RETRY_DELAY);
    }

    /** The run counts failed items in a row for the snapshotters; a stored item sets the count back to zero. */
    @Test
    void failedItemsInARowAreCountedAndAStoredItemResetsTheCount() {
        serve("/v1/vulns/gone", 404, secret());
        serve("/v1/vulns/here", 200, secret());
        BatchRun run = recorder(store, sleeper).start(SOURCE, base(), OPTIONS);

        for (int i = 1; i <= BatchRun.MAX_FAILED_IN_A_ROW; i++) {
            assertThat(run.failing()).isFalse();
            run.get("gone-" + i + "-" + UUID.randomUUID(), vuln("gone"), Map.of(), null);
            assertThat(run.failedInARow()).isEqualTo(i);
        }
        assertThat(run.failing()).isTrue();

        run.get("here-" + UUID.randomUUID(), vuln("here"), Map.of(), null);

        assertThat(run.failedInARow()).isZero();
        assertThat(run.failing()).isFalse();
    }

    @Test
    void aNetworkFailureIsTriedAttemptsTimesThenRecorded() throws IOException {
        URI closed = URI.create("http://127.0.0.1:" + closedPort());

        BatchRun run = recorder(store, sleeper).start(SOURCE, closed, OPTIONS);
        BatchItemResult result = run.get("closed-" + UUID.randomUUID(), FeedUrls.resolve(closed, List.of("x"),
                Map.of()), Map.of(), null);

        assertThat(result.failure()).isEqualTo(Failure.NETWORK);
        assertThat(result.httpStatus()).isNull();
        assertThat(sleeper.sleeps()).containsExactly(RETRY_DELAY, RETRY_DELAY);
    }

    @Test
    void aBodyOverTheCapIsAnAnswer() {
        serve("/v1/vulns/big", 200, bytes(1001));

        BatchRun run = recorder(store, sleeper).start(SOURCE, base(), OPTIONS);
        BatchItemResult result = run.get("big-" + UUID.randomUUID(), vuln("big"), Map.of(), null);

        assertThat(result.failure()).isEqualTo(Failure.TOO_LARGE);
        assertThat(hits("/v1/vulns/big")).isEqualTo(1);
        assertThat(sleeper.sleeps()).isEmpty();
    }

    @Test
    void theExtraHeadersAndTheAcceptHeaderAreSent() {
        serve("/v1/vulns/A", 200, bytes(5));

        BatchRun run = recorder(store, sleeper).start(SOURCE, base(), OPTIONS);
        run.get("A-" + UUID.randomUUID(), vuln("A"), Map.of("Authorization", "Bearer " + SECRET), null);

        assertThat(lastHeaders.get("/v1/vulns/A").getFirst("Authorization")).isEqualTo("Bearer " + SECRET);
        assertThat(lastHeaders.get("/v1/vulns/A").getFirst("Accept")).isEqualTo("application/json");
    }

    @Test
    void aBodyThatCannotBeStoredIsNotStoredAndNotRetried() {
        byte[] poison = "{\"store\":\"refuses this body\"}".getBytes(StandardCharsets.UTF_8);
        byte[] poisonQuery = "{\"store\":\"refuses this query\"}".getBytes(StandardCharsets.UTF_8);
        serve("/v1/vulns/poison", 200, poison);
        serve("/v1/querybatch", 200, bytes(3));
        serve("/v1/vulns/A", 200, bytes(5));
        ArtefactStore failing = failingStore(poison, poisonQuery);
        String tag = UUID.randomUUID().toString();

        BatchRun run = recorder(failing, sleeper).start(SOURCE, base(), OPTIONS);
        BatchItemResult body = run.get("poison-" + tag, vuln("poison"), Map.of(), null);
        BatchItemResult request = run.post("query-" + tag, url("v1", "querybatch"), "application/json",
                poisonQuery, Map.of());
        run.get("A-" + tag, vuln("A"), Map.of(), null);
        EvidenceEntry entry = run.finish().orElseThrow();

        assertThat(body).extracting(BatchItemResult::failure, BatchItemResult::httpStatus, BatchItemResult::sha256)
                .containsExactly(Failure.NOT_STORED, 200, null);
        assertThat(hits("/v1/vulns/poison")).isEqualTo(1);
        assertThat(request).extracting(BatchItemResult::failure, BatchItemResult::requestSha256,
                BatchItemResult::httpStatus).containsExactly(Failure.NOT_STORED, null, null);
        assertThat(hits("/v1/querybatch")).isZero();
        assertThat(entry.subject()).containsEntry("items", 3L).containsEntry("stored", 1L)
                .containsEntry("failed", 2L);
        assertThat(fetchRow("poison-" + tag)).isEmpty();
    }

    @Test
    void anEmptyRunWritesNothing() {
        long headBefore = headSeq();

        BatchRun run = recorder(store, sleeper).start(SOURCE, base(), OPTIONS);
        run.context("environments", "production");

        assertThat(run.finish()).isEmpty();
        assertThat(headSeq()).isEqualTo(headBefore);
    }

    @Test
    void aRunIsFinishedOnce() {
        serve("/v1/vulns/A", 200, bytes(5));
        BatchRun run = recorder(store, sleeper).start(SOURCE, base(), OPTIONS);
        run.get("A-" + UUID.randomUUID(), vuln("A"), Map.of(), null);
        run.finish();
        long headAfter = headSeq();

        assertThatThrownBy(run::finish)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("the run is already finished");
        assertThatThrownBy(() -> run.get("B-" + UUID.randomUUID(), vuln("A"), Map.of(), null))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> run.context("batch", "2"))
                .isInstanceOf(IllegalStateException.class);
        assertThat(headSeq()).isEqualTo(headAfter);
        assertThat(hits("/v1/vulns/A")).isEqualTo(1);
    }

    @Test
    void aKeyUsedTwiceIsRefusedBeforeAnyNetwork() {
        serve("/v1/vulns/A", 200, bytes(5));
        String key = "A-" + UUID.randomUUID();
        BatchRun run = recorder(store, sleeper).start(SOURCE, base(), OPTIONS);
        run.get(key, vuln("A"), Map.of(), null);

        assertThatThrownBy(() -> run.get(key, vuln("A"), Map.of(), null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("the key was already used in this run");
        assertThatThrownBy(() -> run.post(key, url("v1", "querybatch"), "application/json", QUERY, Map.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("the key was already used in this run");
        assertThat(hits("/v1/vulns/A")).isEqualTo(1);
        assertThat(run.finish().orElseThrow().subject()).containsEntry("items", 1L);
    }

    @Test
    void aUrlOffTheBaseIsRefusedBeforeAnyNetwork() throws IOException {
        serve("/v1/vulns/A", 200, bytes(5));
        int port = server.getAddress().getPort();
        BatchRun run = recorder(store, sleeper).start(SOURCE, base(), OPTIONS);
        List<URI> elsewhere = List.of(
                URI.create("http://localhost:" + port + "/v1/vulns/A"),
                URI.create("http://127.0.0.1:" + closedPort() + "/v1/vulns/A"),
                URI.create("https://127.0.0.1:" + port + "/v1/vulns/A"),
                URI.create("http://user@127.0.0.1:" + port + "/v1/vulns/A"),
                URI.create("/v1/vulns/A"));

        for (URI url : elsewhere) {
            assertThatThrownBy(() -> run.get("A-" + UUID.randomUUID(), url, Map.of(), null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("the URL is not on the run's base scheme, host and port");
        }
        assertThat(hits("/v1/vulns/A")).isZero();
        assertThat(run.finish()).isEmpty();
    }

    @Test
    void aBaseWithAQueryOrAFragmentIsRefusedBeforeAnythingIsFetchedOrRecorded() {
        serve("/v1/vulns/A", 200, bytes(5));
        long head = headSeq();
        int port = server.getAddress().getPort();

        for (String base : List.of("http://127.0.0.1:" + port + "?key=" + SECRET,
                "http://127.0.0.1:" + port + "/v1#" + SECRET)) {
            assertThatThrownBy(() -> recorder(store, sleeper).start(SOURCE, URI.create(base), OPTIONS))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("the base must be an absolute URL with a host and without user info, query or"
                            + " fragment")
                    .satisfies(e -> assertThat(e.getMessage()).doesNotContain(SECRET));
        }
        assertThat(hits("/v1/vulns/A")).isZero();
        assertThat(headSeq()).isEqualTo(head);
    }

    @ParameterizedTest
    @ValueSource(ints = {600, 999})
    void aFinalStatusOutsideTheHttpRangeIsRecordedAsANetworkFailureAndTheRunIsStillRecorded(int status)
            throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))) {
            Thread.ofVirtual().start(() -> {
                while (!listener.isClosed()) {
                    try (java.net.Socket connection = listener.accept()) {
                        connection.getInputStream().read(new byte[4096]);
                        connection.getOutputStream().write(("HTTP/1.1 " + status + " X\r\nContent-Length: 0\r\n"
                                + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                        connection.getOutputStream().flush();
                    } catch (IOException ignored) {
                        // closed by the test, or the client has gone
                    }
                }
            });
            URI rawBase = URI.create("http://127.0.0.1:" + listener.getLocalPort());
            String key = "odd-" + status + "-" + UUID.randomUUID();
            BatchRun run = recorder(store, sleeper).start(SOURCE, rawBase, OPTIONS);

            BatchItemResult result = run.get(key, FeedUrls.resolve(rawBase, List.of("v1", "x"), Map.of()), Map.of(),
                    null);
            EvidenceEntry entry = run.finish().orElseThrow();

            assertThat(result.failure()).isEqualTo(Failure.NETWORK);
            assertThat(result.httpStatus()).isNull();
            assertThat(entry.subject()).containsEntry("items", 1L).containsEntry("failed", 1L)
                    .containsEntry("validation", "partial");
            assertThat(fetchRow(key)).isEmpty();
        }
    }

    @Test
    void anItemTheManifestRefusesIsRecordedAsAFailureAndTheRunIsStillRecorded() {
        serve("/v1/vulns/A", 200, bytes(5));
        serve("/v1/vulns/B", 200, bytes(6));
        ArtefactStore odd = new ArtefactStore() {
            @Override
            public String put(byte[] content) {
                // a store answer that is not a SHA-256: the manifest refuses it
                return content.length == 5 ? "not-a-sha" : store.put(content);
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
        String tag = UUID.randomUUID().toString();
        BatchRun run = recorder(odd, sleeper).start(SOURCE, base(), OPTIONS);

        BatchItemResult first = run.get("A-" + tag, vuln("A"), Map.of(), null);
        BatchItemResult second = run.get("B-" + tag, vuln("B"), Map.of(), null);
        EvidenceEntry entry = run.finish().orElseThrow();

        assertThat(first.failure()).isEqualTo(Failure.NETWORK);
        assertThat(first.sha256()).isNull();
        assertThat(second.failure()).isNull();
        assertThat(entry.subject()).containsEntry("items", 2L).containsEntry("stored", 1L)
                .containsEntry("failed", 1L).containsEntry("validation", "partial");
        assertThat(fetchRow("A-" + tag)).isEmpty();
        assertThat(fetchRow("B-" + tag)).isPresent();
    }

    @Test
    void badKeysAtValuesHeadersAndContextAreRefusedBeforeAnyNetwork() {
        serve("/v1/vulns/A", 200, bytes(5));
        BatchRun run = recorder(store, sleeper).start(SOURCE, base(), OPTIONS);

        assertThatThrownBy(() -> run.get("", vuln("A"), Map.of(), null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("key must be 1 to 300 of [A-Za-z0-9._:@+/-]");
        assertThatThrownBy(() -> run.get("a b", vuln("A"), Map.of(), null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> run.get("k".repeat(301), vuln("A"), Map.of(), null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> run.get("A", vuln("A"), Map.of(), "2024/01/01"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("at must be 1 to 64 of [0-9A-Za-z:.+-]");
        assertThatThrownBy(() -> run.get("A", vuln("A"), Map.of(), "1".repeat(65)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> run.get("A", vuln("A"), Map.of("Host", SECRET), null))
                .isInstanceOf(IllegalArgumentException.class)
                .message().doesNotContain(SECRET);
        assertThatThrownBy(() -> run.context("1st", "x"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(hits("/v1/vulns/A")).isZero();

        run.get("A", vuln("A"), Map.of(), null);
        assertThat(hits("/v1/vulns/A")).isEqualTo(1);
        assertThat(sleeper.sleeps()).isEmpty();
    }

    @Test
    void anInterruptedWaitEndsTheRunAndRecordsNothing() {
        serve("/v1/vulns/A", 200, bytes(5));
        Sleeper interrupted = duration -> {
            throw new InterruptedException("stop");
        };
        String key = "A-" + UUID.randomUUID();
        long headBefore = headSeq();
        BatchRun run = recorder(store, interrupted).start(SOURCE, base(), OPTIONS);
        run.get(key, vuln("A"), Map.of(), null);

        boolean flagSet;
        try {
            assertThatThrownBy(() -> run.get("B-" + UUID.randomUUID(), vuln("A"), Map.of(), null))
                    .isInstanceOf(CancellationException.class);
        } finally {
            flagSet = Thread.interrupted();
        }

        assertThat(flagSet).isTrue();
        assertThatThrownBy(run::finish)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("the run was cancelled");
        assertThat(headSeq()).isEqualTo(headBefore);
        assertThat(fetchRow(key)).isEmpty();
        assertThat(hits("/v1/vulns/A")).isEqualTo(1);
    }

    @Test
    void anInterruptBeforeFinishRecordsNothing() {
        serve("/v1/vulns/A", 200, bytes(5));
        String key = "A-" + UUID.randomUUID();
        long headBefore = headSeq();
        BatchRun run = recorder(store, sleeper).start(SOURCE, base(), OPTIONS);
        run.get(key, vuln("A"), Map.of(), null);

        boolean flagSet;
        try {
            Thread.currentThread().interrupt();
            assertThatThrownBy(run::finish).isInstanceOf(CancellationException.class);
        } finally {
            flagSet = Thread.interrupted();
        }

        assertThat(flagSet).isTrue();
        assertThat(headSeq()).isEqualTo(headBefore);
        assertThat(fetchRow(key)).isEmpty();
    }

    @Test
    void fetchedReadsTheFirstStoredFetchOfAKey() {
        byte[] first = "{\"v\":1}".getBytes(StandardCharsets.UTF_8);
        byte[] second = "{\"v\":2}".getBytes(StandardCharsets.UTF_8);
        AtomicInteger calls = new AtomicInteger();
        server.createContext("/v1/vulns/A", exchange -> {
            hit(exchange);
            respond(exchange, 200, calls.incrementAndGet() == 1 ? first : second);
        });
        String key = "A@" + UUID.randomUUID();
        BatchRecorder recorder = recorder(store, sleeper);
        assertThat(recorder.fetched(SOURCE, key)).isFalse();

        BatchRun one = recorder.start(SOURCE, base(), OPTIONS);
        one.get(key, vuln("A"), Map.of(), null);
        long firstSeq = one.finish().orElseThrow().seq();
        BatchRun two = recorder.start(SOURCE, base(), OPTIONS);
        two.get(key, vuln("A"), Map.of(), null);
        two.finish();

        assertThat(recorder.fetched(SOURCE, key)).isTrue();
        assertThat(recorder.fetchedSha256(SOURCE, key)).contains(Sha256.hex(first));
        assertThat(fetchRow(key)).map(FetchRow::systemSeq).contains(firstSeq);
        assertThat(recorder.fetched("other-source", key)).isFalse();
        assertThat(recorder.fetchedSha256(SOURCE, "never-" + key)).isEmpty();
    }

    @Test
    void optionsAndRunsAreChecked() {
        assertThatThrownBy(() -> new BatchRecorder.BatchOptions(" ", 1, 1, Duration.ZERO, Duration.ZERO))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("accept must not be blank");
        assertThatThrownBy(() -> new BatchRecorder.BatchOptions("a", 0, 1, Duration.ZERO, Duration.ZERO))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("maxBytes must be between 1 and 2147483639");
        assertThatThrownBy(() -> new BatchRecorder.BatchOptions("a", FeedFetcher.MAX_CAP + 1, 1, Duration.ZERO,
                Duration.ZERO))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new BatchRecorder.BatchOptions("a", 1, 0, Duration.ZERO, Duration.ZERO))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("attempts must be at least 1");
        assertThatThrownBy(() -> new BatchRecorder.BatchOptions("a", 1, 1, Duration.ofSeconds(-1), Duration.ZERO))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("retryDelay and interval must not be negative");
        assertThatThrownBy(() -> new BatchRecorder.BatchOptions("a", 1, 1, Duration.ZERO, Duration.ofSeconds(-1)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("retryDelay and interval must not be negative");

        BatchRecorder recorder = recorder(store, sleeper);
        assertThatThrownBy(() -> recorder.start("Batch_Test", base(), OPTIONS))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("source must match [a-z0-9-]{1,40}");
        assertThatThrownBy(() -> recorder.start(SOURCE, URI.create("/v1"), OPTIONS))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("the base must be an absolute URL with a host and without user info, query or fragment");
        assertThatThrownBy(() -> recorder.start(SOURCE, URI.create("https://user:" + SECRET + "@api.osv.dev"),
                OPTIONS))
                .isInstanceOf(IllegalArgumentException.class)
                .message().doesNotContain(SECRET);
    }

    @Test
    void zeroWaitsAreSkipped() {
        serve("/v1/vulns/A", 200, bytes(5));
        serve("/v1/vulns/down", 503, secret());
        BatchRecorder.BatchOptions noWaits =
                new BatchRecorder.BatchOptions("application/json", 1000, 2, Duration.ZERO, Duration.ZERO);
        String tag = UUID.randomUUID().toString();

        BatchRun run = recorder(store, sleeper).start(SOURCE, base(), noWaits);
        run.get("A-" + tag, vuln("A"), Map.of(), null);
        run.get("down-" + tag, vuln("down"), Map.of(), null);

        assertThat(hits("/v1/vulns/down")).isEqualTo(2);
        assertThat(sleeper.sleeps()).isEmpty();
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void logsNeverContainUrlsKeysBodiesOrHeaders(CapturedOutput output) {
        serve("/v1/search", 503, secret());
        serve("/v1/vulns/A", 200, secret());
        ArtefactStore failing = failingStore(secret());
        String tag = UUID.randomUUID().toString();

        BatchRun run = recorder(failing, sleeper).start(SOURCE, base(), OPTIONS);
        run.get("search-" + tag, url(List.of("v1", "search"), Map.of("text", SECRET)),
                Map.of("Authorization", "Bearer " + SECRET), null);
        run.get("A-" + tag, vuln("A"), Map.of("apiKey", SECRET), null);
        run.finish();

        assertThat(output.getAll())
                .contains("ledger: batch-test item 1 attempt 1 of 3 failed (http_status 503)")
                .contains("ledger: batch-test item 1 failed after 3 attempt(s) (http_status 503)")
                .contains("ledger: batch-test item 2 body not stored")
                .contains("(2 items, 0 stored, 2 failed, partial)")
                .doesNotContain(SECRET)
                .doesNotContain(tag)
                .doesNotContain("/v1/");
    }

    private BatchRecorder recorder(ArtefactStore artefacts, Sleeper waits) {
        HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
        FeedFetcher fetcher = new FeedFetcher(client, USER_AGENT, Duration.ofSeconds(5), true);
        return new BatchRecorder(fetcher, artefacts, evidence, jdbc, transactions, waits, clock);
    }

    /** A store that refuses the given bodies, as a full disk would, and keeps everything else. */
    private ArtefactStore failingStore(byte[]... refused) {
        return new ArtefactStore() {
            @Override
            public String put(byte[] content) {
                for (byte[] body : refused) {
                    if (Arrays.equals(content, body)) {
                        throw new UncheckedIOException(new IOException("disk full"));
                    }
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
    }

    private URI base() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }

    private URI url(String... segments) {
        return FeedUrls.resolve(base(), List.of(segments), Map.of());
    }

    private URI url(List<String> segments, Map<String, String> query) {
        return FeedUrls.resolve(base(), segments, query);
    }

    private URI vuln(String id) {
        return url("v1", "vulns", id);
    }

    private void serve(String path, int status, byte[] body) {
        HttpHandler handler = exchange -> {
            hit(exchange);
            respond(exchange, status, body);
        };
        server.createContext(path, handler);
    }

    private void hit(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        hits.computeIfAbsent(path, p -> new AtomicInteger()).incrementAndGet();
        lastHeaders.put(path, exchange.getRequestHeaders());
        try (InputStream in = exchange.getRequestBody()) {
            lastBodies.put(path, in.readAllBytes());
        }
    }

    private int hits(String path) {
        AtomicInteger count = hits.get(path);
        return count == null ? 0 : count.get();
    }

    private long headSeq() {
        return evidence.head(systemChain).map(EvidenceEntry::seq).orElse(0L);
    }

    private record FetchRow(String artefactSha256, long systemSeq, Instant fetchedAt) {
    }

    private Optional<FetchRow> fetchRow(String key) {
        return jdbc.sql("""
                        SELECT artefact_sha256, system_seq, fetched_at FROM ledger_fetches
                        WHERE source = ? AND item_key = ?""")
                .params(SOURCE, key)
                .query((rs, n) -> new FetchRow(rs.getString("artefact_sha256"), rs.getLong("system_seq"),
                        rs.getObject("fetched_at", OffsetDateTime.class).toInstant()))
                .optional();
    }

    private static void respond(HttpExchange exchange, int status, byte[] body) throws IOException {
        exchange.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
        }
    }

    private static byte[] secret() {
        return SECRET.getBytes(StandardCharsets.US_ASCII);
    }

    /** {@code n} bytes counting up from 0, wrapping at 256. */
    private static byte[] bytes(int n) {
        byte[] data = new byte[n];
        for (int i = 0; i < n; i++) {
            data[i] = (byte) i;
        }
        return data;
    }

    private static int closedPort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            return socket.getLocalPort();
        }
    }
}
