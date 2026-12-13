package com.witnyx.cloud.ledger.osv;

import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.feeds.FeedFetcher;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.SbomIntake;
import com.witnyx.cloud.ingest.UploadMetadata;
import com.witnyx.cloud.json.CanonicalJson;
import com.witnyx.cloud.ledger.BatchRecorder;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.time.Sleeper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.PlatformTransactionManager;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

/**
 * A stand-in for OSV's API on {@code 127.0.0.1} for the OSV tests, with helpers to put package URLs in production.
 * The shared database holds other tests' production deploys too, so {@code /v1/querybatch} answers any query: a
 * package URL with an answer set by the test gets it (given the query's page token, or null), any other gets
 * {@code {}}. {@code /v1/vulns/<id>} serves the records the test set, and 404 for any other.
 */
final class LoopbackOsv implements AutoCloseable {

    /** The two versioned package URLs of Task 1's {@code cyclonedx-small.json}. */
    static final String LOG4J_CORE = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";
    static final String LODASH = "pkg:npm/lodash@4.17.20";

    static final String JFH8 = "GHSA-jfh8-c2jp-5v3q";

    private static final String USER_AGENT = "witnyx-ledger-test/0.1 (+https://witnyx.dev)";
    private static final String GHSA_ALPHABET = "23456789cfghjmpqrvwx";

    /** A canned answer. */
    record Reply(int status, byte[] body) {

        static Reply of(int status, String body) {
            return new Reply(status, body.getBytes(StandardCharsets.UTF_8));
        }
    }

    private final HttpServer server;
    private final ExecutorService handlers;
    private final Map<String, Function<String, String>> answers = new ConcurrentHashMap<>();
    private final Map<String, Reply> records = new ConcurrentHashMap<>();
    private final Map<String, AtomicInteger> recordHits = new ConcurrentHashMap<>();
    private final List<String> queries = new CopyOnWriteArrayList<>();
    private volatile Reply queryReply;

    LoopbackOsv() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        handlers = Executors.newVirtualThreadPerTaskExecutor();
        server.setExecutor(handlers);
        server.createContext("/v1/querybatch", this::query);
        server.createContext("/v1/vulns/", this::record);
        server.start();
    }

    URI base() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }

    /** {@code purl}'s result, a JSON object, whatever page is asked. */
    void answer(String purl, String result) {
        answers.put(purl, token -> result);
    }

    /** {@code purl}'s result for each page token (null for the first page). */
    void answer(String purl, Function<String, String> resultForToken) {
        answers.put(purl, resultForToken);
    }

    /** Every query answered with this instead, such as an error status or a body that is not JSON. */
    void answerEveryQuery(Reply reply) {
        queryReply = reply;
    }

    void record(String id, byte[] body) {
        records.put(id, new Reply(200, body));
    }

    void record(String id, Reply reply) {
        records.put(id, reply);
    }

    /** The bodies of the batch queries received, in order. */
    List<String> queries() {
        return List.copyOf(queries);
    }

    int recordHits(String id) {
        AtomicInteger hits = recordHits.get(id);
        return hits == null ? 0 : hits.get();
    }

    int recordHits() {
        return recordHits.values().stream().mapToInt(AtomicInteger::get).sum();
    }

    @Override
    public void close() {
        server.stop(0);
        handlers.close();
    }

    @SuppressWarnings("unchecked")
    private void query(HttpExchange exchange) throws IOException {
        String request;
        try (InputStream in = exchange.getRequestBody()) {
            request = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        queries.add(request);
        Reply fixed = queryReply;
        if (fixed != null) {
            respond(exchange, fixed);
            return;
        }
        Map<String, Object> json = (Map<String, Object>) CanonicalJson.parse(request);
        StringBuilder answer = new StringBuilder("{\"results\":[");
        String separator = "";
        for (Object item : (List<Object>) json.get("queries")) {
            Map<String, Object> query = (Map<String, Object>) item;
            String purl = (String) ((Map<String, Object>) query.get("package")).get("purl");
            String token = (String) query.get("page_token");
            answer.append(separator).append(answers.getOrDefault(purl, any -> "{}").apply(token));
            separator = ",";
        }
        respond(exchange, Reply.of(200, answer.append("]}").toString()));
    }

    private void record(HttpExchange exchange) throws IOException {
        try (InputStream in = exchange.getRequestBody()) {
            in.readAllBytes();
        }
        String id = exchange.getRequestURI().getPath().substring("/v1/vulns/".length());
        recordHits.computeIfAbsent(id, key -> new AtomicInteger()).incrementAndGet();
        respond(exchange, records.getOrDefault(id, Reply.of(404, "{\"code\":5,\"message\":\"Bug not found.\"}")));
    }

    private static void respond(HttpExchange exchange, Reply reply) throws IOException {
        exchange.sendResponseHeaders(reply.status(), reply.body().length == 0 ? -1 : reply.body().length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(reply.body());
        }
    }

    /** A batch recorder whose fetcher may use plain http to loopback hosts, as only tests may. */
    static BatchRecorder recorder(ArtefactStore store, EvidenceLog evidence, JdbcClient jdbc,
                                  PlatformTransactionManager transactions, Sleeper sleeper, Clock clock) {
        HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
        FeedFetcher fetcher = new FeedFetcher(client, USER_AGENT, Duration.ofSeconds(5), true);
        return new BatchRecorder(fetcher, store, evidence, jdbc, transactions, sleeper, clock);
    }

    /**
     * Records a {@code deploy} to {@code production} of Task 1's {@code cyclonedx-small.json} for a new tenant, so
     * that {@link #LOG4J_CORE} and {@link #LODASH} are in production.
     */
    static void deployToProduction(TenantDirectory directory, ApiKeys keys, DeployRecorder deploys) {
        deployTo(directory, keys, deploys, "production");
    }

    /**
     * Records a {@code deploy} to {@code environment} of Task 1's {@code cyclonedx-small.json} for a new tenant. A
     * test that counts the snapshotter's queries deploys to an environment no other test class uses, and names only
     * that one in its {@code LedgerProperties}, so that other classes' deploys to {@code production} in the shared
     * database do not change its batches.
     */
    static void deployTo(TenantDirectory directory, ApiKeys keys, DeployRecorder deploys, String environment) {
        deployTo(directory, keys, deploys, environment, resource("/sbom/cyclonedx-small.json"));
    }

    /** A new tenant's deploy of {@code sbom} to {@code environment}. */
    static void deployTo(TenantDirectory directory, ApiKeys keys, DeployRecorder deploys, String environment,
                         byte[] sbom) {
        UUID tenant = directory.createTenant("OSV test " + UUID.randomUUID()).id();
        UUID service = directory.createService(tenant, "shop-api").id();
        NewApiKey key = keys.create(tenant, service);
        byte[] metadata = ("{\"uploadVersion\":1,\"environment\":\"" + environment + "\",\"event\":\"deploy\"}")
                .getBytes(StandardCharsets.UTF_8);
        deploys.record(new ApiKeyPrincipal(key.id(), key.prefix(), tenant, service), UploadMetadata.parse(metadata),
                metadata, SbomIntake.read(sbom), sbom, null);
    }

    static byte[] resource(String path) {
        try (InputStream in = LoopbackOsv.class.getResourceAsStream(path)) {
            if (in == null) {
                throw new IllegalStateException("no resource " + path);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** A random GitHub advisory ID, so that no other test lists it. */
    static String ghsa() {
        StringBuilder id = new StringBuilder("GHSA");
        for (int group = 0; group < 3; group++) {
            id.append('-');
            for (int i = 0; i < 4; i++) {
                id.append(GHSA_ALPHABET.charAt(ThreadLocalRandom.current().nextInt(GHSA_ALPHABET.length())));
            }
        }
        return id.toString();
    }

    /** A random CVE ID of the year 2099, so that no other test lists it. */
    static String cve() {
        return "CVE-2099-" + ThreadLocalRandom.current().nextLong(1_000_000_000L, 10_000_000_000L);
    }

    /** A random {@code modified} with nanoseconds, so that an (id, modified) pair is this test's own. */
    static String modified() {
        int nanos = ThreadLocalRandom.current().nextInt(1_000_000_000);
        return "2026-11-15T19:37:02." + String.format(Locale.ROOT, "%09d", nanos) + "Z";
    }

    /** {@code {"vulns":[{"id","modified"}, ...]}} for pairs of ID and {@code modified}. */
    static String vulns(String... idThenModified) {
        StringBuilder result = new StringBuilder("{\"vulns\":[");
        for (int i = 0; i < idThenModified.length; i += 2) {
            result.append(i == 0 ? "" : ",").append("{\"id\":\"").append(idThenModified[i])
                    .append("\",\"modified\":\"").append(idThenModified[i + 1]).append("\"}");
        }
        return result.append("]}").toString();
    }

    /** A small OSV record for lodash with the given aliases and, when not null, an advisory source URL. */
    static byte[] lodashRecord(String id, String source, String... aliases) {
        StringBuilder record = new StringBuilder("{\"id\":\"").append(id).append("\",\"aliases\":[");
        for (int i = 0; i < aliases.length; i++) {
            record.append(i == 0 ? "" : ",").append('"').append(aliases[i]).append('"');
        }
        record.append("],\"affected\":[{\"package\":{\"ecosystem\":\"npm\",\"name\":\"lodash\"},")
                .append("\"ranges\":[{\"type\":\"SEMVER\",")
                .append("\"events\":[{\"introduced\":\"0\"},{\"fixed\":\"4.17.21\"}]}]");
        if (source != null) {
            record.append(",\"database_specific\":{\"source\":\"").append(source).append("\"}");
        }
        return record.append("}]}").toString().getBytes(StandardCharsets.UTF_8);
    }
}
