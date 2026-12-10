package com.witnyx.cloud.ledger;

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
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadLocalRandom;

/**
 * A stand-in for OSV, EUVD and NVD on {@code 127.0.0.1}, for the EUVD and NVD tests, with a helper to put package
 * URLs in production. The three APIs have paths of their own, so one server answers them all:
 * <ul>
 *   <li>{@code POST /v1/querybatch}: every query gets the result the test listed ({@code {}} until then), so the
 *       OSV run lists exactly those IDs whatever else other tests put in production;</li>
 *   <li>{@code GET /v1/vulns/<id>}: the record the test set, or {@code {"id":"<id>"}}, a record with nothing
 *       affected;</li>
 *   <li>{@code GET /api/search?text=<CVE>&size=100}: the replies the test set for the CVE, or one EUVD record
 *       ({@code EUVD-2099-<the CVE's number>}) whose aliases name the CVE;</li>
 *   <li>{@code GET /rest/json/cves/2.0?cveId=<CVE>} and {@code GET /rest/json/cvehistory/2.0?cveId=<CVE>}: the
 *       replies the test set, or an answer with {@code published} {@value #DEFAULT_PUBLISHED} and an empty
 *       history.</li>
 * </ul>
 * Replies set for one request are used in order, and the last one for every later request. Every request is
 * remembered with its path, its raw query and its {@code Accept} and {@code apiKey} headers.
 */
public final class LoopbackCveFeeds implements AutoCloseable {

    /** The NVD answer's {@code published} for a CVE the test set no reply for. */
    public static final String DEFAULT_PUBLISHED = "2099-01-02T03:04:05.678";

    private static final String USER_AGENT = "witnyx-ledger-test/0.1 (+https://witnyx.dev)";

    /** A canned answer. */
    public record Reply(int status, byte[] body) {

        public static Reply of(int status, String body) {
            return new Reply(status, body.getBytes(StandardCharsets.UTF_8));
        }
    }

    /** A request received: its path, its raw query (or null) and two of its headers (null when absent). */
    public record Request(String path, String query, String accept, String apiKey) {
    }

    private final HttpServer server;
    private final ExecutorService handlers;
    private final Map<String, List<Reply>> replies = new ConcurrentHashMap<>();
    private final Map<String, Reply> records = new ConcurrentHashMap<>();
    private final List<Request> requests = new CopyOnWriteArrayList<>();
    private volatile String osvResult = "{}";

    public LoopbackCveFeeds() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        handlers = Executors.newVirtualThreadPerTaskExecutor();
        server.setExecutor(handlers);
        server.createContext("/", this::handle);
        server.start();
    }

    public URI base() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }

    /** The result every OSV query gets from now on: {@code {"vulns":[{"id","modified"}, ...]}}. */
    public void listInOsv(String... idThenModified) {
        StringBuilder result = new StringBuilder("{\"vulns\":[");
        for (int i = 0; i < idThenModified.length; i += 2) {
            result.append(i == 0 ? "" : ",").append("{\"id\":\"").append(idThenModified[i])
                    .append("\",\"modified\":\"").append(idThenModified[i + 1]).append("\"}");
        }
        osvResult = result.append("]}").toString();
    }

    public void osvRecord(String id, byte[] body) {
        records.put(id, new Reply(200, body));
    }

    /** EUVD's answers to a search for {@code cve}. */
    public void euvd(String cve, Reply... answers) {
        replies.put("euvd:" + cve, new CopyOnWriteArrayList<>(answers));
    }

    /** EUVD's answers to the search for {@code cve} at {@code page} (counted from 0; 0 is the same as {@link #euvd}). */
    public void euvdPage(String cve, int page, Reply... answers) {
        replies.put(page == 0 ? "euvd:" + cve : "euvd:" + cve + ":p" + page, new CopyOnWriteArrayList<>(answers));
    }

    /** NVD's answers to {@code /rest/json/cves/2.0?cveId=<cve>}. */
    public void nvdCve(String cve, Reply... answers) {
        replies.put("cve:" + cve, new CopyOnWriteArrayList<>(answers));
    }

    /** NVD's answers to {@code /rest/json/cvehistory/2.0?cveId=<cve>}. */
    public void nvdHistory(String cve, Reply... answers) {
        replies.put("history:" + cve, new CopyOnWriteArrayList<>(answers));
    }

    /** The requests received whose path starts with {@code pathPrefix}, in order. */
    public List<Request> requests(String pathPrefix) {
        return requests.stream().filter(request -> request.path().startsWith(pathPrefix)).toList();
    }

    @Override
    public void close() {
        server.stop(0);
        handlers.close();
    }

    private void handle(HttpExchange exchange) throws IOException {
        byte[] body;
        try (InputStream in = exchange.getRequestBody()) {
            body = in.readAllBytes();
        }
        String path = exchange.getRequestURI().getPath();
        String query = exchange.getRequestURI().getRawQuery();
        requests.add(new Request(path, query, exchange.getRequestHeaders().getFirst("Accept"),
                exchange.getRequestHeaders().getFirst("apiKey")));
        Reply reply;
        if (path.equals("/v1/querybatch")) {
            reply = osvAnswer(body);
        } else if (path.startsWith("/v1/vulns/")) {
            String id = path.substring("/v1/vulns/".length());
            reply = records.getOrDefault(id, Reply.of(200, "{\"id\":\"" + id + "\"}"));
        } else if (path.equals("/api/search")) {
            String cve = parameter(query, "text");
            String page = optionalParameter(query, "page");
            reply = page == null || page.equals("0")
                    ? next("euvd:" + cve, Reply.of(200, euvdSearch("EUVD-2099-" + cve.substring(9), cve + "\n")))
                    : next("euvd:" + cve + ":p" + page, Reply.of(200, "{\"items\":[],\"total\":1}"));
        } else if (path.equals("/rest/json/cves/2.0")) {
            String cve = parameter(query, "cveId");
            reply = next("cve:" + cve, Reply.of(200, nvdCveAnswer(cve, DEFAULT_PUBLISHED)));
        } else if (path.equals("/rest/json/cvehistory/2.0")) {
            String cve = parameter(query, "cveId");
            reply = next("history:" + cve, Reply.of(200, "{\"resultsPerPage\":0,\"startIndex\":0,\"totalResults\":0,"
                    + "\"format\":\"NVD_CVEHistory\",\"version\":\"2.0\",\"cveChanges\":[]}"));
        } else {
            reply = Reply.of(404, "{}");
        }
        exchange.sendResponseHeaders(reply.status(), reply.body().length == 0 ? -1 : reply.body().length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(reply.body());
        }
    }

    @SuppressWarnings("unchecked")
    private Reply osvAnswer(byte[] request) {
        Map<String, Object> json = (Map<String, Object>) CanonicalJson.parse(
                new String(request, StandardCharsets.UTF_8));
        List<String> results = new ArrayList<>();
        for (Object ignored : (List<Object>) json.get("queries")) {
            results.add(osvResult);
        }
        return Reply.of(200, "{\"results\":[" + String.join(",", results) + "]}");
    }

    private Reply next(String key, Reply fallback) {
        List<Reply> queue = replies.get(key);
        if (queue == null || queue.isEmpty()) {
            return fallback;
        }
        return queue.size() == 1 ? queue.getFirst() : queue.removeFirst();
    }

    private static String parameter(String query, String name) {
        String value = optionalParameter(query, name);
        if (value == null) {
            throw new IllegalStateException("no query parameter " + name);
        }
        return value;
    }

    private static String optionalParameter(String query, String name) {
        for (String pair : query == null ? new String[0] : query.split("&")) {
            if (pair.startsWith(name + "=")) {
                return pair.substring(name.length() + 1);
            }
        }
        return null;
    }

    /** EUVD's search answer with one record: {@code aliases} is one string, one identifier per line. */
    public static String euvdSearch(String euvdId, String aliases) {
        return "{\"items\":[{\"id\":\"" + euvdId + "\",\"aliases\":" + CanonicalJson.canonicalize(aliases)
                + ",\"exploitedSince\":\"Dec 10, 2021, 12:00:00 AM\"}],\"total\":1}";
    }

    /** NVD's answer for one CVE published at {@code published}. */
    public static String nvdCveAnswer(String cve, String published) {
        return "{\"resultsPerPage\":1,\"startIndex\":0,\"totalResults\":1,\"format\":\"NVD_CVE\",\"version\":\"2.0\","
                + "\"vulnerabilities\":[{\"cve\":{\"id\":\"" + cve + "\",\"published\":\"" + published
                + "\",\"vulnStatus\":\"Received\"}}]}";
    }

    /** A batch recorder whose fetcher may use plain http to loopback hosts, as only tests may. */
    public static BatchRecorder recorder(ArtefactStore store, EvidenceLog evidence, JdbcClient jdbc,
                                         PlatformTransactionManager transactions, Sleeper sleeper, Clock clock) {
        HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
        FeedFetcher fetcher = new FeedFetcher(client, USER_AGENT, Duration.ofSeconds(5), true);
        return new BatchRecorder(fetcher, store, evidence, jdbc, transactions, sleeper, clock);
    }

    /**
     * Records a {@code deploy} to {@code production} of Task 1's {@code cyclonedx-small.json} for a new tenant, so
     * that an OSV run has package URLs to ask about.
     */
    public static void deployToProduction(TenantDirectory directory, ApiKeys keys, DeployRecorder deploys) {
        UUID tenant = directory.createTenant("CVE feeds test " + UUID.randomUUID()).id();
        UUID service = directory.createService(tenant, "shop-api").id();
        NewApiKey key = keys.create(tenant, service);
        byte[] sbom = resource("/sbom/cyclonedx-small.json");
        byte[] metadata = "{\"uploadVersion\":1,\"environment\":\"production\",\"event\":\"deploy\"}"
                .getBytes(StandardCharsets.UTF_8);
        deploys.record(new ApiKeyPrincipal(key.id(), key.prefix(), tenant, service), UploadMetadata.parse(metadata),
                metadata, SbomIntake.read(sbom), sbom, null);
    }

    public static byte[] resource(String path) {
        try (InputStream in = LoopbackCveFeeds.class.getResourceAsStream(path)) {
            if (in == null) {
                throw new IllegalStateException("no resource " + path);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** A random CVE ID of the year 2099, so that no other test lists it. */
    public static String cve() {
        return "CVE-2099-" + ThreadLocalRandom.current().nextLong(1_000_000_000L, 10_000_000_000L);
    }

    /** A random {@code modified} with nanoseconds, so that an (id, modified) pair is this test's own. */
    public static String modified() {
        int nanos = ThreadLocalRandom.current().nextInt(1_000_000_000);
        return "2026-11-15T19:37:02." + String.format(Locale.ROOT, "%09d", nanos) + "Z";
    }
}
