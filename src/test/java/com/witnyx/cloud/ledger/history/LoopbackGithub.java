package com.witnyx.cloud.ledger.history;

import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.feeds.FeedFetcher;
import com.witnyx.cloud.ledger.BatchRecorder;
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
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadLocalRandom;

/**
 * A stand-in for GitHub on {@code 127.0.0.1}, playing both hosts on one port: the API under {@link #apiBase()} and
 * the raw files under {@link #rawBase()}.
 * <ul>
 *   <li>{@code /api/repos/<owner>/<name>/commits?path=...&per_page=...&page=...} answers the history set for that path
 *       ({@link #history}), newest first, {@code per_page} commits per page, as GitHub's commits list does (each
 *       commit reduced to {@code sha} and {@code commit.committer.date}). A page set with {@link #page} answers that
 *       instead; a path without a history gets {@code []}.</li>
 *   <li>{@code /raw/<owner>/<name>/<commit>/<path>} answers the file set for it ({@link #file}), and 404 for any
 *       other.</li>
 * </ul>
 * Every request is remembered in arrival order, with the headers the tests check.
 */
final class LoopbackGithub implements AutoCloseable {

    private static final String USER_AGENT = "witnyx-ledger-test/0.1 (+https://witnyx.dev)";
    private static final String GHSA_ALPHABET = "23456789cfghjmpqrvwx";

    /** A canned answer. */
    record Reply(int status, byte[] body) {

        static Reply of(int status, String body) {
            return new Reply(status, body.getBytes(StandardCharsets.UTF_8));
        }
    }

    /** One commit of a history: its ID and committer date. */
    record Commit(String sha, String date) {
    }

    /**
     * One request received.
     *
     * @param host          {@code api} or {@code raw}
     * @param path          the path after {@code /api} or {@code /raw}, decoded
     * @param query         the raw query, or null
     * @param authorization the {@code Authorization} header, or null
     * @param accept        the {@code Accept} header, or null
     * @param apiVersion    the {@code X-GitHub-Api-Version} header, or null
     */
    record Request(String host, String path, String query, String authorization, String accept, String apiVersion) {
    }

    private final HttpServer server;
    private final ExecutorService handlers;
    private final Map<String, List<Commit>> histories = new ConcurrentHashMap<>();
    private final Map<String, Reply> pages = new ConcurrentHashMap<>();
    private final Map<String, Reply> files = new ConcurrentHashMap<>();
    private final List<Request> requests = new CopyOnWriteArrayList<>();

    LoopbackGithub() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        handlers = Executors.newVirtualThreadPerTaskExecutor();
        server.setExecutor(handlers);
        server.createContext("/api/", this::api);
        server.createContext("/raw/", this::raw);
        server.start();
    }

    URI apiBase() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/api");
    }

    URI rawBase() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/raw");
    }

    /** The commits of {@code path}, newest first, as GitHub lists them. */
    void history(String path, List<Commit> newestFirst) {
        histories.put(path, List.copyOf(newestFirst));
    }

    /** Page {@code page} of {@code path}'s commits answered with this instead. */
    void page(String path, int page, Reply reply) {
        pages.put(path + "#" + page, reply);
    }

    /** The file {@code path} of {@code repository} at {@code commit}. */
    void file(String repository, String commit, String path, Reply reply) {
        files.put(repository + "/" + commit + "/" + path, reply);
    }

    void file(String repository, String commit, String path, byte[] body) {
        file(repository, commit, path, new Reply(200, body));
    }

    /** Every request, in arrival order. */
    List<Request> requests() {
        return List.copyOf(requests);
    }

    List<Request> requests(String host) {
        return requests.stream().filter(request -> request.host().equals(host)).toList();
    }

    /** The commits whose file the raw host was asked for, in order. */
    List<String> rawCommits() {
        return requests("raw").stream().map(request -> request.path().split("/")[3]).toList();
    }

    @Override
    public void close() {
        server.stop(0);
        handlers.close();
    }

    private void api(HttpExchange exchange) throws IOException {
        drain(exchange);
        String path = exchange.getRequestURI().getPath().substring("/api".length());
        String query = exchange.getRequestURI().getRawQuery();
        remember(exchange, "api", path, query);
        Map<String, String> parameters = parameters(query);
        String file = parameters.getOrDefault("path", "");
        int perPage = Integer.parseInt(parameters.getOrDefault("per_page", "30"));
        int page = Integer.parseInt(parameters.getOrDefault("page", "1"));
        Reply fixed = pages.get(file + "#" + page);
        if (fixed != null) {
            respond(exchange, fixed);
            return;
        }
        List<Commit> history = histories.getOrDefault(file, List.of());
        int from = Math.min(history.size(), (page - 1) * perPage);
        int to = Math.min(history.size(), page * perPage);
        respond(exchange, new Reply(200, commitsJson(history.subList(from, to))));
    }

    private void raw(HttpExchange exchange) throws IOException {
        drain(exchange);
        String path = exchange.getRequestURI().getPath().substring("/raw".length());
        remember(exchange, "raw", path, exchange.getRequestURI().getRawQuery());
        respond(exchange, files.getOrDefault(path.substring(1), Reply.of(404, "404: Not Found")));
    }

    private void remember(HttpExchange exchange, String host, String path, String query) {
        requests.add(new Request(host, path, query, exchange.getRequestHeaders().getFirst("Authorization"),
                exchange.getRequestHeaders().getFirst("Accept"),
                exchange.getRequestHeaders().getFirst("X-GitHub-Api-Version")));
    }

    private static void drain(HttpExchange exchange) throws IOException {
        try (InputStream in = exchange.getRequestBody()) {
            in.readAllBytes();
        }
    }

    private static Map<String, String> parameters(String query) {
        Map<String, String> parameters = new LinkedHashMap<>();
        if (query != null) {
            for (String pair : query.split("&")) {
                int equals = pair.indexOf('=');
                parameters.put(URLDecoder.decode(pair.substring(0, equals), StandardCharsets.UTF_8),
                        URLDecoder.decode(pair.substring(equals + 1), StandardCharsets.UTF_8));
            }
        }
        return parameters;
    }

    private static void respond(HttpExchange exchange, Reply reply) throws IOException {
        exchange.sendResponseHeaders(reply.status(), reply.body().length == 0 ? -1 : reply.body().length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(reply.body());
        }
    }

    /** A commits page as GitHub writes it, reduced to what the importers read. */
    static byte[] commitsJson(List<Commit> commits) {
        StringBuilder json = new StringBuilder("[");
        for (int i = 0; i < commits.size(); i++) {
            json.append(i == 0 ? "" : ",").append("{\"sha\":\"").append(commits.get(i).sha())
                    .append("\",\"commit\":{\"committer\":{\"date\":\"").append(commits.get(i).date())
                    .append("\"}}}");
        }
        return json.append("]").toString().getBytes(StandardCharsets.UTF_8);
    }

    /**
     * {@code count} commits with random IDs, newest first, one day apart: the oldest is {@code oldestSha} (random
     * when null) at {@code oldestDate}.
     */
    static List<Commit> commits(int count, String oldestSha, Instant oldestDate) {
        List<Commit> newestFirst = new ArrayList<>(count);
        for (int i = count - 1; i >= 0; i--) {
            String sha = i == 0 && oldestSha != null ? oldestSha : sha();
            newestFirst.add(new Commit(sha, oldestDate.plus(Duration.ofDays(i)).toString()));
        }
        return newestFirst;
    }

    /** A random full commit ID, so that no other test has fetched it. */
    static String sha() {
        byte[] bytes = new byte[20];
        ThreadLocalRandom.current().nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    /** A random GitHub advisory ID, so that no other test follows it. */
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

    /** A batch recorder whose fetcher may use plain http to loopback hosts, as only tests may. */
    static BatchRecorder recorder(ArtefactStore store, EvidenceLog evidence, JdbcClient jdbc,
                                  PlatformTransactionManager transactions, Sleeper sleeper, Clock clock) {
        HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
        FeedFetcher fetcher = new FeedFetcher(client, USER_AGENT, Duration.ofSeconds(5), true);
        return new BatchRecorder(fetcher, store, evidence, jdbc, transactions, sleeper, clock);
    }

    static byte[] resource(String path) {
        try (InputStream in = LoopbackGithub.class.getResourceAsStream(path)) {
            if (in == null) {
                throw new IllegalStateException("no resource " + path);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
