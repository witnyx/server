package com.witnyx.cloud.deploy;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.Container;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.output.WaitingConsumer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;
import org.yaml.snakeyaml.Yaml;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The proxy of plan C5B1 (rulings 3 and 15, amendments A14 and A16 to A22), run for real: the Caddy image that
 * compose.yaml pins, with the repository's deploy/proxy/Caddyfile, in front of a stub of the application on this
 * machine that records what reaches it. The container reaches the stub through {@code host.docker.internal}; each
 * test decides what listens on the stub's port: the stub, a socket that accepts and never answers, or nothing.
 * Caddy's own certificate authority ({@code CADDY_TLS}) stands in for Let's Encrypt, and the header timeouts are 2
 * seconds instead of 2 and 5 minutes. The client is a plain socket speaking HTTP/1.1, so each test sends exactly the
 * headers it means to; it sends SNI and checks the certificate against Caddy's root. What the application does with
 * the forwarded headers is pinned in the JVM ({@code ForwardedHeadersTest}, {@code TomcatTuningTest}).
 *
 * <p>The Kubernetes mode (plan K1, ruling R5) is the same file with the app pod's environment: plain HTTP on port 8081
 * behind Traefik, which ends TLS. Two more containers run it, with the stub as their upstream. The test's requests
 * reach them from one address, the peer, which depends on how Docker forwards a published port (on Docker Desktop, the
 * host side of its virtual machine). One container has the pod's own trusted range, which the peer is not in, so it
 * shows what the application receives from a peer that is not trusted, and, before the tests, which address the peer
 * is. The other believes forwarded headers from the peer alone, as the pod's proxy believes Traefik's pods.
 */
class ProxyTest {

    private static final String SITE = "witnyx.test";
    private static final String CONTACT = "proxy-test@example.invalid";
    private static final Path CADDYFILE = Path.of("deploy/proxy/Caddyfile");
    private static final String ROOT_CERTIFICATE = "/data/caddy/pki/authorities/local/root.crt";
    /** The port the stub, the hanging socket or nothing listens on; Caddy's upstream is this machine's port. */
    private static final int UPSTREAM_PORT = freePort();
    private static final long UPLOAD_LIMIT = 61L * 1024 * 1024;
    private static final long OTHER_LIMIT = 1024 * 1024;
    /** A client's own claim to be someone else, which must never reach the application. */
    private static final String SPOOFED = "198.51.100.66";
    /** Part of every value in the log test's requests that Caddy must never write: paths, queries, headers. */
    private static final String MARK = "Zq9";
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Pattern IP_FIELD = Pattern.compile("\"(remote_ip|client_ip)\":\"([^\"]*)\"");

    /** k3s's pod range, the default of k3d and of the cluster module, where Traefik's pods are (ruling R5). */
    static final String POD_RANGE = "10.42.0.0/16";
    private static final int POD_PORT = 8081;
    /**
     * The proxy container's environment in the app pod (plan K1, rulings R4 and R5, interface 6). Caddy refuses
     * {@code email} without an address, and a site address that starts with {@code http://} never runs ACME, so the
     * contact is an address that can never be delivered to (RFC 2606).
     */
    static final Map<String, String> POD_ENVIRONMENT = Map.of(
            "SITE_ADDRESS", "http://:" + POD_PORT,
            "UPSTREAM", "127.0.0.1:8080",
            "ACME_EMAIL", "unused@example.invalid",
            "CADDY_SERVER_OPTIONS", serverOptions(POD_RANGE),
            "CADDY_UPSTREAM_OPTIONS", "header_up X-Forwarded-For {client_ip}");
    /** The Kubernetes mode's two hooks, each a line of its own in the Caddyfile. */
    private static final List<String> HOOKS = List.of("{$CADDY_SERVER_OPTIONS:}", "{$CADDY_UPSTREAM_OPTIONS:}");
    /** A visitor's address as Traefik writes it. */
    private static final String CLIENT = "203.0.113.7";

    private static final WaitingConsumer OUTPUT = new WaitingConsumer();
    private static GenericContainer<?> caddy;
    private static SSLContext tls;
    /** The address the test's requests reach the Kubernetes-mode proxies from. */
    private static String peer;
    /** The Kubernetes mode, believing forwarded headers from the test's requests, as the pod's proxy does Traefik's. */
    private static GenericContainer<?> trusting;
    /** The Kubernetes mode with the pod's own trusted range, which the test's requests do not come from. */
    private static GenericContainer<?> untrusting;

    private final List<AutoCloseable> upstreams = new ArrayList<>();

    @BeforeAll
    static void startCaddy() throws Exception {
        caddy = new GenericContainer<>(DockerImageName.parse(composeImage()))
                .withExtraHost("host.docker.internal", "host-gateway")
                .withCopyFileToContainer(MountableFile.forHostPath(CADDYFILE), "/etc/caddy/Caddyfile")
                .withEnv(Map.of(
                        "SITE_ADDRESS", SITE,
                        "ACME_EMAIL", CONTACT,
                        "CADDY_TLS", "tls internal",
                        "UPSTREAM", "host.docker.internal:" + UPSTREAM_PORT,
                        "UPSTREAM_HEADER_TIMEOUT", "2s",
                        "UPLOAD_HEADER_TIMEOUT", "2s"))
                .withExposedPorts(80, 443)
                .withLogConsumer(OUTPUT)
                .waitingFor(Wait.forLogMessage(".*certificate obtained successfully.*" + Pattern.quote(SITE) + ".*", 1)
                        .withStartupTimeout(Duration.ofMinutes(1)));
        caddy.start();
        tls = trusting(caddy.copyFileFromContainer(ROOT_CERTIFICATE,
                in -> CertificateFactory.getInstance("X.509").generateCertificate(in)));

        untrusting = kubernetesProxy(POD_RANGE);
        // A proxy that believes no forwarded header from the peer sends the peer's own address to the application.
        try (Stub stub = new Stub()) {
            assertThat(http(untrusting, request("GET", "/"), 0).status()).isEqualTo(200);
            peer = stub.next().one("X-Forwarded-For");
        }
        assertThat(InetAddress.ofLiteral(peer)).isInstanceOf(Inet4Address.class);
        assertThat(peer).as("the test's peer must be outside the pod range").doesNotStartWith("10.42.");
        trusting = kubernetesProxy(peer + "/32");
    }

    @AfterAll
    static void stopCaddy() {
        for (GenericContainer<?> proxy : Arrays.asList(caddy, trusting, untrusting)) {
            if (proxy != null) {
                proxy.stop();
            }
        }
    }

    @AfterEach
    void closeUpstreams() throws Exception {
        for (AutoCloseable upstream : upstreams) {
            upstream.close();
        }
        upstreams.clear();
    }

    @Test
    void httpIsRedirectedToHttpsWith308KeepingThePathAndQuery() throws IOException {
        Answer answer;
        try (Socket socket = new Socket(caddy.getHost(), caddy.getMappedPort(80))) {
            socket.setSoTimeout(30_000);
            answer = exchange(socket, request("GET", "/ack/abc?a=1"), 0);
        }

        assertThat(answer.status()).isEqualTo(308);
        assertThat(answer.one("Location")).isEqualTo("https://" + SITE + "/ack/abc?a=1");
    }

    /**
     * An upload's and an acknowledge page's answers, as they pass through: exactly one HSTS header, Caddy's, even when
     * the application sends its own; {@code nosniff}, which the stub does not send, so it is Caddy's (ruling R9); no
     * {@code Server} and no {@code Via}; and the application's own security and caching headers unchanged (rulings 3
     * and 15, amendment A17).
     */
    @Test
    void aProxiedAnswerHasOneHstsAndOneNosniffHeaderNoServerOrViaAndTheApplicationsOwnHeaders() throws IOException {
        stub();

        for (Answer answer : List.of(
                https(request("POST", "/api/v1/deploys", 4, "Content-Type", "multipart/form-data; boundary=x"), 4),
                https(request("GET", "/ack/abc"), 0))) {
            assertThat(answer.status()).isIn(200, 201);
            assertThat(answer.all("Strict-Transport-Security")).containsExactly("max-age=31536000");
            assertThat(answer.all("X-Content-Type-Options")).containsExactly("nosniff");
            assertThat(answer.all("Server")).isEmpty();
            assertThat(answer.all("Via")).isEmpty();
            assertThat(answer.all("Content-Security-Policy")).containsExactly(Stub.CSP);
            assertThat(answer.all("Cache-Control")).containsExactly("no-store");
        }
    }

    /**
     * Caddy writes {@code X-Forwarded-For}, {@code -Proto} and {@code -Host} itself, from the connection; the client's
     * own {@code X-Forwarded-Port}, {@code X-Forwarded-Prefix}, {@code Forwarded}, {@code X-Real-IP} and {@code Via}
     * never reach the application (amendment A18).
     */
    @Test
    void theClientsForwardingHeadersAreReplacedOrRemovedBeforeTheApplication() throws Exception {
        Stub stub = stub();

        Answer answer = https(request("GET", "/x",
                "X-Forwarded-For", SPOOFED,
                "X-Forwarded-Proto", "http",
                "X-Forwarded-Host", "evil.example",
                "X-Forwarded-Port", "8443",
                "X-Forwarded-Prefix", "/evil",
                "Forwarded", "for=" + SPOOFED + ";proto=http",
                "X-Real-IP", SPOOFED,
                "Via", "1.0 client-proxy"), 0);

        assertThat(answer.status()).isEqualTo(200);
        Seen seen = stub.next();
        String forwardedFor = seen.one("X-Forwarded-For");
        assertThat(forwardedFor).doesNotContain(SPOOFED).doesNotContain(",");
        assertThat(InetAddress.ofLiteral(forwardedFor)).isNotNull();
        assertThat(seen.one("X-Forwarded-Proto")).isEqualTo("https");
        assertThat(seen.one("X-Forwarded-Host")).isEqualTo(SITE);
        for (String removed : List.of("X-Forwarded-Port", "X-Forwarded-Prefix", "Forwarded", "X-Real-IP", "Via")) {
            assertThat(seen.all(removed)).as(removed).isEmpty();
        }
    }

    /**
     * Ruling 3 with ruling R1: 61 MiB for the upload alone, a {@code POST} to exactly {@code /api/v1/deploys}, just
     * above the application's own cap; 1 MiB for every other method and path, under that one and the web app's files
     * included (ruling R9). Each {@code handle} of the Caddyfile is tried.
     */
    @Test
    void aBodyOverItsRoutesLimitIsRefused413AndOneAtTheLimitPasses() throws Exception {
        Stub stub = stub();

        assertThat(https(request("POST", "/api/v1/deploys", UPLOAD_LIMIT + 1), 0).status()).isEqualTo(413);
        for (String other : List.of("PUT /api/v1/deploys", "PATCH /api/v1/deploys", "DELETE /api/v1/deploys",
                "POST /api/v1/deploys/x", "POST /api/v1/deploys/", "POST /assets/app.js", "PUT /assets/x",
                "POST /api/v1/keys", "POST /ack/abc")) {
            String[] request = other.split(" ");
            assertThat(https(request(request[0], request[1], OTHER_LIMIT + 1), 0).status()).as(other).isEqualTo(413);
        }
        assertThat(stub.seen()).as("the application saw none of them").isEmpty();

        assertThat(https(request("POST", "/api/v1/deploys", UPLOAD_LIMIT), UPLOAD_LIMIT).status()).isEqualTo(201);
        assertThat(stub.next().bodyLength()).isEqualTo(UPLOAD_LIMIT);
        for (String other : List.of("PUT /api/v1/deploys", "POST /api/v1/deploys/x", "POST /assets/app.js",
                "POST /api/v1/keys")) {
            String[] request = other.split(" ");
            assertThat(https(request(request[0], request[1], OTHER_LIMIT), OTHER_LIMIT).status()).as(other)
                    .isIn(200, 201);
            Seen seen = stub.next();
            assertThat(seen.method() + " " + seen.target()).isEqualTo(other);
            assertThat(seen.bodyLength()).isEqualTo(OTHER_LIMIT);
        }
    }

    /**
     * Health is checked from inside the server only (ruling 3, amendment A19), and no form of the path reaches the
     * application: the 28 the review tried, those with a path parameter ({@code ;}), which Tomcat would drop, a
     * backslash or a control character included (ruling R18).
     */
    @Test
    void theActuatorIsRefused404AtTheProxy() throws Exception {
        Stub stub = stub();

        for (String path : List.of("/actuator", "/actuator/", "/actuator/health", "/actuator/health/readiness",
                "/actuator/health/liveness", "/actuator/health/", "/actuator/env", "/%61ctuator/health",
                "//actuator/health", "/./actuator/health", "/ACTUATOR/health", "/Actuator/Health", "/actuator%2Fhealth",
                "/x/../actuator/health", "/%2e/actuator/health", "/ack/%2e%2e/actuator/health", "/actuator;x/health",
                "/actuator;/health", "/actuator;x", "/actuator;", "/actuator;jsessionid=x/health",
                "/x/..;/actuator/health", "/ack/..;/actuator/health", "/actuator%3bx/health", "/actuator%3B/health",
                "/actuator\\health", "/actuator%5chealth", "/actuator%09/health")) {
            assertThat(https(request("GET", path), 0).status()).as(path).isEqualTo(404);
        }
        assertThat(stub.seen()).isEmpty();
        assertThat(https(request("GET", "/actuatorx"), 0).status()).isEqualTo(200);
        assertThat(stub.next().target()).isEqualTo("/actuatorx");
    }

    /**
     * The Caddyfile is exactly as Caddy's own formatter writes it, and its braces balance: Caddy closes a block left
     * open at the end of the file, so a lost last brace would change nothing else a test sees (ruling R9's sweep, which
     * deleted each line in turn).
     */
    @Test
    void theCaddyfileIsAsCaddyFormatsItAndItsBracesBalance() throws Exception {
        String file = Files.readString(CADDYFILE, StandardCharsets.UTF_8);
        Container.ExecResult formatted = caddy.execInContainer("caddy", "fmt", "/etc/caddy/Caddyfile");

        assertThat(formatted.getExitCode()).as(formatted.getStderr()).isZero();
        assertThat(formatted.getStdout()).isEqualTo(file);
        String code = String.join("\n", file.lines().filter(line -> !line.strip().startsWith("#")).toList());
        assertThat(code.chars().filter(c -> c == '{').count()).isEqualTo(code.chars().filter(c -> c == '}').count());
    }

    /** Only the web app's files are compressed: an answer that can carry a secret, such as a new key, never is. */
    @Test
    void onlyTheWebAppsFilesAreCompressed() throws IOException {
        stub();

        Answer asset = https(request("GET", "/assets/app.js", "Accept-Encoding", "gzip"), 0);
        Answer key = https(request("POST", "/api/v1/keys", 0, "Accept-Encoding", "gzip"), 0);

        assertThat(asset.status()).isEqualTo(200);
        assertThat(asset.all("Content-Encoding")).containsExactly("gzip");
        assertThat(key.status()).isEqualTo(200);
        assertThat(key.all("Content-Encoding")).isEmpty();
        assertThat(key.body()).hasSize(Stub.LARGE_BODY);
    }

    /**
     * Amendment A22. An upload sent while the application is not up yet keeps Caddy dialing, and reaches the
     * application once it listens; any other request to the closed port gets 502 at once, because only the deploys
     * route has {@code lb_try_duration} (30 s, from the configuration Caddy runs). The other request goes out after
     * the upload was written, so its 502 shows the port was still closed while the upload waited.
     */
    @Test
    void anUploadWaitsForAnApplicationThatIsNotListeningYetWhileOtherRequestsGet502AtOnce() throws Exception {
        CompletableFuture<Answer> upload;
        try (ExecutorService client = Executors.newVirtualThreadPerTaskExecutor()) {
            SSLSocket socket = tlsSocket();
            write(socket, request("POST", "/api/v1/deploys", 4), 4);
            upload = CompletableFuture.supplyAsync(() -> read(socket), client);

            assertThat(https(request("GET", "/x"), 0).status()).isEqualTo(502);
            assertThat(upload).isNotDone();
            Stub stub = stub();

            assertThat(upload.get(30, TimeUnit.SECONDS).status()).isEqualTo(201);
            assertThat(stub.next().target()).isEqualTo("/api/v1/deploys");
        }
        JsonNode config = adapted();
        List<Long> tries = reverseProxies(config).stream()
                .map(proxy -> proxy.path("load_balancing").path("try_duration").asLong(0)).toList();
        assertThat(tries).containsExactlyInAnyOrder(Duration.ofSeconds(30).toNanos(), 0L, 0L);
    }

    /** Ruling R1: the 30 seconds of dialing are the upload's alone; a {@code POST} under its path is not retried. */
    @Test
    void aPostUnderTheUploadsPathGets502AtOnce() throws Exception {
        long started = System.nanoTime();

        assertThat(https(request("POST", "/api/v1/deploys/x", 4), 4).status()).isEqualTo(502);
        assertThat(https(request("PUT", "/api/v1/deploys", 4), 4).status()).isEqualTo(502);
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(10));
    }

    /**
     * The configuration a production start would run (no {@code CADDY_TLS}, the test-only variables unset): Let's
     * Encrypt only, with the contact address (amendment A20); no admin endpoint; HTTP/1.1 and HTTP/2 only, so no UDP
     * port; the timeouts of ruling 3; the application at {@code app:8080}, with at most 256 connections from each route,
     * all of them kept between requests (ruling R28); and the log filter of amendment A16, whose IPv6 mask no test from
     * this machine can reach.
     */
    @Test
    void theProductionConfigurationHasLetsEncryptOnlyNoAdminEndpointAndNoHttp3() throws Exception {
        JsonNode config = adapted();

        assertThat(config.path("admin").path("disabled").asBoolean()).isTrue();
        JsonNode policies = config.path("apps").path("tls").path("automation").path("policies");
        assertThat(policies.size()).isOne();
        assertThat(policies.get(0).path("issuers").size()).isOne();
        assertThat(policies.get(0).path("issuers").get(0).path("module").asString()).isEqualTo("acme");
        assertThat(policies.get(0).path("issuers").get(0).path("email").asString()).isEqualTo(CONTACT);

        JsonNode servers = config.path("apps").path("http").path("servers");
        assertThat(servers.size()).isOne();
        JsonNode server = servers.values().iterator().next();
        assertThat(server.path("listen").toString()).isEqualTo("[\":443\"]");
        assertThat(server.path("protocols").toString()).isEqualTo("[\"h1\",\"h2\"]");
        assertThat(server.path("read_header_timeout").asLong()).isEqualTo(Duration.ofSeconds(10).toNanos());
        assertThat(server.path("read_timeout").asLong()).isEqualTo(Duration.ofMinutes(10).toNanos());
        assertThat(server.path("write_timeout").asLong()).isEqualTo(Duration.ofMinutes(10).toNanos());
        assertThat(server.path("idle_timeout").asLong()).isEqualTo(Duration.ofMinutes(2).toNanos());

        assertThat(matchersOf(config, proxy -> proxy.path("load_balancing").path("try_duration").asLong(0) > 0))
                .as("the upload's route, with its 5 minutes and 30 s of dialing (ruling R1)")
                .isEqualTo("[{\"method\":[\"POST\"],\"path\":[\"/api/v1/deploys\"]}]");

        List<JsonNode> proxies = reverseProxies(config);
        assertThat(proxies).hasSize(3).allSatisfy(proxy -> {
            assertThat(proxy.path("upstreams").toString()).isEqualTo("[{\"dial\":\"app:8080\"}]");
            assertThat(proxy.path("flush_interval").asLong()).isEqualTo(-1);
            assertThat(proxy.path("transport").path("dial_timeout").asLong())
                    .isEqualTo(Duration.ofSeconds(5).toNanos());
            assertThat(proxy.path("transport").path("max_conns_per_host").asInt()).isEqualTo(256);
            assertThat(proxy.path("transport").path("keep_alive").path("max_idle_conns_per_host").asInt())
                    .isEqualTo(256);
        });
        assertThat(proxies.stream().map(proxy -> proxy.path("transport").path("response_header_timeout").asLong()))
                .containsExactlyInAnyOrder(Duration.ofMinutes(5).toNanos(), Duration.ofMinutes(2).toNanos(),
                        Duration.ofMinutes(2).toNanos());

        JsonNode log = config.path("logging").path("logs").path("default");
        assertThat(log.path("writer").path("output").asString()).isEqualTo("stderr");
        assertThat(log.path("encoder").path("format").asString()).isEqualTo("filter");
        assertThat(log.path("encoder").path("wrap").path("format").asString()).isEqualTo("json");
        JsonNode fields = log.path("encoder").path("fields");
        for (String deleted : List.of("request>uri", "request>headers", "request>host", "request>method")) {
            assertThat(fields.path(deleted).path("filter").asString()).as(deleted).isEqualTo("delete");
        }
        for (String address : List.of("request>remote_ip", "request>client_ip")) {
            assertThat(fields.path(address).path("filter").asString()).isEqualTo("ip_mask");
            assertThat(fields.path(address).path("ipv4_cidr").asInt()).isEqualTo(24);
            assertThat(fields.path(address).path("ipv6_cidr").asInt()).isEqualTo(48);
        }
    }

    /**
     * Ruling 3, amendment A16 and ruling R17: the request's address (path and query), its headers, host and method, and
     * the client's full address appear nowhere in Caddy's output, also in the lines Caddy writes when the application's
     * port is closed, when the application accepts and never answers, when the client gives up in the middle of a
     * streamed answer, and when a client offers another name or speaks plain HTTP on the TLS port. The lines keep the
     * client's network only.
     */
    @Test
    void noRequestAddressHeaderOrFullClientAddressAppearsInTheProxysOutput() throws Exception {
        Stub stub = stub();
        assertThat(https(secret("GET", "/ack/Zq9token1?code=Zq9code1"), 0).status()).isEqualTo(200);
        String client = stub.next().one("X-Forwarded-For");

        // The client gives up in the middle of a streamed answer.
        try (SSLSocket socket = tlsSocket()) {
            write(socket, secret("GET", "/stream/ack/Zq9token2?code=Zq9code2"), 0);
            readUntil(socket.getInputStream(), Stub.FIRST_CHUNK);
        }
        stub.clientGone.countDown();
        OUTPUT.waitUntil(frame -> frame.getUtf8String().contains("aborting with incomplete response"), 30,
                TimeUnit.SECONDS);
        stub.close();

        // The application's port is closed.
        assertThat(https(secret("GET", "/ack/Zq9token3?code=Zq9code3"), 0).status()).isEqualTo(502);
        assertThat(https(secret("GET", "/login/oauth2/code/oidc?code=Zq9code4&state=Zq9state4"), 0).status())
                .isEqualTo(502);
        // A method and a port of the client's own choosing (ruling R17): the host matches the site without its port.
        assertThat(https(request("Zq9METHOD", "/x").replace("Host: " + SITE, "Host: " + SITE + ":Zq9port"), 0)
                .status()).isEqualTo(502);

        // The application accepts and never answers: 504 after the 2-second header timeout, an upload included.
        hangingUpstream();
        assertThat(https(secret("GET", "/login/oauth2/code/oidc?code=Zq9code5&state=Zq9state5"), 0).status())
                .isEqualTo(504);
        assertThat(https(secret("POST", "/api/v1/deploys?Zq9token6", 4), 4).status()).isEqualTo(504);

        // Other names and plain HTTP on the TLS port.
        try (SSLSocket socket = tlsSocket("other.example")) {
            write(socket, request("GET", "/"), 0);
        } catch (IOException expected) {
            // Caddy has no certificate for that name.
        }
        try (Socket socket = new Socket(caddy.getHost(), caddy.getMappedPort(443))) {
            socket.setSoTimeout(30_000);
            write(socket, secret("GET", "/ack/Zq9token7?code=Zq9code7"), 0);
            socket.getInputStream().readAllBytes();
        }

        OUTPUT.waitUntil(frame -> frame.getUtf8String().contains("timeout awaiting response headers"), 30,
                TimeUnit.SECONDS);
        String output = caddy.getLogs();
        assertThat(output).contains("connection refused").contains("aborting with incomplete response");
        assertThat(output).doesNotContain(MARK).doesNotContain("\"host\"").doesNotContain("\"method\"");
        assertThat(output).doesNotContain("\"uri\"").doesNotContain("\"headers\"");

        Matcher addresses = IP_FIELD.matcher(output);
        List<String> logged = new ArrayList<>();
        while (addresses.find()) {
            logged.add(addresses.group(2));
        }
        assertThat(logged).as("the client's network in the error lines").isNotEmpty()
                .allSatisfy(address -> assertThat(InetAddress.ofLiteral(address)).isEqualTo(masked(client)));
        // The application's own address and port appear in a failed dial's line; on Linux that address is the
        // Docker host's, which is also the client's, so the check reads around it.
        String withoutTheUpstream = output.replaceAll("[0-9a-fA-F.:\\[\\]]+:" + UPSTREAM_PORT, "<upstream>");
        assertThat(withoutTheUpstream).doesNotContainPattern("(?<![0-9a-fA-F.:])" + Pattern.quote(client)
                + "(?![0-9a-fA-F])");
    }

    // ---- the Kubernetes mode (plan K1, ruling R5) --------------------------------------------------------------

    /**
     * Compose's proxy does not change (plan K1's Global Constraints): with the two hooks' variables unset, or set
     * empty, Caddy adapts the Caddyfile to exactly the JSON, byte for byte, that it makes of the same file without the
     * hooks' two lines.
     */
    @Test
    void theKubernetesHooksUnsetOrEmptyChangeNothingInTheConfiguration() throws Exception {
        String file = Files.readString(CADDYFILE, StandardCharsets.UTF_8);
        for (String hook : HOOKS) {
            assertThat(file.lines().filter(line -> line.strip().equals(hook))).as(hook).hasSize(1);
        }
        String withoutHooks = file.lines().filter(line -> !HOOKS.contains(line.strip()))
                .collect(Collectors.joining("\n", "", "\n"));
        caddy.copyFileToContainer(Transferable.of(withoutHooks), "/tmp/without-hooks.Caddyfile");

        String site = "SITE_ADDRESS=app.example.com";
        String contact = "ACME_EMAIL=" + CONTACT;
        String expected = adapt("/tmp/without-hooks.Caddyfile", site, contact);
        assertThat(adapt("/etc/caddy/Caddyfile", site, contact)).isEqualTo(expected);
        assertThat(adapt("/etc/caddy/Caddyfile", site, contact, "CADDY_SERVER_OPTIONS=", "CADDY_UPSTREAM_OPTIONS="))
                .isEqualTo(expected);
    }

    /**
     * The configuration Caddy makes with the app pod's environment is compose's with exactly these changes, so every
     * reviewed rule holds in it (plan K1's Global Constraints, item 4): one server, on port 8081 for any host, that
     * takes the client's address from X-Forwarded-For only when the connection comes from the pod range, and then the
     * last address in it that is not in the range; the application at 127.0.0.1:8080, sent that address alone as
     * X-Forwarded-For; and the unused contact.
     */
    @Test
    void theKubernetesModeIsComposesConfigurationWithItsOwnListenerUpstreamAndClientAddress() throws Exception {
        ObjectNode expected = (ObjectNode) adapted();
        ObjectNode server = (ObjectNode) expected.path("apps").path("http").path("servers").path("srv0");
        assertThat(server.path("routes").size()).isOne();
        JsonNode site = server.path("routes").get(0);
        assertThat(site.path("match").toString()).isEqualTo("[{\"host\":[\"app.example.com\"]}]");
        // Compose's one site is a route for its host around the rules; the pod's, for any host, is the rules alone.
        server.set("routes", site.path("handle").get(0).path("routes"));
        server.set("listen", JSON.readTree("[\":" + POD_PORT + "\"]"));
        server.set("trusted_proxies", JSON.readTree("{\"source\":\"static\",\"ranges\":[\"" + POD_RANGE + "\"]}"));
        server.put("trusted_proxies_strict", 1);
        server.set("client_ip_headers", JSON.readTree("[\"X-Forwarded-For\"]"));
        for (JsonNode proxy : reverseProxies(server)) {
            ((ObjectNode) proxy).set("upstreams", JSON.readTree("[{\"dial\":\"127.0.0.1:8080\"}]"));
            ((ObjectNode) proxy.path("headers").path("request"))
                    .set("set", JSON.readTree("{\"X-Forwarded-For\":[\"{http.vars.client_ip}\"]}"));
        }
        ((ObjectNode) expected.path("apps").path("tls").path("automation").path("policies").get(0).path("issuers")
                .get(0)).put("email", "unused@example.invalid");

        assertThat(JSON.readTree(adapt("/etc/caddy/Caddyfile", settings(POD_ENVIRONMENT)))).isEqualTo(expected);
    }

    /**
     * Ruling R5's contact address. Caddy refuses {@code email} with an empty {@code ACME_EMAIL}, so the app pod sets an
     * address that can never be delivered to; and it is never used: a site address that starts with {@code http://}
     * has no name to get a certificate for, so neither Kubernetes-mode proxy asks a certificate authority for one.
     */
    @Test
    void theKubernetesModeNeedsAContactAddressAndNeverUsesIt() throws Exception {
        Map<String, String> withoutContact = new TreeMap<>(POD_ENVIRONMENT);
        withoutContact.put("ACME_EMAIL", "");
        Container.ExecResult refused = tryAdapt("/etc/caddy/Caddyfile", settings(withoutContact));
        assertThat(refused.getExitCode()).isOne();
        assertThat(refused.getStderr()).contains("parsing caddyfile tokens for 'email': wrong argument count");

        for (GenericContainer<?> proxy : List.of(trusting, untrusting)) {
            assertThat(proxy.getLogs()).contains("\"server running\"").doesNotContain("obtain")
                    .doesNotContainIgnoringCase("acme");
        }
    }

    /**
     * From a trusted peer, as Traefik is to the app pod's proxy, the application receives the client's address alone as
     * X-Forwarded-For, and the peer's own X-Forwarded-Proto and X-Forwarded-Host, which its remote-IP valve reads. Of a
     * list, Caddy takes the last address that is not a trusted proxy's, the one the peer wrote, never one a client put
     * before it ({@code trusted_proxies_strict}).
     */
    @Test
    void aTrustedPeersClientAddressReachesTheApplicationAsItsOnlyForwardedAddress() throws Exception {
        Stub stub = stub();

        assertThat(http(trusting, request("GET", "/x", "X-Forwarded-For", CLIENT, "X-Forwarded-Proto", "https",
                "X-Forwarded-Host", "app.example.com"), 0).status()).isEqualTo(200);
        Seen seen = stub.next();
        assertThat(seen.all("X-Forwarded-For")).containsExactly(CLIENT);
        assertThat(seen.all("X-Forwarded-Proto")).containsExactly("https");
        assertThat(seen.all("X-Forwarded-Host")).containsExactly("app.example.com");

        assertThat(http(trusting, request("GET", "/x", "X-Forwarded-For", SPOOFED + ", " + CLIENT,
                "X-Forwarded-Proto", "https"), 0).status()).isEqualTo(200);
        assertThat(stub.next().all("X-Forwarded-For")).containsExactly(CLIENT);
    }

    /**
     * From a peer outside the trusted range, the same headers are not believed: the application receives the peer's
     * own address, the connection's scheme and the request's host. This proxy has the pod's own range.
     */
    @Test
    void anUntrustedPeersForwardingHeadersAreNotBelieved() throws Exception {
        Stub stub = stub();

        assertThat(http(untrusting, request("GET", "/x", "X-Forwarded-For", CLIENT, "X-Forwarded-Proto", "https",
                "X-Forwarded-Host", "app.example.com"), 0).status()).isEqualTo(200);
        Seen seen = stub.next();
        assertThat(seen.all("X-Forwarded-For")).containsExactly(peer);
        assertThat(seen.all("X-Forwarded-Proto")).containsExactly("http");
        assertThat(seen.all("X-Forwarded-Host")).containsExactly(SITE);
    }

    /**
     * The reviewed rules hold in the Kubernetes mode, from a trusted peer and from one that is not: {@code /actuator}
     * and paths with a {@code ;} or a control character answer 404 at the proxy, a body over its route's limit 413
     * before the application sees anything, and a proxied answer has Caddy's HSTS and nosniff headers and neither
     * {@code Server} nor {@code Via}.
     */
    @Test
    void theReviewedRulesHoldInTheKubernetesMode() throws Exception {
        Stub stub = stub();

        for (GenericContainer<?> proxy : List.of(trusting, untrusting)) {
            for (String path : List.of("/actuator", "/actuator/health/readiness", "/%61ctuator/health",
                    "/actuator;x/health", "/x/..;/actuator/health", "/ack/abc;x", "/actuator%09/health")) {
                assertThat(http(proxy, request("GET", path), 0).status()).as(path).isEqualTo(404);
            }
            assertThat(http(proxy, request("POST", "/api/v1/deploys", UPLOAD_LIMIT + 1), 0).status()).isEqualTo(413);
            assertThat(http(proxy, request("POST", "/api/v1/keys", OTHER_LIMIT + 1), 0).status()).isEqualTo(413);
        }
        assertThat(stub.seen()).as("the application saw none of them").isEmpty();

        for (GenericContainer<?> proxy : List.of(trusting, untrusting)) {
            Answer answer = http(proxy, request("POST", "/api/v1/keys", OTHER_LIMIT), OTHER_LIMIT);
            assertThat(answer.status()).isEqualTo(200);
            assertThat(stub.next().bodyLength()).isEqualTo(OTHER_LIMIT);
            assertThat(answer.all("Strict-Transport-Security")).containsExactly("max-age=31536000");
            assertThat(answer.all("X-Content-Type-Options")).containsExactly("nosniff");
            assertThat(answer.all("Server")).isEmpty();
            assertThat(answer.all("Via")).isEmpty();
        }
    }

    // ---- the upstreams -----------------------------------------------------------------------------------------

    private Stub stub() throws IOException {
        Stub stub = new Stub();
        upstreams.add(stub);
        return stub;
    }

    /** A socket on the upstream's port that accepts every connection and never answers. */
    private void hangingUpstream() throws IOException {
        ServerSocket server = new ServerSocket();
        server.setReuseAddress(true);
        server.bind(new InetSocketAddress(UPSTREAM_PORT));
        List<Socket> held = new CopyOnWriteArrayList<>();
        Thread.ofVirtual().start(() -> {
            try {
                while (!server.isClosed()) {
                    held.add(server.accept());
                }
            } catch (IOException closed) {
                // the test is over
            }
        });
        upstreams.add(() -> {
            server.close();
            for (Socket socket : held) {
                socket.close();
            }
        });
    }

    /** What the stub received. */
    record Seen(String method, String target, Map<String, List<String>> headers, long bodyLength) {

        List<String> all(String name) {
            return headers.getOrDefault(name, List.of());
        }

        String one(String name) {
            assertThat(all(name)).as(name).hasSize(1);
            return all(name).getFirst();
        }
    }

    /**
     * The application, as far as the proxy can tell: it listens on every address of this machine, reads every body,
     * and answers with headers of its own that the proxy must replace ({@code Strict-Transport-Security}), remove
     * ({@code Server}, {@code Via}) or keep. It sends no {@code X-Content-Type-Options}: the one an answer has is the
     * proxy's (ruling R9). {@code /stream/...} sends one
     * chunk, then waits until {@link #clientGone} before sending the rest.
     */
    static final class Stub implements AutoCloseable {

        static final String CSP = "default-src 'none'";
        static final String FIRST_CHUNK = "first\n";
        static final int LARGE_BODY = 4096;

        final CountDownLatch clientGone = new CountDownLatch(1);
        private final BlockingQueue<Seen> seen = new LinkedBlockingQueue<>();
        private final ExecutorService threads = Executors.newVirtualThreadPerTaskExecutor();
        private final HttpServer server;

        Stub() throws IOException {
            server = HttpServer.create(new InetSocketAddress(UPSTREAM_PORT), 0);
            server.setExecutor(threads);
            server.createContext("/", this::answer);
            server.start();
        }

        Seen next() throws InterruptedException {
            Seen next = seen.poll(30, TimeUnit.SECONDS);
            assertThat(next).as("a request that reached the application").isNotNull();
            return next;
        }

        List<Seen> seen() {
            return List.copyOf(seen);
        }

        private void answer(HttpExchange exchange) throws IOException {
            try (exchange; InputStream body = exchange.getRequestBody()) {
                long length = body.transferTo(OutputStream.nullOutputStream());
                Map<String, List<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
                exchange.getRequestHeaders().forEach((name, values) -> headers.put(name, List.copyOf(values)));
                String target = exchange.getRequestURI().getRawPath();
                seen.add(new Seen(exchange.getRequestMethod(), target, headers, length));

                var reply = exchange.getResponseHeaders();
                reply.add("Server", "stub");
                reply.add("Via", "1.1 stub");
                reply.add("Strict-Transport-Security", "max-age=1; includeSubDomains");
                reply.add("Content-Security-Policy", CSP);
                reply.add("Cache-Control", "no-store");
                // No connection kept for the next test's stub on the same port.
                reply.add("Connection", "close");
                if (target.startsWith("/stream/")) {
                    stream(exchange);
                    return;
                }
                byte[] answer = target.startsWith("/assets/") || target.equals("/api/v1/keys")
                        ? "a".repeat(LARGE_BODY).getBytes(StandardCharsets.US_ASCII)
                        : "{}".getBytes(StandardCharsets.US_ASCII);
                reply.add("Content-Type", target.startsWith("/assets/") ? "text/javascript" : "application/json");
                exchange.sendResponseHeaders(target.startsWith("/api/v1/deploys") ? 201 : 200, answer.length);
                exchange.getResponseBody().write(answer);
            }
        }

        private void stream(HttpExchange exchange) throws IOException {
            exchange.getResponseHeaders().add("Content-Type", "text/plain");
            exchange.sendResponseHeaders(200, 0);
            OutputStream out = exchange.getResponseBody();
            out.write(FIRST_CHUNK.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            try {
                clientGone.await(30, TimeUnit.SECONDS);
                for (int i = 0; i < 100; i++) {
                    out.write("more\n".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (IOException proxyGone) {
                // the proxy closed the connection after the client left
            }
        }

        @Override
        public void close() {
            if (clientGone.getCount() == 0 && threads.isShutdown()) {
                return;
            }
            clientGone.countDown();
            server.stop(0);
            threads.shutdownNow();
        }
    }

    // ---- the client --------------------------------------------------------------------------------------------

    /** A request head to the test site; {@code length} below 0 sends no {@code Content-Length}. */
    private static String request(String method, String target, long length, String... headers) {
        StringBuilder head = new StringBuilder(method).append(' ').append(target).append(" HTTP/1.1\r\n")
                .append("Host: ").append(SITE).append("\r\nConnection: close\r\n");
        for (int i = 0; i < headers.length; i += 2) {
            head.append(headers[i]).append(": ").append(headers[i + 1]).append("\r\n");
        }
        if (length >= 0) {
            head.append("Content-Length: ").append(length).append("\r\n");
        }
        return head.append("\r\n").toString();
    }

    private static String request(String method, String target, String... headers) {
        return request(method, target, -1, headers);
    }

    /** A request whose headers all hold values that must never be logged. */
    private static String secret(String method, String target, long length) {
        return request(method, target, length,
                "Authorization", "Bearer wxk_" + MARK + "key",
                "Cookie", "__Host-witnyx=" + MARK + "session",
                "Referer", "https://" + SITE + "/" + MARK + "referer",
                "User-Agent", MARK + "agent",
                "X-Probe", MARK + "header");
    }

    private static String secret(String method, String target, int length) {
        return secret(method, target, (long) length);
    }

    private static String secret(String method, String target) {
        return secret(method, target, -1L);
    }

    /** One exchange on a new TLS connection: the head, {@code zeros} bytes of body, then the whole answer. */
    private static Answer https(String head, long zeros) throws IOException {
        try (SSLSocket socket = tlsSocket()) {
            return exchange(socket, head, zeros);
        }
    }

    /** One exchange on a new plain connection to a Kubernetes-mode proxy, as Traefik makes them. */
    private static Answer http(GenericContainer<?> proxy, String head, long zeros) throws IOException {
        try (Socket socket = new Socket(proxy.getHost(), proxy.getMappedPort(POD_PORT))) {
            socket.setSoTimeout(30_000);
            return exchange(socket, head, zeros);
        }
    }

    private static Answer exchange(Socket socket, String head, long zeros) throws IOException {
        write(socket, head, zeros);
        return Answer.parse(socket.getInputStream().readAllBytes());
    }

    private static Answer read(Socket socket) {
        try (socket) {
            return Answer.parse(socket.getInputStream().readAllBytes());
        } catch (IOException e) {
            throw new IllegalStateException("the answer could not be read", e);
        }
    }

    private static void write(Socket socket, String head, long zeros) throws IOException {
        OutputStream out = socket.getOutputStream();
        out.write(head.getBytes(StandardCharsets.ISO_8859_1));
        byte[] block = new byte[64 * 1024];
        for (long left = zeros; left > 0; left -= block.length) {
            out.write(block, 0, (int) Math.min(block.length, left));
        }
        out.flush();
    }

    private static void readUntil(InputStream in, String text) throws IOException {
        ByteArrayOutputStream read = new ByteArrayOutputStream();
        byte[] buffer = new byte[1024];
        while (!read.toString(StandardCharsets.ISO_8859_1).contains(text)) {
            int n = in.read(buffer);
            assertThat(n).as("the stream ended before " + text.strip()).isPositive();
            read.write(buffer, 0, n);
        }
    }

    private static SSLSocket tlsSocket() throws IOException {
        return tlsSocket(SITE);
    }

    /** A TLS connection to Caddy that sends {@code name} as SNI and checks the certificate against it. */
    private static SSLSocket tlsSocket(String name) throws IOException {
        Socket raw = new Socket(caddy.getHost(), caddy.getMappedPort(443));
        raw.setSoTimeout(30_000);
        SSLSocket socket = (SSLSocket) tls.getSocketFactory().createSocket(raw, name, raw.getPort(), true);
        SSLParameters parameters = socket.getSSLParameters();
        parameters.setServerNames(List.of(new SNIHostName(name)));
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        parameters.setApplicationProtocols(new String[] {"http/1.1"});
        socket.setSSLParameters(parameters);
        socket.startHandshake();
        return socket;
    }

    /** An HTTP/1.1 answer read to the end of the connection; a chunked body is joined. */
    record Answer(int status, Map<String, List<String>> headers, byte[] body) {

        static Answer parse(byte[] raw) {
            String text = new String(raw, StandardCharsets.ISO_8859_1);
            int end = text.indexOf("\r\n\r\n");
            assertThat(end).as("an answer's head in: " + text.substring(0, Math.min(text.length(), 200))).isPositive();
            String[] lines = text.substring(0, end).split("\r\n");
            int status = Integer.parseInt(lines[0].split(" ")[1]);
            Map<String, List<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
            for (String line : Arrays.asList(lines).subList(1, lines.length)) {
                int colon = line.indexOf(':');
                headers.computeIfAbsent(line.substring(0, colon).strip(), name -> new ArrayList<>())
                        .add(line.substring(colon + 1).strip());
            }
            byte[] body = Arrays.copyOfRange(raw, end + 4, raw.length);
            if (headers.getOrDefault("Transfer-Encoding", List.of()).contains("chunked")) {
                body = unchunked(body);
            }
            return new Answer(status, headers, body);
        }

        List<String> all(String name) {
            return headers.getOrDefault(name, List.of());
        }

        String one(String name) {
            assertThat(all(name)).as(name).hasSize(1);
            return all(name).getFirst();
        }

        private static byte[] unchunked(byte[] chunked) {
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            int at = 0;
            while (true) {
                int lineEnd = new String(chunked, StandardCharsets.ISO_8859_1).indexOf("\r\n", at);
                int size = Integer.parseInt(new String(chunked, at, lineEnd - at, StandardCharsets.ISO_8859_1)
                        .split(";")[0].strip(), 16);
                if (size == 0) {
                    return body.toByteArray();
                }
                body.write(chunked, lineEnd + 2, size);
                at = lineEnd + 2 + size + 2;
            }
        }
    }

    // ---- set-up ------------------------------------------------------------------------------------------------

    /** The proxy's image exactly as compose.yaml pins it, its tag dropped: Testcontainers takes a digest alone. */
    @SuppressWarnings("unchecked")
    private static String composeImage() throws IOException {
        Map<String, Object> compose =
                new Yaml().load(Files.readString(Path.of("compose.yaml"), StandardCharsets.UTF_8));
        Map<String, Map<String, Object>> services = (Map<String, Map<String, Object>>) compose.get("services");
        String image = (String) services.get("proxy").get("image");
        assertThat(image).matches("caddy:[0-9.]+@sha256:[0-9a-f]{64}");
        return image.replaceFirst(":[0-9.]+@", "@");
    }

    /**
     * A proxy in the Kubernetes mode: the app pod's environment, except that its upstream is the stub and it believes
     * forwarded headers from {@code trusted}.
     */
    private static GenericContainer<?> kubernetesProxy(String trusted) throws IOException {
        Map<String, String> environment = new TreeMap<>(POD_ENVIRONMENT);
        environment.put("UPSTREAM", "host.docker.internal:" + UPSTREAM_PORT);
        environment.put("CADDY_SERVER_OPTIONS", serverOptions(trusted));
        GenericContainer<?> proxy = new GenericContainer<>(DockerImageName.parse(composeImage()))
                .withExtraHost("host.docker.internal", "host-gateway")
                .withCopyFileToContainer(MountableFile.forHostPath(CADDYFILE), "/etc/caddy/Caddyfile")
                .withEnv(environment)
                .withExposedPorts(POD_PORT)
                .waitingFor(Wait.forLogMessage(".*\"server running\".*", 1).withStartupTimeout(Duration.ofMinutes(1)));
        proxy.start();
        return proxy;
    }

    /** The Kubernetes mode's server options, one per line: forwarded headers are believed from {@code trusted} only. */
    static String serverOptions(String trusted) {
        return String.join("\n", "trusted_proxies static " + trusted, "trusted_proxies_strict",
                "client_ip_headers X-Forwarded-For");
    }

    /** The configuration Caddy makes of the Caddyfile for a public host, with every other variable it reads unset. */
    private static JsonNode adapted() throws IOException, InterruptedException {
        return JSON.readTree(adapt("/etc/caddy/Caddyfile", "SITE_ADDRESS=app.example.com", "ACME_EMAIL=" + CONTACT));
    }

    /** What {@code caddy adapt} writes for {@code file} with {@code settings} and every other variable unset. */
    private static String adapt(String file, String... settings) throws IOException, InterruptedException {
        Container.ExecResult result = tryAdapt(file, settings);
        assertThat(result.getExitCode()).as(result.getStderr()).isZero();
        return result.getStdout();
    }

    /**
     * {@code caddy adapt} of {@code file} in the compose-mode container, with {@code settings} set and every other
     * variable the Caddyfile reads unset.
     */
    private static Container.ExecResult tryAdapt(String file, String... settings)
            throws IOException, InterruptedException {
        List<String> command = new ArrayList<>(List.of("env"));
        Pattern.compile("\\{\\$([A-Z_]+)").matcher(Files.readString(CADDYFILE, StandardCharsets.UTF_8)).results()
                .map(variable -> variable.group(1)).distinct().forEach(name -> command.addAll(List.of("-u", name)));
        command.addAll(List.of(settings));
        command.addAll(List.of("caddy", "adapt", "--config", file));
        return caddy.execInContainer(command.toArray(String[]::new));
    }

    private static String[] settings(Map<String, String> environment) {
        return environment.entrySet().stream().map(setting -> setting.getKey() + "=" + setting.getValue())
                .toArray(String[]::new);
    }

    /**
     * The matchers of the innermost route whose handlers include a {@code reverse_proxy} that {@code proxy} accepts,
     * as JSON.
     */
    private static String matchersOf(JsonNode node, java.util.function.Predicate<JsonNode> proxy) {
        String found = null;
        if (node.has("match") && node.has("handle")
                && reverseProxies(node.path("handle")).stream().anyMatch(proxy)) {
            found = node.path("match").toString();
        }
        for (JsonNode child : node.isObject() || node.isArray() ? node.values() : List.<JsonNode>of()) {
            String inner = matchersOf(child, proxy);
            if (inner != null) {
                found = inner;
            }
        }
        return found;
    }

    /** Every {@code reverse_proxy} handler in the configuration, in any route. */
    private static List<JsonNode> reverseProxies(JsonNode node) {
        List<JsonNode> found = new ArrayList<>();
        if ("reverse_proxy".equals(node.path("handler").asString(""))) {
            found.add(node);
        }
        for (JsonNode child : node.isObject() ? node.values() : node.isArray() ? node.values() : List.<JsonNode>of()) {
            found.addAll(reverseProxies(child));
        }
        return found;
    }

    /** The client's address as Caddy's log filter writes it: IPv4 to its /24, IPv6 to its /48. */
    private static InetAddress masked(String address) throws IOException {
        byte[] bytes = InetAddress.ofLiteral(address).getAddress();
        int keep = bytes.length == 4 ? 3 : 6;
        Arrays.fill(bytes, keep, bytes.length, (byte) 0);
        return InetAddress.getByAddress(bytes);
    }

    private static SSLContext trusting(Certificate root) throws Exception {
        KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
        store.load(null, null);
        store.setCertificateEntry("caddy-local-root", root);
        TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(store);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, trust.getTrustManagers(), null);
        return context;
    }

    private static int freePort() {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        } catch (IOException e) {
            throw new IllegalStateException("no free port", e);
        }
    }
}
