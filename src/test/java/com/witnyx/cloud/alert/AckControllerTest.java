package com.witnyx.cloud.alert;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.ParsedSbom;
import com.witnyx.cloud.ingest.StrictJson;
import com.witnyx.cloud.ingest.UploadMetadata;
import com.witnyx.cloud.radar.Finding;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.entry;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;

/**
 * The acknowledge page over HTTP (rulings 12 and 14), on the test server's port. The test profile keeps alerts
 * off, so {@link EnabledAckTokens} supplies tokens signed with a key of this run. Every answer must carry the page
 * headers, and no answer, header or log line may hold the token or either of its halves.
 */
@ExtendWith(OutputCaptureExtension.class)
@Import(EnabledAckTokens.class)
class AckControllerTest extends DatabaseTest {

    private static final String ENVIRONMENT = "ack-page";
    private static final Instant NOW = Instant.parse("2026-11-16T10:20:30.456Z");
    private static final List<String> IDS = List.of("CVE-2097-000000000000702", "GHSA-ackc-ackc-ackc");
    private static final MediaType HTML = MediaType.parseMediaType("text/html; charset=UTF-8");

    @LocalServerPort
    int port;

    @Autowired
    AckTokens tokens;

    @MockitoSpyBean
    Acknowledgements acknowledgements;

    @Autowired
    FindingStore findings;

    @Autowired
    TenantDirectory directory;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    ApiKeys keys;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    EvidenceLog evidence;

    @Autowired
    TenantScope scope;

    @Autowired
    MutableClock clock;

    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    @BeforeEach
    void setClock() {
        clock.set(NOW);
    }

    @AfterEach
    void closeClient() {
        http.close();
    }

    /** A tenant with one service, one recorded deploy, one finding opened from it and one person. */
    private final class Tenant {
        final TenantInfo info = directory.createTenant("Ack page " + UUID.randomUUID());
        final UUID id = info.id();
        final UUID service = directory.createService(id, "shop-api").id();
        final UUID deploy;
        final String person = identities.create(id, "Dana Example", "dana@example.com");
        final Finding finding;

        Tenant() {
            this(false);
        }

        Tenant(boolean closed) {
            NewApiKey key = keys.create(id, service);
            deploy = deploy(new ApiKeyPrincipal(key.id(), key.prefix(), id, service));
            finding = new Finding(UUID.randomUUID(), id, service, ENVIRONMENT, "npm:ack-" + UUID.randomUUID(), IDS,
                    deploy, 0, 3, NOW.minusSeconds(3600), null, null, null, null, null, null, null,
                    closed ? "fixed" : null, closed ? deploy : null, closed ? 5L : null,
                    closed ? NOW.minusSeconds(60) : null);
            findings.insert(finding);
        }

        /** A signed link token for the finding, sent to the person, valid for 30 days from now. */
        String token() {
            return token(finding.id(), NOW.plus(Duration.ofDays(30)));
        }

        String token(UUID findingId, Instant expires) {
            return tokens.sign(new AckToken(id, findingId, identity(person), UUID.randomUUID(), expires));
        }

        long head() {
            return scope.call(id, () -> evidence.head(info.evidenceChainId())).map(EvidenceEntry::seq).orElse(0L);
        }

        Finding reload() {
            return findings.find(id, finding.id()).orElseThrow();
        }
    }

    private UUID deploy(ApiKeyPrincipal key) {
        byte[] sbomBytes = ("sbom " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8);
        ParsedSbom sbom = new ParsedSbom(Sha256.hex(sbomBytes), "cyclonedx", "1.6", 0, 0, List.of());
        byte[] metadata = ("{\"uploadVersion\": 1, \"environment\": \"" + ENVIRONMENT + "\", \"event\": \"deploy\"}")
                .getBytes(StandardCharsets.UTF_8);
        return recorder.record(key, UploadMetadata.parse(metadata), metadata, sbom, sbomBytes, null).deployId();
    }

    private static UUID identity(String actor) {
        return UUID.fromString(actor.substring("user:".length()));
    }

    @Test
    void getShowsTheFindingAndRecordsNothing(CapturedOutput output) throws Exception {
        Tenant tenant = new Tenant();
        String token = tenant.token();
        long before = tenant.head();

        HttpResponse<String> response = send("GET", "/ack/" + token);

        assertPage(response, 200, token, output);
        assertThat(response.body()).contains("<h1>Acknowledge this finding</h1>", "<dd>shop-api</dd>",
                "<dd>ack-page</dd>", "<li>CVE-2097-000000000000702</li>", "<li>GHSA-ackc-ackc-ackc</li>",
                "<dd>open, not acknowledged</dd>", "<form method=\"post\">");
        assertThat(response.body()).doesNotContain("Dana", "dana@example.com", tenant.info.name(), "npm:");
        assertThat(tenant.head()).isEqualTo(before);
        assertThat(tenant.reload().acknowledgedSeq()).isNull();
    }

    @Test
    void postRecordsTheAcknowledgementOnce(CapturedOutput output) throws Exception {
        Tenant tenant = new Tenant();
        String token = tenant.token();
        long before = tenant.head();

        HttpResponse<String> recorded = post("/ack/" + token);

        assertPage(recorded, 200, token, output);
        assertThat(recorded.body()).contains("<h1>Acknowledgement recorded</h1>");
        EvidenceEntry entry = scope.call(tenant.id, () -> evidence.head(tenant.info.evidenceChainId())).orElseThrow();
        assertThat(entry.seq()).isEqualTo(before + 1);
        assertThat(entry.type()).isEqualTo(EvidenceType.ALERT_ACKNOWLEDGED);
        assertThat(entry.actor()).isEqualTo(tenant.person);
        assertThat(entry.subject()).containsKey("message")
                .contains(entry("finding", tenant.finding.id().toString()));
        assertThat(tenant.reload().acknowledgedBy()).isEqualTo(tenant.person);

        HttpResponse<String> shown = send("GET", "/ack/" + token);
        HttpResponse<String> again = post("/ack/" + token);

        assertPage(shown, 200, token, output);
        assertThat(shown.body()).contains("<h1>Already acknowledged</h1>", "<dd>open, acknowledged</dd>")
                .doesNotContain("<form");
        assertPage(again, 200, token, output);
        assertThat(again.body()).contains("<h1>Already acknowledged</h1>");
        assertThat(tenant.head()).isEqualTo(before + 1);
    }

    @Test
    void aClosedFindingIsShownAndNotAcknowledged(CapturedOutput output) throws Exception {
        Tenant tenant = new Tenant(true);
        String token = tenant.token();
        long before = tenant.head();

        HttpResponse<String> shown = send("GET", "/ack/" + token);
        HttpResponse<String> pressed = post("/ack/" + token);

        assertPage(shown, 200, token, output);
        assertThat(shown.body()).contains("<h1>Finding closed</h1>", "<dd>closed, not acknowledged</dd>")
                .doesNotContain("<form");
        assertPage(pressed, 200, token, output);
        assertThat(pressed.body()).contains("<h1>Finding closed</h1>");
        assertThat(tenant.head()).isEqualTo(before);
        assertThat(tenant.reload().acknowledgedSeq()).isNull();
    }

    /** The expired page names nothing about the finding. */
    @Test
    void anExpiredLinkIs410AndRecordsNothing(CapturedOutput output) throws Exception {
        Tenant tenant = new Tenant();
        String token = tenant.token(tenant.finding.id(), NOW.minus(Duration.ofDays(1)));
        long before = tenant.head();

        for (HttpResponse<String> response : List.of(send("GET", "/ack/" + token), post("/ack/" + token))) {
            assertPage(response, 410, token, output);
            assertThat(response.body()).contains("<h1>Link expired</h1>").doesNotContain("shop-api", "CVE-");
        }
        assertThat(tenant.head()).isEqualTo(before);
        assertThat(tenant.reload().acknowledgedSeq()).isNull();
    }

    @ParameterizedTest
    @MethodSource("tamperedTokens")
    void aTamperedLinkIs404AndRecordsNothing(UnaryOperator<String> tamper, CapturedOutput output) throws Exception {
        Tenant tenant = new Tenant();
        String token = tenant.token();
        String tampered = tamper.apply(token);
        long before = tenant.head();

        for (HttpResponse<String> response : List.of(send("GET", "/ack/" + tampered), post("/ack/" + tampered))) {
            assertPage(response, 404, token, output);
            assertThat(response.body()).contains("<h1>Link not valid</h1>").doesNotContain("shop-api");
            assertNoToken(response, output, tampered);
        }
        assertThat(tenant.head()).isEqualTo(before);
        assertThat(tenant.reload().acknowledgedSeq()).isNull();
    }

    static Stream<Arguments> tamperedTokens() {
        return Stream.of(
                tampered("one character of the MAC changed", token -> change(token, token.length() - 10)),
                tampered("one character of the payload changed", token -> change(token, 30)),
                tampered("signed with another key", AckControllerTest::signedWithAnotherKey),
                tampered("without its MAC", token -> token.substring(0, token.indexOf('.'))),
                tampered("a percent sign inside", token -> token.replace(".", "%25Zz")));
    }

    /**
     * A percent sign written as {@code %25} makes the decoded address hold a {@code %}, and the characters that follow
     * it are what the MAC starts with. When those two spell an escape the firewall blocks decoded as well as encoded
     * ({@code 2F}, {@code 5C}, {@code 00}, {@code 0A}, {@code 0D} and {@code 3B}, in either case), Spring Security's
     * {@code StrictHttpFirewall} refuses the address with a bare {@code 400}. No link this service sends can hold a
     * percent sign, so only an edited link gets there; the answer has no page headers, no path and no token, and
     * nothing is recorded. The case above, with a suffix that is no escape, is the {@code 404} page.
     */
    @ParameterizedTest
    @ValueSource(strings = {"2F", "2f", "5C", "5c", "00", "0a", "0A", "0d", "0D", "3b", "3B"})
    void aPercentSignBeforeABlockedEscapeIs400AndRecordsNothing(String escape, CapturedOutput output) throws Exception {
        Tenant tenant = new Tenant();
        String token = tenant.token();
        String tampered = token.replace(".", "%25" + escape);
        long before = tenant.head();

        for (HttpResponse<String> response : List.of(send("GET", "/ack/" + tampered), post("/ack/" + tampered))) {
            assertThat(response.statusCode()).isEqualTo(400);
            assertThat(response.headers().firstValue("Content-Security-Policy")).isEmpty();
            assertNoToken(response, output, tampered);
        }
        assertThat(tenant.head()).isEqualTo(before);
        assertThat(tenant.reload().acknowledgedSeq()).isNull();
    }

    @Test
    void anErasedPersonsLinkIs410AndRecordsNothing(CapturedOutput output) throws Exception {
        Tenant tenant = new Tenant();
        String token = tenant.token();
        identities.erase(tenant.id, tenant.person);
        long before = tenant.head();

        for (HttpResponse<String> response : List.of(send("GET", "/ack/" + token), post("/ack/" + token))) {
            assertPage(response, 410, token, output);
            assertThat(response.body()).contains("<h1>Link no longer works</h1>").doesNotContain("shop-api");
        }
        assertThat(tenant.head()).isEqualTo(before);
        assertThat(tenant.reload().acknowledgedSeq()).isNull();
    }

    @Test
    void aLinkToAFindingThatIsNotThereIs410(CapturedOutput output) throws Exception {
        Tenant tenant = new Tenant();
        String token = tenant.token(UUID.randomUUID(), NOW.plus(Duration.ofDays(30)));
        long before = tenant.head();

        for (HttpResponse<String> response : List.of(send("GET", "/ack/" + token), post("/ack/" + token))) {
            assertPage(response, 410, token, output);
            assertThat(response.body()).contains("<h1>Link no longer works</h1>");
        }
        assertThat(tenant.head()).isEqualTo(before);
    }

    /** Every other method, and every other address under /ack, gets a fixed page and records nothing. */
    @ParameterizedTest
    @MethodSource("otherRequests")
    void otherMethodsAndAddressesGetAFixedPage(String method, UnaryOperator<String> path, int status, String title,
                                               CapturedOutput output) throws Exception {
        Tenant tenant = new Tenant();
        String token = tenant.token();
        long before = tenant.head();

        HttpResponse<String> response = send(method, path.apply(token));

        assertPage(response, status, token, output);
        assertThat(response.body()).contains("<h1>" + title + "</h1>");
        if (status == 405) {
            assertThat(response.headers().allValues("Allow")).containsExactly("GET, HEAD, POST");
        }
        assertThat(tenant.head()).isEqualTo(before);
        assertThat(tenant.reload().acknowledgedSeq()).isNull();
    }

    static Stream<Arguments> otherRequests() {
        String notAllowed = "Method not allowed";
        String notValid = "Link not valid";
        Named<UnaryOperator<String>> link = path("/ack/<token>", token -> "/ack/" + token);
        Named<UnaryOperator<String>> extraSegment = path("/ack/<token>/more", token -> "/ack/" + token + "/more");
        return Stream.of(
                Arguments.of("PUT", link, 405, notAllowed),
                Arguments.of("DELETE", link, 405, notAllowed),
                Arguments.of("PATCH", link, 405, notAllowed),
                Arguments.of("OPTIONS", link, 405, notAllowed),
                Arguments.of("PROPFIND", link, 405, notAllowed),
                Arguments.of("PUT", extraSegment, 405, notAllowed),
                Arguments.of("GET", path("/ack", token -> "/ack"), 404, notValid),
                Arguments.of("GET", path("/ack/", token -> "/ack/"), 404, notValid),
                Arguments.of("GET", path("/ack/<token>/", token -> "/ack/" + token + "/"), 404, notValid),
                Arguments.of("GET", extraSegment, 404, notValid),
                Arguments.of("POST", path("/ack/more/<token>", token -> "/ack/more/" + token), 404, notValid),
                Arguments.of("GET", path("a token of 4,147 characters", token -> "/ack/" + token + "A".repeat(4000)),
                        404, notValid));
    }

    /**
     * Requests Tomcat refuses before any servlet runs: a character a request target may not hold, an encoded slash
     * or backslash, an encoded NUL, and a request line over the header limit (8 KiB). Tomcat answers its own
     * {@code 400} page, without the page headers but also without the path or the token. Tomcat logs the first
     * request line it cannot parse at INFO with its target, so its parser's logger must be off below WARN; the
     * character case runs first, while that first INFO line may still be unused.
     */
    @ParameterizedTest
    @MethodSource("refusedByTomcat")
    void requestsTomcatRefusesEchoNothing(UnaryOperator<String> path, CapturedOutput output) throws Exception {
        String token = tokens.sign(new AckToken(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(),
                UUID.randomUUID(), NOW.plus(Duration.ofDays(30))));
        String target = path.apply(token);

        String answer = target.contains("|") ? raw("GET " + target + " HTTP/1.1") : rawOf(send("GET", target));

        assertThat(answer).startsWith("400 ");
        for (String part : halves(token)) {
            assertThat(answer).doesNotContain(part);
        }
        assertNoTokenInLog(output, token);
        assertThat(LoggerFactory.getLogger("org.apache.coyote.http11.Http11Processor").isInfoEnabled()).isFalse();
    }

    static Stream<Arguments> refusedByTomcat() {
        return Stream.of(
                Arguments.of(path("a character not allowed in a target", token -> "/ack/" + token + "|")),
                Arguments.of(path("an encoded slash", token -> "/ack/" + token.replace(".", "%2F"))),
                Arguments.of(path("an encoded slash in lower case", token -> "/ack/" + token.replace(".", "%2f"))),
                Arguments.of(path("an encoded backslash", token -> "/ack/" + token.replace(".", "%5C"))),
                Arguments.of(path("an encoded NUL", token -> "/ack/" + token.replace(".", "%00"))),
                Arguments.of(path("a request line over the limit", token -> "/ack/" + token + "A".repeat(9000))));
    }

    /**
     * Tomcat refuses TRACE before any filter or controller runs and hands the 405 to Spring Boot's error answer.
     * That answer carries no path ({@code spring.web.error.include-path: never}), so the token stays out of it.
     */
    @Test
    void traceGetsBootsAnswerWithoutThePath(CapturedOutput output) throws Exception {
        Tenant tenant = new Tenant();
        String token = tenant.token();
        long before = tenant.head();

        HttpResponse<String> response = send("TRACE", "/ack/" + token);

        assertThat(response.statusCode()).isEqualTo(405);
        assertThat(List.copyOf(StrictJson.read(response.body().getBytes(StandardCharsets.UTF_8)).propertyNames()))
                .containsExactlyInAnyOrder("timestamp", "status", "error");
        assertNoToken(response, output, token);
        assertThat(tenant.head()).isEqualTo(before);
    }

    /** The page is HTML whatever the client asks for; Spring never answers 406 from Boot's error page. */
    @Test
    void aClientAskingForJsonStillGetsThePage(CapturedOutput output) throws Exception {
        String token = new Tenant().token();

        HttpResponse<String> response = send("GET", "/ack/" + token, "Accept", "application/json");

        assertPage(response, 200, token, output);
    }

    @Test
    void headAnswersWithTheHeadersAndNoBody(CapturedOutput output) throws Exception {
        Tenant tenant = new Tenant();
        String token = tenant.token();
        long before = tenant.head();

        HttpResponse<String> response = send("HEAD", "/ack/" + token);

        assertPage(response, 200, token, output);
        assertThat(response.body()).isEmpty();
        assertThat(tenant.head()).isEqualTo(before);
    }

    /** A failure is the fixed 500 page, logged by its class name only: the message here holds the token. */
    @Test
    void anUnexpectedFailureIsTheFixedErrorPage(CapturedOutput output) throws Exception {
        Tenant tenant = new Tenant();
        String token = tenant.token();
        doThrow(new IllegalStateException("failed for " + token)).when(acknowledgements).acknowledge(any());
        doThrow(new IllegalArgumentException("failed for " + token)).when(acknowledgements).view(any());
        long before = tenant.head();

        HttpResponse<String> pressed = post("/ack/" + token);
        HttpResponse<String> shown = send("GET", "/ack/" + token);

        assertPage(pressed, 500, token, output);
        assertThat(pressed.body()).contains("<h1>Something went wrong</h1>");
        assertPage(shown, 500, token, output);
        assertThat(output.getAll())
                .contains("ack: a request failed with java.lang.IllegalStateException; answered the error page")
                .contains("ack: a request failed with java.lang.IllegalArgumentException; answered the error page");
        assertThat(tenant.head()).isEqualTo(before);
    }

    private HttpResponse<String> send(String method, String path, String... headers) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .method(method, HttpRequest.BodyPublishers.noBody());
        if (headers.length > 0) {
            request.headers(headers);
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    /** What a browser sends for the page's form: an empty urlencoded body. */
    private HttpResponse<String> post(String path) throws Exception {
        return send("POST", path, "Content-Type", "application/x-www-form-urlencoded");
    }

    /** One request written as is on a new connection; the answer's status line onwards, without "HTTP/1.1 ". */
    private String raw(String requestLine) throws Exception {
        try (Socket socket = new Socket("127.0.0.1", port)) {
            OutputStream out = socket.getOutputStream();
            out.write((requestLine + "\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            InputStream in = socket.getInputStream();
            String answer = new String(in.readAllBytes(), StandardCharsets.ISO_8859_1);
            return answer.substring(answer.indexOf(' ') + 1);
        }
    }

    /** The same shape as {@link #raw}: status, headers, body. */
    private static String rawOf(HttpResponse<String> response) {
        return response.statusCode() + " " + response.headers().map() + "\n" + response.body();
    }

    /** The status, the five page headers, and no token or half of one in the answer or the log. */
    private static void assertPage(HttpResponse<String> response, int status, String token, CapturedOutput output) {
        assertThat(response.statusCode()).isEqualTo(status);
        HttpHeaders headers = response.headers();
        assertThat(MediaType.parseMediaType(headers.firstValue("Content-Type").orElseThrow())).isEqualTo(HTML);
        assertThat(headers.allValues("Content-Security-Policy"))
                .containsExactly("default-src 'none'; form-action 'self'; frame-ancestors 'none'");
        assertThat(headers.allValues("Cache-Control")).containsExactly("no-store");
        assertThat(headers.allValues("X-Content-Type-Options")).containsExactly("nosniff");
        assertThat(headers.allValues("Referrer-Policy")).containsExactly("no-referrer");
        assertNoToken(response, output, token);
    }

    private static void assertNoToken(HttpResponse<String> response, CapturedOutput output, String token) {
        for (String part : halves(token)) {
            assertThat(response.body()).doesNotContain(part);
            assertThat(response.headers().map().toString()).doesNotContain(part);
        }
        assertNoTokenInLog(output, token);
    }

    private static void assertNoTokenInLog(CapturedOutput output, String token) {
        for (String part : halves(token)) {
            assertThat(output.getAll()).doesNotContain(part);
        }
    }

    /** The payload and the MAC; a token without a dot is its own only half. */
    private static List<String> halves(String token) {
        int dot = token.indexOf('.');
        return dot < 0 ? List.of(token) : List.of(token.substring(0, dot), token.substring(dot + 1));
    }

    /** The token with the base64url character at {@code index} replaced by another one. */
    private static String change(String token, int index) {
        char replacement = token.charAt(index) == 'A' ? 'B' : 'A';
        return token.substring(0, index) + replacement + token.substring(index + 1);
    }

    private static String signedWithAnotherKey(String token) {
        byte[] key = new byte[AlertProperties.MIN_KEY_BYTES];
        new SecureRandom().nextBytes(key);
        AlertProperties properties = new AlertProperties(true, "alerts@example.com", URI.create("http://127.0.0.1"),
                Base64.getEncoder().encodeToString(key), Duration.ofDays(30), 24, 50);
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        AckToken original = new AckTokens(EnabledAckTokens.PROPERTIES, clock).verify(token).token();
        return new AckTokens(properties, clock).sign(original);
    }

    private static Arguments tampered(String name, UnaryOperator<String> tamper) {
        return Arguments.of(Named.of(name, tamper));
    }

    private static Named<UnaryOperator<String>> path(String name, UnaryOperator<String> path) {
        return Named.of(name, path);
    }
}
