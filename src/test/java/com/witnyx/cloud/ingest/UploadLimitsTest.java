package com.witnyx.cloud.ingest;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.tenant.ServiceInfo;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.Multipart;
import com.witnyx.cloud.web.LimitProperties;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import tools.jackson.databind.JsonNode;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doCallRealMethod;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * The limits in front of {@code POST /api/v1/deploys} over real HTTP (plan C5B1, rulings 6 and 7, amendments A1, A8,
 * A9, A10 and A29, review rulings R6 and R14): the client's refused keys, three allowed in an hour here, and the
 * upload gate, built here with one parse place, the production default, and a parse wait of two seconds. The test is
 * the proxy ({@code WITNYX_PROXY_ADDRESS} is {@code 127.0.0.1/32}), so each test chooses its client's address with
 * {@code X-Forwarded-For}, as the proxy sets it; every test uses addresses of its own. Every {@code 429} is the
 * contract's answer, with its own message.
 */
@ExtendWith(OutputCaptureExtension.class)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@TestPropertySource(properties = "witnyx.limits.failed-keys-per-hour=3")
@Import(GateWatch.class)
class UploadLimitsTest extends DatabaseTest {

    private static final byte[] SBOM = SbomIntakeTest.fixture("cyclonedx-small.json");
    private static final String MINIMAL = """
            {"uploadVersion": 1, "environment": "production", "event": "deploy"}""";
    private static final Instant NOW = Instant.parse("2026-11-16T10:00:00Z");
    private static final int FAILED_KEYS = 3;
    private static final Duration PARSE_WAIT = Duration.ofSeconds(2);
    private static final AtomicInteger NEXT_ADDRESS = new AtomicInteger();
    private static final SecureRandom RANDOM = new SecureRandom();

    @LocalServerPort
    int port;

    @Autowired
    TenantDirectory directory;

    @MockitoSpyBean
    ApiKeys keys;

    @MockitoSpyBean
    DeployRecorder recorder;

    @TestBean
    UploadGate gate;

    @Autowired
    LimitProperties limits;

    @Autowired
    UploadRateLimiter limiter;

    @Autowired
    IngestProperties properties;

    @Autowired
    GateWatch.Seen seen;

    @Autowired
    MutableClock clock;

    private TenantInfo tenant;
    private ServiceInfo service;
    private HttpClient http;
    private final List<UploadGate.Permit> held = new ArrayList<>();

    /** The gate of this test's server: one parse place and a short wait, through the package-private constructor. */
    static UploadGate gate() {
        return new UploadGate(1, PARSE_WAIT, new SecureRandom());
    }

    @DynamicPropertySource
    static void theTestIsTheProxy(DynamicPropertyRegistry registry) {
        registry.add("WITNYX_PROXY_ADDRESS", () -> "127.0.0.1/32");
    }

    @BeforeAll
    void startTheClient() {
        http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
    }

    @AfterAll
    void closeTheClient() {
        http.close();
    }

    @BeforeEach
    void newTenantAndTheClock() {
        clock.set(NOW);
        tenant = directory.createTenant("Upload limits " + UUID.randomUUID());
        service = directory.createService(tenant.id(), "shop-api");
    }

    @AfterEach
    void freeTheGate() {
        held.forEach(UploadGate.Permit::close);
        held.clear();
    }

    @Test
    void unknownKeysCountAgainstTheAddressAndPastTheLimitItsUploadsAre429() throws Exception {
        String address = newAddress();
        for (int i = 0; i < FAILED_KEYS; i++) {
            assertThat(post(address, "Bearer " + unknownKey()).statusCode()).isEqualTo(401);
        }

        HttpResponse<byte[]> refused = post(address, "Bearer " + unknownKey());

        assertRateLimited(refused, IngestErrors.ADDRESS_LIMITED);
        assertThat(refused.headers().firstValue("Retry-After")).hasValue("3600");
        assertThat(post(newAddress(), "Bearer " + newKey().key()).statusCode()).as("another address").isEqualTo(201);
    }

    @Test
    void revokedKeysCountToo() throws Exception {
        String address = newAddress();
        for (int i = 0; i < FAILED_KEYS; i++) {
            NewApiKey revoked = newKey();
            directoryRevoke(revoked);
            assertThat(post(address, "Bearer " + revoked.key()).statusCode()).isEqualTo(401);
        }

        assertRateLimited(post(address, "Bearer " + unknownKey()), IngestErrors.ADDRESS_LIMITED);
    }

    /** No header, another scheme or a malformed key costs no lookup, so it does not count. */
    @ParameterizedTest
    @ValueSource(strings = {"", "Basic dXNlcjpwYXNzd29yZA==", "Bearer wxk_short"})
    void aMissingOrMalformedKeyDoesNotCount(String authorization) throws Exception {
        String address = newAddress();
        for (int i = 0; i < 2 * FAILED_KEYS; i++) {
            assertThat(post(address, authorization.isEmpty() ? null : authorization).statusCode()).isEqualTo(401);
        }

        assertThat(post(address, "Bearer " + newKey().key()).statusCode()).isEqualTo(201);
    }

    /** The refusal comes before the key is looked up and before the body is read. */
    @Test
    void pastTheLimitNoKeyIsLookedUpAndNoBodyRead() throws Exception {
        String address = blockedAddress();
        clearInvocations(keys);

        String answer = answerWithoutBody(address, "Bearer " + unknownKey());

        assertThat(answer).startsWith("HTTP/1.1 429 ").contains("Retry-After: 3600")
                .contains("{\"error\":{\"code\":\"rate_limited\",\"message\":\"" + IngestErrors.ADDRESS_LIMITED
                        + "\",\"field\":null}}");
        verify(keys, never()).authenticate(any());
    }

    /**
     * A key that authenticated in the last hour, from any address, still uploads from an address over its limit
     * (amendment A8); a valid key that has not is refused like any other, until it has.
     */
    @Test
    void pastTheLimitAKeyAcceptedInTheLastHourIsStillAdmitted() throws Exception {
        NewApiKey used = newKey();
        NewApiKey unused = newKey();
        assertThat(post(newAddress(), "Bearer " + used.key()).statusCode()).isEqualTo(201);
        String address = blockedAddress();

        assertThat(post(address, "Bearer " + used.key()).statusCode()).isEqualTo(201);
        assertRateLimited(post(address, "Bearer " + unused.key()), IngestErrors.ADDRESS_LIMITED);
        assertThat(post(newAddress(), "Bearer " + unused.key()).statusCode()).isEqualTo(201);
        assertThat(post(address, "Bearer " + unused.key()).statusCode()).isEqualTo(201);
    }

    @Test
    void aKeyAcceptedAnHourAgoIsRefusedLikeAnyOther() throws Exception {
        NewApiKey key = newKey();
        assertThat(post(newAddress(), "Bearer " + key.key()).statusCode()).isEqualTo(201);
        clock.advance(Duration.ofHours(1));
        String address = blockedAddress();

        assertRateLimited(post(address, "Bearer " + key.key()), IngestErrors.ADDRESS_LIMITED);
    }

    /** A key revoked after it authenticated is refused, so it no longer opens the way past the limit. */
    @Test
    void aKeyRefusedSinceItsLastUploadNoLongerOpensTheWay() throws Exception {
        NewApiKey key = newKey();
        assertThat(post(newAddress(), "Bearer " + key.key()).statusCode()).isEqualTo(201);
        directoryRevoke(key);
        String address = newAddress();
        assertThat(post(address, "Bearer " + key.key()).statusCode()).isEqualTo(401);
        for (int i = 1; i < FAILED_KEYS; i++) {
            assertThat(post(address, "Bearer " + unknownKey()).statusCode()).isEqualTo(401);
        }
        clearInvocations(keys);

        assertRateLimited(post(address, "Bearer " + key.key()), IngestErrors.ADDRESS_LIMITED);
        verify(keys, never()).authenticate(any());
    }

    @Test
    void theAddressUploadsAgainWhenItsHourEnds() throws Exception {
        String address = blockedAddress();
        clock.advance(Duration.ofMinutes(10));
        HttpResponse<byte[]> refused = post(address, "Bearer " + newKey().key());
        assertRateLimited(refused, IngestErrors.ADDRESS_LIMITED);
        assertThat(refused.headers().firstValue("Retry-After")).hasValue("3000");

        clock.advance(Duration.ofMinutes(50));

        assertThat(post(address, "Bearer " + newKey().key()).statusCode()).isEqualTo(201);
    }

    /** One client usually holds a whole {@code /64}, so its addresses share one count (amendment A1). */
    @Test
    void ipv6AddressesInOneSlash64ShareTheirCount() throws Exception {
        String network = "2001:db8:" + Integer.toHexString(NEXT_ADDRESS.incrementAndGet()) + ":";
        post(network + "1::1", "Bearer " + unknownKey());
        post(network + "1::2", "Bearer " + unknownKey());
        post(network + "1:ffff:ffff:ffff:ffff", "Bearer " + unknownKey());

        assertRateLimited(post(network + "1:abcd::9", "Bearer " + newKey().key()), IngestErrors.ADDRESS_LIMITED);
        assertThat(post(network + "2::1", "Bearer " + newKey().key()).statusCode()).isEqualTo(201);
    }

    @Test
    void anIpv4MappedAddressCountsAsItsIpv4Address() throws Exception {
        String address = newAddress();
        post("::ffff:" + address, "Bearer " + unknownKey());
        post("::ffff:" + address, "Bearer " + unknownKey());
        post(address, "Bearer " + unknownKey());

        assertRateLimited(post(address, "Bearer " + newKey().key()), IngestErrors.ADDRESS_LIMITED);
    }

    /**
     * Each lookup of a well-formed key first reserves its place in the address's count (review ruling R14). While
     * three lookups are in progress, the other uploads of a burst from the same address are refused without one,
     * with a short {@code Retry-After}; the three refused keys then fill the count.
     */
    @Test
    void aConcurrentBurstOfUnknownKeysMakesNoMoreLookupsThanTheLimit(CapturedOutput output) throws Exception {
        String address = newAddress();
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger lookups = new AtomicInteger();
        doAnswer(invocation -> {
            lookups.incrementAndGet();
            release.await(10, TimeUnit.SECONDS);
            return invocation.callRealMethod();
        }).when(keys).authenticate(any());
        int before = output.getAll().length();
        List<CompletableFuture<HttpResponse<byte[]>>> burst = new ArrayList<>();
        List<HttpResponse<byte[]>> answers = new ArrayList<>();
        try {
            for (int i = 0; i < 10; i++) {
                burst.add(postAsync(address, "Bearer " + unknownKey()));
            }
            until(() -> lookups.get() >= FAILED_KEYS && burst.stream().filter(CompletableFuture::isDone).count() == 7);
        } finally {
            release.countDown();
            for (CompletableFuture<HttpResponse<byte[]>> answer : burst) {
                answers.add(answer.get(10, TimeUnit.SECONDS));
            }
        }

        assertThat(lookups).hasValue(FAILED_KEYS);
        assertThat(answers).filteredOn(answer -> answer.statusCode() == 401).hasSize(FAILED_KEYS);
        List<HttpResponse<byte[]>> refused = answers.stream().filter(answer -> answer.statusCode() != 401).toList();
        assertThat(refused).hasSize(7).allSatisfy(answer -> {
            assertRateLimited(answer, IngestErrors.UPLOADS_BUSY);
            assertThat(Long.parseLong(answer.headers().firstValue("Retry-After").orElseThrow())).isBetween(5L, 15L);
        });
        assertRateLimited(post(address, "Bearer " + unknownKey()), IngestErrors.ADDRESS_LIMITED);
        assertThat(lookups).hasValue(FAILED_KEYS);
        String logged = output.getAll().substring(before);
        assertThat(logged.lines().filter(line -> line.contains("while key lookups")).toList()).singleElement()
                .asString().endsWith("ingest: uploads refused 429 while key lookups in progress from their address "
                        + "filled witnyx.limits.failed-keys-per-hour (3) since the last such line: 1");
        assertThat(logged).doesNotContain(address);
    }

    /** A key that authenticates gives its reservation back, so valid uploads never fill the count. */
    @Test
    void aKeyThatAuthenticatesGivesItsPlaceInTheCountBack() throws Exception {
        String address = newAddress();
        NewApiKey key = newKey();
        for (int i = 0; i < FAILED_KEYS + 2; i++) {
            assertThat(post(address, "Bearer " + key.key()).statusCode()).isEqualTo(201);
        }

        for (int i = 0; i < FAILED_KEYS; i++) {
            assertThat(post(address, "Bearer " + unknownKey()).statusCode()).isEqualTo(401);
        }
        assertRateLimited(post(address, "Bearer " + unknownKey()), IngestErrors.ADDRESS_LIMITED);
    }

    /** A lookup that fails, as when the database is down, counts nothing and gives its reservation back. */
    @Test
    void aLookupThatFailsGivesItsPlaceInTheCountBack() throws Exception {
        String address = newAddress();
        doThrow(new IllegalStateException("the database is down")).when(keys).authenticate(any());
        for (int i = 0; i < FAILED_KEYS + 1; i++) {
            assertThat(post(address, "Bearer " + unknownKey()).statusCode()).isEqualTo(500);
        }
        doCallRealMethod().when(keys).authenticate(any());

        for (int i = 0; i < FAILED_KEYS; i++) {
            assertThat(post(address, "Bearer " + unknownKey()).statusCode()).isEqualTo(401);
        }
        assertRateLimited(post(address, "Bearer " + unknownKey()), IngestErrors.ADDRESS_LIMITED);
    }

    /** At most two uploads of one tenant are received at once (amendment A10). */
    @Test
    void withTwoUploadsOfItsTenantBeingReceivedAnUploadIs429WithItsOwnMessage() throws Exception {
        NewApiKey key = newKey();
        hold(tenant.id(), UploadGate.PER_TENANT);

        HttpResponse<byte[]> refused = post(newAddress(), "Bearer " + key.key());

        assertRateLimited(refused, IngestErrors.UPLOADS_BUSY);
        assertThat(Long.parseLong(refused.headers().firstValue("Retry-After").orElseThrow())).isBetween(5L, 15L);
        assertThat(post(newAddress(), "Bearer " + newKey(directory.createTenant("Other " + UUID.randomUUID()))
                .key()).statusCode()).as("another tenant").isEqualTo(201);
        freeTheGate();
        assertThat(post(newAddress(), "Bearer " + key.key()).statusCode()).isEqualTo(201);
    }

    @Test
    void withFourUploadsBeingReceivedAnUploadIs429() throws Exception {
        NewApiKey key = newKey();
        for (int i = 0; i < UploadGate.RECEIVING; i++) {
            hold(UUID.randomUUID(), 1);
        }

        assertRateLimited(post(newAddress(), "Bearer " + key.key()), IngestErrors.UPLOADS_BUSY);
        freeTheGate();
        assertThat(post(newAddress(), "Bearer " + key.key()).statusCode()).isEqualTo(201);
    }

    /** The receiving gate comes before the key's hourly uploads, so a refusal there does not spend one of them. */
    @Test
    void aRefusalAtTheReceivingGateDoesNotSpendTheKeysHourlyUploads() throws Exception {
        NewApiKey key = newKey();
        for (int i = 1; i < properties.uploadsPerHour(); i++) {
            assertThat(limiter.tryAcquire(key.id())).isEmpty();
        }
        hold(tenant.id(), UploadGate.PER_TENANT);
        for (int i = 0; i < 3; i++) {
            assertRateLimited(post(newAddress(), "Bearer " + key.key()), IngestErrors.UPLOADS_BUSY);
        }
        freeTheGate();

        assertThat(post(newAddress(), "Bearer " + key.key()).statusCode()).isEqualTo(201);
        assertRateLimited(post(newAddress(), "Bearer " + key.key()), IngestError.RATE_LIMITED.message());
    }

    @Test
    void theReceivingGateIsCheckedBeforeTheBodyIsRead() throws Exception {
        NewApiKey key = newKey();
        hold(tenant.id(), UploadGate.PER_TENANT);

        String answer = answerWithoutBody(newAddress(), "Bearer " + key.key());

        assertThat(answer).startsWith("HTTP/1.1 429 ").contains("Retry-After: ")
                .contains("\"message\":\"" + IngestErrors.UPLOADS_BUSY + "\"");
    }

    /**
     * A body that arrives slowly holds a receiving place, not the only parse place, so another tenant's upload is
     * received and recorded meanwhile (review ruling R6); the slow one is recorded once its body has arrived.
     */
    @Test
    void aSlowBodyFromOneTenantNoLongerMakesAnotherTenantsUpload429() throws Exception {
        NewApiKey slow = newKey();
        NewApiKey other = newKey(directory.createTenant("Other " + UUID.randomUUID()));
        Multipart upload = upload();
        byte[] body = upload.body();
        try (Socket socket = new Socket(InetAddress.getByName("127.0.0.1"), port)) {
            socket.setSoTimeout(10_000);
            String head = "POST " + DeployController.PATH + " HTTP/1.1\r\n"
                    + "Host: 127.0.0.1:" + port + "\r\n"
                    + "X-Forwarded-For: " + newAddress() + "\r\n"
                    + "Content-Type: " + upload.contentType() + "\r\n"
                    + "Content-Length: " + body.length + "\r\n"
                    + "Connection: close\r\n"
                    + "Authorization: Bearer " + slow.key() + "\r\n\r\n";
            OutputStream out = socket.getOutputStream();
            out.write(head.getBytes(StandardCharsets.US_ASCII));
            out.write(Arrays.copyOf(body, body.length / 2));
            out.flush();
            until(() -> gate.receiving() == 1);

            assertThat(post(newAddress(), "Bearer " + other.key()).statusCode()).isEqualTo(201);

            out.write(Arrays.copyOfRange(body, body.length / 2, body.length));
            out.flush();
            assertThat(readAnswer(socket.getInputStream())).startsWith("HTTP/1.1 201 ");
        }
    }

    /** An upload whose body has arrived waits for the parse place, and is recorded once it is free. */
    @Test
    void anUploadWaitsForTheParsePlaceAndIsRecordedOnceItIsFree() throws Exception {
        NewApiKey key = newKey();
        UploadGate.Permit parsing = holdTheParsePlace();

        CompletableFuture<HttpResponse<byte[]>> answer = postAsync(newAddress(), "Bearer " + key.key());
        until(() -> gate.waitingToParse() == 1);
        parsing.close();

        assertThat(answer.get(10, TimeUnit.SECONDS).statusCode()).isEqualTo(201);
    }

    /**
     * An upload that finds no parse place within the wait gets the gate's {@code 429}, and its receiving place is
     * free once its answer is written.
     */
    @Test
    void anUploadThatFindsNoParsePlaceWithinTheWaitIs429() throws Exception {
        NewApiKey key = newKey();
        holdTheParsePlace();
        String name = UUID.randomUUID().toString();
        long start = System.nanoTime();

        HttpResponse<byte[]> refused = post(newAddress(), "Bearer " + key.key(), upload(), GateWatch.HEADER, name);

        assertThat(Duration.ofNanos(System.nanoTime() - start)).isGreaterThanOrEqualTo(PARSE_WAIT);
        assertRateLimited(refused, IngestErrors.UPLOADS_BUSY);
        assertThat(Long.parseLong(refused.headers().firstValue("Retry-After").orElseThrow())).isBetween(5L, 15L);
        GateWatch.Sight sight = seen.next(name);
        assertThat(sight.whileWriting()).isEqualTo(new GateWatch.Places(2, 1));
        assertThat(sight.afterwards()).as("only the test's own place").isEqualTo(new GateWatch.Places(1, 1));
    }

    /**
     * The upload's places are held while its answer is written, and free once the request is over, however the upload
     * ended. The parse place is taken only once the parts have been checked.
     */
    @ParameterizedTest
    @ValueSource(strings = {"recorded", "hourly", "not multipart", "sbom missing", "sbom invalid", "failed"})
    void thePlacesAreHeldWhileTheAnswerIsWrittenAndFreeAfterIt(String outcome) throws Exception {
        NewApiKey key = newKey();
        Multipart upload = upload();
        String contentType = upload.contentType();
        int status = 201;
        int parsing = 1;
        switch (outcome) {
            case "hourly" -> {
                for (int i = 0; i < properties.uploadsPerHour(); i++) {
                    limiter.tryAcquire(key.id());
                }
                status = 429;
                parsing = 0;
            }
            case "not multipart" -> {
                contentType = "text/plain";
                status = 415;
                parsing = 0;
            }
            case "sbom missing" -> {
                upload = new Multipart().part("metadata", MINIMAL.getBytes(StandardCharsets.UTF_8));
                contentType = upload.contentType();
                status = 400;
                parsing = 0;
            }
            case "sbom invalid" -> {
                upload = new Multipart().part("metadata", MINIMAL.getBytes(StandardCharsets.UTF_8))
                        .part("sbom", "not an SBOM".getBytes(StandardCharsets.UTF_8));
                contentType = upload.contentType();
                status = 400;
            }
            case "failed" -> {
                doThrow(new IllegalStateException("a failure")).when(recorder)
                        .record(any(), any(), any(), any(), any(), any());
                status = 500;
            }
            default -> {
            }
        }
        String name = UUID.randomUUID().toString();

        HttpResponse<byte[]> response = postAs(newAddress(), "Bearer " + key.key(), upload, contentType,
                GateWatch.HEADER, name);

        assertThat(response.statusCode()).isEqualTo(status);
        GateWatch.Sight sight = seen.next(name);
        assertThat(sight.whileWriting()).isEqualTo(new GateWatch.Places(1, parsing));
        assertThat(sight.afterwards()).isEqualTo(new GateWatch.Places(0, 0));
        assertThat(gate.receiving()).isZero();
        assertThat(gate.parsing()).isZero();
    }

    /** An upload refused before the gate never had a place. */
    @Test
    void anUploadRefusedForItsKeyTakesNoPlace() throws Exception {
        String name = UUID.randomUUID().toString();

        post(newAddress(), "Bearer " + unknownKey(), upload(), GateWatch.HEADER, name);

        assertThat(seen.next(name).whileWriting()).isEqualTo(new GateWatch.Places(0, 0));
    }

    /**
     * A part over 1 MB is spooled to Tomcat's temporary folder while the request runs (here an SBOM over the test's cap
     * of 1 MiB, refused once the parts are read), and the file is gone by the time the places are free (review ruling
     * R6): Tomcat itself deletes it only later, when it recycles the request.
     */
    @Test
    void thePartsTemporaryFilesAreDeletedBeforeThePlacesAreFree() throws Exception {
        Multipart upload = new Multipart().part("metadata", MINIMAL.getBytes(StandardCharsets.UTF_8))
                .part("sbom", new byte[3 * 1024 * 1024]);
        String name = UUID.randomUUID().toString();

        HttpResponse<byte[]> response = post(newAddress(), "Bearer " + newKey().key(), upload, GateWatch.HEADER, name);

        assertThat(response.statusCode()).isEqualTo(413);
        GateWatch.Sight sight = seen.next(name);
        assertThat(sight.spooledWhileWriting()).isGreaterThanOrEqualTo(3L * 1024 * 1024);
        assertThat(sight.afterwards()).isEqualTo(new GateWatch.Places(0, 0));
        assertThat(sight.spooledAfterwards()).isZero();
    }

    /**
     * Each kind of refusal writes one line, then none for the rest of the minute; never the address. The clock is a
     * day on from the other tests', so no line is held back by an earlier test's refusals; the count includes theirs
     * since the last line ({@code LogPacerTest} pins exact counts).
     */
    @Test
    void theRefusalsAreLoggedAtMostOnceAMinuteWithTheirCount(CapturedOutput output) throws Exception {
        clock.set(NOW.plus(Duration.ofDays(1)));
        String address = blockedAddress();
        NewApiKey key = newKey();
        NewApiKey other = newKey(directory.createTenant("Other " + UUID.randomUUID()));
        hold(tenant.id(), UploadGate.PER_TENANT);
        holdTheParsePlace();
        int before = output.getAll().length();

        for (int i = 0; i < 2; i++) {
            assertRateLimited(post(address, "Bearer " + unknownKey()), IngestErrors.ADDRESS_LIMITED);
            assertRateLimited(post(newAddress(), "Bearer " + key.key()), IngestErrors.UPLOADS_BUSY);
            assertRateLimited(post(newAddress(), "Bearer " + other.key()), IngestErrors.UPLOADS_BUSY);
        }

        List<String> lines = output.getAll().substring(before).lines().filter(line -> line.contains("refused 429"))
                .map(line -> line.substring(line.indexOf("ingest: "))).toList();
        assertThat(lines).satisfiesExactly(
                line -> assertThat(line).matches("ingest: uploads refused 429 from addresses over "
                        + "witnyx\\.limits\\.failed-keys-per-hour \\(3\\) since the last such line: [1-9][0-9]*"),
                line -> assertThat(line).matches("ingest: uploads refused 429 at the receiving cap \\(4 at once, at "
                        + "most 2 for one tenant\\) since the last such line: [1-9][0-9]*"),
                line -> assertThat(line).matches("ingest: uploads refused 429 after waiting 2 s at the parse cap "
                        + "\\(witnyx\\.limits\\.concurrent-uploads 1\\) since the last such line: [1-9][0-9]*"));
        assertThat(output.getAll().substring(before)).doesNotContain(address).doesNotContain("X-Forwarded-For");
    }

    /** From the trusted proxy, Tomcat takes the forwarded header away, so nothing warns about it. */
    @Test
    void forwardedHeadersFromTheProxyRaiseNoWarning(CapturedOutput output) throws Exception {
        int before = output.getAll().length();

        post(newAddress(), "Bearer " + newKey().key());

        assertThat(output.getAll().substring(before)).doesNotContain("forwarded headers arrived");
    }

    /** An address of its own for each request that needs one: 198.51.100.0/24 and 203.0.113.0/24, then IPv6. */
    private static String newAddress() {
        int n = NEXT_ADDRESS.incrementAndGet();
        return n < 255 ? "198.51.100." + n : n < 509 ? "203.0.113." + (n - 254) : "2001:db8::" + Integer.toHexString(n);
    }

    /** A new address that has had its three refused keys this hour. */
    private String blockedAddress() throws Exception {
        String address = newAddress();
        for (int i = 0; i < FAILED_KEYS; i++) {
            assertThat(post(address, "Bearer " + unknownKey()).statusCode()).isEqualTo(401);
        }
        return address;
    }

    /** Well-formed, and never issued. */
    private static String unknownKey() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return "wxk_" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private NewApiKey newKey() {
        return keys.create(tenant.id(), service.id());
    }

    private NewApiKey newKey(TenantInfo other) {
        return keys.create(other.id(), directory.createService(other.id(), "shop-api").id());
    }

    private void directoryRevoke(NewApiKey key) {
        assertThat(keys.revoke(tenant.id(), key.prefix())).isTrue();
    }

    /** Holds {@code count} receiving places of {@code holder} until the test ends. */
    private void hold(UUID holder, int count) {
        for (int i = 0; i < count; i++) {
            held.add(gate.tryReceive(holder).orElseThrow());
        }
    }

    /** Holds the only parse place, with a receiving place of a tenant of its own, until the test ends. */
    private UploadGate.Permit holdTheParsePlace() {
        UploadGate.Permit permit = gate.tryReceive(UUID.randomUUID()).orElseThrow();
        assertThat(permit.awaitParse()).isTrue();
        held.add(permit);
        return permit;
    }

    private static Multipart upload() {
        return new Multipart().part("metadata", MINIMAL.getBytes(StandardCharsets.UTF_8)).part("sbom", SBOM);
    }

    private HttpResponse<byte[]> post(String address, String authorization) throws IOException, InterruptedException {
        return post(address, authorization, upload());
    }

    private HttpResponse<byte[]> post(String address, String authorization, Multipart upload, String... headers)
            throws IOException, InterruptedException {
        return postAs(address, authorization, upload, upload.contentType(), headers);
    }

    /** As {@link #post(String, String, Multipart, String...)}, with a {@code Content-Type} of the test's own. */
    private HttpResponse<byte[]> postAs(String address, String authorization, Multipart upload, String contentType,
                                        String... headers) throws IOException, InterruptedException {
        return http.send(request(address, authorization, upload, contentType, headers),
                HttpResponse.BodyHandlers.ofByteArray());
    }

    private CompletableFuture<HttpResponse<byte[]>> postAsync(String address, String authorization) {
        Multipart upload = upload();
        return http.sendAsync(request(address, authorization, upload, upload.contentType()),
                HttpResponse.BodyHandlers.ofByteArray());
    }

    private HttpRequest request(String address, String authorization, Multipart upload, String contentType,
                                String... headers) {
        HttpRequest.Builder request = HttpRequest.newBuilder(
                        URI.create("http://127.0.0.1:" + port + DeployController.PATH))
                .header("X-Forwarded-For", address)
                .header("Content-Type", contentType)
                .POST(HttpRequest.BodyPublishers.ofByteArray(upload.body()));
        if (authorization != null) {
            request.header("Authorization", authorization);
        }
        if (headers.length > 0) {
            request.headers(headers);
        }
        return request.build();
    }

    /**
     * Sends only the head of an upload that declares a body of 10 MiB, and returns the answer up to the end of its
     * JSON body. The body never comes, so a server that tried to read it would wait, and the read would time out.
     */
    private String answerWithoutBody(String address, String authorization) throws IOException {
        try (Socket socket = new Socket(InetAddress.getByName("127.0.0.1"), port)) {
            socket.setSoTimeout(10_000);
            String head = "POST " + DeployController.PATH + " HTTP/1.1\r\n"
                    + "Host: 127.0.0.1:" + port + "\r\n"
                    + "X-Forwarded-For: " + address + "\r\n"
                    + "Content-Type: " + new Multipart().contentType() + "\r\n"
                    + "Content-Length: " + (10L * 1024 * 1024) + "\r\n"
                    + "Authorization: " + authorization + "\r\n\r\n";
            OutputStream out = socket.getOutputStream();
            out.write(head.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            return readAnswer(socket.getInputStream());
        }
    }

    /** The answer on a raw connection, up to the end of an error's JSON body or until the server closes it. */
    private static String readAnswer(InputStream in) throws IOException {
        ByteArrayOutputStream answer = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int read;
        while (!answer.toString(StandardCharsets.UTF_8).contains("}}") && (read = in.read(buffer)) != -1) {
            answer.write(buffer, 0, read);
        }
        return answer.toString(StandardCharsets.UTF_8);
    }

    /** Spins until {@code condition} holds, for at most ten seconds. */
    private static void until(BooleanSupplier condition) {
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("the condition did not hold within ten seconds");
            }
            Thread.onSpinWait();
        }
    }

    /** The contract's {@code 429}, exactly: {@code rate_limited}, {@code message} and a null {@code field}. */
    private static void assertRateLimited(HttpResponse<byte[]> response, String message) {
        assertThat(response.statusCode()).isEqualTo(429);
        assertThat(response.headers().firstValue("Content-Type")).hasValue("application/json");
        assertThat(response.headers().firstValue("Retry-After")).isPresent();
        assertThat(new String(response.body(), StandardCharsets.UTF_8)).isEqualTo(
                "{\"error\":{\"code\":\"rate_limited\",\"message\":\"" + message + "\",\"field\":null}}");
        JsonNode error = StrictJson.read(response.body()).get("error");
        assertThat(List.copyOf(error.propertyNames())).containsExactly("code", "message", "field");
    }
}
