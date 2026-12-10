package com.witnyx.cloud.ingest;

import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.web.ClientLimits;
import com.witnyx.cloud.web.LimitProperties;
import com.witnyx.cloud.web.LogPacer;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.Part;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.InvalidMediaTypeException;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

import java.io.IOException;
import java.io.InputStream;
import java.time.Clock;
import java.time.Duration;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.Set;

/**
 * {@code POST /api/v1/deploys}: a CI records one deploy or release of its service (spec section 5, the upload
 * contract version 1). The checks run in a fixed order, so a client without a valid key never makes the server read
 * the body (plan C5B1, rulings 6 and 7, amendments A8 to A10 and review rulings R6 and R14):
 * <ol>
 *   <li>the client's address: past {@code witnyx.limits.failed-keys-per-hour} uploads refused for their key, the
 *       address gets {@code 429} before its key is looked up, unless the key authenticated in the last hour. A
 *       well-formed key's lookup first reserves its place in that count, so lookups in progress count too; while
 *       they fill it, another upload from the address gets {@code 429} with a short {@code Retry-After};</li>
 *   <li>the API key ({@code 401}); a well-formed key that is unknown or revoked counts against the address;</li>
 *   <li>a place in the {@link UploadGate}'s receiving gate ({@code 429}, at once), so a refusal there does not spend
 *       the key's hourly uploads;</li>
 *   <li>the key's hourly uploads ({@code 429});</li>
 *   <li>the content type ({@code 415}), then the parts and their sizes;</li>
 *   <li>a place in the parse gate, waited for up to 30 seconds ({@code 429}), before any part is read into
 *       memory.</li>
 * </ol>
 * Multipart parsing is lazy ({@code spring.servlet.multipart.resolve-lazily}), so the body is read only when
 * {@link #parts} asks for it. Both places are held until the request is over and the parts' temporary files are
 * deleted.
 *
 * <p>Every answer is {@code application/json}, whatever the request's {@code Accept} says. Refusals are thrown as
 * {@link IngestException} and written by {@link IngestErrors}, except {@code 429}, which also carries
 * {@code Retry-After} and is returned from {@link IngestErrors#rateLimited(long, String)} with the message of its
 * cause. Nothing the client sent is ever logged or echoed; each kind of {@code 429} that plan C5B1 added is logged
 * at most once a minute, with its count (amendment A29), and so is an SBOM refused at each of its value bounds (plan
 * C5B2, ruling 14).
 */
@RestController
public class DeployController {

    static final String PATH = "/api/v1/deploys";

    static final String METADATA = "metadata";
    static final String SBOM = "sbom";
    static final String REPORT = "report";

    /** The shortest time between two log lines about one kind of refusal. */
    static final Duration REFUSAL_LOG_INTERVAL = Duration.ofMinutes(1);

    /** The request attribute under which an upload's places in the gate wait for the request to end. */
    private static final String PERMIT = DeployController.class.getName() + ".permit";

    private static final Logger log = LoggerFactory.getLogger(DeployController.class);
    private static final Set<String> PART_NAMES = Set.of(METADATA, SBOM, REPORT);
    private static final DateTimeFormatter RECEIVED_AT =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    private final ApiKeys keys;
    private final UploadRateLimiter limiter;
    private final IngestProperties properties;
    private final DeployRecorder recorder;
    private final ClientLimits clientLimits;
    private final UploadGate gate;
    private final LimitProperties limits;
    private final LogPacer addressRefusals;
    private final LogPacer lookupRefusals;
    private final LogPacer receivingRefusals;
    private final LogPacer parseRefusals;
    /** One pacer for each bound that can refuse an SBOM, put in by the constructor and only read afterwards. */
    private final Map<SbomValueCount.Over, LogPacer> sbomRefusals = new EnumMap<>(SbomValueCount.Over.class);

    public DeployController(ApiKeys keys, UploadRateLimiter limiter, IngestProperties properties,
                            DeployRecorder recorder, ClientLimits clientLimits, UploadGate gate,
                            LimitProperties limits, Clock clock) {
        this.keys = keys;
        this.limiter = limiter;
        this.properties = properties;
        this.recorder = recorder;
        this.clientLimits = clientLimits;
        this.gate = gate;
        this.limits = limits;
        this.addressRefusals = new LogPacer(clock, REFUSAL_LOG_INTERVAL);
        this.lookupRefusals = new LogPacer(clock, REFUSAL_LOG_INTERVAL);
        this.receivingRefusals = new LogPacer(clock, REFUSAL_LOG_INTERVAL);
        this.parseRefusals = new LogPacer(clock, REFUSAL_LOG_INTERVAL);
        for (SbomValueCount.Over bound : SbomValueCount.Over.values()) {
            sbomRefusals.put(bound, new LogPacer(clock, REFUSAL_LOG_INTERVAL));
        }
    }

    /**
     * Records the upload and answers {@code 201} with the contract's success body. Every refusal is an
     * {@link IngestException}, except a {@code 429}, which is returned; an upload let through the key's hourly count
     * still counts against it, even if it is then refused.
     *
     * @throws IOException when a part that the server has already received cannot be read back ({@code 500})
     */
    @PostMapping(PATH)
    public ResponseEntity<Map<String, Object>> upload(HttpServletRequest request) throws IOException {
        String address = request.getRemoteAddr();
        String authorization = request.getHeader(HttpHeaders.AUTHORIZATION);
        String keyHash = ApiKeys.bearerKey(authorization).map(ApiKeys::sha256).orElse(null);
        boolean reserved = keyHash != null && clientLimits.tryReserveFailedKey(address);
        if (!reserved && (keyHash == null || !clientLimits.keyAcceptedRecently(keyHash))) {
            if (clientLimits.uploadsRefused(address)) {
                return refusedForTheAddress(address);
            }
            if (keyHash != null) {
                return refusedWhileKeysAreLookedUp();
            }
        }
        ApiKeyPrincipal key = authenticate(authorization, keyHash, address, reserved);
        UploadGate.Permit permit = gate.tryReceive(key.tenantId()).orElse(null);
        if (permit == null) {
            return refusedAtTheReceivingGate();
        }
        holdUntilTheRequestEnds(permit);
        OptionalLong wait = limiter.tryAcquire(key.keyId());
        if (wait.isPresent()) {
            return IngestErrors.rateLimited(wait.getAsLong());
        }
        if (!isMultipartFormData(request.getContentType())) {
            throw new IngestException(IngestError.NOT_MULTIPART);
        }

        Map<String, Part> parts = parts(request, permit);
        requireWithinCap(METADATA, parts.get(METADATA), properties.maxMetadataBytes());
        requireWithinCap(SBOM, parts.get(SBOM), properties.maxSbomBytes());
        requireWithinCap(REPORT, parts.get(REPORT), properties.maxReportBytes());
        if (!permit.awaitParse()) {
            return refusedAtTheParseGate();
        }

        byte[] metadataBytes = read(parts.get(METADATA));
        byte[] sbomBytes = read(parts.get(SBOM));
        byte[] reportBytes = read(parts.get(REPORT));
        UploadMetadata metadata = UploadMetadata.parse(metadataBytes);
        ParsedSbom sbom = readSbom(sbomBytes);
        if (reportBytes != null) {
            ReportCheck.check(reportBytes, sbom.sha256());
        }
        DeployReceipt receipt = recorder.record(key, metadata, metadataBytes, sbom, sbomBytes, reportBytes);
        return ResponseEntity.status(HttpStatus.CREATED).contentType(MediaType.APPLICATION_JSON).body(body(receipt));
    }

    /** {@code 429} for an address over its refused keys, until its hour ends; logged at most once a minute. */
    private ResponseEntity<Map<String, Object>> refusedForTheAddress(String address) {
        long refused = addressRefusals.tick();
        if (refused > 0) {
            log.warn("ingest: uploads refused 429 from addresses over witnyx.limits.failed-keys-per-hour ({}) "
                    + "since the last such line: {}", limits.failedKeysPerHour(), refused);
        }
        return IngestErrors.rateLimited(clientLimits.retryAfter(ClientLimits.Limit.FAILED_KEYS, address).toSeconds(),
                IngestErrors.ADDRESS_LIMITED);
    }

    /**
     * {@code 429} while the address's key lookups in progress fill its {@code failed-keys-per-hour}, with a
     * {@code Retry-After} of 5 to 15 seconds: the lookups end within moments; logged at most once a minute.
     */
    private ResponseEntity<Map<String, Object>> refusedWhileKeysAreLookedUp() {
        long refused = lookupRefusals.tick();
        if (refused > 0) {
            log.warn("ingest: uploads refused 429 while key lookups in progress from their address filled "
                    + "witnyx.limits.failed-keys-per-hour ({}) since the last such line: {}",
                    limits.failedKeysPerHour(), refused);
        }
        return IngestErrors.rateLimited(gate.retryAfter().toSeconds(), IngestErrors.UPLOADS_BUSY);
    }

    /**
     * The active key that the header names. Otherwise {@code 401}; a well-formed key ({@code keyHash} not null) that
     * is unknown or revoked also counts against the address and is no longer a key accepted lately. A lookup made
     * under a reservation ({@code reserved}) ends it: a refused key keeps the place as its count, and anything else,
     * a failed lookup included, gives it back.
     */
    private ApiKeyPrincipal authenticate(String authorization, String keyHash, String address, boolean reserved) {
        ApiKeyPrincipal key = null;
        boolean refused = false;
        try {
            key = keys.authenticate(authorization).orElse(null);
            refused = key == null && keyHash != null;
        } finally {
            if (reserved && refused) {
                clientLimits.reservedKeyRefused(address);
            } else if (reserved) {
                clientLimits.giveBackFailedKey(address);
            } else if (refused) {
                clientLimits.failedKey(address);
            }
        }
        if (key == null) {
            if (keyHash != null) {
                clientLimits.keyRefused(keyHash);
            }
            throw new IngestException(IngestError.UNAUTHORIZED);
        }
        clientLimits.keyAccepted(Objects.requireNonNull(keyHash, "keyHash"));
        return key;
    }

    /**
     * {@code 429} at the receiving gate, at once, with a {@code Retry-After} of 5 to 15 seconds; logged at most once a
     * minute.
     */
    private ResponseEntity<Map<String, Object>> refusedAtTheReceivingGate() {
        long refused = receivingRefusals.tick();
        if (refused > 0) {
            log.warn("ingest: uploads refused 429 at the receiving cap ({} at once, at most {} for one tenant) since "
                    + "the last such line: {}", UploadGate.RECEIVING, UploadGate.PER_TENANT, refused);
        }
        return IngestErrors.rateLimited(gate.retryAfter().toSeconds(), IngestErrors.UPLOADS_BUSY);
    }

    /**
     * {@code 429} after waiting the parse gate's whole wait, with a {@code Retry-After} of 5 to 15 seconds; logged at
     * most once a minute.
     */
    private ResponseEntity<Map<String, Object>> refusedAtTheParseGate() {
        long refused = parseRefusals.tick();
        if (refused > 0) {
            log.warn("ingest: uploads refused 429 after waiting {} s at the parse cap "
                    + "(witnyx.limits.concurrent-uploads {}) since the last such line: {}",
                    gate.parseWait().toSeconds(), gate.parsePlaces(), refused);
        }
        return IngestErrors.rateLimited(gate.retryAfter().toSeconds(), IngestErrors.UPLOADS_BUSY);
    }

    /**
     * The SBOM, read by {@link SbomIntake#read}. An SBOM refused at one of its value bounds keeps its answer, the same
     * for every bound, and each bound writes its own line at most once a minute, with its count: the line is how
     * support tells a customer which bound their SBOM met (plan C5B2, ruling 14). It holds fixed text and the count
     * only, never a value from the SBOM, the tenant or the key.
     */
    private ParsedSbom readSbom(byte[] sbomBytes) {
        try {
            return SbomIntake.read(sbomBytes);
        } catch (SbomRefusal refusal) {
            long refused = sbomRefusals.get(refusal.bound()).tick();
            if (refused > 0) {
                log.warn("ingest: SBOMs refused 413 at the {} bound since the last such line: {}",
                        boundName(refusal.bound()), refused);
            }
            throw refusal;
        }
    }

    /**
     * The name of {@code bound} in the log line of {@link #readSbom}: fixed text, one for each bound (plan C5B2,
     * ruling 14). The C5B1 runbook quotes each line in its step 8.1.
     */
    static String boundName(SbomValueCount.Over bound) {
        return switch (bound) {
            case VALUES -> "values";
            case LONG_VALUE -> "long value";
            case DESCRIBED -> "describes";
            case PURL_SLASHES -> "purl slashes";
            case REF_PROBES -> "dependency references";
            case PURL_HASHES -> "purl hashes";
        };
    }

    /**
     * Keeps the upload's places in the gate until its request is over (amendment A10, review ruling R6). Spring runs a
     * request's destruction callbacks once the dispatcher servlet has written the answer, also when the upload
     * failed. The permit then deletes the parts' temporary files and frees the places: Spring's lazy multipart
     * request never deletes them, and Tomcat does only when it recycles the request, after the places would be free.
     * Should the callback not be taken, the places are freed at once.
     */
    private static void holdUntilTheRequestEnds(UploadGate.Permit permit) {
        try {
            RequestContextHolder.currentRequestAttributes()
                    .registerDestructionCallback(PERMIT, permit::close, RequestAttributes.SCOPE_REQUEST);
        } catch (RuntimeException e) {
            permit.close();
            throw e;
        }
    }

    /** True for {@code multipart/form-data} with any parameters; parameter values are Tomcat's to check. */
    private static boolean isMultipartFormData(String contentType) {
        if (contentType == null) {
            return false;
        }
        try {
            return MediaType.MULTIPART_FORM_DATA.equalsTypeAndSubtype(MediaType.parseMediaType(contentType));
        } catch (InvalidMediaTypeException e) {
            return false;
        }
    }

    /**
     * Reads the body and returns its parts by name. Each name must be {@code metadata}, {@code sbom} or
     * {@code report}, at most once; {@code metadata} and {@code sbom} are required.
     *
     * <p>The Servlet API says how {@code getParts} fails: {@link IllegalStateException} for a body over
     * {@code max-request-size} or a part over {@code max-file-size} (Tomcat also uses it for its limits on the number
     * of parts, part headers and form fields), {@link IOException} or {@link ServletException} for a body that is
     * not well-formed {@code multipart/form-data}. Their messages can quote the request, so they go no further. On a
     * failure the parser has deleted its temporary files itself; once the parts are read, {@code permit} deletes them
     * when the request ends.
     */
    private static Map<String, Part> parts(HttpServletRequest request, UploadGate.Permit permit) {
        Collection<Part> all;
        try {
            all = request.getParts();
        } catch (IllegalStateException e) {
            log.warn("ingest: the parts could not be read ({}); answered too_large", classes(e));
            throw new IngestException(IngestError.TOO_LARGE, null,
                    "the upload is over the server's limits on its size or on its number of parts");
        } catch (IOException | ServletException e) {
            log.warn("ingest: the parts could not be read ({}); answered not_multipart", classes(e));
            throw new IngestException(IngestError.NOT_MULTIPART);
        }
        permit.deleteOnClose(all);
        Map<String, Part> byName = new HashMap<>();
        for (Part part : all) {
            String name = part.getName();
            if (name == null || !PART_NAMES.contains(name)) {
                throw new IngestException(IngestError.UNKNOWN_PART);
            }
            if (byName.putIfAbsent(name, part) != null) {
                throw new IngestException(IngestError.UNKNOWN_PART, null,
                        "each of the parts metadata, sbom and report may be sent only once");
            }
        }
        if (!byName.containsKey(METADATA)) {
            throw new IngestException(IngestError.METADATA_MISSING);
        }
        if (!byName.containsKey(SBOM)) {
            throw new IngestException(IngestError.SBOM_MISSING);
        }
        return byName;
    }

    /** Most causes named in a log line after the exception itself. */
    private static final int MAX_CAUSES = 5;

    /**
     * The class names of a failure and of its causes, nearest first, as {@code A <- B <- C}. Never a message, which
     * can quote the request. The walk stops at a cycle and after {@link #MAX_CAUSES} causes.
     */
    private static String classes(Throwable failure) {
        Set<Throwable> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        StringBuilder names = new StringBuilder(failure.getClass().getName());
        seen.add(failure);
        Throwable cause = failure.getCause();
        for (int i = 0; i < MAX_CAUSES && cause != null && seen.add(cause); i++) {
            names.append(" <- ").append(cause.getClass().getName());
            cause = cause.getCause();
        }
        return names.toString();
    }

    /** Ruling 10: the size the server already knows, checked before the part's bytes are read. */
    private static void requireWithinCap(String name, Part part, long cap) {
        if (part != null && part.getSize() > cap) {
            throw new IngestException(IngestError.TOO_LARGE, null,
                    "the " + name + " part is larger than its cap of " + cap + " bytes");
        }
    }

    /** The part's bytes, or null for a part that was not sent. */
    private static byte[] read(Part part) throws IOException {
        if (part == null) {
            return null;
        }
        try (InputStream in = part.getInputStream()) {
            return in.readAllBytes();
        }
    }

    /** The contract's success body, its members in the contract's order. */
    private static Map<String, Object> body(DeployReceipt receipt) {
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("seq", receipt.evidenceSeq());
        evidence.put("hash", receipt.evidenceHash());
        Map<String, Object> sbom = new LinkedHashMap<>();
        sbom.put("sha256", receipt.sbomSha256());
        sbom.put("format", receipt.sbomFormat());
        sbom.put("components", receipt.components());
        sbom.put("componentsWithPurl", receipt.componentsWithPurl());
        Map<String, Object> report = null;
        if (receipt.reportSha256() != null) {
            report = new LinkedHashMap<>();
            report.put("sha256", receipt.reportSha256());
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("uploadVersion", 1);
        body.put("deploy", receipt.deployId().toString());
        body.put("service", receipt.serviceId().toString());
        body.put("receivedAt", RECEIVED_AT.format(receipt.receivedAt()));
        body.put("evidence", evidence);
        body.put("sbom", sbom);
        body.put("report", report);
        body.put("gapsRecorded", receipt.gapsRecorded());
        return body;
    }
}
