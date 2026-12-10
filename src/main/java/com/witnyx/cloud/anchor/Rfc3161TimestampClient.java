package com.witnyx.cloud.anchor;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TSPException;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampToken;

import javax.security.auth.x500.X500Principal;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;

/**
 * An RFC 3161 client (spec section 6.2). It sends a SHA-256 imprint with a random 64-bit nonce and
 * {@code certReq = true} as a POST of {@code application/timestamp-query}, reads at most 64 KiB, and accepts the
 * token only after these checks, in this order:
 * <ol>
 *   <li>the status is granted or grantedWithMods ({@code REJECTED} otherwise);</li>
 *   <li>the token answers this request: same imprint and nonce ({@code BAD_RESPONSE});</li>
 *   <li>the signer certificate found in the token has the critical extended key usage {@code id-kp-timeStamping}
 *       ({@code BAD_SIGNATURE}; a token without its signer certificate is {@code BAD_RESPONSE});</li>
 *   <li>the token signature verifies with that certificate ({@code BAD_SIGNATURE});</li>
 *   <li>when trust anchors are configured, the signer certificate chains to one of them, without revocation
 *       checking ({@code UNTRUSTED});</li>
 *   <li>{@code genTime} is at most 10 minutes from the clock ({@code CLOCK_SKEW}).</li>
 * </ol>
 * Checks 3 to 5 are those of {@link TimestampTokens}, which the evidence integrity check makes again later.
 * Plain {@code http} is allowed because the token's signature carries the integrity. Redirects are never
 * followed. Exception messages are fixed text: never the response, a header or a lower-level message.
 */
public final class Rfc3161TimestampClient implements TimestampClient {

    /** The largest response read. A token with a short certificate chain is a few KiB. */
    public static final int MAX_RESPONSE_BYTES = 64 * 1024;

    /** The largest accepted distance between the token's {@code genTime} and this server's clock. */
    public static final Duration MAX_CLOCK_SKEW = Duration.ofMinutes(10);

    private final String name;
    private final URI url;
    private final boolean qualified;
    private final HttpClient http;
    private final Duration timeout;
    private final Set<TrustAnchor> trustAnchors;
    private final Clock clock;
    private final SecureRandom random;

    /**
     * {@code url} is {@code http} or {@code https} with a host; {@code http} must not follow redirects;
     * {@code timeout} applies to the response headers and again to the body; an empty {@code trustAnchors} skips
     * the chain check but not the signature check.
     */
    public Rfc3161TimestampClient(String name, URI url, boolean qualified, HttpClient http, Duration timeout,
                                  List<X509Certificate> trustAnchors, Clock clock, SecureRandom random) {
        this.name = Objects.requireNonNull(name, "name");
        this.url = Objects.requireNonNull(url, "url");
        this.qualified = qualified;
        this.http = Objects.requireNonNull(http, "http");
        this.timeout = Objects.requireNonNull(timeout, "timeout");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.random = Objects.requireNonNull(random, "random");
        String scheme = url.getScheme() == null ? "" : url.getScheme().toLowerCase(Locale.ROOT);
        if (!(scheme.equals("http") || scheme.equals("https")) || url.getHost() == null) {
            throw new IllegalArgumentException("a timestamp provider URL is http or https with a host");
        }
        if (http.followRedirects() != HttpClient.Redirect.NEVER) {
            throw new IllegalArgumentException("the client must not follow redirects");
        }
        this.trustAnchors = trustAnchors.stream()
                .map(certificate -> new TrustAnchor(certificate, null))
                .collect(Collectors.toUnmodifiableSet());
    }

    @Override
    public String name() {
        return name;
    }

    @Override
    public boolean qualified() {
        return qualified;
    }

    @Override
    public TimestampResult timestamp(byte[] sha256Digest) throws TimestampException {
        if (sha256Digest == null || sha256Digest.length != 32) {
            throw new IllegalArgumentException("a SHA-256 digest is 32 bytes");
        }
        TimeStampRequestGenerator generator = new TimeStampRequestGenerator();
        generator.setCertReq(true);
        TimeStampRequest request = generator.generate(TSPAlgorithms.SHA256, sha256Digest, new BigInteger(64, random));
        TimeStampResponse response = parse(post(request));
        try {
            return check(request, response);
        } catch (RuntimeException e) {
            // BouncyCastle throws unchecked exceptions for out-of-range or malformed fields that parsing accepted.
            throw new TimestampException(TimestampException.Kind.BAD_RESPONSE,
                    "the response could not be checked as a timestamp response");
        }
    }

    /** The checks after parsing, in the order the class documents. Unchecked failures are mapped by the caller. */
    private TimestampResult check(TimeStampRequest request, TimeStampResponse response) throws TimestampException {
        if (response.getStatus() != PKIStatus.GRANTED && response.getStatus() != PKIStatus.GRANTED_WITH_MODS) {
            throw new TimestampException(TimestampException.Kind.REJECTED,
                    "the provider did not grant the request (status " + response.getStatus() + ")");
        }
        TimeStampToken token = answerTo(request, response);
        X509Certificate signer = signerCertificate(token);
        requireValidSignature(token, signer);
        if (!trustAnchors.isEmpty()) {
            requireTrusted(signer, token);
        }
        Instant genTime = token.getTimeStampInfo().getGenTime().toInstant();
        if (Duration.between(clock.instant(), genTime).abs().compareTo(MAX_CLOCK_SKEW) > 0) {
            throw new TimestampException(TimestampException.Kind.CLOCK_SKEW,
                    "the token time is more than " + MAX_CLOCK_SKEW.toMinutes() + " minutes from this server's clock");
        }
        return new TimestampResult(name, qualified, der(token), genTime,
                token.getTimeStampInfo().getSerialNumber().toString(),
                signer.getSubjectX500Principal().getName(X500Principal.RFC2253));
    }

    private byte[] post(TimeStampRequest request) throws TimestampException {
        HttpRequest httpRequest = HttpRequest.newBuilder(url)
                .timeout(timeout)
                .header("Content-Type", "application/timestamp-query")
                .header("Accept", "application/timestamp-reply")
                .POST(HttpRequest.BodyPublishers.ofByteArray(encoded(request)))
                .build();
        HttpResponse<InputStream> response;
        try {
            response = http.send(httpRequest, HttpResponse.BodyHandlers.ofInputStream());
        } catch (HttpTimeoutException e) {
            throw noResponse();
        } catch (IOException e) {
            throw network(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new TimestampException(TimestampException.Kind.NETWORK, "interrupted while waiting for the provider");
        }
        InputStream body = response.body();
        try {
            int status = response.statusCode();
            if (status < 200 || status > 299) {
                throw new TimestampException(TimestampException.Kind.HTTP_STATUS, "HTTP status " + status);
            }
            return readCapped(body);
        } finally {
            closeQuietly(body);
        }
    }

    /** Reads at most the cap plus one byte; a watchdog closes the stream when the body stalls past the timeout. */
    private byte[] readCapped(InputStream body) throws TimestampException {
        AtomicBoolean timedOut = new AtomicBoolean();
        CompletableFuture<Void> watchdog = CompletableFuture.runAsync(() -> {
            timedOut.set(true);
            closeQuietly(body);
        }, CompletableFuture.delayedExecutor(timeout.toMillis(), TimeUnit.MILLISECONDS));
        try {
            byte[] bytes = body.readNBytes(MAX_RESPONSE_BYTES);
            if (body.read() != -1) {
                throw new TimestampException(TimestampException.Kind.TOO_LARGE,
                        "the response is larger than " + MAX_RESPONSE_BYTES + " bytes");
            }
            return bytes;
        } catch (IOException e) {
            throw timedOut.get() ? noResponse() : network(e);
        } finally {
            watchdog.cancel(false);
        }
    }

    private static TimeStampResponse parse(byte[] reply) throws TimestampException {
        try {
            return new TimeStampResponse(reply);
        } catch (TSPException | IOException | RuntimeException e) {
            // BouncyCastle's ASN.1 parser also throws unchecked exceptions on malformed input.
            throw new TimestampException(TimestampException.Kind.BAD_RESPONSE,
                    "the response is not a DER timestamp response");
        }
    }

    /** Check 2: the token's imprint and nonce match the request. */
    private static TimeStampToken answerTo(TimeStampRequest request, TimeStampResponse response)
            throws TimestampException {
        TimestampException wrongAnswer = new TimestampException(TimestampException.Kind.BAD_RESPONSE,
                "the token does not answer this request");
        try {
            response.validate(request);
        } catch (TSPException e) {
            throw wrongAnswer;
        }
        TimeStampToken token = response.getTimeStampToken();
        if (token == null) {
            throw wrongAnswer;
        }
        return token;
    }

    private static X509Certificate signerCertificate(TimeStampToken token) throws TimestampException {
        Optional<X509Certificate> signer;
        try {
            signer = TimestampTokens.signerCertificate(token);
        } catch (CertificateException e) {
            throw new TimestampException(TimestampException.Kind.BAD_RESPONSE,
                    "the signer certificate cannot be read");
        }
        if (signer.isEmpty()) {
            throw new TimestampException(TimestampException.Kind.BAD_RESPONSE,
                    "the token does not carry its signer certificate");
        }
        return signer.get();
    }

    /** Checks 3 and 4, in that order, made by {@link TimestampTokens#checkSignature}. */
    private static void requireValidSignature(TimeStampToken token, X509Certificate signer) throws TimestampException {
        TimestampTokens.SignatureCheck check = TimestampTokens.checkSignature(token, signer);
        if (check == TimestampTokens.SignatureCheck.NO_TIMESTAMPING_USAGE) {
            throw new TimestampException(TimestampException.Kind.BAD_SIGNATURE,
                    "the signer certificate lacks the critical timeStamping extended key usage");
        }
        if (check != TimestampTokens.SignatureCheck.VALID) {
            throw new TimestampException(TimestampException.Kind.BAD_SIGNATURE,
                    "the token signature does not verify with its signer certificate");
        }
    }

    /** Check 5: PKIX path to a trust anchor at the clock's time, revocation checking off. */
    private void requireTrusted(X509Certificate signer, TimeStampToken token) throws TimestampException {
        if (!TimestampTokens.chainsTo(signer, token, trustAnchors, clock.instant())) {
            throw new TimestampException(TimestampException.Kind.UNTRUSTED,
                    "the signer certificate does not chain to a configured trust anchor");
        }
    }

    private static byte[] der(TimeStampToken token) {
        try {
            return token.getEncoded(ASN1Encoding.DER);
        } catch (IOException e) {
            throw new UncheckedIOException("re-encoding a parsed token in memory failed", e);
        }
    }

    private static byte[] encoded(TimeStampRequest request) {
        try {
            return request.getEncoded();
        } catch (IOException e) {
            throw new UncheckedIOException("encoding a request in memory failed", e);
        }
    }

    private TimestampException noResponse() {
        return new TimestampException(TimestampException.Kind.NETWORK, "no complete response within " + timeout);
    }

    /** Names the exception class only: JDK messages can quote the provider's status line or headers. */
    private static TimestampException network(IOException e) {
        return new TimestampException(TimestampException.Kind.NETWORK,
                "network error (" + e.getClass().getSimpleName() + ")");
    }

    private static void closeQuietly(InputStream in) {
        try {
            in.close();
        } catch (IOException ignored) {
            // nothing more to release
        }
    }
}
