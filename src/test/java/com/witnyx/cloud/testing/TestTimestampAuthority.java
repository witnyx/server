package com.witnyx.cloud.testing;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cmp.PKIFailureInfo;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.asn1.cmp.PKIStatusInfo;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.cms.Time;
import org.bouncycastle.asn1.ess.ESSCertIDv2;
import org.bouncycastle.asn1.ess.SigningCertificateV2;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.tsp.MessageImprint;
import org.bouncycastle.asn1.tsp.TSTInfo;
import org.bouncycastle.asn1.tsp.TimeStampResp;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;

import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/**
 * An RFC 3161 timestamp authority inside the JVM (ruling 10): BouncyCastle's {@code TimeStampTokenGenerator}
 * behind a loopback {@code HttpServer}, with a fresh EC P-256 key and a self-signed certificate that carries the
 * critical extended key usage {@code timeStamping}. Serial numbers count up from 1, and {@code genTime} is the
 * authority's clock (plus {@link #genTimeOffset}) in whole seconds.
 *
 * <p>{@link #startWithCa(Clock)} instead signs with a certificate issued by a separate test certificate authority,
 * as real providers do, so a client can be given the CA certificate alone as its trust anchor. Its tokens carry
 * the signer certificate and the CA certificate, unless {@link #omitCaCertificateNext()} says otherwise.
 *
 * <p>The {@code ...Next()} switches change only the next response. Every text the authority sends on its own
 * (error bodies, the rejection's status string, the non-DER body) contains {@link #MARKER}, so a test can check
 * that none of it reaches an exception message.
 */
public final class TestTimestampAuthority implements AutoCloseable {

    /** The subject of the authority's certificate, as RFC 2253 writes it. */
    public static final String SUBJECT = "CN=Witnyx Test TSA";

    /** Added for the C1 final review: the subject of the CA certificate in {@link #startWithCa(Clock)} mode. */
    public static final String CA_SUBJECT = "CN=Witnyx Test TSA CA";

    /** Appears in every text the authority sends on its own. */
    public static final String MARKER = "TSA-SECRET-TEXT";

    /** The response size limit of {@code Rfc3161TimestampClient}; {@link #oversizeNext()} sends one byte more. */
    public static final int CLIENT_LIMIT = 64 * 1024;

    private static final ASN1ObjectIdentifier POLICY = new ASN1ObjectIdentifier("1.2.3.4.1");

    private enum Next {
        NORMAL, REJECT, CORRUPT_IMPRINT, OVERSIZE, NOT_DER, TAMPER_SIGNATURE, OMIT_CERTIFICATE,
        WITHOUT_TIMESTAMPING_USAGE, STALL,
        STATUS_OUT_OF_RANGE, MALFORMED_CERTIFICATE, OMIT_CA_CERTIFICATE, EXTRA_CERTIFICATES
    }

    private final Clock clock;
    private final X509Certificate caCertificate;
    private final X509Certificate certificate;
    private final KeyPair signerKey;
    private final AtomicInteger extraCertificates = new AtomicInteger();
    private final TimeStampResponseGenerator responses;
    private final TimeStampResponseGenerator responsesWithoutCertificate;
    private final TimeStampResponseGenerator responsesWithoutCaCertificate;
    private final KeyPair plainKey;
    private final X509Certificate plainCertificate;
    private final HttpServer server;
    private final ExecutorService handlers;
    private final CountDownLatch closing = new CountDownLatch(1);
    private final AtomicReference<Next> next = new AtomicReference<>(Next.NORMAL);
    private final AtomicInteger failuresLeft = new AtomicInteger();
    private final AtomicInteger failureStatus = new AtomicInteger(503);
    private final AtomicReference<Duration> genTimeOffset = new AtomicReference<>(Duration.ZERO);
    private final AtomicInteger requests = new AtomicInteger();
    private final AtomicLong serials = new AtomicLong();
    private final AtomicReference<TimeStampRequest> lastRequest = new AtomicReference<>();
    private final AtomicReference<Map<String, List<String>>> lastRequestHeaders = new AtomicReference<>(Map.of());

    private TestTimestampAuthority(Clock clock, boolean withCa) throws Exception {
        this.clock = clock;
        Instant now = clock.instant();
        KeyPair key = newKey();
        this.signerKey = key;
        if (withCa) {
            KeyPair caKey = newKey();
            this.caCertificate = certificateAuthority(caKey, now);
            this.certificate = issuedBy(caKey, caCertificate, key, now);
        } else {
            this.caCertificate = null;
            this.certificate = selfSigned(key, SUBJECT, now, true);
        }
        this.plainKey = newKey();
        this.plainCertificate = selfSigned(plainKey, "CN=Witnyx Test Signer Without Timestamping", now, false);
        this.responses = responseGenerator(key, withCa ? List.of(certificate, caCertificate) : List.of(certificate));
        this.responsesWithoutCertificate = responseGenerator(key, List.of());
        this.responsesWithoutCaCertificate = responseGenerator(key, List.of(certificate));
        this.server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        this.handlers = Executors.newVirtualThreadPerTaskExecutor();
        server.setExecutor(handlers);
        server.createContext("/tsa", this::handle);
        server.start();
    }

    /** An authority on the system clock. */
    public static TestTimestampAuthority start() {
        return start(Clock.systemUTC());
    }

    /** An authority whose {@code genTime} and certificate validity come from {@code clock}. */
    public static TestTimestampAuthority start(Clock clock) {
        return start(clock, false);
    }

    /**
     * Added for the C1 final review: an authority whose signer certificate is issued by a separate test CA
     * ({@link #caCertificate()}); {@code genTime} and both certificates' validity come from {@code clock}.
     */
    public static TestTimestampAuthority startWithCa(Clock clock) {
        return start(clock, true);
    }

    private static TestTimestampAuthority start(Clock clock, boolean withCa) {
        try {
            return new TestTimestampAuthority(clock, withCa);
        } catch (Exception e) {
            throw new IllegalStateException("could not start the test timestamp authority", e);
        }
    }

    public URI url() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/tsa");
    }

    /** The signer certificate: self-signed, or issued by {@link #caCertificate()} in CA mode. */
    public X509Certificate certificate() {
        return certificate;
    }

    /**
     * Added for the C1 final review: the CA certificate that issued the signer certificate.
     *
     * @throws IllegalStateException unless the authority was started with {@link #startWithCa(Clock)}
     */
    public X509Certificate caCertificate() {
        if (caCertificate == null) {
            throw new IllegalStateException("this authority signs with a self-signed certificate; it has no CA");
        }
        return caCertificate;
    }

    /** The next {@code count} requests get {@code httpStatus} with a short text body. */
    public void failNext(int count, int httpStatus) {
        failureStatus.set(httpStatus);
        failuresLeft.set(count);
    }

    /** The next response has the status {@code rejection} and no token. */
    public void rejectNext() {
        next.set(Next.REJECT);
    }

    /** The next token is for a digest that differs from the requested one in its first byte. */
    public void corruptImprintNext() {
        next.set(Next.CORRUPT_IMPRINT);
    }

    /** Added for C1 Task 8: the next response is {@code CLIENT_LIMIT + 1} bytes. */
    public void oversizeNext() {
        next.set(Next.OVERSIZE);
    }

    /** Added for C1 Task 8: the next response is HTTP 200 with a body that is not DER. */
    public void notDerNext() {
        next.set(Next.NOT_DER);
    }

    /** Added for C1 Task 8: the next token's signature has its last byte flipped. */
    public void tamperSignatureNext() {
        next.set(Next.TAMPER_SIGNATURE);
    }

    /** Added for C1 Task 8: the next token carries no certificate, although the request asked for it. */
    public void omitCertificateNext() {
        next.set(Next.OMIT_CERTIFICATE);
    }

    /**
     * Added for C1 Task 8: the next token is validly signed by a second key whose self-signed certificate has no
     * extended key usage. BouncyCastle's {@code TimeStampTokenGenerator} refuses such a certificate, so this token
     * is assembled with {@code CMSSignedDataGenerator}.
     */
    public void signWithoutTimestampingUsageNext() {
        next.set(Next.WITHOUT_TIMESTAMPING_USAGE);
    }

    /** Added for the C1 final review: in CA mode, the next token carries the signer certificate only. */
    public void omitCaCertificateNext() {
        next.set(Next.OMIT_CA_CERTIFICATE);
    }

    /**
     * Added for scan F16: the next token carries {@code count} more self-signed certificates besides the ones it
     * normally carries (the signer, and in CA mode the CA), so a test can build a token with 9 certificates.
     */
    public void extraCertificatesNext(int count) {
        extraCertificates.set(count);
        next.set(Next.EXTRA_CERTIFICATES);
    }

    /** Added for C1 Task 8: the next request gets no response until the authority is closed. */
    public void stallNext() {
        next.set(Next.STALL);
    }

    /** Added for C1 Task 8 fix round 1: the next response is granted-shaped with a status INTEGER of 2^31. */
    public void statusOutOfRangeNext() {
        next.set(Next.STATUS_OUT_OF_RANGE);
    }

    /** Added for C1 Task 8 fix round 1: the next token's certificate set holds an entry that is not a certificate. */
    public void malformedCertificateNext() {
        next.set(Next.MALFORMED_CERTIFICATE);
    }

    /** Shifts every later {@code genTime} by {@code offset} from the authority's clock. */
    public void genTimeOffset(Duration offset) {
        genTimeOffset.set(offset);
    }

    /** Every HTTP request received, including refused ones. */
    public int requestCount() {
        return requests.get();
    }

    /** Added for C1 Task 8: the last request that parsed as a {@code TimeStampReq}, or {@code null}. */
    public TimeStampRequest lastRequest() {
        return lastRequest.get();
    }

    /**
     * Added for the C1 final review: the headers of the last HTTP request received, whatever its outcome; names
     * are looked up ignoring case. Empty before the first request.
     */
    public Map<String, List<String>> lastRequestHeaders() {
        return lastRequestHeaders.get();
    }

    @Override
    public void close() {
        closing.countDown();
        server.stop(0);
        handlers.close();
    }

    private void handle(HttpExchange exchange) throws IOException {
        try {
            requests.incrementAndGet();
            Map<String, List<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
            exchange.getRequestHeaders().forEach((name, values) -> headers.put(name, List.copyOf(values)));
            lastRequestHeaders.set(Collections.unmodifiableMap(headers));
            byte[] query = exchange.getRequestBody().readAllBytes();
            if (failuresLeft.getAndUpdate(n -> Math.max(0, n - 1)) > 0) {
                send(exchange, failureStatus.get(), text("unavailable"));
                return;
            }
            String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
            if (!"POST".equals(exchange.getRequestMethod()) || !"application/timestamp-query".equals(contentType)) {
                send(exchange, 400, text("expected a POST of application/timestamp-query"));
                return;
            }
            TimeStampRequest request = new TimeStampRequest(query);
            lastRequest.set(request);
            Next mode = next.getAndSet(Next.NORMAL);
            if (mode == Next.STALL) {
                closing.await(30, TimeUnit.SECONDS);
                return;
            }
            exchange.getResponseHeaders().set("Content-Type", "application/timestamp-reply");
            send(exchange, 200, reply(mode, request));
        } catch (Exception e) {
            send(exchange, 500, text("internal error"));
        } finally {
            exchange.close();
        }
    }

    private byte[] reply(Next mode, TimeStampRequest request) throws Exception {
        return switch (mode) {
            case NORMAL -> granted(responses, request);
            case REJECT -> responses.generateFailResponse(
                    PKIStatus.REJECTION, PKIFailureInfo.badRequest, "rejected " + MARKER).getEncoded();
            case CORRUPT_IMPRINT -> granted(responses, otherImprint(request));
            case OVERSIZE -> new byte[CLIENT_LIMIT + 1];
            case NOT_DER -> text("not DER");
            case TAMPER_SIGNATURE -> tamperSignature(granted(responses, request));
            case OMIT_CERTIFICATE -> granted(responsesWithoutCertificate, request);
            case WITHOUT_TIMESTAMPING_USAGE -> signedWithoutTimestampingUsage(request);
            case STALL -> throw new IllegalStateException("handled before");
            case STATUS_OUT_OF_RANGE -> statusOutOfRange(request);
            case MALFORMED_CERTIFICATE -> malformedCertificate(request);
            case OMIT_CA_CERTIFICATE -> granted(responsesWithoutCaCertificate, request);
            case EXTRA_CERTIFICATES -> granted(responseGenerator(signerKey, withExtras()), request);
        };
    }

    private List<X509Certificate> withExtras() throws Exception {
        List<X509Certificate> carried = new ArrayList<>(caCertificate == null
                ? List.of(certificate) : List.of(certificate, caCertificate));
        Instant now = clock.instant();
        for (int i = 0; i < extraCertificates.get(); i++) {
            carried.add(selfSigned(newKey(), "CN=Witnyx Test Extra " + i, now, false));
        }
        return carried;
    }

    private byte[] granted(TimeStampResponseGenerator generator, TimeStampRequest request) throws Exception {
        return generator.generateGrantedResponse(request, nextSerial(), genTime()).getEncoded();
    }

    private BigInteger nextSerial() {
        return BigInteger.valueOf(serials.incrementAndGet());
    }

    private Date genTime() {
        return Date.from(clock.instant().plus(genTimeOffset.get()));
    }

    private static TimeStampRequest otherImprint(TimeStampRequest request) {
        byte[] digest = request.getMessageImprintDigest().clone();
        digest[0] ^= 0x01;
        TimeStampRequestGenerator generator = new TimeStampRequestGenerator();
        generator.setCertReq(request.getCertReq());
        return request.getNonce() == null
                ? generator.generate(request.getMessageImprintAlgOID(), digest)
                : generator.generate(request.getMessageImprintAlgOID(), digest, request.getNonce());
    }

    /** Rebuilds a granted response with the last byte of the signer's signature flipped. */
    private static byte[] tamperSignature(byte[] response) throws Exception {
        ContentInfo token = new TimeStampResponse(response).getTimeStampToken().toCMSSignedData().toASN1Structure();
        SignedData signedData = SignedData.getInstance(token.getContent());
        SignerInfo signer = SignerInfo.getInstance(signedData.getSignerInfos().getObjectAt(0));
        byte[] signature = signer.getEncryptedDigest().getOctets().clone();
        signature[signature.length - 1] ^= 0x01;
        SignerInfo tampered = new SignerInfo(signer.getSID(), signer.getDigestAlgorithm(),
                signer.getAuthenticatedAttributes(), signer.getDigestEncryptionAlgorithm(),
                new DEROctetString(signature), signer.getUnauthenticatedAttributes());
        SignedData changed = new SignedData(signedData.getDigestAlgorithms(), signedData.getEncapContentInfo(),
                signedData.getCertificates(), signedData.getCRLs(), new DERSet(tampered));
        return new TimeStampResp(new PKIStatusInfo(PKIStatus.granted),
                new ContentInfo(CMSObjectIdentifiers.signedData, changed)).getEncoded(ASN1Encoding.DER);
    }

    /**
     * A complete, validly signed token whose signer certificate has no extended key usage at all. BouncyCastle
     * 1.87 refuses a token whose signing-time attribute differs from its genTime, so both get the same second.
     */
    private byte[] signedWithoutTimestampingUsage(TimeStampRequest request) throws Exception {
        Date genTime = Date.from(genTime().toInstant().truncatedTo(ChronoUnit.SECONDS));
        TSTInfo info = new TSTInfo(POLICY,
                new MessageImprint(new AlgorithmIdentifier(request.getMessageImprintAlgOID()),
                        request.getMessageImprintDigest()),
                new ASN1Integer(nextSerial()), new ASN1GeneralizedTime(genTime),
                null, null, request.getNonce() == null ? null : new ASN1Integer(request.getNonce()), null, null);
        byte[] certificateHash = MessageDigest.getInstance("SHA-256").digest(plainCertificate.getEncoded());
        ASN1EncodableVector attributes = new ASN1EncodableVector();
        attributes.add(new Attribute(PKCSObjectIdentifiers.id_aa_signingCertificateV2,
                new DERSet(new SigningCertificateV2(new ESSCertIDv2(certificateHash)))));
        attributes.add(new Attribute(CMSAttributes.signingTime, new DERSet(new Time(genTime))));
        AttributeTable signedAttributes = new AttributeTable(attributes);
        CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
        generator.addSignerInfoGenerator(new JcaSimpleSignerInfoGeneratorBuilder()
                .setSignedAttributeGenerator(signedAttributes)
                .build("SHA256withECDSA", plainKey.getPrivate(), plainCertificate));
        generator.addCertificate(new JcaX509CertificateHolder(plainCertificate));
        CMSSignedData signed = generator.generate(
                new CMSProcessableByteArray(PKCSObjectIdentifiers.id_ct_TSTInfo, info.getEncoded(ASN1Encoding.DER)),
                true);
        return new TimeStampResp(new PKIStatusInfo(PKIStatus.granted), signed.toASN1Structure())
                .getEncoded(ASN1Encoding.DER);
    }

    /** A granted token whose PKIStatus INTEGER is 2^31, outside the int range. */
    private byte[] statusOutOfRange(TimeStampRequest request) throws Exception {
        PKIStatusInfo status = PKIStatusInfo.getInstance(
                new org.bouncycastle.asn1.DERSequence(new ASN1Integer(BigInteger.ONE.shiftLeft(31))));
        return new TimeStampResp(status, tokenOf(granted(responses, request))).getEncoded(ASN1Encoding.DER);
    }

    /** A granted token whose certificate set holds an entry that is not a certificate. */
    private byte[] malformedCertificate(TimeStampRequest request) throws Exception {
        SignedData signedData = SignedData.getInstance(tokenOf(granted(responses, request)).getContent());
        SignedData changed = new SignedData(signedData.getDigestAlgorithms(), signedData.getEncapContentInfo(),
                new DERSet(new org.bouncycastle.asn1.DERSequence(new ASN1Integer(1))), signedData.getCRLs(),
                signedData.getSignerInfos());
        return new TimeStampResp(new PKIStatusInfo(PKIStatus.granted),
                new ContentInfo(CMSObjectIdentifiers.signedData, changed)).getEncoded(ASN1Encoding.DER);
    }

    private static ContentInfo tokenOf(byte[] response) throws Exception {
        return new TimeStampResponse(response).getTimeStampToken().toCMSSignedData().toASN1Structure();
    }

    /** Tokens signed with {@code key} as {@link #certificate}, carrying {@code carried} (none when empty). */
    private TimeStampResponseGenerator responseGenerator(KeyPair key, List<X509Certificate> carried)
            throws Exception {
        DigestCalculator sha256 = new JcaDigestCalculatorProviderBuilder().build()
                .get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));
        TimeStampTokenGenerator tokens = new TimeStampTokenGenerator(
                new JcaSimpleSignerInfoGeneratorBuilder().build("SHA256withECDSA", key.getPrivate(), certificate),
                sha256, POLICY);
        if (!carried.isEmpty()) {
            tokens.addCertificates(new JcaCertStore(new ArrayList<>(carried)));
        }
        return new TimeStampResponseGenerator(tokens, TSPAlgorithms.ALLOWED);
    }

    /** A self-signed CA certificate, valid from a day before {@code now} to two years after. */
    private static X509Certificate certificateAuthority(KeyPair caKey, Instant now) throws Exception {
        X500Name name = new X500Name(CA_SUBJECT);
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name, new BigInteger(64, new SecureRandom()),
                Date.from(now.minus(Duration.ofDays(1))), Date.from(now.plus(Duration.ofDays(730))), name,
                caKey.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(caKey.getPrivate())));
    }

    /**
     * The signer certificate {@link #SUBJECT}, issued by the CA: valid from a day before {@code now} to a year after,
     * not a CA, with the critical timeStamping usage.
     */
    private static X509Certificate issuedBy(KeyPair caKey, X509Certificate ca, KeyPair key, Instant now)
            throws Exception {
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(ca, new BigInteger(64, new SecureRandom()),
                Date.from(now.minus(Duration.ofDays(1))), Date.from(now.plus(Duration.ofDays(365))),
                new X500Name(SUBJECT), key.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        builder.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(caKey.getPrivate())));
    }

    private static KeyPair newKey() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    /** Valid from a day before {@code now} to a year after; with or without the critical timeStamping usage. */
    private static X509Certificate selfSigned(KeyPair key, String subject, Instant now, boolean timestamping)
            throws Exception {
        X500Name name = new X500Name(subject);
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name, new BigInteger(64, new SecureRandom()),
                Date.from(now.minus(Duration.ofDays(1))), Date.from(now.plus(Duration.ofDays(365))), name,
                key.getPublic());
        if (timestamping) {
            builder.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        }
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(key.getPrivate())));
    }

    private static byte[] text(String words) {
        return (words + " " + MARKER).getBytes(StandardCharsets.US_ASCII);
    }

    private static void send(HttpExchange exchange, int status, byte[] body) throws IOException {
        exchange.sendResponseHeaders(status, body.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
        }
    }
}
