package com.witnyx.cloud.demo;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.cmp.PKIFailureInfo;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The demo's RFC 3161 timestamp authority (plan M9c, ruling M9c-5): the test timestamp authority made at start. It
 * has an EC P-256 key and a self-signed certificate with the critical extended key usage {@code timeStamping}, valid
 * from a day before the start to a year after. Serials count up from 1 and {@code genTime} is the clock in whole
 * seconds. Only SHA-256 imprints are granted. {@link #respond(byte[])} is safe to call from many threads: it answers
 * one query at a time, since BouncyCastle's token generator shares one signer and one digester between its calls.
 */
public final class DemoTimestampAuthority {

    /** The provider name the demo's timestamp client records with each anchor. */
    public static final String PROVIDER_NAME = "demo-tsa";

    /** The most bytes of a query that the demo's endpoint reads. */
    public static final int MAX_QUERY_BYTES = 4096;

    private static final ASN1ObjectIdentifier POLICY = new ASN1ObjectIdentifier("1.2.3.4.1");
    private static final String SUBJECT = "CN=Witnyx Demo TSA";

    private final Clock clock;
    private final X509Certificate certificate;
    private final TimeStampResponseGenerator responses;
    private final AtomicLong serials = new AtomicLong();

    public DemoTimestampAuthority(Clock clock) {
        this.clock = clock;
        try {
            Instant now = clock.instant();
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair key = generator.generateKeyPair();
            X500Name name = new X500Name(SUBJECT);
            X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name,
                    new BigInteger(64, new SecureRandom()), Date.from(now.minus(Duration.ofDays(1))),
                    Date.from(now.plus(Duration.ofDays(365))), name, key.getPublic());
            builder.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
            this.certificate = new JcaX509CertificateConverter().getCertificate(
                    builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(key.getPrivate())));
            DigestCalculator sha256 = new JcaDigestCalculatorProviderBuilder().build()
                    .get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256));
            TimeStampTokenGenerator tokens = new TimeStampTokenGenerator(
                    new JcaSimpleSignerInfoGeneratorBuilder().build("SHA256withECDSA", key.getPrivate(), certificate),
                    sha256, POLICY);
            tokens.addCertificates(new JcaCertStore(List.of(certificate)));
            this.responses = new TimeStampResponseGenerator(tokens, Set.of(TSPAlgorithms.SHA256.getId()));
        } catch (Exception e) {
            throw new IllegalStateException("could not make the demo timestamp authority", e);
        }
    }

    public X509Certificate certificate() {
        return certificate;
    }

    /** The certificate as PEM, for the anchors' trust bundle. */
    public byte[] certificatePem() {
        try {
            String body = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(certificate.getEncoded());
            return ("-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n")
                    .getBytes(StandardCharsets.US_ASCII);
        } catch (CertificateEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Answers a DER {@code TimeStampReq} with a DER {@code TimeStampResp}. A query that does not parse gets a
     * rejection with {@code badRequest}, and one whose imprint is not SHA-256 a rejection with {@code badAlg}.
     */
    public synchronized byte[] respond(byte[] query) {
        try {
            TimeStampRequest request;
            try {
                request = new TimeStampRequest(query);
            } catch (IOException | RuntimeException e) {
                return responses.generateFailResponse(PKIStatus.REJECTION, PKIFailureInfo.badRequest,
                        "not a timestamp query").getEncoded();
            }
            Date genTime = Date.from(clock.instant().truncatedTo(ChronoUnit.SECONDS));
            return responses.generate(request, BigInteger.valueOf(serials.incrementAndGet()), genTime).getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException("could not answer a timestamp query", e);
        }
    }
}
