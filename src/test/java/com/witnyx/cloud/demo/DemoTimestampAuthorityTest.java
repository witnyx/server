package com.witnyx.cloud.demo;

import com.sun.net.httpserver.HttpServer;
import com.witnyx.cloud.anchor.Rfc3161TimestampClient;
import com.witnyx.cloud.anchor.TimestampResult;
import org.bouncycastle.asn1.cmp.PKIFailureInfo;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.junit.jupiter.api.Test;

import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.math.BigInteger;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;

/** The demo's RFC 3161 timestamp authority (plan M9c, ruling M9c-5). */
class DemoTimestampAuthorityTest {

    private static final Instant NOW = Instant.parse("2026-12-05T10:15:30.789Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

    private final DemoTimestampAuthority authority = new DemoTimestampAuthority(CLOCK);

    @Test
    void aQueryGetsAGrantedTokenForItsImprint() throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest("hello".getBytes());
        TimeStampRequest query = new TimeStampRequestGenerator().generate(TSPAlgorithms.SHA256, digest);

        TimeStampResponse first = new TimeStampResponse(authority.respond(query.getEncoded()));
        TimeStampResponse second = new TimeStampResponse(authority.respond(query.getEncoded()));

        assertThat(first.getStatus()).isEqualTo(PKIStatus.GRANTED);
        assertThat(first.getTimeStampToken().getTimeStampInfo().getMessageImprintDigest()).isEqualTo(digest);
        assertThat(first.getTimeStampToken().getTimeStampInfo().getGenTime().toInstant())
                .isEqualTo(Instant.parse("2026-12-05T10:15:30Z"));
        assertThat(first.getTimeStampToken().getTimeStampInfo().getSerialNumber()).isEqualTo(java.math.BigInteger.ONE);
        assertThat(second.getTimeStampToken().getTimeStampInfo().getSerialNumber())
                .isEqualTo(java.math.BigInteger.TWO);
    }

    @Test
    void theRealClientAcceptsItsTokens() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        server.createContext("/tsa", exchange -> {
            byte[] reply = authority.respond(exchange.getRequestBody().readAllBytes());
            exchange.getResponseHeaders().set("Content-Type", "application/timestamp-reply");
            exchange.sendResponseHeaders(200, reply.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(reply);
            }
        });
        server.start();
        try {
            Rfc3161TimestampClient client = new Rfc3161TimestampClient(DemoTimestampAuthority.PROVIDER_NAME,
                    URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/tsa"), false,
                    HttpClient.newHttpClient(), Duration.ofSeconds(5), List.of(authority.certificate()), CLOCK,
                    new SecureRandom());

            TimestampResult result = client.timestamp(new byte[32]);

            assertThat(result).isNotNull();
            assertThat(client.name()).isEqualTo("demo-tsa");
        } finally {
            server.stop(0);
        }
    }

    /**
     * Tomcat calls the authority from many request threads at once, and BouncyCastle's token generator shares one
     * signer and one digester between its calls: each concurrent query still gets a granted token, for its own
     * imprint, that verifies against the certificate.
     */
    @Test
    void concurrentQueriesEachGetATokenThatVerifies() throws Exception {
        int threads = 8;
        int queriesEach = 25;
        SignerInformationVerifier verifier = new JcaSimpleSignerInfoVerifierBuilder().build(authority.certificate());
        CountDownLatch start = new CountDownLatch(1);
        List<Future<List<BigInteger>>> results = new ArrayList<>();
        try (ExecutorService pool = Executors.newFixedThreadPool(threads)) {
            for (int t = 0; t < threads; t++) {
                String thread = Integer.toString(t);
                results.add(pool.submit(() -> {
                    start.await();
                    List<BigInteger> serials = new ArrayList<>();
                    for (int i = 0; i < queriesEach; i++) {
                        byte[] digest = MessageDigest.getInstance("SHA-256")
                                .digest((thread + "/" + i).getBytes(StandardCharsets.US_ASCII));
                        TimeStampRequest query = new TimeStampRequestGenerator().generate(TSPAlgorithms.SHA256, digest);
                        TimeStampResponse response = new TimeStampResponse(authority.respond(query.getEncoded()));
                        response.validate(query);
                        response.getTimeStampToken().validate(verifier);
                        serials.add(response.getTimeStampToken().getTimeStampInfo().getSerialNumber());
                    }
                    return serials;
                }));
            }
            start.countDown();
        }

        List<BigInteger> serials = new ArrayList<>();
        for (Future<List<BigInteger>> result : results) {
            serials.addAll(result.get());
        }
        assertThat(serials).hasSize(threads * queriesEach).doesNotHaveDuplicates();
    }

    @Test
    void aMalformedQueryIsRejected() throws Exception {
        TimeStampResponse response = new TimeStampResponse(authority.respond(new byte[] {1, 2, 3}));

        assertThat(response.getStatus()).isEqualTo(PKIStatus.REJECTION);
        assertThat(response.getFailInfo().intValue()).isEqualTo(PKIFailureInfo.badRequest);
    }

    @Test
    void aNonSha256ImprintIsRejectedAsBadAlg() throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-512").digest("hello".getBytes());
        TimeStampRequest query = new TimeStampRequestGenerator().generate(TSPAlgorithms.SHA512, digest);

        TimeStampResponse response = new TimeStampResponse(authority.respond(query.getEncoded()));

        assertThat(response.getStatus()).isEqualTo(PKIStatus.REJECTION);
        assertThat(response.getFailInfo().intValue()).isEqualTo(PKIFailureInfo.badAlg);
    }

    @Test
    void theCertificateIsForTimestampingOnly() throws Exception {
        X509Certificate certificate = authority.certificate();

        assertThat(certificate.getExtendedKeyUsage()).containsExactly("1.3.6.1.5.5.7.3.8");
        assertThat(certificate.getCriticalExtensionOIDs()).contains("2.5.29.37");
        assertThat(certificate.getNotBefore().toInstant()).isEqualTo(NOW.minus(Duration.ofDays(1)).truncatedTo(java.time.temporal.ChronoUnit.SECONDS));
        assertThat(certificate.getNotAfter().toInstant()).isEqualTo(NOW.plus(Duration.ofDays(365)).truncatedTo(java.time.temporal.ChronoUnit.SECONDS));
        assertThat(new String(authority.certificatePem())).startsWith("-----BEGIN CERTIFICATE-----");
    }
}
