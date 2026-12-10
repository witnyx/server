package com.witnyx.cloud.anchor;

import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.TestTimestampAuthority;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampToken;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class Rfc3161TimestampClientTest {

    private static final Instant NOW = Instant.parse("2026-11-16T08:05:00Z");

    private final MutableClock clock = new MutableClock(NOW);
    private TestTimestampAuthority authority;

    @BeforeEach
    void startAuthority() {
        authority = TestTimestampAuthority.start(clock);
    }

    @AfterEach
    void stopAuthority() {
        authority.close();
    }

    @Test
    void returnsAVerifiedTokenForTheDigest() throws Exception {
        byte[] digest = digest("root one");
        Rfc3161TimestampClient client = client(authority.url(), List.of(authority.certificate()), Duration.ofSeconds(5));

        TimestampResult result = client.timestamp(digest);

        assertThat(client.name()).isEqualTo("test-tsa");
        assertThat(client.qualified()).isTrue();
        assertThat(result.provider()).isEqualTo("test-tsa");
        assertThat(result.qualified()).isTrue();
        assertThat(result.genTime()).isEqualTo(NOW);
        assertThat(result.serialNumber()).isEqualTo("1");
        assertThat(result.signerSubject()).isEqualTo(TestTimestampAuthority.SUBJECT);
        TimeStampToken token = new TimeStampToken(new CMSSignedData(result.tokenDer()));
        assertThat(token.getTimeStampInfo().getMessageImprintDigest()).isEqualTo(digest);
        assertThat(token.getTimeStampInfo().getMessageImprintAlgOID()).isEqualTo(NISTObjectIdentifiers.id_sha256);
        assertThat(token.getTimeStampInfo().getGenTime().toInstant()).isEqualTo(NOW);
        assertThat(token.getTimeStampInfo().getSerialNumber()).isEqualTo(BigInteger.ONE);
        assertThat(ASN1Primitive.fromByteArray(result.tokenDer()).getEncoded(ASN1Encoding.DER))
                .isEqualTo(result.tokenDer());
    }

    @Test
    void checksTheSignatureEvenWithoutTrustAnchors() throws Exception {
        TimestampResult result = client(List.of()).timestamp(digest("root"));

        assertThat(result.signerSubject()).isEqualTo(TestTimestampAuthority.SUBJECT);

        authority.tamperSignatureNext();
        assertThat(failure(client(List.of()), digest("root")).kind())
                .isEqualTo(TimestampException.Kind.BAD_SIGNATURE);
    }

    @Test
    void theRequestCarriesASha256ImprintAFreshNonceAndCertReq() throws Exception {
        byte[] digest = digest("root two");
        Rfc3161TimestampClient client = client(List.of(authority.certificate()));

        client.timestamp(digest);
        TimeStampRequest first = authority.lastRequest();
        client.timestamp(digest);
        TimeStampRequest second = authority.lastRequest();

        assertThat(first.getMessageImprintAlgOID()).isEqualTo(NISTObjectIdentifiers.id_sha256);
        assertThat(first.getMessageImprintDigest()).isEqualTo(digest);
        assertThat(first.getCertReq()).isTrue();
        assertThat(first.getNonce()).isNotNull();
        assertThat(first.getNonce().bitLength()).isLessThanOrEqualTo(64);
        assertThat(second.getNonce()).isNotEqualTo(first.getNonce());
    }

    @Test
    void refusesADigestThatIsNot32BytesWithoutARequest() {
        Rfc3161TimestampClient client = client(List.of(authority.certificate()));

        for (byte[] digest : new byte[][] {new byte[0], new byte[31], new byte[33], new byte[64], null}) {
            assertThatThrownBy(() -> client.timestamp(digest))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("a SHA-256 digest is 32 bytes");
        }
        assertThat(authority.requestCount()).isZero();
    }

    @Test
    void aClosedPortIsANetworkFailure() throws IOException {
        URI closed = URI.create("http://127.0.0.1:" + closedPort() + "/tsa");

        TimestampException e = failure(client(closed, List.of(), Duration.ofSeconds(5)), digest("root"));

        assertThat(e.kind()).isEqualTo(TimestampException.Kind.NETWORK);
    }

    @Test
    void noResponseWithinTheTimeoutIsANetworkFailure() {
        authority.stallNext();

        TimestampException e = failure(client(authority.url(), List.of(), Duration.ofMillis(250)), digest("root"));

        assertThat(e.kind()).isEqualTo(TimestampException.Kind.NETWORK);
    }

    @Test
    void anHttpErrorIsHttpStatusForAsManyRequestsAsFailNextSays() throws Exception {
        authority.failNext(2, 503);
        Rfc3161TimestampClient client = client(List.of(authority.certificate()));

        assertThat(failure(client, digest("root")).kind()).isEqualTo(TimestampException.Kind.HTTP_STATUS);
        assertThat(failure(client, digest("root")).kind()).isEqualTo(TimestampException.Kind.HTTP_STATUS);
        assertThat(client.timestamp(digest("root")).serialNumber()).isEqualTo("1");
        assertThat(authority.requestCount()).isEqualTo(3);
    }

    @Test
    void aResponseOverSixtyFourKibibytesIsTooLarge() {
        authority.oversizeNext();

        TimestampException e = failure(client(List.of(authority.certificate())), digest("root"));

        assertThat(e.kind()).isEqualTo(TimestampException.Kind.TOO_LARGE);
    }

    @Test
    void aRejectionIsRejected() {
        authority.rejectNext();

        TimestampException e = failure(client(List.of(authority.certificate())), digest("root"));

        assertThat(e.kind()).isEqualTo(TimestampException.Kind.REJECTED);
    }

    @Test
    void aTokenForAnotherDigestIsABadResponse() {
        authority.corruptImprintNext();

        TimestampException e = failure(client(List.of(authority.certificate())), digest("root"));

        assertThat(e.kind()).isEqualTo(TimestampException.Kind.BAD_RESPONSE);
        assertThat(e.getMessage()).isEqualTo("the token does not answer this request");
    }

    @Test
    void aBodyThatIsNotDerIsABadResponse() {
        authority.notDerNext();

        TimestampException e = failure(client(List.of(authority.certificate())), digest("root"));

        assertThat(e.kind()).isEqualTo(TimestampException.Kind.BAD_RESPONSE);
        assertThat(e.getMessage()).isEqualTo("the response is not a DER timestamp response");
    }

    @Test
    void aTokenWithoutItsSignerCertificateIsABadResponse() {
        authority.omitCertificateNext();

        TimestampException e = failure(client(List.of(authority.certificate())), digest("root"));

        assertThat(e.kind()).isEqualTo(TimestampException.Kind.BAD_RESPONSE);
        assertThat(e.getMessage()).isEqualTo("the token does not carry its signer certificate");
    }

    @Test
    void aTamperedSignatureIsABadSignature() {
        authority.tamperSignatureNext();

        TimestampException e = failure(client(List.of(authority.certificate())), digest("root"));

        assertThat(e.kind()).isEqualTo(TimestampException.Kind.BAD_SIGNATURE);
        assertThat(e.getMessage()).isEqualTo("the token signature does not verify with its signer certificate");
    }

    @Test
    void aStatusOutsideTheIntRangeIsABadResponse() {
        authority.statusOutOfRangeNext();

        TimestampException e = failure(client(List.of(authority.certificate())), digest("root"));

        assertThat(e.kind()).isEqualTo(TimestampException.Kind.BAD_RESPONSE);
        assertThat(e).hasNoCause();
        assertThat(e.getMessage()).doesNotContain(TestTimestampAuthority.MARKER);
    }

    @Test
    void aMalformedCertificateEntryIsABadResponse() {
        authority.malformedCertificateNext();

        TimestampException e = failure(client(List.of(authority.certificate())), digest("root"));

        assertThat(e.kind()).isEqualTo(TimestampException.Kind.BAD_RESPONSE);
        assertThat(e).hasNoCause();
        assertThat(e.getMessage()).doesNotContain(TestTimestampAuthority.MARKER);
    }

    @Test
    void aSignerWithoutTheTimestampingUsageIsABadSignature() {
        authority.signWithoutTimestampingUsageNext();

        TimestampException e = failure(client(List.of()), digest("root"));

        assertThat(e.kind()).isEqualTo(TimestampException.Kind.BAD_SIGNATURE);
        assertThat(e.getMessage()).isEqualTo("the signer certificate lacks the critical timeStamping extended key usage");
    }

    @Test
    void anAuthorityOutsideTheTrustAnchorsIsUntrusted() {
        try (TestTimestampAuthority stranger = TestTimestampAuthority.start(clock)) {
            TimestampException e = failure(client(List.of(stranger.certificate())), digest("root"));

            assertThat(e.kind()).isEqualTo(TimestampException.Kind.UNTRUSTED);
        }
    }

    @Test
    void aSignerIssuedByATrustedCaValidatesWhenTheTokenCarriesTheCaCertificate() throws Exception {
        try (TestTimestampAuthority issued = TestTimestampAuthority.startWithCa(clock)) {
            Rfc3161TimestampClient client = client(issued.url(), List.of(issued.caCertificate()),
                    Duration.ofSeconds(5));

            TimestampResult result = client.timestamp(digest("root"));

            assertThat(result.signerSubject()).isEqualTo(TestTimestampAuthority.SUBJECT);
            assertThat(certificatesIn(result)).containsExactlyInAnyOrder(issued.certificate(), issued.caCertificate());
        }
    }

    @Test
    void aSignerIssuedByATrustedCaValidatesWhenTheTokenCarriesOnlyTheSignerCertificate() throws Exception {
        try (TestTimestampAuthority issued = TestTimestampAuthority.startWithCa(clock)) {
            Rfc3161TimestampClient client = client(issued.url(), List.of(issued.caCertificate()),
                    Duration.ofSeconds(5));
            issued.omitCaCertificateNext();

            TimestampResult result = client.timestamp(digest("root"));

            assertThat(result.signerSubject()).isEqualTo(TestTimestampAuthority.SUBJECT);
            assertThat(certificatesIn(result)).containsExactly(issued.certificate());
        }
    }

    @Test
    void aTokenWithMoreThanEightCertificatesIsUntrusted() throws Exception {
        try (TestTimestampAuthority issued = TestTimestampAuthority.startWithCa(clock)) {
            Rfc3161TimestampClient client = client(issued.url(), List.of(issued.caCertificate()),
                    Duration.ofSeconds(5));
            issued.extraCertificatesNext(7);

            TimestampException e = failure(client, digest("root"));

            assertThat(e.kind()).isEqualTo(TimestampException.Kind.UNTRUSTED);
        }
    }

    @Test
    void aTokenWithExactlyEightCertificatesIsNotRefusedForItsCount() throws Exception {
        try (TestTimestampAuthority issued = TestTimestampAuthority.startWithCa(clock)) {
            Rfc3161TimestampClient client = client(issued.url(), List.of(issued.caCertificate()),
                    Duration.ofSeconds(5));
            issued.extraCertificatesNext(6);

            TimestampResult result = client.timestamp(digest("root"));

            assertThat(certificatesIn(result)).hasSize(8);
        }
    }

    @Test
    void aSignerIssuedByACaIsUntrustedUnderAnUnrelatedRoot() {
        try (TestTimestampAuthority issued = TestTimestampAuthority.startWithCa(clock);
             TestTimestampAuthority unrelated = TestTimestampAuthority.startWithCa(clock)) {
            Rfc3161TimestampClient client = client(issued.url(), List.of(unrelated.caCertificate()),
                    Duration.ofSeconds(5));

            assertThat(failure(client, digest("root")).kind()).isEqualTo(TimestampException.Kind.UNTRUSTED);
            issued.omitCaCertificateNext();
            assertThat(failure(client, digest("root")).kind()).isEqualTo(TimestampException.Kind.UNTRUSTED);
        }
    }

    @Test
    void theCaModeSignerIsIssuedByTheCaAndTheSelfSignedModeHasNoCa() {
        try (TestTimestampAuthority issued = TestTimestampAuthority.startWithCa(clock)) {
            assertThat(issued.certificate().getIssuerX500Principal())
                    .isEqualTo(issued.caCertificate().getSubjectX500Principal())
                    .isNotEqualTo(issued.certificate().getSubjectX500Principal());
            assertThat(issued.caCertificate().getBasicConstraints()).isNotNegative();
        }
        assertThat(authority.certificate().getIssuerX500Principal())
                .isEqualTo(authority.certificate().getSubjectX500Principal());
        assertThatThrownBy(authority::caCertificate).isInstanceOf(IllegalStateException.class);
    }

    @ParameterizedTest
    @ValueSource(ints = {20, -20, 11})
    void aGenTimeMoreThanTenMinutesFromTheClockIsClockSkew(int minutes) {
        authority.genTimeOffset(Duration.ofMinutes(minutes));

        TimestampException e = failure(client(List.of(authority.certificate())), digest("root"));

        assertThat(e.kind()).isEqualTo(TimestampException.Kind.CLOCK_SKEW);
    }

    @ParameterizedTest
    @ValueSource(ints = {10, -10})
    void aGenTimeExactlyTenMinutesFromTheClockIsAccepted(int minutes) throws Exception {
        authority.genTimeOffset(Duration.ofMinutes(minutes));

        TimestampResult result = client(List.of(authority.certificate())).timestamp(digest("root"));

        assertThat(result.genTime()).isEqualTo(NOW.plus(Duration.ofMinutes(minutes)));
    }

    @Test
    void noExceptionMessageCarriesTextFromTheAuthority() {
        Rfc3161TimestampClient client = client(List.of(authority.certificate()));
        Runnable[] failures = {
                () -> authority.failNext(1, 500),
                authority::rejectNext,
                authority::notDerNext,
                authority::corruptImprintNext,
                authority::tamperSignatureNext};
        for (Runnable arrange : failures) {
            arrange.run();
            TimestampException e = failure(client, digest("root"));
            assertThat(e.getMessage()).doesNotContain(TestTimestampAuthority.MARKER);
            assertThat(e).hasNoCause();
        }
    }

    @Test
    void refusesAUrlThatIsNotHttpOrHttpsWithAHost() {
        for (String url : List.of("ftp://127.0.0.1/tsa", "https:///tsa", "/tsa")) {
            assertThatThrownBy(() -> client(URI.create(url), List.of(), Duration.ofSeconds(5)))
                    .as(url)
                    .isInstanceOf(IllegalArgumentException.class);
        }
    }

    @Test
    void refusesAClientThatFollowsRedirects() {
        HttpClient following = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build();

        assertThatThrownBy(() -> new Rfc3161TimestampClient("test-tsa", authority.url(), true, following,
                Duration.ofSeconds(5), List.of(), clock, new SecureRandom()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("the client must not follow redirects");
    }

    private Rfc3161TimestampClient client(List<X509Certificate> trustAnchors) {
        return client(authority.url(), trustAnchors, Duration.ofSeconds(5));
    }

    private Rfc3161TimestampClient client(URI url, List<X509Certificate> trustAnchors, Duration timeout) {
        HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
        return new Rfc3161TimestampClient("test-tsa", url, true, http, timeout, trustAnchors, clock, new SecureRandom());
    }

    /** The certificates the token carries. */
    private static List<X509Certificate> certificatesIn(TimestampResult result) throws Exception {
        JcaX509CertificateConverter converter = new JcaX509CertificateConverter();
        List<X509Certificate> certificates = new ArrayList<>();
        for (X509CertificateHolder holder
                : new TimeStampToken(new CMSSignedData(result.tokenDer())).getCertificates().getMatches(null)) {
            certificates.add(converter.getCertificate(holder));
        }
        return certificates;
    }

    private static TimestampException failure(TimestampClient client, byte[] digest) {
        try {
            TimestampResult result = client.timestamp(digest);
            throw new AssertionError("expected a TimestampException, got a token from " + result.genTime());
        } catch (TimestampException e) {
            return e;
        }
    }

    private static byte[] digest(String text) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static int closedPort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            return socket.getLocalPort();
        }
    }
}
