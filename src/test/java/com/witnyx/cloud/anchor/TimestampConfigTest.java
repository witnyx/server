package com.witnyx.cloud.anchor;

import com.witnyx.cloud.anchor.AnchorProperties.Provider;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.TestTimestampAuthority;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;

import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TimestampConfigTest {

    private static final Instant NOW = Instant.parse("2026-11-16T10:05:00Z");
    private static final byte[] DIGEST = new byte[32];

    private final MutableClock clock = new MutableClock(NOW);
    private final TestTimestampAuthority authority = TestTimestampAuthority.start(clock);
    private final TestTimestampAuthority stranger = TestTimestampAuthority.start(clock);

    @TempDir
    Path dir;

    @AfterEach
    void stopAuthorities() {
        authority.close();
        stranger.close();
    }

    @Test
    void ordersThePrimaryFirstThenTheFallbacksInConfigurationOrder() throws Exception {
        Path trust = trustPem();
        List<Provider> providers = List.of(
                new Provider("spare-one", authority.url(), false, "fallback", trust),
                new Provider("main", authority.url(), true, "primary", trust),
                new Provider("spare-two", authority.url(), false, "fallback", trust));

        List<ConfiguredTimestampClient> clients = clients(providers);

        assertThat(clients).extracting(configured -> configured.client().name())
                .containsExactly("main", "spare-one", "spare-two");
        assertThat(clients).extracting(configured -> configured.client().qualified())
                .containsExactly(true, false, false);
        assertThat(clients).allMatch(configured -> configured.client() instanceof Rfc3161TimestampClient);
    }

    @Test
    void noProvidersGiveNoClients() {
        assertThat(clients(List.of())).isEmpty();
    }

    @Test
    void aClientPostsToItsUrlAndChecksTimesAgainstTheClock() throws Exception {
        TimestampClient client = only(new Provider("main", authority.url(), true, "primary", trustPem())).client();

        TimestampResult result = client.timestamp(DIGEST);

        assertThat(authority.requestCount()).isEqualTo(1);
        assertThat(result.provider()).isEqualTo("main");
        assertThat(result.qualified()).isTrue();
        assertThat(result.genTime()).isEqualTo(NOW);
    }

    /**
     * The configured clients speak HTTP/1.1. On a plain {@code http} URL, a JDK client left at its HTTP/2 default
     * offers an h2c upgrade ({@code Upgrade: h2c}), which some timestamp providers mishandle.
     */
    @Test
    void theClientsUseHttp11AndNeverOfferAnUpgrade() throws Exception {
        TimestampClient client = only(new Provider("main", authority.url(), true, "primary", trustPem())).client();

        client.timestamp(DIGEST);

        assertThat(authority.lastRequestHeaders()).isNotEmpty()
                .doesNotContainKey("Upgrade")
                .doesNotContainKey("HTTP2-Settings");
        assertThat(authority.lastRequestHeaders().getOrDefault("Connection", List.of()))
                .noneMatch(value -> value.toLowerCase(Locale.ROOT).contains("upgrade"));
    }

    @Test
    void readsEveryCertificateInTheTrustPem() throws Exception {
        byte[] pem = pem(stranger.certificate(), authority.certificate());
        Path file = Files.write(dir.resolve("two.pem"), pem);

        assertThat(TimestampConfig.certificates(pem, "main"))
                .containsExactly(stranger.certificate(), authority.certificate());
        assertThat(only(new Provider("main", authority.url(), true, "primary", file)).client()
                .timestamp(DIGEST).signerSubject()).isEqualTo(TestTimestampAuthority.SUBJECT);
    }

    @Test
    void keepsTheExactBytesOfTheTrustPem() throws Exception {
        String crlf = new String(pem(authority.certificate()), StandardCharsets.US_ASCII).replace("\n", "\r\n");
        Path file = Files.writeString(dir.resolve("crlf.pem"), crlf, StandardCharsets.US_ASCII);

        ConfiguredTimestampClient configured = only(new Provider("main", authority.url(), true, "primary", file));

        assertThat(configured.trustPem()).isEqualTo(Files.readAllBytes(file));
        assertThat(configured.client().timestamp(DIGEST).signerSubject()).isEqualTo(TestTimestampAuthority.SUBJECT);
    }

    @Test
    void aSignerOutsideTheTrustPemIsUntrusted() throws Exception {
        Path file = Files.write(dir.resolve("stranger.pem"), pem(stranger.certificate()));
        TimestampClient client = only(new Provider("main", authority.url(), true, "primary", file)).client();

        assertThatThrownBy(() -> client.timestamp(DIGEST))
                .isInstanceOfSatisfying(TimestampException.class,
                        e -> assertThat(e.kind()).isEqualTo(TimestampException.Kind.UNTRUSTED));
    }

    @Test
    void refusesAMissingTrustPem() {
        Provider provider = new Provider("main", authority.url(), true, "primary", dir.resolve("missing.pem"));

        assertThatThrownBy(() -> clients(List.of(provider)))
                .isInstanceOf(UncheckedIOException.class)
                .hasMessage("cannot read trust-pem of timestamp provider main");
    }

    @Test
    void refusesATrustPemWithoutCertificates() throws Exception {
        Provider empty = new Provider("main", authority.url(), true, "primary",
                Files.writeString(dir.resolve("empty.pem"), ""));
        Provider text = new Provider("main", authority.url(), true, "primary",
                Files.writeString(dir.resolve("text.pem"), "not a certificate\n"));

        assertThatThrownBy(() -> clients(List.of(empty)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("trust-pem of timestamp provider main holds no certificate");
        assertThatThrownBy(() -> clients(List.of(text)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("trust-pem of timestamp provider main is not a PEM file of certificates");
    }

    /**
     * Ruling 29: one provider without {@code trust-pem} stops start-up, even a fallback beside a primary that has
     * one. It replaces C1's start-up warning.
     */
    @Test
    void aProviderWithoutATrustPemStopsTheApplicationFromStarting() throws Exception {
        new ApplicationContextRunner()
                .withUserConfiguration(AnchorClients.class)
                .withBean(Clock.class, () -> clock)
                .withPropertyValues(
                        "witnyx.anchor.stale-after=PT1H",
                        "witnyx.anchor.fallback-after=PT3H",
                        "witnyx.anchor.attempts=3",
                        "witnyx.anchor.retry-delay=PT20S",
                        "witnyx.anchor.providers[0].name=main",
                        "witnyx.anchor.providers[0].url=" + authority.url(),
                        "witnyx.anchor.providers[0].role=primary",
                        "witnyx.anchor.providers[0].trust-pem=" + trustPem(),
                        "witnyx.anchor.providers[1].name=bare-tsa",
                        "witnyx.anchor.providers[1].url=" + stranger.url(),
                        "witnyx.anchor.providers[1].role=fallback")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessage("witnyx.anchor.providers: provider bare-tsa needs trust-pem");
                });
    }

    @Test
    void refusesAUrlThatIsNotHttp() throws Exception {
        Provider provider = new Provider("main", URI.create("ftp://tsa.example.test/"), true, "primary", trustPem());

        assertThatThrownBy(() -> clients(List.of(provider)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a timestamp provider URL is http or https with a host");
    }

    private List<ConfiguredTimestampClient> clients(List<Provider> providers) {
        AnchorProperties properties = new AnchorProperties(
                true, "-", Duration.ofHours(1), Duration.ofHours(3), 3, Duration.ofSeconds(20), providers);
        return new TimestampConfig().timestampClients(properties, clock);
    }

    private ConfiguredTimestampClient only(Provider primary) {
        return clients(List.of(primary)).getFirst();
    }

    /** A PEM file holding the authority's certificate. */
    private Path trustPem() throws Exception {
        return Files.write(dir.resolve("authority.pem"), pem(authority.certificate()));
    }

    /** The anchor configuration and the client factory, as the application wires them. */
    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(AnchorProperties.class)
    @Import(TimestampConfig.class)
    static class AnchorClients {
    }

    /** The certificates as PEM, the way {@code openssl x509 -outform PEM} writes them. */
    static byte[] pem(X509Certificate... certificates) throws Exception {
        Base64.Encoder base64 = Base64.getMimeEncoder(64, new byte[] {'\n'});
        StringBuilder text = new StringBuilder();
        for (X509Certificate certificate : certificates) {
            text.append("-----BEGIN CERTIFICATE-----\n")
                    .append(base64.encodeToString(certificate.getEncoded()))
                    .append("\n-----END CERTIFICATE-----\n");
        }
        return text.toString().getBytes(StandardCharsets.US_ASCII);
    }
}
