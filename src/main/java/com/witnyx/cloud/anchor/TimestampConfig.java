package com.witnyx.cloud.anchor;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.stream.Stream;

/** Builds one RFC 3161 client per configured timestamp provider (rulings 8 and 9). */
@Configuration(proxyBeanMethods = false)
public class TimestampConfig {

    /** How long a provider has to send the response headers, and again the body. */
    static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(30);

    static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);

    /**
     * The clients, primary first, then the fallbacks in configuration order; empty when no provider is configured.
     * They share one HTTP/1.1 client that never follows redirects: on a plain {@code http} URL a client left at
     * HTTP/2 offers an h2c upgrade, which some providers mishandle. Every provider has a {@code trust-pem} file
     * ({@link AnchorProperties.Provider} refuses one without). Each file is read once, here: its certificates
     * become the client's trust anchors, and the same bytes travel with the client so each anchor stores exactly
     * what checked its token. The demo replaces them with its own authority's client (plan M9c, ruling M9c-1).
     *
     * @throws UncheckedIOException     when a {@code trust-pem} file cannot be read
     * @throws IllegalArgumentException when a {@code trust-pem} file holds no certificate or something else
     */
    @Bean
    @Profile("!demo")
    List<ConfiguredTimestampClient> timestampClients(AnchorProperties properties, Clock clock) {
        HttpClient http = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(CONNECT_TIMEOUT)
                .build();
        SecureRandom random = new SecureRandom();
        return Stream.concat(
                        properties.providers().stream().filter(AnchorProperties.Provider::isPrimary),
                        properties.providers().stream().filter(provider -> !provider.isPrimary()))
                .map(provider -> configure(provider, http, clock, random))
                .toList();
    }

    private static ConfiguredTimestampClient configure(AnchorProperties.Provider provider, HttpClient http,
                                                       Clock clock, SecureRandom random) {
        byte[] trustPem = readTrustPem(provider);
        List<X509Certificate> trustAnchors = certificates(trustPem, provider.name());
        return new ConfiguredTimestampClient(new Rfc3161TimestampClient(provider.name(), provider.url(),
                provider.qualified(), http, REQUEST_TIMEOUT, trustAnchors, clock, random), trustPem);
    }

    /** The bytes of the provider's {@code trust-pem} file. */
    static byte[] readTrustPem(AnchorProperties.Provider provider) {
        try {
            return Files.readAllBytes(provider.trustPem());
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read " + where(provider.name()), e);
        }
    }

    /** Every certificate in {@code pem}, in file order; at least one. */
    static List<X509Certificate> certificates(byte[] pem, String providerName) {
        try {
            List<X509Certificate> certificates = CertificateFactory.getInstance("X.509")
                    .generateCertificates(new ByteArrayInputStream(pem))
                    .stream().map(X509Certificate.class::cast).toList();
            if (certificates.isEmpty()) {
                throw new IllegalArgumentException(where(providerName) + " holds no certificate");
            }
            return certificates;
        } catch (CertificateException e) {
            throw new IllegalArgumentException(where(providerName) + " is not a PEM file of certificates", e);
        }
    }

    private static String where(String providerName) {
        return "trust-pem of timestamp provider " + providerName;
    }
}
