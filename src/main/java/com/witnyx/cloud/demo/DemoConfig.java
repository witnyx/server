package com.witnyx.cloud.demo;

import com.witnyx.cloud.anchor.ConfiguredTimestampClient;
import com.witnyx.cloud.anchor.Rfc3161TimestampClient;
import com.witnyx.cloud.archiver.ArchiverProperties;
import com.witnyx.cloud.feeds.FeedFetcher;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

import java.net.URI;
import java.net.http.HttpClient;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.List;

/**
 * The demo's beans (plan M9c, ruling M9c-1). The server's own fetcher answers from the recording inside the jar
 * (ruling M9c-6), and its one timestamp client is a real RFC 3161 client of the authority inside the app (ruling
 * M9c-5). The production fetcher and timestamp clients are left out of the {@code demo} profile, so these replace
 * them and nothing calls out.
 */
@Configuration(proxyBeanMethods = false)
@Profile("demo")
public class DemoConfig {

    /** As the production fetcher's. */
    static final Duration FETCH_TIMEOUT = Duration.ofSeconds(60);

    /** As the production timestamp clients': for the answer's headers, and again for its body. */
    static final Duration TIMESTAMP_TIMEOUT = Duration.ofSeconds(30);

    /** As the production timestamp clients'. */
    static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);

    @Bean
    FeedSnapshot demoFeedSnapshot() {
        return FeedSnapshot.load(DemoConfig.class.getClassLoader(), FeedSnapshot.LOCATION);
    }

    @Bean
    ReplayHttpClient replayHttpClient(FeedSnapshot snapshot) {
        return new ReplayHttpClient(snapshot);
    }

    /** The server's fetcher on the replay: the archiver and the ledger read the recording through it. */
    @Bean
    FeedFetcher demoFeedFetcher(ReplayHttpClient replay, ArchiverProperties properties) {
        return new FeedFetcher(replay, properties.userAgent(), FETCH_TIMEOUT, false);
    }

    /** This start's code, held only here, in memory. */
    @Bean
    DemoSignInCode demoSignInCode() {
        return DemoSignInCode.random(new SecureRandom());
    }

    @Bean
    DemoTimestampAuthority demoTimestampAuthority(Clock clock) {
        return new DemoTimestampAuthority(clock);
    }

    /**
     * One client, {@code demo-tsa}, that posts to the authority on the app's own port, not qualified, with the
     * authority's certificate as its only trust anchor; each anchor stores that certificate as its trust bundle. Its
     * HTTP client is the production one's: HTTP/1.1, no redirects.
     */
    @Bean
    List<ConfiguredTimestampClient> demoTimestampClients(DemoTimestampAuthority authority, Clock clock,
                                                         @Value("${server.port:8080}") int port) {
        HttpClient http = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(CONNECT_TIMEOUT)
                .build();
        Rfc3161TimestampClient client = new Rfc3161TimestampClient(DemoTimestampAuthority.PROVIDER_NAME,
                URI.create("http://127.0.0.1:" + port + DemoTimestampController.PATH), false, http, TIMESTAMP_TIMEOUT,
                List.of(authority.certificate()), clock, new SecureRandom());
        return List.of(new ConfiguredTimestampClient(client, authority.certificatePem()));
    }
}
