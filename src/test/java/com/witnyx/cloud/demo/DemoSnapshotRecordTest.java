package com.witnyx.cloud.demo;

import com.witnyx.cloud.archiver.ArchiverProperties;
import com.witnyx.cloud.feeds.FeedFetcher;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.context.annotation.Profile;
import org.springframework.test.context.TestPropertySource;

import java.net.http.HttpClient;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Records the demo's feeds again (plan M9c, ruling M9c-6). Off unless asked for; it reads the live sources, OSV, NVD
 * and CISA, for about half an hour, mostly NVD's waits without a key:
 * <pre>
 * mvn -o -q verify -Dtest=DemoSnapshotRecordTest -Dwitnyx.demo.record=true -Dsurefire.failIfNoSpecifiedTests=false
 * </pre>
 * The demo starts on a database of its own and seeds it as at every start, with the server's fetcher on a real client
 * that keeps each answer; the test then writes those answers over {@code src/main/resources/demo/feeds}. Then check
 * the recording against the rules (plan M9c, Task 6, step 5) and update {@code demo/SOURCES.md}.
 */
@EnabledIfSystemProperty(named = "witnyx.demo.record", matches = "true")
@TestPropertySource(properties = {"witnyx.ledger.nvd.interval-without-key=PT6.5S", "witnyx.ledger.nvd.api-key="})
class DemoSnapshotRecordTest extends DemoTest {

    @TestConfiguration(proxyBeanMethods = false)
    @Profile("demo")
    static class Recording {

        /** As the production fetcher's client: HTTP/1.1, no redirects, 10 s to connect. */
        @Bean
        RecordingHttpClient recordingHttpClient() {
            return new RecordingHttpClient(HttpClient.newBuilder()
                    .version(HttpClient.Version.HTTP_1_1)
                    .followRedirects(HttpClient.Redirect.NEVER)
                    .connectTimeout(Duration.ofSeconds(10))
                    .build());
        }

        @Bean
        @Primary
        FeedFetcher recordingFeedFetcher(RecordingHttpClient recording, ArchiverProperties properties) {
            return new FeedFetcher(recording, properties.userAgent(), DemoConfig.FETCH_TIMEOUT, false);
        }
    }

    @Autowired
    private RecordingHttpClient recording;

    @Test
    void recordsTheSeedingsRequests() {
        Map<FeedSnapshot.Exchange, byte[]> recorded = recording.recorded();

        FeedSnapshot.write(Path.of("src/main/resources/demo/feeds"), Instant.now().truncatedTo(ChronoUnit.SECONDS),
                recorded);

        assertThat(recorded).isNotEmpty();
        assertThat(recorded.keySet()).as("a failed answer is not replayed as the retry that followed it")
                .allSatisfy(exchange -> assertThat(exchange.status()).as(exchange.url().toString()).isEqualTo(200));
    }
}
