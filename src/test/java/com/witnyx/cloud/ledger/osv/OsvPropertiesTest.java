package com.witnyx.cloud.ledger.osv;

import com.witnyx.cloud.feeds.FeedFetcher;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** {@code witnyx.ledger.osv}: the daily OSV snapshot's base and limits (rulings 14 and 18). */
class OsvPropertiesTest {

    private static final URI OSV = URI.create("https://api.osv.dev");
    private static final long MAX_BYTES = 33_554_432L;

    @Test
    void theProductionDefaultsBind() throws IOException {
        assertThat(bind("application.yml")).isEqualTo(new OsvProperties(true, OSV, 1000, 10, 20000, MAX_BYTES));
    }

    @Test
    void theTestProfileKeepsItEnabledOnAnUnreachableLoopbackBase() throws IOException {
        assertThat(bind("application-test.yml", "application.yml")).isEqualTo(
                new OsvProperties(true, URI.create("http://127.0.0.1:1"), 1000, 10, 20000, MAX_BYTES));
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://api.osv.dev", "https://api.osv.dev/", "HTTPS://api.osv.dev",
            "https://osv.example.eu:8443/proxy", "http://127.0.0.1:8080"})
    void anAbsoluteHttpOrHttpsBaseWithAHostIsAccepted(String base) {
        assertThat(properties(URI.create(base), 1000, 10, 20000, MAX_BYTES).base()).isEqualTo(URI.create(base));
    }

    @ParameterizedTest
    @ValueSource(strings = {"api.osv.dev", "/v1", "ftp://api.osv.dev", "file:///etc/passwd", "https:///v1",
            "https://user@api.osv.dev", "https://api.osv.dev?key=1", "https://api.osv.dev#top", "mailto:a@b.c"})
    void anyOtherBaseIsRefused(String base) {
        assertThatThrownBy(() -> properties(URI.create(base), 1000, 10, 20000, MAX_BYTES))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.osv.base must be an absolute http or https URL with a host, "
                        + "without user info, query or fragment");
    }

    @Test
    void aMissingBaseIsRefused() {
        assertThatThrownBy(() -> properties(null, 1000, 10, 20000, MAX_BYTES))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageStartingWith("witnyx.ledger.osv.base must be");
    }

    @Test
    void theBatchSizeIsOneToOneThousand() {
        assertThat(properties(OSV, 1, 10, 20000, MAX_BYTES).batchSize()).isEqualTo(1);
        assertThat(properties(OSV, 1000, 10, 20000, MAX_BYTES).batchSize()).isEqualTo(1000);
        for (int batchSize : new int[] {0, -1, 1001}) {
            assertThatThrownBy(() -> properties(OSV, batchSize, 10, 20000, MAX_BYTES))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("witnyx.ledger.osv.batch-size must be 1 to 1000");
        }
    }

    @Test
    void atLeastOnePageAndOneRecord() {
        assertThat(properties(OSV, 1000, 1, 1, MAX_BYTES))
                .extracting(OsvProperties::maxPages, OsvProperties::maxRecords)
                .containsExactly(1, 1);
        assertThatThrownBy(() -> properties(OSV, 1000, 0, 20000, MAX_BYTES))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.osv.max-pages must be at least 1");
        assertThatThrownBy(() -> properties(OSV, 1000, 10, 0, MAX_BYTES))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.osv.max-records must be at least 1");
    }

    @Test
    void maxBytesIsWithinTheFetchersCap() {
        assertThat(properties(OSV, 1000, 10, 20000, 1).maxBytes()).isEqualTo(1);
        assertThat(properties(OSV, 1000, 10, 20000, FeedFetcher.MAX_CAP).maxBytes()).isEqualTo(FeedFetcher.MAX_CAP);
        for (long maxBytes : new long[] {0, -1, FeedFetcher.MAX_CAP + 1}) {
            assertThatThrownBy(() -> properties(OSV, 1000, 10, 20000, maxBytes))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("witnyx.ledger.osv.max-bytes must be 1 to " + FeedFetcher.MAX_CAP);
        }
    }

    @Test
    void anInvalidValueStopsTheApplicationFromStarting() {
        new ApplicationContextRunner()
                .withUserConfiguration(BindOsvProperties.class)
                .withPropertyValues(
                        "witnyx.ledger.osv.enabled=true",
                        "witnyx.ledger.osv.base=https://api.osv.dev",
                        "witnyx.ledger.osv.batch-size=5000",
                        "witnyx.ledger.osv.max-pages=10",
                        "witnyx.ledger.osv.max-records=20000",
                        "witnyx.ledger.osv.max-bytes=33554432")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessage("witnyx.ledger.osv.batch-size must be 1 to 1000");
                });
    }

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(OsvProperties.class)
    static class BindOsvProperties {
    }

    private static OsvProperties properties(URI base, int batchSize, int maxPages, int maxRecords, long maxBytes) {
        return new OsvProperties(true, base, batchSize, maxPages, maxRecords, maxBytes);
    }

    /** Binds {@code witnyx.ledger.osv} from the given YAML files; the first file wins, as a profile's does. */
    private static OsvProperties bind(String... files) throws IOException {
        List<PropertySource<?>> sources = new ArrayList<>();
        for (String file : files) {
            sources.addAll(new YamlPropertySourceLoader().load(file, new ClassPathResource(file)));
        }
        return new Binder(ConfigurationPropertySources.from(sources))
                .bind("witnyx.ledger.osv", OsvProperties.class)
                .get();
    }
}
