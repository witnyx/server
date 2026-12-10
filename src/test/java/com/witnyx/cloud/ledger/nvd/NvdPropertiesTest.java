package com.witnyx.cloud.ledger.nvd;

import com.witnyx.cloud.feeds.FeedFetcher;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.bind.PropertySourcesPlaceholdersResolver;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.MutablePropertySources;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** {@code witnyx.ledger.nvd}: the NVD lookups' base, optional API key, pace and limits (rulings 14 and 22). */
class NvdPropertiesTest {

    private static final URI NVD = URI.create("https://services.nvd.nist.gov");
    private static final Duration WITHOUT_KEY = Duration.ofMillis(6500);
    private static final Duration WITH_KEY = Duration.ofMillis(700);
    private static final long MAX_BYTES = 8_388_608L;
    private static final String KEY = "0a1b2c3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d";

    /** The API key comes from {@code WITNYX_NVD_API_KEY}; unset, it is empty, which means none. */
    @Test
    void theProductionDefaultsBind() throws IOException {
        NvdProperties properties = bind("application.yml");

        assertThat(properties).isEqualTo(new NvdProperties(true, NVD, "", WITHOUT_KEY, WITH_KEY, 500, MAX_BYTES));
        assertThat(properties.hasApiKey()).isFalse();
        assertThat(properties.interval()).isEqualTo(WITHOUT_KEY);
    }

    @Test
    void theTestProfileKeepsItEnabledOnAnUnreachableLoopbackBaseWithoutAKeyOrWaiting() throws IOException {
        assertThat(bind("application-test.yml", "application.yml")).isEqualTo(new NvdProperties(true,
                URI.create("http://127.0.0.1:1"), "", Duration.ZERO, Duration.ZERO, 500, MAX_BYTES));
    }

    /** NVD allows 5 requests per rolling 30 seconds without a key and 50 with one (ruling 22). */
    @Test
    void theIntervalFollowsTheKey() {
        NvdProperties withKey = properties(NVD, KEY, WITHOUT_KEY, WITH_KEY, 500, MAX_BYTES);
        NvdProperties withoutKey = properties(NVD, "", WITHOUT_KEY, WITH_KEY, 500, MAX_BYTES);

        assertThat(withKey.hasApiKey()).isTrue();
        assertThat(withKey.interval()).isEqualTo(WITH_KEY);
        assertThat(withoutKey.hasApiKey()).isFalse();
        assertThat(withoutKey.interval()).isEqualTo(WITHOUT_KEY);
    }

    @Test
    void aMissingKeyIsNoKey() {
        NvdProperties properties = properties(NVD, null, WITHOUT_KEY, WITH_KEY, 500, MAX_BYTES);

        assertThat(properties.apiKey()).isEmpty();
        assertThat(properties.hasApiKey()).isFalse();
    }

    /** A key is sent as a header: visible ASCII only, so a stray space or line break stops the start-up. */
    @ParameterizedTest
    @ValueSource(strings = {" ", "key with spaces", "key\n", "\tkey", "schl" + (char) 0xFC + "ssel"})
    void aKeyThatCannotBeAHeaderValueIsRefusedWithoutQuotingIt(String key) {
        assertThatThrownBy(() -> properties(NVD, key, WITHOUT_KEY, WITH_KEY, 500, MAX_BYTES))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.nvd.api-key must be empty or 1 to 256 visible ASCII characters");
    }

    @Test
    void aKeyOfMoreThan256CharactersIsRefused() {
        assertThat(properties(NVD, "k".repeat(256), WITHOUT_KEY, WITH_KEY, 500, MAX_BYTES).apiKey()).hasSize(256);
        assertThatThrownBy(() -> properties(NVD, "k".repeat(257), WITHOUT_KEY, WITH_KEY, 500, MAX_BYTES))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.nvd.api-key must be empty or 1 to 256 visible ASCII characters");
    }

    /** The record's own {@code toString()} would print the key; this one only says whether there is one. */
    @Test
    void toStringNeverShowsTheKey() {
        assertThat(properties(NVD, KEY, WITHOUT_KEY, WITH_KEY, 500, MAX_BYTES).toString())
                .doesNotContain(KEY)
                .isEqualTo("NvdProperties[enabled=true, base=https://services.nvd.nist.gov, apiKey=(set), "
                        + "intervalWithoutKey=PT6.5S, intervalWithKey=PT0.7S, maxCves=500, maxBytes=8388608]");
        assertThat(properties(NVD, "", WITHOUT_KEY, WITH_KEY, 500, MAX_BYTES).toString()).contains("apiKey=(none)");
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://services.nvd.nist.gov", "https://services.nvd.nist.gov/",
            "HTTPS://services.nvd.nist.gov", "https://nvd.example.eu:8443/proxy", "http://127.0.0.1:8080"})
    void anAbsoluteHttpOrHttpsBaseWithAHostIsAccepted(String base) {
        assertThat(properties(URI.create(base), "", WITHOUT_KEY, WITH_KEY, 500, MAX_BYTES).base())
                .isEqualTo(URI.create(base));
    }

    @ParameterizedTest
    @ValueSource(strings = {"services.nvd.nist.gov", "/rest", "ftp://services.nvd.nist.gov", "file:///etc/passwd",
            "https:///rest", "https://user@services.nvd.nist.gov", "https://services.nvd.nist.gov?apiKey=1",
            "https://services.nvd.nist.gov#top", "mailto:a@b.c"})
    void anyOtherBaseIsRefused(String base) {
        assertThatThrownBy(() -> properties(URI.create(base), "", WITHOUT_KEY, WITH_KEY, 500, MAX_BYTES))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.nvd.base must be an absolute http or https URL with a host, "
                        + "without user info, query or fragment");
    }

    @Test
    void aMissingBaseIsRefused() {
        assertThatThrownBy(() -> properties(null, "", WITHOUT_KEY, WITH_KEY, 500, MAX_BYTES))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageStartingWith("witnyx.ledger.nvd.base must be");
    }

    @Test
    void bothIntervalsAreZeroOrMore() {
        assertThat(properties(NVD, "", Duration.ZERO, Duration.ZERO, 500, MAX_BYTES).interval())
                .isEqualTo(Duration.ZERO);
        for (Duration interval : new Duration[] {null, Duration.ofMillis(-1)}) {
            assertThatThrownBy(() -> properties(NVD, "", interval, WITH_KEY, 500, MAX_BYTES))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("witnyx.ledger.nvd.interval-without-key must be zero or more");
            assertThatThrownBy(() -> properties(NVD, "", WITHOUT_KEY, interval, 500, MAX_BYTES))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("witnyx.ledger.nvd.interval-with-key must be zero or more");
        }
    }

    @Test
    void atLeastOneCve() {
        assertThat(properties(NVD, "", WITHOUT_KEY, WITH_KEY, 1, MAX_BYTES).maxCves()).isEqualTo(1);
        assertThatThrownBy(() -> properties(NVD, "", WITHOUT_KEY, WITH_KEY, 0, MAX_BYTES))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.nvd.max-cves must be at least 1");
    }

    @Test
    void maxBytesIsWithinTheFetchersCap() {
        assertThat(properties(NVD, "", WITHOUT_KEY, WITH_KEY, 500, 1).maxBytes()).isEqualTo(1);
        assertThat(properties(NVD, "", WITHOUT_KEY, WITH_KEY, 500, FeedFetcher.MAX_CAP).maxBytes())
                .isEqualTo(FeedFetcher.MAX_CAP);
        for (long maxBytes : new long[] {0, -1, FeedFetcher.MAX_CAP + 1}) {
            assertThatThrownBy(() -> properties(NVD, "", WITHOUT_KEY, WITH_KEY, 500, maxBytes))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("witnyx.ledger.nvd.max-bytes must be 1 to " + FeedFetcher.MAX_CAP);
        }
    }

    /** A bad key stops the start-up, and the failure does not quote it. */
    @Test
    void anInvalidValueStopsTheApplicationFromStarting() {
        new ApplicationContextRunner()
                .withUserConfiguration(BindNvdProperties.class)
                .withPropertyValues(
                        "witnyx.ledger.nvd.enabled=true",
                        "witnyx.ledger.nvd.base=https://services.nvd.nist.gov",
                        "witnyx.ledger.nvd.api-key=SECRET KEY",
                        "witnyx.ledger.nvd.interval-without-key=PT6.5S",
                        "witnyx.ledger.nvd.interval-with-key=PT0.7S",
                        "witnyx.ledger.nvd.max-cves=500",
                        "witnyx.ledger.nvd.max-bytes=8388608")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessage("witnyx.ledger.nvd.api-key must be empty or 1 to 256 visible ASCII "
                                    + "characters");
                });
    }

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(NvdProperties.class)
    static class BindNvdProperties {
    }

    private static NvdProperties properties(URI base, String apiKey, Duration withoutKey, Duration withKey,
                                            int maxCves, long maxBytes) {
        return new NvdProperties(true, base, apiKey, withoutKey, withKey, maxCves, maxBytes);
    }

    /**
     * Binds {@code witnyx.ledger.nvd} from the given YAML files; the first file wins, as a profile's does.
     * Placeholders are resolved against those files alone, so {@code ${WITNYX_NVD_API_KEY:}} takes its default
     * whatever the environment holds.
     */
    private static NvdProperties bind(String... files) throws IOException {
        MutablePropertySources sources = new MutablePropertySources();
        for (String file : files) {
            for (PropertySource<?> source : new YamlPropertySourceLoader().load(file, new ClassPathResource(file))) {
                sources.addLast(source);
            }
        }
        return new Binder(ConfigurationPropertySources.from(sources), new PropertySourcesPlaceholdersResolver(sources))
                .bind("witnyx.ledger.nvd", NvdProperties.class)
                .get();
    }
}
