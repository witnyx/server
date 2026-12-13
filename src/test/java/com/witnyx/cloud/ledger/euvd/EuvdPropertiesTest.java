package com.witnyx.cloud.ledger.euvd;

import com.witnyx.cloud.feeds.FeedFetcher;
import com.witnyx.cloud.ledger.euvd.EuvdProperties.Order;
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
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@code witnyx.ledger.euvd}: the daily EUVD searches' base, pace and limits (rulings 14, 20 and 21), and which CVEs
 * a run searches first and how often each is searched again (issue #18).
 */
class EuvdPropertiesTest {

    private static final URI EUVD = URI.create("https://euvdservices.enisa.europa.eu");
    private static final Duration TWO_SECONDS = Duration.ofSeconds(2);
    private static final long MAX_BYTES = 4_194_304L;
    private static final Duration ONE_DAY = Duration.ofDays(1);

    @Test
    void theProductionDefaultsBind() throws IOException {
        assertThat(bind("application.yml")).isEqualTo(new EuvdProperties(true, EUVD, TWO_SECONDS, 2000, MAX_BYTES,
                Order.LEAST_RECENTLY_SEARCHED, ONE_DAY));
    }

    @Test
    void theTestProfileKeepsItEnabledOnAnUnreachableLoopbackBaseWithoutWaiting() throws IOException {
        assertThat(bind("application-test.yml", "application.yml")).isEqualTo(
                new EuvdProperties(true, URI.create("http://127.0.0.1:1"), Duration.ZERO, 2000, MAX_BYTES,
                        Order.LEAST_RECENTLY_SEARCHED, ONE_DAY));
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://euvdservices.enisa.europa.eu", "https://euvdservices.enisa.europa.eu/",
            "HTTPS://euvdservices.enisa.europa.eu", "https://euvd.example.eu:8443/proxy", "http://127.0.0.1:8080"})
    void anAbsoluteHttpOrHttpsBaseWithAHostIsAccepted(String base) {
        assertThat(properties(URI.create(base), TWO_SECONDS, 2000, MAX_BYTES).base()).isEqualTo(URI.create(base));
    }

    @ParameterizedTest
    @ValueSource(strings = {"euvdservices.enisa.europa.eu", "/api", "ftp://euvdservices.enisa.europa.eu",
            "file:///etc/passwd", "https:///api", "https://user@euvdservices.enisa.europa.eu",
            "https://euvdservices.enisa.europa.eu?size=1", "https://euvdservices.enisa.europa.eu#top",
            "mailto:a@b.c"})
    void anyOtherBaseIsRefused(String base) {
        assertThatThrownBy(() -> properties(URI.create(base), TWO_SECONDS, 2000, MAX_BYTES))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.euvd.base must be an absolute http or https URL with a host, "
                        + "without user info, query or fragment");
    }

    @Test
    void aMissingBaseIsRefused() {
        assertThatThrownBy(() -> properties(null, TWO_SECONDS, 2000, MAX_BYTES))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageStartingWith("witnyx.ledger.euvd.base must be");
    }

    @Test
    void theIntervalIsZeroOrMore() {
        assertThat(properties(EUVD, Duration.ZERO, 2000, MAX_BYTES).interval()).isEqualTo(Duration.ZERO);
        for (Duration interval : new Duration[] {null, Duration.ofMillis(-1)}) {
            assertThatThrownBy(() -> properties(EUVD, interval, 2000, MAX_BYTES))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("witnyx.ledger.euvd.interval must be zero or more");
        }
    }

    @Test
    void atLeastOneCve() {
        assertThat(properties(EUVD, TWO_SECONDS, 1, MAX_BYTES).maxCves()).isEqualTo(1);
        assertThatThrownBy(() -> properties(EUVD, TWO_SECONDS, 0, MAX_BYTES))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.euvd.max-cves must be at least 1");
    }

    @Test
    void maxBytesIsWithinTheFetchersCap() {
        assertThat(properties(EUVD, TWO_SECONDS, 2000, 1).maxBytes()).isEqualTo(1);
        assertThat(properties(EUVD, TWO_SECONDS, 2000, FeedFetcher.MAX_CAP).maxBytes())
                .isEqualTo(FeedFetcher.MAX_CAP);
        for (long maxBytes : new long[] {0, -1, FeedFetcher.MAX_CAP + 1}) {
            assertThatThrownBy(() -> properties(EUVD, TWO_SECONDS, 2000, maxBytes))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("witnyx.ledger.euvd.max-bytes must be 1 to " + FeedFetcher.MAX_CAP);
        }
    }

    /** The two settings bind from the words the configuration example names, and a number of days. */
    @Test
    void theOrderAndTheDaysBindFromTheirNames() {
        context("newest-first", "P7D").run(context -> {
            assertThat(context).hasNotFailed();
            EuvdProperties euvd = context.getBean(EuvdProperties.class);
            assertThat(euvd.order()).isEqualTo(Order.NEWEST_FIRST);
            assertThat(euvd.searchAgainAfter()).isEqualTo(Duration.ofDays(7));
        });
        context("least-recently-searched", "30d").run(context -> {
            assertThat(context).hasNotFailed();
            EuvdProperties euvd = context.getBean(EuvdProperties.class);
            assertThat(euvd.order()).isEqualTo(Order.LEAST_RECENTLY_SEARCHED);
            assertThat(euvd.searchAgainAfter()).isEqualTo(Duration.ofDays(30));
        });
    }

    /** An order the server does not know stops it from starting, rather than searching in an order nobody chose. */
    @Test
    void anUnknownOrderStopsTheApplicationFromStarting() {
        context("oldest-first", "P1D").run(context -> assertThat(context).hasFailed());
    }

    @Test
    void aMissingOrderIsRefused() {
        assertThatThrownBy(() -> new EuvdProperties(true, EUVD, TWO_SECONDS, 2000, MAX_BYTES, null, ONE_DAY))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.euvd.order must be least-recently-searched or newest-first");
    }

    @ParameterizedTest
    @ValueSource(strings = {"P1D", "P7D", "P30D", "PT48H"})
    void searchAgainAfterIsAWholeNumberOfDays(String days) {
        Duration duration = Duration.parse(days);
        assertThat(new EuvdProperties(true, EUVD, TWO_SECONDS, 2000, MAX_BYTES, Order.NEWEST_FIRST, duration)
                .searchAgainAfter()).isEqualTo(duration);
    }

    /** The daily run is the unit: less than a day, or part of one, would not say which day a CVE is due again. */
    @ParameterizedTest
    @ValueSource(strings = {"PT0S", "PT23H", "P1DT1H", "PT36H", "-P1D"})
    void searchAgainAfterOtherwiseIsRefused(String days) {
        assertThatThrownBy(() -> new EuvdProperties(true, EUVD, TWO_SECONDS, 2000, MAX_BYTES,
                Order.LEAST_RECENTLY_SEARCHED, Duration.parse(days)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.euvd.search-again-after must be a whole number of days, at least P1D");
        assertThatThrownBy(() -> new EuvdProperties(true, EUVD, TWO_SECONDS, 2000, MAX_BYTES,
                Order.LEAST_RECENTLY_SEARCHED, null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.euvd.search-again-after must be a whole number of days, at least P1D");
    }

    @Test
    void anInvalidValueStopsTheApplicationFromStarting() {
        new ApplicationContextRunner()
                .withUserConfiguration(BindEuvdProperties.class)
                .withPropertyValues(
                        "witnyx.ledger.euvd.enabled=true",
                        "witnyx.ledger.euvd.base=https://euvdservices.enisa.europa.eu",
                        "witnyx.ledger.euvd.interval=PT2S",
                        "witnyx.ledger.euvd.max-cves=0",
                        "witnyx.ledger.euvd.max-bytes=4194304",
                        "witnyx.ledger.euvd.order=least-recently-searched",
                        "witnyx.ledger.euvd.search-again-after=P1D")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessage("witnyx.ledger.euvd.max-cves must be at least 1");
                });
    }

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(EuvdProperties.class)
    static class BindEuvdProperties {
    }

    private static EuvdProperties properties(URI base, Duration interval, int maxCves, long maxBytes) {
        return new EuvdProperties(true, base, interval, maxCves, maxBytes, Order.LEAST_RECENTLY_SEARCHED, ONE_DAY);
    }

    /** A context that binds {@code witnyx.ledger.euvd} with valid values and the given order and days. */
    private static ApplicationContextRunner context(String order, String searchAgainAfter) {
        return new ApplicationContextRunner()
                .withUserConfiguration(BindEuvdProperties.class)
                .withPropertyValues(
                        "witnyx.ledger.euvd.enabled=true",
                        "witnyx.ledger.euvd.base=https://euvdservices.enisa.europa.eu",
                        "witnyx.ledger.euvd.interval=PT2S",
                        "witnyx.ledger.euvd.max-cves=2000",
                        "witnyx.ledger.euvd.max-bytes=4194304",
                        "witnyx.ledger.euvd.order=" + order,
                        "witnyx.ledger.euvd.search-again-after=" + searchAgainAfter);
    }

    /** Binds {@code witnyx.ledger.euvd} from the given YAML files; the first file wins, as a profile's does. */
    private static EuvdProperties bind(String... files) throws IOException {
        List<PropertySource<?>> sources = new ArrayList<>();
        for (String file : files) {
            sources.addAll(new YamlPropertySourceLoader().load(file, new ClassPathResource(file)));
        }
        return new Binder(ConfigurationPropertySources.from(sources))
                .bind("witnyx.ledger.euvd", EuvdProperties.class)
                .get();
    }
}
