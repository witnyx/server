package com.witnyx.cloud.archiver;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.scheduling.support.CronExpression;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** {@code witnyx.archiver}: what the properties accept, and the production defaults in application.yml. */
class ArchiverPropertiesTest {

    private static final URI URL = URI.create("https://feeds.example.test/feed.json");
    private static final String USER_AGENT = "witnyx-server (+https://github.com/witnyx/server)";
    private static final long MAX_BYTES = 33554432;

    // ---- SourceDefinition ----

    @ParameterizedTest
    @MethodSource("goodIds")
    void sourceIdsOfLowercaseLettersDigitsAndHyphensAreAccepted(String id) {
        assertThat(new SourceDefinition(id, URL, MAX_BYTES, "", 1).id()).isEqualTo(id);
    }

    static Stream<String> goodIds() {
        return Stream.of("a", "enisa-kev", "cisa-kev", "0", "kev-2", "a".repeat(40));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @MethodSource("badIds")
    void otherSourceIdsAreRefused(String id) {
        assertThatThrownBy(() -> new SourceDefinition(id, URL, MAX_BYTES, "", 1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.archiver.sources: id must match [a-z0-9-]{1,40}");
    }

    static Stream<String> badIds() {
        return Stream.of("Enisa-kev", "enisa_kev", "enisa kev", "enisa.kev", "enisa/kev", "a".repeat(41));
    }

    @Test
    void aSourceNeedsAUrl() {
        assertThatThrownBy(() -> new SourceDefinition("enisa-kev", null, MAX_BYTES, "", 1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.archiver.sources: url is required");
    }

    @ParameterizedTest
    @ValueSource(longs = {1, 33554432, 2147483639})
    void maxBytesFromOneToTheFetcherCapIsAccepted(long maxBytes) {
        assertThat(new SourceDefinition("enisa-kev", URL, maxBytes, "", 1).maxBytes()).isEqualTo(maxBytes);
    }

    @ParameterizedTest
    @ValueSource(longs = {0, -1, 2147483640})
    void maxBytesOutsideOneToTheFetcherCapIsRefused(long maxBytes) {
        assertThatThrownBy(() -> new SourceDefinition("enisa-kev", URL, maxBytes, "", 1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.archiver.sources: max-bytes must be between 1 and 2147483639");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "/", "/vulnerabilities", "/vulnerabilities/0/cwes", "/a~0b~1c", "//"})
    void jsonPointersAreAccepted(String pointer) {
        assertThat(new SourceDefinition("enisa-kev", URL, MAX_BYTES, pointer, 1).itemsPointer()).isEqualTo(pointer);
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"vulnerabilities", " /vulnerabilities", "#/vulnerabilities", "/a~2", "/a~", "/~x/b"})
    void otherItemsPointersAreRefused(String pointer) {
        assertThatThrownBy(() -> new SourceDefinition("enisa-kev", URL, MAX_BYTES, pointer, 1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.archiver.sources: items-pointer must be a JSON Pointer (RFC 6901)");
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1})
    void minItemsBelowOneIsRefused(int minItems) {
        assertThatThrownBy(() -> new SourceDefinition("enisa-kev", URL, MAX_BYTES, "", minItems))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.archiver.sources: min-items must be at least 1");
    }

    // ---- ArchiverProperties ----

    @Test
    void validPropertiesKeepTheirValues() {
        List<SourceDefinition> sources = List.of(source("enisa-kev"), source("cisa-kev"));

        ArchiverProperties properties = new ArchiverProperties(
                true, false, "0 15 1,7,13,19 * * *", Duration.ofHours(6), 3, Duration.ofMinutes(1), USER_AGENT,
                sources);

        assertThat(properties.enabled()).isTrue();
        assertThat(properties.runOnStart()).isFalse();
        assertThat(properties.cron()).isEqualTo("0 15 1,7,13,19 * * *");
        assertThat(properties.staleAfter()).isEqualTo(Duration.ofHours(6));
        assertThat(properties.attempts()).isEqualTo(3);
        assertThat(properties.retryDelay()).isEqualTo(Duration.ofMinutes(1));
        assertThat(properties.userAgent()).isEqualTo(USER_AGENT);
        assertThat(properties.sources()).isEqualTo(sources);
    }

    @Test
    void duplicateSourceIdsAreRefused() {
        List<SourceDefinition> sources = List.of(source("enisa-kev"), source("cisa-kev"), source("enisa-kev"));

        assertThatThrownBy(() -> properties(3, Duration.ofMinutes(1), USER_AGENT, "-", sources))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.archiver.sources: duplicate id enisa-kev");
    }

    @Test
    void missingSourcesMeanNone() {
        assertThat(properties(3, Duration.ofMinutes(1), USER_AGENT, "-", null).sources()).isEmpty();
    }

    @Test
    void theSourceListIsACopy() {
        List<SourceDefinition> sources = new ArrayList<>(List.of(source("enisa-kev")));
        ArchiverProperties properties = properties(3, Duration.ofMinutes(1), USER_AGENT, "-", sources);

        sources.add(source("cisa-kev"));

        assertThat(properties.sources()).extracting(SourceDefinition::id).containsExactly("enisa-kev");
        assertThatThrownBy(() -> properties.sources().add(source("other")))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1})
    void attemptsBelowOneAreRefused(int attempts) {
        assertThatThrownBy(() -> properties(attempts, Duration.ofMinutes(1), USER_AGENT, "-", List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.archiver.attempts must be at least 1");
    }

    @Test
    void aZeroRetryDelayIsAccepted() {
        assertThat(properties(3, Duration.ZERO, USER_AGENT, "-", List.of()).retryDelay()).isZero();
    }

    @Test
    void aMissingOrNegativeRetryDelayIsRefused() {
        assertThatThrownBy(() -> properties(3, null, USER_AGENT, "-", List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.archiver.retry-delay must be zero or more");
        assertThatThrownBy(() -> properties(3, Duration.ofSeconds(-1), USER_AGENT, "-", List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.archiver.retry-delay must be zero or more");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void aBlankUserAgentIsRefused(String userAgent) {
        assertThatThrownBy(() -> properties(3, Duration.ofMinutes(1), userAgent, "-", List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.archiver.user-agent must not be blank");
    }

    @ParameterizedTest
    @ValueSource(strings = {"-", "0 15 1,7,13,19 * * *", "0 0 * * * *"})
    void aCronExpressionOrADashIsAccepted(String cron) {
        assertThat(properties(3, Duration.ofMinutes(1), USER_AGENT, cron, List.of()).cron()).isEqualTo(cron);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"every six hours", "15 1,7,13,19 * * *", "0 15 25 * * *"})
    void anythingElseAsCronIsRefused(String cron) {
        assertThatThrownBy(() -> properties(3, Duration.ofMinutes(1), USER_AGENT, cron, List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.archiver.cron must be a cron expression, or - to disable the schedule");
    }

    @Test
    void aMissingZeroOrNegativeStaleAfterIsRefused() {
        for (Duration staleAfter : new Duration[] {null, Duration.ZERO, Duration.ofMinutes(-1)}) {
            assertThatThrownBy(() -> new ArchiverProperties(
                    true, true, "-", staleAfter, 3, Duration.ofMinutes(1), USER_AGENT, List.of()))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("witnyx.archiver.stale-after must be more than zero");
        }
    }

    @Test
    void anInvalidValueStopsTheApplicationFromStarting() {
        new ApplicationContextRunner()
                .withUserConfiguration(BindArchiverProperties.class)
                .withPropertyValues(
                        "witnyx.archiver.cron=-",
                        "witnyx.archiver.stale-after=PT6H",
                        "witnyx.archiver.attempts=0",
                        "witnyx.archiver.retry-delay=PT1M",
                        "witnyx.archiver.user-agent=" + USER_AGENT)
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessage("witnyx.archiver.attempts must be at least 1");
                });
    }

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(ArchiverProperties.class)
    static class BindArchiverProperties {
    }

    // ---- The production defaults ----

    @Test
    void theProductionDefaultsBindToTheTwoSources() throws IOException {
        ArchiverProperties properties = mainDefaults();

        assertThat(properties.enabled()).isTrue();
        assertThat(properties.runOnStart()).isTrue();
        assertThat(properties.cron()).isEqualTo("0 15 1,7,13,19 * * *");
        assertThat(properties.staleAfter()).isEqualTo(Duration.ofHours(5).plusMinutes(30));
        assertThat(properties.attempts()).isEqualTo(3);
        assertThat(properties.retryDelay()).isEqualTo(Duration.ofMinutes(1));
        assertThat(properties.userAgent()).isEqualTo(USER_AGENT);
        assertThat(properties.sources()).containsExactly(
                new SourceDefinition("enisa-kev",
                        URI.create("https://euvdservices.enisa.europa.eu/api/kev/dump"),
                        33554432, "", 1000),
                new SourceDefinition("cisa-kev",
                        URI.create("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
                        33554432, "/vulnerabilities", 1000));
    }

    @Test
    void theProductionScheduleRunsAtFifteenPastOneSevenThirteenAndNineteenUtc() throws IOException {
        CronExpression cron = CronExpression.parse(mainDefaults().cron());
        List<ZonedDateTime> runs = new ArrayList<>();
        ZonedDateTime time = ZonedDateTime.parse("2026-11-16T00:00:00Z");
        for (int i = 0; i < 5; i++) {
            time = cron.next(time);
            runs.add(time);
        }

        assertThat(runs).containsExactly(
                ZonedDateTime.parse("2026-11-16T01:15:00Z"),
                ZonedDateTime.parse("2026-11-16T07:15:00Z"),
                ZonedDateTime.parse("2026-11-16T13:15:00Z"),
                ZonedDateTime.parse("2026-11-16T19:15:00Z"),
                ZonedDateTime.parse("2026-11-17T01:15:00Z"));
    }

    /** Binds {@code witnyx.archiver} from the main application.yml alone, as production starts with it. */
    private static ArchiverProperties mainDefaults() throws IOException {
        List<PropertySource<?>> yaml = new YamlPropertySourceLoader()
                .load("application.yml", new ClassPathResource("application.yml"));
        return new Binder(ConfigurationPropertySources.from(yaml))
                .bind("witnyx.archiver", ArchiverProperties.class)
                .get();
    }

    private static SourceDefinition source(String id) {
        return new SourceDefinition(id, URL, MAX_BYTES, "", 1);
    }

    private static ArchiverProperties properties(int attempts, Duration retryDelay, String userAgent, String cron,
                                                 List<SourceDefinition> sources) {
        return new ArchiverProperties(true, true, cron, Duration.ofHours(6), attempts, retryDelay, userAgent, sources);
    }
}
