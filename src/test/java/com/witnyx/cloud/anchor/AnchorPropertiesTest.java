package com.witnyx.cloud.anchor;

import com.witnyx.cloud.anchor.AnchorProperties.Provider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.bind.BindException;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.io.ClassPathResource;
import org.springframework.scheduling.support.CronExpression;

import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AnchorPropertiesTest {

    private static final URI URL = URI.create("https://tsa.example.test/tsr");
    private static final Path TRUST = Path.of("/etc/witnyx/tsa/test.pem");
    private static final Duration STALE_AFTER = Duration.ofHours(1);

    @Test
    void bindsTheKebabCaseKeys() {
        Map<String, String> keys = new LinkedHashMap<>();
        keys.put("witnyx.anchor.enabled", "true");
        keys.put("witnyx.anchor.cron", "0 20 * * * *");
        keys.put("witnyx.anchor.stale-after", "PT1H");
        keys.put("witnyx.anchor.fallback-after", "PT3H");
        keys.put("witnyx.anchor.attempts", "3");
        keys.put("witnyx.anchor.retry-delay", "PT20S");
        keys.put("witnyx.anchor.providers[0].name", "free-tsa");
        keys.put("witnyx.anchor.providers[0].url", "http://tsa.example.test/free");
        keys.put("witnyx.anchor.providers[0].role", "fallback");
        keys.put("witnyx.anchor.providers[0].trust-pem", "/etc/witnyx/tsa/free.pem");
        keys.put("witnyx.anchor.providers[1].name", "qualified-tsa");
        keys.put("witnyx.anchor.providers[1].url", "https://tsa.example.test/qualified");
        keys.put("witnyx.anchor.providers[1].qualified", "true");
        keys.put("witnyx.anchor.providers[1].role", "primary");
        keys.put("witnyx.anchor.providers[1].trust-pem", "/etc/witnyx/tsa/qualified.pem");

        AnchorProperties properties = bind(keys);

        assertThat(properties.enabled()).isTrue();
        assertThat(properties.cron()).isEqualTo("0 20 * * * *");
        assertThat(properties.staleAfter()).isEqualTo(Duration.ofHours(1));
        assertThat(properties.fallbackAfter()).isEqualTo(Duration.ofHours(3));
        assertThat(properties.attempts()).isEqualTo(3);
        assertThat(properties.retryDelay()).isEqualTo(Duration.ofSeconds(20));
        assertThat(properties.providers()).containsExactly(
                new Provider("free-tsa", URI.create("http://tsa.example.test/free"), false, "fallback",
                        Path.of("/etc/witnyx/tsa/free.pem")),
                new Provider("qualified-tsa", URI.create("https://tsa.example.test/qualified"), true, "primary",
                        Path.of("/etc/witnyx/tsa/qualified.pem")));
    }

    @Test
    void theProductionDefaultsAnchorHourlyWithoutAProvider() throws Exception {
        Binder binder = new Binder(ConfigurationPropertySources.from(
                new YamlPropertySourceLoader().load("main", new ClassPathResource("application.yml"))));

        AnchorProperties defaults = binder.bind("witnyx.anchor", AnchorProperties.class).get();

        assertThat(defaults).isEqualTo(new AnchorProperties(
                true, "0 20 * * * *", Duration.ofMinutes(50), Duration.ofHours(3), 3, Duration.ofSeconds(20), List.of()));
    }

    /**
     * Hourly at twenty past: the archiver's snapshots at a quarter past get an "existed no later than" bound five
     * minutes after they are taken, rather than fifty.
     */
    @Test
    void theProductionScheduleAnchorsAtTwentyPastEveryHourUtc() throws Exception {
        Binder binder = new Binder(ConfigurationPropertySources.from(
                new YamlPropertySourceLoader().load("main", new ClassPathResource("application.yml"))));
        AnchorProperties defaults = binder.bind("witnyx.anchor", AnchorProperties.class).get();
        CronExpression cron = CronExpression.parse(defaults.cron());

        ZonedDateTime time = ZonedDateTime.parse("2026-11-16T07:15:00Z");
        List<ZonedDateTime> runs = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            time = cron.next(time);
            runs.add(time);
        }

        assertThat(runs).containsExactly(
                ZonedDateTime.parse("2026-11-16T07:20:00Z"),
                ZonedDateTime.parse("2026-11-16T08:20:00Z"),
                ZonedDateTime.parse("2026-11-16T09:20:00Z"));
    }

    @Test
    void aBadConfigurationStopsTheBinding() {
        Map<String, String> keys = new LinkedHashMap<>();
        keys.put("witnyx.anchor.fallback-after", "PT3H");
        keys.put("witnyx.anchor.attempts", "0");
        keys.put("witnyx.anchor.retry-delay", "PT20S");

        assertThatThrownBy(() -> bind(keys))
                .isInstanceOf(BindException.class)
                .rootCause().hasMessage("witnyx.anchor.attempts must be at least 1");
    }

    @Test
    void noProvidersIsAllowed() {
        assertThat(properties(null).providers()).isEmpty();
        assertThat(properties(List.of()).providers()).isEmpty();
    }

    @Test
    void oneProviderOfEachRoleIsAllowed() {
        List<Provider> providers = List.of(provider("main", "primary"), provider("spare", "fallback"),
                provider("spare-two", "fallback"));

        assertThat(properties(providers).providers()).isEqualTo(providers);
    }

    @Test
    void refusesTwoPrimaries() {
        List<Provider> providers = List.of(provider("one", "primary"), provider("two", "primary"));

        assertThatThrownBy(() -> properties(providers))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.anchor.providers: at most one primary");
    }

    @Test
    void refusesAFallbackWithoutAPrimary() {
        assertThatThrownBy(() -> properties(List.of(provider("spare", "fallback"))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.anchor.providers: a fallback needs a primary");
    }

    @Test
    void refusesTheSameNameTwice() {
        List<Provider> providers = List.of(provider("same", "primary"), provider("same", "fallback"));

        assertThatThrownBy(() -> properties(providers))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.anchor.providers: the name same is used twice");
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "secondary", "Primary", "primary "})
    void refusesAnUnknownRole(String role) {
        assertThatThrownBy(() -> new Provider("tsa", URL, true, role, TRUST))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.anchor.providers: the role of provider tsa is primary or fallback");
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "Upper", "with space", "under_score", "a2345678901234567890123456789012345678901"})
    void refusesAMissingOrMalformedName(String name) {
        assertThatThrownBy(() -> new Provider(name, URL, true, "primary", TRUST))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.anchor.providers: a provider name is 1 to 40 of [a-z0-9-]");
    }

    @Test
    void refusesAMissingUrl() {
        assertThatThrownBy(() -> new Provider("tsa", null, true, "primary", TRUST))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.anchor.providers: provider tsa has no url");
    }

    /** Ruling 29: without it, a token would be checked only against the certificate it carries. */
    @ParameterizedTest
    @ValueSource(strings = {"primary", "fallback"})
    void refusesAProviderWithoutATrustPem(String role) {
        assertThatThrownBy(() -> new Provider("tsa", URL, false, role, null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.anchor.providers: provider tsa needs trust-pem");
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1})
    void refusesFewerThanOneAttempt(int attempts) {
        assertThatThrownBy(() -> new AnchorProperties(
                true, "-", STALE_AFTER, Duration.ofHours(3), attempts, Duration.ofSeconds(20), List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.anchor.attempts must be at least 1");
    }

    @Test
    void refusesAMissingOrNegativeDuration() {
        Duration negative = Duration.ofSeconds(-1);
        Duration hours = Duration.ofHours(3);
        Duration seconds = Duration.ofSeconds(20);

        assertThatThrownBy(() -> new AnchorProperties(true, "-", STALE_AFTER, null, 3, seconds, List.of()))
                .hasMessage("witnyx.anchor.fallback-after must be set and not negative");
        assertThatThrownBy(() -> new AnchorProperties(true, "-", STALE_AFTER, negative, 3, seconds, List.of()))
                .hasMessage("witnyx.anchor.fallback-after must be set and not negative");
        assertThatThrownBy(() -> new AnchorProperties(true, "-", STALE_AFTER, hours, 3, null, List.of()))
                .hasMessage("witnyx.anchor.retry-delay must be set and not negative");
        assertThatThrownBy(() -> new AnchorProperties(true, "-", STALE_AFTER, hours, 3, negative, List.of()))
                .hasMessage("witnyx.anchor.retry-delay must be set and not negative");
    }

    @Test
    void refusesAMissingZeroOrNegativeStaleAfter() {
        for (Duration staleAfter : new Duration[] {null, Duration.ZERO, Duration.ofMinutes(-1)}) {
            assertThatThrownBy(() -> new AnchorProperties(
                    true, "-", staleAfter, Duration.ofHours(3), 3, Duration.ofSeconds(20), List.of()))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("witnyx.anchor.stale-after must be more than zero");
        }
    }

    @Test
    void theProviderListIsACopyThatCannotChange() {
        List<Provider> providers = new ArrayList<>(List.of(provider("main", "primary")));
        AnchorProperties properties = properties(providers);

        providers.add(provider("spare", "fallback"));

        assertThat(properties.providers()).hasSize(1);
        assertThatThrownBy(() -> properties.providers().add(provider("other", "fallback")))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    private static AnchorProperties bind(Map<String, String> keys) {
        return new Binder(new MapConfigurationPropertySource(keys))
                .bind("witnyx.anchor", AnchorProperties.class).get();
    }

    private static AnchorProperties properties(List<Provider> providers) {
        return new AnchorProperties(true, "-", STALE_AFTER, Duration.ofHours(3), 3, Duration.ofSeconds(20), providers);
    }

    private static Provider provider(String name, String role) {
        return new Provider(name, URL, "primary".equals(role), role, TRUST);
    }
}
