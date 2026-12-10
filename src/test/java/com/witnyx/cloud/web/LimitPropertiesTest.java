package com.witnyx.cloud.web;

import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** {@code witnyx.limits}: the per-address limits and the server's caps (plan C5B1, interface 1). */
class LimitPropertiesTest {

    @Test
    void theProductionDefaultsBind() throws IOException {
        assertThat(bind("application.yml")).isEqualTo(new LimitProperties(20, 20, 1, 5_000, 10_000, 1_000, 100, 5, 50, 5, 100_000));
    }

    @Test
    void oneIsEnoughForEveryValue() {
        LimitProperties limits = new LimitProperties(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1);

        assertThat(limits.signInsPerMinute()).isOne();
        assertThat(limits.failedKeysPerHour()).isOne();
        assertThat(limits.concurrentUploads()).isOne();
        assertThat(limits.maxSessions()).isOne();
        assertThat(limits.trackedAddresses()).isOne();
        assertThat(limits.pendingSignIns()).isOne();
        assertThat(limits.servicesPerTenant()).isOne();
        assertThat(limits.activeKeysPerService()).isOne();
        assertThat(limits.newKeysPerDay()).isOne();
        assertThat(limits.sessionsPerPerson()).isOne();
        assertThat(limits.maxHistoryEntries()).isOne();
    }

    @ParameterizedTest
    @MethodSource("valuesBelowOne")
    void aValueBelowOneIsRefused(Supplier<LimitProperties> limits, String message) {
        assertThatThrownBy(limits::get).isInstanceOf(IllegalArgumentException.class).hasMessage(message);
    }

    static Stream<Arguments> valuesBelowOne() {
        List<Arguments> cases = new ArrayList<>();
        for (int value : new int[] {0, -1}) {
            cases.add(Arguments.of(Named.of("sign-ins-per-minute " + value,
                            (Supplier<LimitProperties>) () -> new LimitProperties(value, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1)),
                    "witnyx.limits.sign-ins-per-minute must be at least 1"));
            cases.add(Arguments.of(Named.of("failed-keys-per-hour " + value,
                            (Supplier<LimitProperties>) () -> new LimitProperties(1, value, 1, 1, 1, 1, 1, 1, 1, 1, 1)),
                    "witnyx.limits.failed-keys-per-hour must be at least 1"));
            cases.add(Arguments.of(Named.of("concurrent-uploads " + value,
                            (Supplier<LimitProperties>) () -> new LimitProperties(1, 1, value, 1, 1, 1, 1, 1, 1, 1, 1)),
                    "witnyx.limits.concurrent-uploads must be at least 1"));
            cases.add(Arguments.of(Named.of("max-sessions " + value,
                            (Supplier<LimitProperties>) () -> new LimitProperties(1, 1, 1, value, 1, 1, 1, 1, 1, 1, 1)),
                    "witnyx.limits.max-sessions must be at least 1"));
            cases.add(Arguments.of(Named.of("tracked-addresses " + value,
                            (Supplier<LimitProperties>) () -> new LimitProperties(1, 1, 1, 1, value, 1, 1, 1, 1, 1, 1)),
                    "witnyx.limits.tracked-addresses must be at least 1"));
            cases.add(Arguments.of(Named.of("pending-sign-ins " + value,
                            (Supplier<LimitProperties>) () -> new LimitProperties(1, 1, 1, 1, 1, value, 1, 1, 1, 1, 1)),
                    "witnyx.limits.pending-sign-ins must be at least 1"));
            cases.add(Arguments.of(Named.of("services-per-tenant " + value,
                            (Supplier<LimitProperties>) () -> new LimitProperties(1, 1, 1, 1, 1, 1, value, 1, 1, 1, 1)),
                    "witnyx.limits.services-per-tenant must be at least 1"));
            cases.add(Arguments.of(Named.of("active-keys-per-service " + value,
                            (Supplier<LimitProperties>) () -> new LimitProperties(1, 1, 1, 1, 1, 1, 1, value, 1, 1, 1)),
                    "witnyx.limits.active-keys-per-service must be at least 1"));
            cases.add(Arguments.of(Named.of("new-keys-per-day " + value,
                            (Supplier<LimitProperties>) () -> new LimitProperties(1, 1, 1, 1, 1, 1, 1, 1, value, 1, 1)),
                    "witnyx.limits.new-keys-per-day must be at least 1"));
            cases.add(Arguments.of(Named.of("sessions-per-person " + value,
                            (Supplier<LimitProperties>) () -> new LimitProperties(1, 1, 1, 1, 1, 1, 1, 1, 1, value, 1)),
                    "witnyx.limits.sessions-per-person must be at least 1"));
            cases.add(Arguments.of(Named.of("max-history-entries " + value,
                            (Supplier<LimitProperties>) () -> new LimitProperties(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, value)),
                    "witnyx.limits.max-history-entries must be at least 1"));
        }
        return cases.stream();
    }

    @Test
    void anInvalidValueStopsTheApplicationFromStarting() {
        new ApplicationContextRunner()
                .withUserConfiguration(BindLimitProperties.class)
                .withPropertyValues(
                        "witnyx.limits.sign-ins-per-minute=20",
                        "witnyx.limits.failed-keys-per-hour=20",
                        "witnyx.limits.concurrent-uploads=4",
                        "witnyx.limits.max-sessions=0",
                        "witnyx.limits.tracked-addresses=10000",
                        "witnyx.limits.pending-sign-ins=1000",
                        "witnyx.limits.services-per-tenant=100",
                        "witnyx.limits.active-keys-per-service=5",
                        "witnyx.limits.new-keys-per-day=50",
                        "witnyx.limits.sessions-per-person=5",
                        "witnyx.limits.max-history-entries=100000")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessage("witnyx.limits.max-sessions must be at least 1");
                });
    }

    /** A missing key binds as 0, so it is refused too: the application never runs without a limit. */
    @Test
    void aMissingValueStopsTheApplicationFromStarting() {
        new ApplicationContextRunner()
                .withUserConfiguration(BindLimitProperties.class)
                .withPropertyValues(
                        "witnyx.limits.sign-ins-per-minute=20",
                        "witnyx.limits.failed-keys-per-hour=20",
                        "witnyx.limits.max-sessions=5000",
                        "witnyx.limits.tracked-addresses=10000",
                        "witnyx.limits.pending-sign-ins=1000")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessage("witnyx.limits.concurrent-uploads must be at least 1");
                });
    }

    /** A missing limit binds as 0, so the application never runs without the services and keys limits either. */
    @Test
    void aMissingServicesOrKeysLimitStopsTheApplicationFromStarting() {
        new ApplicationContextRunner()
                .withUserConfiguration(BindLimitProperties.class)
                .withPropertyValues(
                        "witnyx.limits.sign-ins-per-minute=20",
                        "witnyx.limits.failed-keys-per-hour=20",
                        "witnyx.limits.concurrent-uploads=1",
                        "witnyx.limits.max-sessions=5000",
                        "witnyx.limits.tracked-addresses=10000",
                        "witnyx.limits.pending-sign-ins=1000",
                        "witnyx.limits.active-keys-per-service=5",
                        "witnyx.limits.new-keys-per-day=50",
                        "witnyx.limits.sessions-per-person=5")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessage("witnyx.limits.services-per-tenant must be at least 1");
                });
    }

    /** A missing limit binds as 0, so the application never runs without the sessions-per-person limit either. */
    @Test
    void aMissingSessionsPerPersonStopsTheApplicationFromStarting() {
        new ApplicationContextRunner()
                .withUserConfiguration(BindLimitProperties.class)
                .withPropertyValues(
                        "witnyx.limits.sign-ins-per-minute=20",
                        "witnyx.limits.failed-keys-per-hour=20",
                        "witnyx.limits.concurrent-uploads=1",
                        "witnyx.limits.max-sessions=5000",
                        "witnyx.limits.tracked-addresses=10000",
                        "witnyx.limits.pending-sign-ins=1000",
                        "witnyx.limits.services-per-tenant=100",
                        "witnyx.limits.active-keys-per-service=5",
                        "witnyx.limits.new-keys-per-day=50")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessage("witnyx.limits.sessions-per-person must be at least 1");
                });
    }

    /** A missing limit binds as 0, so the application never runs without the history limit either (scan F1). */
    @Test
    void aMissingMaxHistoryEntriesStopsTheApplicationFromStarting() {
        new ApplicationContextRunner()
                .withUserConfiguration(BindLimitProperties.class)
                .withPropertyValues(
                        "witnyx.limits.sign-ins-per-minute=20",
                        "witnyx.limits.failed-keys-per-hour=20",
                        "witnyx.limits.concurrent-uploads=1",
                        "witnyx.limits.max-sessions=5000",
                        "witnyx.limits.tracked-addresses=10000",
                        "witnyx.limits.pending-sign-ins=1000",
                        "witnyx.limits.services-per-tenant=100",
                        "witnyx.limits.active-keys-per-service=5",
                        "witnyx.limits.new-keys-per-day=50",
                        "witnyx.limits.sessions-per-person=5")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessage("witnyx.limits.max-history-entries must be at least 1");
                });
    }

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(LimitProperties.class)
    static class BindLimitProperties {
    }

    /** Binds {@code witnyx.limits} from the YAML file {@code file} on the class path. */
    private static LimitProperties bind(String file) throws IOException {
        List<PropertySource<?>> sources = new YamlPropertySourceLoader().load(file, new ClassPathResource(file));
        return new Binder(ConfigurationPropertySources.from(sources))
                .bind("witnyx.limits", LimitProperties.class)
                .get();
    }
}
