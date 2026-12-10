package com.witnyx.cloud.radar;

import com.witnyx.cloud.anchor.AnchorProperties;
import com.witnyx.cloud.archiver.ArchiverProperties;
import com.witnyx.cloud.ledger.LedgerProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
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
import java.time.Duration;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** {@code witnyx.radar}: when the radar job runs (plan C3, rulings 3 and 16). */
class RadarPropertiesTest {

    private static final Duration STALE_AFTER = Duration.ofMinutes(50);

    @Test
    void theProductionDefaultsBind() throws IOException {
        assertThat(bind("application.yml")).isEqualTo(new RadarProperties(true, "0 55 * * * *", STALE_AFTER));
    }

    @Test
    void theTestProfileTurnsTheJobAndItsScheduleOff() throws IOException {
        assertThat(bind("application-test.yml", "application.yml"))
                .isEqualTo(new RadarProperties(false, "-", STALE_AFTER));
    }

    @Test
    void theRadarRunsHourlyAtFiveToTheHourUtc() throws IOException {
        RadarProperties properties = bind("application.yml");

        assertThat(firingsUntil(properties.cron(), ZonedDateTime.parse("2026-11-16T00:00:00Z"),
                ZonedDateTime.parse("2026-11-16T03:00:00Z"))).containsExactly(
                ZonedDateTime.parse("2026-11-16T00:55:00Z"),
                ZonedDateTime.parse("2026-11-16T01:55:00Z"),
                ZonedDateTime.parse("2026-11-16T02:55:00Z"));
    }

    /**
     * Each firing runs on a thread of its own, and a radar run reads what the ledger build wrote. Over a whole day,
     * the default radar never fires in the same second as the ledger build, the ledger snapshot run, the anchor or
     * the archiver, and every radar run comes after the hour's ledger build.
     */
    @Test
    void theDefaultRadarNeverFiresInTheSameSecondAsAnotherJob() throws IOException {
        List<PropertySource<?>> yaml = yaml("application.yml");
        Binder binder = new Binder(ConfigurationPropertySources.from(yaml));
        LedgerProperties ledger = binder.bind("witnyx.ledger", LedgerProperties.class).get();
        AnchorProperties anchor = binder.bind("witnyx.anchor", AnchorProperties.class).get();
        ArchiverProperties archiver = binder.bind("witnyx.archiver", ArchiverProperties.class).get();
        ZonedDateTime start = ZonedDateTime.parse("2026-11-16T00:00:00Z");
        ZonedDateTime end = start.plusDays(1);

        List<ZonedDateTime> radar = firingsUntil(bind("application.yml").cron(), start, end);
        List<ZonedDateTime> builds = firingsUntil(ledger.buildCron(), start, end);
        List<ZonedDateTime> others = new ArrayList<>(builds);
        others.addAll(firingsUntil(ledger.snapshotCron(), start, end));
        others.addAll(firingsUntil(anchor.cron(), start, end));
        others.addAll(firingsUntil(archiver.cron(), start, end));

        assertThat(radar).hasSize(24);
        assertThat(others).hasSize(24 + 1 + 24 + 4);
        assertThat(radar).doesNotContainAnyElementsOf(others);
        for (int hour = 0; hour < 24; hour++) {
            assertThat(radar.get(hour)).isAfter(builds.get(hour));
            assertThat(radar.get(hour).getHour()).isEqualTo(builds.get(hour).getHour());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"-", "0 55 * * * *", "0 0/10 * * * *"})
    void aCronExpressionOrADashIsAccepted(String cron) {
        assertThat(new RadarProperties(true, cron, STALE_AFTER).cron()).isEqualTo(cron);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"hourly", "55 * * * *", "0 55 25 * * *"})
    void anythingElseAsTheCronIsRefused(String cron) {
        assertThatThrownBy(() -> new RadarProperties(true, cron, STALE_AFTER))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.radar.cron must be a cron expression, or - to disable the schedule");
    }

    @Test
    void aMissingZeroOrNegativeStaleAfterIsRefused() {
        for (Duration staleAfter : new Duration[] {null, Duration.ZERO, Duration.ofMinutes(-1)}) {
            assertThatThrownBy(() -> new RadarProperties(true, "-", staleAfter))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("witnyx.radar.stale-after must be more than zero");
        }
    }

    @Test
    void anInvalidValueStopsTheApplicationFromStarting() {
        new ApplicationContextRunner()
                .withUserConfiguration(BindRadarProperties.class)
                .withPropertyValues(
                        "witnyx.radar.enabled=true",
                        "witnyx.radar.cron=hourly",
                        "witnyx.radar.stale-after=PT50M")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessage("witnyx.radar.cron must be a cron expression, or - to disable the schedule");
                });
    }

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(RadarProperties.class)
    static class BindRadarProperties {
    }

    /** Every firing of {@code cron} from {@code start} (exclusive) to {@code end} (exclusive). */
    private static List<ZonedDateTime> firingsUntil(String cron, ZonedDateTime start, ZonedDateTime end) {
        CronExpression expression = CronExpression.parse(cron);
        List<ZonedDateTime> firings = new ArrayList<>();
        for (ZonedDateTime time = expression.next(start); time != null && time.isBefore(end);
             time = expression.next(time)) {
            firings.add(time);
        }
        return firings;
    }

    private static List<PropertySource<?>> yaml(String... files) throws IOException {
        List<PropertySource<?>> sources = new ArrayList<>();
        for (String file : files) {
            sources.addAll(new YamlPropertySourceLoader().load(file, new ClassPathResource(file)));
        }
        return sources;
    }

    /** Binds {@code witnyx.radar} from the given YAML files; the first file wins, as a profile's does. */
    private static RadarProperties bind(String... files) throws IOException {
        return new Binder(ConfigurationPropertySources.from(yaml(files)))
                .bind("witnyx.radar", RadarProperties.class)
                .get();
    }
}
