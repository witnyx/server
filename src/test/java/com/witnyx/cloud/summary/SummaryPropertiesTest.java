package com.witnyx.cloud.summary;

import com.witnyx.cloud.anchor.AnchorProperties;
import com.witnyx.cloud.archiver.ArchiverProperties;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.radar.RadarProperties;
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
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** {@code witnyx.summary}: when the monthly summary goes out (plan C5B2, rulings 3 and 9, amendment A16). */
class SummaryPropertiesTest {

    @Test
    void theProductionDefaultsBindAndKeepTheSummaryOff() throws IOException {
        assertThat(bind("application.yml")).isEqualTo(new SummaryProperties(false, "0 5 6 * * *", 7));
    }

    @Test
    void theTestProfileTurnsTheJobAndItsScheduleOff() throws IOException {
        assertThat(bind("application-test.yml", "application.yml")).isEqualTo(new SummaryProperties(false, "-", 7));
    }

    @Test
    void theAdminAndMigrateProfilesTurnTheSummaryOff() throws IOException {
        assertThat(bind("application-admin.yml", "application.yml").enabled()).isFalse();
        assertThat(bind("application-migrate.yml", "application.yml").enabled()).isFalse();
    }

    @Test
    void theSummaryRunsDailyAtFivePastSixUtc() throws IOException {
        SummaryProperties properties = bind("application.yml");

        assertThat(firingsUntil(properties.cron(), ZonedDateTime.parse("2026-11-30T00:00:00Z"),
                ZonedDateTime.parse("2026-12-03T00:00:00Z"))).containsExactly(
                ZonedDateTime.parse("2026-11-30T06:05:00Z"),
                ZonedDateTime.parse("2026-12-01T06:05:00Z"),
                ZonedDateTime.parse("2026-12-02T06:05:00Z"));
    }

    /**
     * Each firing runs on a thread of its own. Over a whole day, the default summary run never fires in the same
     * second as the radar, the ledger build or snapshot run, the anchor or the archiver, and it comes after the
     * radar's run of the hour before (ruling 3).
     */
    @Test
    void theDefaultSummaryNeverFiresInTheSameSecondAsAnotherJob() throws IOException {
        List<PropertySource<?>> yaml = yaml("application.yml");
        Binder binder = new Binder(ConfigurationPropertySources.from(yaml));
        LedgerProperties ledger = binder.bind("witnyx.ledger", LedgerProperties.class).get();
        AnchorProperties anchor = binder.bind("witnyx.anchor", AnchorProperties.class).get();
        ArchiverProperties archiver = binder.bind("witnyx.archiver", ArchiverProperties.class).get();
        RadarProperties radar = binder.bind("witnyx.radar", RadarProperties.class).get();
        ZonedDateTime start = ZonedDateTime.parse("2026-12-01T00:00:00Z");
        ZonedDateTime end = start.plusDays(1);

        List<ZonedDateTime> summary = firingsUntil(bind("application.yml").cron(), start, end);
        List<ZonedDateTime> others = new ArrayList<>(firingsUntil(ledger.buildCron(), start, end));
        others.addAll(firingsUntil(ledger.snapshotCron(), start, end));
        others.addAll(firingsUntil(anchor.cron(), start, end));
        others.addAll(firingsUntil(archiver.cron(), start, end));
        others.addAll(firingsUntil(radar.cron(), start, end));

        assertThat(summary).containsExactly(ZonedDateTime.parse("2026-12-01T06:05:00Z"));
        assertThat(others).hasSize(24 + 1 + 24 + 4 + 24);
        assertThat(summary).doesNotContainAnyElementsOf(others);
        assertThat(firingsUntil(radar.cron(), start, summary.getFirst()).getLast())
                .isEqualTo(ZonedDateTime.parse("2026-12-01T05:55:00Z"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"-", "0 5 6 * * *", "0 0 * * * *"})
    void aCronExpressionOrADashIsAccepted(String cron) {
        assertThat(new SummaryProperties(true, cron, 7).cron()).isEqualTo(cron);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"daily", "5 6 * * *", "0 5 25 * * *"})
    void anythingElseAsTheCronIsRefused(String cron) {
        assertThatThrownBy(() -> new SummaryProperties(true, cron, 7))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.summary.cron must be a cron expression, or - to disable the schedule");
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 7, 28})
    void sendDaysFromOneToTwentyEightAreAccepted(int sendDays) {
        assertThat(new SummaryProperties(true, "-", sendDays).sendDays()).isEqualTo(sendDays);
    }

    /** Every month has a 28th day, so the window never runs into the next month. */
    @ParameterizedTest
    @ValueSource(ints = {-1, 0, 29, 31})
    void sendDaysOutsideOneToTwentyEightAreRefused(int sendDays) {
        assertThatThrownBy(() -> new SummaryProperties(true, "-", sendDays))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.summary.send-days must be from 1 to 28");
    }

    @Test
    void anInvalidValueStopsTheApplicationFromStarting() {
        new ApplicationContextRunner()
                .withUserConfiguration(BindSummaryProperties.class)
                .withPropertyValues(
                        "witnyx.summary.enabled=true",
                        "witnyx.summary.cron=0 5 6 * * *",
                        "witnyx.summary.send-days=31")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessage("witnyx.summary.send-days must be from 1 to 28");
                });
    }

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(SummaryProperties.class)
    static class BindSummaryProperties {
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

    /** Binds {@code witnyx.summary} from the given YAML files; the first file wins, as a profile's does. */
    private static SummaryProperties bind(String... files) throws IOException {
        return new Binder(ConfigurationPropertySources.from(yaml(files)))
                .bind("witnyx.summary", SummaryProperties.class)
                .get();
    }
}
