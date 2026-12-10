package com.witnyx.cloud.ledger;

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
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** {@code witnyx.ledger}: when the ledger jobs run and which environments count as production (rulings 19, 33). */
class LedgerPropertiesTest {

    private static final Duration STALE_AFTER = Duration.ofHours(23);
    private static final List<String> PRODUCTION = List.of("production");

    @Test
    void theProductionDefaultsBind() throws IOException {
        assertThat(bind("application.yml")).isEqualTo(
                new LedgerProperties(true, "0 40 * * * *", "0 50 2 * * *", STALE_AFTER, PRODUCTION));
    }

    @Test
    void theTestProfileTurnsTheJobsAndBothSchedulesOff() throws IOException {
        assertThat(bind("application-test.yml", "application.yml"))
                .isEqualTo(new LedgerProperties(false, "-", "-", STALE_AFTER, PRODUCTION));
    }

    /**
     * Ruling 33: the build at :40 follows the archiver at :15 and the anchor at :20 of the same hour. The snapshots
     * run at 02:50, ten minutes after the 02:40 build.
     */
    @Test
    void theBuildRunsHourlyAtFortyPastAndTheSnapshotsDailyAtTenToThreeUtc() throws IOException {
        LedgerProperties properties = bind("application.yml");

        assertThat(firings(properties.buildCron(), 3)).containsExactly(
                ZonedDateTime.parse("2026-11-16T00:40:00Z"),
                ZonedDateTime.parse("2026-11-16T01:40:00Z"),
                ZonedDateTime.parse("2026-11-16T02:40:00Z"));
        assertThat(firings(properties.snapshotCron(), 2)).containsExactly(
                ZonedDateTime.parse("2026-11-16T02:50:00Z"),
                ZonedDateTime.parse("2026-11-17T02:50:00Z"));
    }

    /**
     * Each firing runs on a thread of its own and the jobs share one lock, so two jobs firing in the same second
     * would contend for it at once. Over a whole day, the default build and snapshot never fire in the same second.
     */
    @Test
    void theDefaultBuildAndSnapshotNeverFireInTheSameSecond() throws IOException {
        LedgerProperties properties = bind("application.yml");
        ZonedDateTime start = ZonedDateTime.parse("2026-11-16T00:00:00Z");
        ZonedDateTime end = start.plusDays(1);

        List<ZonedDateTime> builds = firingsUntil(properties.buildCron(), start, end);
        List<ZonedDateTime> snapshots = firingsUntil(properties.snapshotCron(), start, end);

        assertThat(builds).hasSize(24);
        assertThat(snapshots).hasSize(1);
        assertThat(builds).doesNotContainAnyElementsOf(snapshots);
    }

    @ParameterizedTest
    @ValueSource(strings = {"-", "0 40 * * * *", "0 50 2 * * *", "0 0/5 * * * *"})
    void aCronExpressionOrADashIsAcceptedForBothSchedules(String cron) {
        assertThat(properties(cron, "-").buildCron()).isEqualTo(cron);
        assertThat(properties("-", cron).snapshotCron()).isEqualTo(cron);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"hourly", "40 * * * *", "0 40 25 * * *"})
    void anythingElseAsTheBuildCronIsRefused(String cron) {
        assertThatThrownBy(() -> properties(cron, "-"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.build-cron must be a cron expression, or - to disable the schedule");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"daily", "50 2 * * *", "0 50 2 * * * *"})
    void anythingElseAsTheSnapshotCronIsRefused(String cron) {
        assertThatThrownBy(() -> properties("-", cron))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.snapshot-cron must be a cron expression, or - to disable the schedule");
    }

    @Test
    void aMissingZeroOrNegativeStaleAfterIsRefused() {
        for (Duration staleAfter : new Duration[] {null, Duration.ZERO, Duration.ofMinutes(-1)}) {
            assertThatThrownBy(() -> new LedgerProperties(true, "-", "-", staleAfter, PRODUCTION))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("witnyx.ledger.stale-after must be more than zero");
        }
    }

    @Test
    void environmentNamesInTheUploadContractsPatternAreAccepted() {
        List<String> names = List.of("production", "prod", "eu-west-1", "0", "a".repeat(32));

        assertThat(new LedgerProperties(true, "-", "-", STALE_AFTER, names).productionEnvironments())
                .containsExactlyElementsOf(names);
    }

    @Test
    void theEnvironmentsAreCopiedAndCannotBeChanged() {
        List<String> names = new ArrayList<>(List.of("production"));
        LedgerProperties properties = new LedgerProperties(true, "-", "-", STALE_AFTER, names);

        names.add("staging");

        assertThat(properties.productionEnvironments()).containsExactly("production");
        assertThatThrownBy(() -> properties.productionEnvironments().add("staging"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void noProductionEnvironmentIsRefused() {
        for (List<String> names : Arrays.asList(null, List.<String>of())) {
            assertThatThrownBy(() -> new LedgerProperties(true, "-", "-", STALE_AFTER, names))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("witnyx.ledger.production-environments must name at least one environment");
        }
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"Production", "-production", "prod_1", "prod env", "prod.eu",
            "abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})
    void anEnvironmentNameOutsideTheUploadContractsPatternIsRefused(String name) {
        List<String> names = Arrays.asList("production", name);

        assertThatThrownBy(() -> new LedgerProperties(true, "-", "-", STALE_AFTER, names))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("witnyx.ledger.production-environments: each must match [a-z0-9][a-z0-9-]{0,31}");
    }

    @Test
    void anInvalidValueStopsTheApplicationFromStarting() {
        new ApplicationContextRunner()
                .withUserConfiguration(BindLedgerProperties.class)
                .withPropertyValues(
                        "witnyx.ledger.enabled=true",
                        "witnyx.ledger.build-cron=0 40 * * * *",
                        "witnyx.ledger.snapshot-cron=0 50 2 * * *",
                        "witnyx.ledger.stale-after=PT0S",
                        "witnyx.ledger.production-environments=production")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalArgumentException.class)
                            .hasMessage("witnyx.ledger.stale-after must be more than zero");
                });
    }

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(LedgerProperties.class)
    static class BindLedgerProperties {
    }

    private static LedgerProperties properties(String buildCron, String snapshotCron) {
        return new LedgerProperties(true, buildCron, snapshotCron, STALE_AFTER, PRODUCTION);
    }

    private static List<ZonedDateTime> firings(String cron, int count) {
        CronExpression expression = CronExpression.parse(cron);
        List<ZonedDateTime> firings = new ArrayList<>();
        ZonedDateTime time = ZonedDateTime.parse("2026-11-16T00:00:00Z");
        for (int i = 0; i < count; i++) {
            time = expression.next(time);
            firings.add(time);
        }
        return firings;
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

    /** Binds {@code witnyx.ledger} from the given YAML files; the first file wins, as a profile's does. */
    private static LedgerProperties bind(String... files) throws IOException {
        List<PropertySource<?>> sources = new ArrayList<>();
        for (String file : files) {
            sources.addAll(new YamlPropertySourceLoader().load(file, new ClassPathResource(file)));
        }
        return new Binder(ConfigurationPropertySources.from(sources))
                .bind("witnyx.ledger", LedgerProperties.class)
                .get();
    }
}
