package com.witnyx.cloud;

import com.witnyx.cloud.alert.AlertProperties;
import com.witnyx.cloud.anchor.AnchorProperties;
import com.witnyx.cloud.archiver.ArchiverProperties;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.radar.RadarProperties;
import com.witnyx.cloud.summary.SummaryProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.event.EventListener;
import org.springframework.core.env.Environment;
import org.springframework.mock.env.MockEnvironment;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A job turned off by configuration is reported once at start-up, except in the one-shot migrate and admin
 * services; so is a monthly summary turned on while alerts are off (plan C5B2, ruling 9).
 */
@ExtendWith(OutputCaptureExtension.class)
class DisabledJobWarningsTest {

    private static final String ARCHIVER_OFF = "archiver: disabled by configuration";
    private static final String ANCHOR_OFF = "anchor: disabled by configuration";
    private static final String LEDGER_OFF = "ledger: disabled by configuration";
    private static final String RADAR_OFF = "radar: disabled by configuration";
    private static final String SUMMARY_WITHOUT_ALERTS =
            "summary: no summary goes out while witnyx.alerts.enabled is false";

    @Test
    void runsWhenTheApplicationIsReady() throws NoSuchMethodException {
        EventListener listener = DisabledJobWarnings.class.getMethod("onApplicationReady")
                .getAnnotation(EventListener.class);

        assertThat(listener).isNotNull();
        assertThat(listener.value()).containsExactly(ApplicationReadyEvent.class);
    }

    @Test
    void warnsOncePerDisabledJob(CapturedOutput output) {
        warnings(archiver(false), anchor(false), ledger(false), radar(false), new MockEnvironment())
                .onApplicationReady();

        assertThat(linesContaining(output, ARCHIVER_OFF)).singleElement().matches(DisabledJobWarningsTest::isWarn);
        assertThat(linesContaining(output, ANCHOR_OFF)).singleElement().matches(DisabledJobWarningsTest::isWarn);
        assertThat(linesContaining(output, LEDGER_OFF)).singleElement().matches(DisabledJobWarningsTest::isWarn);
        assertThat(linesContaining(output, RADAR_OFF)).singleElement().matches(DisabledJobWarningsTest::isWarn);
    }

    @Test
    void namesOnlyTheJobThatIsOff(CapturedOutput output) {
        warnings(archiver(true), anchor(false), ledger(true), radar(true), new MockEnvironment())
                .onApplicationReady();
        assertThat(output.getAll()).contains(ANCHOR_OFF).doesNotContain(ARCHIVER_OFF).doesNotContain(LEDGER_OFF)
                .doesNotContain(RADAR_OFF);

        warnings(archiver(false), anchor(true), ledger(true), radar(true), new MockEnvironment())
                .onApplicationReady();
        assertThat(linesContaining(output, ARCHIVER_OFF)).hasSize(1);
        assertThat(linesContaining(output, ANCHOR_OFF)).hasSize(1);
        assertThat(output.getAll()).doesNotContain(LEDGER_OFF).doesNotContain(RADAR_OFF);

        warnings(archiver(true), anchor(true), ledger(false), radar(true), new MockEnvironment())
                .onApplicationReady();
        assertThat(linesContaining(output, ARCHIVER_OFF)).hasSize(1);
        assertThat(linesContaining(output, ANCHOR_OFF)).hasSize(1);
        assertThat(linesContaining(output, LEDGER_OFF)).singleElement().matches(DisabledJobWarningsTest::isWarn);
        assertThat(output.getAll()).doesNotContain(RADAR_OFF);

        warnings(archiver(true), anchor(true), ledger(true), radar(false), new MockEnvironment())
                .onApplicationReady();
        assertThat(linesContaining(output, ARCHIVER_OFF)).hasSize(1);
        assertThat(linesContaining(output, ANCHOR_OFF)).hasSize(1);
        assertThat(linesContaining(output, LEDGER_OFF)).hasSize(1);
        assertThat(linesContaining(output, RADAR_OFF)).singleElement().matches(DisabledJobWarningsTest::isWarn);
    }

    @Test
    void saysNothingWhenEveryJobIsOn(CapturedOutput output) {
        warnings(archiver(true), anchor(true), ledger(true), radar(true), new MockEnvironment())
                .onApplicationReady();

        assertThat(output.getAll()).doesNotContain(ARCHIVER_OFF).doesNotContain(ANCHOR_OFF)
                .doesNotContain(LEDGER_OFF).doesNotContain(RADAR_OFF);
    }

    @Test
    void saysNothingInTheMigrateServiceWhereEveryJobIsOffByDesign(CapturedOutput output) {
        MockEnvironment migrate = new MockEnvironment();
        migrate.setActiveProfiles("migrate");

        new DisabledJobWarnings(archiver(false), anchor(false), ledger(false), radar(false), summary(true),
                alerts(false), migrate).onApplicationReady();

        assertThat(output.getAll()).doesNotContain(ARCHIVER_OFF).doesNotContain(ANCHOR_OFF)
                .doesNotContain(LEDGER_OFF).doesNotContain(RADAR_OFF).doesNotContain(SUMMARY_WITHOUT_ALERTS);
    }

    @Test
    void saysNothingInTheAdminCommandsWhereEveryJobIsOffByDesign(CapturedOutput output) {
        MockEnvironment admin = new MockEnvironment();
        admin.setActiveProfiles("admin");

        new DisabledJobWarnings(archiver(false), anchor(false), ledger(false), radar(false), summary(true),
                alerts(false), admin).onApplicationReady();

        assertThat(output.getAll()).doesNotContain(ARCHIVER_OFF).doesNotContain(ANCHOR_OFF)
                .doesNotContain(LEDGER_OFF).doesNotContain(RADAR_OFF).doesNotContain(SUMMARY_WITHOUT_ALERTS);
    }

    /** Ruling 9: a summary turned on while alerts are off would send nothing, so the start says so once. */
    @Test
    void warnsOnceWhenTheSummaryIsOnAndAlertsAreOff(CapturedOutput output) {
        new DisabledJobWarnings(archiver(true), anchor(true), ledger(true), radar(true), summary(true),
                alerts(false), new MockEnvironment()).onApplicationReady();

        assertThat(linesContaining(output, SUMMARY_WITHOUT_ALERTS)).singleElement()
                .matches(DisabledJobWarningsTest::isWarn);
        assertThat(output.getAll()).doesNotContain(ARCHIVER_OFF).doesNotContain(ANCHOR_OFF)
                .doesNotContain(LEDGER_OFF).doesNotContain(RADAR_OFF);
    }

    /** The summary is off by default, like alerts, and says nothing then; with alerts on it goes out. */
    @Test
    void saysNothingAboutTheSummaryWhenItIsOffOrAlertsAreOn(CapturedOutput output) {
        for (boolean summaryOn : new boolean[] {false, true}) {
            new DisabledJobWarnings(archiver(true), anchor(true), ledger(true), radar(true), summary(summaryOn),
                    alerts(true), new MockEnvironment()).onApplicationReady();
        }
        new DisabledJobWarnings(archiver(true), anchor(true), ledger(true), radar(true), summary(false),
                alerts(false), new MockEnvironment()).onApplicationReady();

        assertThat(output.getAll()).doesNotContain("summary:");
    }

    /** The warnings with the summary and alerts off, as they are by default. */
    private static DisabledJobWarnings warnings(ArchiverProperties archiver, AnchorProperties anchor,
                                                LedgerProperties ledger, RadarProperties radar,
                                                Environment environment) {
        return new DisabledJobWarnings(archiver, anchor, ledger, radar, summary(false), alerts(false), environment);
    }

    private static List<String> linesContaining(CapturedOutput output, String text) {
        return output.getAll().lines().filter(line -> line.contains(text)).toList();
    }

    private static boolean isWarn(String line) {
        return line.matches(".*\\bWARN\\b.*");
    }

    private static ArchiverProperties archiver(boolean enabled) {
        return new ArchiverProperties(enabled, false, "-", Duration.ofHours(6), 3, Duration.ofMinutes(1),
                "witnyx-archiver/0.1 (+https://witnyx.dev)", List.of());
    }

    private static AnchorProperties anchor(boolean enabled) {
        return new AnchorProperties(enabled, "-", Duration.ofHours(1), Duration.ofHours(3), 3, Duration.ofSeconds(20),
                List.of());
    }

    private static LedgerProperties ledger(boolean enabled) {
        return new LedgerProperties(enabled, "-", "-", Duration.ofHours(23), List.of("production"));
    }

    private static RadarProperties radar(boolean enabled) {
        return new RadarProperties(enabled, "-", Duration.ofMinutes(50));
    }

    private static SummaryProperties summary(boolean enabled) {
        return new SummaryProperties(enabled, "-", 7);
    }

    private static AlertProperties alerts(boolean enabled) {
        if (!enabled) {
            return new AlertProperties(false, "", null, "", Duration.ofDays(30), 24, 50);
        }
        String key = Base64.getEncoder().encodeToString(
                "the disabled job warnings test's own key".getBytes(StandardCharsets.US_ASCII));
        return new AlertProperties(true, "alerts@witnyx.example", URI.create("https://app.example.com"), key,
                Duration.ofDays(30), 24, 50);
    }
}
