package com.witnyx.cloud;

import com.witnyx.cloud.alert.AlertProperties;
import com.witnyx.cloud.anchor.AnchorProperties;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.ledger.history.GithubProperties;
import com.witnyx.cloud.ledger.history.GithubProperties.GhsaHistory;
import com.witnyx.cloud.ledger.history.GithubProperties.KevHistory;
import com.witnyx.cloud.ledger.nvd.NvdProperties;
import com.witnyx.cloud.web.WebProperties;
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
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What a fresh install says once at start about what is off (plan M9d, Decision 5): the web app, alerts, the anchor
 * without a primary provider, and the two ledger keys. Nothing is said for what is on, nor in the migrate and
 * admin services, and never a value.
 */
@ExtendWith(OutputCaptureExtension.class)
class OptionalFeatureNoticesTest {

    private static final String WEB = "web: off (witnyx.web.enabled is false); every address but the upload, "
            + "the acknowledge links and the health check answers 404";
    private static final String ALERTS = "alerts: off (witnyx.alerts.enabled is false); no alert email goes out";
    private static final String ANCHOR = "anchor: no primary timestamp provider configured";
    private static final String GITHUB = "ledger: no GitHub token (WITNYX_GITHUB_TOKEN); the history imports stay "
            + "under GitHub's 60 requests an hour and take days";
    private static final String NVD_START = "ledger: no NVD API key (WITNYX_NVD_API_KEY); NVD is asked once every ";
    private static final String NVD_65 = NVD_START + "6.5 seconds";

    @Test
    void runsWhenTheApplicationIsReady() throws NoSuchMethodException {
        EventListener listener = OptionalFeatureNotices.class.getMethod("onApplicationReady")
                .getAnnotation(EventListener.class);

        assertThat(listener).isNotNull();
        assertThat(listener.value()).containsExactly(ApplicationReadyEvent.class);
    }

    @Test
    void aFreshInstallLogsEachOfTheFiveLinesOnce(CapturedOutput output) {
        notices(false, false, true, List.of(), true, "", "", Duration.parse("PT6.5S"), new MockEnvironment())
                .onApplicationReady();

        assertThat(linesContaining(output, WEB)).singleElement().matches(OptionalFeatureNoticesTest::isInfo);
        assertThat(linesContaining(output, ALERTS)).singleElement().matches(OptionalFeatureNoticesTest::isInfo);
        assertThat(linesContaining(output, ANCHOR)).singleElement().matches(OptionalFeatureNoticesTest::isWarn);
        assertThat(linesContaining(output, GITHUB)).singleElement().matches(OptionalFeatureNoticesTest::isInfo);
        assertThat(linesContaining(output, NVD_65)).singleElement().matches(OptionalFeatureNoticesTest::isInfo);
    }

    @Test
    void saysNothingForWhatIsOn(CapturedOutput output) {
        notices(true, true, true, List.of(primary()), true, "ghp_TEST_VALUE", "nvd-test-value",
                Duration.parse("PT6.5S"), new MockEnvironment()).onApplicationReady();

        assertThat(output.getAll()).doesNotContain("web: off").doesNotContain("alerts: off")
                .doesNotContain("anchor: no primary").doesNotContain("ledger: no GitHub token")
                .doesNotContain("ledger: no NVD API key");
    }

    @Test
    void saysNothingAboutAFallbackOnlyAnchorBeingOnWithAPrimary(CapturedOutput output) {
        notices(true, true, true, List.of(primary(), fallback()), true, "t", "k", Duration.ofSeconds(6),
                new MockEnvironment()).onApplicationReady();

        assertThat(output.getAll()).doesNotContain("anchor: no primary");
    }

    @Test
    void saysNothingAboutTheLedgerOrTheAnchorWhenTheyAreSwitchedOff(CapturedOutput output) {
        notices(true, true, false, List.of(), false, "", "", Duration.parse("PT6.5S"), new MockEnvironment())
                .onApplicationReady();

        assertThat(output.getAll()).doesNotContain("ledger: no ").doesNotContain("anchor: no primary");
    }

    @Test
    void theNvdIntervalIsWrittenAsTheShippedDefaultSays(CapturedOutput output) {
        notices(true, true, true, List.of(primary()), true, "t", "", Duration.parse("PT6.5S"),
                new MockEnvironment()).onApplicationReady();
        assertThat(linesContaining(output, NVD_START)).singleElement().matches(line -> line.endsWith("once every 6.5 seconds"));

        notices(true, true, true, List.of(primary()), true, "t", "", Duration.parse("PT6S"),
                new MockEnvironment()).onApplicationReady();
        assertThat(linesContaining(output, NVD_START)).hasSize(2).last().matches(line -> line.endsWith("once every 6 seconds"));
        // The messages alone, without the log line's timestamp: 13:00:56.504 holds "6.50".
        assertThat(linesContaining(output, NVD_START)).map(line -> line.substring(line.indexOf(NVD_START)))
                .containsExactly(NVD_65, NVD_START + "6 seconds");
    }

    @Test
    void saysNothingInTheMigrateService(CapturedOutput output) {
        MockEnvironment migrate = new MockEnvironment();
        migrate.setActiveProfiles("migrate");

        notices(false, false, true, List.of(), true, "", "", Duration.parse("PT6.5S"), migrate).onApplicationReady();

        assertThat(output.getAll()).doesNotContain("web: off").doesNotContain("alerts: off")
                .doesNotContain("anchor: no primary").doesNotContain("ledger: no ");
    }

    @Test
    void saysNothingInTheAdminCommands(CapturedOutput output) {
        MockEnvironment admin = new MockEnvironment();
        admin.setActiveProfiles("admin");

        notices(false, false, true, List.of(), true, "", "", Duration.parse("PT6.5S"), admin).onApplicationReady();

        assertThat(output.getAll()).doesNotContain("web: off").doesNotContain("alerts: off")
                .doesNotContain("anchor: no primary").doesNotContain("ledger: no ");
    }

    @Test
    void neverLogsAValue(CapturedOutput output) {
        notices(false, false, true, List.of(), true, "ghp_TEST_VALUE", "nvd-test-value", Duration.parse("PT6.5S"),
                new MockEnvironment()).onApplicationReady();

        assertThat(output.getAll()).doesNotContain("ghp_TEST_VALUE").doesNotContain("nvd-test-value");
    }

    private static OptionalFeatureNotices notices(boolean web, boolean alerts, boolean ledgerOn,
                                                  List<AnchorProperties.Provider> providers, boolean anchorOn,
                                                  String token, String key, Duration nvdInterval,
                                                  Environment environment) {
        // the ledger's own switch is the third flag; the anchor's is anchorOn
        return new OptionalFeatureNotices(webProperties(web), alertProperties(alerts), anchor(anchorOn, providers),
                ledger(ledgerOn), github(token), nvd(key, nvdInterval), environment);
    }

    private static List<String> linesContaining(CapturedOutput output, String text) {
        return output.getAll().lines().filter(line -> line.contains(text)).toList();
    }

    private static boolean isInfo(String line) {
        return line.matches(".*\\bINFO\\b.*");
    }

    private static boolean isWarn(String line) {
        return line.matches(".*\\bWARN\\b.*");
    }

    private static WebProperties webProperties(boolean enabled) {
        return new WebProperties(enabled, null, null, false, null, null);
    }

    private static AlertProperties alertProperties(boolean enabled) {
        if (!enabled) {
            return new AlertProperties(false, "", null, "", Duration.ofDays(30), 24, 50);
        }
        String key = Base64.getEncoder().encodeToString(
                "the optional feature notices test's own key!".getBytes(StandardCharsets.US_ASCII));
        return new AlertProperties(true, "alerts@witnyx.example", URI.create("https://app.example.com"), key,
                Duration.ofDays(30), 24, 50);
    }

    private static AnchorProperties anchor(boolean enabled, List<AnchorProperties.Provider> providers) {
        return new AnchorProperties(enabled, "-", Duration.ofHours(1), Duration.ofHours(3), 3, Duration.ofSeconds(20),
                providers);
    }

    private static AnchorProperties.Provider primary() {
        return new AnchorProperties.Provider("one", URI.create("https://tsa.example.eu/tsr"), false,
                AnchorProperties.Provider.PRIMARY, Path.of("/etc/witnyx/one.pem"));
    }

    private static AnchorProperties.Provider fallback() {
        return new AnchorProperties.Provider("two", URI.create("https://tsa2.example.eu/tsr"), false,
                AnchorProperties.Provider.FALLBACK, Path.of("/etc/witnyx/two.pem"));
    }

    private static LedgerProperties ledger(boolean enabled) {
        return new LedgerProperties(enabled, "-", "-", Duration.ofHours(23), List.of("production"));
    }

    private static GithubProperties github(String token) {
        Instant since = Instant.parse("2025-01-01T00:00:00Z");
        return new GithubProperties(URI.create("https://api.github.com"), URI.create("https://raw.githubusercontent.com"),
                token, Duration.ofSeconds(1), 50,
                new KevHistory(true, "cisagov/kev-data", "known_exploited_vulnerabilities.json", since,
                        Instant.parse("2025-01-27T22:38:50Z"), "2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f", 33_554_432L),
                new GhsaHistory(true, "github/advisory-database", 200, 4_194_304L));
    }

    private static NvdProperties nvd(String key, Duration withoutKey) {
        return new NvdProperties(true, URI.create("https://services.nvd.nist.gov"), key, withoutKey,
                Duration.ofMillis(700), 500, 8_388_608L);
    }
}
