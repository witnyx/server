package com.witnyx.cloud.alert;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.bind.PropertySourcesPlaceholdersResolver;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** {@code witnyx.alerts}: the settings for alert emails and acknowledge links (rulings 10 to 12). */
class AlertPropertiesTest {

    private static final String KEY = Base64.getEncoder().encodeToString(new byte[32]);
    private static final URI BASE = URI.create("https://app.example.com");
    private static final Duration VALID_FOR = Duration.ofDays(30);

    @Test
    void theProductionDefaultsBindWithAlertsOffAndNoKey() throws IOException {
        assertThat(bind("application.yml")).isEqualTo(
                new AlertProperties(false, "", null, "", VALID_FOR, 24, 50));
    }

    @Test
    void theTestProfileKeepsAlertsOffWithAnEmptyKey() throws IOException {
        assertThat(bind("application-test.yml", "application.yml")).isEqualTo(
                new AlertProperties(false, "", null, "", VALID_FOR, 24, 50));
    }

    @Test
    void everyKeyBindsFromTheirKebabCaseNames() {
        AlertProperties bound = bind(Map.of(
                "witnyx.alerts.enabled", "true",
                "witnyx.alerts.from", "alerts@example.com",
                "witnyx.alerts.ack-base-url", "https://app.example.com/base",
                "witnyx.alerts.ack-key", KEY,
                "witnyx.alerts.ack-valid-for", "PT12H",
                "witnyx.alerts.max-attempts", "3",
                "witnyx.alerts.max-findings-per-message", "7"));

        assertThat(bound).isEqualTo(new AlertProperties(true, "alerts@example.com",
                URI.create("https://app.example.com/base"), KEY, Duration.ofHours(12), 3, 7));
    }

    @Test
    void aMissingKeyBindsAsNoKey() {
        AlertProperties bound = bind(Map.of(
                "witnyx.alerts.enabled", "false",
                "witnyx.alerts.ack-valid-for", "P30D",
                "witnyx.alerts.max-attempts", "24",
                "witnyx.alerts.max-findings-per-message", "50"));

        assertThat(bound.ackKey()).isEmpty();
        assertThat(bound.from()).isEmpty();
        assertThatThrownBy(bound::ackKeyBytes).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void theLimitsAreCheckedWhetherAlertsAreOnOrOff() {
        for (boolean enabled : new boolean[] {false, true}) {
            assertRefused(() -> alerts(enabled, "alerts@example.com", BASE, KEY, Duration.ZERO, 24, 50),
                    "witnyx.alerts.ack-valid-for must be 1 second to 365 days");
            assertRefused(() -> alerts(enabled, "alerts@example.com", BASE, KEY, Duration.ofDays(-1), 24, 50),
                    "witnyx.alerts.ack-valid-for must be 1 second to 365 days");
            assertRefused(() -> alerts(enabled, "alerts@example.com", BASE, KEY, null, 24, 50),
                    "witnyx.alerts.ack-valid-for must be 1 second to 365 days");
            assertRefused(() -> alerts(enabled, "alerts@example.com", BASE, KEY, Duration.ofMillis(999), 24, 50),
                    "witnyx.alerts.ack-valid-for must be 1 second to 365 days");
            assertRefused(() -> alerts(enabled, "alerts@example.com", BASE, KEY,
                    Duration.ofDays(365).plusSeconds(1), 24, 50), "witnyx.alerts.ack-valid-for must be 1 second to 365 days");
            assertRefused(() -> alerts(enabled, "alerts@example.com", BASE, KEY, Duration.ofSeconds(Long.MAX_VALUE),
                    24, 50), "witnyx.alerts.ack-valid-for must be 1 second to 365 days");
            assertRefused(() -> alerts(enabled, "alerts@example.com", BASE, KEY, VALID_FOR, 0, 50),
                    "witnyx.alerts.max-attempts must be 1 to 1000");
            assertRefused(() -> alerts(enabled, "alerts@example.com", BASE, KEY, VALID_FOR, 1001, 50),
                    "witnyx.alerts.max-attempts must be 1 to 1000");
            assertRefused(() -> alerts(enabled, "alerts@example.com", BASE, KEY, VALID_FOR, 24, 0),
                    "witnyx.alerts.max-findings-per-message must be 1 to 500");
            assertRefused(() -> alerts(enabled, "alerts@example.com", BASE, KEY, VALID_FOR, 24, 501),
                    "witnyx.alerts.max-findings-per-message must be 1 to 500");
        }
    }

    @Test
    void theLimitsAcceptTheirEnds() {
        assertThat(alerts(true, "alerts@example.com", BASE, KEY, Duration.ofSeconds(1), 1, 1)).isNotNull();
        assertThat(alerts(true, "alerts@example.com", BASE, KEY, Duration.ofDays(365), 1, 1)).isNotNull();
        assertThat(alerts(true, "alerts@example.com", BASE, KEY, VALID_FOR, 1000, 500)).isNotNull();
    }

    @Test
    void withAlertsOffNoSenderBaseOrKeyIsNeeded() {
        assertThat(alerts(false, null, null, null, VALID_FOR, 24, 50).ackKey()).isEmpty();
        assertThat(alerts(false, "not an address", URI.create("ftp://x"), "not base64!", VALID_FOR, 24, 50)).isNotNull();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"alerts", "@example.com", "alerts@", "a b@example.com", "a@b@c", "a@example.com b",
            "a@example.com\n", "a@example.com,b@example.com", "a@exam\0ple.com", "a@example.com\033",
            "a@example.com\177", "a\205@example.com", "a@example.com\t"})
    void whenOnTheSenderMustBeOneAddress(String from) {
        assertRefused(() -> alerts(true, from, BASE, KEY, VALID_FOR, 24, 50),
                "witnyx.alerts.from must be one email address of at most 254 characters");
    }

    @ParameterizedTest
    @ValueSource(ints = {0x2028, 0x2029})
    void whenOnTheSenderMayNotHoldALineOrParagraphSeparator(int separator) {
        String from = "a@exam" + (char) separator + "ple.com";

        assertRefused(() -> alerts(true, from, BASE, KEY, VALID_FOR, 24, 50),
                "witnyx.alerts.from must be one email address of at most 254 characters");
    }

    @Test
    void theSenderIsAtMost254Characters() {
        String longest = "a".repeat(254 - "@example.com".length()) + "@example.com";

        assertThat(alerts(true, longest, BASE, KEY, VALID_FOR, 24, 50).from()).hasSize(254);
        assertRefused(() -> alerts(true, "a" + longest, BASE, KEY, VALID_FOR, 24, 50),
                "witnyx.alerts.from must be one email address of at most 254 characters");
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://app.example.com", "https://app.example.com/", "https://app.example.com/a/b",
            "HTTPS://app.example.com:8443", "http://localhost:8080", "http://127.0.0.1:8080/x",
            "http://[::1]:8080", "http://LOCALHOST"})
    void whenOnTheBaseIsHttpsOrHttpToALoopbackHost(String base) {
        assertThat(alerts(true, "alerts@example.com", URI.create(base), KEY, VALID_FOR, 24, 50).ackBaseUrl())
                .isEqualTo(URI.create(base));
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://app.example.com", "http://localhost.example.com", "http://10.0.0.1",
            "ftp://app.example.com", "https:///path", "/relative", "app.example.com", "https://app.example.com?a=b",
            "https://app.example.com/?", "https://app.example.com#top", "https://user@app.example.com",
            "https://user:secret@app.example.com", "mailto:someone@example.com"})
    void whenOnAnyOtherBaseIsRefused(String base) {
        assertRefused(() -> alerts(true, "alerts@example.com", URI.create(base), KEY, VALID_FOR, 24, 50),
                "witnyx.alerts.ack-base-url must be an absolute https URL (or http to a loopback host) "
                        + "without user info, query or fragment");
    }

    @Test
    void whenOnAMissingBaseIsRefused() {
        assertRefused(() -> alerts(true, "alerts@example.com", null, KEY, VALID_FOR, 24, 50),
                "witnyx.alerts.ack-base-url must be an absolute https URL (or http to a loopback host) "
                        + "without user info, query or fragment");
    }

    @Test
    void whenOnTheKeyMustDecodeToAtLeast32Bytes() {
        String thirtyOne = Base64.getEncoder().encodeToString(new byte[31]);
        String thirtyTwo = Base64.getEncoder().encodeToString(new byte[32]);
        String sixtyFour = Base64.getEncoder().encodeToString(new byte[64]);

        assertThat(alerts(true, "alerts@example.com", BASE, thirtyTwo, VALID_FOR, 24, 50).ackKeyBytes()).hasSize(32);
        assertThat(alerts(true, "alerts@example.com", BASE, sixtyFour, VALID_FOR, 24, 50).ackKeyBytes()).hasSize(64);
        for (String key : new String[] {null, "", thirtyOne, "not base64!", "====", thirtyTwo.substring(1),
                " " + thirtyTwo, thirtyTwo + "\n",
                // URL-safe text is not standard base64 once it holds a dash or an underscore
                Base64.getUrlEncoder().encodeToString(bytesOf(32, (byte) 0xFB))}) {
            assertRefused(() -> alerts(true, "alerts@example.com", BASE, key, VALID_FOR, 24, 50),
                    "witnyx.alerts.ack-key must be base64 text that decodes to at least 32 bytes");
        }
    }

    @Test
    void theKeyBytesAreACopyEveryTime() {
        AlertProperties properties = alerts(true, "alerts@example.com", BASE, KEY, VALID_FOR, 24, 50);

        byte[] first = properties.ackKeyBytes();
        first[0] = 99;

        assertThat(properties.ackKeyBytes()[0]).isZero();
    }

    @Test
    void withAlertsOffTheKeyBytesAreRefusedEvenWhenAKeyIsSet() {
        AlertProperties properties = alerts(false, "", null, KEY, VALID_FOR, 24, 50);

        assertThatThrownBy(properties::ackKeyBytes)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("witnyx.alerts has no acknowledge key");
    }

    /** The messages are fixed text: whatever is wrong, the value is not in them. */
    @Test
    void noMessageQuotesAValue() {
        String secret = "s3cr3t-value-ZZZ";
        List<Runnable> bad = List.of(
                () -> alerts(true, "no-at-sign-" + secret, BASE, KEY, VALID_FOR, 24, 50),
                () -> alerts(true, "alerts@example.com", URI.create("http://" + secret + ".example.com"), KEY,
                        VALID_FOR, 24, 50),
                () -> alerts(true, "alerts@example.com", URI.create("https://user:" + secret + "@example.com"), KEY,
                        VALID_FOR, 24, 50),
                () -> alerts(true, "alerts@example.com", BASE, secret, VALID_FOR, 24, 50),
                () -> alerts(true, "alerts@example.com", BASE, Base64.getEncoder().encodeToString(secret.getBytes()),
                        VALID_FOR, 24, 50),
                () -> alerts(true, "alerts@example.com", BASE, KEY, VALID_FOR, 5000, 50));

        for (Runnable run : bad) {
            assertThatThrownBy(run::run)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageStartingWith("witnyx.alerts.")
                    .satisfies(e -> assertThat(e.getMessage())
                            .doesNotContain(secret)
                            .doesNotContain("5000")
                            .doesNotContain(Base64.getEncoder().encodeToString(secret.getBytes())));
        }
    }

    @Test
    void toStringHidesTheKey() {
        AlertProperties on = alerts(true, "alerts@example.com", BASE, KEY, VALID_FOR, 24, 50);
        AlertProperties off = alerts(false, "", null, "", VALID_FOR, 24, 50);

        assertThat(on.toString()).doesNotContain(KEY).contains("ackKey=(set)")
                .isEqualTo("AlertProperties[enabled=true, from=alerts@example.com, ackBaseUrl=https://app.example.com, "
                        + "ackKey=(set), ackValidFor=PT720H, maxAttempts=24, maxFindingsPerMessage=50]");
        assertThat(off.toString()).contains("ackKey=(none)");
    }

    private static void assertRefused(Runnable construct, String message) {
        assertThatThrownBy(construct::run).isInstanceOf(IllegalArgumentException.class).hasMessage(message);
    }

    private static AlertProperties alerts(boolean enabled, String from, URI base, String key, Duration validFor,
                                          int maxAttempts, int maxFindings) {
        return new AlertProperties(enabled, from, base, key, validFor, maxAttempts, maxFindings);
    }

    private static byte[] bytesOf(int length, byte value) {
        byte[] bytes = new byte[length];
        Arrays.fill(bytes, value);
        return bytes;
    }

    /** Binds {@code witnyx.alerts} from the given YAML files, later files filling in what earlier ones lack. */
    private static AlertProperties bind(String... files) throws IOException {
        List<PropertySource<?>> sources = new ArrayList<>();
        for (String file : files) {
            sources.addAll(new YamlPropertySourceLoader().load(file, new ClassPathResource(file)));
        }
        return new Binder(ConfigurationPropertySources.from(sources), new PropertySourcesPlaceholdersResolver(sources))
                .bind("witnyx.alerts", AlertProperties.class)
                .get();
    }

    private static AlertProperties bind(Map<String, Object> properties) {
        return new Binder(ConfigurationPropertySources.from(new MapPropertySource("test", properties)))
                .bind("witnyx.alerts", AlertProperties.class)
                .get();
    }
}
