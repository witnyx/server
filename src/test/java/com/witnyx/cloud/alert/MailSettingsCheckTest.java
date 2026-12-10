package com.witnyx.cloud.alert;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The start-up refusal of ruling 17: with alerts on, mail leaves this host only over TLS. */
class MailSettingsCheckTest {

    private static final String NEEDS_HOST = "spring.mail.host must be set when witnyx.alerts.enabled is true";
    private static final String NEEDS_TLS = "alert emails need TLS: set spring.mail.properties.mail.smtp.starttls"
            + ".required to true, spring.mail.ssl.enabled to true, or spring.mail.protocol to smtps; plain SMTP is "
            + "allowed to a loopback host only";
    private static final String NEEDS_TIMEOUTS = "alert emails need all three timeouts: set connectiontimeout, "
            + "timeout and writetimeout under spring.mail.properties for the protocol in use";
    private static final String REQUIRED = "mail.smtp.starttls.required";

    @Test
    void withAlertsOffNothingIsChecked() {
        assertThatCode(() -> MailSettingsCheck.check(false, "", "smtp", false, Map.of())).doesNotThrowAnyException();
        assertThatCode(() -> MailSettingsCheck.check(false, "smtp.example.com", "smtp", false, Map.of()))
                .doesNotThrowAnyException();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"  "})
    void alertsNeedAHost(String host) {
        assertThatThrownBy(() -> MailSettingsCheck.check(true, host, "smtp", true, Map.of(REQUIRED, "true")))
                .isInstanceOf(IllegalStateException.class).hasMessage(NEEDS_HOST);
    }

    /** STARTTLS that is only enabled falls back to plain text when the server does not offer it. */
    @Test
    void plainOrOptionalTlsToAnotherHostIsRefused() {
        for (Map<String, String> properties : List.of(Map.<String, String>of(),
                Map.of("mail.smtp.starttls.enable", "true"), Map.of(REQUIRED, "false"), Map.of(REQUIRED, "yes"))) {
            assertThatThrownBy(() -> MailSettingsCheck.check(true, "smtp.example.com", "smtp", false, properties))
                    .isInstanceOf(IllegalStateException.class).hasMessage(NEEDS_TLS);
        }
    }

    @Test
    void requiredStartTlsOrSmtpsIsAccepted() {
        assertThatCode(() -> MailSettingsCheck.check(true, "smtp.example.com", "smtp", false,
                with("smtp", REQUIRED, "true"))).doesNotThrowAnyException();
        assertThatCode(() -> MailSettingsCheck.check(true, "smtp.example.com", "smtp", false,
                with("smtp", REQUIRED, "TRUE"))).doesNotThrowAnyException();
        assertThatCode(() -> MailSettingsCheck.check(true, "smtp.example.com", "smtps", false, with("smtps")))
                .doesNotThrowAnyException();
    }

    /**
     * TLS from the first byte (port 465) on the protocol smtp, as Spring Boot's spring.mail.ssl.enabled sets it up.
     * Boot names the property it sets after the protocol, mail.&lt;protocol&gt;.ssl.enable, so on any other protocol
     * name the flag says nothing about the smtp transport.
     */
    @Test
    void implicitTlsOnTheProtocolSmtpIsAccepted() {
        assertThatCode(() -> MailSettingsCheck.check(true, "smtp.example.com", "smtp", true, with("smtp")))
                .doesNotThrowAnyException();
        assertThatCode(() -> MailSettingsCheck.check(true, "smtp.example.com", "smtps", true, with("smtps")))
                .doesNotThrowAnyException();
        assertThatThrownBy(() -> MailSettingsCheck.check(true, "smtp.example.com", "SMTP", true, Map.of()))
                .isInstanceOf(IllegalStateException.class).hasMessage(NEEDS_TLS);
    }

    @ParameterizedTest
    @ValueSource(strings = {"localhost", "LOCALHOST", "127.0.0.1", "::1", "[::1]"})
    void aLoopbackHostMayTakePlainSmtp(String host) {
        assertThatCode(() -> MailSettingsCheck.check(true, host, "smtp", false, with("smtp")))
                .doesNotThrowAnyException();
    }

    /** With alerts on, all three timeouts of the active protocol must be set, or a stalled server blocks the job. */
    @Test
    void aMissingTimeoutForTheActiveProtocolIsRefused() {
        for (String protocol : List.of("smtp", "smtps")) {
            for (String name : List.of("connectiontimeout", "timeout", "writetimeout")) {
                Map<String, String> properties = with(protocol);
                properties.remove("mail." + protocol + "." + name);
                assertThatThrownBy(() -> MailSettingsCheck.check(true, "localhost", protocol, false, properties))
                        .isInstanceOf(IllegalStateException.class).hasMessage(NEEDS_TIMEOUTS);
            }
        }
    }

    /** smtps reads mail.smtps.*: the smtp timeouts do not count for it, and the other way round. */
    @Test
    void theTimeoutsOfTheOtherProtocolDoNotCount() {
        assertThatThrownBy(() -> MailSettingsCheck.check(true, "smtp.example.com", "smtps", false, with("smtp")))
                .isInstanceOf(IllegalStateException.class).hasMessage(NEEDS_TIMEOUTS);
        assertThatThrownBy(() -> MailSettingsCheck.check(true, "smtp.example.com", "smtp", false,
                with("smtps", REQUIRED, "true"))).isInstanceOf(IllegalStateException.class)
                .hasMessage(NEEDS_TIMEOUTS);
        assertThatCode(() -> MailSettingsCheck.check(false, "", "smtps", false, Map.of()))
                .doesNotThrowAnyException();
    }

    /** The packaged application.yml with the protocol smtps carries the smtps timeouts. */
    @Test
    void theShippedSettingsWithSmtpsPass() throws IOException {
        assertThatCode(() -> new MailSettingsCheck(alerts(true), environment(Map.of(
                "spring.mail.host", "smtp.example.com", "spring.mail.protocol", "smtps"))))
                .doesNotThrowAnyException();
    }

    /** application.yml asks for STARTTLS, so a host is all that alerts need; switching TLS off stops the start. */
    @Test
    void theShippedSettingsPassOnceAHostIsSet() throws IOException {
        assertThatCode(() -> new MailSettingsCheck(alerts(true),
                environment(Map.of("spring.mail.host", "smtp.example.com")))).doesNotThrowAnyException();
        assertThatThrownBy(() -> new MailSettingsCheck(alerts(true), environment(Map.of())))
                .isInstanceOf(IllegalStateException.class).hasMessage(NEEDS_HOST);
        assertThatThrownBy(() -> new MailSettingsCheck(alerts(true), environment(Map.of(
                "spring.mail.host", "smtp.example.com",
                "spring.mail.properties.mail.smtp.starttls.required", "false"))))
                .isInstanceOf(IllegalStateException.class).hasMessage(NEEDS_TLS);
        assertThatCode(() -> new MailSettingsCheck(alerts(false), environment(Map.of())))
                .doesNotThrowAnyException();
    }

    /** spring.mail.ssl.enabled in place of STARTTLS, through the same binding as the mail starter. */
    @Test
    void sslEnabledInTheSettingsCountsAsTls() throws IOException {
        assertThatCode(() -> new MailSettingsCheck(alerts(true), environment(Map.of(
                "spring.mail.host", "smtp.example.com",
                "spring.mail.port", "465",
                "spring.mail.ssl.enabled", "true",
                "spring.mail.properties.mail.smtp.starttls.required", "false")))).doesNotThrowAnyException();
        assertThatThrownBy(() -> new MailSettingsCheck(alerts(true), environment(Map.of(
                "spring.mail.host", "smtp.example.com",
                "spring.mail.ssl.enabled", "false",
                "spring.mail.properties.mail.smtp.starttls.required", "false"))))
                .isInstanceOf(IllegalStateException.class).hasMessage(NEEDS_TLS);
    }

    /** The settings are read as the mail starter binds them, so a key written in brackets counts too. */
    @Test
    void theSettingsAreBoundAsSpringBootBindsThem() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                "spring.mail.host", "smtp.example.com",
                "spring.mail.properties[mail.smtp.starttls.required]", "true",
                "spring.mail.properties[mail.smtp.connectiontimeout]", "30000",
                "spring.mail.properties[mail.smtp.timeout]", "30000",
                "spring.mail.properties[mail.smtp.writetimeout]", "30000")));

        assertThatCode(() -> new MailSettingsCheck(alerts(true), environment)).doesNotThrowAnyException();
    }

    /** The three timeouts for {@code protocol}, plus the extra pairs; a map the test may change. */
    private static Map<String, String> with(String protocol, String... pairs) {
        Map<String, String> properties = new HashMap<>();
        for (String name : List.of("connectiontimeout", "timeout", "writetimeout")) {
            properties.put("mail." + protocol + "." + name, "30000");
        }
        for (int i = 0; i < pairs.length; i += 2) {
            properties.put(pairs[i], pairs[i + 1]);
        }
        return properties;
    }

    /** {@code overrides} first, then the shipped application.yml. */
    private static StandardEnvironment environment(Map<String, Object> overrides) throws IOException {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("overrides", overrides));
        for (PropertySource<?> source : new YamlPropertySourceLoader()
                .load("application.yml", new ClassPathResource("application.yml"))) {
            environment.getPropertySources().addLast(source);
        }
        return environment;
    }

    private static AlertProperties alerts(boolean enabled) {
        return new AlertProperties(enabled, "alerts@example.com", URI.create("https://app.example.com"),
                Base64.getEncoder().encodeToString(new byte[32]), Duration.ofDays(30), 24, 50);
    }
}
