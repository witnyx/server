package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.bind.PropertySourcesPlaceholdersResolver;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.core.env.MutablePropertySources;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThatNoException;

/**
 * The sign-up's settings, its switch and its pending state (plan M7, rulings M7-3 and M7-4): the caps' bounds, the
 * versions' form, when the switch is on, the documents' addresses, and what a pending sign-up shows and allows.
 */
@ExtendWith(OutputCaptureExtension.class)
class SignUpPropertiesTest {

    private static final WebProperties.Oidc OIDC = new WebProperties.Oidc("https://idp.example.com/realms/rl",
            URI.create("https://idp.example.com/realms/rl/auth"), URI.create("https://idp.example.com/realms/rl/token"),
            URI.create("https://idp.example.com/realms/rl/certs"), null, "client", "secret", null, null);

    private static WebProperties web(boolean enabled, String website) {
        return new WebProperties(enabled, URI.create("https://app.example.com"), OIDC, false,
                website == null ? null : URI.create(website), null);
    }

    private static SignUpProperties signUp(boolean enabled, String terms, String dpa) {
        return new SignUpProperties(enabled, 25, 5, terms, dpa, "");
    }

    @Test
    void aCapBelowZeroStopsTheStartAndZeroIsAllowed() {
        assertThatThrownBy(() -> new SignUpProperties(false, -1, 5, "", "", ""))
                .hasMessage("witnyx.signup.max-workspaces must be 0 or more");
        assertThatThrownBy(() -> new SignUpProperties(false, 25, -1, "", "", ""))
                .hasMessage("witnyx.signup.max-per-day must be 0 or more");
        assertThatNoException().isThrownBy(() -> new SignUpProperties(true, 0, 0, "1", "1", ""));
    }

    @ParameterizedTest
    @ValueSource(strings = {"2027-01-15", "1", "v1.0", "a_b-c.d", "x234567890123456789012345678901234567890"})
    void aVersionIsUpTo40LettersDigitsDotsHyphensOrUnderscores(String version) {
        assertThatNoException().isThrownBy(() -> signUp(true, version, version).check());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " 1", "-1", ".1", "1 0", "1/0", "x2345678901234567890123456789012345678901"})
    void anyOtherVersionFailsTheCheckWhileSignUpIsOn(String version) {
        assertThatThrownBy(() -> signUp(true, version, "1").check())
                .hasMessage("witnyx.signup.terms-version must be 1 to 40 letters, digits, dots, hyphens or "
                        + "underscores, starting with a letter or digit, when witnyx.signup.enabled is true");
        assertThatThrownBy(() -> signUp(true, "1", version).check())
                .hasMessageStartingWith("witnyx.signup.dpa-version must be");
        assertThatNoException().isThrownBy(() -> signUp(false, version, version).check());
    }

    static Stream<String> notAnAddress() {
        return Stream.of("owner", "a@b.example,c@d.example", "a@b.example" + (char) 10, "a".repeat(250) + "@b.cd");
    }

    @ParameterizedTest
    @MethodSource("notAnAddress")
    void aNotifyToThatIsNotOneAddressTurnsSignUpOff(String notifyTo) {
        SignUpProperties settings = new SignUpProperties(true, 25, 5, "1", "2", notifyTo);

        assertThatThrownBy(settings::check).isInstanceOf(IllegalStateException.class)
                .hasMessage("witnyx.signup.notify-to must be one email address of at most 254 characters");
    }

    @Test
    void anEmptyNotifyToPasses() {
        assertThatNoException().isThrownBy(() -> signUp(true, "1", "2").check());
        assertThat(new SignUpProperties(true, 25, 5, "1", "2", null).notifyTo()).isEmpty();
        assertThatNoException().isThrownBy(
                () -> new SignUpProperties(true, 25, 5, "1", "2", "owner@example.com").check());
    }

    @Test
    void theSwitchIsOnOnlyWithTheWebOnAWebsiteAndBothVersions(CapturedOutput output) {
        assertThat(new SignUpSwitch(signUp(true, "1", "2"), web(true, "https://witnyx.dev")).on()).isTrue();
        assertThat(new SignUpSwitch(signUp(false, "1", "2"), web(true, "https://witnyx.dev")).on()).isFalse();
        assertThat(new SignUpSwitch(signUp(true, "1", "2"), web(false, "https://witnyx.dev")).on()).isFalse();
        assertThat(new SignUpSwitch(signUp(true, "1", "2"), web(true, null)).on()).isFalse();
        assertThat(new SignUpSwitch(signUp(true, "", "2"), web(true, "https://witnyx.dev")).on()).isFalse();

        assertThat(output).contains("sign-up: witnyx.signup.enabled is true while the web is off; sign-up stays off")
                .contains("sign-up: witnyx.web.website-url must be set when witnyx.signup.enabled is true")
                .contains("sign-up: witnyx.signup.terms-version must be");
    }

    @Test
    void theDocumentsAreTheTwoPagesOfTheWebsite() {
        SignUpSwitch on = new SignUpSwitch(signUp(true, "1", "2"), web(true, "HTTPS://Witnyx.dev/"));

        assertThat(on.termsUrl()).isEqualTo(URI.create("https://Witnyx.dev/beta-terms.html"));
        assertThat(on.dpaUrl()).isEqualTo(URI.create("https://Witnyx.dev/processing-agreement.html"));
    }

    @Test
    void aPendingSignUpLastsThirtyMinutesTakesFiveAttemptsAndShowsOnlyItsTime() {
        Instant at = Instant.parse("2027-01-20T09:15:00Z");
        PendingSignUp pending = new PendingSignUp("https://idp.example.com", "subject-1", "dana@example.com", at);

        assertThat(pending.usableAt(at)).isTrue();
        assertThat(pending.usableAt(at.plus(Duration.ofMinutes(30)).minusMillis(1))).isTrue();
        assertThat(pending.usableAt(at.plus(Duration.ofMinutes(30)))).isFalse();
        assertThat(pending.usableAt(at.minusMillis(1))).isFalse();
        for (int i = 0; i < PendingSignUp.MAX_ATTEMPTS; i++) {
            assertThat(pending.tryAttempt()).isTrue();
        }
        assertThat(pending.tryAttempt()).isFalse();
        assertThat(pending.toString()).isEqualTo("PendingSignUp[offeredAt=2027-01-20T09:15:00Z]");
    }

    /** Spring's own mapping would turn WITNYX_SIGNUP_MAX_WORKSPACES into max.workspaces; application.yml names each. */
    @Test
    void theFiveEnvironmentVariablesBindToTheSettingsThroughApplicationYml() throws IOException {
        List<PropertySource<?>> yaml = new YamlPropertySourceLoader()
                .load("application.yml", new ClassPathResource("application.yml"));
        MutablePropertySources sources = new MutablePropertySources();
        sources.addFirst(new SystemEnvironmentPropertySource("systemEnvironment", Map.<String, Object>of(
                "WITNYX_SIGNUP_ENABLED", "true", "WITNYX_SIGNUP_MAX_WORKSPACES", "40",
                "WITNYX_SIGNUP_MAX_PER_DAY", "7", "WITNYX_SIGNUP_TERMS_VERSION", "2027-01-15",
                "WITNYX_SIGNUP_DPA_VERSION", "2027-01-16")));
        yaml.forEach(sources::addLast);
        Binder binder = new Binder(ConfigurationPropertySources.from(sources),
                new PropertySourcesPlaceholdersResolver(sources));

        assertThat(binder.bind("witnyx.signup", SignUpProperties.class).get())
                .isEqualTo(new SignUpProperties(true, 40, 7, "2027-01-15", "2027-01-16", ""));

        MutablePropertySources none = new MutablePropertySources();
        yaml.forEach(none::addLast);
        assertThat(new Binder(ConfigurationPropertySources.from(none), new PropertySourcesPlaceholdersResolver(none))
                .bind("witnyx.signup", SignUpProperties.class).get())
                .isEqualTo(new SignUpProperties(false, 25, 5, "", "", ""));
    }
}
