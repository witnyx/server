package com.witnyx.cloud.web;

import com.witnyx.cloud.testing.TestOidcProvider.Mode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.net.URI;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Ruling 8 end to end, with both timeouts at their shortest, 1 second: a call the provider never answers (the token
 * request, the keys, UserInfo) fails the sign-in within the read timeout, where Spring Security's own clients would
 * wait 30 seconds for the keys and for ever for the others. The browser lands on {@code /?signin=failed} and no one
 * is linked. The waits are the JDK client's own, on the system clock; each test takes about a second.
 */
@ExtendWith(OutputCaptureExtension.class)
class SignInTimeoutTest extends WebTest {

    /** Far above the 1-second timeout and far below the 30 seconds Spring Security's key reader would wait. */
    private static final Duration WELL_WITHIN = Duration.ofSeconds(10);

    private static final Map<Mode, String> ERROR_CODES = Map.of(
            Mode.HANG_TOKEN, "invalid_token_response",
            Mode.HANG_JWKS, "invalid_id_token",
            Mode.HANG_USER_INFO, "invalid_user_info_response");

    @Autowired
    WebProperties properties;

    @DynamicPropertySource
    static void shortestTimeouts(DynamicPropertyRegistry registry) {
        registry.add("witnyx.web.oidc.connect-timeout", () -> "1s");
        registry.add("witnyx.web.oidc.read-timeout", () -> "1s");
    }

    @AfterEach
    void releaseTheProvider() {
        PROVIDER.releaseHangs();
    }

    @Test
    void theTimeoutsComeFromTheSettings() {
        assertThat(properties.oidc().connectTimeout()).isEqualTo(Duration.ofSeconds(1));
        assertThat(properties.oidc().readTimeout()).isEqualTo(Duration.ofSeconds(1));
    }

    @ParameterizedTest
    @EnumSource(value = Mode.class, names = {"HANG_TOKEN", "HANG_JWKS", "HANG_USER_INFO"})
    void aCallTheProviderNeverAnswersFailsTheSignInWithinTheReadTimeout(Mode mode, CapturedOutput output) {
        UUID tenant = newTenant().id();
        String email = newEmail();
        newPerson(tenant, email);
        PROVIDER.signInAs(newSubject(), email, true, "Provider Name", mode);

        long started = System.nanoTime();
        WebSession session = WebSession.signIn(port, PROVIDER);
        Duration took = Duration.ofNanos(System.nanoTime() - started);

        assertThat(session.landing()).isEqualTo(URI.create("/?signin=failed"));
        assertThat(took).isLessThan(WELL_WITHIN);
        assertThat(session.get("/api/v1/me").statusCode()).isEqualTo(401);
        assertThat(identities.list(tenant)).singleElement().satisfies(person -> assertThat(person.linked())
                .isFalse());
        assertThat(output).contains("web sign-in failed: org.springframework.security.oauth2.core."
                + "OAuth2AuthenticationException (" + ERROR_CODES.get(mode) + ")");
    }

    /** A hung call holds nothing back: once the provider answers again, the next sign-in works. */
    @Test
    void theSignInAfterAHungCallWorks() {
        String email = newEmail();
        newPerson(newTenant().id(), email);
        PROVIDER.signInAs(newSubject(), email, true, "Provider Name", Mode.HANG_TOKEN);
        WebSession.signIn(port, PROVIDER);
        PROVIDER.releaseHangs();

        SignedIn person = signedIn();

        assertThat(person.session().get("/api/v1/me").statusCode()).isEqualTo(200);
    }
}
