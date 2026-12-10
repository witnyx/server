package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Ruling 12 in a running service: the web is turned on, but its connect timeout is 0 seconds, which fails its check
 * and which the JDK's client would refuse. The service starts anyway, the start-up log has the one error line, and
 * the web chain answers as if the web were off, while uploads, acknowledgements and health answer as before.
 */
@ExtendWith(OutputCaptureExtension.class)
class WebSettingRefusedTest extends WebTest {

    private static final String ERROR_LINE = "web: witnyx.web.oidc.connect-timeout must be from 1 second to 2 "
            + "minutes when witnyx.web.enabled is true; the web stays off until the setting is corrected and the "
            + "service restarted";

    @Autowired
    WebProperties properties;

    @Autowired
    @Qualifier("webChain")
    SecurityFilterChain webChain;

    @DynamicPropertySource
    static void aTimeoutThatFailsItsCheck(DynamicPropertyRegistry registry) {
        registry.add("witnyx.web.oidc.connect-timeout", () -> "0s");
    }

    @Test
    void theServiceStartedWithTheWebTurnedOnAndOneErrorLineNamingTheSetting(CapturedOutput output) {
        assertThat(properties.enabled()).isTrue();
        assertThat(properties.oidc().connectTimeout()).isEqualTo(Duration.ZERO);
        assertThat(output.getAll().lines().filter(line -> line.contains(ERROR_LINE)).distinct())
                .singleElement().satisfies(line -> assertThat(line).containsPattern("\\bERROR\\b"));
    }

    /** The web chain has no sign-in: it is the chain of the web off. */
    @Test
    void theWebChainHasNoSignIn() {
        List<String> filters = webChain.getFilters().stream().map(filter -> filter.getClass().getSimpleName())
                .toList();

        assertThat(filters).doesNotContain("OAuth2AuthorizationRequestRedirectFilter",
                "OAuth2LoginAuthenticationFilter", "CsrfFilter", "LogoutFilter");
    }

    @ParameterizedTest
    @ValueSource(strings = {"/", "/api/v1/me", "/oauth2/authorization/oidc", "/login/oauth2/code/oidc?code=c&state=s"})
    void everyWebAddressIs404WithNoSession(String path) {
        HttpResponse<String> response = WebSession.signedOut(port).get(path);

        assertThat(response.statusCode()).isEqualTo(404);
        assertThat(response.body()).isEqualTo(WebSecurityTest.NOT_FOUND);
        assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
        assertThat(response.headers().firstValue("Location")).isEmpty();
    }

    @Test
    void theUploadTheAcknowledgePagesAndTheHealthCheckStillAnswer() {
        WebSession browser = WebSession.signedOut(port);

        HttpResponse<String> upload = browser.send("POST", "/api/v1/deploys", null);
        HttpResponse<String> ack = browser.get("/ack/not-a-token");
        HttpResponse<String> health = browser.get("/actuator/health");

        assertThat(upload.statusCode()).isEqualTo(401);
        assertThat(upload.body()).contains("\"code\":\"unauthorized\"");
        assertThat(ack.statusCode()).isEqualTo(404);
        assertThat(ack.body()).contains("<h1>Link not valid</h1>");
        assertThat(health.statusCode()).isEqualTo(200);
        assertThat(health.body()).contains("\"status\":\"UP\"");
    }
}
