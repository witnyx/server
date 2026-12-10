package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.net.URI;
import java.net.http.HttpResponse;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A website address that fails its check (plan C5B2, ruling 12, and review ruling R1), in a running service: the web is
 * on with good sign-in settings, but the website is plain {@code http} to a host that is not loopback. The web is
 * turned off, as plan C5B1's ruling 12 does for every web setting: one error line names the setting and never its
 * value, the legal pages' addresses are {@code 404} with no redirect and no cookie, like every web address, and
 * health still answers.
 */
@ExtendWith(OutputCaptureExtension.class)
class WebsiteUrlRefusedTest extends WebTest {

    private static final String WEBSITE = "http://www.example.com";

    private static final String ERROR_LINE = "web: witnyx.web.website-url, when set, must be an https URL (or "
            + "http to a loopback host) with no path, user info, query or fragment; the web stays off until the "
            + "setting is corrected and the service restarted";

    @Autowired
    WebProperties properties;

    @DynamicPropertySource
    static void aWebsiteThatFailsItsCheck(DynamicPropertyRegistry registry) {
        registry.add("witnyx.web.website-url", () -> WEBSITE);
    }

    @Test
    void theServiceStartedWithTheWebTurnedOffAndOneErrorLineNamingTheSetting(CapturedOutput output) {
        assertThat(properties.enabled()).isTrue();
        assertThat(properties.websiteUrl()).isEqualTo(URI.create(WEBSITE));
        assertThat(output.getAll().lines().filter(line -> line.contains(ERROR_LINE)).distinct())
                .singleElement().satisfies(line -> assertThat(line).containsPattern("\\bERROR\\b")
                        .doesNotContain("www.example.com"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/legal/privacy", "/legal/processing-agreement", "/legal/sub-processors", "/",
            "/api/v1/me"})
    void theLegalPagesAndEveryOtherWebAddressAre404WithNoRedirectOrCookie(String path) {
        for (String method : List.of("GET", "HEAD")) {
            HttpResponse<String> response = WebSession.signedOut(port).send(method, path, null);

            assertThat(response.statusCode()).as(method + " " + path).isEqualTo(404);
            assertThat(response.headers().firstValue("Location")).isEmpty();
            assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
        }
    }

    @Test
    void healthStillAnswers() {
        HttpResponse<String> health = WebSession.signedOut(port).get("/actuator/health");

        assertThat(health.statusCode()).isEqualTo(200);
        assertThat(health.body()).contains("\"status\":\"UP\"");
    }
}
