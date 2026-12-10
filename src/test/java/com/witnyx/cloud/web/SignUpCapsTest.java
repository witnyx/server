package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.net.http.HttpResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * At a cap (plan M7): with {@code max-workspaces} 0 every sign-up is full, the answer is {@code 409 beta_full}, which
 * the page shows as "the beta is full for now", the sign-up stays open for a later try, and nothing is made. The
 * daily limit gives the same answer ({@code SignUpsTest} proves its window). A context of its own.
 */
@ExtendWith(OutputCaptureExtension.class)
class SignUpCapsTest extends SignUpWebTest {

    @DynamicPropertySource
    static void noPlaceLeft(DynamicPropertyRegistry registry) {
        registry.add(MAX_WORKSPACES, () -> "0");
    }

    @Test
    void atTheCapTheAnswerIsBetaFullAndTheSignUpStaysOpen(CapturedOutput output) {
        WebSession browser = offered(newSubject(), newEmail());

        HttpResponse<String> full = browser.send("POST", SignUpController.PATH, form("Acme", "Dana"));

        assertThat(full.statusCode()).isEqualTo(409);
        assertThat(full.body()).isEqualTo("{\"error\":{\"code\":\"beta_full\",\"message\":\""
                + ApiErrorCode.BETA_FULL.message() + "\"}}");
        assertThat(browser.get(SignUpController.PATH).statusCode()).isEqualTo(200);
        assertThat(browser.get("/api/v1/me").statusCode()).isEqualTo(401);
        assertThat(output).contains("web sign-up refused: the beta is full (0 workspaces)");
    }
}
