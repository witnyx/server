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
 * At the daily limit (plan M7): with {@code max-per-day} 0 the controller answers {@code 409 beta_full}, as at the
 * cap, and the sign-up stays open. A context of its own.
 */
@ExtendWith(OutputCaptureExtension.class)
class SignUpDailyLimitTest extends SignUpWebTest {

    @DynamicPropertySource
    static void noneToday(DynamicPropertyRegistry registry) {
        registry.add(MAX_PER_DAY, () -> "0");
    }

    @Test
    void atTheDailyLimitTheAnswerIsBetaFullAndTheSignUpStaysOpen(CapturedOutput output) {
        WebSession browser = offered(newSubject(), newEmail());

        HttpResponse<String> full = browser.send("POST", SignUpController.PATH, form("Acme", "Dana"));

        assertThat(full.statusCode()).isEqualTo(409);
        assertThat(full.body()).isEqualTo("{\"error\":{\"code\":\"beta_full\",\"message\":\""
                + ApiErrorCode.BETA_FULL.message() + "\"}}");
        assertThat(browser.get(SignUpController.PATH).statusCode()).isEqualTo(200);
        assertThat(output).contains("web sign-up refused: the daily limit is reached (0 in 24 hours)");
    }
}
