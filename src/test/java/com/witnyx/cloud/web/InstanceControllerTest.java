package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.net.http.HttpResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@code GET /api/v1/instance} (plan M9b, ruling M9b-5): the operator's contact and whether the legal pages exist,
 * answered with no session and no cookie.
 */
class InstanceControllerTest extends WebTest {

    @DynamicPropertySource
    static void aContactAndAWebsite(DynamicPropertyRegistry registry) {
        registry.add("witnyx.web.operator-contact", () -> "owner@example.com");
        registry.add("witnyx.web.website-url", () -> "https://www.example.com");
    }

    @Test
    void theInstanceIsReadableWithoutASessionAndSetsNoCookie() {
        HttpResponse<String> response = WebSession.signedOut(port).get(InstanceController.PATH);

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo("{\"operatorContact\":\"owner@example.com\",\"legalPages\":true,\"demo\":false}");
        assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    }
}
