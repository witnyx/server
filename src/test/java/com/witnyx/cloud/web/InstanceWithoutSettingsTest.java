package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;

import java.net.http.HttpResponse;

import static org.assertj.core.api.Assertions.assertThat;

/** {@code GET /api/v1/instance} with neither {@code operator-contact} nor {@code website-url} set. */
class InstanceWithoutSettingsTest extends WebTest {

    @Test
    void withoutTheSettingsTheContactIsNullAndThereAreNoLegalPages() {
        HttpResponse<String> response = WebSession.signedOut(port).get(InstanceController.PATH);

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo("{\"operatorContact\":null,\"legalPages\":false,\"demo\":false}");
        assertThat(response.headers().allValues("Set-Cookie")).isEmpty();
    }
}
