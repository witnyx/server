package com.witnyx.cloud.demo;

import com.witnyx.cloud.web.WebTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Outside the {@code demo} profile the demo is not there at all (plan M9c, ruling M9c-1): no bean of its package,
 * and none of its addresses answers, even with the web on.
 */
class DemoNotLoadedTest extends WebTest {

    private static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    @Autowired
    private ApplicationContext context;

    @Test
    void noDemoBeanExists() throws IOException, ClassNotFoundException {
        List<Class<?>> classes = DemoPackageBoundaryTest.classesOfThePackage();

        assertThat(classes).contains(DemoConfig.class, DemoGuard.class, DemoSeeder.class, DemoSignInCode.class,
                DemoOidcProvider.class, DemoTimestampAuthority.class, FeedSnapshot.class, ReplayHttpClient.class);
        for (Class<?> type : classes) {
            assertThat(context.getBeanNamesForType(type)).as(type.getName()).isEmpty();
        }
    }

    @Test
    void theDemoAddressesDoNotAnswer() throws IOException, InterruptedException {
        HttpResponse<String> keys = HTTP.send(HttpRequest.newBuilder(address("/demo/oidc/jwks")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        HttpResponse<String> timestamp = HTTP.send(HttpRequest.newBuilder(address("/demo/tsa"))
                        .header("Content-Type", "application/timestamp-query")
                        .POST(HttpRequest.BodyPublishers.ofByteArray(new byte[] {0x30, 0x00}))
                        .build(),
                HttpResponse.BodyHandlers.ofString());

        assertThat(keys.statusCode()).isNotEqualTo(200);
        assertThat(timestamp.statusCode()).isNotEqualTo(200);
    }

    private URI address(String path) {
        return URI.create("http://localhost:" + port + path);
    }
}
