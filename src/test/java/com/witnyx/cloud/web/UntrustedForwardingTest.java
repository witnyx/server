package com.witnyx.cloud.web;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Amendment A2 in a running application with {@code WITNYX_PROXY_ADDRESS} unset, so no address is trusted: a
 * request that carries {@code X-Forwarded-For} keeps it past Tomcat's remote-IP valve, and the limiter's filter warns,
 * at most once an hour. The clock is moved far from the other tests' while the test runs, so no earlier warning holds
 * this one back, and set back after it.
 */
@ExtendWith(OutputCaptureExtension.class)
class UntrustedForwardingTest extends DatabaseTest {

    @LocalServerPort
    int port;

    @Autowired
    MutableClock clock;

    private Instant before;

    @BeforeEach
    void moveTheClockFarFromTheOtherTests() {
        before = clock.instant();
        clock.set(TEST_START.plus(Duration.ofDays(400)));
    }

    @AfterEach
    void setTheClockBack() {
        clock.set(before);
    }

    @Test
    void forwardedHeadersFromAnAddressThatIsNotTrustedAreReportedOnceAnHour(CapturedOutput output) throws Exception {
        int start = output.getAll().length();

        get("198.51.100.201");
        get("198.51.100.202");
        assertThat(warnings(output, start)).hasSize(1);
        clock.advance(Duration.ofHours(1));
        get("198.51.100.203");

        assertThat(warnings(output, start)).hasSize(2).allSatisfy(line -> assertThat(line)
                .containsPattern("\\bWARN\\b").endsWith(ClientLimitFilter.UNTRUSTED_FORWARDING));
        assertThat(output.getAll().substring(start)).doesNotContain("198.51.100.20");
    }

    private void get(String forwardedFor) throws IOException, InterruptedException {
        try (HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build()) {
            http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/"))
                            .header("X-Forwarded-For", forwardedFor).GET().build(),
                    HttpResponse.BodyHandlers.discarding());
        }
    }

    private static List<String> warnings(CapturedOutput output, int from) {
        return output.getAll().substring(from).lines().filter(line -> line.contains("forwarded headers")).toList();
    }
}
