package com.witnyx.cloud.web;

import org.apache.catalina.Context;
import org.apache.catalina.Session;
import org.apache.catalina.session.ManagerBase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.tomcat.TomcatWebServer;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ApplicationContext;
import org.springframework.test.context.TestPropertySource;

import java.net.http.HttpResponse;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Ruling 5 with a cap of 3 sessions: the sign-in's start is the request that needs a new session. Each test starts
 * with no session.
 */
@ExtendWith(OutputCaptureExtension.class)
@TestPropertySource(properties = "witnyx.limits.max-sessions=3")
class SessionCapTest extends WebTest {

    private static final int CAP = 3;

    @Autowired
    ApplicationContext context;

    @BeforeEach
    void endEverySession() {
        for (Session session : sessions().findSessions()) {
            session.expire();
        }
    }

    @Test
    void theCapComesFromTheSetting() {
        assertThat(sessions().getMaxActiveSessions()).isEqualTo(CAP);
    }

    /**
     * Past the cap, the start is {@code 503} with the short page and no cookie, one warning line names the cap, and
     * neither Spring Boot's {@code 500} page nor a stack trace appears. The clock is a day on from the other tests'
     * refusals, so the warning is not held back by its once-a-minute rule (amendment A29), which
     * {@code SessionCapFilterTest} pins with exact counts.
     */
    @Test
    void aSignInStartPastTheCapIs503WithTheShortPageAndOneWarning(CapturedOutput output) {
        for (int i = 0; i < CAP; i++) {
            assertThat(WebSession.signedOut(port).get(SignIn.START).statusCode()).isEqualTo(302);
        }
        clock.advance(Duration.ofDays(1));
        int before = output.getAll().length();

        HttpResponse<String> refused = WebSession.signedOut(port).get(SignIn.START);

        assertThat(refused.statusCode()).isEqualTo(503);
        assertThat(refused.headers().firstValue("Content-Type")).hasValue("text/plain;charset=UTF-8");
        assertThat(refused.headers().firstValue("Cache-Control")).hasValue("no-store");
        assertThat(refused.headers().allValues("Set-Cookie")).isEmpty();
        assertThat(refused.body()).isEqualTo(SessionCapFilter.BUSY_PAGE);
        assertThat(sessions().getActiveSessions()).isEqualTo(CAP);
        String logged = output.getAll().substring(before);
        assertThat(logged.lines().filter(line -> line.contains("session cap")).toList()).singleElement()
                .satisfies(line -> assertThat(line).containsPattern("\\bWARN\\b")
                        .containsPattern("the session cap of 3 \\(witnyx.limits.max-sessions\\) is reached; "
                                + "requests that needed a new session answered 503 busy since the last such line: "
                                + "[1-9][0-9]*$"));
        assertThat(logged).doesNotContain("ERROR").doesNotContain("Exception").doesNotContain("\tat ");
    }

    /**
     * At the cap, a session started before it still works, and a request that needs no session is served: the page,
     * and the API's signed-out {@code 401}.
     */
    @Test
    void atTheCapASessionFromBeforeAndRequestsWithoutOneAreServed() {
        SignedIn person = signedIn();
        for (int i = 1; i < CAP; i++) {
            assertThat(WebSession.signedOut(port).get(SignIn.START).statusCode()).isEqualTo(302);
        }
        assertThat(sessions().getActiveSessions()).isEqualTo(CAP);

        assertThat(person.session().get("/api/v1/me").statusCode()).isEqualTo(200);
        assertThat(WebSession.signedOut(port).get("/").statusCode()).isEqualTo(200);
        assertThat(WebSession.signedOut(port).get("/api/v1/me").statusCode()).isEqualTo(401);
        assertThat(WebSession.signedOut(port).get(SignIn.START).statusCode()).isEqualTo(503);
    }

    /** A session that ends frees its place. */
    @Test
    void aSessionThatEndsMakesRoomForANewOne() {
        for (int i = 0; i < CAP; i++) {
            WebSession.signedOut(port).get(SignIn.START);
        }
        assertThat(WebSession.signedOut(port).get(SignIn.START).statusCode()).isEqualTo(503);

        sessions().findSessions()[0].expire();

        assertThat(WebSession.signedOut(port).get(SignIn.START).statusCode()).isEqualTo(302);
    }

    private ManagerBase sessions() {
        TomcatWebServer server = (TomcatWebServer) ((ServletWebServerApplicationContext) context).getWebServer();
        return (ManagerBase) ((Context) server.getTomcat().getHost().findChildren()[0]).getManager();
    }
}
