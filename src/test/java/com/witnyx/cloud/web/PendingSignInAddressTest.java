package com.witnyx.cloud.web;

import org.apache.catalina.Context;
import org.apache.catalina.Session;
import org.apache.catalina.session.ManagerBase;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.tomcat.TomcatWebServer;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ApplicationContext;

import java.net.URI;
import java.net.http.HttpResponse;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Ruling R4 in a running service: one client address holds at most 10 pending sign-ins. The next start from it is
 * {@code 503} with the session cap's page and a warning line of its own, while a browser of that address that already
 * has a session still starts. This class shares the web tests' service, whose cap of pending sign-ins is the default
 * 1,000, so each test starts and ends with no session holding a place.
 */
@ExtendWith(OutputCaptureExtension.class)
class PendingSignInAddressTest extends WebTest {

    @Autowired
    ApplicationContext context;

    @Autowired
    PendingSignIns pending;

    @BeforeEach
    void startWithNoPendingSession() {
        endThePendingSessions();
    }

    @AfterEach
    void leaveNoPendingSession() {
        endThePendingSessions();
    }

    /**
     * The clock is a day on from any refusal of other tests, so the warning is not held back by its once-a-minute
     * rule; the places are taken after the clock moved, so their 3 minutes are not up.
     */
    @Test
    void theEleventhStartFromOneAddressIs503WithItsOwnWarning(CapturedOutput output) {
        SignedIn person = signedIn();
        clock.advance(Duration.ofDays(1));
        for (int i = 0; i < PendingSignIns.PER_ADDRESS; i++) {
            assertThat(WebSession.signedOut(port).get(SignIn.START).statusCode()).isEqualTo(302);
        }
        int before = output.getAll().length();

        HttpResponse<String> refused = WebSession.signedOut(port).get(SignIn.START);
        HttpResponse<String> again = person.session().get(SignIn.START);

        assertThat(refused.statusCode()).isEqualTo(503);
        assertThat(refused.headers().firstValue("Content-Type")).hasValue("text/plain;charset=UTF-8");
        assertThat(refused.headers().allValues("Set-Cookie")).isEmpty();
        assertThat(refused.body()).isEqualTo(SessionCapFilter.BUSY_PAGE);
        assertThat(again.statusCode()).isEqualTo(302);
        assertThat(URI.create(again.headers().firstValue("Location").orElseThrow()).getPath()).isEqualTo("/authorize");
        assertThat(pending.held()).isEqualTo(PendingSignIns.PER_ADDRESS);
        String logged = output.getAll().substring(before);
        assertThat(logged.lines().filter(line -> line.contains("pending sign-ins")).toList()).singleElement()
                .satisfies(line -> assertThat(line).containsPattern("\\bWARN\\b").containsPattern("web: sign-in "
                        + "starts from an address that already holds 10 pending sign-ins answered 503 busy since the "
                        + "last such line: [1-9][0-9]*$"));
        assertThat(logged).doesNotContain("127.0.0.1").doesNotContain("ERROR").doesNotContain("\tat ");
    }

    /** Ends every session that holds a place: the ones this class started, and any another test left. */
    private void endThePendingSessions() {
        for (Session session : sessions().findSessions()) {
            try {
                if (session.getSession().getAttribute(PendingSignIns.PLACE) != null) {
                    session.expire();
                }
            } catch (IllegalStateException alreadyGone) {
                // Tomcat ended it a moment before
            }
        }
        assertThat(pending.held()).isZero();
    }

    private ManagerBase sessions() {
        TomcatWebServer server = (TomcatWebServer) ((ServletWebServerApplicationContext) context).getWebServer();
        return (ManagerBase) ((Context) server.getTomcat().getHost().findChildren()[0]).getManager();
    }
}
