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

import java.net.URI;
import java.net.http.HttpResponse;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Amendment A6 with a cap of 2 pending sign-ins: a sign-in's start that needs a new session past the cap is
 * {@code 503} with the session cap's page, while a callback is never refused and a browser that has a session
 * starts again freely. A place lasts 3 minutes from its start, however busy its session (ruling R4). Each test starts
 * with no session.
 */
@ExtendWith(OutputCaptureExtension.class)
@TestPropertySource(properties = "witnyx.limits.pending-sign-ins=2")
class PendingSignInCapTest extends WebTest {

    private static final int CAP = 2;

    @Autowired
    ApplicationContext context;

    @Autowired
    PendingSignIns pending;

    @BeforeEach
    void endEverySession() {
        for (Session session : sessions().findSessions()) {
            session.expire();
        }
        assertThat(pending.held()).isZero();
    }

    /**
     * Past the cap, the start is {@code 503} with the short page and no cookie, no session is created, and one
     * warning line names the cap. The clock is a day on from the other tests' refusals, so the warning is not held
     * back by its once-a-minute rule, which {@code PendingSignInsTest} pins with exact counts; the places are taken
     * after the clock moved, so their 3 minutes are not up.
     */
    @Test
    void aStartPastTheCapIs503WithTheBusyPageAndOneWarning(CapturedOutput output) {
        clock.advance(Duration.ofDays(1));
        for (int i = 0; i < CAP; i++) {
            assertThat(WebSession.signedOut(port).get(SignIn.START).statusCode()).isEqualTo(302);
        }
        int before = output.getAll().length();

        HttpResponse<String> refused = WebSession.signedOut(port).get(SignIn.START);

        assertThat(refused.statusCode()).isEqualTo(503);
        assertThat(refused.headers().firstValue("Content-Type")).hasValue("text/plain;charset=UTF-8");
        assertThat(refused.headers().firstValue("Cache-Control")).hasValue("no-store");
        assertThat(refused.headers().allValues("Set-Cookie")).isEmpty();
        assertThat(refused.headers().firstValue("Location")).isEmpty();
        assertThat(refused.body()).isEqualTo(SessionCapFilter.BUSY_PAGE);
        assertThat(sessions().getActiveSessions()).isEqualTo(CAP);
        assertThat(pending.held()).isEqualTo(CAP);
        String logged = output.getAll().substring(before);
        assertThat(logged.lines().filter(line -> line.contains("pending sign-ins")).toList()).singleElement()
                .satisfies(line -> assertThat(line).containsPattern("\\bWARN\\b")
                        .containsPattern("the cap of 2 pending sign-ins \\(witnyx.limits.pending-sign-ins\\) is "
                                + "reached; sign-in starts answered 503 busy since the last such line: [1-9][0-9]*$"));
        assertThat(logged).doesNotContain("ERROR").doesNotContain("Exception").doesNotContain("\tat ");
    }

    /**
     * Ruling R4: a place lasts 3 minutes from its start by the clock, however busy its browser keeps its session.
     * Here two browsers that never finish their sign-ins send a request every 20 seconds that no limit counts: one
     * to the API, one to an unknown address. One second short of the 3 minutes the cap still refuses a new start; at
     * 3 minutes the start ends both their sessions and takes a place.
     */
    @Test
    void aBusyBrowserStillLosesItsPlaceAfterThreeMinutes() {
        WebSession first = WebSession.signedOut(port);
        WebSession second = WebSession.signedOut(port);
        assertThat(first.get(SignIn.START).statusCode()).isEqualTo(302);
        assertThat(second.get(SignIn.START).statusCode()).isEqualTo(302);
        for (int seconds = 20; seconds < 180; seconds += 20) {
            clock.set(TEST_START.plusSeconds(seconds));
            assertThat(first.get("/api/v1/me").statusCode()).isEqualTo(401);
            assertThat(second.get("/nope").statusCode()).isEqualTo(404);
        }
        clock.set(TEST_START.plusSeconds(179));
        int beforeTheDeadline = WebSession.signedOut(port).get(SignIn.START).statusCode();

        clock.set(TEST_START.plus(PendingSignIns.DEADLINE));
        HttpResponse<String> atTheDeadline = WebSession.signedOut(port).get(SignIn.START);

        assertThat(beforeTheDeadline).isEqualTo(503);
        assertThat(atTheDeadline.statusCode()).isEqualTo(302);
        assertThat(URI.create(atTheDeadline.headers().firstValue("Location").orElseThrow()).getPath())
                .isEqualTo("/authorize");
        assertThat(pending.held()).isEqualTo(1);
        assertThat(sessions().getActiveSessions()).isEqualTo(1);
    }

    /**
     * A callback is never refused: a sign-in started before the cap was reached finishes at the cap, and its
     * session, now signed in, gives its place back, so the next start passes.
     */
    @Test
    void aSignInStartedBeforeTheCapFinishesAtItAndGivesItsPlaceBack() {
        String email = newEmail();
        newPerson(newTenant().id(), email);
        PROVIDER.signInAs(newSubject(), email, true, "Provider Name");
        WebSession browser = WebSession.signedOut(port);
        HttpResponse<String> started = browser.get(SignIn.START);
        assertThat(WebSession.signedOut(port).get(SignIn.START).statusCode()).isEqualTo(302);
        assertThat(WebSession.signedOut(port).get(SignIn.START).statusCode()).isEqualTo(503);

        HttpResponse<String> approved = browser.get(started.headers().firstValue("Location").orElseThrow());
        HttpResponse<String> callback = browser.get(approved.headers().firstValue("Location").orElseThrow());

        assertThat(callback.statusCode()).isEqualTo(302);
        assertThat(callback.headers().firstValue("Location")).hasValue("/");
        assertThat(browser.get("/api/v1/me").statusCode()).isEqualTo(200);
        assertThat(pending.held()).isEqualTo(1);
        assertThat(WebSession.signedOut(port).get(SignIn.START).statusCode()).isEqualTo(302);
    }

    /** A failed sign-in ends its session, and a session that expires ends too: both give their places back. */
    @Test
    void aFailedSignInAndAnExpiredSessionGiveTheirPlacesBack() {
        WebSession failing = WebSession.signedOut(port);
        failing.get(SignIn.START);
        WebSession.signedOut(port).get(SignIn.START);
        assertThat(pending.held()).isEqualTo(CAP);

        HttpResponse<String> failed = failing.get("/login/oauth2/code/oidc?error=access_denied&state=forged");
        int afterTheFailure = pending.held();
        sessions().findSessions()[0].expire();

        assertThat(failed.headers().firstValue("Location")).hasValue("/?signin=failed");
        assertThat(afterTheFailure).isEqualTo(1);
        assertThat(pending.held()).isZero();
        assertThat(WebSession.signedOut(port).get(SignIn.START).statusCode()).isEqualTo(302);
    }

    /** A signed-in browser that starts a sign-in again at the cap uses its own session: it takes no place. */
    @Test
    void aSignedInBrowserStartsAgainAtTheCap() {
        SignedIn person = signedIn();
        for (int i = 0; i < CAP; i++) {
            assertThat(WebSession.signedOut(port).get(SignIn.START).statusCode()).isEqualTo(302);
        }

        HttpResponse<String> again = person.session().get(SignIn.START);

        assertThat(again.statusCode()).isEqualTo(302);
        assertThat(URI.create(again.headers().firstValue("Location").orElseThrow()).getPath())
                .isEqualTo("/authorize");
        assertThat(pending.held()).isEqualTo(CAP);
    }

    private ManagerBase sessions() {
        TomcatWebServer server = (TomcatWebServer) ((ServletWebServerApplicationContext) context).getWebServer();
        return (ManagerBase) ((Context) server.getTomcat().getHost().findChildren()[0]).getManager();
    }
}
