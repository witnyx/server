package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** Plan M9d, scan F5, through real sign-ins: a person who signs in 6 times holds 5 live sessions. */
class SignedInSessionsFlowTest extends WebTest {

    @Autowired
    SignedInSessions registry;

    @Test
    void aPersonWhoSignsInSixTimesHoldsFiveLiveSessionsAndTheFirstIsGone() {
        SignedIn person = signedIn();
        List<WebSession> held = new ArrayList<>(List.of(person.session()));
        for (int i = 1; i < 6; i++) {
            clock.advance(Duration.ofMinutes(1));
            held.add(signIn(person.subject(), person.email()));
        }

        assertThat(held.get(0).get("/api/v1/me").statusCode()).isEqualTo(401);
        for (WebSession session : held.subList(1, 6)) {
            assertThat(session.get("/api/v1/me").statusCode()).isEqualTo(200);
        }
        assertThat(registry.held(person.identity())).isEqualTo(5);
    }

    /** Tomcat's own listener call frees the place: a sign-out, as any end of a session, makes room. */
    @Test
    void aSignOutFreesAPlaceThroughTheListener() {
        SignedIn person = signedIn();
        WebSession second = signIn(person.subject(), person.email());
        assertThat(registry.held(person.identity())).isEqualTo(2);

        second.logout();

        assertThat(registry.held(person.identity())).isEqualTo(1);
    }

    @Test
    void anotherPersonsSessionsAreNotTouched() {
        SignedIn other = signedIn();
        SignedIn person = signedIn();
        for (int i = 1; i < 7; i++) {
            clock.advance(Duration.ofMinutes(1));
            signIn(person.subject(), person.email());
        }

        assertThat(other.session().get("/api/v1/me").statusCode()).isEqualTo(200);
    }
}
