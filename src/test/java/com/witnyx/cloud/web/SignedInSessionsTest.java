package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Plan M9d, scan F5: at most {@code witnyx.limits.sessions-per-person} signed-in sessions per person; a sign-in past
 * it ends the person's oldest. A {@link MockHttpSession} does not call listeners, so the tests call
 * {@code sessionDestroyed} the way Tomcat does.
 */
class SignedInSessionsTest {

    private static final int LIMIT = 5;

    private final SignedInSessions sessions =
            new SignedInSessions(new LimitProperties(20, 20, 1, 5_000, 10_000, 1_000, 100, 5, 50, LIMIT, 100_000));

    private final UUID dana = UUID.randomUUID();
    private final UUID eli = UUID.randomUUID();

    private MockHttpSession signIn(UUID identity) {
        MockHttpSession session = new MockHttpSession();
        sessions.signedIn(identity, session);
        return session;
    }

    private void destroy(MockHttpSession session) {
        session.invalidate();
        sessions.sessionDestroyed(new jakarta.servlet.http.HttpSessionEvent(session));
    }

    @Test
    void aSessionAlreadyEndedTakesNoPlaceAndEndsNoLiveOne() {
        MockHttpSession[] held = new MockHttpSession[LIMIT];
        for (int i = 0; i < LIMIT; i++) {
            held[i] = signIn(dana);
        }
        MockHttpSession ended = new MockHttpSession();
        ended.invalidate();

        sessions.signedIn(dana, ended);

        assertThat(sessions.held(dana)).isEqualTo(LIMIT);
        assertThat(held[0].isInvalid()).isFalse();
    }

    /**
     * Another request ends the session after the first question and before the second, so its listener call
     * (before the registration) found nothing: the registration releases the place itself.
     */
    @Test
    void aSessionEndedBetweenTheRegistrationAndItsUseLeavesNoPlaceBehind() {
        AtomicInteger questions = new AtomicInteger();
        MockHttpSession endsAfterTheFirstQuestion = new MockHttpSession() {
            @Override
            public long getCreationTime() {
                if (questions.incrementAndGet() > 1) {
                    invalidate();
                }
                return super.getCreationTime();
            }
        };

        sessions.signedIn(dana, endsAfterTheFirstQuestion);

        assertThat(questions).hasValue(2);
        assertThat(sessions.held(dana)).isZero();
        assertThat(sessions.people()).isZero();
    }

    /**
     * Tomcat's {@code StandardSession.expire} calls the listener, removes the session from the manager and only then
     * marks it invalid, so {@code getCreationTime} still answers while the session ends. A destroy delivered before
     * the registration found nothing; the registration must not take a place that nothing would free.
     */
    @Test
    void aSessionDestroyedBeforeItsRegistrationWhileStillAnsweringTakesNoPlace() {
        MockHttpSession ending = new MockHttpSession();
        sessions.sessionDestroyed(new jakarta.servlet.http.HttpSessionEvent(ending));

        sessions.signedIn(dana, ending);

        assertThat(ending.isInvalid()).isFalse();
        assertThat(sessions.held(dana)).isZero();
        assertThat(sessions.people()).isZero();
    }

    @Test
    void aSessionDestroyedBeforeItsRegistrationEndsNoLiveSessionOfThePerson() {
        MockHttpSession[] held = new MockHttpSession[LIMIT];
        for (int i = 0; i < LIMIT; i++) {
            held[i] = signIn(dana);
        }
        MockHttpSession ending = new MockHttpSession();
        sessions.sessionDestroyed(new jakarta.servlet.http.HttpSessionEvent(ending));

        sessions.signedIn(dana, ending);

        assertThat(sessions.held(dana)).isEqualTo(LIMIT);
        assertThat(held[0].isInvalid()).isFalse();
    }

    @Test
    void aSessionThatIsNotDestroyedIsStillRegisteredAfterAnotherOneWas() {
        sessions.sessionDestroyed(new jakarta.servlet.http.HttpSessionEvent(new MockHttpSession()));

        signIn(dana);

        assertThat(sessions.held(dana)).isEqualTo(1);
    }

    @Test
    void aLiveSessionStaysRegisteredAfterTheCheck() {
        signIn(dana);

        assertThat(sessions.held(dana)).isEqualTo(1);
        assertThat(sessions.people()).isEqualTo(1);
    }

    @Test
    void theSessionsUpToTheLimitAllStay() {
        MockHttpSession[] held = new MockHttpSession[LIMIT];
        for (int i = 0; i < LIMIT; i++) {
            held[i] = signIn(dana);
        }

        for (MockHttpSession session : held) {
            assertThat(session.isInvalid()).isFalse();
        }
        assertThat(sessions.held(dana)).isEqualTo(LIMIT);
    }

    @Test
    void theSixthSignInEndsTheOldestAndOnlyIt() {
        MockHttpSession first = signIn(dana);
        MockHttpSession second = signIn(dana);
        MockHttpSession third = signIn(dana);
        MockHttpSession fourth = signIn(dana);
        MockHttpSession fifth = signIn(dana);

        MockHttpSession sixth = signIn(dana);

        assertThat(first.isInvalid()).isTrue();
        assertThat(second.isInvalid()).isFalse();
        assertThat(third.isInvalid()).isFalse();
        assertThat(fourth.isInvalid()).isFalse();
        assertThat(fifth.isInvalid()).isFalse();
        assertThat(sixth.isInvalid()).isFalse();
        assertThat(sessions.held(dana)).isEqualTo(LIMIT);
    }

    @Test
    void theNextSignInsEndTheNextOldest() {
        MockHttpSession first = signIn(dana);
        MockHttpSession second = signIn(dana);
        for (int i = 0; i < LIMIT - 1; i++) {
            signIn(dana);
        }

        assertThat(first.isInvalid()).isTrue();
        assertThat(second.isInvalid()).isFalse();
        signIn(dana);
        assertThat(second.isInvalid()).isTrue();
        assertThat(sessions.held(dana)).isEqualTo(LIMIT);
    }

    @Test
    void aSessionThatEndsFreesItsPlace() {
        MockHttpSession first = signIn(dana);
        MockHttpSession second = signIn(dana);
        for (int i = 0; i < LIMIT - 2; i++) {
            signIn(dana);
        }
        destroy(second);
        assertThat(sessions.held(dana)).isEqualTo(LIMIT - 1);

        MockHttpSession sixth = signIn(dana);

        assertThat(first.isInvalid()).isFalse();
        assertThat(sixth.isInvalid()).isFalse();
        assertThat(sessions.held(dana)).isEqualTo(LIMIT);
    }

    @Test
    void twoPeopleAreCountedApart() {
        MockHttpSession danas = signIn(dana);
        for (int i = 0; i < LIMIT; i++) {
            signIn(eli);
        }
        MockHttpSession elis = signIn(eli);

        assertThat(danas.isInvalid()).isFalse();
        assertThat(elis.isInvalid()).isFalse();
        assertThat(sessions.held(dana)).isEqualTo(1);
        assertThat(sessions.held(eli)).isEqualTo(LIMIT);
    }

    @Test
    void aPersonWhoseSessionsAreAllGoneLeavesNoEntry() {
        MockHttpSession first = signIn(dana);
        MockHttpSession second = signIn(dana);
        MockHttpSession elis = signIn(eli);
        assertThat(sessions.people()).isEqualTo(2);

        destroy(first);
        destroy(second);

        assertThat(sessions.held(dana)).isZero();
        assertThat(sessions.people()).isEqualTo(1);
        destroy(elis);
        assertThat(sessions.people()).isZero();
    }

    @Test
    void sessionsEndedByTheLimitLeaveNoEntryBehindEither() {
        for (int i = 0; i < 3 * LIMIT; i++) {
            signIn(dana);
        }

        assertThat(sessions.held(dana)).isEqualTo(LIMIT);
        assertThat(sessions.people()).isEqualTo(1);
    }

    @Test
    void destroyingASessionTwiceFreesOnePlace() {
        MockHttpSession first = signIn(dana);
        signIn(dana);

        sessions.sessionDestroyed(new jakarta.servlet.http.HttpSessionEvent(first));
        sessions.sessionDestroyed(new jakarta.servlet.http.HttpSessionEvent(first));

        assertThat(sessions.held(dana)).isEqualTo(1);
    }

    @Test
    void aSessionThatSignsInAgainTakesOnePlaceAndBecomesTheNewest() {
        MockHttpSession first = signIn(dana);
        MockHttpSession second = signIn(dana);
        for (int i = 0; i < LIMIT - 2; i++) {
            signIn(dana);
        }

        sessions.signedIn(dana, first);

        assertThat(sessions.held(dana)).isEqualTo(LIMIT);
        signIn(dana);
        assertThat(second.isInvalid()).isTrue();
        assertThat(first.isInvalid()).isFalse();
    }

    @Test
    void aSessionAnotherPersonSignsInOnMovesToThem() {
        MockHttpSession shared = signIn(dana);

        sessions.signedIn(eli, shared);

        assertThat(sessions.held(dana)).isZero();
        assertThat(sessions.held(eli)).isEqualTo(1);
        assertThat(sessions.people()).isEqualTo(1);
    }

    @Test
    void aSessionAlreadyGoneIsStillFreed() {
        MockHttpSession first = signIn(dana);
        first.invalidate();

        sessions.sessionDestroyed(new jakarta.servlet.http.HttpSessionEvent(first));

        assertThat(sessions.held(dana)).isZero();
        assertThat(sessions.people()).isZero();
    }

    @Test
    void aSessionThatRefusesToEndDoesNotStopTheSignIn() {
        MockHttpSession gone = new SignInTest.GoneSession();
        sessions.signedIn(dana, gone);
        for (int i = 0; i < LIMIT; i++) {
            signIn(dana);
        }

        assertThat(sessions.held(dana)).isEqualTo(LIMIT);
    }
}
