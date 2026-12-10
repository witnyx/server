package com.witnyx.cloud.web;

import com.witnyx.cloud.testing.MutableClock;
import jakarta.servlet.http.HttpSession;
import jakarta.servlet.http.HttpSessionEvent;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The count of pending sign-ins without a server (plan C5B1, amendments A6 and A29, ruling R4): places are taken up to
 * the cap and up to 10 per client address, and given back once per session. A place lasts 3 minutes from its start:
 * a start that finds no place ends the sessions whose time is up and tries again. A failure after a place is taken
 * gives it back. Each kind of refusal has its own warning line, at most once a minute, with the refusals since the
 * last.
 */
@ExtendWith(OutputCaptureExtension.class)
class PendingSignInsTest {

    private static final Instant START = Instant.parse("2026-11-19T10:00:00Z");

    private static final String CAP_LINE = "web: the cap of 1 pending sign-ins (witnyx.limits.pending-sign-ins) "
            + "is reached; sign-in starts answered 503 busy since the last such line: ";

    private static final String ADDRESS_LINE = "web: sign-in starts from an address that already holds 10 pending "
            + "sign-ins answered 503 busy since the last such line: ";

    private final MutableClock clock = new MutableClock(START);

    /** The last address handed out by {@link #newAddress()}. */
    private int lastAddress;

    private PendingSignIns pending(int cap) {
        return new PendingSignIns(new LimitProperties(20, 20, 4, 5000, 10000, cap, 100, 5, 50, 5, 100_000), clock);
    }

    /** An address no other start of the test uses, so that only the cap counts. */
    private String newAddress() {
        lastAddress++;
        return "198.51.100." + lastAddress;
    }

    private static List<String> lines(CapturedOutput output, int from, String text) {
        return output.getAll().substring(from).lines().filter(line -> line.contains(text)).toList();
    }

    @Test
    void placesAreTakenUpToTheCapAndAPlaceGivenBackCanBeTakenAgain() {
        PendingSignIns pending = pending(2);

        Optional<PendingSignIns.Place> first = pending.take(newAddress());
        Optional<PendingSignIns.Place> second = pending.take(newAddress());
        Optional<PendingSignIns.Place> third = pending.take(newAddress());
        pending.back(first.orElseThrow());
        pending.back(first.orElseThrow());
        Optional<PendingSignIns.Place> again = pending.take(newAddress());

        assertThat(List.of(first, second, third, again)).extracting(Optional::isPresent)
                .containsExactly(true, true, false, true);
        assertThat(pending.held()).isEqualTo(2);
    }

    /** A session that holds a place gives it back once: when its sign-in succeeds, or when it ends. */
    @Test
    void aSessionGivesItsPlaceBackOnce() {
        PendingSignIns pending = pending(5);
        MockHttpSession signedIn = new MockHttpSession();
        MockHttpSession ended = new MockHttpSession();
        pending.hold(pending.take(newAddress()).orElseThrow(), signedIn);
        pending.hold(pending.take(newAddress()).orElseThrow(), ended);

        pending.finished(signedIn);
        pending.sessionDestroyed(new HttpSessionEvent(signedIn));
        pending.sessionDestroyed(new HttpSessionEvent(ended));
        pending.sessionDestroyed(new HttpSessionEvent(ended));

        assertThat(pending.held()).isZero();
        assertThat(signedIn.getAttribute(PendingSignIns.PLACE)).isNull();
    }

    @Test
    void aSessionWithoutAPlaceOrAlreadyGoneGivesNothingBack() {
        PendingSignIns pending = pending(5);
        MockHttpSession gone = new MockHttpSession();
        pending.hold(pending.take(newAddress()).orElseThrow(), gone);
        gone.invalidate();

        pending.finished(new MockHttpSession());
        pending.sessionDestroyed(new HttpSessionEvent(new MockHttpSession()));
        pending.finished(gone);

        assertThat(pending.held()).isEqualTo(1);
    }

    /**
     * Ruling R4: one client address holds at most 10 places, keyed as the limits key it (an IPv6 address by its
     * {@code /64}); other addresses still take theirs, and a place given back can be taken again.
     */
    @Test
    void oneAddressHoldsAtMostTenPlaces() {
        PendingSignIns pending = pending(100);
        List<PendingSignIns.Place> places = new ArrayList<>();
        for (int i = 1; i <= PendingSignIns.PER_ADDRESS; i++) {
            places.add(pending.take("203.0.113.7").orElseThrow());
            pending.take("2001:db8:1:2::" + i).orElseThrow();
        }

        boolean eleventh = pending.take("203.0.113.7").isPresent();
        boolean sameNetwork = pending.take("2001:db8:1:2:ffff::1").isPresent();
        boolean otherNetwork = pending.take("2001:db8:1:3::1").isPresent();
        boolean otherAddress = pending.take("203.0.113.8").isPresent();
        pending.back(places.getFirst());
        boolean afterOneWentBack = pending.take("203.0.113.7").isPresent();

        assertThat(PendingSignIns.PER_ADDRESS).isEqualTo(10);
        assertThat(List.of(eleventh, sameNetwork, otherNetwork, otherAddress, afterOneWentBack))
                .containsExactly(false, false, true, true, true);
        assertThat(pending.held()).isEqualTo(22);
    }

    /**
     * Ruling R4: a place lasts 3 minutes from its start by the clock, whatever its session does. A start that finds
     * the cap reached ends the sessions whose time is up, outside the lock (here the session calls the listener
     * back, as Tomcat does), and takes the place one of them gave back. A place whose time is not up stays.
     */
    @Test
    void aStartAtTheCapEndsTheSessionsWhoseThreeMinutesAreUp() {
        PendingSignIns pending = pending(2);
        Listening first = new Listening(pending);
        Listening second = new Listening(pending);
        pending.hold(pending.take(newAddress()).orElseThrow(), first);
        clock.set(START.plusSeconds(60));
        pending.hold(pending.take(newAddress()).orElseThrow(), second);

        clock.set(START.plusSeconds(179));
        boolean beforeTheDeadline = pending.take(newAddress()).isPresent();
        clock.set(START.plus(PendingSignIns.DEADLINE));
        boolean atTheDeadline = pending.take(newAddress()).isPresent();

        assertThat(PendingSignIns.DEADLINE).isEqualTo(Duration.ofMinutes(3));
        assertThat(beforeTheDeadline).isFalse();
        assertThat(atTheDeadline).isTrue();
        assertThat(first.ended).isTrue();
        assertThat(second.ended).isFalse();
        assertThat(pending.held()).isEqualTo(2);
    }

    /**
     * Plan M7: a session offered a sign-up keeps its place until the sign-up's 30 minutes are up, not 3; its address
     * counts it against the limit of 10 meanwhile, and it gives the place back once when it ends.
     */
    @Test
    void aSessionOfferedASignUpKeepsItsPlaceForThirtyMinutes() {
        PendingSignIns pending = pending(100);
        String address = newAddress();
        List<Listening> sessions = new java.util.ArrayList<>();
        for (int i = 0; i < PendingSignIns.PER_ADDRESS; i++) {
            Listening session = new Listening(pending);
            pending.hold(pending.take(address).orElseThrow(), session);
            pending.signUpOffered(session, START);
            sessions.add(session);
        }

        clock.set(START.plus(PendingSignIns.DEADLINE));
        boolean after3Minutes = pending.take(address).isPresent();
        clock.set(START.plus(PendingSignUp.LIFETIME).minusSeconds(1));
        boolean justBefore30 = pending.take(address).isPresent();
        clock.set(START.plus(PendingSignUp.LIFETIME));
        boolean at30 = pending.take(address).isPresent();

        assertThat(after3Minutes).as("the 11th pending sign-up from one address").isFalse();
        assertThat(justBefore30).isFalse();
        assertThat(at30).isTrue();
        assertThat(sessions).allSatisfy(session -> assertThat(session.ended).isTrue());
        assertThat(pending.held()).isEqualTo(1);
    }

    /** Plan M7: the place a sign-up kept goes back once when the sign-up succeeds, and again does nothing. */
    @Test
    void aSignUpsPlaceGoesBackOnceWhenItEnds() {
        PendingSignIns pending = pending(100);
        Listening session = new Listening(pending);
        pending.hold(pending.take(newAddress()).orElseThrow(), session);
        pending.signUpOffered(session, START);
        assertThat(pending.held()).isEqualTo(1);

        pending.finished(session);
        pending.finished(session);
        pending.sessionDestroyed(new jakarta.servlet.http.HttpSessionEvent(session));

        assertThat(pending.held()).isZero();
    }

    /** Ruling R4: an address at its limit gets a place again once one of its own is past its 3 minutes. */
    @Test
    void anAddressAtItsLimitStartsAgainOnceItsOldestPlaceIsUp() {
        PendingSignIns pending = pending(100);
        Listening oldest = new Listening(pending);
        pending.hold(pending.take("203.0.113.7").orElseThrow(), oldest);
        clock.set(START.plusSeconds(10));
        for (int i = 1; i < PendingSignIns.PER_ADDRESS; i++) {
            pending.hold(pending.take("203.0.113.7").orElseThrow(), new Listening(pending));
        }

        boolean atTheLimit = pending.take("203.0.113.7").isPresent();
        clock.set(START.plus(PendingSignIns.DEADLINE));
        boolean afterTheOldestIsUp = pending.take("203.0.113.7").isPresent();

        assertThat(atTheLimit).isFalse();
        assertThat(afterTheOldestIsUp).isTrue();
        assertThat(oldest.ended).isTrue();
        assertThat(pending.held()).isEqualTo(PendingSignIns.PER_ADDRESS);
    }

    /** A session that another request ended a moment before is simply gone: its place is still given back. */
    @Test
    void aSessionAlreadyEndedElsewhereDoesNotStopTheStart() {
        PendingSignIns pending = pending(1);
        pending.hold(pending.take(newAddress()).orElseThrow(), new SignInTest.GoneSession());
        clock.set(START.plus(PendingSignIns.DEADLINE));

        boolean taken = pending.take(newAddress()).isPresent();

        assertThat(taken).isTrue();
        assertThat(pending.held()).isEqualTo(1);
    }

    /** A clock that went back, as the tests' shared one does, counts as the 3 minutes passed. */
    @Test
    void aClockThatWentBackCountsAsTheTimeUp() {
        PendingSignIns pending = pending(1);
        clock.set(START.plus(Duration.ofHours(1)));
        Listening later = new Listening(pending);
        pending.hold(pending.take(newAddress()).orElseThrow(), later);
        clock.set(START);

        boolean taken = pending.take(newAddress()).isPresent();

        assertThat(taken).isTrue();
        assertThat(later.ended).isTrue();
    }

    /**
     * Ruling R4: the place is taken and held in a {@code try}/{@code finally}. A start whose new session fails after
     * the place is taken, with an exception or an error, gives the place back; a start that succeeds holds it in a
     * session that lives 3 minutes without a request.
     */
    @Test
    void aStartThatFailsAfterTakingItsPlaceGivesItBack() {
        PendingSignIns pending = pending(5);
        SignIn.ShortSessions sessions = new SignIn.ShortSessions(pending);
        MockHttpSession refusesItsTimeout = new MockHttpSession() {
            @Override
            public void setMaxInactiveInterval(int interval) {
                throw new IllegalStateException("setMaxInactiveInterval: Session already invalidated");
            }
        };
        MockHttpSession breaks = new MockHttpSession() {
            @Override
            public void setAttribute(String name, Object value) {
                throw new StackOverflowError();
            }
        };
        MockHttpSession works = new MockHttpSession();

        assertThatThrownBy(() -> sessions.saveAuthorizationRequest(authorizationRequest(), startWith(refusesItsTimeout),
                new MockHttpServletResponse())).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> sessions.saveAuthorizationRequest(authorizationRequest(), startWith(breaks),
                new MockHttpServletResponse())).isInstanceOf(StackOverflowError.class);
        int afterTheFailures = pending.held();
        sessions.saveAuthorizationRequest(authorizationRequest(), startWith(works), new MockHttpServletResponse());

        assertThat(afterTheFailures).isZero();
        assertThat(pending.held()).isEqualTo(1);
        assertThat(works.getAttribute(PendingSignIns.PLACE)).isNotNull();
        assertThat(works.getMaxInactiveInterval()).isEqualTo(SignIn.SIGN_IN_SECONDS);
    }

    /** Amendment A29: one warning line a minute at most, by the injected clock, counting the refusals since. */
    @Test
    void theWarningComesAtMostOnceAMinuteWithTheRefusalsSinceTheLast(CapturedOutput output) {
        PendingSignIns pending = pending(1);
        pending.take(newAddress());
        int start = output.getAll().length();

        pending.take(newAddress());
        clock.set(START.plus(Duration.ofSeconds(30)));
        pending.take(newAddress());
        pending.take(newAddress());
        pending.take(newAddress());
        List<String> withinTheMinute = lines(output, start, "pending sign-ins");
        clock.set(START.plus(Duration.ofSeconds(61)));
        pending.take(newAddress());

        assertThat(withinTheMinute).singleElement().satisfies(warning -> assertThat(warning)
                .containsPattern("\\bWARN\\b").endsWith(CAP_LINE + "1"));
        assertThat(lines(output, start, "pending sign-ins")).hasSize(2).last().satisfies(warning -> assertThat(warning)
                .endsWith(CAP_LINE + "4"));
    }

    /**
     * Ruling R4: the address's limit has its own warning line, paced apart from the cap's, with fixed text: the
     * address is never written.
     */
    @Test
    void theAddressLimitHasAWarningOfItsOwn(CapturedOutput output) {
        PendingSignIns pending = pending(100);
        for (int i = 0; i < PendingSignIns.PER_ADDRESS; i++) {
            pending.take("203.0.113.7");
        }
        int start = output.getAll().length();

        pending.take("203.0.113.7");
        pending.take("203.0.113.7");
        clock.set(START.plus(Duration.ofSeconds(61)));
        pending.take("203.0.113.7");

        assertThat(lines(output, start, "pending sign-ins")).hasSize(2).allSatisfy(warning -> assertThat(warning)
                .containsPattern("\\bWARN\\b").contains(ADDRESS_LINE)).extracting(warning -> warning
                .substring(warning.indexOf(ADDRESS_LINE) + ADDRESS_LINE.length())).containsExactly("1", "2");
        assertThat(output.getAll().substring(start)).doesNotContain("203.0.113");
    }

    /** A clock that went back, as the tests' shared one does, counts as a minute passed. */
    @Test
    void aClockThatWentBackWritesTheWarning(CapturedOutput output) {
        PendingSignIns pending = pending(1);
        pending.take(newAddress());
        int start = output.getAll().length();

        pending.take(newAddress());
        clock.set(START.minus(Duration.ofSeconds(5)));
        pending.take(newAddress());

        assertThat(lines(output, start, "pending sign-ins")).hasSize(2);
    }

    /** A sign-in's state as Spring Security keeps it. */
    private static OAuth2AuthorizationRequest authorizationRequest() {
        return OAuth2AuthorizationRequest.authorizationCode().authorizationUri("https://idp.example.com/auth")
                .clientId("witnyx").state("state").build();
    }

    /** A sign-in's start from a browser without a session; the session it creates is {@code next}. */
    private static MockHttpServletRequest startWith(MockHttpSession next) {
        return new MockHttpServletRequest("GET", SignIn.START) {

            private boolean created;

            @Override
            public HttpSession getSession(boolean create) {
                created = created || create;
                return created ? next : null;
            }
        };
    }

    /** A session that, when invalidated, tells the listener first, as Tomcat does, and remembers that it ended. */
    static final class Listening extends MockHttpSession {

        private final PendingSignIns listener;
        private boolean ended;

        Listening(PendingSignIns listener) {
            this.listener = listener;
        }

        @Override
        public void invalidate() {
            listener.sessionDestroyed(new HttpSessionEvent(this));
            super.invalidate();
            ended = true;
        }
    }
}
