package com.witnyx.cloud.web;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.web.authentication.session.SessionAuthenticationException;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The rule of {@code /api/v1/**} without a database (plan C5B1, rulings 10 and 11 and amendment A13): the link's
 * time is compared to the microsecond, and a session that another request invalidated a moment before ends the
 * same way, {@code 401}. {@code SignInFlowTest} shows the same rule against the database.
 */
class SessionCheckTest {

    private static final Instant NOW = Instant.parse("2026-11-19T10:00:00Z");
    private static final Instant LINKED_AT = Instant.parse("2026-11-19T09:00:00.123456Z");
    private static final WebUser USER = new WebUser(UUID.randomUUID(), UUID.randomUUID());

    private final LoginLinks links = mock(LoginLinks.class);
    private final SessionCheck check = new SessionCheck(links, Clock.fixed(NOW, ZoneOffset.UTC));

    private static RequestAuthorizationContext request(MockHttpSession session) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/me");
        request.setSession(session);
        return new RequestAuthorizationContext(request);
    }

    private AuthorizationResult authorize(WebAuthentication signedIn, MockHttpSession session) {
        return check.authorize(() -> signedIn, request(session));
    }

    @Test
    void aSessionWhoseLinkHasTheSameMicrosecondPasses() {
        when(links.linkedAt(USER.tenant(), USER.identity())).thenReturn(Optional.of(LINKED_AT));
        MockHttpSession session = new MockHttpSession();

        AuthorizationResult same = authorize(new WebAuthentication(USER, NOW, LINKED_AT), session);
        AuthorizationResult nanosLeft = authorize(new WebAuthentication(USER, NOW, LINKED_AT.plusNanos(999)),
                session);

        assertThat(same.isGranted()).isTrue();
        assertThat(nanosLeft.isGranted()).isTrue();
        assertThat(session.isInvalid()).isFalse();
    }

    @Test
    void aLinkMadeAgainEndsTheSession() {
        when(links.linkedAt(USER.tenant(), USER.identity())).thenReturn(Optional.of(LINKED_AT.plusNanos(1_000)));
        MockHttpSession session = new MockHttpSession();

        assertThatThrownBy(() -> authorize(new WebAuthentication(USER, NOW, LINKED_AT), session))
                .isInstanceOf(SessionAuthenticationException.class)
                .hasMessage("the web session has ended");
        assertThat(session.isInvalid()).isTrue();
    }

    @Test
    void noLinkEndsTheSession() {
        when(links.linkedAt(USER.tenant(), USER.identity())).thenReturn(Optional.empty());
        MockHttpSession session = new MockHttpSession();

        assertThatThrownBy(() -> authorize(new WebAuthentication(USER, NOW, LINKED_AT), session))
                .isInstanceOf(SessionAuthenticationException.class);
        assertThat(session.isInvalid()).isTrue();
    }

    /**
     * Ruling 11: two requests of one session end it at once, and the second one's {@code invalidate()} finds it gone.
     * That request still gets the {@code 401} of an ended session, not a {@code 500}. The 7-day check comes first,
     * so the database is not asked.
     */
    @Test
    void aSessionThatAnotherRequestJustInvalidatedStillEndsWith401() {
        WebAuthentication weekOld = new WebAuthentication(USER, NOW.minus(Duration.ofDays(7)), LINKED_AT);

        assertThatThrownBy(() -> authorize(weekOld, new SignInTest.GoneSession()))
                .isInstanceOf(SessionAuthenticationException.class)
                .hasMessage("the web session has ended");
        verifyNoInteractions(links);
    }
}
