package com.witnyx.cloud.web;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Plan M7: one session's own requests make the workspace one at a time. A second submission that arrives while the
 * first is making it waits, then finds the session no longer holds the sign-up and is answered as a signed-in
 * session is: {@code 404}. Without the lock it would call {@code witnyx_sign_up} again.
 */
class SignUpControllerLockTest {

    private static final Instant AT = Instant.parse("2027-01-20T09:15:00Z");

    @Test
    void aSecondSubmissionOfTheSameSessionWaitsAndThenFindsTheSignUpGone() throws Exception {
        SignUpProperties settings = new SignUpProperties(true, 25, 5, "2027-01-15", "2027-01-16", "");
        SignUpSwitch signUpSwitch = mock(SignUpSwitch.class);
        when(signUpSwitch.on()).thenReturn(true);
        when(signUpSwitch.properties()).thenReturn(settings);
        CountDownLatch inside = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger calls = new AtomicInteger();
        SignUps signUps = mock(SignUps.class);
        when(signUps.signUp(any(), anyString(), anyString(), anyString(), anyString(), any(), anyInt(), anyInt()))
                .thenAnswer(call -> {
                    calls.incrementAndGet();
                    inside.countDown();
                    release.await(10, TimeUnit.SECONDS);
                    return new SignUps.Result(SignUps.Outcome.CREATED,
                            new WebUser(UUID.randomUUID(), UUID.randomUUID()), AT);
                });
        SignUpController controller = new SignUpController(signUpSwitch, signUps, mock(SignUpNotices.class),
                mock(PendingSignIns.class), mock(SignIn.class), Clock.fixed(AT, ZoneOffset.UTC));
        MockHttpSession session = new MockHttpSession();
        session.setAttribute(PendingSignUp.ATTRIBUTE, new PendingSignUp("https://idp.example.com", "subject",
                "dana@example.com", AT));
        NewWorkspace body = new NewWorkspace("Acme", "Dana", "2027-01-15", "2027-01-16");

        CompletableFuture<MeView> first = CompletableFuture.supplyAsync(() -> submit(controller, session, body));
        assertThat(inside.await(10, TimeUnit.SECONDS)).isTrue();
        CompletableFuture<MeView> second = CompletableFuture.supplyAsync(() -> submit(controller, session, body));
        Thread.sleep(300);
        assertThat(calls.get()).isEqualTo(1);
        release.countDown();

        assertThat(first.get(10, TimeUnit.SECONDS)).isNotNull();
        assertThatThrownBy(() -> second.get(10, TimeUnit.SECONDS)).hasCauseInstanceOf(ApiException.class);
        assertThat(calls.get()).isEqualTo(1);
    }

    /** The workspace exists once the function answers: its notice and log line must not depend on the session. */
    @Test
    void theNoticeIsSentEvenWhenTheSessionEndsBeforeTheSignIn() {
        SignUpSwitch signUpSwitch = mock(SignUpSwitch.class);
        when(signUpSwitch.on()).thenReturn(true);
        when(signUpSwitch.properties()).thenReturn(new SignUpProperties(true, 25, 5, "2027-01-15", "2027-01-16", ""));
        MockHttpSession session = new MockHttpSession();
        SignUps signUps = mock(SignUps.class);
        when(signUps.signUp(any(), anyString(), anyString(), anyString(), anyString(), any(), anyInt(), anyInt()))
                .thenAnswer(call -> {
                    session.invalidate();
                    return new SignUps.Result(SignUps.Outcome.CREATED,
                            new WebUser(UUID.randomUUID(), UUID.randomUUID()), AT);
                });
        SignUpNotices notices = mock(SignUpNotices.class);
        SignUpController controller = new SignUpController(signUpSwitch, signUps, notices,
                mock(PendingSignIns.class), mock(SignIn.class), Clock.fixed(AT, ZoneOffset.UTC));
        session.setAttribute(PendingSignUp.ATTRIBUTE, new PendingSignUp("https://idp.example.com", "subject",
                "dana@example.com", AT));

        assertThatThrownBy(() -> submit(controller, session, new NewWorkspace("Acme", "Dana", "2027-01-15",
                "2027-01-16"))).isInstanceOf(CredentialsExpiredException.class);

        verify(notices).sendLater(any());
    }

    private static MeView submit(SignUpController controller, MockHttpSession session, NewWorkspace body) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setSession(session);
        HttpServletResponse response = new MockHttpServletResponse();
        try {
            return controller.create(body, (HttpServletRequest) request, response);
        } finally {
            // The sign-in sets this pool thread's context; leave it clean for whatever runs on the thread next.
            SecurityContextHolder.clearContext();
        }
    }
}
