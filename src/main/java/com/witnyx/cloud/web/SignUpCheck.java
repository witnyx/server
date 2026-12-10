package com.witnyx.cloud.web;

import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

import java.time.Clock;
import java.util.function.Supplier;

/**
 * Who may reach {@code /api/v1/signup} (plan M7, ruling M7-3): the rule of that one address on the web chain while
 * sign-up is on, placed before the rule of {@code /api/v1/**}. Only a session that holds a {@link PendingSignUp}
 * within its lifetime passes, and each POST counts as one of its {@value PendingSignUp#MAX_ATTEMPTS} submissions
 * before its body is read. A signed-in session is denied, which the web chain answers {@code 404}; a session
 * without one is denied, which it answers {@code 401}. A sign-up past its lifetime is removed with its session, as
 * {@link SessionCheck} ends a session past its own.
 */
final class SignUpCheck implements AuthorizationManager<RequestAuthorizationContext> {

    private static final Logger log = LoggerFactory.getLogger(SignUpCheck.class);

    private final Clock clock;

    SignUpCheck(Clock clock) {
        this.clock = clock;
    }

    @Override
    public AuthorizationResult authorize(Supplier<? extends @Nullable Authentication> authentication,
                                         RequestAuthorizationContext context) {
        if (authentication.get() instanceof WebAuthentication) {
            return new AuthorizationDecision(false);
        }
        HttpSession session = context.getRequest().getSession(false);
        PendingSignUp pending = PendingSignUp.of(session);
        if (pending == null) {
            return new AuthorizationDecision(false);
        }
        if (pending.usableAt(clock.instant())) {
            if ("POST".equals(context.getRequest().getMethod()) && !pending.tryAttempt()) {
                log.info("web sign-up ended: {} attempts", PendingSignUp.MAX_ATTEMPTS);
                end(session);
                return new AuthorizationDecision(false);
            }
            return new AuthorizationDecision(true);
        }
        log.info("web sign-up ended: offered 30 minutes ago or more");
        end(session);
        return new AuthorizationDecision(false);
    }

    /** Ends {@code session}; one that another request ended a moment before is already gone. */
    static void end(@Nullable HttpSession session) {
        if (session == null) {
            return;
        }
        try {
            session.invalidate();
        } catch (IllegalStateException alreadyGone) {
            // ended a moment before: nothing is left to end
        }
    }
}
