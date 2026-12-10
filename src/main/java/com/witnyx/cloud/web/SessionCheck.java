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
import org.springframework.security.web.authentication.session.SessionAuthenticationException;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Who may reach the API: the rule of {@code /api/v1/**} on the web chain (plan C5A, amendments A5 and A24, ruling 9
 * and R1; plan C5B1, rulings 10 and 11 and amendment A13). Only a signed-in session ({@link WebAuthentication})
 * passes, and only while it may still be used: not when they signed in 7 days ago or more, however active the
 * session has been; not when the person no longer exists (the owner erased them) or no longer has a sign-in link
 * (the owner unlinked them); and not when their link was made again since, with this or another provider account.
 * The person and their link are read in one query in their tenant's scope ({@link LoginLinks#linkedAt}), and the
 * link's time is compared to the microsecond, as the database keeps it. Such a session is invalidated and the
 * request is answered {@code 401}, as a signed-out one is. The 8-hour idle timeout is the servlet container's. A
 * session that is not signed in but holds a {@link PendingSignUp} past its lifetime (plan M7) is ended here too, on
 * any other API request than {@code /api/v1/signup}, which {@link SignUpCheck} guards.
 *
 * <p>The checks run in the rule itself, not in a filter that reads the address as text: the rule matches the
 * address decoded, as Spring MVC routes it, so no request reaches the API's controllers without them, however its
 * address is written.
 */
final class SessionCheck implements AuthorizationManager<RequestAuthorizationContext> {

    /** How long a session lasts after its sign-in, whatever happens in it. */
    static final Duration LIFETIME = Duration.ofDays(7);

    private static final Logger log = LoggerFactory.getLogger(SessionCheck.class);

    private final LoginLinks links;
    private final Clock clock;

    SessionCheck(LoginLinks links, Clock clock) {
        this.links = links;
        this.clock = clock;
    }

    /**
     * Grants a signed-in session that may still be used, and denies a request without one, which the web chain
     * answers {@code 401} through its entry point.
     *
     * @throws SessionAuthenticationException when the session may no longer be used, after it is invalidated: an
     *                                        authentication exception reaches the same entry point, where a denial
     *                                        for a request that still names a person would be {@code 404}
     */
    @Override
    public AuthorizationResult authorize(Supplier<? extends @Nullable Authentication> authentication,
                                         RequestAuthorizationContext context) {
        if (!(authentication.get() instanceof WebAuthentication signedIn)) {
            HttpSession anonymous = context.getRequest().getSession(false);
            PendingSignUp offered = PendingSignUp.of(anonymous);
            if (offered != null && !offered.usableAt(clock.instant())) {
                log.info("web sign-up ended: offered 30 minutes ago or more");
                SignUpCheck.end(anonymous);
            }
            return new AuthorizationDecision(false);
        }
        String ended = ended(signedIn);
        if (ended == null) {
            return new AuthorizationDecision(true);
        }
        log.info("web session ended identity={}: {}", signedIn.getPrincipal().identity(), ended);
        HttpSession session = context.getRequest().getSession(false);
        if (session != null) {
            try {
                session.invalidate();
            } catch (IllegalStateException alreadyGone) {
                // another request of this session invalidated it a moment ago: it is already gone (ruling 11)
            }
        }
        throw new SessionAuthenticationException("the web session has ended");
    }

    /** Why the session may no longer be used, in fixed words; null while it may. */
    private @Nullable String ended(WebAuthentication signedIn) {
        if (!clock.instant().isBefore(signedIn.signedInAt().plus(LIFETIME))) {
            return "signed in 7 days ago or more";
        }
        WebUser user = signedIn.getPrincipal();
        Optional<Instant> linkedAt = links.linkedAt(user.tenant(), user.identity());
        if (linkedAt.isEmpty()) {
            return "the person no longer exists or has no sign-in link";
        }
        if (!sameMicrosecond(linkedAt.get(), signedIn.linkedAt())) {
            return "the person's sign-in link was made again";
        }
        return null;
    }

    /** True when both times are the same to the microsecond, the precision PostgreSQL keeps. */
    private static boolean sameMicrosecond(Instant stored, Instant held) {
        return stored.truncatedTo(ChronoUnit.MICROS).equals(held.truncatedTo(ChronoUnit.MICROS));
    }
}
