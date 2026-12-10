package com.witnyx.cloud.web;

import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;

import java.io.Serial;
import java.io.Serializable;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A sign-up the sign-in offered (plan M7, ruling M7-3): a verified sign-in whose account no link and no invitation
 * knows, while sign-up is on. The session holds it, and its place among the pending sign-ins ({@link PendingSignIns}),
 * from the provider's callback until the person creates their workspace, gives up, or it ends: at most {@link
 * #LIFETIME} after the callback by the injected clock, after {@link #IDLE_SECONDS} without a request, or after {@link
 * #MAX_ATTEMPTS} submissions. It holds the provider's issuer, the account's subject and the verified email address,
 * which the workspace's person gets. They are personal data: {@link #toString()} shows none of them, no log line names
 * them and no answer carries them.
 */
public final class PendingSignUp implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    /** The session attribute that holds it. */
    public static final String ATTRIBUTE = PendingSignUp.class.getName();

    /** How long a session that holds one lives without a request: 15 minutes. */
    public static final int IDLE_SECONDS = 900;

    /** How long one lasts after the callback, however busy its session: 30 minutes. */
    public static final Duration LIFETIME = Duration.ofMinutes(30);

    /** The most submissions of the form one sign-up takes. */
    public static final int MAX_ATTEMPTS = 5;

    private final String issuer;
    private final String subject;
    private final String email;
    private final Instant offeredAt;
    private final AtomicInteger attempts = new AtomicInteger();

    /**
     * @param issuer    the provider's issuer, as the client registration names it
     * @param subject   the account's subject at the provider
     * @param email     the account's address, which the provider says is verified
     * @param offeredAt when the callback offered the sign-up, by the injected clock
     */
    public PendingSignUp(String issuer, String subject, String email, Instant offeredAt) {
        this.issuer = Objects.requireNonNull(issuer, "issuer");
        this.subject = Objects.requireNonNull(subject, "subject");
        this.email = Objects.requireNonNull(email, "email");
        this.offeredAt = Objects.requireNonNull(offeredAt, "offeredAt");
    }

    /** The one the session holds, or null: none, another kind of value, or a session already gone. */
    public static @Nullable PendingSignUp of(@Nullable HttpSession session) {
        if (session == null) {
            return null;
        }
        try {
            return session.getAttribute(ATTRIBUTE) instanceof PendingSignUp pending ? pending : null;
        } catch (IllegalStateException alreadyGone) {
            return null;
        }
    }

    public String issuer() {
        return issuer;
    }

    public String subject() {
        return subject;
    }

    public String email() {
        return email;
    }

    public Instant offeredAt() {
        return offeredAt;
    }

    /** True while it may still be used at {@code now}: before its lifetime ends. A clock that went back ends it. */
    public boolean usableAt(Instant now) {
        return !now.isBefore(offeredAt) && now.isBefore(offeredAt.plus(LIFETIME));
    }

    /** Counts one submission; false once {@link #MAX_ATTEMPTS} were counted before it. */
    public boolean tryAttempt() {
        return attempts.incrementAndGet() <= MAX_ATTEMPTS;
    }

    /** The time only: never the issuer, the subject or the address. */
    @Override
    public String toString() {
        return "PendingSignUp[offeredAt=" + offeredAt + "]";
    }
}
