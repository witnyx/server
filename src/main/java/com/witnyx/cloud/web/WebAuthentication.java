package com.witnyx.cloud.web;

import org.springframework.security.authentication.AbstractAuthenticationToken;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * A signed-in session's authentication (plan C5A, amendment A5). After a sign-in, {@code SignIn} replaces the
 * provider's authentication with this one, so the session holds only the person, their tenant, when they signed in
 * and when their sign-in link was made: no token and no claim of the provider. Only this authentication reaches
 * {@code /api/v1}. It has no authorities, since every linked person may do everything (ruling 11), and no
 * credentials.
 */
public final class WebAuthentication extends AbstractAuthenticationToken {

    private static final long serialVersionUID = 2L;

    private final WebUser user;
    private final Instant signedInAt;
    private final Instant linkedAt;

    /**
     * @param user       the person
     * @param signedInAt when they signed in, from the injected clock; a session ends 7 days later (amendment A24)
     * @param linkedAt   when the person's sign-in link was made, as the database keeps it; the session ends when
     *                   the person no longer has a link made at that time (plan C5B1, ruling 10). Not personal
     *                   data.
     */
    public WebAuthentication(WebUser user, Instant signedInAt, Instant linkedAt) {
        super(List.of());
        this.user = Objects.requireNonNull(user, "user");
        this.signedInAt = Objects.requireNonNull(signedInAt, "signedInAt");
        this.linkedAt = Objects.requireNonNull(linkedAt, "linkedAt");
        setAuthenticated(true);
    }

    /** The person: the principal that controllers take. */
    @Override
    public WebUser getPrincipal() {
        return user;
    }

    /** None: the session itself is the proof. */
    @Override
    public Object getCredentials() {
        return null;
    }

    /** The person's identity id, never a name. */
    @Override
    public String getName() {
        return user.identity().toString();
    }

    /** When the person signed in. */
    public Instant signedInAt() {
        return signedInAt;
    }

    /** When the person's sign-in link was made. */
    public Instant linkedAt() {
        return linkedAt;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof WebAuthentication that && user.equals(that.user)
                && signedInAt.equals(that.signedInAt) && linkedAt.equals(that.linkedAt);
    }

    @Override
    public int hashCode() {
        return Objects.hash(user, signedInAt, linkedAt);
    }
}
