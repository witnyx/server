package com.witnyx.cloud.web;

import jakarta.servlet.http.HttpSession;
import jakarta.servlet.http.HttpSessionEvent;
import jakarta.servlet.http.HttpSessionListener;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.stereotype.Component;

import java.lang.ref.Reference;
import java.lang.ref.ReferenceQueue;
import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * The signed-in sessions of each person (plan M9d, decision 3, scan F5). A sign-in leaves a session of 8 hours, and
 * a person can sign in again and again, so one account could fill Tomcat's cap for all sessions
 * ({@code witnyx.limits.max-sessions}) and have every other sign-in answered {@code 503}. At most
 * {@code witnyx.limits.sessions-per-person} sessions exist for one person: a sign-in that makes one more ends the
 * person's oldest, the one registered first. The sign-in's own session is never the one ended.
 *
 * <p>{@link SignIn} registers a session when its sign-in succeeds ({@link #signedIn}); this listener, which Spring
 * Boot registers with Tomcat, takes it out when it ends, by whatever way: a timeout, {@code invalidate}, the session
 * check's end of an erased person or a re-made link, or a sign-out. A person with no session left has no entry, so
 * the memory held is bounded by the sessions Tomcat keeps. Like {@link PendingSignIns} it ends the sessions outside
 * its own lock, because Tomcat calls {@link #sessionDestroyed} while it holds the session's lock, and that call takes
 * this one. It never takes a session's lock while it holds its own. Tomcat's {@code expire} calls the listener
 * before it marks the session invalid, so a session that is ending still answers; the listener therefore records
 * each session it sees end, in a set held weakly and keyed by the session object, and {@link #signedIn} refuses a
 * session in it. The one question left, whether a session is still live, is asked before the registration and once
 * after it, outside the lock, so a session that was already invalid is freed too. Nothing here logs a session id.
 * The counts live in this one application's memory (ruling 17).
 */
@Component
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class SignedInSessions implements HttpSessionListener {

    private static final Logger log = LoggerFactory.getLogger(SignedInSessions.class);

    private final int perPerson;

    /** Each person's registrations, the oldest first; a person without one has no entry. Guarded by {@code this}. */
    private final Map<UUID, Set<Registration>> byPerson = new HashMap<>();

    /** The registration of each session, by the session object itself. Guarded by {@code this}. */
    private final Map<HttpSession, Registration> bySession = new IdentityHashMap<>();

    /** The sessions whose listener call came: never registered again. Weak, by identity. Guarded by {@code this}. */
    private final EndedSessions ended = new EndedSessions();

    /**
     * @param limits the limit, {@code witnyx.limits.sessions-per-person}
     */
    public SignedInSessions(LimitProperties limits) {
        this.perPerson = limits.sessionsPerPerson();
    }

    /**
     * {@code session} is now a signed-in session of {@code identity}: the newest. A session that was registered
     * before, for the same person or another, is moved. When the person then holds more than the limit, their oldest
     * sessions beyond it end, outside the lock; the session given never does.
     */
    void signedIn(UUID identity, HttpSession session) {
        Objects.requireNonNull(identity, "identity");
        Objects.requireNonNull(session, "session");
        if (!live(session)) {
            // already ended: nothing to register, and no live session of the person ends for it
            return;
        }
        List<HttpSession> excess = new ArrayList<>();
        Registration registration;
        synchronized (this) {
            if (ended.contains(session)) {
                // its listener call came before this registration: nothing would ever free a place taken now
                return;
            }
            unregister(bySession.get(session));
            registration = new Registration(identity, session);
            bySession.put(session, registration);
            Set<Registration> mine = byPerson.computeIfAbsent(identity, key -> new LinkedHashSet<>());
            mine.add(registration);
            for (Iterator<Registration> oldest = mine.iterator(); mine.size() > perPerson && oldest.hasNext(); ) {
                Registration old = oldest.next();
                if (old != registration) {
                    oldest.remove();
                    bySession.remove(old.session);
                    excess.add(old.session);
                }
            }
        }
        for (HttpSession old : excess) {
            end(old);
        }
        if (!live(session)) {
            synchronized (this) {
                unregister(registration);
            }
        }
        if (!excess.isEmpty()) {
            log.info("web sign-in identity={} ended {} older sessions (witnyx.limits.sessions-per-person {})",
                    identity, excess.size(), perPerson);
        }
    }

    /**
     * Whether the session is still live. A session that another request ended between the sign-in and this call was
     * destroyed before it was registered, so its {@link #sessionDestroyed} found nothing and would never come again:
     * its place would linger until the restart. It is asked before the registration, so an ended one takes no place,
     * and after it, outside the lock (Tomcat holds the session's lock when it calls {@link #sessionDestroyed}): a
     * session ended after the second question is found by that call, and one ended before it answers
     * {@link IllegalStateException}, which releases the place here.
     */
    private static boolean live(HttpSession session) {
        try {
            session.getCreationTime();
            return true;
        } catch (IllegalStateException ended) {
            return false;
        }
    }

    /**
     * A session ended, by whatever way: its place goes back, and the session is recorded as ended so that a
     * registration that comes after this call (the session still answers until Tomcat marks it invalid) is refused.
     */
    @Override
    public void sessionDestroyed(HttpSessionEvent event) {
        synchronized (this) {
            unregister(bySession.get(event.getSession()));
            ended.add(event.getSession());
        }
    }

    /** The sessions registered for {@code identity} now. */
    synchronized int held(UUID identity) {
        Set<Registration> mine = byPerson.get(identity);
        return mine == null ? 0 : mine.size();
    }

    /** The people with at least one session registered now. */
    synchronized int people() {
        return byPerson.size();
    }

    /** Takes {@code registration} out, and its person's entry with the last one. Called with the lock held. */
    private void unregister(@Nullable Registration registration) {
        if (registration == null) {
            return;
        }
        bySession.remove(registration.session);
        Set<Registration> mine = byPerson.get(registration.identity);
        if (mine != null) {
            mine.remove(registration);
            if (mine.isEmpty()) {
                byPerson.remove(registration.identity);
            }
        }
    }

    /** Ends {@code session}, already taken out. One that another request ended is simply gone. */
    private static void end(HttpSession session) {
        try {
            session.invalidate();
        } catch (IllegalStateException alreadyGone) {
            // ended a moment before: nothing is left to end
        }
    }

    /** One session of one person. Two registrations are never equal. */
    private static final class Registration {

        private final UUID identity;
        private final HttpSession session;

        private Registration(UUID identity, HttpSession session) {
            this.identity = identity;
            this.session = session;
        }
    }

    /** A set of sessions held weakly, compared by identity, like {@link #bySession}; the caller holds the lock. */
    private static final class EndedSessions {

        private final Map<Key, Boolean> keys = new HashMap<>();
        private final ReferenceQueue<HttpSession> collected = new ReferenceQueue<>();

        private void add(HttpSession session) {
            purge();
            Key key = new Key(session, collected);
            keys.put(key, Boolean.TRUE);
        }

        private boolean contains(HttpSession session) {
            purge();
            return keys.containsKey(new Key(session, null));
        }

        private void purge() {
            for (Reference<? extends HttpSession> gone = collected.poll(); gone != null; gone = collected.poll()) {
                keys.remove(gone);
            }
        }
    }

    /** A weak reference to a session, equal to another that names the same object; kept equal after it is cleared. */
    private static final class Key extends WeakReference<HttpSession> {

        private final int hash;

        private Key(HttpSession session, @Nullable ReferenceQueue<HttpSession> queue) {
            super(session, queue);
            this.hash = System.identityHashCode(session);
        }

        @Override
        public int hashCode() {
            return hash;
        }

        @Override
        public boolean equals(Object other) {
            if (this == other) {
                return true;
            }
            if (!(other instanceof Key key)) {
                return false;
            }
            HttpSession mine = get();
            return mine != null && mine == key.get();
        }
    }
}
