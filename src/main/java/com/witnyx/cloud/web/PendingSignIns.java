package com.witnyx.cloud.web;

import jakarta.servlet.http.HttpSession;
import jakarta.servlet.http.HttpSessionEvent;
import jakarta.servlet.http.HttpSessionListener;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * The sessions of sign-ins started and not yet finished (plan C5B1, amendment A6 and ruling R4). A sign-in's start
 * creates a session for a browser that has none, to hold the sign-in's state until the provider sends the browser
 * back. At most {@code witnyx.limits.pending-sign-ins} such sessions exist at once, and at most
 * {@value #PER_ADDRESS} for one client address, keyed as the per-address limits key it ({@link ClientLimits}), so a
 * crowd of starts cannot take the places of signed-in sessions under Tomcat's own cap ({@code max-sessions}), which
 * stays as the backstop for all. One more start is answered {@code 503} with the session cap's page ({@link SignIn});
 * a callback is never refused.
 *
 * <p>A session holds a place from its start until the sign-in succeeds, or until it ends: a failed sign-in ends it,
 * and Tomcat ends it after 3 minutes without a request. The session carries its {@link Place} in the attribute
 * {@link #PLACE}, and this listener, which Spring Boot registers with Tomcat, gives the place back when such a session
 * ends. A browser that already has a session, signed in or pending, takes no new place when it starts again.
 *
 * <p>A sign-in that ends in an offer of a sign-up (plan M7) keeps its place: the session then holds a
 * {@link PendingSignUp}, and its place lasts as long as that does ({@link PendingSignUp#LIFETIME} after the offer,
 * {@link #signUpOffered}) instead of {@link #DEADLINE}, so sessions that wait for a sign-up stay inside the same
 * pool and per-address limit. The place goes back when the sign-up ends, by whatever way, or its session does.
 *
 * <p>A place also lasts at most {@link #DEADLINE} (3 minutes; a pending sign-up's place, {@link
 * PendingSignUp#LIFETIME}, 30) from its start, by the injected clock, however busy its browser keeps the session:
 * requests that no limit counts, such as the API's {@code 401}, keep a session alive, and would otherwise let one
 * address hold its places for ever. A start that finds no place first ends the sessions whose time is up and tries once
 * more. It ends them outside its own lock, because Tomcat calls {@link #sessionDestroyed} while it holds the session's
 * own lock, and that call takes this one. A clock that went back counts as the time up.
 *
 * <p>Each kind of refusal, the cap and the address's limit, has its own warning line with fixed words, at most once a
 * minute by the injected clock, with the number of starts refused since the last such line (amendment A29). Neither
 * names an address. The counts live in this one application's memory (ruling 17).
 */
@Component
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class PendingSignIns implements HttpSessionListener {

    /** The session attribute that holds the session's {@link Place} while it holds one. */
    static final String PLACE = PendingSignIns.class.getName() + ".place";

    /** How long a place lasts from its start, however busy its session: 3 minutes, a pending session's idle time. */
    static final Duration DEADLINE = Duration.ofSeconds(SignIn.SIGN_IN_SECONDS);

    /** The most places one client address holds at once. */
    static final int PER_ADDRESS = 10;

    /** The shortest time between two warning lines of one kind. */
    static final Duration LOG_INTERVAL = Duration.ofMinutes(1);

    private static final Logger log = LoggerFactory.getLogger(PendingSignIns.class);

    private final int cap;
    private final Clock clock;
    private final LogPacer capLines;
    private final LogPacer addressLines;

    /** The places held, the oldest first. Guarded by {@code this}. */
    private final Set<Place> places = new LinkedHashSet<>();

    /** The places held per address key; an address without one has no entry. Guarded by {@code this}. */
    private final Map<String, Integer> perAddress = new HashMap<>();

    /**
     * @param limits the cap, {@code witnyx.limits.pending-sign-ins}
     * @param clock  the injected clock, which times the places and spaces the warning lines
     */
    public PendingSignIns(LimitProperties limits, Clock clock) {
        this.cap = limits.pendingSignIns();
        this.clock = Objects.requireNonNull(clock, "clock");
        this.capLines = new LogPacer(clock, LOG_INTERVAL);
        this.addressLines = new LogPacer(clock, LOG_INTERVAL);
    }

    /**
     * Takes a place for a start from {@code address} that is about to create a session. At the cap, or when the
     * address already holds {@value #PER_ADDRESS}, it ends the sessions whose places are past their deadline and
     * tries once more; if that fails too, it takes none, counts the refusal and writes its warning line when none of
     * its kind was written in the last minute.
     *
     * @param address the client's address, as Tomcat gives it
     * @return the place; the caller then {@link #hold}s it in the new session, or gives it {@link #back}
     */
    Optional<Place> take(String address) {
        String key = ClientLimits.key(address);
        List<HttpSession> overdue;
        synchronized (this) {
            if (full(key) == null) {
                return Optional.of(newPlace(key));
            }
            overdue = overdue();
        }
        for (HttpSession session : overdue) {
            end(session);
        }
        Full full;
        synchronized (this) {
            full = full(key);
            if (full == null) {
                return Optional.of(newPlace(key));
            }
        }
        refused(full);
        return Optional.empty();
    }

    /** Gives back {@code place}, once: a place already given back gives nothing. */
    synchronized void back(Place place) {
        if (places.remove(place)) {
            Integer held = perAddress.get(place.address);
            if (held == null || held <= 1) {
                perAddress.remove(place.address);
            } else {
                perAddress.put(place.address, held - 1);
            }
        }
    }

    /** Marks {@code session} as holding {@code place}, just taken for it. */
    void hold(Place place, HttpSession session) {
        session.setAttribute(PLACE, place);
        synchronized (this) {
            place.session = session;
        }
    }

    /**
     * The sign-in in {@code session} ended in an offer of a sign-up made at {@code offeredAt} (plan M7): the session
     * keeps its place, whose deadline becomes the sign-up's lifetime from the offer. A session without a place, or
     * one already gone, changes nothing.
     */
    void signUpOffered(HttpSession session, Instant offeredAt) {
        Object mark;
        try {
            mark = session.getAttribute(PLACE);
        } catch (IllegalStateException alreadyGone) {
            return;
        }
        if (mark instanceof Place place) {
            synchronized (this) {
                place.deadline = offeredAt.plus(PendingSignUp.LIFETIME);
            }
        }
    }

    /**
     * The sign-in in {@code session} succeeded, or its sign-up did: the session, now signed in, gives its place
     * back.
     */
    void finished(HttpSession session) {
        release(session);
    }

    /** A session ended: invalidated, or expired after 3 minutes without a request. */
    @Override
    public void sessionDestroyed(HttpSessionEvent event) {
        release(event.getSession());
    }

    /** Places held now. */
    synchronized int held() {
        return places.size();
    }

    /** Why a start finds no place, or null when it finds one. Called with the lock held. */
    private @Nullable Full full(String key) {
        if (places.size() >= cap) {
            return Full.CAP;
        }
        return perAddress.getOrDefault(key, 0) >= PER_ADDRESS ? Full.ADDRESS : null;
    }

    /** A new place for the address {@code key}. Called with the lock held. */
    private Place newPlace(String key) {
        Place place = new Place(key, clock.instant());
        places.add(place);
        perAddress.merge(key, 1, Integer::sum);
        return place;
    }

    /**
     * Gives back every place held by a session whose time is up, and returns those sessions for the caller to end
     * outside the lock. A place whose session is not made yet is left: its start is still running, and gives it back
     * itself if it fails. Called with the lock held.
     */
    private List<HttpSession> overdue() {
        Instant now = clock.instant();
        List<Place> due = new ArrayList<>();
        for (Iterator<Place> it = places.iterator(); it.hasNext(); ) {
            Place place = it.next();
            if (place.session != null && place.upAt(now)) {
                due.add(place);
            }
        }
        List<HttpSession> sessions = new ArrayList<>(due.size());
        for (Place place : due) {
            back(place);
            sessions.add(Objects.requireNonNull(place.session));
        }
        return sessions;
    }

    /** Counts a refused start, and writes its kind's warning line when one is due. */
    private void refused(Full full) {
        if (full == Full.CAP) {
            long refusals = capLines.tick();
            if (refusals > 0) {
                log.warn("web: the cap of {} pending sign-ins (witnyx.limits.pending-sign-ins) is reached; "
                        + "sign-in starts answered 503 busy since the last such line: {}", cap, refusals);
            }
        } else {
            long refusals = addressLines.tick();
            if (refusals > 0) {
                log.warn("web: sign-in starts from an address that already holds {} pending sign-ins answered 503 busy "
                        + "since the last such line: {}", PER_ADDRESS, refusals);
            }
        }
    }

    /**
     * Gives back the place {@code session} holds, once: the mark goes with it. A session that holds none, or is
     * already gone, gives nothing back.
     */
    private void release(HttpSession session) {
        Object mark;
        try {
            mark = session.getAttribute(PLACE);
            if (mark == null) {
                return;
            }
            session.removeAttribute(PLACE);
        } catch (IllegalStateException alreadyGone) {
            return;
        }
        if (mark instanceof Place place) {
            back(place);
        }
    }

    /** Ends {@code session}, whose place is already given back. One that another request ended is simply gone. */
    private static void end(HttpSession session) {
        try {
            session.invalidate();
        } catch (IllegalStateException alreadyGone) {
            // ended a moment before: nothing is left to end
        }
    }

    /** Why a start finds no place. */
    private enum Full {
        /** {@code witnyx.limits.pending-sign-ins} places are held. */
        CAP,
        /** The client's address already holds {@link PendingSignIns#PER_ADDRESS} places. */
        ADDRESS
    }

    /**
     * One place: the address key it counts against, when it was taken, and the session that holds it once there is
     * one. Two places are never equal.
     */
    static final class Place {

        private final String address;
        private final Instant takenAt;

        /** When its time is up: {@link #DEADLINE} after the start, or later for a sign-up. Guarded by the lock. */
        private Instant deadline;

        /** Guarded by the {@link PendingSignIns} that made it. */
        private @Nullable HttpSession session;

        private Place(String address, Instant takenAt) {
            this.address = address;
            this.takenAt = takenAt;
            this.deadline = takenAt.plus(DEADLINE);
        }

        /**
         * True when this place's time is up at {@code now}. Called with the lock held. A clock that went back counts
         * as the time up.
         */
        private boolean upAt(Instant now) {
            return now.isBefore(takenAt) || !now.isBefore(deadline);
        }
    }
}
