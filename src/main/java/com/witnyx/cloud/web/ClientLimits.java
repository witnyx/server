package com.witnyx.cloud.web;

import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Component;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * The per-address limits (plan C5B1, ruling 6 and amendments A1 and A8), kept in this one application's memory
 * (ruling 17). Each client address has two fixed windows on the injected clock:
 * <ul>
 *   <li>a minute for the sign-in's requests, at most {@code witnyx.limits.sign-ins-per-minute} of them
 *       ({@link ClientLimitFilter} asks);</li>
 *   <li>an hour for uploads refused for a well-formed key that is unknown or revoked, at most
 *       {@code witnyx.limits.failed-keys-per-hour} of them; past that, the address's uploads are refused until the
 *       hour ends (the upload's controller asks).</li>
 * </ul>
 * A well-formed key's lookup reserves its place among the refused keys before it starts, and gives it back when the
 * key is not refused (review ruling R14). Refused keys and lookups in progress together stay within the limit, so a
 * burst of concurrent uploads from one address makes no more lookups than the limit allows.
 * A window starts at the address's first counted request and ends one length later; the next counted request after
 * that starts a new one. A clock that went back before a window's start starts a new one too.
 *
 * <p><b>The address</b> is the one Tomcat gives, {@code request.getRemoteAddr()}: behind the proxy, the client's
 * (ruling 4). It is parsed as an address literal, never looked up in DNS. An IPv4 address counts as itself, an
 * IPv4-mapped IPv6 address ({@code ::ffff:203.0.113.7}) as its IPv4 address, and any other IPv6 address by its
 * {@code /64}, since one client usually holds a whole {@code /64} (amendment A1). Text that is not an address literal
 * counts as itself.
 *
 * <p><b>The bound.</b> At most {@code witnyx.limits.tracked-addresses} addresses are kept; past that, the address
 * whose last request is the oldest is forgotten, with its counts.
 *
 * <p><b>Keys accepted lately</b> (amendment A8). It also keeps the hashes of the upload keys that authenticated in the
 * last hour, at most {@value #RECENT_KEYS} of them (the oldest goes first): an address over its limit on refused keys
 * still uploads with one of those, so one pipeline with a revoked key does not stop the working ones behind the same
 * address. A key refused later leaves the set.
 *
 * <p>Nothing here logs an address or a key hash. Every method holds the object's lock.
 */
@Component
public class ClientLimits {

    /** The windows a client address is counted in. */
    public enum Limit {

        /** The sign-in's start and callback, per minute. */
        SIGN_INS(Duration.ofMinutes(1)),

        /** Uploads refused for a well-formed key that is unknown or revoked, per hour. */
        FAILED_KEYS(Duration.ofHours(1));

        private final Duration window;

        Limit(Duration window) {
            this.window = window;
        }

        /** How long one window of this limit lasts. */
        public Duration window() {
            return window;
        }
    }

    /** The most key hashes kept as accepted in the last hour. */
    static final int RECENT_KEYS = 10_000;

    /** How long a key that authenticated still opens an address over its limit. */
    static final Duration RECENT_KEY_WINDOW = Duration.ofHours(1);

    private final int signInsPerMinute;
    private final int failedKeysPerHour;
    private final Clock clock;

    /** Per address key, its counts; the address whose last request is the oldest comes first. */
    private final LinkedHashMap<String, Counts> addresses;

    /** Per key hash, when the key last authenticated; the oldest comes first. */
    private final LinkedHashMap<String, Instant> recentKeys;

    public ClientLimits(LimitProperties limits, Clock clock) {
        this.signInsPerMinute = limits.signInsPerMinute();
        this.failedKeysPerHour = limits.failedKeysPerHour();
        this.clock = Objects.requireNonNull(clock, "clock");
        int trackedAddresses = limits.trackedAddresses();
        this.addresses = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Counts> eldest) {
                return size() > trackedAddresses;
            }
        };
        this.recentKeys = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Instant> eldest) {
                return size() > RECENT_KEYS;
            }
        };
    }

    /**
     * Counts one of the sign-in's requests from {@code address}, when the address has room in its minute. False, and
     * nothing counted, when it has already made {@code sign-ins-per-minute} of them in its current minute.
     */
    public synchronized boolean tryStartSignIn(String address) {
        Instant now = clock.instant();
        Window signIns = counts(address).signIns;
        if (signIns.count(now) >= signInsPerMinute) {
            return false;
        }
        signIns.add(now);
        return true;
    }

    /**
     * True when {@code address} has had {@code failed-keys-per-hour} uploads refused for their key in its current
     * hour; lookups in progress do not count here. The caller still admits a key that authenticated lately
     * ({@link #keyAcceptedRecently}).
     */
    public synchronized boolean uploadsRefused(String address) {
        Counts counts = addresses.get(key(address));
        return counts != null && counts.failedKeys.count(clock.instant()) >= failedKeysPerHour;
    }

    /**
     * Counts an upload from {@code address} refused for a well-formed key that is unknown or revoked, looked up
     * without a reservation: a key accepted lately, admitted past the limit.
     */
    public synchronized void failedKey(String address) {
        counts(address).failedKeys.add(clock.instant());
    }

    /**
     * Reserves a place among the refused keys of {@code address}'s current hour before a well-formed key is looked up.
     * False, and nothing reserved, when the address's refused keys in its hour and its lookups in progress already
     * reach {@code failed-keys-per-hour}. The caller ends the reservation with {@link #reservedKeyRefused} or
     * {@link #giveBackFailedKey}.
     */
    public synchronized boolean tryReserveFailedKey(String address) {
        Counts counts = counts(address);
        if (counts.failedKeys.count(clock.instant()) + counts.lookups >= failedKeysPerHour) {
            return false;
        }
        counts.lookups++;
        return true;
    }

    /** Ends a reservation whose key was refused: it becomes one of the refused keys of the address's hour. */
    public synchronized void reservedKeyRefused(String address) {
        Counts counts = counts(address);
        counts.endLookup();
        counts.failedKeys.add(clock.instant());
    }

    /**
     * Ends a reservation whose key was not refused, because it authenticated or its lookup failed: the place is given
     * back. Does nothing for an address no longer tracked.
     */
    public synchronized void giveBackFailedKey(String address) {
        Counts counts = addresses.get(key(address));
        if (counts != null) {
            counts.endLookup();
        }
    }

    /**
     * How long until the current window of {@code limit} for {@code address} ends: the {@code Retry-After} of a
     * refusal, in whole seconds rounded up, and at least one second (also when no window is running).
     */
    public synchronized Duration retryAfter(Limit limit, String address) {
        Objects.requireNonNull(limit, "limit");
        Counts counts = addresses.get(key(address));
        Duration left = counts == null ? Duration.ZERO : counts.window(limit).left(clock.instant());
        long seconds = left.toSeconds() + (left.toNanosPart() == 0 ? 0 : 1);
        return Duration.ofSeconds(Math.max(1, seconds));
    }

    /** Remembers that the key with this hash authenticated now. */
    public synchronized void keyAccepted(String keyHash) {
        recentKeys.put(Objects.requireNonNull(keyHash, "keyHash"), clock.instant());
    }

    /** True when the key with this hash authenticated in the last hour, and was not refused since. */
    public synchronized boolean keyAcceptedRecently(String keyHash) {
        Instant acceptedAt = recentKeys.get(Objects.requireNonNull(keyHash, "keyHash"));
        return acceptedAt != null && clock.instant().isBefore(acceptedAt.plus(RECENT_KEY_WINDOW));
    }

    /** Forgets that the key with this hash authenticated: it was refused since (revoked). */
    public synchronized void keyRefused(String keyHash) {
        recentKeys.remove(Objects.requireNonNull(keyHash, "keyHash"));
    }

    /** {@code witnyx.limits.sign-ins-per-minute}, for log lines. */
    int signInsPerMinute() {
        return signInsPerMinute;
    }

    /**
     * What the counts of {@code address} are kept under: an IPv4 address as itself, an IPv6 address as its
     * {@code /64} ({@code 2001:db8:1:2::/64}), an IPv4-mapped IPv6 address as its IPv4 address, and text that is not
     * an address literal as itself. Never a DNS lookup.
     */
    static String key(String address) {
        Objects.requireNonNull(address, "address");
        InetAddress parsed;
        try {
            parsed = InetAddress.ofLiteral(address);
        } catch (IllegalArgumentException notALiteral) {
            return address;
        }
        if (!(parsed instanceof Inet6Address)) {
            return parsed.getHostAddress();
        }
        byte[] bytes = parsed.getAddress();
        StringBuilder prefix = new StringBuilder();
        for (int i = 0; i < 8; i += 2) {
            prefix.append(Integer.toHexString(((bytes[i] & 0xff) << 8) | (bytes[i + 1] & 0xff))).append(':');
        }
        return prefix.append(":/64").toString();
    }

    /** The counts of {@code address}, made when it has none; either way it becomes the most recent address. */
    private Counts counts(String address) {
        return addresses.computeIfAbsent(key(address), k -> new Counts());
    }

    /** One address's two windows, and its key lookups in progress under a reservation. */
    private static final class Counts {

        private final Window signIns = new Window(Limit.SIGN_INS.window());
        private final Window failedKeys = new Window(Limit.FAILED_KEYS.window());
        private int lookups;

        Window window(Limit limit) {
            return limit == Limit.SIGN_INS ? signIns : failedKeys;
        }

        void endLookup() {
            if (lookups > 0) {
                lookups--;
            }
        }
    }

    /** A fixed window: when it started and what it has counted. */
    private static final class Window {

        private final Duration length;
        private @Nullable Instant start;
        private int count;

        Window(Duration length) {
            this.length = length;
        }

        /** The window's count at {@code now}: 0 when no window is running then. */
        int count(Instant now) {
            return running(now) ? count : 0;
        }

        /** Counts one at {@code now}, in a new window when none is running. */
        void add(Instant now) {
            if (!running(now)) {
                start = now;
                count = 0;
            }
            count++;
        }

        /** How long the window running at {@code now} still lasts; zero when none is. */
        Duration left(Instant now) {
            return running(now) ? Duration.between(now, start.plus(length)) : Duration.ZERO;
        }

        private boolean running(Instant now) {
            return start != null && !now.isBefore(start) && now.isBefore(start.plus(length));
        }
    }
}
