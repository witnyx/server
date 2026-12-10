package com.witnyx.cloud.web;

import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static com.witnyx.cloud.web.ClientLimits.Limit.FAILED_KEYS;
import static com.witnyx.cloud.web.ClientLimits.Limit.SIGN_INS;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The per-address counts (plan C5B1, ruling 6, amendments A1 and A8 and review ruling R14): fixed windows on the
 * injected clock, IPv6 by its {@code /64}, a bound on the addresses kept, the keys accepted in the last hour, and the
 * places reserved by key lookups in progress.
 */
class ClientLimitsTest {

    private static final Instant START = Instant.parse("2026-11-16T07:15:00Z");
    private static final String ADDRESS = "203.0.113.7";

    private final MutableClock clock = new MutableClock(START);

    /** Three sign-in requests a minute and three refused keys an hour, for at most {@code tracked} addresses. */
    private ClientLimits limits(int tracked) {
        return new ClientLimits(new LimitProperties(3, 3, 4, 5_000, tracked, 1_000, 100, 5, 50, 5, 100_000), clock);
    }

    @Test
    void anAddressMakesAsManySignInRequestsAsTheLimitInAMinuteAndOtherAddressesTheirOwn() {
        ClientLimits limits = limits(100);

        for (int i = 0; i < 3; i++) {
            assertThat(limits.tryStartSignIn(ADDRESS)).isTrue();
        }

        assertThat(limits.tryStartSignIn(ADDRESS)).isFalse();
        assertThat(limits.tryStartSignIn("203.0.113.8")).isTrue();
    }

    @Test
    void theSignInsMinuteEndsAMinuteAfterItsFirstRequestAndRetryAfterSaysWhen() {
        ClientLimits limits = limits(100);
        for (int i = 0; i < 3; i++) {
            limits.tryStartSignIn(ADDRESS);
        }
        assertThat(limits.retryAfter(SIGN_INS, ADDRESS)).isEqualTo(Duration.ofSeconds(60));

        clock.advance(Duration.ofSeconds(30));
        assertThat(limits.tryStartSignIn(ADDRESS)).isFalse();
        assertThat(limits.retryAfter(SIGN_INS, ADDRESS)).isEqualTo(Duration.ofSeconds(30));
        clock.advance(Duration.ofMillis(29_500));
        assertThat(limits.tryStartSignIn(ADDRESS)).isFalse();
        assertThat(limits.retryAfter(SIGN_INS, ADDRESS)).as("rounded up").isEqualTo(Duration.ofSeconds(1));

        clock.advance(Duration.ofMillis(500));

        assertThat(limits.tryStartSignIn(ADDRESS)).isTrue();
        assertThat(limits.retryAfter(SIGN_INS, ADDRESS)).isEqualTo(Duration.ofSeconds(60));
    }

    @Test
    void uploadsAreRefusedOnceTheAddressHasHadTheLimitsRefusedKeysInAnHour() {
        ClientLimits limits = limits(100);
        limits.failedKey(ADDRESS);
        limits.failedKey(ADDRESS);
        assertThat(limits.uploadsRefused(ADDRESS)).isFalse();

        limits.failedKey(ADDRESS);

        assertThat(limits.uploadsRefused(ADDRESS)).isTrue();
        assertThat(limits.uploadsRefused("203.0.113.8")).isFalse();
    }

    @Test
    void theRefusedKeysHourEndsAnHourAfterTheFirstRefusal() {
        ClientLimits limits = limits(100);
        for (int i = 0; i < 3; i++) {
            limits.failedKey(ADDRESS);
        }
        clock.advance(Duration.ofMinutes(10));
        assertThat(limits.uploadsRefused(ADDRESS)).isTrue();
        assertThat(limits.retryAfter(FAILED_KEYS, ADDRESS)).isEqualTo(Duration.ofSeconds(3_000));

        clock.advance(Duration.ofMinutes(50));

        assertThat(limits.uploadsRefused(ADDRESS)).isFalse();
        limits.failedKey(ADDRESS);
        assertThat(limits.uploadsRefused(ADDRESS)).as("a new hour counts from one").isFalse();
    }

    @Test
    void aLookupReservesAPlaceInTheCountUntilItIsGivenBack() {
        ClientLimits limits = limits(100);
        for (int i = 0; i < 3; i++) {
            assertThat(limits.tryReserveFailedKey(ADDRESS)).isTrue();
        }
        assertThat(limits.tryReserveFailedKey(ADDRESS)).isFalse();
        assertThat(limits.uploadsRefused(ADDRESS)).as("lookups in progress are not refusals").isFalse();
        assertThat(limits.tryReserveFailedKey("203.0.113.8")).as("another address").isTrue();

        limits.giveBackFailedKey(ADDRESS);

        assertThat(limits.tryReserveFailedKey(ADDRESS)).isTrue();
        assertThat(limits.tryReserveFailedKey(ADDRESS)).isFalse();
    }

    @Test
    void aReservationWhoseKeyIsRefusedBecomesARefusedKey() {
        ClientLimits limits = limits(100);
        for (int i = 0; i < 3; i++) {
            limits.tryReserveFailedKey(ADDRESS);
        }

        for (int i = 0; i < 3; i++) {
            limits.reservedKeyRefused(ADDRESS);
        }

        assertThat(limits.uploadsRefused(ADDRESS)).isTrue();
        assertThat(limits.tryReserveFailedKey(ADDRESS)).isFalse();
        assertThat(limits.retryAfter(FAILED_KEYS, ADDRESS)).isEqualTo(Duration.ofHours(1));
        clock.advance(Duration.ofHours(1));
        assertThat(limits.tryReserveFailedKey(ADDRESS)).as("a new hour").isTrue();
    }

    @Test
    void refusedKeysAndLookupsInProgressTogetherReachTheLimit() {
        ClientLimits limits = limits(100);
        limits.failedKey(ADDRESS);
        limits.failedKey(ADDRESS);

        assertThat(limits.tryReserveFailedKey(ADDRESS)).isTrue();
        assertThat(limits.tryReserveFailedKey(ADDRESS)).isFalse();
    }

    /** A give-back with no reservation, or for an address not tracked, changes nothing. */
    @Test
    void givingBackMoreThanWasReservedFreesNothingMore() {
        ClientLimits limits = limits(100);
        limits.giveBackFailedKey("203.0.113.9");
        limits.tryReserveFailedKey(ADDRESS);
        limits.giveBackFailedKey(ADDRESS);
        limits.giveBackFailedKey(ADDRESS);

        for (int i = 0; i < 3; i++) {
            assertThat(limits.tryReserveFailedKey(ADDRESS)).isTrue();
        }
        assertThat(limits.tryReserveFailedKey(ADDRESS)).isFalse();
    }

    /** Thirty-two threads ask at the same moment: three places, three reservations. */
    @Test
    void aConcurrentBurstReservesNoMoreThanTheLimit() throws Exception {
        ClientLimits limits = limits(100);
        ExecutorService threads = Executors.newFixedThreadPool(32);
        try {
            CountDownLatch start = new CountDownLatch(1);
            List<Future<Boolean>> reserved = new ArrayList<>();
            for (int i = 0; i < 32; i++) {
                reserved.add(threads.submit(() -> {
                    start.await();
                    return limits.tryReserveFailedKey(ADDRESS);
                }));
            }
            start.countDown();

            int granted = 0;
            for (Future<Boolean> one : reserved) {
                granted += one.get(10, TimeUnit.SECONDS) ? 1 : 0;
            }

            assertThat(granted).isEqualTo(3);
        } finally {
            threads.shutdownNow();
        }
    }

    @Test
    void theTwoLimitsAreCountedApart() {
        ClientLimits limits = limits(100);
        for (int i = 0; i < 3; i++) {
            limits.tryStartSignIn(ADDRESS);
            limits.failedKey("203.0.113.8");
        }

        assertThat(limits.uploadsRefused(ADDRESS)).isFalse();
        assertThat(limits.tryStartSignIn("203.0.113.8")).isTrue();
    }

    /** The {@code Retry-After} of an address with no window running, as when its window ended a moment ago. */
    @Test
    void retryAfterIsAtLeastOneSecond() {
        ClientLimits limits = limits(100);

        assertThat(limits.retryAfter(SIGN_INS, ADDRESS)).isEqualTo(Duration.ofSeconds(1));
        assertThat(limits.retryAfter(FAILED_KEYS, ADDRESS)).isEqualTo(Duration.ofSeconds(1));
    }

    @Test
    void aClockThatWentBackStartsANewWindow() {
        ClientLimits limits = limits(100);
        for (int i = 0; i < 3; i++) {
            limits.tryStartSignIn(ADDRESS);
        }

        clock.set(START.minusSeconds(1));

        assertThat(limits.tryStartSignIn(ADDRESS)).isTrue();
    }

    @ParameterizedTest
    @CsvSource({
            "203.0.113.7,             203.0.113.7",
            "::ffff:203.0.113.7,      203.0.113.7",
            "0:0:0:0:0:ffff:cb00:7107, 203.0.113.7",
            "2001:db8:1:2::1,         2001:db8:1:2::/64",
            "2001:DB8:1:2:ffff:ffff:ffff:ffff, 2001:db8:1:2::/64",
            "0:0:0:0:0:0:0:1,         0:0:0:0::/64",
            "fe80::1%0,               fe80:0:0:0::/64",
            "not an address,          not an address"})
    void anAddressIsKeptUnderItselfItsIpv4AddressOrItsSlash64(String address, String key) {
        assertThat(ClientLimits.key(address)).isEqualTo(key);
    }

    /** A name is never looked up: it would answer with an address, but the key is the text itself. */
    @Test
    void aNameIsNotLookedUp() {
        assertThat(ClientLimits.key("localhost")).isEqualTo("localhost");
    }

    @Test
    void ipv6AddressesInOneSlash64ShareOneCount() {
        ClientLimits limits = limits(100);
        limits.failedKey("2001:db8:1:2::1");
        limits.failedKey("2001:db8:1:2:aaaa::2");
        limits.failedKey("2001:db8:1:2:ffff:ffff:ffff:ffff");

        assertThat(limits.uploadsRefused("2001:db8:1:2::9")).isTrue();
        assertThat(limits.uploadsRefused("2001:db8:1:3::1")).isFalse();
    }

    @Test
    void anIpv4MappedAddressCountsAsItsIpv4Address() {
        ClientLimits limits = limits(100);
        limits.failedKey("::ffff:" + ADDRESS);
        limits.failedKey("0:0:0:0:0:ffff:cb00:7107");
        limits.failedKey(ADDRESS);

        assertThat(limits.uploadsRefused(ADDRESS)).isTrue();
        assertThat(limits.uploadsRefused("::ffff:" + ADDRESS)).isTrue();
    }

    @Test
    void twoIpv4AddressesAreCountedApartEvenInOneNetwork() {
        ClientLimits limits = limits(100);
        for (int i = 0; i < 3; i++) {
            limits.failedKey("198.51.100.1");
        }

        assertThat(limits.uploadsRefused("198.51.100.2")).isFalse();
    }

    @Test
    void pastTheBoundTheAddressWhoseLastRequestIsTheOldestIsForgotten() {
        ClientLimits limits = limits(2);
        for (int i = 0; i < 3; i++) {
            limits.failedKey("198.51.100.1");
            limits.failedKey("198.51.100.2");
        }
        assertThat(limits.uploadsRefused("198.51.100.1")).isTrue();

        limits.failedKey("198.51.100.3");

        assertThat(limits.uploadsRefused("198.51.100.2")).as("the oldest, forgotten").isFalse();
        assertThat(limits.uploadsRefused("198.51.100.1")).as("asked about last, kept").isTrue();
    }

    @Test
    void aKeyAcceptedOpensItsWayForAnHour() {
        ClientLimits limits = limits(100);
        limits.keyAccepted("hash-1");
        assertThat(limits.keyAcceptedRecently("hash-1")).isTrue();
        assertThat(limits.keyAcceptedRecently("hash-2")).isFalse();

        clock.advance(Duration.ofMinutes(59).plusSeconds(59));
        assertThat(limits.keyAcceptedRecently("hash-1")).isTrue();
        clock.advance(Duration.ofSeconds(1));

        assertThat(limits.keyAcceptedRecently("hash-1")).isFalse();
    }

    @Test
    void acceptingAKeyAgainStartsItsHourAgain() {
        ClientLimits limits = limits(100);
        limits.keyAccepted("hash-1");
        clock.advance(Duration.ofMinutes(50));
        limits.keyAccepted("hash-1");

        clock.advance(Duration.ofMinutes(50));

        assertThat(limits.keyAcceptedRecently("hash-1")).isTrue();
    }

    @Test
    void aKeyRefusedSinceIsNoLongerAcceptedLately() {
        ClientLimits limits = limits(100);
        limits.keyAccepted("hash-1");

        limits.keyRefused("hash-1");

        assertThat(limits.keyAcceptedRecently("hash-1")).isFalse();
    }

    @Test
    void atMostTheBoundOfKeysAreKeptTheOldestGoingFirst() {
        ClientLimits limits = limits(100);
        for (int i = 0; i <= ClientLimits.RECENT_KEYS; i++) {
            limits.keyAccepted("hash-" + i);
        }

        assertThat(limits.keyAcceptedRecently("hash-0")).isFalse();
        assertThat(limits.keyAcceptedRecently("hash-1")).isTrue();
        assertThat(limits.keyAcceptedRecently("hash-" + ClientLimits.RECENT_KEYS)).isTrue();
    }

    @Test
    void theWindowsAreAMinuteForTheSignInAndAnHourForRefusedKeys() {
        assertThat(SIGN_INS.window()).isEqualTo(Duration.ofMinutes(1));
        assertThat(FAILED_KEYS.window()).isEqualTo(Duration.ofHours(1));
    }
}
