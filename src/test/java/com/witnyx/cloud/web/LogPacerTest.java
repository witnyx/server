package com.witnyx.cloud.web;

import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** At most one log line a minute for one kind of refusal, with the refusals since the last line (amendment A29). */
class LogPacerTest {

    private static final Instant START = Instant.parse("2026-11-16T07:15:00Z");

    private final MutableClock clock = new MutableClock(START);
    private final LogPacer pacer = new LogPacer(clock, Duration.ofMinutes(1));

    @Test
    void theFirstEventIsReportedAtOnce() {
        assertThat(pacer.tick()).isOne();
    }

    @Test
    void eventsWithinTheIntervalAreHeldBackAndReportedWithTheFirstAfterIt() {
        assertThat(pacer.tick()).isOne();
        clock.advance(Duration.ofSeconds(20));
        assertThat(pacer.tick()).isZero();
        assertThat(pacer.tick()).isZero();
        clock.advance(Duration.ofSeconds(39));
        assertThat(pacer.tick()).isZero();

        clock.advance(Duration.ofSeconds(1));

        assertThat(pacer.tick()).isEqualTo(4);
        assertThat(pacer.tick()).isZero();
    }

    @Test
    void aClockThatWentBackCountsAsAnIntervalPassed() {
        assertThat(pacer.tick()).isOne();
        assertThat(pacer.tick()).isZero();

        clock.set(START.minusSeconds(1));

        assertThat(pacer.tick()).isEqualTo(2);
    }

    @Test
    void theIntervalMustBePositive() {
        assertThatThrownBy(() -> new LogPacer(Clock.systemUTC(), Duration.ZERO))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("the interval must be positive");
        assertThatThrownBy(() -> new LogPacer(Clock.systemUTC(), Duration.ofSeconds(-1)))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
