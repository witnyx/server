package com.witnyx.cloud.web;

import org.jspecify.annotations.Nullable;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * Spaces out the log lines of one kind of event, such as one kind of refusal (plan C5B1, amendment A29): at most one
 * line per interval by the injected clock, and the line carries the number of events since the last one. A flood of
 * refused requests then writes one line a minute instead of one line per request. Events after the last line wait
 * for the next event to be reported; nothing runs on a timer. A clock that went back counts as an interval passed.
 * Thread-safe.
 *
 * <p>The caller writes the line itself, with fixed text and the count: this class never sees what is logged.
 */
public final class LogPacer {

    private final Clock clock;
    private final Duration interval;

    /** When the last line was due; null before the first. Guarded by {@code this}. */
    private @Nullable Instant lastLine;

    /** Events since the last line. Guarded by {@code this}. */
    private long events;

    /**
     * @param clock    the injected clock
     * @param interval the shortest time between two lines
     * @throws IllegalArgumentException when {@code interval} is not positive
     */
    public LogPacer(Clock clock, Duration interval) {
        this.clock = Objects.requireNonNull(clock, "clock");
        this.interval = Objects.requireNonNull(interval, "interval");
        if (interval.isNegative() || interval.isZero()) {
            throw new IllegalArgumentException("the interval must be positive");
        }
    }

    /**
     * Counts one event. When no line was due in the last interval, returns the events to report, this one included,
     * and starts counting again; otherwise returns 0, and the caller writes nothing.
     */
    public synchronized long tick() {
        events++;
        Instant now = clock.instant();
        if (lastLine != null && !now.isBefore(lastLine) && now.isBefore(lastLine.plus(interval))) {
            return 0;
        }
        long due = events;
        lastLine = now;
        events = 0;
        return due;
    }
}
