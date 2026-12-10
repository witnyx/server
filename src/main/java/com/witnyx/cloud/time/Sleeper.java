package com.witnyx.cloud.time;

import java.time.Duration;

/** Waits between retries. Code never calls {@code Thread.sleep} directly, so tests can run without waiting. */
@FunctionalInterface
public interface Sleeper {

    void sleep(Duration duration) throws InterruptedException;

    /** The production sleeper: blocks the current (virtual) thread. */
    static Sleeper real() {
        return duration -> Thread.sleep(duration);
    }
}
