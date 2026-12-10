package com.witnyx.cloud.ingest;

import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;

/** Ruling 9: each API key may upload {@code uploads-per-hour} times in any rolling hour. */
class UploadRateLimiterTest {

    private static final Instant START = Instant.parse("2026-11-16T10:00:00Z");

    private final MutableClock clock = new MutableClock(START);

    private UploadRateLimiter limiter(int uploadsPerHour) {
        return new UploadRateLimiter(new IngestProperties(uploadsPerHour, 1, 1, 1), clock);
    }

    @Test
    void allowsTheLimitInAnHourThenRefusesUntilTheOldestUploadLeavesTheWindow() {
        UploadRateLimiter limiter = limiter(3);
        UUID key = UUID.randomUUID();

        assertThat(limiter.tryAcquire(key)).isEmpty();
        clock.set(START.plus(Duration.ofMinutes(10)));
        assertThat(limiter.tryAcquire(key)).isEmpty();
        clock.set(START.plus(Duration.ofMinutes(20)));
        assertThat(limiter.tryAcquire(key)).isEmpty();
        clock.set(START.plus(Duration.ofMinutes(30)));

        assertThat(limiter.tryAcquire(key)).hasValue(1800);
    }

    @Test
    void theWindowSlidesOneUploadAtATime() {
        UploadRateLimiter limiter = limiter(2);
        UUID key = UUID.randomUUID();
        limiter.tryAcquire(key);
        clock.set(START.plus(Duration.ofMinutes(10)));
        limiter.tryAcquire(key);

        clock.set(START.plus(Duration.ofHours(1)));
        assertThat(limiter.tryAcquire(key)).as("the first upload left the window exactly an hour later").isEmpty();
        assertThat(limiter.tryAcquire(key)).as("the second leaves at 11:10").hasValue(600);
    }

    @Test
    void aRefusedUploadIsNotCounted() {
        UploadRateLimiter limiter = limiter(1);
        UUID key = UUID.randomUUID();
        limiter.tryAcquire(key);

        clock.set(START.plus(Duration.ofMinutes(30)));
        assertThat(limiter.tryAcquire(key)).hasValue(1800);
        clock.set(START.plus(Duration.ofMinutes(59)));
        assertThat(limiter.tryAcquire(key)).hasValue(60);
        clock.set(START.plus(Duration.ofHours(1)));
        assertThat(limiter.tryAcquire(key)).isEmpty();
    }

    @Test
    void partOfASecondCountsAsAWholeSecond() {
        UploadRateLimiter limiter = limiter(1);
        UUID key = UUID.randomUUID();
        limiter.tryAcquire(key);

        clock.set(START.plusMillis(3_598_500));
        assertThat(limiter.tryAcquire(key)).hasValue(2);
        clock.set(START.plusMillis(3_599_999));
        assertThat(limiter.tryAcquire(key)).hasValue(1);
        clock.set(START);
        assertThat(limiter.tryAcquire(key)).hasValue(3600);
    }

    @Test
    void eachKeyHasItsOwnCount() {
        UploadRateLimiter limiter = limiter(1);
        UUID first = UUID.randomUUID();
        UUID second = UUID.randomUUID();

        assertThat(limiter.tryAcquire(first)).isEmpty();
        assertThat(limiter.tryAcquire(first)).hasValue(3600);
        assertThat(limiter.tryAcquire(second)).isEmpty();
    }

    /** Uploads arrive on many threads at once; exactly the limit gets through. */
    @Test
    void concurrentUploadsNeverExceedTheLimit() throws Exception {
        UploadRateLimiter limiter = limiter(50);
        UUID key = UUID.randomUUID();
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Integer>> results = new ArrayList<>();

        try (ExecutorService threads = Executors.newFixedThreadPool(8)) {
            for (int t = 0; t < 8; t++) {
                results.add(threads.submit(() -> {
                    start.await();
                    int allowed = 0;
                    for (int i = 0; i < 100; i++) {
                        if (limiter.tryAcquire(key).isEmpty()) {
                            allowed++;
                        }
                    }
                    return allowed;
                }));
            }
            start.countDown();
        }

        int allowed = 0;
        for (Future<Integer> result : results) {
            allowed += result.get();
        }
        assertThat(allowed).isEqualTo(50);
    }
}
