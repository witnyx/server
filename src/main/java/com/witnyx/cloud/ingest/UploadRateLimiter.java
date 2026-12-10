package com.witnyx.cloud.ingest;

import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Ruling 9: each API key may upload {@code witnyx.ingest.uploads-per-hour} times in any rolling hour. The
 * count lives in memory, which is enough for one application instance (C1 ruling 13); it starts again at zero
 * after a restart. Only uploads that were let through count.
 */
@Component
public class UploadRateLimiter {

    private static final Duration WINDOW = Duration.ofHours(1);

    private final int uploadsPerHour;
    private final Clock clock;
    /** Per key, the times of the uploads in the window, oldest first. Changed only inside {@code compute}. */
    private final ConcurrentHashMap<UUID, ArrayDeque<Instant>> uploads = new ConcurrentHashMap<>();

    public UploadRateLimiter(IngestProperties properties, Clock clock) {
        this.uploadsPerHour = properties.uploadsPerHour();
        this.clock = clock;
    }

    /**
     * Counts an upload for {@code keyId} if the key has room in the last hour. Empty when the upload may go ahead
     * (it is counted then); otherwise the whole seconds, rounded up, until the oldest counted upload leaves the
     * window. That is always at least 1, since a refusal means the oldest upload is still in the window.
     */
    public OptionalLong tryAcquire(UUID keyId) {
        Objects.requireNonNull(keyId, "keyId");
        Instant now = clock.instant();
        Instant windowStart = now.minus(WINDOW);
        OptionalLong[] answer = new OptionalLong[1];
        uploads.compute(keyId, (id, times) -> {
            ArrayDeque<Instant> window = times == null ? new ArrayDeque<>() : times;
            while (!window.isEmpty() && !window.peekFirst().isAfter(windowStart)) {
                window.pollFirst();
            }
            if (window.size() < uploadsPerHour) {
                window.addLast(now);
                answer[0] = OptionalLong.empty();
            } else {
                answer[0] = OptionalLong.of(wholeSeconds(Duration.between(now, window.peekFirst().plus(WINDOW))));
            }
            return window;
        });
        return answer[0];
    }

    private static long wholeSeconds(Duration wait) {
        return wait.toNanosPart() == 0 ? wait.toSeconds() : wait.toSeconds() + 1;
    }
}
