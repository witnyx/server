package com.witnyx.cloud.ingest;

import com.witnyx.cloud.web.LimitProperties;
import jakarta.servlet.http.Part;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.random.RandomGenerator;

/**
 * How many uploads the server receives and parses at once (plan C5B1, ruling 7, amendment A10 and review ruling R6).
 * Two gates, one inside the other:
 * <ul>
 *   <li><b>The receiving gate.</b> At most {@value #RECEIVING} uploads in all, and {@value #PER_TENANT} of one tenant,
 *       hold a place from before their body is first read until their parts' temporary files are deleted. Its size
 *       is set by memory, not only by the temporary disk: {@code /tmp} is a tmpfs, and its pages count against the
 *       container's memory limit beside the heap. Four bodies of up to the proxy's 61 MiB, about 244 MiB, fit beside
 *       the heap of 60% of the 2 GiB limit; eight, about 488 MiB, would reach the limit, and the kernel would stop the
 *       service as an out-of-memory exit does. An upload that finds the gate full is refused at once, never
 *       queued.</li>
 *   <li><b>The parse gate.</b> At most {@code witnyx.limits.concurrent-uploads} uploads hold a place while their
 *       parts are read into memory and parsed, until their answer is written; the setting is sized to the heap
 *       (ruling W16). An upload whose body has arrived waits for a place for up to 30 seconds, in the order the
 *       uploads asked (the gate is fair), and is refused if none comes.</li>
 * </ul>
 * A refusal at either gate is {@code 429 rate_limited} with a {@code Retry-After} of {@value #MIN_RETRY_SECONDS} to
 * {@value #MAX_RETRY_SECONDS} seconds, drawn at random so that the refused clients do not all come back at the same
 * moment. The CLI waits and tries again (plan U, ruling 7).
 *
 * <p><b>What is fair at the default of one parse place.</b> A body that arrives slowly holds only a receiving place,
 * so other tenants' uploads are received beside it and parsed in turn: it no longer keeps them out. Uploads are parsed
 * one at a time, in the order their bodies arrived. One tenant has at most two uploads in the receiving gate, so at
 * most two of the uploads ahead of another tenant's are its; two tenants that each keep two slow bodies arriving can
 * still fill the receiving gate. An upload whose parse is slow holds the only parse place for as long as it takes:
 * the others wait up to 30 seconds each, are refused and try again. The value caps of ruling W15 bound what one parse
 * may cost.
 *
 * <p>A place's {@link Permit} deletes the parts' temporary files before it frees its places, so the temporary disk
 * never holds the files of more uploads than the receiving gate admits. The gate is in memory: the service runs as one
 * instance (ruling 17).
 */
@Component
public class UploadGate {

    /**
     * The most uploads received at once, over all tenants: their spooled bodies, up to the proxy's 61 MiB each, count
     * against the container's memory limit beside the heap.
     */
    static final int RECEIVING = 4;

    /** The most uploads of one tenant received at once. */
    static final int PER_TENANT = 2;

    /** The longest an upload whose body has arrived waits for a place in the parse gate. */
    static final Duration PARSE_WAIT = Duration.ofSeconds(30);

    /** The shortest {@code Retry-After} of a refusal, in seconds. */
    static final int MIN_RETRY_SECONDS = 5;

    /** The longest {@code Retry-After} of a refusal, in seconds. */
    static final int MAX_RETRY_SECONDS = 15;

    private static final Logger log = LoggerFactory.getLogger(UploadGate.class);

    private final int concurrentUploads;
    private final Duration parseWait;
    private final Semaphore parsePlaces;
    private final RandomGenerator random;

    /** Per tenant, its uploads in the receiving gate. Guarded by {@code this}. */
    private final Map<UUID, Integer> receivingByTenant = new HashMap<>();

    /** Uploads in the receiving gate, over all tenants. Guarded by {@code this}. */
    private int receiving;

    @Autowired
    public UploadGate(LimitProperties limits) {
        this(limits.concurrentUploads(), PARSE_WAIT, new SecureRandom());
    }

    /**
     * As the public constructor, with the parse gate's wait and the random source given; tests use it for a short
     * wait and to pin {@code Retry-After}.
     */
    UploadGate(int concurrentUploads, Duration parseWait, RandomGenerator random) {
        if (concurrentUploads < 1) {
            throw new IllegalArgumentException("concurrentUploads must be at least 1");
        }
        this.concurrentUploads = concurrentUploads;
        this.parseWait = Objects.requireNonNull(parseWait, "parseWait");
        this.parsePlaces = new Semaphore(concurrentUploads, true);
        this.random = Objects.requireNonNull(random, "random");
    }

    /**
     * A place in the receiving gate for an upload of {@code tenant}, or empty when that tenant already has
     * {@value #PER_TENANT} uploads in it or {@value #RECEIVING} uploads are in it. Never waits. The caller closes the
     * permit once the upload's request is over, however it ended.
     */
    public synchronized Optional<Permit> tryReceive(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        int tenantReceiving = receivingByTenant.getOrDefault(tenant, 0);
        if (receiving >= RECEIVING || tenantReceiving >= PER_TENANT) {
            return Optional.empty();
        }
        receivingByTenant.put(tenant, tenantReceiving + 1);
        receiving++;
        return Optional.of(new Held(tenant));
    }

    /**
     * The {@code Retry-After} of a refusal: whole seconds from {@value #MIN_RETRY_SECONDS} to
     * {@value #MAX_RETRY_SECONDS}, drawn from the random source.
     */
    public synchronized Duration retryAfter() {
        return Duration.ofSeconds(random.nextLong(MIN_RETRY_SECONDS, MAX_RETRY_SECONDS + 1L));
    }

    /** The parse gate's places: {@code witnyx.limits.concurrent-uploads}. */
    int parsePlaces() {
        return concurrentUploads;
    }

    /** How long an upload waits for a place in the parse gate. */
    Duration parseWait() {
        return parseWait;
    }

    /** Uploads in the receiving gate now, over all tenants. */
    synchronized int receiving() {
        return receiving;
    }

    /** Uploads holding a place in the parse gate now. */
    int parsing() {
        return concurrentUploads - parsePlaces.availablePermits();
    }

    /** Uploads waiting for a place in the parse gate now; an estimate while they come and go. */
    int waitingToParse() {
        return parsePlaces.getQueueLength();
    }

    private synchronized void leave(UUID tenant) {
        receivingByTenant.computeIfPresent(tenant, (id, count) -> count == 1 ? null : count - 1);
        receiving--;
    }

    /**
     * An upload's place in the gates: its receiving place from the start, then its parse place. It belongs to the
     * thread of the upload's request.
     */
    public interface Permit extends AutoCloseable {

        /**
         * Waits for a place in the parse gate, up to the gate's wait. True when the upload has one, at once if it
         * already had; false when none came in time, or the wait was interrupted (the interrupt is kept).
         */
        boolean awaitParse();

        /**
         * The parts whose temporary files this place covers: closing deletes them ({@link Part#delete()}) before it
         * frees the places. Replaces any parts given before.
         */
        void deleteOnClose(Collection<Part> parts);

        /**
         * Deletes the parts' temporary files, then frees the parse place, if the upload has one, and the receiving
         * place. Closing again does nothing.
         */
        @Override
        void close();
    }

    private final class Held implements Permit {

        private final UUID tenant;
        private final AtomicBoolean open = new AtomicBoolean(true);
        private boolean parsing;
        private List<Part> parts = List.of();

        Held(UUID tenant) {
            this.tenant = tenant;
        }

        @Override
        public boolean awaitParse() {
            if (parsing) {
                return true;
            }
            if (!open.get()) {
                throw new IllegalStateException("the permit is closed");
            }
            try {
                parsing = parsePlaces.tryAcquire(parseWait.toNanos(), TimeUnit.NANOSECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
            return parsing;
        }

        @Override
        public void deleteOnClose(Collection<Part> parts) {
            this.parts = List.copyOf(parts);
        }

        @Override
        public void close() {
            if (!open.compareAndSet(true, false)) {
                return;
            }
            try {
                for (Part part : parts) {
                    delete(part);
                }
            } finally {
                if (parsing) {
                    parsing = false;
                    parsePlaces.release();
                }
                leave(tenant);
            }
        }

        /** Deletes one part's temporary file; a failure is logged by its class only, and Tomcat tries again later. */
        private static void delete(Part part) {
            try {
                part.delete();
            } catch (IOException | RuntimeException e) {
                log.warn("ingest: a part's temporary file could not be deleted ({}); Tomcat deletes it when the "
                        + "request is recycled", e.getClass().getName());
            }
        }
    }
}
