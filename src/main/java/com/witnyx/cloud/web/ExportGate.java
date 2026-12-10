package com.witnyx.cloud.web;

import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.stereotype.Component;

import java.util.HashSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * How many dossier exports the web app runs at once (plan C5A, ruling 17 and amendment A25): at most one per tenant
 * and {@value #LIMIT} in all, so exports cannot take every database connection or the whole disk bandwidth. A request
 * that finds the gate full is refused at once, never queued. The gate is in memory: the service runs as one instance.
 */
@Component
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class ExportGate {

    /** The most exports at once, over all tenants. */
    static final int LIMIT = 2;

    private final Set<UUID> running = new HashSet<>();

    /**
     * A permit to export for {@code tenant}, or empty when that tenant already has an export running or
     * {@value #LIMIT} are running. The caller closes the permit when the export ends, however it ends.
     */
    public synchronized Optional<Permit> tryEnter(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        if (running.size() >= LIMIT || !running.add(tenant)) {
            return Optional.empty();
        }
        return Optional.of(new Held(tenant));
    }

    private synchronized void leave(UUID tenant) {
        running.remove(tenant);
    }

    /** A running export's place in the gate. Closing it frees the place; closing it again does nothing. */
    public interface Permit extends AutoCloseable {

        @Override
        void close();
    }

    private final class Held implements Permit {

        private final UUID tenant;
        private final AtomicBoolean open = new AtomicBoolean(true);

        Held(UUID tenant) {
            this.tenant = tenant;
        }

        @Override
        public void close() {
            if (open.compareAndSet(true, false)) {
                leave(tenant);
            }
        }
    }
}
