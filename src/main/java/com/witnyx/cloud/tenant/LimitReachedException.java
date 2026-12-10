package com.witnyx.cloud.tenant;

import java.util.Objects;
import java.util.UUID;

/**
 * A cap of {@code witnyx.limits} was reached (plan M9d, scan F13 and F14): the services a tenant may have, the
 * active keys a service may have, or the new keys a tenant may make in 24 hours. It is not an
 * {@link IllegalArgumentException}: the request was well formed, and its callers answer it differently (the web app
 * with {@code 409 limit_reached}, the admin commands with a line naming the setting). The message is fixed text that
 * names the limit and its number and never quotes input.
 */
public class LimitReachedException extends RuntimeException {

    private final String setting;
    private final UUID tenant;
    private final long count;
    private final long limit;

    /**
     * @param message the refusal, naming the limit and its number
     * @param setting the {@code witnyx.limits} setting that sets the limit, for the operator
     * @param tenant  the tenant that reached it, for the log: an id, never a name
     * @param count   what the tenant has now
     * @param limit   the limit
     */
    public LimitReachedException(String message, String setting, UUID tenant, long count, long limit) {
        super(Objects.requireNonNull(message, "message"));
        this.setting = Objects.requireNonNull(setting, "setting");
        this.tenant = Objects.requireNonNull(tenant, "tenant");
        this.count = count;
        this.limit = limit;
    }

    /** The tenant that reached the limit. */
    public UUID tenant() {
        return tenant;
    }

    /** What the tenant has now: the services, the active keys of a service or the keys made in 24 hours. */
    public long count() {
        return count;
    }

    /** The limit that was reached. */
    public long limit() {
        return limit;
    }

    /** The full name of the setting that sets the limit, such as {@code witnyx.limits.services-per-tenant}. */
    public String setting() {
        return setting;
    }
}
