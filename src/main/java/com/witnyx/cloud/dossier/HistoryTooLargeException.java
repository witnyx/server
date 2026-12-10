package com.witnyx.cloud.dossier;

import java.util.UUID;

/**
 * A tenant's evidence chain is longer than {@code witnyx.limits.max-history-entries}, so a history read refused it
 * before reading any entry (plan M9d, scan F1). The web app answers {@code 503 history_too_large}, the monthly summary
 * skips the tenant and a dossier export is refused. The message names the tenant by id, never by name.
 */
public class HistoryTooLargeException extends RuntimeException {

    /** The setting that sets the limit, for the operator. */
    public static final String SETTING = "witnyx.limits.max-history-entries";

    private final UUID tenant;
    private final long entries;
    private final long limit;

    /**
     * @param tenant  the tenant
     * @param entries the entries on its chain, from the head's seq
     * @param limit   the most entries one read takes
     */
    public HistoryTooLargeException(UUID tenant, long entries, long limit) {
        super("the history of tenant " + tenant + " has " + entries + " entries, more than " + SETTING + " ("
                + limit + ")");
        this.tenant = tenant;
        this.entries = entries;
        this.limit = limit;
    }

    public UUID tenant() {
        return tenant;
    }

    /** The entries on the tenant's chain. */
    public long entries() {
        return entries;
    }

    /** The limit that was passed. */
    public long limit() {
        return limit;
    }
}
