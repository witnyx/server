package com.witnyx.cloud.web;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * {@code witnyx.limits}: what one client address, and the whole server, may use (plan C5B1, rulings 5 to 7 and
 * amendment A6). The counters behind them live in this one application's memory (ruling 17). Invalid values, and
 * missing ones, which bind as 0, stop the application at start-up.
 *
 * @param signInsPerMinute  sign-in starts and callbacks one address may make in a minute, at least 1
 * @param failedKeysPerHour uploads refused for their key that one address may make in an hour, at least 1
 * @param concurrentUploads the size of the parse gate: uploads parsed at the same time across the server, at least 1;
 *                          an upload whose body has arrived waits up to 30 seconds for its turn, then gets {@code 429}.
 *                          The receiving gate ({@code UploadGate}: 4 uploads in all, 2 per tenant, refused at once
 *                          past that) is fixed and not set here
 * @param maxSessions       sessions the server keeps at once, at least 1; at the cap a sign-in's start gets
 *                          {@code 503}
 * @param trackedAddresses  client addresses the per-address counters remember, at least 1; the oldest goes first
 * @param pendingSignIns    sign-ins started and not yet finished at once, at least 1; one more start gets
 *                          {@code 503} (amendment A6)
 * @param servicesPerTenant      services one tenant may have, at least 1; services cannot be deleted, so the
 *                               service past it is refused with {@code 409 limit_reached} (plan M9d, scan F13)
 * @param activeKeysPerService   keys of one service that are not revoked, at least 1; one more is refused with
 *                               {@code 409 limit_reached} until a key is revoked (plan M9d, scan F14)
 * @param newKeysPerDay          keys one tenant may make in any 24 hours, revoked ones counted, at least 1 (plan M9d,
 *                               scan F14); a revoked key stays in the table, so this bounds the table too
 * @param sessionsPerPerson      signed-in sessions one person may hold at once, at least 1; a sign-in past it ends
 *                               the person's oldest session (plan M9d, scan F5)
 * @param maxHistoryEntries      entries of one tenant's evidence chain that one history read takes, at least 1; a
 *                               longer chain is refused before it is read ({@code 503 history_too_large} on the web,
 *                               a skipped tenant in the monthly summary, a refused export), and the web's history
 *                               cache keeps at most this many entries in all (plan M9d, scan F1)
 */
@ConfigurationProperties("witnyx.limits")
public record LimitProperties(int signInsPerMinute, int failedKeysPerHour, int concurrentUploads, int maxSessions,
                              int trackedAddresses, int pendingSignIns, int servicesPerTenant,
                              int activeKeysPerService, int newKeysPerDay, int sessionsPerPerson,
                              int maxHistoryEntries) {

    public LimitProperties {
        if (signInsPerMinute < 1) {
            throw new IllegalArgumentException("witnyx.limits.sign-ins-per-minute must be at least 1");
        }
        if (failedKeysPerHour < 1) {
            throw new IllegalArgumentException("witnyx.limits.failed-keys-per-hour must be at least 1");
        }
        if (concurrentUploads < 1) {
            throw new IllegalArgumentException("witnyx.limits.concurrent-uploads must be at least 1");
        }
        if (maxSessions < 1) {
            throw new IllegalArgumentException("witnyx.limits.max-sessions must be at least 1");
        }
        if (trackedAddresses < 1) {
            throw new IllegalArgumentException("witnyx.limits.tracked-addresses must be at least 1");
        }
        if (pendingSignIns < 1) {
            throw new IllegalArgumentException("witnyx.limits.pending-sign-ins must be at least 1");
        }
        if (servicesPerTenant < 1) {
            throw new IllegalArgumentException("witnyx.limits.services-per-tenant must be at least 1");
        }
        if (activeKeysPerService < 1) {
            throw new IllegalArgumentException("witnyx.limits.active-keys-per-service must be at least 1");
        }
        if (newKeysPerDay < 1) {
            throw new IllegalArgumentException("witnyx.limits.new-keys-per-day must be at least 1");
        }
        if (sessionsPerPerson < 1) {
            throw new IllegalArgumentException("witnyx.limits.sessions-per-person must be at least 1");
        }
        if (maxHistoryEntries < 1) {
            throw new IllegalArgumentException("witnyx.limits.max-history-entries must be at least 1");
        }
    }
}
