package com.witnyx.cloud.web;

import com.witnyx.cloud.dossier.ChainRef;
import com.witnyx.cloud.dossier.TenantHistory;
import com.witnyx.cloud.dossier.TenantHistoryReader;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

/**
 * Each tenant's history for the web app's answers (plan C5A, ruling 13 and amendment A11), read from the evidence by
 * the dossier's own reader and kept in memory while the tenant chain's head stays where it was read. The chain is
 * append-only, so a history read at a head is right for as long as the head has not moved.
 * <ul>
 *   <li>Each call reads the head (seq and hash) and gives the kept history when it was read at exactly that head;
 *       otherwise it reads the whole chain again.</li>
 *   <li>The history is kept without people's names ({@link TenantHistoryReader#readWithoutNames}): erasing a person
 *       writes no evidence and does not move the head. Answers look names up for themselves.</li>
 *   <li>A tenant's chain is read by one call at a time. A call that finds a read in progress waits for it, and uses
 *       it when it was read at the head that call saw.</li>
 *   <li>At most {@value #MAX_TENANTS} tenants are kept, and at most {@code witnyx.limits.max-history-entries}
 *       entries in all (each history weighs its entry count, the head's seq); the one used least recently is dropped
 *       first. A history over that limit is refused by the reader and never gets in (plan M9d, scan F1).</li>
 *   <li>A read that fails is not kept: the next call reads again.</li>
 * </ul>
 * The cache is this instance's own memory: the service runs as one instance.
 */
@Component
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class HistoryCache {

    /** The most tenants whose history is kept (ruling 13). */
    static final int MAX_TENANTS = 64;

    private final TenantHistoryReader reader;
    private final TenantDirectory directory;
    private final EvidenceLog evidence;
    private final TenantScope scope;

    /** Each tenant's history, read or being read; least recently used first. Guarded by itself. */
    private final Map<UUID, CompletableFuture<TenantHistory>> histories;

    /** The weight of each kept history: its entries, from the head's seq. Guarded by {@link #histories}. */
    private final Map<UUID, Long> weights = new HashMap<>();

    /** The entries of all the kept histories, the sum of {@link #weights}. Guarded by {@link #histories}. */
    private long keptEntries;

    private final long maxEntries;

    @Autowired
    public HistoryCache(TenantHistoryReader reader, TenantDirectory directory, EvidenceLog evidence,
                        TenantScope scope, LimitProperties limits) {
        this(reader, directory, evidence, scope, MAX_TENANTS, limits.maxHistoryEntries());
    }

    /** As the public constructor, keeping at most {@code maxTenants} and any number of entries; for tests. */
    HistoryCache(TenantHistoryReader reader, TenantDirectory directory, EvidenceLog evidence, TenantScope scope,
                 int maxTenants) {
        this(reader, directory, evidence, scope, maxTenants, Long.MAX_VALUE);
    }

    /** As the public constructor, keeping at most {@code maxTenants} and {@code maxEntries}; tests use small ones. */
    HistoryCache(TenantHistoryReader reader, TenantDirectory directory, EvidenceLog evidence, TenantScope scope,
                 int maxTenants, long maxEntries) {
        this.reader = Objects.requireNonNull(reader, "reader");
        this.directory = Objects.requireNonNull(directory, "directory");
        this.evidence = Objects.requireNonNull(evidence, "evidence");
        this.scope = Objects.requireNonNull(scope, "scope");
        if (maxTenants < 1) {
            throw new IllegalArgumentException("maxTenants must be 1 or more");
        }
        if (maxEntries < 1) {
            throw new IllegalArgumentException("maxEntries must be 1 or more");
        }
        this.maxEntries = maxEntries;
        this.histories = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<UUID, CompletableFuture<TenantHistory>> eldest) {
                if (size() > maxTenants) {
                    forget(eldest.getKey());
                    return true;
                }
                return false;
            }
        };
    }

    /**
     * The tenant's history, at the head of its chain when this call began or later, with every person's name null.
     *
     * @throws IllegalArgumentException for an unknown tenant
     * @throws com.witnyx.cloud.dossier.HistoryTooLargeException when the chain is longer than one read takes
     * @throws IllegalStateException    when the chain does not read as its writers wrote it
     */
    public TenantHistory history(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        ChainRef head = head(tenant);
        while (true) {
            CompletableFuture<TenantHistory> slot;
            boolean mine = false;
            synchronized (histories) {
                slot = histories.get(tenant);
                if (slot == null || (slot.isDone() && !slot.join().chain().equals(head))) {
                    slot = new CompletableFuture<>();
                    forget(tenant);
                    histories.put(tenant, slot);
                    mine = true;
                }
            }
            if (mine) {
                return load(tenant, slot);
            }
            TenantHistory history = await(slot);
            if (history.chain().equals(head)) {
                return history;
            }
            // read at another head: the slot is done now, so the next turn reads the chain again
        }
    }

    /** The head of the tenant's chain: its seq and hash, or seq 0 and no hash for a chain without entries. */
    private ChainRef head(UUID tenant) {
        return scope.call(tenant, () -> {
            TenantInfo info = directory.tenant(tenant)
                    .orElseThrow(() -> new IllegalArgumentException("unknown tenant"));
            long chain = info.evidenceChainId();
            return evidence.head(chain)
                    .map(entry -> new ChainRef(chain, entry.seq(), entry.hash()))
                    .orElse(new ChainRef(chain, 0, null));
        });
    }

    /** Reads the chain into {@code slot}, which this call put in the map; a failure leaves the map without it. */
    private TenantHistory load(UUID tenant, CompletableFuture<TenantHistory> slot) {
        try {
            TenantHistory history = reader.readWithoutNames(tenant);
            keep(tenant, slot, history);
            slot.complete(history);
            return history;
        } catch (RuntimeException | Error e) {
            synchronized (histories) {
                histories.remove(tenant, slot);
            }
            slot.completeExceptionally(e);
            throw e;
        }
    }

    /**
     * Weighs the history just read by its entries, and drops the tenants used least recently until all the kept
     * entries fit {@code witnyx.limits.max-history-entries}. The tenant just read stays: the reader refuses a history
     * over that limit, so it fits alone. A read still going has no weight yet and is not dropped. Nothing is kept for
     * a slot that has left the map since.
     */
    private void keep(UUID tenant, CompletableFuture<TenantHistory> slot, TenantHistory history) {
        synchronized (histories) {
            if (histories.get(tenant) != slot) {
                return;
            }
            forget(tenant);
            long entries = history.chain().headSeq();
            weights.put(tenant, entries);
            keptEntries += entries;
            Iterator<UUID> oldestFirst = histories.keySet().iterator();
            while (keptEntries > maxEntries && oldestFirst.hasNext()) {
                UUID other = oldestFirst.next();
                if (!other.equals(tenant) && weights.containsKey(other)) {
                    oldestFirst.remove();
                    forget(other);
                }
            }
        }
    }

    /** Takes the tenant's weight off the total. Called with {@link #histories} held. */
    private void forget(UUID tenant) {
        Long entries = weights.remove(tenant);
        if (entries != null) {
            keptEntries -= entries;
        }
    }

    /** Waits for another call's read; its failure is this call's failure. */
    private static TenantHistory await(CompletableFuture<TenantHistory> slot) {
        try {
            return slot.join();
        } catch (CompletionException e) {
            if (e.getCause() instanceof RuntimeException cause) {
                throw cause;
            }
            if (e.getCause() instanceof Error cause) {
                throw cause;
            }
            throw e;
        }
    }
}
