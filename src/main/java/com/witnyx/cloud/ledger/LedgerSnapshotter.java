package com.witnyx.cloud.ledger;

/**
 * One daily ledger fetch: a run that stores what it fetches and records it on the system chain (ruling 16). Each
 * implementation is a Spring bean; {@link LedgerJobs} runs them by {@link #order()}, then one build (ruling 33).
 */
public interface LedgerSnapshotter {

    /** A short fixed name for log lines, such as {@code osv}. */
    String name();

    /** Lower runs first: OSV 10, EUVD 20, NVD 30, GitHub advisory history 40, KEV history 50. */
    int order();

    /**
     * Fetches and records one run. A {@code RuntimeException} is logged by class name and the next snapshotter
     * still runs; a {@code CancellationException} (an interrupt) ends the whole snapshot run.
     */
    void snapshot();
}
