package com.witnyx.cloud.dossier;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * One system source's coverage (ruling 8): when its first counting snapshot was recorded, and its gaps in the
 * period. A counting snapshot is a {@code source_snapshot} entry whose {@code validation} is {@code ok} or
 * {@code partial}.
 *
 * @param source           the system source, such as {@code cisa-kev} or {@code osv}
 * @param firstSnapshot    the time of the source's first counting snapshot recorded at or before the period's end,
 *                         or null when it has none
 * @param firstSnapshotSeq that entry's system seq; null exactly when {@code firstSnapshot} is
 * @param snapshots        how many counting snapshots fall in the period
 * @param gaps             the gaps in the period, ordered by start, then kind, then seq; {@code missed} gaps only
 *                         for the archiver's sources {@code cisa-kev} and {@code enisa-kev}
 */
public record SourceCoverage(
        String source,
        Instant firstSnapshot,
        Long firstSnapshotSeq,
        int snapshots,
        List<CoverageGap> gaps) {

    public SourceCoverage {
        Objects.requireNonNull(source, "source");
        firstSnapshot = Dossier.millis(firstSnapshot);
        gaps = List.copyOf(Objects.requireNonNull(gaps, "gaps"));
    }
}
