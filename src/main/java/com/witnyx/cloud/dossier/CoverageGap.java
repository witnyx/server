package com.witnyx.cloud.dossier;

import java.time.Instant;
import java.util.Objects;

/**
 * One gap in a source's coverage (ruling 8).
 *
 * @param kind     {@code missed}, {@code unavailable}, {@code partial} or {@code invalid}
 * @param from     the gap's start; for an entry, its time
 * @param to       the gap's end; for an entry, its time
 * @param seq      the system entry behind the gap; null for {@code missed}
 * @param failed   a partial snapshot's {@code failed} count, else 0
 * @param notAsked a partial snapshot's not-asked count, else 0
 */
public record CoverageGap(String kind, Instant from, Instant to, Long seq, long failed, long notAsked) {

    public CoverageGap {
        Objects.requireNonNull(kind, "kind");
        from = Dossier.millis(Objects.requireNonNull(from, "from"));
        to = Dossier.millis(Objects.requireNonNull(to, "to"));
    }
}
