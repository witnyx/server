package com.witnyx.cloud.ledger;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Known-when for one {@code purl@version} (spec section 6.3): for each vulnerability whose ranges include the
 * version, when each source first listed it and when it was first marked exploited, each with its grade.
 * {@link KnownWhenService} gives the rules.
 *
 * @param purl            the package URL asked about, in the core's canonical form, with its version
 * @param vulnerabilities earliest listed first; unmodifiable, and empty when no range includes the version
 */
public record KnownWhen(String purl, List<Vulnerability> vulnerabilities) {

    public KnownWhen {
        Objects.requireNonNull(purl, "purl");
        vulnerabilities = List.copyOf(vulnerabilities);
    }

    /**
     * One vulnerability: the records whose identifiers overlap, and what the other sources said about them.
     *
     * @param ids       every identifier the vulnerability's listed observations name
     *                  ({@link Observation#identifiers()}: record IDs, aliases, and upstream IDs that name one
     *                  flaw), sorted; unmodifiable
     * @param listed    the earliest sighting per source, in the order {@code cisa-kev}, {@code enisa-kev},
     *                  {@code euvd}, {@code osv}, {@code ghsa}, {@code nvd}; a source that never listed it is absent;
     *                  unmodifiable
     * @param exploited the earliest sighting from {@code cisa-kev} or {@code enisa-kev} that marks it exploited, or
     *                  null when neither does. For an advisory that fixes several flaws, it can be the listing of one
     *                  of its CVEs, whose record ID names that CVE
     */
    public record Vulnerability(List<String> ids, List<Sighting> listed, Sighting exploited) {

        public Vulnerability {
            ids = List.copyOf(ids);
            listed = List.copyOf(listed);
        }
    }

    /**
     * One observation, with what the dossier needs to cite it.
     *
     * <p>{@link #precision()} is {@link Precision#DAY} when {@code historyRef} starts with
     * {@code cisa-kev:dateAdded@}, otherwise {@link Precision#INSTANT}. It is derived, never stored, so it cannot
     * disagree with the reference. A {@code DAY} sighting means "on that calendar date, as the catalog states":
     * {@code asOf} is 00:00 UTC of that date only so that it can be stored. Readers must show it as a date and never
     * order it against an instant inside that day.
     *
     * @param source         the ledger source, such as {@code cisa-kev} or {@code osv}
     * @param recordId       the source's record, such as a CVE, GHSA or EUVD ID
     * @param grade          {@code observed} (a snapshot taken at the time says it) or {@code reconstructed} (a
     *                       history says when it was said); always shown beside the date
     * @param asOf           a "known no later than" bound. For {@code observed} it is when this service first
     *                       recorded the source saying it, not when the source first said it. For {@code reconstructed}
     *                       it is the date the history gives
     * @param artefactSha256 the stored document the observation was derived from
     * @param historyRef     where in a history the date was found, such as {@code cisagov/kev-data@<commit>}, or
     *                       null
     * @param systemSeq      the system-chain entry that recorded the document
     */
    public record Sighting(String source, String recordId, String grade, Instant asOf, String artefactSha256,
                           String historyRef, long systemSeq) {

        /** How exactly {@code asOf} is known. */
        public enum Precision {
            /** The source states a calendar date only. */
            DAY,
            /** {@code asOf} is an instant. */
            INSTANT
        }

        /** Prefix of the history reference for a CISA {@code dateAdded}, which has day precision. */
        private static final String DAY_HISTORY_PREFIX = "cisa-kev:dateAdded@";

        /** How exactly {@code asOf} is known, derived from {@code historyRef} so the two can never disagree. */
        public Precision precision() {
            return historyRef != null && historyRef.startsWith(DAY_HISTORY_PREFIX) ? Precision.DAY : Precision.INSTANT;
        }

        public Sighting {
            Objects.requireNonNull(source, "source");
            Objects.requireNonNull(recordId, "recordId");
            Objects.requireNonNull(grade, "grade");
            Objects.requireNonNull(asOf, "asOf");
            Objects.requireNonNull(artefactSha256, "artefactSha256");
        }
    }
}
