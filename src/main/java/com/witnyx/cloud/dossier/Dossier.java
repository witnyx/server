package com.witnyx.cloud.dossier;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * One tenant's dossier (spec sections 3 item 4 and 10): what the evidence says about one scope, and the entries and
 * anchors that prove it. {@link DossierJson} writes it as {@code dossier.json}, whose keys are the component names
 * of this record and of the records under it, so renaming a component changes format version 1.
 *
 * <p>Every record of the model copies its lists, refuses null in each component its documentation does not call
 * nullable, and cuts its instants to milliseconds, as evidence stores them.
 *
 * @param generatedAt    when the dossier was made, from the clock
 * @param tenant         the tenant and its chain
 * @param scope          a service and a period, or one vulnerability (ruling 1)
 * @param serviceName    the service's current name for a service scope; null for a vulnerability
 * @param chain          the head of the tenant chain the dossier describes, before its {@code export} entry
 * @param deploys        the deploys in the scope and the deploys its findings cite
 * @param currentAtStart the ids of the deploys in production at the start (ruling 1), each also in {@code deploys}
 * @param quietPeriods   the periods of 24 hours or more with no recorded deploy (ruling 10)
 * @param uploadGaps     the upload gaps the customer's CI reported in the period
 * @param findings       the findings in the scope, in opened order
 * @param coverage       each system source's coverage (ruling 8)
 * @param anchoring      the anchors of every cited entry (ruling 5), in chain then seq order
 * @param anchors        each anchor that {@code anchoring} names, once, in id order
 * @param systemSeqs     the seqs of the system-chain entries the dossier holds (the cited entries and the entries
 *                       that link them to anchors), sorted (ruling 6)
 */
public record Dossier(
        Instant generatedAt,
        TenantRef tenant,
        DossierScope scope,
        String serviceName,
        ChainRef chain,
        List<DeployRecord> deploys,
        List<UUID> currentAtStart,
        List<QuietPeriod> quietPeriods,
        List<UploadGapRecord> uploadGaps,
        List<FindingRecord> findings,
        List<SourceCoverage> coverage,
        List<EntryAnchoring> anchoring,
        List<AnchorRecord> anchors,
        List<Long> systemSeqs) {

    /** The format version, written as {@code dossier} in {@code dossier.json}. */
    public static final int FORMAT = 1;

    /** The statement every dossier carries (spec section 4, ruling 2), verbatim. */
    public static final String STATEMENT = "This record shows events as received and observed by the service. "
            + "It is not legal advice, and it does not show that a product was free of defects.";

    /** What the record does not show, in this order. */
    public static final List<String> LIMITATIONS = List.of(
            "Times are the service's own recorded times (recordedAt). A time reported by the customer's CI is "
                    + "labelled reported by customer.",
            "A period with no recorded deploy means no upload reached the service in that period; the record does "
                    + "not show what ran then.",
            "Known-when shows the ledger as it is when the dossier is made: the earliest sighting per source. An "
                    + "empty answer, or a source missing from one, proves nothing before that source's coverage "
                    + "begins.",
            "The ledger does not record withdrawals: a sighting may refer to a record its source later withdrew.",
            "Source documents, batch manifests and query bodies are not included. Their hashes are anchored, and "
                    + "they are available on request.",
            "An entry with no anchor was not yet timestamped when the dossier was made; a later export includes its "
                    + "anchor.");

    public Dossier {
        generatedAt = millis(Objects.requireNonNull(generatedAt, "generatedAt"));
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(scope, "scope");
        Objects.requireNonNull(chain, "chain");
        deploys = List.copyOf(Objects.requireNonNull(deploys, "deploys"));
        currentAtStart = List.copyOf(Objects.requireNonNull(currentAtStart, "currentAtStart"));
        quietPeriods = List.copyOf(Objects.requireNonNull(quietPeriods, "quietPeriods"));
        uploadGaps = List.copyOf(Objects.requireNonNull(uploadGaps, "uploadGaps"));
        findings = List.copyOf(Objects.requireNonNull(findings, "findings"));
        coverage = List.copyOf(Objects.requireNonNull(coverage, "coverage"));
        anchoring = List.copyOf(Objects.requireNonNull(anchoring, "anchoring"));
        anchors = List.copyOf(Objects.requireNonNull(anchors, "anchors"));
        systemSeqs = List.copyOf(Objects.requireNonNull(systemSeqs, "systemSeqs"));
    }

    /** {@code instant} cut to milliseconds, or null for null; every record of the model cuts its instants here. */
    static Instant millis(Instant instant) {
        return instant == null ? null : instant.truncatedTo(ChronoUnit.MILLIS);
    }
}
