package com.witnyx.cloud.radar;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * One finding (plan C3, rulings 4 and 5): one vulnerability, a group of identifiers that share an alias, on one
 * package in one service and production environment. It is a row of {@code findings}, the projection that the radar,
 * the alerts and the acknowledge page query; the evidence entries are the record. Each later event fills its own
 * group of fields, and a group is either all null or all set.
 *
 * @param packageKey        the package, as {@link com.witnyx.cloud.ledger.PackageKey} names it; it comes from
 *                          a customer's SBOM, so {@link #toString()} leaves it out
 * @param ids               the vulnerability's identifiers when the finding opened, sorted, 1 to 50
 * @param openedDeploy      the deploy whose component it was found in
 * @param openedComponent   that component's position in the deploy's SBOM
 * @param openedSeq         the seq of its {@code finding_opened} entry on the tenant's chain
 * @param openedAt          that entry's recorded time
 * @param exploitedAsOf     the {@code asOf} of the exploited sighting that marked it, or null
 * @param exploitedSource   {@code cisa-kev} or {@code enisa-kev}, or null
 * @param notAffectedDeploy the latest deploy whose report marks it not affected, or null
 * @param notAffectedSeq    the seq of that deploy's {@code not_affected_recorded} entry, or null
 * @param acknowledgedSeq   the seq of its {@code alert_acknowledged} entry, or null
 * @param acknowledgedBy    the actor {@code user:<uuid>} who acknowledged it, or null
 * @param acknowledgedAt    when it was acknowledged, or null
 * @param closedAs          {@code fixed}, {@code removed} or {@code not_applicable}, or null while it is open
 * @param closedDeploy      the deploy that closed it, or null
 * @param closedSeq         the seq of the closing entry, or null
 * @param closedAt          the closing deploy's {@code received_at}, or null
 */
public record Finding(UUID id, UUID tenantId, UUID serviceId, String environment, String packageKey, List<String> ids,
                      UUID openedDeploy, int openedComponent, long openedSeq, Instant openedAt,
                      Instant exploitedAsOf, String exploitedSource, UUID notAffectedDeploy, Long notAffectedSeq,
                      Long acknowledgedSeq, String acknowledgedBy, Instant acknowledgedAt, String closedAs,
                      UUID closedDeploy, Long closedSeq, Instant closedAt) {

    public Finding {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(tenantId, "tenantId");
        Objects.requireNonNull(serviceId, "serviceId");
        Objects.requireNonNull(environment, "environment");
        Objects.requireNonNull(packageKey, "packageKey");
        ids = List.copyOf(ids);
        Objects.requireNonNull(openedDeploy, "openedDeploy");
        Objects.requireNonNull(openedAt, "openedAt");
    }

    /** True until a later deploy closes it as {@code fixed}, {@code removed} or {@code not_applicable}. */
    public boolean open() {
        return closedAs == null;
    }

    /** Every field but the package key, which names a customer's component. */
    @Override
    public String toString() {
        return "Finding[id=" + id + ", tenantId=" + tenantId + ", serviceId=" + serviceId
                + ", environment=" + environment + ", ids=" + ids + ", openedDeploy=" + openedDeploy
                + ", openedComponent=" + openedComponent + ", openedSeq=" + openedSeq + ", openedAt=" + openedAt
                + ", exploitedAsOf=" + exploitedAsOf + ", exploitedSource=" + exploitedSource
                + ", notAffectedDeploy=" + notAffectedDeploy + ", notAffectedSeq=" + notAffectedSeq
                + ", acknowledgedSeq=" + acknowledgedSeq + ", acknowledgedBy=" + acknowledgedBy
                + ", acknowledgedAt=" + acknowledgedAt + ", closedAs=" + closedAs + ", closedDeploy=" + closedDeploy
                + ", closedSeq=" + closedSeq + ", closedAt=" + closedAt + "]";
    }
}
