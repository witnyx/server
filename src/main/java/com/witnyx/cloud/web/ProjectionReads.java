package com.witnyx.cloud.web;

import com.witnyx.cloud.tenant.TenantScope;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * The two things the web app's answers read from projection tables rather than from the evidence (plan C5A,
 * amendment A12), each inside the tenant's scope:
 * <ul>
 *   <li>an upload's details for the timeline, from {@code deploys} joined to {@code api_keys}: the history reader
 *       does not keep the SBOM's format or the key's prefix;</li>
 *   <li>which findings the radar has marked exploited, from {@code findings}: a finding that becomes exploited after
 *       it opened gets no evidence entry of its own.</li>
 * </ul>
 */
@Repository
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class ProjectionReads {

    private final JdbcClient jdbc;
    private final TenantScope scope;

    public ProjectionReads(JdbcClient jdbc, TenantScope scope) {
        this.jdbc = jdbc;
        this.scope = scope;
    }

    /**
     * The uploads of {@code service} whose {@code deploy} entries have a seq from {@code fromSeq} to {@code toSeq},
     * both included, by deploy id.
     */
    public Map<UUID, Upload> uploads(UUID tenant, UUID service, long fromSeq, long toSeq) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(service, "service");
        List<Map.Entry<UUID, Upload>> rows = scope.call(tenant, () -> jdbc.sql("""
                        SELECT d.id, d.commit_sha, d.reported_at, d.sbom_format, d.component_count,
                               d.report_sha256 IS NOT NULL AS report, k.prefix
                        FROM deploys d JOIN api_keys k ON k.id = d.api_key_id
                        WHERE d.tenant_id = ? AND d.service_id = ? AND d.evidence_seq BETWEEN ? AND ?""")
                .params(tenant, service, fromSeq, toSeq)
                .query((rs, n) -> {
                    OffsetDateTime reportedAt = rs.getObject("reported_at", OffsetDateTime.class);
                    return Map.entry(rs.getObject("id", UUID.class), new Upload(rs.getString("commit_sha"),
                            reportedAt == null ? null : reportedAt.toInstant(), rs.getString("sbom_format"),
                            rs.getInt("component_count"), rs.getBoolean("report"), rs.getString("prefix")));
                })
                .list());
        Map<UUID, Upload> uploads = new HashMap<>();
        rows.forEach(row -> uploads.put(row.getKey(), row.getValue()));
        return uploads;
    }

    /** The ids of the tenant's findings that the radar has marked exploited ({@code exploited_as_of} is set). */
    public Set<UUID> exploited(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        return new HashSet<>(scope.call(tenant, () -> jdbc.sql(
                        "SELECT id FROM findings WHERE tenant_id = ? AND exploited_as_of IS NOT NULL")
                .param(tenant)
                .query(UUID.class)
                .list()));
    }

    /**
     * What the {@code deploys} row of one upload holds beyond its evidence entry.
     *
     * @param commit       the commit, or null
     * @param reportedAt   the CI's time, reported by customer, or null
     * @param sbomFormat   {@code cyclonedx} or {@code spdx}
     * @param components   the SBOM's component count
     * @param report       true when the upload carried a report
     * @param apiKeyPrefix the prefix of the key that uploaded it
     */
    public record Upload(@Nullable String commit, @Nullable Instant reportedAt, String sbomFormat, int components,
                         boolean report, String apiKeyPrefix) {
    }
}
