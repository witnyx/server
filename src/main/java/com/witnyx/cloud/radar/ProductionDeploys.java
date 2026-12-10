package com.witnyx.cloud.radar;

import com.witnyx.cloud.tenant.TenantScope;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.SqlTypeValue;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.UUID;

/**
 * Reads a tenant's production deploys for the radar (plan C3, rulings 1 and 8). Every method runs in
 * {@link TenantScope#call}, so it joins the caller's scope of the same tenant and sees that tenant's rows only.
 * Only {@code deploy} events count; {@code release} events are never read. "Latest" is the highest evidence seq,
 * not the latest {@code received_at}, which can step back with the host clock (plan C2, ruling 19).
 */
@Repository
public class ProductionDeploys {

    private static final int MAX_LIMIT = 1000;

    /** The latest deploy per service and environment, by the shape of the {@code deploys_latest} index. */
    private static final String LATEST = """
            SELECT id, service_id, service_name, environment, evidence_seq, received_at, report_sha256
            FROM (
                SELECT DISTINCT ON (d.service_id, d.environment)
                       d.id, d.service_id, s.name AS service_name, d.environment, d.evidence_seq, d.received_at,
                       d.report_sha256
                FROM deploys d
                JOIN services s ON s.id = d.service_id AND s.tenant_id = d.tenant_id
                WHERE d.event = 'deploy' AND d.environment = ANY (?)
                ORDER BY d.service_id, d.environment, d.evidence_seq DESC) latest
            ORDER BY service_name COLLATE "C", environment COLLATE "C"
            """;

    private static final String AFTER = """
            SELECT d.id, d.service_id, s.name AS service_name, d.environment, d.evidence_seq, d.received_at,
                   d.report_sha256
            FROM deploys d
            JOIN services s ON s.id = d.service_id AND s.tenant_id = d.tenant_id
            WHERE d.event = 'deploy' AND d.environment = ANY (?) AND d.evidence_seq > ?
            ORDER BY d.evidence_seq
            LIMIT ?
            """;

    private static final String COMPONENTS = """
            SELECT position, purl
            FROM deploy_components
            WHERE deploy_id = ? AND purl IS NOT NULL
            ORDER BY position
            """;

    private static final String COMPONENT_PURLS = """
            SELECT deploy_id, position, purl
            FROM deploy_components
            WHERE purl IS NOT NULL
              AND (deploy_id, position) IN (SELECT * FROM unnest(?::uuid[], ?::integer[]))
            """;

    /** The most pairs one {@link #purls} query takes. */
    private static final int PURLS_PER_QUERY = 1000;

    private static final String EVIDENCE_SEQ = "SELECT evidence_seq FROM deploys WHERE id = ?";

    private final JdbcClient jdbc;
    private final TenantScope scope;
    private final int pairsPerQuery;

    @Autowired
    public ProductionDeploys(JdbcClient jdbc, TenantScope scope) {
        this(jdbc, scope, PURLS_PER_QUERY);
    }

    /** For tests: a smaller group than 1,000, so that a few rows pass more than one group. */
    ProductionDeploys(JdbcClient jdbc, TenantScope scope, int pairsPerQuery) {
        this.jdbc = jdbc;
        this.scope = scope;
        this.pairsPerQuery = pairsPerQuery;
    }

    /**
     * For each service and each of {@code environments}, the {@code deploy} event with the highest evidence seq,
     * ordered by service name (byte order), then environment.
     */
    public List<ProductionDeploy> latest(UUID tenant, List<String> environments) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(environments, "environments");
        return scope.call(tenant, () -> jdbc.sql(LATEST)
                .param(texts(environments))
                .query(ProductionDeploys::deploy)
                .list());
    }

    /**
     * The {@code deploy} events in {@code environments} with an evidence seq above {@code evidenceSeq}, in evidence
     * order, at most {@code limit} of them.
     *
     * @param limit 1 to 1000
     * @throws IllegalArgumentException when {@code limit} is out of range
     */
    public List<ProductionDeploy> after(UUID tenant, long evidenceSeq, List<String> environments, int limit) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(environments, "environments");
        if (limit < 1 || limit > MAX_LIMIT) {
            throw new IllegalArgumentException("limit must be 1 to 1000");
        }
        return scope.call(tenant, () -> jdbc.sql(AFTER)
                .param(texts(environments))
                .param(evidenceSeq)
                .param(limit)
                .query(ProductionDeploys::deploy)
                .list());
    }

    /** The deploy's components that have a versioned package URL, in position order. */
    public List<DeployComponent> components(UUID tenant, UUID deploy) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(deploy, "deploy");
        return scope.call(tenant, () -> jdbc.sql(COMPONENTS)
                .param(deploy)
                .query((rs, row) -> new DeployComponent(rs.getInt("position"), rs.getString("purl")))
                .list());
    }

    /**
     * The package URLs of exactly these components, by deploy and position, and nothing of the deploys' other
     * components (plan M9d, scan F1). A component without a versioned package URL, or of a deploy the tenant does
     * not have, is absent from the answer. It asks the database in groups of 1,000 pairs.
     */
    public Map<ComponentKey, String> purls(UUID tenant, Collection<ComponentKey> components) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(components, "components");
        Map<ComponentKey, String> found = new HashMap<>();
        List<ComponentKey> pairs = List.copyOf(new LinkedHashSet<>(components));
        for (int from = 0; from < pairs.size(); from += pairsPerQuery) {
            List<ComponentKey> group = pairs.subList(from, Math.min(pairs.size(), from + pairsPerQuery));
            Object[] deploys = group.stream().map(ComponentKey::deploy).toArray();
            Object[] positions = group.stream().map(ComponentKey::position).toArray();
            scope.run(tenant, () -> jdbc.sql(COMPONENT_PURLS)
                    .param(uuids(deploys))
                    .param(integers(positions))
                    .query((rs, row) -> {
                        found.put(new ComponentKey(rs.getObject("deploy_id", UUID.class), rs.getInt("position")),
                                rs.getString("purl"));
                        return row;
                    })
                    .list());
        }
        return found;
    }

    /**
     * The evidence seq of one of the tenant's deploys, whatever its event and environment, or empty when the tenant
     * has no such deploy. Remediation compares a finding's opening deploy with a later deploy by it (ruling 8).
     */
    public OptionalLong evidenceSeq(UUID tenant, UUID deploy) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(deploy, "deploy");
        return scope.call(tenant, () -> jdbc.sql(EVIDENCE_SEQ)
                .param(deploy)
                .query(Long.class)
                .optional()
                .map(OptionalLong::of)
                .orElse(OptionalLong.empty()));
    }

    private static ProductionDeploy deploy(ResultSet rs, int row) throws SQLException {
        return new ProductionDeploy(rs.getObject("id", UUID.class), rs.getObject("service_id", UUID.class),
                rs.getString("service_name"), rs.getString("environment"), rs.getLong("evidence_seq"),
                rs.getObject("received_at", OffsetDateTime.class).toInstant(), rs.getString("report_sha256"));
    }

    private static SqlTypeValue uuids(Object[] values) {
        return (ps, index, sqlType, typeName) -> ps.setArray(index, ps.getConnection().createArrayOf("uuid", values));
    }

    private static SqlTypeValue integers(Object[] values) {
        return (ps, index, sqlType, typeName) ->
                ps.setArray(index, ps.getConnection().createArrayOf("integer", values));
    }

    private static SqlTypeValue texts(List<String> values) {
        Object[] elements = values.toArray();
        return (ps, index, sqlType, typeName) ->
                ps.setArray(index, ps.getConnection().createArrayOf("text", elements));
    }
}
