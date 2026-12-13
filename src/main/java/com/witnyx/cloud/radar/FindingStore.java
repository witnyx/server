package com.witnyx.cloud.radar;

import com.witnyx.cloud.tenant.TenantScope;
import org.springframework.jdbc.core.SqlTypeValue;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * The {@code findings} table (plan C3, ruling 4). Every method runs in {@link TenantScope#call}, so it joins the
 * caller's scope of the same tenant and sees that tenant's rows only. A finding is added whole and never removed;
 * each later event fills its own group of columns with one {@code UPDATE}, and the {@code findings_set_once} trigger
 * refuses changing a column that is set, except that the not-affected mark may move to a later entry. Keeping later
 * events off a closed finding is the caller's job. Instants are cut to milliseconds before they are stored.
 */
@Repository
public class FindingStore {

    private static final String COLUMNS = "id, tenant_id, service_id, environment, package_key, ids, opened_deploy, "
            + "opened_component, opened_seq, opened_at, exploited_as_of, exploited_source, not_affected_deploy, "
            + "not_affected_seq, acknowledged_seq, acknowledged_by, acknowledged_at, closed_as, closed_deploy, "
            + "closed_seq, closed_at";
    private static final String INSERT = "INSERT INTO findings (" + COLUMNS + ") "
            + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
    private static final String SELECT = "SELECT " + COLUMNS + " FROM findings ";
    private static final String OPEN = SELECT + "WHERE tenant_id = ? AND closed_as IS NULL ORDER BY opened_seq, id";
    private static final String OPEN_OF_SERVICE = SELECT + "WHERE tenant_id = ? AND service_id = ? AND environment = ? "
            + "AND closed_as IS NULL ORDER BY opened_seq, id";
    private static final String ONE = SELECT + "WHERE tenant_id = ? AND id = ?";
    private static final String WHERE_ONE = " WHERE tenant_id = ? AND id = ?";

    private final JdbcClient jdbc;
    private final TenantScope scope;

    public FindingStore(JdbcClient jdbc, TenantScope scope) {
        this.jdbc = jdbc;
        this.scope = scope;
    }

    /** Adds the finding, every column as given, in the scope of its tenant. */
    public void insert(Finding finding) {
        Objects.requireNonNull(finding, "finding");
        scope.run(finding.tenantId(), () -> jdbc.sql(INSERT)
                .params(finding.id(), finding.tenantId(), finding.serviceId(), finding.environment(),
                        finding.packageKey(), texts(finding.ids()), finding.openedDeploy(), finding.openedComponent(),
                        finding.openedSeq(), timestamptz(finding.openedAt()), timestamptz(finding.exploitedAsOf()),
                        finding.exploitedSource(), finding.notAffectedDeploy(), finding.notAffectedSeq(),
                        finding.acknowledgedSeq(), finding.acknowledgedBy(), timestamptz(finding.acknowledgedAt()),
                        finding.closedAs(), finding.closedDeploy(), finding.closedSeq(),
                        timestamptz(finding.closedAt()))
                .update());
    }

    /** The tenant's open findings, in the order they opened (their {@code finding_opened} seq). */
    public List<Finding> open(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        return scope.call(tenant, () -> jdbc.sql(OPEN).param(tenant).query(FindingStore::finding).list());
    }

    /** The open findings of one service and environment, in the order they opened. */
    public List<Finding> open(UUID tenant, UUID service, String environment) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(service, "service");
        Objects.requireNonNull(environment, "environment");
        return scope.call(tenant, () -> jdbc.sql(OPEN_OF_SERVICE)
                .params(tenant, service, environment)
                .query(FindingStore::finding)
                .list());
    }

    /** The tenant's finding with that ID, or empty. Another tenant's finding is not found. */
    public Optional<Finding> find(UUID tenant, UUID finding) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(finding, "finding");
        return scope.call(tenant, () -> jdbc.sql(ONE).params(tenant, finding).query(FindingStore::finding).optional());
    }

    /**
     * As {@link #find}, and locks the row ({@code SELECT ... FOR NO KEY UPDATE}) until the transaction ends. Call it
     * inside the caller's own scope: on its own, the scope's transaction ends, and the lock with it, before it
     * returns. Two callers of this method take turns. The lock is {@code NO KEY UPDATE}, not {@code UPDATE}, so that it
     * does not block the {@code FOR KEY SHARE} that the foreign key check of an {@code alert_deliveries} insert takes
     * on the finding: with {@code FOR UPDATE}, an acknowledgement and an alert being recorded could deadlock.
     */
    public Optional<Finding> lock(UUID tenant, UUID finding) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(finding, "finding");
        return scope.call(tenant, () -> jdbc.sql(ONE + " FOR NO KEY UPDATE")
                .params(tenant, finding)
                .query(FindingStore::finding)
                .optional());
    }

    /**
     * Records the first exploited sighting.
     *
     * @param source {@code cisa-kev} or {@code enisa-kev}
     * @throws IllegalArgumentException for a finding the tenant does not have
     */
    public void markExploited(UUID tenant, UUID finding, Instant asOf, String source) {
        Objects.requireNonNull(asOf, "asOf");
        Objects.requireNonNull(source, "source");
        update(tenant, finding, "UPDATE findings SET exploited_as_of = ?, exploited_source = ?",
                timestamptz(asOf), source);
    }

    /**
     * Records that the report of {@code deploy} marks the finding not affected, with the seq of its
     * {@code not_affected_recorded} entry. It may be called again for a later deploy with a higher seq; the database
     * refuses a lower seq.
     *
     * @throws IllegalArgumentException for a finding the tenant does not have
     */
    public void markNotAffected(UUID tenant, UUID finding, UUID deploy, long seq) {
        Objects.requireNonNull(deploy, "deploy");
        update(tenant, finding, "UPDATE findings SET not_affected_deploy = ?, not_affected_seq = ?", deploy, seq);
    }

    /**
     * Records the acknowledgement: the seq of its {@code alert_acknowledged} entry, the actor and the time.
     *
     * @param actor {@code user:<uuid>}
     * @throws IllegalArgumentException for a finding the tenant does not have
     */
    public void markAcknowledged(UUID tenant, UUID finding, long seq, String actor, Instant at) {
        Objects.requireNonNull(actor, "actor");
        Objects.requireNonNull(at, "at");
        update(tenant, finding, "UPDATE findings SET acknowledged_seq = ?, acknowledged_by = ?, acknowledged_at = ?",
                seq, actor, timestamptz(at));
    }

    /**
     * Closes the finding.
     *
     * @param closedAs {@code fixed}, {@code removed} or {@code not_applicable}
     * @param at       the closing deploy's {@code received_at}
     * @throws IllegalArgumentException for a finding the tenant does not have
     */
    public void close(UUID tenant, UUID finding, String closedAs, UUID deploy, long seq, Instant at) {
        Objects.requireNonNull(closedAs, "closedAs");
        Objects.requireNonNull(deploy, "deploy");
        Objects.requireNonNull(at, "at");
        update(tenant, finding, "UPDATE findings SET closed_as = ?, closed_deploy = ?, closed_seq = ?, closed_at = ?",
                closedAs, deploy, seq, timestamptz(at));
    }

    private void update(UUID tenant, UUID finding, String set, Object... values) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(finding, "finding");
        List<Object> params = new ArrayList<>(Arrays.asList(values));
        params.add(tenant);
        params.add(finding);
        int updated = scope.call(tenant, () -> jdbc.sql(set + WHERE_ONE).params(params).update());
        if (updated == 0) {
            throw new IllegalArgumentException("unknown finding");
        }
    }

    private static Finding finding(ResultSet rs, int row) throws SQLException {
        return new Finding(
                rs.getObject("id", UUID.class),
                rs.getObject("tenant_id", UUID.class),
                rs.getObject("service_id", UUID.class),
                rs.getString("environment"),
                rs.getString("package_key"),
                List.of((String[]) rs.getArray("ids").getArray()),
                rs.getObject("opened_deploy", UUID.class),
                rs.getInt("opened_component"),
                rs.getLong("opened_seq"),
                instant(rs, "opened_at"),
                instant(rs, "exploited_as_of"),
                rs.getString("exploited_source"),
                rs.getObject("not_affected_deploy", UUID.class),
                rs.getObject("not_affected_seq", Long.class),
                rs.getObject("acknowledged_seq", Long.class),
                rs.getString("acknowledged_by"),
                instant(rs, "acknowledged_at"),
                rs.getString("closed_as"),
                rs.getObject("closed_deploy", UUID.class),
                rs.getObject("closed_seq", Long.class),
                instant(rs, "closed_at"));
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        OffsetDateTime value = rs.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }

    /** Stored times have millisecond precision, as evidence times do. */
    private static OffsetDateTime timestamptz(Instant instant) {
        return instant == null
                ? null : OffsetDateTime.ofInstant(instant.truncatedTo(ChronoUnit.MILLIS), ZoneOffset.UTC);
    }

    private static SqlTypeValue texts(List<String> values) {
        Object[] elements = values.toArray();
        return (ps, index, sqlType, typeName) ->
                ps.setArray(index, ps.getConnection().createArrayOf("text", elements));
    }
}
