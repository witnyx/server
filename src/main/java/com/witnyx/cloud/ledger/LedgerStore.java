package com.witnyx.cloud.ledger;

import com.witnyx.cloud.json.CanonicalJson;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

/**
 * The ledger tables (V7, rulings 16 and 25; V13 adds {@code upstream}, V14 {@code ecosystem}): {@code ledger_inputs},
 * one row per recorded entry or stored document the builder has read, and {@code ledger_observations}, insert-only
 * and deduplicated so that the first row of each content keeps the earliest {@code as_of}. {@code affected} is
 * written as {@code jsonb} from its canonical text and read back into {@link CanonicalJson}'s model; the content hash
 * is recomputed from that model, not from the text PostgreSQL returns, so it equals the stored
 * {@code content_sha256}.
 */
@Repository
public class LedgerStore {

    /** Rows per INSERT: 15 parameters each, well under PostgreSQL's 65,535 per statement. */
    private static final int INSERT_CHUNK = 500;

    private static final String INSERT = """
            INSERT INTO ledger_observations (source, grade, record_id, aliases, package_key, affected, exploited,
                as_of, artefact_sha256, history_ref, system_seq, content_sha256, input_id, upstream, ecosystem)
            VALUES\s""";
    private static final String VALUES = "(?, ?, ?, ?::text[], ?, ?::jsonb, ?, ?, ?, ?, ?, ?, ?, ?::text[], ?)";
    /** The dedupe index of V7, named by its columns and expression. */
    private static final String ON_CONFLICT =
            " ON CONFLICT (source, grade, record_id, (coalesce(package_key, '')), content_sha256) DO NOTHING";

    private static final String SELECT = """
            SELECT id, source, grade, record_id, aliases, package_key, affected::text AS affected, exploited, as_of,
                   artefact_sha256, history_ref, system_seq, upstream, ecosystem
            FROM ledger_observations""";

    private static final RowMapper<StoredObservation> ROW = LedgerStore::row;

    private final JdbcClient jdbc;
    private final Clock clock;

    public LedgerStore(JdbcClient jdbc, Clock clock) {
        this.jdbc = Objects.requireNonNull(jdbc, "jdbc");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** The highest system-chain seq the builder has processed (its {@code entry} rows), or 0. */
    public long lastProcessedSeq() {
        return jdbc.sql("SELECT coalesce(max(system_seq), 0) FROM ledger_inputs WHERE kind = 'entry'")
                .query(Long.class)
                .single();
    }

    /**
     * Writes one input row and returns its ID. {@code processedAt} is the clock, cut to milliseconds.
     *
     * @param kind         {@code entry} or {@code document}
     * @param rejection    null for {@code ok}, otherwise the reason it was not used
     * @param observations the observations the input gave, before deduplication
     */
    public long recordInput(String inputKey, String kind, String source, long systemSeq, Rejection rejection,
                            int observations) {
        return jdbc.sql("""
                        INSERT INTO ledger_inputs
                            (input_key, kind, source, system_seq, status, reason, observations, processed_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id""")
                .params(inputKey, kind, source, systemSeq, rejection == null ? "ok" : "rejected",
                        rejection == null ? null : rejection.reason(), observations,
                        OffsetDateTime.ofInstant(clock.instant().truncatedTo(ChronoUnit.MILLIS), ZoneOffset.UTC))
                .query(Long.class)
                .single();
    }

    /**
     * Appends {@code observations}, in order, for the input {@code inputId}. One that has the same source, grade,
     * record ID, package key and content as a row already there (or earlier in the list) is skipped.
     *
     * @return the rows added
     */
    public int insert(long inputId, long systemSeq, List<Observation> observations) {
        int added = 0;
        for (int from = 0; from < observations.size(); from += INSERT_CHUNK) {
            List<Observation> chunk = observations.subList(from, Math.min(observations.size(), from + INSERT_CHUNK));
            StringBuilder sql = new StringBuilder(INSERT);
            List<Object> params = new ArrayList<>(chunk.size() * 15);
            for (Observation observation : chunk) {
                sql.append(params.isEmpty() ? "" : ", ").append(VALUES);
                params.add(observation.source());
                params.add(observation.grade());
                params.add(observation.recordId());
                params.add(observation.aliases().toArray(String[]::new));
                params.add(observation.packageKey());
                params.add(observation.affected() == null ? null : CanonicalJson.canonicalize(observation.affected()));
                params.add(observation.exploited());
                params.add(OffsetDateTime.ofInstant(observation.asOf(), ZoneOffset.UTC));
                params.add(observation.artefactSha256());
                params.add(observation.historyRef());
                params.add(systemSeq);
                params.add(observation.contentSha256());
                params.add(inputId);
                params.add(observation.upstream().toArray(String[]::new));
                params.add(observation.ecosystem());
            }
            added += jdbc.sql(sql.append(ON_CONFLICT).toString()).params(params).update();
        }
        return added;
    }

    /** The observations about {@code packageKey}, ordered by {@code as_of}, then ID. */
    public List<StoredObservation> byPackage(String packageKey) {
        Objects.requireNonNull(packageKey, "packageKey");
        return jdbc.sql(SELECT + " WHERE package_key = ? ORDER BY as_of, id").param(packageKey).query(ROW).list();
    }

    /**
     * The observations whose record ID or any alias equals one of {@code ids} (case-sensitive), ordered by
     * {@code as_of}, then ID. The record ID is always among the aliases, so the GIN index on aliases answers it.
     * Upstream IDs are not matched: only {@code osv} and {@code ghsa} rows have them, and known-when finds those by
     * package.
     */
    public List<StoredObservation> byIdentifiers(Collection<String> ids) {
        if (ids.isEmpty()) {
            return List.of();
        }
        return jdbc.sql(SELECT + " WHERE aliases && ?::text[] ORDER BY as_of, id")
                .param(ids.toArray(String[]::new))
                .query(ROW)
                .list();
    }

    /**
     * Every identifier ({@link Observation#identifiers(String, Collection, List)}: record IDs, aliases, and upstream
     * IDs that name one flaw) of the observations of {@code source} with one of {@code recordIds}, sorted.
     */
    public Set<String> identifiersOf(Collection<String> recordIds, String source) {
        Objects.requireNonNull(source, "source");
        if (recordIds.isEmpty()) {
            return Set.of();
        }
        Set<String> identifiers = new TreeSet<>();
        jdbc.sql("""
                        SELECT DISTINCT record_id, aliases, upstream FROM ledger_observations
                        WHERE source = ? AND record_id = ANY (?::text[])""")
                .params(source, recordIds.toArray(String[]::new))
                .query((rs, rowNum) -> Observation.identifiers(rs.getString("record_id"), strings(rs, "aliases"),
                        strings(rs, "upstream")))
                .list()
                .forEach(identifiers::addAll);
        return Collections.unmodifiableSet(identifiers);
    }

    @SuppressWarnings("unchecked")
    private static StoredObservation row(ResultSet rs, int rowNum) throws SQLException {
        String affected = rs.getString("affected");
        Observation observation = new Observation(
                rs.getString("source"),
                rs.getString("grade"),
                rs.getString("record_id"),
                strings(rs, "aliases"),
                rs.getString("package_key"),
                affected == null ? null : (Map<String, Object>) CanonicalJson.parse(affected),
                rs.getBoolean("exploited"),
                rs.getObject("as_of", OffsetDateTime.class).toInstant(),
                rs.getString("artefact_sha256"),
                rs.getString("history_ref"),
                strings(rs, "upstream"),
                rs.getString("ecosystem"));
        return new StoredObservation(rs.getLong("id"), observation, rs.getLong("system_seq"));
    }

    private static List<String> strings(ResultSet rs, String column) throws SQLException {
        return List.of((String[]) rs.getArray(column).getArray());
    }
}
