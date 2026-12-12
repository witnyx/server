package com.witnyx.cloud.ledger.osv;

import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.feeds.Identifiers;
import com.witnyx.cloud.ledger.BatchRecorder;
import com.witnyx.cloud.ledger.LedgerJson;
import com.witnyx.cloud.ledger.LedgerRejectedException;
import com.witnyx.cloud.ledger.LedgerStore;
import com.witnyx.cloud.ledger.Observation;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;

/**
 * What the other ledger sources look up, from the latest OSV run (ruling 20): the vulnerabilities OSV listed for
 * production versions, their CVE IDs for EUVD and NVD, and their GitHub advisories for the advisory history.
 * <p>
 * The latest run is the one with the highest system seq among the {@code osv} query items in
 * {@code ledger_fetches}, so a run whose queries all failed leaves the previous run's answers in force. Its answers
 * are read back from the artefact store; one that is missing or not usable is skipped. When an ID is listed with
 * two {@code modified} values, the later one counts. Every result is empty until the first OSV run is recorded.
 */
@Component
public class OsvTargets {

    /** Where OSV's GitHub advisories name their file: {@code affected[].database_specific.source}. */
    static final String ADVISORY_BLOB = "https://github.com/github/advisory-database/blob/main/";

    /**
     * One GitHub advisory to follow in {@code github/advisory-database}'s history.
     *
     * @param ghsaId       the advisory's ID
     * @param modified     its OSV {@code modified} in the latest answers
     * @param advisoryPath its file, matching {@link Identifiers#ADVISORY_PATH} for the same ID
     */
    public record GhsaTarget(String ghsaId, String modified, String advisoryPath) {
    }

    private final JdbcClient jdbc;
    private final ArtefactStore store;
    private final LedgerStore ledger;
    private final BatchRecorder recorder;

    public OsvTargets(JdbcClient jdbc, ArtefactStore store, LedgerStore ledger, BatchRecorder recorder) {
        this.jdbc = Objects.requireNonNull(jdbc, "jdbc");
        this.store = Objects.requireNonNull(store, "store");
        this.ledger = Objects.requireNonNull(ledger, "ledger");
        this.recorder = Objects.requireNonNull(recorder, "recorder");
    }

    /** The IDs the latest run's answers list, sorted. */
    public Set<String> latestVulnerabilityIds() {
        return Collections.unmodifiableSet(new TreeSet<>(latest().keySet()));
    }

    /**
     * The CVE IDs among the latest IDs and their identifiers ({@link Observation#identifiers()}: aliases, and the
     * upstream IDs that name one flaw), sorted. The identifiers come from the {@code osv} observations of those IDs
     * and from the records stored at the listed {@code modified}, so a record fetched by today's run counts before
     * the ledger is built from it. The CVEs of an advisory that fixes several flaws are not targets: they join only
     * the exploited lists, which are fetched whole (issue #17).
     */
    public Set<String> cveIds() {
        Map<String, String> latest = latest();
        Set<String> ids = new TreeSet<>(latest.keySet());
        if (!latest.isEmpty()) {
            ids.addAll(ledger.identifiersOf(latest.keySet(), OsvSnapshotter.SOURCE));
        }
        for (Map.Entry<String, String> listed : latest.entrySet()) {
            String id = listed.getKey();
            record(id, listed.getValue()).ifPresent(record -> ids.addAll(
                    Observation.identifiers(id, identifiers(record, "aliases"), upstream(record))));
        }
        Set<String> cves = new TreeSet<>();
        for (String id : ids) {
            if (Identifiers.CVE.matcher(id).matches()) {
                cves.add(id);
            }
        }
        return Collections.unmodifiableSet(cves);
    }

    /**
     * The GitHub advisories among the latest IDs whose record at the listed {@code modified} is stored and names its
     * advisory file, sorted by ID. The file comes from the first {@code affected[].database_specific.source} that is
     * {@value #ADVISORY_BLOB} followed by a path matching {@link Identifiers#ADVISORY_PATH} for the same ID.
     */
    public List<GhsaTarget> ghsaTargets() {
        List<GhsaTarget> targets = new ArrayList<>();
        for (Map.Entry<String, String> listed : latest().entrySet()) {
            String id = listed.getKey();
            if (!Identifiers.GHSA.matcher(id).matches()) {
                continue;
            }
            record(id, listed.getValue())
                    .flatMap(record -> advisoryPath(record, id))
                    .ifPresent(path -> targets.add(new GhsaTarget(id, listed.getValue(), path)));
        }
        return List.copyOf(targets);
    }

    /** ID to {@code modified}, sorted by ID, from the latest run's stored query answers. */
    private Map<String, String> latest() {
        List<String> answers = jdbc.sql("""
                        SELECT artefact_sha256 FROM ledger_fetches
                        WHERE source = ? AND item_key LIKE 'query@%/%' AND system_seq = (
                            SELECT max(system_seq) FROM ledger_fetches
                            WHERE source = ? AND item_key LIKE 'query@%/%')
                        ORDER BY item_key COLLATE "C"
                        """)
                .params(OsvSnapshotter.SOURCE, OsvSnapshotter.SOURCE)
                .query(String.class)
                .list();
        Map<String, String> latest = new TreeMap<>();
        for (String sha256 : answers) {
            Optional<byte[]> body = store.get(sha256);
            if (body.isEmpty()) {
                continue;
            }
            OsvSnapshotter.readAnswer(body.get()).ifPresent(results -> {
                for (OsvSnapshotter.Result result : results) {
                    for (OsvSnapshotter.Vulnerability vulnerability : result.vulnerabilities()) {
                        latest.merge(vulnerability.id(), vulnerability.modified(),
                                (known, other) -> later(other, known) ? other : known);
                    }
                }
            });
        }
        return latest;
    }

    /** The record stored for {@code <id>@<modified>}, when it reads as an object with that ID. */
    private Optional<JsonNode> record(String id, String modified) {
        Optional<byte[]> body = recorder.fetchedSha256(OsvSnapshotter.SOURCE, id + "@" + modified)
                .flatMap(store::get);
        if (body.isEmpty()) {
            return Optional.empty();
        }
        JsonNode record;
        try {
            record = LedgerJson.read(body.get());
        } catch (LedgerRejectedException e) {
            return Optional.empty();
        }
        JsonNode recordId = record.isObject() ? record.get("id") : null;
        if (recordId == null || !recordId.isString() || !id.equals(recordId.stringValue())) {
            return Optional.empty();
        }
        return Optional.of(record);
    }

    /** The elements of the record's {@code field}, when it is an array, that are identifiers. */
    private static List<String> identifiers(JsonNode record, String field) {
        List<String> identifiers = new ArrayList<>();
        JsonNode nodes = record.get(field);
        if (nodes != null && nodes.isArray()) {
            for (JsonNode node : nodes.values()) {
                if (node.isString() && Identifiers.OSV_ID.matcher(node.stringValue()).matches()) {
                    identifiers.add(node.stringValue());
                }
            }
        }
        return identifiers;
    }

    /** The record's upstream IDs, as {@link OsvRecordParser} keeps them. */
    private static List<String> upstream(JsonNode record) {
        return Observation.upstreamOf(identifiers(record, "upstream"));
    }

    private static Optional<String> advisoryPath(JsonNode record, String ghsaId) {
        JsonNode affected = record.get("affected");
        if (affected == null || !affected.isArray()) {
            return Optional.empty();
        }
        for (JsonNode entry : affected.values()) {
            JsonNode specific = entry.isObject() ? entry.get("database_specific") : null;
            JsonNode source = specific != null && specific.isObject() ? specific.get("source") : null;
            if (source == null || !source.isString() || !source.stringValue().startsWith(ADVISORY_BLOB)) {
                continue;
            }
            String path = source.stringValue().substring(ADVISORY_BLOB.length());
            Matcher matcher = Identifiers.ADVISORY_PATH.matcher(path);
            if (matcher.matches() && matcher.group("id").equals(ghsaId)) {
                return Optional.of(path);
            }
        }
        return Optional.empty();
    }

    /** True when {@code candidate} is a later instant than {@code known}; false when either does not parse. */
    private static boolean later(String candidate, String known) {
        try {
            return Instant.parse(candidate).isAfter(Instant.parse(known));
        } catch (DateTimeParseException e) {
            return false;
        }
    }
}
