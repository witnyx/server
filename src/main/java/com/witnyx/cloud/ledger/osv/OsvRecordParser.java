package com.witnyx.cloud.ledger.osv;

import com.witnyx.cloud.feeds.Identifiers;
import com.witnyx.cloud.ledger.LedgerJson;
import com.witnyx.cloud.ledger.LedgerRejectedException;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.ledger.PackageKey;
import com.witnyx.cloud.ledger.ParseInput;
import com.witnyx.cloud.ledger.Rejection;
import com.witnyx.cloud.ledger.SourceParser;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Reads the documents of an {@code osv} run (spec section 6.3, rulings 25 and 28). A query answer
 * ({@link OsvSnapshotter#isQueryKey}) gives no observation: it only says which records to fetch. A record gives one
 * observed observation per {@code affected} entry whose package has a {@link PackageKey}, as of the run's
 * {@code recordedAt}.
 * <p>
 * GitHub advisory files are OSV records too, so the advisory history parser maps each version of one with
 * {@link #observations}, as {@code ghsa} and {@code reconstructed}.
 */
@Component
public class OsvRecordParser implements SourceParser {

    private static final List<String> EVENT_KINDS = List.of("introduced", "fixed", "last_affected", "limit");

    @Override
    public String snapshotSource() {
        return OsvSnapshotter.SOURCE;
    }

    @Override
    public List<Observation> parse(ParseInput input) throws LedgerRejectedException {
        if (OsvSnapshotter.isQueryKey(input.itemKey())) {
            return List.of();
        }
        return observations(LedgerJson.read(input.body()), OsvSnapshotter.SOURCE, Observation.OBSERVED,
                input.recordedAt(), input.artefactSha256(), null);
    }

    /**
     * The observations of one OSV record, one per {@code affected} entry whose {@code package} gives a
     * {@link PackageKey} (from its {@code purl}, {@code ecosystem} and {@code name}), in record order.
     * <ul>
     *   <li>The record ID is {@code id}, which must match {@link Identifiers#OSV_ID}. The aliases are the
     *       {@code aliases} that match it too; the others are dropped.</li>
     *   <li>The upstream IDs are what {@link Observation#upstreamOf} keeps of the string elements of
     *       {@code upstream}: its CVE and GitHub advisory IDs, in order, each once (issue #17). Distribution records
     *       name their CVE there, not in {@code aliases}. An {@code upstream} that is not an array gives none, and the
     *       record is still read.</li>
     *   <li>Each observation keeps its entry's {@code package.ecosystem}, as {@link Observation#ecosystemOf} keeps it
     *       (issue #16): it says which distribution and release the entry is for. An ecosystem the table cannot hold
     *       is left out, and the entry is still read.</li>
     *   <li>A record with {@code withdrawn} gives none, and so does one without {@code affected}.</li>
     *   <li>{@code affected} is {@code {"ranges": [{"type", "events"}], "versions": [...]}}, both always present,
     *       keeping nothing else of the entry. A range needs a string {@code type} and an {@code events} array; an
     *       event is kept as {@code {<kind>: <version>}} when it has exactly one of {@code introduced}, {@code fixed},
     *       {@code last_affected} and {@code limit} and its value is a string. Versions are the string elements of
     *       {@code versions}. Whatever does not fit, or holds a NUL character or a lone surrogate, is dropped.</li>
     *   <li>{@code exploited} is false: OSV does not say.</li>
     * </ul>
     *
     * @param record         the record, as {@link LedgerJson} read it
     * @param source         the observations' ledger source, such as {@code osv} or {@code ghsa}
     * @param grade          {@link Observation#OBSERVED} or {@link Observation#RECONSTRUCTED}
     * @param asOf           when the source said it
     * @param artefactSha256 the stored document the record was read from
     * @param historyRef     where in a history the record was found, or null
     * @throws LedgerRejectedException  {@link Rejection#UNEXPECTED_SHAPE} when the record is not an object, its
     *                                  {@code id} is missing or does not match, or its {@code aliases} or
     *                                  {@code affected} is present but not an array
     * @throws IllegalArgumentException when {@code source}, {@code grade}, {@code artefactSha256} or
     *                                  {@code historyRef} breaks an {@link Observation} rule
     */
    public static List<Observation> observations(JsonNode record, String source, String grade, Instant asOf,
                                                 String artefactSha256, String historyRef)
            throws LedgerRejectedException {
        Objects.requireNonNull(record, "record");
        if (!record.isObject()) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        String id = text(record.get("id"));
        if (id == null || !Identifiers.OSV_ID.matcher(id).matches()) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        JsonNode withdrawn = record.get("withdrawn");
        if (withdrawn != null && !withdrawn.isNull()) {
            return List.of();
        }
        List<String> aliases = new ArrayList<>();
        JsonNode aliasNodes = record.get("aliases");
        if (aliasNodes != null && !aliasNodes.isNull()) {
            if (!aliasNodes.isArray()) {
                throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
            }
            for (JsonNode alias : aliasNodes.values()) {
                String value = text(alias);
                if (value != null && Identifiers.OSV_ID.matcher(value).matches()) {
                    aliases.add(value);
                }
            }
        }
        List<String> upstream = new ArrayList<>();
        JsonNode upstreamNodes = record.get("upstream");
        if (upstreamNodes != null && upstreamNodes.isArray()) {
            for (JsonNode node : upstreamNodes.values()) {
                upstream.add(text(node));
            }
        }
        upstream = Observation.upstreamOf(upstream);
        JsonNode affected = record.get("affected");
        if (affected == null || affected.isNull()) {
            return List.of();
        }
        if (!affected.isArray()) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        List<Observation> observations = new ArrayList<>();
        for (JsonNode entry : affected.values()) {
            JsonNode pkg = entry.isObject() ? entry.get("package") : null;
            if (pkg == null || !pkg.isObject()) {
                continue;
            }
            Optional<String> packageKey = PackageKey.ofOsv(
                    text(pkg.get("ecosystem")), text(pkg.get("name")), text(pkg.get("purl")));
            if (packageKey.isEmpty()) {
                continue;
            }
            observations.add(new Observation(source, grade, id, aliases, packageKey.get(), affected(entry), false,
                    asOf, artefactSha256, historyRef, upstream, Observation.ecosystemOf(text(pkg.get("ecosystem")))));
        }
        return observations;
    }

    /** The entry's ranges and versions, in the shape {@code AffectedMatcher} reads. */
    private static Map<String, Object> affected(JsonNode entry) {
        List<Object> ranges = new ArrayList<>();
        JsonNode rangeNodes = entry.get("ranges");
        if (rangeNodes != null && rangeNodes.isArray()) {
            for (JsonNode range : rangeNodes.values()) {
                String type = range.isObject() ? storable(text(range.get("type"))) : null;
                JsonNode events = range.isObject() ? range.get("events") : null;
                if (type == null || events == null || !events.isArray()) {
                    continue;
                }
                List<Object> kept = new ArrayList<>();
                for (JsonNode event : events.values()) {
                    Map<String, Object> value = event(event);
                    if (value != null) {
                        kept.add(value);
                    }
                }
                Map<String, Object> copy = new LinkedHashMap<>();
                copy.put("type", type);
                copy.put("events", kept);
                ranges.add(copy);
            }
        }
        List<Object> versions = new ArrayList<>();
        JsonNode versionNodes = entry.get("versions");
        if (versionNodes != null && versionNodes.isArray()) {
            for (JsonNode version : versionNodes.values()) {
                String value = storable(text(version));
                if (value != null) {
                    versions.add(value);
                }
            }
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ranges", ranges);
        result.put("versions", versions);
        return result;
    }

    /** {@code {<kind>: <version>}}, or null unless exactly one known kind is present and its value is a string. */
    private static Map<String, Object> event(JsonNode event) {
        if (!event.isObject()) {
            return null;
        }
        Map<String, Object> found = null;
        for (String kind : EVENT_KINDS) {
            JsonNode value = event.get(kind);
            if (value == null) {
                continue;
            }
            String version = storable(text(value));
            if (found != null || version == null) {
                return null;
            }
            found = Map.of(kind, version);
        }
        return found;
    }

    private static String text(JsonNode node) {
        return node != null && node.isString() ? node.stringValue() : null;
    }

    /** The text, or null when it is null or holds what PostgreSQL or canonical JSON cannot: NUL, a lone surrogate. */
    private static String storable(String text) {
        if (text == null) {
            return null;
        }
        return PackageKey.storable(text) ? text : null;
    }
}
