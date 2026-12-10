package com.witnyx.cloud.ledger.history;

import com.witnyx.cloud.feeds.Identifiers;
import com.witnyx.cloud.ledger.LedgerJson;
import com.witnyx.cloud.ledger.LedgerRejectedException;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.ledger.ParseInput;
import com.witnyx.cloud.ledger.Rejection;
import com.witnyx.cloud.ledger.SourceParser;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Reads the documents of a {@code kev-history} run (spec section 6.3, rulings 24, 25 and 27). A list item gives no
 * observation. A version of the catalog (an item keyed by its commit) gives one reconstructed {@code cisa-kev}
 * observation per CVE it lists, marked exploited, with no package:
 * <ul>
 *   <li>as of the version's committer date (the item's {@code at}), with history reference
 *       {@code <repository>@<commit>};</li>
 *   <li>except in the repository's first version (the item's commit is the context's {@code firstCommit}), for an
 *       item whose {@code dateAdded} ({@code yyyy-MM-dd}) at 00:00 UTC is before the context's {@code historyStart},
 *       that version's date: then as of {@code dateAdded}, with history reference
 *       {@code cisa-kev:dateAdded@<commit>}. A {@code dateAdded} that is missing or not a date counts as absent.</li>
 * </ul>
 * A CVE first listed in any later version gets that version's date, even when its {@code dateAdded} is earlier: the
 * history did not show it before, and a later date is never wrong as a "listed no later than" bound. The ledger keeps
 * the first row of each content, and the versions arrive oldest first, so a CVE keeps the date of the first version
 * that lists it. Items whose {@code cveID} is not a CVE ID are skipped, and a CVE listed twice in one version counts
 * once. A version whose root is not an object or whose {@code vulnerabilities} is not an array, and one without a
 * usable {@code at}, {@code historyStart}, {@code firstCommit} or {@code repository}, is
 * {@link Rejection#UNEXPECTED_SHAPE}.
 */
@Component
public class KevHistoryParser implements SourceParser {

    private static final String SOURCE = "cisa-kev";

    private static final Pattern DATE = Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}");

    @Override
    public String snapshotSource() {
        return KevHistoryImporter.SOURCE;
    }

    @Override
    public List<Observation> parse(ParseInput input) throws LedgerRejectedException {
        String commit = input.itemKey();
        if (commit == null || !Identifiers.GIT_COMMIT.matcher(commit).matches()) {
            return List.of();
        }
        Instant committed = instant(input.itemAt());
        Instant historyStart = instant(input.context().get("historyStart"));
        String firstCommit = input.context().get("firstCommit");
        if (firstCommit == null || !Identifiers.GIT_COMMIT.matcher(firstCommit).matches()) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        boolean firstVersion = commit.equals(firstCommit);
        String repository = input.context().get("repository");
        if (repository == null || !Identifiers.REPOSITORY.matcher(repository).matches()) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        JsonNode root = LedgerJson.read(input.body());
        JsonNode vulnerabilities = root.isObject() ? root.get("vulnerabilities") : null;
        if (vulnerabilities == null || !vulnerabilities.isArray()) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        Map<String, Observation> byCve = new LinkedHashMap<>();
        for (JsonNode item : vulnerabilities.values()) {
            String cve = text(item, "cveID");
            if (cve == null || !Identifiers.CVE.matcher(cve).matches() || byCve.containsKey(cve)) {
                continue;
            }
            Instant added = firstVersion ? dateAdded(text(item, "dateAdded")) : null;
            Observation observation = added != null && added.isBefore(historyStart)
                    ? new Observation(SOURCE, Observation.RECONSTRUCTED, cve, List.of(), null, null, true, added,
                    input.artefactSha256(), "cisa-kev:dateAdded@" + commit)
                    : new Observation(SOURCE, Observation.RECONSTRUCTED, cve, List.of(), null, null, true, committed,
                    input.artefactSha256(), repository + "@" + commit);
            byCve.put(cve, observation);
        }
        return new ArrayList<>(byCve.values());
    }

    private static String text(JsonNode node, String name) {
        JsonNode value = node.isObject() ? node.get(name) : null;
        return value != null && value.isString() ? value.stringValue() : null;
    }

    /** A recorded instant: the item's {@code at} or the context's {@code historyStart}. */
    private static Instant instant(String text) throws LedgerRejectedException {
        if (text == null || !Identifiers.TIMESTAMP.matcher(text).matches()) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        try {
            return Instant.parse(text);
        } catch (DateTimeParseException e) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
    }

    /** {@code dateAdded} at 00:00 UTC, or null when it is missing or not a calendar date. */
    private static Instant dateAdded(String text) {
        if (text == null || !DATE.matcher(text).matches()) {
            return null;
        }
        try {
            return LocalDate.parse(text).atStartOfDay(ZoneOffset.UTC).toInstant();
        } catch (DateTimeParseException e) {
            return null;
        }
    }
}
