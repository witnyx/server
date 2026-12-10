package com.witnyx.cloud.ledger.euvd;

import com.witnyx.cloud.feeds.Identifiers;
import com.witnyx.cloud.ledger.LedgerJson;
import com.witnyx.cloud.ledger.LedgerRejectedException;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.ledger.ParseInput;
import com.witnyx.cloud.ledger.Rejection;
import com.witnyx.cloud.ledger.SourceParser;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads the answers of a {@code euvd} run (spec section 6.3, rulings 21 and 27). The CVE searched for comes from the
 * item key, {@code <CVE>@<run start>}, or {@code <CVE>:p<n>@<run start>} for the n-th page after the first. An
 * answer is {@code {"items": [...], ...}}, and each item whose {@code id} is an EUVD ID and whose {@code aliases}
 * name the CVE is one observed observation, as of the run's {@code recordedAt}:
 * <ul>
 *   <li>the record ID is the EUVD ID; the aliases are the EUVD ID and every alias that fits the record ID rule
 *       ({@link Identifiers#OSV_ID}). {@code aliases} is one string, identifiers separated by line breaks; it is split
 *       on any white space;</li>
 *   <li>no package and no ranges: EUVD names products, not package URLs;</li>
 *   <li>{@code exploited} is false. EUVD's {@code exploitedSince} comes from ENISA's exploited list, which the ledger
 *       reads itself (ruling 27).</li>
 * </ul>
 * Other items are ignored: EUVD's text search also finds records that only mention the CVE.
 */
@Component
public class EuvdParser implements SourceParser {

    private static final Pattern WHITE_SPACE = Pattern.compile("\\s+");

    /** The part of an item key before the {@code @}: the CVE, then {@code :p<n>} for the n-th page after the first. */
    private static final Pattern SEARCHED = Pattern.compile("(" + Identifiers.CVE.pattern() + ")(:p[1-9][0-9]{0,8})?");

    @Override
    public String snapshotSource() {
        return EuvdSnapshotter.SOURCE;
    }

    /**
     * @throws LedgerRejectedException {@link Rejection#UNEXPECTED_SHAPE} when the item key is not
     *                                 {@code <CVE>@<timestamp>}, the answer is not an object with an {@code items}
     *                                 array of objects, or an item's {@code id} or {@code aliases} is there but not a
     *                                 string; {@link Rejection#NOT_JSON} or {@link Rejection#DUPLICATE_MEMBER} as
     *                                 {@link LedgerJson} reads it
     */
    @Override
    public List<Observation> parse(ParseInput input) throws LedgerRejectedException {
        String cve = cveOf(input.itemKey());
        JsonNode answer = LedgerJson.read(input.body());
        JsonNode items = answer.isObject() ? answer.get("items") : null;
        if (items == null || !items.isArray()) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        List<Observation> observations = new ArrayList<>();
        for (JsonNode item : items.values()) {
            if (!item.isObject()) {
                throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
            }
            String id = text(item.get("id"));
            String aliases = text(item.get("aliases"));
            if (id == null || aliases == null || !Identifiers.EUVD.matcher(id).matches()) {
                continue;
            }
            List<String> named = List.of(WHITE_SPACE.split(aliases.strip()));
            if (!named.contains(cve)) {
                continue;
            }
            List<String> kept = named.stream().filter(alias -> Identifiers.OSV_ID.matcher(alias).matches()).toList();
            observations.add(new Observation(EuvdSnapshotter.SOURCE, Observation.OBSERVED, id, kept, null, null,
                    false, input.recordedAt(), input.artefactSha256(), null));
        }
        return observations;
    }

    /** The CVE of an item key {@code <CVE>@<run start>} or, for a later page, {@code <CVE>:p<n>@<run start>}. */
    private static String cveOf(String itemKey) throws LedgerRejectedException {
        int at = itemKey == null ? -1 : itemKey.indexOf('@');
        Matcher searched = at < 0 ? null : SEARCHED.matcher(itemKey.substring(0, at));
        if (searched == null || !searched.matches()
                || !Identifiers.TIMESTAMP.matcher(itemKey.substring(at + 1)).matches()) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        return searched.group(1);
    }

    /** The node's text; null when it is missing or null; a node of any other kind is the wrong shape. */
    private static String text(JsonNode node) throws LedgerRejectedException {
        if (node == null || node.isNull()) {
            return null;
        }
        if (!node.isString()) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        return node.stringValue();
    }
}
