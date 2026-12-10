package com.witnyx.cloud.ledger;

import com.witnyx.cloud.feeds.Identifiers;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * Reads snapshots of ENISA's exploited list ({@code enisa-kev}; spec section 6.3, ruling 27: an ENISA-only listing
 * counts): a root array of items with a {@code cveId} and, optionally, an {@code euvdId}. Each item whose
 * {@code cveId} is a CVE ID gives one observed listing that the CVE is exploited, as of the snapshot's
 * {@code recordedAt}, with no package; a valid {@code euvdId} becomes an alias. Other items are skipped. A CVE listed
 * twice gives one observation with every EUVD ID it was listed with. A root that is not an array is
 * {@link Rejection#UNEXPECTED_SHAPE}.
 */
@Component
public class EnisaKevParser implements SourceParser {

    private static final String SOURCE = "enisa-kev";

    @Override
    public String snapshotSource() {
        return SOURCE;
    }

    @Override
    public List<Observation> parse(ParseInput input) throws LedgerRejectedException {
        JsonNode root = LedgerJson.read(input.body());
        if (!root.isArray()) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        Map<String, Set<String>> euvdIds = new LinkedHashMap<>();
        for (JsonNode item : root.values()) {
            String cve = identifier(item, "cveId", Identifiers.CVE);
            if (cve == null) {
                continue;
            }
            Set<String> aliases = euvdIds.computeIfAbsent(cve, key -> new TreeSet<>());
            String euvd = identifier(item, "euvdId", Identifiers.EUVD);
            if (euvd != null) {
                aliases.add(euvd);
            }
        }
        List<Observation> observations = new ArrayList<>(euvdIds.size());
        for (Map.Entry<String, Set<String>> listing : euvdIds.entrySet()) {
            observations.add(new Observation(SOURCE, Observation.OBSERVED, listing.getKey(),
                    List.copyOf(listing.getValue()), null, null, true, input.recordedAt(), input.artefactSha256(),
                    null));
        }
        return observations;
    }

    /** The item's member when it is a string matching {@code pattern}, otherwise null. */
    private static String identifier(JsonNode item, String member, Pattern pattern) {
        JsonNode value = item.get(member);
        if (value == null || !value.isString() || !pattern.matcher(value.stringValue()).matches()) {
            return null;
        }
        return value.stringValue();
    }
}
