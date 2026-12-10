package com.witnyx.cloud.ledger;

import com.witnyx.cloud.feeds.Identifiers;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Reads CISA KEV snapshots ({@code cisa-kev}; spec section 6.3, ruling 27): an object whose
 * {@code vulnerabilities} array lists items with a {@code cveID}. Each item whose {@code cveID} is a CVE ID gives one
 * observed listing that the CVE is exploited, as of the snapshot's {@code recordedAt}, with no package. Other items
 * are skipped, and a CVE listed twice gives one observation. A root that is not an object, or a
 * {@code vulnerabilities} that is not an array, is {@link Rejection#UNEXPECTED_SHAPE}.
 */
@Component
public class CisaKevParser implements SourceParser {

    private static final String SOURCE = "cisa-kev";

    @Override
    public String snapshotSource() {
        return SOURCE;
    }

    @Override
    public List<Observation> parse(ParseInput input) throws LedgerRejectedException {
        JsonNode root = LedgerJson.read(input.body());
        JsonNode vulnerabilities = root.isObject() ? root.get("vulnerabilities") : null;
        if (vulnerabilities == null || !vulnerabilities.isArray()) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        Set<String> cves = new LinkedHashSet<>();
        for (JsonNode item : vulnerabilities.values()) {
            JsonNode cve = item.get("cveID");
            if (cve != null && cve.isString() && Identifiers.CVE.matcher(cve.stringValue()).matches()) {
                cves.add(cve.stringValue());
            }
        }
        List<Observation> observations = new ArrayList<>(cves.size());
        for (String cve : cves) {
            observations.add(new Observation(SOURCE, Observation.OBSERVED, cve, List.of(), null, null, true,
                    input.recordedAt(), input.artefactSha256(), null));
        }
        return observations;
    }
}
