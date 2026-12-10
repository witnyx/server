package com.witnyx.cloud.ledger.nvd;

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
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Reads the documents of an {@code nvd} run (spec section 6.3, ruling 22). NVD's dates are reconstructed history:
 * NVD says when it published the CVE, and the ledger records that date, not the day it asked. The CVE comes from
 * the item key, before its {@code @<run start>}.
 * <ul>
 *   <li>A record item, {@code cve:<CVE>@<run start>}, is NVD's answer {@code {"totalResults": n, "vulnerabilities":
 *       [{"cve": {"id", "published", ...}}]}}. With no results (a CVE NVD does not have yet) it gives nothing, so
 *       the snapshotter asks again the next day. Otherwise the first vulnerability's {@code id} must be the CVE of
 *       the key, and it gives one reconstructed observation: the CVE as record and only alias, no package, not
 *       exploited, {@code as_of} its {@code published}, history reference {@code nvd:cves/2.0:<CVE>}.
 *       {@code published} is {@code yyyy-MM-dd'T'HH:mm:ss} with 0 to 3 fraction digits and no zone, in UTC.
 *       Matching never uses NVD's CPE data.</li>
 *   <li>A history item, {@code history:<CVE>@<run start>}, gives nothing: the change dates are stored for the
 *       dossier.</li>
 * </ul>
 */
@Component
public class NvdParser implements SourceParser {

    /** How an observation's history reference starts: {@code nvd:cves/2.0:<CVE>}. */
    public static final String HISTORY_REF_PREFIX = "nvd:cves/2.0:";

    private static final Pattern PUBLISHED =
            Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,3})?");

    @Override
    public String snapshotSource() {
        return NvdSnapshotter.SOURCE;
    }

    /**
     * @throws LedgerRejectedException {@link Rejection#UNEXPECTED_SHAPE} when the item key is not
     *                                 {@code cve:<CVE>@<timestamp>} or {@code history:<CVE>@<timestamp>}, or a
     *                                 record answer has another shape, another ID or a {@code published} of another
     *                                 form;
     *                                 {@link Rejection#NOT_JSON} or {@link Rejection#DUPLICATE_MEMBER} as
     *                                 {@link LedgerJson} reads it
     */
    @Override
    public List<Observation> parse(ParseInput input) throws LedgerRejectedException {
        String key = input.itemKey();
        if (cveOf(key, NvdSnapshotter.HISTORY_PREFIX) != null) {
            return List.of();
        }
        String cve = cveOf(key, NvdSnapshotter.CVE_PREFIX);
        if (cve == null) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        JsonNode answer = LedgerJson.read(input.body());
        JsonNode total = answer.isObject() ? answer.get("totalResults") : null;
        if (total == null || !total.isIntegralNumber() || !total.canConvertToLong() || total.longValue() < 0) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        if (total.longValue() == 0) {
            return List.of();
        }
        JsonNode vulnerabilities = answer.get("vulnerabilities");
        if (vulnerabilities == null || !vulnerabilities.isArray() || vulnerabilities.isEmpty()) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        JsonNode first = vulnerabilities.get(0);
        JsonNode record = first.isObject() ? first.get("cve") : null;
        if (record == null || !record.isObject() || !cve.equals(text(record.get("id")))) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        Instant published = published(text(record.get("published")));
        return List.of(new Observation(NvdSnapshotter.SOURCE, Observation.RECONSTRUCTED, cve, List.of(cve), null,
                null, false, published, input.artefactSha256(), HISTORY_REF_PREFIX + cve));
    }

    /** The CVE of {@code <prefix><CVE>@<timestamp>}, or null for any other key. */
    private static String cveOf(String key, String prefix) {
        if (key == null || !key.startsWith(prefix)) {
            return null;
        }
        int at = key.indexOf('@');
        if (at < 0 || !Identifiers.TIMESTAMP.matcher(key.substring(at + 1)).matches()) {
            return null;
        }
        String cve = key.substring(prefix.length(), at);
        return Identifiers.CVE.matcher(cve).matches() ? cve : null;
    }

    /** NVD's {@code published}: a local date and time in UTC, with 0 to 3 fraction digits. */
    private static Instant published(String text) throws LedgerRejectedException {
        if (text == null || !PUBLISHED.matcher(text).matches()) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        try {
            return LocalDateTime.parse(text).toInstant(ZoneOffset.UTC);
        } catch (DateTimeParseException e) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
    }

    private static String text(JsonNode node) {
        return node != null && node.isString() ? node.stringValue() : null;
    }
}
