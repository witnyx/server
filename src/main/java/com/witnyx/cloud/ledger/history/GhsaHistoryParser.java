package com.witnyx.cloud.ledger.history;

import com.witnyx.cloud.feeds.Identifiers;
import com.witnyx.cloud.ledger.LedgerJson;
import com.witnyx.cloud.ledger.LedgerRejectedException;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.ledger.ParseInput;
import com.witnyx.cloud.ledger.Rejection;
import com.witnyx.cloud.ledger.SourceParser;
import com.witnyx.cloud.ledger.osv.OsvRecordParser;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads the documents of a {@code ghsa-history} run (spec section 6.3, rulings 25 and 28). A list item gives no
 * observation. A version of an advisory file (an item keyed {@code <commit>:<path>}) is an OSV record, read with
 * {@link OsvRecordParser#observations} as {@code ghsa} and {@code reconstructed}: one observation per affected
 * package, as of the version's committer date (the item's {@code at}), with history reference
 * {@code <repository>@<commit>:<path>}. The ledger keeps the first row of each content, and the versions arrive
 * oldest first, so each range a version stated keeps the date of the first version that stated it.
 * <p>
 * A version whose {@code id} is not the advisory ID its path names, or one without a usable {@code at} or
 * {@code repository}, is {@link Rejection#UNEXPECTED_SHAPE}; so is any record {@link OsvRecordParser} refuses.
 */
@Component
public class GhsaHistoryParser implements SourceParser {

    /** A version's item key: the commit, a colon and the advisory file. */
    static final Pattern VERSION_KEY =
            Pattern.compile("(?<commit>[0-9a-f]{40}):(?<path>" + Identifiers.ADVISORY_PATH.pattern() + ")");

    private static final String SOURCE = "ghsa";

    @Override
    public String snapshotSource() {
        return GhsaHistoryImporter.SOURCE;
    }

    @Override
    public List<Observation> parse(ParseInput input) throws LedgerRejectedException {
        Matcher version = input.itemKey() == null ? null : VERSION_KEY.matcher(input.itemKey());
        if (version == null || !version.matches()) {
            return List.of();
        }
        Instant committed = instant(input.itemAt());
        String repository = input.context().get("repository");
        if (repository == null || !Identifiers.REPOSITORY.matcher(repository).matches()) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        JsonNode record = LedgerJson.read(input.body());
        JsonNode id = record.isObject() ? record.get("id") : null;
        if (id == null || !id.isString() || !id.stringValue().equals(version.group("id"))) {
            throw new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE);
        }
        return OsvRecordParser.observations(record, SOURCE, Observation.RECONSTRUCTED, committed,
                input.artefactSha256(), repository + "@" + version.group("commit") + ":" + version.group("path"));
    }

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
}
