package com.witnyx.cloud.ledger;

import java.util.List;

/**
 * Derives observations from one stored document of a snapshot source (rulings 15, 16 and 25). Each implementation
 * is a Spring bean; {@link LedgerBuilder} calls the one whose {@link #snapshotSource()} is the entry's
 * {@code source}, and refuses two for one source.
 * <p>
 * A parser is a function of its input alone. It reads the body with {@link LedgerJson}, never logs or quotes it, and
 * throws {@link LedgerRejectedException} for a document it cannot use. A value that does not fit an
 * {@link Observation} is skipped, or makes the document {@link Rejection#UNEXPECTED_SHAPE}. The builder treats an
 * {@code IllegalArgumentException} from a parser the same way, since parsing the same bytes again cannot help; any
 * other {@code RuntimeException} stops the build so that the next build tries again.
 */
public interface SourceParser {

    /** The {@code source} of the snapshots this parser reads: {@code cisa-kev}, {@code osv}, {@code kev-history}... */
    String snapshotSource();

    /** The observations of one document, in document order; empty when it lists nothing. */
    List<Observation> parse(ParseInput input) throws LedgerRejectedException;
}
