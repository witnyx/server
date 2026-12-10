package com.witnyx.cloud.ingest;

import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.exc.StreamConstraintsException;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.util.Objects;

/**
 * Reads the upload's {@code metadata} and {@code report} parts (rulings 3, 12 and 15): exactly one JSON value as
 * Jackson's strict parser reads it, with Jackson's default read limits, at most {@link #MAX_TOKENS} tokens and strings
 * of at most {@link #MAX_STRING_LENGTH} characters, no trailing content and no duplicate member anywhere in the
 * document. Like {@code archiver.SnapshotValidator}, it takes UTF-8 only (RFC 8259 section 8.1; a leading UTF-8 byte
 * order mark is skipped): UTF-16 and UTF-32, which Jackson would detect and accept, are refused. Jackson's messages
 * quote the input, so they never leave this class.
 */
public final class StrictJson {

    /**
     * The most tokens a document may hold, names and closing brackets included (plan C5B1, ruling W15). Jackson counts
     * them as it reads, so no tree grows past it: at most about 130 MiB, for a report of short strings. A report of
     * 115,013 findings of an identifier, a package URL and a severity holds 920,121 tokens.
     */
    public static final long MAX_TOKENS = 2_000_000;
    /**
     * The most characters one string may hold (plan C5B1, ruling R3). The SBOM's own pass
     * ({@code SbomValueCount}) takes the same.
     */
    public static final int MAX_STRING_LENGTH = 1_000_000;
    /**
     * The message of {@link #read}'s refusal of a document with more than {@link #MAX_TOKENS} tokens or a string longer
     * than {@link #MAX_STRING_LENGTH}.
     */
    public static final String TOO_MANY_VALUES = "too many values";

    private static final JsonFactory FACTORY = JsonFactory.builder()
            .streamReadConstraints(StreamReadConstraints.builder()
                    .maxTokenCount(MAX_TOKENS)
                    .maxStringLength(MAX_STRING_LENGTH)
                    .build())
            .build();
    private static final JsonMapper STRICT = JsonMapper.builder(FACTORY)
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();
    private static final JsonMapper LENIENT = JsonMapper.builder(FACTORY)
            .disable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    private StrictJson() {
    }

    /**
     * The document's tree.
     *
     * @throws IllegalArgumentException {@link #TOO_MANY_VALUES} for a document with more than {@link #MAX_TOKENS}
     *                                  tokens or a longer string than {@link #MAX_STRING_LENGTH}; {@code "duplicate
     *                                  member"} for a document that is JSON but repeats a
     *                                  member name in one object; {@code "not json"} for anything else that is not
     *                                  exactly one strict JSON value in UTF-8, the empty input included
     */
    public static JsonNode read(byte[] json) {
        Objects.requireNonNull(json, "json");
        if (utf16Or32(json)) {
            throw notJson();
        }
        try {
            return present(STRICT.readTree(json));
        } catch (JacksonException strictFailure) {
            if (overALimit(strictFailure)) {
                throw new IllegalArgumentException(TOO_MANY_VALUES);
            }
            // Read again without the duplicate check: when that succeeds, a duplicate member was the only problem.
            try {
                present(LENIENT.readTree(json));
            } catch (JacksonException e) {
                throw overALimit(e) ? new IllegalArgumentException(TOO_MANY_VALUES) : notJson();
            }
            throw new IllegalArgumentException("duplicate member");
        }
    }

    /**
     * Whether Jackson stopped at {@link #MAX_TOKENS} or {@link #MAX_STRING_LENGTH}. Its other read limits (nesting,
     * the length of a number or a name) keep the answer {@code "not json"}, as before the caps.
     */
    private static boolean overALimit(JacksonException e) {
        return e instanceof StreamConstraintsException
                && (e.getOriginalMessage().startsWith("Token count")
                || e.getOriginalMessage().startsWith("String value length"));
    }

    /** Jackson reads empty input, or white space only, as a missing node. */
    private static JsonNode present(JsonNode node) {
        if (node == null || node.isMissingNode()) {
            throw notJson();
        }
        return node;
    }

    /**
     * Whether Jackson would read the input as UTF-16 or UTF-32: those start with a byte order mark (first byte 0xFE
     * or 0xFF) or have a zero byte among the first four. UTF-8 JSON has neither: 0xFE and 0xFF never occur in UTF-8,
     * and a zero character must be escaped. The same test as {@code SnapshotValidator}'s.
     */
    private static boolean utf16Or32(byte[] json) {
        if (json.length > 0 && (json[0] == (byte) 0xFE || json[0] == (byte) 0xFF)) {
            return true;
        }
        for (int i = 0; i < Math.min(4, json.length); i++) {
            if (json[i] == 0) {
                return true;
            }
        }
        return false;
    }

    private static IllegalArgumentException notJson() {
        return new IllegalArgumentException("not json");
    }
}
