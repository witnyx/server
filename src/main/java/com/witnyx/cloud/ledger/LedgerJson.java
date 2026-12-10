package com.witnyx.cloud.ledger;

import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.util.Objects;

/**
 * How every ledger parser reads a stored document (ruling 15), with Jackson 3:
 * <ul>
 *   <li>exactly one JSON value as Jackson's strict parser reads it, with Jackson's default read limits (such as a
 *       nesting depth of at most 500): no comments, no trailing commas, nothing after the value but whitespace;</li>
 *   <li>UTF-8 only, as {@code SnapshotValidator} decides it: a body that starts with the byte 0xFE or 0xFF, or has
 *       a zero byte among its first four, is UTF-16 or UTF-32, which Jackson would detect and accept. A leading
 *       UTF-8 byte order mark is skipped;</li>
 *   <li>no object holds the same member twice, at any depth.</li>
 * </ul>
 * A document that breaks a rule is {@link Rejection#DUPLICATE_MEMBER} when it is well-formed apart from duplicate
 * members, and {@link Rejection#NOT_JSON} otherwise. Jackson's messages quote the document, so they never leave
 * this class.
 */
public final class LedgerJson {

    private static final JsonMapper STRICT = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    /** The same reader without the duplicate check. It tells a duplicate member from broken JSON. */
    private static final JsonMapper LENIENT = JsonMapper.builder()
            .disable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    private LedgerJson() {
    }

    /**
     * The document as a tree.
     *
     * @throws LedgerRejectedException {@link Rejection#NOT_JSON} or {@link Rejection#DUPLICATE_MEMBER}
     */
    public static JsonNode read(byte[] json) throws LedgerRejectedException {
        Objects.requireNonNull(json, "json");
        if (utf16Or32(json)) {
            throw new LedgerRejectedException(Rejection.NOT_JSON);
        }
        JsonNode tree;
        try {
            tree = STRICT.readTree(json);
        } catch (JacksonException e) {
            throw new LedgerRejectedException(wellFormed(json) ? Rejection.DUPLICATE_MEMBER : Rejection.NOT_JSON);
        }
        if (tree == null || tree.isMissingNode()) {
            throw new LedgerRejectedException(Rejection.NOT_JSON);
        }
        return tree;
    }

    /** Whether the document reads without the duplicate check, so that a duplicate was the strict reader's reason. */
    private static boolean wellFormed(byte[] json) {
        try {
            JsonNode tree = LENIENT.readTree(json);
            return tree != null && !tree.isMissingNode();
        } catch (JacksonException e) {
            return false;
        }
    }

    /**
     * {@code SnapshotValidator}'s rule: UTF-16 and UTF-32 start with a byte order mark (first byte 0xFE or 0xFF) or
     * have a zero byte among the first four. UTF-8 JSON has neither: 0xFE and 0xFF never occur in UTF-8, and a zero
     * character must be escaped.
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
}
