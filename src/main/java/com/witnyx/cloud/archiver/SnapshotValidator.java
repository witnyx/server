package com.witnyx.cloud.archiver;

import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.databind.json.JsonMapper;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * The sanity check on a fetched body (spec section 6.3, ruling 11). A body that fails it is still stored and
 * recorded; the result only says what the body looked like, and the C2 ledger reads only snapshots that are
 * {@code ok}.
 * <ul>
 *   <li>The body must be exactly one JSON value as Jackson's strict parser reads it: no comments, no trailing
 *       commas or content, and Jackson's default read limits, such as a nesting depth of at most 500. It must be
 *       UTF-8 (RFC 8259 section 8.1; a leading byte order mark is skipped): UTF-16 and UTF-32, which Jackson would
 *       detect and accept, are refused. Otherwise: {@code invalid: not json}.</li>
 *   <li>The source's {@code itemsPointer} (RFC 6901) must name a value: {@code invalid: pointer not found}. A
 *       reference token selects an array element only when it is an index ({@code 0}, or digits without a
 *       leading zero).</li>
 *   <li>That value must be an array: {@code invalid: not an array}.</li>
 *   <li>The array must hold at least {@code minItems} items: {@code invalid: too few items}.</li>
 * </ul>
 * The first rule that fails decides. The body is read as a stream, so a large feed is never held as a tree.
 * Jackson's messages quote the body, so they never leave this class.
 */
public final class SnapshotValidator {

    /**
     * @param ok         true exactly when {@code validation} is {@code "ok"}
     * @param validation {@code "ok"}, or {@code "invalid: "} followed by a reason from the list above
     * @param itemCount  the array's length, or {@code null} unless the body is JSON with an array at the pointer
     */
    public record Result(boolean ok, String validation, Integer itemCount) {
    }

    private static final String NOT_JSON = "not json";
    private static final String POINTER_NOT_FOUND = "pointer not found";
    private static final String NOT_AN_ARRAY = "not an array";
    private static final String TOO_FEW_ITEMS = "too few items";

    private static final Pattern ARRAY_INDEX = Pattern.compile("0|[1-9][0-9]{0,17}");

    private SnapshotValidator() {
    }

    public static Result validate(byte[] body, SourceDefinition source) {
        Objects.requireNonNull(body, "body");
        Objects.requireNonNull(source, "source");
        List<String> path = referenceTokens(source.itemsPointer());
        if (utf16Or32(body)) {
            return invalid(NOT_JSON, null);
        }
        try (JsonParser parser = JsonMapper.shared().createParser(body)) {
            if (parser.nextToken() == null) {
                return invalid(NOT_JSON, null);
            }
            String problem = null;
            Integer itemCount = null;
            if (!descend(parser, path)) {
                problem = POINTER_NOT_FOUND;
            } else if (parser.currentToken() != JsonToken.START_ARRAY) {
                problem = NOT_AN_ARRAY;
            } else {
                int count = 0;
                while (nextElement(parser)) {
                    parser.skipChildren();
                    count++;
                }
                itemCount = count;
                if (count < source.minItems()) {
                    problem = TOO_FEW_ITEMS;
                }
            }
            if (!endsAfterRootValue(parser)) {
                return invalid(NOT_JSON, null);
            }
            return problem == null ? new Result(true, "ok", itemCount) : invalid(problem, itemCount);
        } catch (JacksonException e) {
            return invalid(NOT_JSON, null);
        }
    }

    /**
     * The decoded reference tokens of an RFC 6901 JSON Pointer: {@code ""} has none; otherwise the pointer starts
     * with {@code /}, and {@code ~1} and {@code ~0} stand for {@code /} and {@code ~}.
     *
     * @throws IllegalArgumentException for {@code null}, a pointer that does not start with {@code /}, or a
     *                                  {@code ~} not followed by {@code 0} or {@code 1}
     */
    static List<String> referenceTokens(String pointer) {
        if (pointer == null || (!pointer.isEmpty() && pointer.charAt(0) != '/')) {
            throw badPointer();
        }
        List<String> tokens = new ArrayList<>();
        if (pointer.isEmpty()) {
            return tokens;
        }
        for (String raw : pointer.substring(1).split("/", -1)) {
            StringBuilder token = new StringBuilder(raw.length());
            for (int i = 0; i < raw.length(); i++) {
                char c = raw.charAt(i);
                if (c != '~') {
                    token.append(c);
                    continue;
                }
                char next = i + 1 < raw.length() ? raw.charAt(i + 1) : ' ';
                if (next == '0') {
                    token.append('~');
                } else if (next == '1') {
                    token.append('/');
                } else {
                    throw badPointer();
                }
                i++;
            }
            tokens.add(token.toString());
        }
        return tokens;
    }

    /**
     * Whether Jackson would read the body as UTF-16 or UTF-32: those start with a byte order mark (first byte
     * 0xFE or 0xFF) or have a zero byte among the first four. UTF-8 JSON has neither: 0xFE and 0xFF never occur in
     * UTF-8, and a zero character must be escaped.
     */
    private static boolean utf16Or32(byte[] body) {
        if (body.length > 0 && (body[0] == (byte) 0xFE || body[0] == (byte) 0xFF)) {
            return true;
        }
        for (int i = 0; i < Math.min(4, body.length); i++) {
            if (body[i] == 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * Moves the parser from the root value's first token to the first token of the value at {@code path}.
     * Returns false when there is no such value; the parser then stands inside the document, and
     * {@link #endsAfterRootValue} reads the rest.
     */
    private static boolean descend(JsonParser parser, List<String> path) {
        for (String token : path) {
            JsonToken current = parser.currentToken();
            if (current == JsonToken.START_OBJECT) {
                if (!enterMember(parser, token)) {
                    return false;
                }
            } else if (current == JsonToken.START_ARRAY) {
                if (!enterElement(parser, token)) {
                    return false;
                }
            } else {
                return false;
            }
        }
        return true;
    }

    private static boolean enterMember(JsonParser parser, String name) {
        while (parser.nextToken() == JsonToken.PROPERTY_NAME) {
            boolean match = name.equals(parser.currentName());
            parser.nextToken();
            if (match) {
                return true;
            }
            parser.skipChildren();
        }
        return false;
    }

    private static boolean enterElement(JsonParser parser, String token) {
        if (!ARRAY_INDEX.matcher(token).matches()) {
            return false;
        }
        long index = Long.parseLong(token);
        long position = 0;
        while (nextElement(parser)) {
            if (position == index) {
                return true;
            }
            parser.skipChildren();
            position++;
        }
        return false;
    }

    /**
     * Moves to the next element of the array the parser is in. False at the end of the array, and at the end of the
     * input (Jackson throws there first; {@link #endsAfterRootValue} would then report the body as not JSON).
     */
    private static boolean nextElement(JsonParser parser) {
        JsonToken token = parser.nextToken();
        return token != JsonToken.END_ARRAY && token != null;
    }

    /** Reads to the end of the root value and returns whether nothing but whitespace follows it. */
    private static boolean endsAfterRootValue(JsonParser parser) {
        parser.skipChildren();
        while (!parser.streamReadContext().inRoot()) {
            if (parser.nextToken() == null) {
                return false;
            }
        }
        return parser.nextToken() == null;
    }

    private static Result invalid(String reason, Integer itemCount) {
        return new Result(false, "invalid: " + reason, itemCount);
    }

    private static IllegalArgumentException badPointer() {
        return new IllegalArgumentException(
                "witnyx.archiver.sources: items-pointer must be a JSON Pointer (RFC 6901)");
    }
}
