package com.witnyx.cloud.json;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * RFC 8785 JSON Canonicalization Scheme (JCS), restricted by ruling 5 to a value model without floats:
 * {@code Map<String, ?>} (any order), {@code List<?>}, {@code String}, {@code Integer}, {@code Long} whose
 * absolute value is at most 2^53 - 1, {@code Boolean} and {@code null}. Within that model the output equals JCS
 * output: object keys sorted by UTF-16 code units ({@link String#compareTo}), no whitespace, integers in plain
 * decimal, and strings escaped exactly as JCS says. Everything else is refused, as is nesting deeper than
 * {@value #MAX_DEPTH} levels. {@link #parse} reads strict JSON (RFC 8259) back into the same model.
 * Error messages name the problem and an offset, never the input, which may be outside text.
 */
public final class CanonicalJson {

    private static final long MAX_SAFE_INTEGER = 9_007_199_254_740_991L;
    private static final int MAX_DEPTH = 128;
    private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();

    private CanonicalJson() {
    }

    /** The RFC 8785 text of {@code value}; {@link IllegalArgumentException} for anything outside the model. */
    public static String canonicalize(Object value) {
        StringBuilder out = new StringBuilder();
        write(value, out, 0);
        return out.toString();
    }

    /** {@link #canonicalize} in UTF-8, the bytes that get hashed. */
    public static byte[] canonicalBytes(Object value) {
        return canonicalize(value).getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Parses strict JSON into the value model: objects become {@link LinkedHashMap} in document order, arrays
     * {@link ArrayList}, integers {@link Long}. Refuses fractions, exponents, integers outside {@code long},
     * duplicate keys, unpaired surrogates, trailing content and malformed JSON.
     */
    public static Object parse(String json) {
        return new Parser(json).document();
    }

    private static void write(Object value, StringBuilder out, int depth) {
        switch (value) {
            case null -> out.append("null");
            case String s -> writeString(s, out);
            case Boolean b -> out.append(b.booleanValue());
            case Integer i -> writeInteger(i, out);
            case Long l -> writeInteger(l, out);
            case Map<?, ?> map -> writeObject(map, out, depth + 1);
            case List<?> list -> writeArray(list, out, depth + 1);
            default -> throw new IllegalArgumentException("unsupported type " + value.getClass().getName());
        }
    }

    private static void writeInteger(long n, StringBuilder out) {
        if (n > MAX_SAFE_INTEGER || n < -MAX_SAFE_INTEGER) {
            throw new IllegalArgumentException("integer outside +/-" + MAX_SAFE_INTEGER);
        }
        out.append(n);
    }

    private static void writeObject(Map<?, ?> map, StringBuilder out, int depth) {
        checkDepth(depth);
        List<String> keys = new ArrayList<>(map.size());
        for (Object key : map.keySet()) {
            if (!(key instanceof String s)) {
                throw new IllegalArgumentException("map key is not a string");
            }
            keys.add(s);
        }
        keys.sort(null);
        out.append('{');
        for (int i = 0; i < keys.size(); i++) {
            if (i > 0) {
                out.append(',');
            }
            writeString(keys.get(i), out);
            out.append(':');
            write(map.get(keys.get(i)), out, depth);
        }
        out.append('}');
    }

    private static void writeArray(List<?> list, StringBuilder out, int depth) {
        checkDepth(depth);
        out.append('[');
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) {
                out.append(',');
            }
            write(list.get(i), out, depth);
        }
        out.append(']');
    }

    private static void checkDepth(int depth) {
        if (depth > MAX_DEPTH) {
            throw new IllegalArgumentException("nesting deeper than " + MAX_DEPTH + " levels");
        }
    }

    /** RFC 8785 section 3.2.2.2. The JSON escape for other control characters is built from '\\', 'u', hex. */
    private static void writeString(String s, StringBuilder out) {
        out.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append('\\').append('"');
                case '\\' -> out.append('\\').append('\\');
                case '\b' -> out.append('\\').append('b');
                case '\t' -> out.append('\\').append('t');
                case '\n' -> out.append('\\').append('n');
                case '\f' -> out.append('\\').append('f');
                case '\r' -> out.append('\\').append('r');
                default -> {
                    if (c < 0x20) {
                        out.append('\\').append('u').append('0').append('0')
                                .append(HEX_DIGITS[c >> 4]).append(HEX_DIGITS[c & 0xF]);
                    } else if (Character.isHighSurrogate(c)
                            && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
                        out.append(c).append(s.charAt(++i));
                    } else if (Character.isSurrogate(c)) {
                        throw new IllegalArgumentException("unpaired surrogate in string");
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
    }

    /** A strict RFC 8259 recursive-descent parser over one string. */
    private static final class Parser {

        private final String text;
        private int pos;

        Parser(String text) {
            this.text = text;
        }

        Object document() {
            skipWhitespace();
            Object value = value(0);
            skipWhitespace();
            if (pos != text.length()) {
                throw error("trailing content");
            }
            return value;
        }

        private Object value(int depth) {
            if (pos >= text.length()) {
                throw malformed();
            }
            char c = text.charAt(pos);
            return switch (c) {
                case '{' -> object(depth + 1);
                case '[' -> array(depth + 1);
                case '"' -> string();
                case 't' -> literal("true", Boolean.TRUE);
                case 'f' -> literal("false", Boolean.FALSE);
                case 'n' -> literal("null", null);
                default -> {
                    if (c == '-' || isDigit(c)) {
                        yield number();
                    }
                    throw malformed();
                }
            };
        }

        private Map<String, Object> object(int depth) {
            checkParseDepth(depth);
            pos++;
            Map<String, Object> map = new LinkedHashMap<>();
            skipWhitespace();
            if (at('}')) {
                pos++;
                return map;
            }
            while (true) {
                skipWhitespace();
                if (!at('"')) {
                    throw malformed();
                }
                int keyStart = pos;
                String key = string();
                if (map.containsKey(key)) {
                    pos = keyStart;
                    throw error("duplicate key");
                }
                skipWhitespace();
                if (!at(':')) {
                    throw malformed();
                }
                pos++;
                skipWhitespace();
                map.put(key, value(depth));
                skipWhitespace();
                if (at(',')) {
                    pos++;
                } else if (at('}')) {
                    pos++;
                    return map;
                } else {
                    throw malformed();
                }
            }
        }

        private List<Object> array(int depth) {
            checkParseDepth(depth);
            pos++;
            List<Object> list = new ArrayList<>();
            skipWhitespace();
            if (at(']')) {
                pos++;
                return list;
            }
            while (true) {
                skipWhitespace();
                list.add(value(depth));
                skipWhitespace();
                if (at(',')) {
                    pos++;
                } else if (at(']')) {
                    pos++;
                    return list;
                } else {
                    throw malformed();
                }
            }
        }

        private String string() {
            int start = pos;
            pos++;
            StringBuilder sb = new StringBuilder();
            while (true) {
                if (pos >= text.length()) {
                    throw malformed();
                }
                char c = text.charAt(pos);
                if (c == '"') {
                    pos++;
                    break;
                }
                if (c < 0x20) {
                    throw malformed();
                }
                pos++;
                if (c != '\\') {
                    sb.append(c);
                    continue;
                }
                if (pos >= text.length()) {
                    throw malformed();
                }
                char escape = text.charAt(pos++);
                switch (escape) {
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> sb.append(codeUnit());
                    default -> {
                        pos--;
                        throw malformed();
                    }
                }
            }
            String s = sb.toString();
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
                    i++;
                } else if (Character.isSurrogate(c)) {
                    pos = start;
                    throw error("unpaired surrogate");
                }
            }
            return s;
        }

        /** The four hex digits after a backslash and 'u'; either letter case, as RFC 8259 allows. */
        private char codeUnit() {
            if (pos + 4 > text.length()) {
                throw malformed();
            }
            int value = 0;
            for (int i = 0; i < 4; i++) {
                int digit = hexValue(text.charAt(pos));
                if (digit < 0) {
                    throw malformed();
                }
                value = value * 16 + digit;
                pos++;
            }
            return (char) value;
        }

        private Long number() {
            int start = pos;
            if (at('-')) {
                pos++;
            }
            if (pos >= text.length() || !isDigit(text.charAt(pos))) {
                throw malformed();
            }
            if (text.charAt(pos) == '0') {
                pos++;
                if (pos < text.length() && isDigit(text.charAt(pos))) {
                    throw malformed();
                }
            } else {
                while (pos < text.length() && isDigit(text.charAt(pos))) {
                    pos++;
                }
            }
            if (at('.')) {
                throw error("fraction not allowed");
            }
            if (at('e') || at('E')) {
                throw error("exponent not allowed");
            }
            try {
                return Long.parseLong(text, start, pos, 10);
            } catch (NumberFormatException e) {
                pos = start;
                throw error("integer outside the long range");
            }
        }

        private Object literal(String word, Object value) {
            if (!text.startsWith(word, pos)) {
                throw malformed();
            }
            pos += word.length();
            return value;
        }

        private void skipWhitespace() {
            while (pos < text.length()) {
                char c = text.charAt(pos);
                if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
                    return;
                }
                pos++;
            }
        }

        private boolean at(char c) {
            return pos < text.length() && text.charAt(pos) == c;
        }

        private void checkParseDepth(int depth) {
            if (depth > MAX_DEPTH) {
                throw error("nesting deeper than " + MAX_DEPTH + " levels");
            }
        }

        private IllegalArgumentException malformed() {
            return error("malformed JSON");
        }

        private IllegalArgumentException error(String problem) {
            return new IllegalArgumentException(problem + " at offset " + pos);
        }

        private static boolean isDigit(char c) {
            return c >= '0' && c <= '9';
        }

        private static int hexValue(char c) {
            if (c >= '0' && c <= '9') {
                return c - '0';
            }
            if (c >= 'a' && c <= 'f') {
                return c - 'a' + 10;
            }
            if (c >= 'A' && c <= 'F') {
                return c - 'A' + 10;
            }
            return -1;
        }
    }
}
