package com.witnyx.cloud.json;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * RFC 8785 (JCS) restricted to ruling 5's value model. Every expected output was cross-checked once against an
 * independent Python implementation: {@code json.dumps(value, ensure_ascii=False, separators=(',', ':'))} with
 * object keys sorted by {@code key.encode('utf-16-be')}. The reference vectors come from the RFC's own examples
 * and from the RFC author's test data (github.com/cyberphone/json-canonicalization, testdata/).
 * Non-ASCII characters are built from numeric code points, and the JSON escape "backslash u" from two pieces,
 * so no source line holds an invisible character or that escape.
 */
class CanonicalJsonTest {

    /** A backslash followed by the letter u, kept apart in the source. */
    private static final String U = "\\" + "u";

    private static String cp(int codePoint) {
        return new String(Character.toChars(codePoint));
    }

    /** An object in the given (document) order; values may be null. */
    private static Map<String, Object> obj(Object... keysAndValues) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i < keysAndValues.length; i += 2) {
            map.put((String) keysAndValues[i], keysAndValues[i + 1]);
        }
        return map;
    }

    private static String canonical(Object value) {
        return CanonicalJson.canonicalize(value);
    }

    // ---- canonicalize: sorting and the reference vectors ----

    @Test
    void sortsKeysByUtf16CodeUnitsAsInRfc8785Section323() {
        Map<String, Object> input = obj(
                cp(0x20AC), "Euro Sign",
                cp(0x000D), "Carriage Return",
                cp(0xFB33), "Hebrew Letter Dalet With Dagesh",
                "1", "One",
                cp(0x1F600), "Emoji: Grinning Face",
                cp(0x0080), "Control",
                cp(0x00F6), "Latin Small Letter O With Diaeresis");

        assertThat(canonical(input)).isEqualTo("{"
                + "\"\\r\":\"Carriage Return\","
                + "\"1\":\"One\","
                + "\"" + cp(0x0080) + "\":\"Control\","
                + "\"" + cp(0x00F6) + "\":\"Latin Small Letter O With Diaeresis\","
                + "\"" + cp(0x20AC) + "\":\"Euro Sign\","
                + "\"" + cp(0x1F600) + "\":\"Emoji: Grinning Face\","
                + "\"" + cp(0xFB33) + "\":\"Hebrew Letter Dalet With Dagesh\""
                + "}");
    }

    @Test
    void sortsKeysTheSameWayWhateverTheMapImplementation() {
        Map<String, Object> hashed = new HashMap<>(obj("b", 1, "a", 2, "aa", 3, "", 4, "ab", 5));
        assertThat(canonical(hashed)).isEqualTo("{\"\":4,\"a\":2,\"aa\":3,\"ab\":5,\"b\":1}");
    }

    /** RFC 8785 section 3.2.2's sample and section 3.2.3's result, without the numbers (ruling 5 has no floats). */
    @Test
    void matchesTheRfc8785SampleWithoutItsNumbers() {
        String string = cp(0x20AC) + "$" + cp(0x000F) + cp(0x000A) + "A'B\"\\\\\"/";
        Map<String, Object> input = obj("string", string, "literals", Arrays.asList(null, true, false));

        assertThat(canonical(input)).isEqualTo("{\"literals\":[null,true,false],\"string\":\""
                + cp(0x20AC) + "$" + U + "000f" + "\\n" + "A'B" + "\\\"" + "\\\\\\\\" + "\\\"" + "/" + "\"}");
    }

    @Test
    void parsingTheRfc8785SampleTextGivesTheSameCanonicalText() {
        String text = "{\n"
                + "  \"string\": \"" + U + "20ac$" + U + "000F" + U + "000aA'" + U + "0042" + U + "0022" + U + "005c"
                + "\\\\" + "\\\"" + "\\/" + "\",\n"
                + "  \"literals\": [null, true, false]\n"
                + "}";

        assertThat(canonical(CanonicalJson.parse(text))).isEqualTo("{\"literals\":[null,true,false],\"string\":\""
                + cp(0x20AC) + "$" + U + "000f" + "\\n" + "A'B" + "\\\"" + "\\\\\\\\" + "\\\"" + "/" + "\"}");
    }

    @Test
    void matchesReferenceVectorArrays() {
        Object input = List.of(56, obj("d", true, "10", null, "1", List.of()));
        assertThat(canonical(input)).isEqualTo("[56,{\"1\":[],\"10\":null,\"d\":true}]");
    }

    @Test
    void matchesReferenceVectorFrench() {
        Object input = obj(
                "peach", "This sorting order",
                "p" + cp(0xE9) + "ch" + cp(0xE9), "is wrong according to French",
                "p" + cp(0xEA) + "che", "but canonicalization MUST",
                "sin", "ignore locale");
        assertThat(canonical(input)).isEqualTo("{"
                + "\"peach\":\"This sorting order\","
                + "\"p" + cp(0xE9) + "ch" + cp(0xE9) + "\":\"is wrong according to French\","
                + "\"p" + cp(0xEA) + "che\":\"but canonicalization MUST\","
                + "\"sin\":\"ignore locale\"}");
    }

    /** The reference input has {@code 56.0}; ruling 5's model writes that number as the integer 56. */
    @Test
    void matchesReferenceVectorStructures() {
        Object input = obj(
                "1", obj("f", obj("f", "hi", "F", 5), cp(0x0A), 56),
                "10", obj(),
                "", "empty",
                "a", obj(),
                "111", List.of(obj("e", "yes", "E", "no")),
                "A", obj());
        assertThat(canonical(input)).isEqualTo(
                "{\"\":\"empty\",\"1\":{\"\\n\":56,\"f\":{\"F\":5,\"f\":\"hi\"}},\"10\":{},"
                        + "\"111\":[{\"E\":\"no\",\"e\":\"yes\"}],\"A\":{},\"a\":{}}");
    }

    @Test
    void matchesReferenceVectorUnicodeWithoutNormalising() {
        Object input = obj("Unnormalized Unicode", "A" + cp(0x030A));
        assertThat(canonical(input)).isEqualTo("{\"Unnormalized Unicode\":\"A" + cp(0x030A) + "\"}");
    }

    @Test
    void matchesReferenceVectorWeird() {
        Object input = obj(
                cp(0x20AC), "Euro Sign",
                cp(0x0D), "Carriage Return",
                cp(0x0A), "Newline",
                "1", "One",
                cp(0x80), "Control" + cp(0x7F),
                cp(0x1F602), "Smiley",
                cp(0xF6), "Latin Small Letter O With Diaeresis",
                cp(0xFB33), "Hebrew Letter Dalet With Dagesh",
                "</script>", "Browser Challenge");
        assertThat(canonical(input)).isEqualTo(WEIRD_OUTPUT);
    }

    @Test
    void parsingTheWeirdReferenceTextGivesTheReferenceOutput() {
        String text = "{\n"
                + "  \"" + U + "20ac\": \"Euro Sign\",\n"
                + "  \"\\r\": \"Carriage Return\",\n"
                + "  \"" + U + "000a\": \"Newline\",\n"
                + "  \"1\": \"One\",\n"
                + "  \"" + U + "0080\": \"Control" + U + "007f\",\n"
                + "  \"" + U + "d83d" + U + "de02\": \"Smiley\",\n"
                + "  \"" + U + "00f6\": \"Latin Small Letter O With Diaeresis\",\n"
                + "  \"" + U + "fb33\": \"Hebrew Letter Dalet With Dagesh\",\n"
                + "  \"</script>\": \"Browser Challenge\"\n"
                + "}\n";
        assertThat(canonical(CanonicalJson.parse(text))).isEqualTo(WEIRD_OUTPUT);
    }

    private static final String WEIRD_OUTPUT = "{"
            + "\"\\n\":\"Newline\","
            + "\"\\r\":\"Carriage Return\","
            + "\"1\":\"One\","
            + "\"</script>\":\"Browser Challenge\","
            + "\"" + cp(0x80) + "\":\"Control" + cp(0x7F) + "\","
            + "\"" + cp(0xF6) + "\":\"Latin Small Letter O With Diaeresis\","
            + "\"" + cp(0x20AC) + "\":\"Euro Sign\","
            + "\"" + cp(0x1F602) + "\":\"Smiley\","
            + "\"" + cp(0xFB33) + "\":\"Hebrew Letter Dalet With Dagesh\""
            + "}";

    // ---- canonicalize: strings, numbers, literals ----

    static Stream<Arguments> escapedCodeUnits() {
        return Stream.of(
                Arguments.of(0x00, U + "0000"), Arguments.of(0x01, U + "0001"), Arguments.of(0x02, U + "0002"),
                Arguments.of(0x03, U + "0003"), Arguments.of(0x04, U + "0004"), Arguments.of(0x05, U + "0005"),
                Arguments.of(0x06, U + "0006"), Arguments.of(0x07, U + "0007"), Arguments.of(0x08, "\\b"),
                Arguments.of(0x09, "\\t"), Arguments.of(0x0A, "\\n"), Arguments.of(0x0B, U + "000b"),
                Arguments.of(0x0C, "\\f"), Arguments.of(0x0D, "\\r"), Arguments.of(0x0E, U + "000e"),
                Arguments.of(0x0F, U + "000f"), Arguments.of(0x10, U + "0010"), Arguments.of(0x11, U + "0011"),
                Arguments.of(0x12, U + "0012"), Arguments.of(0x13, U + "0013"), Arguments.of(0x14, U + "0014"),
                Arguments.of(0x15, U + "0015"), Arguments.of(0x16, U + "0016"), Arguments.of(0x17, U + "0017"),
                Arguments.of(0x18, U + "0018"), Arguments.of(0x19, U + "0019"), Arguments.of(0x1A, U + "001a"),
                Arguments.of(0x1B, U + "001b"), Arguments.of(0x1C, U + "001c"), Arguments.of(0x1D, U + "001d"),
                Arguments.of(0x1E, U + "001e"), Arguments.of(0x1F, U + "001f"),
                Arguments.of(0x22, "\\\""), Arguments.of(0x5C, "\\\\"));
    }

    @ParameterizedTest(name = "code point {0}")
    @MethodSource("escapedCodeUnits")
    void escapesQuoteBackslashAndControlCharactersExactlyAsJcs(int codeUnit, String escape) {
        assertThat(canonical("a" + cp(codeUnit) + "z")).isEqualTo("\"a" + escape + "z\"");
    }

    @ParameterizedTest(name = "code point {0}")
    @ValueSource(ints = {0x20, 0x27, 0x2F, 0x3C, 0x41, 0x7F, 0x80, 0x9F, 0xA0, 0xE9, 0x2028, 0x2029, 0xFEFF, 0x1F600})
    void writesEveryOtherCharacterAsItself(int codePoint) {
        assertThat(canonical("a" + cp(codePoint) + "z")).isEqualTo("\"a" + cp(codePoint) + "z\"");
    }

    @Test
    void writesIntegersAsPlainDecimals() {
        Object input = List.of(0, 1, -1, 42L, Integer.MIN_VALUE, Integer.MAX_VALUE,
                9007199254740991L, -9007199254740991L);
        assertThat(canonical(input))
                .isEqualTo("[0,1,-1,42,-2147483648,2147483647,9007199254740991,-9007199254740991]");
    }

    @Test
    void writesLiteralsEmptyContainersAndTopLevelScalars() {
        assertThat(canonical(Arrays.asList(null, true, false, List.of(), Map.of(), "")))
                .isEqualTo("[null,true,false,[],{},\"\"]");
        assertThat(canonical(null)).isEqualTo("null");
        assertThat(canonical("x")).isEqualTo("\"x\"");
        assertThat(canonical(7)).isEqualTo("7");
    }

    @Test
    void canonicalBytesAreTheUtf8EncodingOfTheText() {
        Object input = obj("k", cp(0xE9) + cp(0x1F600));
        assertThat(CanonicalJson.canonicalBytes(input))
                .isEqualTo(canonical(input).getBytes(StandardCharsets.UTF_8))
                .isEqualTo(new byte[] {'{', '"', 'k', '"', ':', '"', (byte) 0xC3, (byte) 0xA9,
                        (byte) 0xF0, (byte) 0x9F, (byte) 0x98, (byte) 0x80, '"', '}'});
    }

    // ---- canonicalize: refusals ----

    static Stream<Object> valuesOutsideTheModel() {
        return Stream.of(1.5d, 1.0d, 1.0f, BigDecimal.ONE, BigInteger.ONE, (short) 1, (byte) 1, 'c',
                new Object(), new int[] {1}, Optional.empty(), Set.of("a"));
    }

    @ParameterizedTest
    @MethodSource("valuesOutsideTheModel")
    void refusesTypesOutsideTheValueModel(Object value) {
        assertThatThrownBy(() -> canonical(value))
                .isInstanceOf(IllegalArgumentException.class).hasMessageStartingWith("unsupported type");
        assertThatThrownBy(() -> canonical(List.of(value)))
                .isInstanceOf(IllegalArgumentException.class).hasMessageStartingWith("unsupported type");
        assertThatThrownBy(() -> canonical(obj("a", value)))
                .isInstanceOf(IllegalArgumentException.class).hasMessageStartingWith("unsupported type");
    }

    @ParameterizedTest
    @ValueSource(longs = {9007199254740992L, -9007199254740992L, Long.MAX_VALUE, Long.MIN_VALUE})
    void refusesIntegersBeyondTwoToThe53MinusOne(long value) {
        assertThatThrownBy(() -> canonical(List.of(value)))
                .isInstanceOf(IllegalArgumentException.class).hasMessageStartingWith("integer outside");
    }

    @Test
    void refusesMapKeysThatAreNotStrings() {
        Map<Object, Object> numberKey = Map.of(1, "a");
        Map<Object, Object> nullKey = new HashMap<>();
        nullKey.put(null, "a");

        assertThatThrownBy(() -> canonical(numberKey))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("map key is not a string");
        assertThatThrownBy(() -> canonical(nullKey))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("map key is not a string");
    }

    static Stream<String> unpairedSurrogates() {
        return Stream.of(
                "" + (char) 0xD800,
                "" + (char) 0xDC00,
                "a" + (char) 0xD83D,
                "" + (char) 0xDE00 + (char) 0xD83D,
                (char) 0xD83D + "a" + (char) 0xDE00);
    }

    @ParameterizedTest
    @MethodSource("unpairedSurrogates")
    void refusesStringsWithAnUnpairedSurrogate(String text) {
        assertThatThrownBy(() -> canonical(text))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unpaired surrogate in string");
        assertThatThrownBy(() -> canonical(obj(text, 1)))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("unpaired surrogate in string");
    }

    @Test
    void acceptsNesting128DeepAndRefusesDeeper() {
        assertThat(canonical(nestedLists(128))).isEqualTo("[".repeat(128) + "]".repeat(128));
        assertThatThrownBy(() -> canonical(nestedLists(129)))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("nesting deeper than 128 levels");
    }

    @Test
    void refusesAListThatContainsItself() {
        List<Object> loop = new ArrayList<>();
        loop.add(loop);
        assertThatThrownBy(() -> canonical(loop))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("nesting deeper than 128 levels");
    }

    private static Object nestedLists(int depth) {
        Object value = List.of();
        for (int i = 1; i < depth; i++) {
            value = List.of(value);
        }
        return value;
    }

    // ---- parse ----

    @Test
    void parsesObjectsInDocumentOrderIntoLinkedHashMaps() {
        Object parsed = CanonicalJson.parse("{\"b\":1,\"a\":{\"z\":true,\"y\":false},\"c\":null}");

        assertThat(parsed).isInstanceOf(LinkedHashMap.class);
        Map<?, ?> map = (Map<?, ?>) parsed;
        assertThat(new ArrayList<Object>(map.keySet())).containsExactly("b", "a", "c");
        assertThat(new ArrayList<Object>(((Map<?, ?>) map.get("a")).keySet())).containsExactly("z", "y");
        assertThat(map.get("c")).isNull();
        assertThat(map.containsKey("c")).isTrue();
    }

    @Test
    void parsesArraysIntoArrayListsAndIntegersIntoLongs() {
        Object parsed = CanonicalJson.parse("[1,-2,\"x\",[],{}]");

        assertThat(parsed).isInstanceOf(ArrayList.class);
        List<?> list = (List<?>) parsed;
        assertThat(new ArrayList<Object>(list)).containsExactly(1L, -2L, "x", List.of(), Map.of());
        assertThat(list.get(0)).isInstanceOf(Long.class);
        assertThat(list.get(3)).isInstanceOf(ArrayList.class);
        assertThat(list.get(4)).isInstanceOf(LinkedHashMap.class);
    }

    @Test
    void parsesLiteralsAndTopLevelScalars() {
        assertThat(CanonicalJson.parse("null")).isNull();
        assertThat(CanonicalJson.parse("true")).isEqualTo(true);
        assertThat(CanonicalJson.parse("false")).isEqualTo(false);
        assertThat(CanonicalJson.parse("\"x\"")).isEqualTo("x");
        assertThat(CanonicalJson.parse("-0")).isEqualTo(0L);
        assertThat(CanonicalJson.parse("9223372036854775807")).isEqualTo(Long.MAX_VALUE);
        assertThat(CanonicalJson.parse("-9223372036854775808")).isEqualTo(Long.MIN_VALUE);
    }

    @Test
    void decodesEveryEscape() {
        String text = "\"" + "\\\"" + "\\\\" + "\\/" + "\\b" + "\\f" + "\\n" + "\\r" + "\\t"
                + U + "00e9" + U + "00C9" + U + "D83D" + U + "de00" + "\"";
        assertThat(CanonicalJson.parse(text)).isEqualTo("\"\\/" + cp(0x08) + cp(0x0C) + cp(0x0A) + cp(0x0D)
                + cp(0x09) + cp(0xE9) + cp(0xC9) + cp(0x1F600));
    }

    @Test
    void skipsJsonWhitespaceBetweenTokens() {
        Object parsed = CanonicalJson.parse(" \t\r\n{ \"a\" :\n[ 1 ,\t2 ] , \"b\" : { } }\n ");
        assertThat(canonical(parsed)).isEqualTo("{\"a\":[1,2],\"b\":{}}");
    }

    @ParameterizedTest
    @ValueSource(strings = {"1.5", "[1.0]", "0.0", "{\"a\":-2.5}"})
    void refusesFractions(String text) {
        assertThatThrownBy(() -> CanonicalJson.parse(text))
                .isInstanceOf(IllegalArgumentException.class).hasMessageStartingWith("fraction");
    }

    @ParameterizedTest
    @ValueSource(strings = {"1e3", "1E3", "2e-3", "[5E+2]"})
    void refusesExponents(String text) {
        assertThatThrownBy(() -> CanonicalJson.parse(text))
                .isInstanceOf(IllegalArgumentException.class).hasMessageStartingWith("exponent");
    }

    @ParameterizedTest
    @ValueSource(strings = {"9223372036854775808", "-9223372036854775809", "[99999999999999999999]"})
    void refusesIntegersOutsideTheLongRange(String text) {
        assertThatThrownBy(() -> CanonicalJson.parse(text))
                .isInstanceOf(IllegalArgumentException.class).hasMessageStartingWith("integer outside the long range");
    }

    static Stream<String> duplicateKeys() {
        return Stream.of("{\"a\":1,\"a\":2}", "{\"a\":{\"b\":1,\"b\":1}}", "{\"a\":1,\"" + U + "0061\":2}");
    }

    @ParameterizedTest
    @MethodSource("duplicateKeys")
    void refusesDuplicateKeys(String text) {
        assertThatThrownBy(() -> CanonicalJson.parse(text))
                .isInstanceOf(IllegalArgumentException.class).hasMessageStartingWith("duplicate key");
    }

    @ParameterizedTest
    @ValueSource(strings = {"{} {}", "1 2", "null x", "[]]", "\"a\"\"b\"", "true1"})
    void refusesTrailingContent(String text) {
        assertThatThrownBy(() -> CanonicalJson.parse(text))
                .isInstanceOf(IllegalArgumentException.class).hasMessageStartingWith("trailing content");
    }

    static Stream<String> malformedTexts() {
        return Stream.of("", "   ", "{", "[", "]", "}", "[1,]", "[,1]", "{\"a\":1,}", "{\"a\"}", "{\"a\" 1}",
                "{a:1}", "{1:1}", "'a'", "01", "-01", "-", "+1", "-a", "[1 2]", "\"abc", "\"a\\x\"", "\"a\\",
                "\"" + U + "12\"", "\"" + U + "zzzz\"", "NaN", "Infinity", "tru", "nul", "fals",
                "\"a" + cp(0x01) + "\"", "\"a" + cp(0x0A) + "\"", cp(0xFEFF) + "{}", cp(0x0C) + "1",
                cp(0xA0) + "1");
    }

    @ParameterizedTest
    @MethodSource("malformedTexts")
    void refusesMalformedJson(String text) {
        assertThatThrownBy(() -> CanonicalJson.parse(text))
                .isInstanceOf(IllegalArgumentException.class).hasMessageStartingWith("malformed JSON");
    }

    static Stream<String> unpairedSurrogateEscapes() {
        return Stream.of("\"" + U + "D800\"", "\"" + U + "DE00" + U + "D83D\"", "{\"" + U + "dc00\":1}");
    }

    @ParameterizedTest
    @MethodSource("unpairedSurrogateEscapes")
    void refusesUnpairedSurrogateEscapes(String text) {
        assertThatThrownBy(() -> CanonicalJson.parse(text))
                .isInstanceOf(IllegalArgumentException.class).hasMessageStartingWith("unpaired surrogate");
    }

    @Test
    void parseAcceptsNesting128DeepAndRefusesDeeper() {
        assertThat(CanonicalJson.parse("[".repeat(128) + "]".repeat(128))).isEqualTo(nestedLists(128));
        assertThatThrownBy(() -> CanonicalJson.parse("[".repeat(129) + "]".repeat(129)))
                .isInstanceOf(IllegalArgumentException.class).hasMessageStartingWith("nesting deeper than 128 levels");
    }

    @Test
    void errorMessagesNameTheProblemAndOffsetButNeverQuoteTheInput() {
        assertThatThrownBy(() -> CanonicalJson.parse("[1.5]")).hasMessage("fraction not allowed at offset 2");
        assertThatThrownBy(() -> CanonicalJson.parse("{} x")).hasMessage("trailing content at offset 3");
        String secret = "s3cr3t-feed-body";
        assertThatThrownBy(() -> CanonicalJson.parse("{\"" + secret + "\":1,\"" + secret + "\":2}"))
                .isInstanceOf(IllegalArgumentException.class).message().doesNotContain(secret);
        assertThatThrownBy(() -> CanonicalJson.parse("[\"" + secret + "\" " + secret + "]"))
                .isInstanceOf(IllegalArgumentException.class).message().doesNotContain(secret);
    }

    // ---- round trip ----

    static Stream<Object> roundTripValues() {
        StringBuilder controls = new StringBuilder();
        for (int c = 0; c < 0x20; c++) {
            controls.append((char) c);
        }
        return Stream.of(
                obj(cp(0x20AC), "Euro Sign", cp(0x0D), "Carriage Return", cp(0xFB33), "Dalet", "1", "One",
                        cp(0x1F600), "Grinning", cp(0x80), "Control", cp(0xF6), "o"),
                obj("s", controls + "\"\\/" + cp(0x7F) + cp(0x2028) + cp(0x1F602),
                        "n", List.of(0, -1, 9007199254740991L, -9007199254740991L),
                        "l", Arrays.asList(null, true, false),
                        "o", obj("", obj(), "x", List.of(List.of(), obj("k", "v")))),
                List.of(),
                "",
                42,
                Boolean.TRUE);
    }

    @ParameterizedTest
    @MethodSource("roundTripValues")
    void canonicalTextSurvivesParseAndCanonicalizeUnchanged(Object value) {
        String text = canonical(value);
        assertThat(canonical(CanonicalJson.parse(text))).isEqualTo(text);
    }
}
