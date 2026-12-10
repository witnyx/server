package com.witnyx.cloud.ingest;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class StrictJsonTest {

    /** JSON text written with single quotes, which are easier to read in Java. */
    private static byte[] json(String text) {
        return text.replace('\'', '"').getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void anObjectIsReadIntoATree() {
        JsonNode node = StrictJson.read(json("{'a': 1, 'b': {'c': ['x', null]}}"));

        assertThat(node.get("a").intValue()).isEqualTo(1);
        assertThat(node.get("b").get("c").get(0).stringValue()).isEqualTo("x");
        assertThat(node.get("b").get("c").get(1).isNull()).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"[]", "'text'", "42", "true", "null", "  {}  \n"})
    void anyOneJsonValueIsRead(String text) {
        assertThat(StrictJson.read(json(text))).isNotNull();
    }

    @Test
    void aLeadingUtf8ByteOrderMarkIsSkipped() {
        byte[] withMark = {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF, '{', '}'};

        assertThat(StrictJson.read(withMark).isObject()).isTrue();
    }

    @Test
    void theSameNameInTwoObjectsIsNotADuplicate() {
        JsonNode node = StrictJson.read(json("{'a': {'name': 1}, 'b': {'name': 2}}"));

        assertThat(node.get("b").get("name").intValue()).isEqualTo(2);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{'a': 1, 'a': 1}",
            "{'a': 1, 'b': 2, 'a': 3}",
            "{'gaps': [{'reason': 'other', 'reason': 'network'}]}",
            "[{'x': {'y': {'z': 1, 'z': 2}}}]"})
    void aDuplicateMemberAnywhereIsRefused(String text) {
        assertThatThrownBy(() -> StrictJson.read(json(text)))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("duplicate member");
    }

    /** Each is refused as "not json", and Jackson's message, which would quote the input, is not passed on. */
    @ParameterizedTest
    @ValueSource(strings = {
            "", "   ", "{", "{'a': 1,}", "{'a': 1} {}", "{'a': 1} x", "{} // comment", "{'a': NaN}",
            "{'a': 01}", "{a: 1}", "{'a': 'unterminated}", "secret-token", "{'a': 1, 'a': }"})
    void anythingButOneStrictJsonValueIsNotJson(String text) {
        assertThatThrownBy(() -> StrictJson.read(json(text)))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("not json");
    }

    @Test
    void singleQuotedStringsAreNotJson() {
        assertThatThrownBy(() -> StrictJson.read("{'a': 1}".getBytes(StandardCharsets.UTF_8)))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("not json");
    }

    @ParameterizedTest
    @ValueSource(strings = {"UTF-16", "UTF-16BE", "UTF-16LE", "UTF-32BE", "UTF-32LE"})
    void utf16AndUtf32AreRefusedThoughJacksonWouldReadThem(String charset) {
        byte[] encoded = "{\"a\": 1}".getBytes(Charset.forName(charset));

        assertThatThrownBy(() -> StrictJson.read(encoded))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("not json");
    }

    @Test
    void malformedUtf8IsNotJson() {
        byte[] text = {'{', '"', 'a', '"', ':', '"', (byte) 0xC3, (byte) 0x28, '"', '}'};

        assertThatThrownBy(() -> StrictJson.read(text))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("not json");
    }

    @Test
    void nestingBeyondJacksonsDefaultLimitIsNotJson() {
        String deep = "[".repeat(5000) + "]".repeat(5000);

        assertThatThrownBy(() -> StrictJson.read(json(deep)))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("not json");
    }
}
