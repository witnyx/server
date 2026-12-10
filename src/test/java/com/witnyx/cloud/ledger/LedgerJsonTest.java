package com.witnyx.cloud.ledger;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

/** How the ledger reads a stored document: strict JSON in UTF-8, and no duplicate members (ruling 15). */
class LedgerJsonTest {

    private static final String SECRET = "SECRET-FEED-TEXT";

    @Test
    void everyRejectionHasItsFixedReason() {
        assertThat(Rejection.values()).extracting(Rejection::reason).containsExactly(
                "not json", "duplicate member", "unexpected shape", "snapshot not ok", "missing artefact");
        assertThat(new LedgerRejectedException(Rejection.UNEXPECTED_SHAPE))
                .hasMessage("unexpected shape")
                .hasNoCause()
                .extracting(LedgerRejectedException::rejection).isEqualTo(Rejection.UNEXPECTED_SHAPE);
    }

    @Test
    void anObjectIsReadAsATree() throws LedgerRejectedException {
        JsonNode node = LedgerJson.read(utf8("{\"vulnerabilities\":[{\"cveID\":\"CVE-2021-44228\"}],\"count\":1}"));

        assertThat(node.isObject()).isTrue();
        assertThat(node.get("vulnerabilities").get(0).get("cveID").stringValue()).isEqualTo("CVE-2021-44228");
        assertThat(node.get("count").intValue()).isOne();
    }

    @ParameterizedTest
    @ValueSource(strings = {"[]", "[1, 2]", "\"text\"", "42", "true", "null", "  {\"a\": {\"b\": [null]}}\r\n\t "})
    void anyOneJsonValueWithWhitespaceAroundItIsRead(String json) throws LedgerRejectedException {
        assertThat(LedgerJson.read(utf8(json))).isNotNull();
    }

    @Test
    void aLeadingUtf8ByteOrderMarkIsSkipped() throws LedgerRejectedException {
        byte[] json = concat(new byte[] {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF}, utf8("{\"a\":1}"));

        assertThat(LedgerJson.read(json).get("a").intValue()).isOne();
    }

    @Test
    void textBeyondAsciiIsReadFromUtf8() throws LedgerRejectedException {
        String text = "Bez" + (char) 0x00E9 + "ier " + new String(Character.toChars(0x1F600));

        assertThat(LedgerJson.read(utf8("{\"a\":\"" + text + "\"}")).get("a").stringValue()).isEqualTo(text);
    }

    @Test
    void theSameMemberNameInDifferentObjectsIsNotADuplicate() throws LedgerRejectedException {
        JsonNode node = LedgerJson.read(utf8("[{\"cveID\":\"CVE-1\"},{\"cveID\":\"CVE-2\"},{\"a\":{\"cveID\":3}}]"));

        assertThat(node.size()).isEqualTo(3);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"a\":1,\"a\":1}",
            "{\"a\":1,\"b\":2,\"a\":3}",
            "{\"vulnerabilities\":[{\"cveID\":\"CVE-2021-44228\",\"cveID\":\"CVE-2023-4966\"}]}",
            "[{\"x\":{\"y\":{\"z\":[{\"k\":1,\"k\":2}]}}}]",
            "{\"a\":null,\"a\":null}"})
    void aDuplicateMemberAnywhereIsRejectedAsDuplicateMember(String json) {
        assertThat(rejection(json)).isEqualTo(Rejection.DUPLICATE_MEMBER);
    }

    /** A duplicate in a document that is broken anyway is not JSON: the duplicate is not the only problem. */
    @Test
    void aDuplicateMemberInBrokenJsonIsNotJson() {
        assertThat(rejection("{\"a\":1,\"a\":2,")).isEqualTo(Rejection.NOT_JSON);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "   ",
            "{",
            "{\"a\":1",
            "{\"a\":1}x",
            "{\"a\":1} {\"b\":2}",
            "[1,2],",
            "[1,2,]",
            "{\"a\":1,}",
            "{'a':1}",
            "{a:1}",
            "/* comment */ {\"a\":1}",
            "{\"a\":1} // comment",
            "[NaN]",
            "[01]",
            "[\"tab\tinside\"]",
            "<html>SECRET-FEED-TEXT</html>"})
    void anythingButOneStrictJsonValueIsNotJson(String text) {
        assertThat(rejection(text)).isEqualTo(Rejection.NOT_JSON);
    }

    @ParameterizedTest
    @ValueSource(strings = {"UTF-16", "UTF-16BE", "UTF-16LE", "UTF-32BE", "UTF-32LE"})
    void utf16AndUtf32AreNotJsonEvenWhenJacksonCouldReadThem(String charset) {
        byte[] json = "{\"a\":1}".getBytes(Charset.forName(charset));

        assertThat(rejection(json)).isEqualTo(Rejection.NOT_JSON);
    }

    @Test
    void bytesThatAreNotUtf8AreNotJson() {
        byte[] json = concat(utf8("{\"a\":\""), new byte[] {(byte) 0xC3, (byte) 0x28}, utf8("\"}"));

        assertThat(rejection(json)).isEqualTo(Rejection.NOT_JSON);
    }

    /** Jackson's default limit: a nesting depth of at most 500. */
    @Test
    void nestingUpToJacksonsDefaultDepthIsReadAndDeeperIsNotJson() throws LedgerRejectedException {
        assertThat(LedgerJson.read(utf8("[".repeat(500) + "]".repeat(500)))).isNotNull();

        assertThat(rejection("[".repeat(501) + "]".repeat(501))).isEqualTo(Rejection.NOT_JSON);
    }

    @Test
    void theExceptionNeverCarriesTheDocumentOrJacksonsMessage() {
        String[] documents = {
                "{\"" + SECRET + "\":1,\"" + SECRET + "\":2}",
                "{\"a\":\"" + SECRET + "\"",
                SECRET};

        for (String document : documents) {
            LedgerRejectedException e = catchThrowableOfType(LedgerRejectedException.class,
                    () -> LedgerJson.read(utf8(document)));
            assertThat(e).isNotNull().hasNoCause();
            assertThat(e.getMessage()).isIn("not json", "duplicate member").doesNotContain(SECRET);
        }
    }

    private static Rejection rejection(String json) {
        return rejection(utf8(json));
    }

    private static Rejection rejection(byte[] json) {
        LedgerRejectedException e = catchThrowableOfType(LedgerRejectedException.class, () -> LedgerJson.read(json));
        assertThat(e).as("rejected").isNotNull();
        return e.rejection();
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] concat(byte[]... parts) {
        int length = 0;
        for (byte[] part : parts) {
            length += part.length;
        }
        byte[] all = new byte[length];
        int at = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, all, at, part.length);
            at += part.length;
        }
        return all;
    }
}
