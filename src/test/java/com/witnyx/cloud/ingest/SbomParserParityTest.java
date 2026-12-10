package com.witnyx.cloud.ingest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.sbom.SbomLoader;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

/**
 * Where the pass cannot read an SBOM, it leaves the answer to the core ({@code SbomValueCount}), so the core must not
 * read further: it would then build a tree of what the pass never counted. The first ingest review's differential
 * probes found no such input (300,000 mutations and 43 edge cases, {@code review/probe-ingest-src/.../DiffFuzz} and
 * {@code DiffTargeted}); these tests keep it so, on fixed inputs: the edge cases, and every one-byte deletion,
 * replacement and insertion of a small JSON and a small XML SBOM. Whenever the pass leaves an SBOM to the core, the
 * core's {@code SbomLoader.load} fails in its parser (not in a later check of what it read), and for JSON, Jackson 2
 * (the core's parser, with the core's mapper's limits) fails within the tokens the pass read.
 */
class SbomParserParityTest {

    /** The core's mapper: {@code SbomLoader} reads JSON with a plain {@code new ObjectMapper()}. */
    private static final ObjectMapper JACKSON_2 = new ObjectMapper();
    private static final char BACKSLASH = (char) 0x5C;
    /** The bytes the edits put in: JSON's and XML's structure, a NUL, and bytes that are not UTF-8 alone. */
    private static final byte[] EDITS = {0x00, '"', BACKSLASH, '{', '}', '[', ']', ',', ':', '<', '>', '&', '/',
            (byte) 0x80, (byte) 0xC3, (byte) 0xFF};

    @Test
    void whereThePassCannotReadAJsonSbomTheCoreReadsNoFurther() throws IOException {
        Map<String, byte[]> corpus = new LinkedHashMap<>(jsonEdgeCases());
        corpus.putAll(edits("json", jsonSeed()));

        int left = 0;
        for (Map.Entry<String, byte[]> input : corpus.entrySet()) {
            left += checkParity(input.getKey(), input.getValue()) ? 1 : 0;
        }
        assertThat(corpus).hasSizeGreaterThan(5_000);
        assertThat(left).as("inputs left to the core").isGreaterThan(1_000);
    }

    @Test
    void whereThePassCannotReadAnXmlSbomTheCoreFailsToo() throws IOException {
        Map<String, byte[]> corpus = new LinkedHashMap<>(xmlEdgeCases());
        corpus.putAll(edits("xml", xmlSeed()));

        int left = 0;
        for (Map.Entry<String, byte[]> input : corpus.entrySet()) {
            left += checkParity(input.getKey(), input.getValue()) ? 1 : 0;
        }
        assertThat(corpus).hasSizeGreaterThan(5_000);
        assertThat(left).as("inputs left to the core").isGreaterThan(1_000);
    }

    /**
     * Reads the input as the pass does (XML or JSON by the core's own test). When the pass leaves it to the core, the
     * core's parser fails, and for JSON Jackson 2 fails within the tokens the pass read. True when it was left.
     */
    private static boolean checkParity(String label, byte[] sbom) throws IOException {
        boolean xml = SbomValueCount.isXml(sbom);
        SbomValueCount.Count pass = xml ? SbomValueCount.xml(sbom, Long.MAX_VALUE)
                : SbomValueCount.json(sbom, Long.MAX_VALUE);
        if (!pass.leftToTheCore()) {
            return false;
        }
        String what = label + ": " + HexFormat.of().formatHex(sbom, 0, Math.min(sbom.length, 200));
        WitnyxException refused = catchThrowableOfType(WitnyxException.class,
                () -> new SbomLoader().load(sbom, xml ? "sbom.xml" : "sbom.json"));
        // The core's parser failed, not a later check of what it read.
        assertThat(refused).as(what).isNotNull();
        assertThat(refused.code()).as(what).isEqualTo(ErrorCode.SBOM_PARSE);
        assertThat(refused.getMessage()).as(what)
                .containsAnyOf("is not valid XML", "is nested deeper than", "is not valid JSON");
        if (!xml) {
            assertThat(jackson2Reads(sbom)).as("tokens Jackson 2 reads before it fails, %s", what)
                    .isBetween(0L, pass.values());
            assertThatThrownBy(() -> JACKSON_2.readTree(sbom)).as(what).isInstanceOf(IOException.class);
        }
        return true;
    }

    /**
     * The tokens of the first JSON value Jackson 2 reads before it fails, or -1 when it reads the value whole. Like
     * {@code readTree}, it reads each string and number whole: Jackson finds a string's end only when asked for it.
     */
    private static long jackson2Reads(byte[] sbom) throws IOException {
        long tokens = 0;
        try (com.fasterxml.jackson.core.JsonParser parser = JACKSON_2.getFactory().createParser(sbom)) {
            com.fasterxml.jackson.core.JsonToken token;
            while ((token = parser.nextToken()) != null) {
                tokens++;
                if (token == com.fasterxml.jackson.core.JsonToken.VALUE_STRING) {
                    parser.getText();
                } else if (token.isNumeric()) {
                    parser.getNumberValue();
                }
                if (parser.getParsingContext().inRoot()) {
                    return -1;
                }
            }
            return -1;
        } catch (IOException failed) {
            return tokens;
        }
    }

    /** Every deletion of one byte, and every replacement and insertion of one of {@link #EDITS} at each position. */
    private static Map<String, byte[]> edits(String name, byte[] seed) {
        Map<String, byte[]> out = new LinkedHashMap<>();
        for (int i = 0; i < seed.length; i++) {
            out.put(name + " without byte " + i, splice(seed, i, 1, new byte[0]));
            for (byte edit : EDITS) {
                out.put(name + " byte " + i + " as " + (edit & 0xFF), splice(seed, i, 1, new byte[]{edit}));
                out.put(name + " " + (edit & 0xFF) + " before byte " + i, splice(seed, i, 0, new byte[]{edit}));
            }
        }
        return out;
    }

    private static byte[] splice(byte[] seed, int at, int remove, byte[] insert) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(seed.length + insert.length);
        out.write(seed, 0, at);
        out.write(insert, 0, insert.length);
        out.write(seed, at + remove, seed.length - at - remove);
        return out.toByteArray();
    }

    /** The first review's fuzzing seed: names, strings with an escape, numbers, nesting and every scalar. */
    private static byte[] jsonSeed() {
        return utf8("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":[{\"name\":\"ab" + BACKSLASH
                + "u00e9c\",\"version\":\"1.0\",\"n\":-12.5e3},{\"name\":\"x\"},[],{},0,true,null,\"s\"],"
                + "\"z\":{\"k\":[1,2,3]}}");
    }

    /** A small CycloneDX XML SBOM: a declaration, a namespace and a prefix, attributes, text, CDATA and a comment. */
    private static byte[] xmlSeed() {
        return utf8("<?xml version=\"1.0\" encoding=\"UTF-8\"?><bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\" "
                + "xmlns:x=\"urn:x\" version=\"1\"><components><component type=\"library\" bom-ref=\"a\" x:k=\"v\">"
                + "<name>a&amp;b</name><version><![CDATA[1.0]]></version><!-- c --><purl>pkg:npm/a@1.0</purl>"
                + "</component></components><dependencies><dependency ref=\"a\"/></dependencies></bom>");
    }

    /**
     * {@code DiffTargeted}'s edge cases, each put among a CycloneDX SBOM's components as it did: bytes that are not
     * UTF-8, escapes of lone surrogates, control characters, Jackson's limits on numbers, names and nesting (Jackson 3's
     * defaults are Jackson 2's), white space and syntax that JSON does not allow. Its 20-million-character strings are
     * left out: the pass refuses any string over a million characters before either parser's limit matters.
     */
    private static Map<String, byte[]> jsonEdgeCases() {
        Map<String, byte[]> cases = new LinkedHashMap<>();
        cases.put("overlong C0 80", str(0xC0, 0x80));
        cases.put("overlong E0 80 80", str(0xE0, 0x80, 0x80));
        cases.put("surrogate ED A0 80", str(0xED, 0xA0, 0x80));
        cases.put("F4 90 80 80 (above U+10FFFF)", str(0xF4, 0x90, 0x80, 0x80));
        cases.put("F5 80 80 80", str(0xF5, 0x80, 0x80, 0x80));
        cases.put("F8 88 80 80 80", str(0xF8, 0x88, 0x80, 0x80, 0x80));
        cases.put("FF", str(0xFF));
        cases.put("lone 80", str(0x80));
        cases.put("truncated E2 82", str(0xE2, 0x82));
        cases.put("C2 then ASCII", str(0xC2, 0x41));
        cases.put("name overlong C0 80", name(0xC0, 0x80));
        cases.put("name surrogate ED A0 80", name(0xED, 0xA0, 0x80));
        cases.put("name F4 90 80 80", name(0xF4, 0x90, 0x80, 0x80));
        cases.put("name FF", name(0xFF));
        cases.put("name lone 80", name(0x80));
        cases.put("escape of a lone high surrogate", utf8("\"" + BACKSLASH + "ud800\""));
        cases.put("escapes of a low then a high surrogate", utf8("\"" + BACKSLASH + "udc00" + BACKSLASH + "ud800\""));
        cases.put("control 0x01 in a string", str(0x01));
        cases.put("DEL 0x7F in a string", str(0x7F));
        cases.put("integer of 1,000 digits", utf8("1".repeat(1_000)));
        cases.put("integer of 1,001 digits", utf8("1".repeat(1_001)));
        cases.put("fraction of 1,000 digits", utf8("0." + "1".repeat(998)));
        cases.put("fraction of 1,001 digits", utf8("0." + "1".repeat(999)));
        cases.put("exponent 1e999999999", utf8("1e999999999"));
        cases.put("name of 50,000 characters", utf8("{\"" + "a".repeat(50_000) + "\":0}"));
        cases.put("name of 50,001 characters", utf8("{\"" + "a".repeat(50_001) + "\":0}"));
        cases.put("string of 1,000,001 characters", utf8("\"" + "a".repeat(1_000_001) + "\""));
        for (int depth : new int[]{997, 998, 999, 1000}) {
            cases.put(depth + " arrays deep", utf8("[".repeat(depth) + "]".repeat(depth)));
        }
        cases.put("NUL between tokens", new byte[]{'0', 0, '0'});
        cases.put("RS 0x1E between tokens", new byte[]{0x1E, '0'});
        cases.put("no-break space between tokens", new byte[]{(byte) 0xC2, (byte) 0xA0, '0'});
        cases.put("byte order mark inside", new byte[]{(byte) 0xEF, (byte) 0xBB, (byte) 0xBF, '0'});
        cases.put("comment", utf8("/**/0"));
        cases.put("NaN", utf8("NaN"));
        cases.put("leading zero", utf8("01"));
        cases.put("minus zero", utf8("-0"));
        cases.put("1 and a point", utf8("1."));
        cases.put("unquoted name", utf8("{a:0}"));
        cases.put("single quotes", utf8("'a'"));
        cases.put("trailing comma", utf8("0,"));
        Map<String, byte[]> framed = new LinkedHashMap<>();
        cases.forEach((label, inject) -> framed.put(label, framed(inject)));
        framed.put("nothing after the head", utf8("{\"bomFormat\":\"CycloneDX\",\"components\":["));
        framed.put("empty", new byte[0]);
        // More white space than the core's old 512-byte window: the core 0.4.2 reads it as XML.
        framed.put("600 spaces then an element", utf8(" ".repeat(600) + "<bom/>"));
        framed.put("white space only", utf8(" \n\t "));
        return framed;
    }

    /** XML the core refuses, or reads only up to a point: declarations, entities, names, bytes, nesting, attributes. */
    private static Map<String, byte[]> xmlEdgeCases() {
        String head = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";
        String bom = "<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\">";
        Map<String, byte[]> cases = new LinkedHashMap<>();
        cases.put("DOCTYPE", utf8(head + "<!DOCTYPE bom>" + bom + "</bom>"));
        cases.put("internal entity", utf8(head + "<!DOCTYPE bom [<!ENTITY e \"x\">]>" + bom + "&e;</bom>"));
        cases.put("external entity", utf8(head + "<!DOCTYPE bom [<!ENTITY e SYSTEM \"file:///etc/passwd\">]>" + bom
                + "&e;</bom>"));
        cases.put("undeclared entity", utf8(head + bom + "&e;</bom>"));
        cases.put("character reference to NUL", utf8(head + bom + "&#0;</bom>"));
        cases.put("character reference above U+10FFFF", utf8(head + bom + "&#x110000;</bom>"));
        cases.put("root not closed", utf8(head + bom + "<components>"));
        cases.put("mismatched end tag", utf8(head + bom + "<components></component></bom>"));
        cases.put("two roots", utf8(head + bom + "</bom><bom/>"));
        cases.put("text after the root", utf8(head + bom + "</bom>x"));
        cases.put("attribute without quotes", utf8(head + "<bom a=1></bom>"));
        cases.put("attribute twice", utf8(head + "<bom a=\"1\" a=\"2\"></bom>"));
        cases.put("undeclared prefix", utf8(head + "<x:bom></x:bom>"));
        cases.put("less-than in an attribute", utf8(head + "<bom a=\"<\"></bom>"));
        cases.put("]]> in text", utf8(head + bom + "]]></bom>"));
        cases.put("CDATA not closed", utf8(head + bom + "<![CDATA[x</bom>"));
        cases.put("comment with --", utf8(head + bom + "<!-- a -- b --></bom>"));
        cases.put("declaration not at the start", utf8(bom + "<?xml version=\"1.0\"?></bom>"));
        cases.put("XML 1.1 with a control character", utf8("<?xml version=\"1.1\"?>" + bom + "&#1;</bom>"));
        cases.put("declared UTF-16, written UTF-8", utf8("<?xml version=\"1.0\" encoding=\"UTF-16\"?>" + bom + "</bom>"));
        cases.put("control 0x01 in text", concat(utf8(head + bom), new byte[]{0x01}, utf8("</bom>")));
        cases.put("FF in text", concat(utf8(head + bom), new byte[]{(byte) 0xFF}, utf8("</bom>")));
        cases.put("overlong C0 80 in text", concat(utf8(head + bom), new byte[]{(byte) 0xC0, (byte) 0x80}, utf8("</bom>")));
        cases.put("surrogate ED A0 80 in text",
                concat(utf8(head + bom), new byte[]{(byte) 0xED, (byte) 0xA0, (byte) 0x80}, utf8("</bom>")));
        cases.put("byte order mark then the declaration", concat(new byte[]{(byte) 0xEF, (byte) 0xBB, (byte) 0xBF},
                utf8(head + bom + "</bom>")));
        for (int depth : new int[]{255, 256, 257, 258}) {
            cases.put(depth + " elements deep", utf8(head + "<a>".repeat(depth) + "</a>".repeat(depth)));
        }
        for (int count : new int[]{200, 201}) {
            StringBuilder attributes = new StringBuilder();
            for (int i = 0; i < count; i++) {
                attributes.append(" a").append(i).append("=\"1\"");
            }
            cases.put(count + " attributes on one element", utf8(head + "<bom" + attributes + "/>"));
        }
        cases.put("nothing but the declaration", utf8(head));
        return cases;
    }

    private static byte[] framed(byte[] inject) {
        return concat(utf8("{\"bomFormat\":\"CycloneDX\",\"components\":["), inject, utf8(",0,0,0]}"));
    }

    private static byte[] str(int... bytes) {
        byte[] text = new byte[bytes.length + 2];
        text[0] = '"';
        text[text.length - 1] = '"';
        for (int i = 0; i < bytes.length; i++) {
            text[i + 1] = (byte) bytes[i];
        }
        return text;
    }

    private static byte[] name(int... bytes) {
        return concat(utf8("{"), str(bytes), utf8(":0}"));
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.write(part, 0, part.length);
        }
        return out.toByteArray();
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
}
