package com.witnyx.cloud.ingest;

import com.witnyx.core.sbom.ComponentFacts;
import com.witnyx.core.sbom.SbomLoader;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import javax.xml.XMLConstants;
import javax.xml.stream.XMLInputFactory;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.IntFunction;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The streaming pass that counts an SBOM's values before the core reads it (plan C5B1, ruling W15). It must count
 * what the core will build, read the format the core will read, and never stop where the core would go on: a pass
 * that gave up early would leave the core to build a tree of any size.
 */
class SbomValueCountTest {

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void everyTokenOfTheFirstJsonValueCountsNamesAndClosingBracketsIncluded() {
        // { a [ 1 "b" ] c { } } : ten tokens
        assertThat(SbomValueCount.jsonTokens(utf8("{\"a\": [1, \"b\"], \"c\": {}}"), 100)).isEqualTo(10);
        assertThat(SbomValueCount.jsonTokens(utf8("  7  "), 100)).isEqualTo(1);
        assertThat(SbomValueCount.jsonTokens(utf8(""), 100)).isZero();
    }

    /** The core's mapper reads the first value and ignores the rest, so the pass counts nothing after it. */
    @Test
    void whatFollowsTheFirstJsonValueIsNotCounted() {
        assertThat(SbomValueCount.jsonTokens(utf8("{} [1, 2, 3, 4, 5]"), 100)).isEqualTo(2);
        assertThat(SbomValueCount.jsonTokens(utf8("{} ] garbage"), 100)).isEqualTo(2);
    }

    @Test
    void aJsonSbomAtItsCapIsUnderItAndOneTokenMoreIsOver() {
        byte[] ten = utf8("{\"a\": [1, \"b\"], \"c\": {}}");
        byte[] eleven = utf8("{\"a\": [1, \"b\", 2], \"c\": {}}");

        assertThat(SbomValueCount.exceeds(ten, 10, 0)).isFalse();
        assertThat(SbomValueCount.exceeds(eleven, 10, 0)).isTrue();
        assertThat(SbomValueCount.jsonTokens(eleven, 10)).as("the count stops one past the cap").isEqualTo(11);
    }

    /**
     * Elements, attributes and text inside elements; a namespace declaration counts twice, for the prefix and the URI
     * that the parser keeps (plan C5B1, ruling R8). Comments are not values.
     */
    @Test
    void xmlCountsStartElementsAttributesTextAndNamespaceDeclarations() {
        // bom and its namespace (3), components, component, type, name, "a", version, "1"
        byte[] xml = utf8("<?xml version=\"1.0\"?><!-- a comment --><bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\">"
                + "<components><component type=\"library\"><name>a</name><version>1</version></component>"
                + "</components></bom>\n");

        assertThat(SbomValueCount.xmlValues(xml, 100)).isEqualTo(10);
        assertThat(SbomValueCount.exceeds(xml, 0, 10)).isFalse();
        assertThat(SbomValueCount.exceeds(xml, 0, 9)).isTrue();
    }

    @Test
    void everyNamespaceDeclarationCountsTwice() {
        // a (1) with a default and a prefixed declaration (4), b (1)
        assertThat(SbomValueCount.xmlValues(utf8("<a xmlns=\"u\" xmlns:p=\"v\"><p:b/></a>"), 100)).isEqualTo(6);
    }

    /** Plan C5B1, ruling R3: one string longer than a million characters is refused, whatever the count. */
    @Test
    void aJsonStringOfAMillionCharactersPassesAndOneMoreIsTooLong() {
        assertThat(SbomValueCount.check(utf8("[\"" + "x".repeat(1_000_000) + "\"]"), 100, 100)).isNull();
        assertThat(SbomValueCount.check(utf8("[\"" + "x".repeat(1_000_001) + "\"]"), 100, 100))
                .isEqualTo(SbomValueCount.Over.LONG_VALUE);
        assertThat(SbomValueCount.check(utf8("{\"purl\": \"" + "x".repeat(20_000_000) + "\"}"), 100, 100))
                .isEqualTo(SbomValueCount.Over.LONG_VALUE);
    }

    /** An element's text is summed over its pieces: text around child elements, and CDATA sections. */
    @Test
    void anXmlTextOfAMillionCharactersPassesAndOneMoreIsTooLong() {
        String half = "x".repeat(500_000);

        assertThat(SbomValueCount.check(utf8("<a>" + half + "<b/>" + half + "</a>"), 100, 100)).isNull();
        assertThat(SbomValueCount.check(utf8("<a>" + half + "<b/>" + half + "x</a>"), 100, 100))
                .isEqualTo(SbomValueCount.Over.LONG_VALUE);
        assertThat(SbomValueCount.check(utf8("<a>" + half + "<![CDATA[" + half + "x]]></a>"), 100, 100))
                .isEqualTo(SbomValueCount.Over.LONG_VALUE);
        assertThat(SbomValueCount.check(utf8("<a v=\"" + "x".repeat(1_000_001) + "\"/>"), 100, 100))
                .isEqualTo(SbomValueCount.Over.LONG_VALUE);
    }

    /**
     * Plan C5B1, ruling R7: the core keeps the elements an SPDX document describes in a list and searches it for each
     * {@code DESCRIBES} relationship, so their number is bounded: {@code documentDescribes} entries and
     * {@code DESCRIBES} relationships together, at most 10,000.
     */
    @Test
    void anSpdxDocumentDescribingTenThousandElementsPassesAndOneMoreIsOver() {
        assertThat(SbomValueCount.check(spdx(4_000, 6_000, "DESCRIBES"), 10_000_000, 0)).isNull();
        assertThat(SbomValueCount.check(spdx(4_000, 6_001, "DESCRIBES"), 10_000_000, 0))
                .isEqualTo(SbomValueCount.Over.DESCRIBED);
        assertThat(SbomValueCount.check(spdx(10_001, 0, "DESCRIBES"), 10_000_000, 0))
                .isEqualTo(SbomValueCount.Over.DESCRIBED);
    }

    @Test
    void onlyTheDocumentsOwnDescribesCount() {
        assertThat(SbomValueCount.check(spdx(0, 20_000, "DEPENDS_ON"), 10_000_000, 0)).isNull();
        String nested = "{\"packages\": [{\"documentDescribes\": [" + "\"a\",".repeat(10_001)
                + "\"a\"], \"relationships\": [" + "{\"relationshipType\": \"DESCRIBES\"},".repeat(10_001) + "{}]}]}";
        assertThat(SbomValueCount.check(utf8(nested), 10_000_000, 0)).isNull();
    }

    /**
     * Plan C5B1, ruling R23: the core trims a relationship's type as Java's {@code trim} does, every character at or
     * below a space, then matches {@code DESCRIBES} exactly, so the pass does the same. The types here are JSON text: a
     * newline and a tab are escaped in it.
     */
    @ParameterizedTest
    @ValueSource(strings = {" DESCRIBES", "DESCRIBES ", "DESCRIBES\\n", "\\t DESCRIBES"})
    void aDescribesRelationshipCountsAfterTheCoresTrim(String type) {
        assertThat(over(spdx(0, 10_000, type))).isNull();
        assertThat(over(spdx(0, 10_001, type))).isEqualTo(SbomValueCount.Over.DESCRIBED);
    }

    /** The JSON escape of the control character U+0001, which the core's trim removes, written without a Java one. */
    @Test
    void aDescribesRelationshipWithAnEscapedControlCharacterCounts() {
        String escaped = (char) 0x5C + "u0001DESCRIBES";

        assertThat(over(spdx(0, 10_000, escaped))).isNull();
        assertThat(over(spdx(0, 10_001, escaped))).isEqualTo(SbomValueCount.Over.DESCRIBED);
        assertThat(over(spdx(0, 10_001, "describes"))).as("the core's match is case-sensitive").isNull();
    }

    /**
     * The core iterates an object's members as it iterates an array's elements, so the root's
     * {@code documentDescribes} and {@code relationships} count in both forms.
     */
    @Test
    void describedElementsCountInAnObjectAsInAnArray() {
        StringBuilder describes = new StringBuilder("{\"documentDescribes\": {");
        StringBuilder relationships = new StringBuilder("{\"relationships\": {");
        for (int i = 0; i <= 10_000; i++) {
            String key = (i == 0 ? "" : ", ") + "\"k" + i + "\": ";
            describes.append(key).append("\"SPDXRef-d").append(i).append('"');
            relationships.append(key).append("{\"relationshipType\": \"DESCRIBES\", \"relatedSpdxElement\": \"SPDXRef-r")
                    .append(i).append("\"}");
        }
        assertThat(over(utf8(describes.append("}}").toString()))).isEqualTo(SbomValueCount.Over.DESCRIBED);
        assertThat(over(utf8(relationships.append("}}").toString()))).isEqualTo(SbomValueCount.Over.DESCRIBED);
    }

    /**
     * Like the core, a relationship counts by the last of its members with one name, and only with a related element
     * that is not blank: the core skips a relationship without one.
     */
    @Test
    void aRelationshipCountsByItsLastTypeAndOnlyWithARelatedElement() {
        assertThat(over(relationships("\"relationshipType\": \"DESCRIBES\", \"relatedSpdxElement\": \" \""))).isNull();
        assertThat(over(relationships("\"relationshipType\": \"DESCRIBES\", \"relatedSpdxElement\": 7"))).isNull();
        assertThat(over(relationships("\"relationshipType\": \"DESCRIBES\", \"relationshipType\": \"CONTAINS\", "
                + "\"relatedSpdxElement\": \"x\""))).isNull();
        assertThat(over(relationships("\"relationshipType\": \"CONTAINS\", \"relationshipType\": \"DESCRIBES\", "
                + "\"relatedSpdxElement\": \"x\""))).isEqualTo(SbomValueCount.Over.DESCRIBED);
        assertThat(over(relationships("\"relatedSpdxElement\": \"x\", \"relationshipType\": \"DESCRIBES\"")))
                .isEqualTo(SbomValueCount.Over.DESCRIBED);
    }

    /** 10,001 relationships with these members. */
    private static byte[] relationships(String members) {
        return utf8("{\"relationships\": [" + ("{" + members + "}, ").repeat(10_000) + "{" + members + "}]}");
    }

    /**
     * Ruling R23: each of the core's searches compares the new element with those in the list, character by character
     * when their lengths match, so the described elements' number times their characters, trimmed, is at most 10^11.
     */
    @Test
    void describedElementsTimesTheirCharactersAreAtMostOneHundredBillion() {
        String entry = "\" " + "x".repeat(1_000) + " \"";
        String atTheBound = "{\"documentDescribes\": [" + (entry + ", ").repeat(9_999) + entry + "]}";
        String oneMore = "{\"documentDescribes\": [" + (entry + ", ").repeat(9_999) + "\"" + "x".repeat(1_001) + "\"]}";

        assertThat(over(utf8(atTheBound))).isNull();
        assertThat(over(utf8(oneMore))).isEqualTo(SbomValueCount.Over.DESCRIBED);
    }

    /** The pass's verdict on a JSON or XML SBOM with caps it never reaches. */
    private static SbomValueCount.Over over(byte[] sbom) {
        return SbomValueCount.check(sbom, 10_000_000, 10_000_000);
    }

    /**
     * Ruling R24: the probes of the JDK's immutable set, as {@code ImmutableCollections.SetN} makes them. Fewer than
     * three refs are kept in fields. Otherwise each ref passes the filled slots from its hash code modulo twice the
     * refs' number, and so does each lookup, up to its own ref; a probe of two strings of one length costs one more
     * for each 32 characters.
     */
    @Test
    void probesFollowTheJdksImmutableSet() {
        assertThat(SbomValueCount.probes(Set.of("Aa", "BB"), List.of("Aa", "BB"), Long.MAX_VALUE)).isZero();

        // "a", "g" and "m" have distinct hash codes that share their remainder modulo 6, the table's length
        Set<String> oneRemainder = new LinkedHashSet<>(List.of("a", "g", "m"));
        assertThat(SbomValueCount.probes(oneRemainder, List.of(), Long.MAX_VALUE)).isEqualTo(0 + 1 + 2);
        assertThat(SbomValueCount.probes(oneRemainder, List.of("s", "a", "m", "b"), Long.MAX_VALUE))
                .as("s passes all three to a free slot, a finds itself first, m third, b starts one on and passes two")
                .isEqualTo(0 + 1 + 2 + 3 + 1 + 3 + 2);

        // strings of "Aa" and "BB" blocks share one hash code
        Set<String> oneHash = new LinkedHashSet<>(List.of("AaAaAa", "AaAaBB", "AaBBAa", "AaBBBB"));
        assertThat(SbomValueCount.probes(oneHash, List.of("BBBBBB"), Long.MAX_VALUE)).isEqualTo(0 + 1 + 2 + 3 + 4);
        Set<String> long64 = new LinkedHashSet<>(List.of("Aa".repeat(32), "Aa".repeat(31) + "BB", "BB" + "Aa".repeat(31)));
        assertThat(SbomValueCount.probes(long64, List.of(), Long.MAX_VALUE)).isEqualTo((0 + 1 + 2) * (1 + 64 / 32));

        assertThat(SbomValueCount.probes(oneHash, List.of("BBBBBB"), 4)).as("counted until past the budget").isEqualTo(5);
    }

    /**
     * The core's set of dependency refs, which share one hash code: 31,000 refs of 40 characters probe just under
     * 10^9 times, a second or so of the core's time, and 32,000 are over (ruling R24). Honest refs almost never share
     * one, but ruling R24 measured 740,000 of them under both caps, which held the core for more than 41 minutes.
     */
    @Test
    void dependencyRefsWithOneHashCodeAreBoundedByTheCoresProbes() {
        assertThat(over(dependencies(false, 31_000, i -> oneHash(i, 20)))).isNull();
        assertThat(over(dependencies(false, 32_000, i -> oneHash(i, 20)))).isEqualTo(SbomValueCount.Over.REF_PROBES);
        assertThat(over(dependencies(true, 32_000, i -> oneHash(i, 20)))).isEqualTo(SbomValueCount.Over.REF_PROBES);
    }

    /**
     * Refs need not share a hash code to fill one run of the core's table: 45,000 refs whose hash codes are all 0
     * modulo 90,000, its length, have at most a few of each hash code and probe about 10^9 times.
     */
    @Test
    void dependencyRefsThatShareOnlyTheirSlotAreBoundedToo() {
        IntFunction<String> slotZero = i -> withHashModulo("r" + i, 0, 90_000);

        assertThat(over(dependencies(false, 45_000, slotZero))).isEqualTo(SbomValueCount.Over.REF_PROBES);
        assertThat(over(dependencies(true, 45_000, slotZero))).isEqualTo(SbomValueCount.Over.REF_PROBES);
    }

    /** A CycloneDX SBOM with these dependency refs. */
    private static byte[] dependencies(boolean xml, int count, IntFunction<String> ref) {
        StringBuilder sbom = new StringBuilder(xml
                ? "<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\"><dependencies>"
                : "{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", \"dependencies\": [");
        for (int i = 0; i < count; i++) {
            sbom.append(xml ? "<dependency ref=\"" + ref.apply(i) + "\"/>"
                    : (i == 0 ? "" : ", ") + "{\"ref\": \"" + ref.apply(i) + "\"}");
        }
        return utf8(sbom.append(xml ? "</dependencies></bom>" : "]}").toString());
    }

    /** The i-th string of "Aa" and "BB" blocks: all share one hash code. */
    static String oneHash(int i, int blocks) {
        StringBuilder text = new StringBuilder(2 * blocks);
        for (int b = 0; b < blocks; b++) {
            text.append(((i >> b) & 1) == 0 ? "Aa" : "BB");
        }
        return text.toString();
    }

    /**
     * {@code base} and two more characters, chosen so that the hash code modulo {@code modulus} is {@code remainder}:
     * the first from U+0100 on, the second from {@code a} to U+007F, none of them special in JSON or XML.
     */
    static String withHashModulo(String base, int remainder, int modulus) {
        long need = Math.floorMod(remainder - (long) (base.hashCode() * 961) - 'a', modulus);
        for (long v = need; v / 31 < 0xD800; v += modulus) {
            String text = base + (char) (v / 31) + (char) ('a' + v % 31);
            if (v >= 0x100 * 31 && Math.floorMod(text.hashCode(), modulus) == remainder) {
                return text;
            }
        }
        throw new IllegalArgumentException(base);
    }

    /**
     * The pass probes exactly the refs the core keys its dependencies by, in the core's order: in JSON the root's last
     * {@code dependencies} member, an object's members as an array's elements, each one's last {@code ref} if it is
     * text and not blank, trimmed; in XML the root's first {@code dependencies} element, each {@code dependency}
     * child's last attribute named {@code ref} in any namespace, not blank, trimmed.
     */
    @ParameterizedTest
    @ValueSource(strings = {
            "{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", \"dependencies\": [{\"ref\": \"gone\"}], "
                    + "\"components\": [{\"type\": \"library\", \"name\": \"n\"}], "
                    + "\"dependencies\": {\"a\": {\"ref\": \"first\"}, \"b\": {\"ref\": \" b \", \"ref\": \"b2\"}, "
                    + "\"a\": {\"ref\": \"a2\"}, \"c\": {\"ref\": 5}, \"d\": {\"ref\": \"  \"}, \"e\": [\"ref\"], "
                    + "\"f\": \"ref\", \"g\": {\"ref\": \"b2\"}, \"h\": {\"x\": {\"ref\": \"deep\"}}, "
                    + "\"i\": {\"ref\": {\"ref\": \"inner\"}}}}",
            "{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", \"components\": [{\"type\": \"library\", "
                    + "\"name\": \"n\", \"dependencies\": [{\"ref\": \"nested\"}]}], \"dependencies\": [{\"ref\": \"\\tx \"}, "
                    + "{\"dependsOn\": [\"y\"]}, {\"ref\": \"y\"}, {\"ref\": \"x\"}, \"z\", {\"ref\": \"z\", \"ref\": null}]}",
            "<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\" xmlns:o=\"urn:o\"><components><component "
                    + "type=\"library\"><name>n</name></component></components><x><dependencies>"
                    + "<dependency ref=\"not-root\"/></dependencies></x><dependencies><dependency ref=\" a \"/>"
                    + "<dependency ref=\"b\" o:ref=\"c\"/><dependency ref=\"   \"/><dependency/><other ref=\"d\"/>"
                    + "<dependency ref=\"a\"><dependency ref=\"inner\"/></dependency></dependencies>"
                    + "<dependencies><dependency ref=\"second\"/></dependencies></bom>"})
    void theDependencyRefsAreTheCoresOwn(String sbom) {
        byte[] bytes = utf8(sbom);
        List<String> cores = List.copyOf(new SbomLoader().load(bytes, "sbom").dependencies().keySet());

        assertThat(cores).isNotEmpty();
        assertThat(SbomValueCount.dependencyRefs(bytes)).isEqualTo(cores);
    }

    /**
     * The core looks up each component's bom-ref among the dependency refs, the product's and nested ones' included;
     * the pass looks up every bom-ref in the SBOM, trimmed, so never fewer than the core.
     */
    @ParameterizedTest
    @ValueSource(strings = {
            "{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", \"metadata\": {\"component\": {\"type\": "
                    + "\"application\", \"name\": \"p\", \"bom-ref\": \" p \", \"components\": [{\"type\": \"library\", "
                    + "\"name\": \"part\", \"bom-ref\": \"part\"}]}}, \"components\": [{\"type\": \"library\", "
                    + "\"name\": \"a\", \"bom-ref\": \"\\ta\", \"components\": [{\"type\": \"library\", \"name\": \"b\", "
                    + "\"bom-ref\": \"b\"}]}, {\"type\": \"library\", \"name\": \"c\", \"bom-ref\": \"  \"}], "
                    + "\"dependencies\": [{\"ref\": \"a\"}, {\"ref\": \"b\"}, {\"ref\": \"x\"}]}",
            "<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\"><metadata><component type=\"application\" "
                    + "bom-ref=\" p \"><name>p</name></component></metadata><components><component type=\"library\" "
                    + "bom-ref=\"a\"><name>a</name><components><component type=\"library\" bom-ref=\"b \"><name>b</name>"
                    + "</component></components></component></components><dependencies><dependency ref=\"a\"/>"
                    + "<dependency ref=\"b\"/><dependency ref=\"x\"/></dependencies></bom>"})
    void everyBomRefTheCoreLooksUpIsLookedUpByThePass(String sbom) {
        byte[] bytes = utf8(sbom);
        List<String> cores = new SbomLoader().load(bytes, "sbom").facts().components().stream()
                .map(ComponentFacts::ref).filter(Objects::nonNull).toList();

        assertThat(cores).hasSizeGreaterThan(2);
        assertThat(SbomValueCount.bomRefs(bytes)).containsAll(cores);
    }

    /**
     * Ruling R24: the core keeps the components' package URLs in a hash set, which cannot order them, so all those
     * sharing a hash code are searched one by one. 64 distinct ones with one hash code pass, the 65th is over, and
     * repeats of one count once; in XML the text is read as the core reads it, in pieces and trimmed.
     */
    @Test
    void sixtyFiveDistinctPackageUrlsWithOneHashCodeAreOver() {
        IntFunction<String> purl = i -> "pkg:generic/g/" + oneHash(i, 7) + "@1";

        assertThat(over(purls(false, 64, purl))).isNull();
        assertThat(over(purls(false, 100, i -> purl.apply(i % 2)))).as("two, repeated").isNull();
        assertThat(over(purls(false, 65, purl))).isEqualTo(SbomValueCount.Over.PURL_HASHES);
        assertThat(over(purls(true, 64, purl))).isNull();
        assertThat(over(purls(true, 65, purl))).isEqualTo(SbomValueCount.Over.PURL_HASHES);
        assertThat(over(purls(true, 65, i -> "\n  pkg:generic/<!-- a comment -->g/<![CDATA[" + oneHash(i, 7) + "]]>@1 ")))
                .isEqualTo(SbomValueCount.Over.PURL_HASHES);
    }

    /** A CycloneDX SBOM whose components have these package URLs. */
    private static byte[] purls(boolean xml, int count, IntFunction<String> purl) {
        StringBuilder sbom = new StringBuilder(xml
                ? "<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\"><components>"
                : "{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", \"components\": [");
        for (int i = 0; i < count; i++) {
            sbom.append(xml ? "<component type=\"library\"><name>n</name><purl>" + purl.apply(i) + "</purl></component>"
                    : (i == 0 ? "" : ", ") + "{\"type\": \"library\", \"name\": \"n\", \"purl\": \"" + purl.apply(i) + "\"}");
        }
        return utf8(sbom.append(xml ? "</components></bom>" : "]}").toString());
    }

    /**
     * The core strips the slashes after {@code pkg:} one at a time, copying the rest each time, so a package URL with
     * many of them costs its length squared: more than 16 are refused, in any string of a JSON SBOM and any element's
     * text of an XML one, after the white space the core trims.
     */
    @Test
    void aPackageUrlWithMoreThanSixteenSlashesAfterItsSchemeIsOver() {
        String sixteen = "pkg:" + "/".repeat(16) + "npm/a@1";
        String seventeen = "pkg:" + "/".repeat(17) + "npm/a@1";

        assertThat(SbomValueCount.check(utf8("[\"" + sixteen + "\"]"), 100, 100)).isNull();
        assertThat(SbomValueCount.check(utf8("[\"  " + seventeen + "\"]"), 100, 100))
                .isEqualTo(SbomValueCount.Over.PURL_SLASHES);
        assertThat(SbomValueCount.check(utf8("<purl>" + sixteen + "</purl>"), 100, 100)).isNull();
        String acrossAChild = "<purl>\n pkg:" + "/".repeat(9) + "<x/>" + "/".repeat(8) + "npm/a@1</purl>";
        assertThat(SbomValueCount.check(utf8(acrossAChild), 100, 100)).isEqualTo(SbomValueCount.Over.PURL_SLASHES);
        assertThat(SbomValueCount.check(utf8("[\"npm:" + "/".repeat(100) + "\"]"), 100, 100)).isNull();
    }

    /** The core's reader appends white space between elements to the parent's text, so it counts too. */
    @Test
    void whiteSpaceBetweenElementsCountsAsText() {
        assertThat(SbomValueCount.xmlValues(utf8("<a>\n  <b/>\n</a>"), 100)).isEqualTo(4);
    }

    /** {@code #} stands for a byte order mark. */
    @ParameterizedTest
    @ValueSource(strings = {"<bom/>", "  \n<bom/>", "\t<x", "<", "#<bom/>", "#  <bom/>"})
    void theCoresTestDecidesXml(String text) {
        assertThat(SbomValueCount.isXml(utf8(text.replace("#", String.valueOf((char) 0xFEFF))))).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "", "   ", "x<bom/>", "\"<bom/>\""})
    void anythingElseIsReadAsJson(String text) {
        assertThat(SbomValueCount.isXml(utf8(text))).isFalse();
    }

    /**
     * The core's test ({@code SbomLoader.firstContent} in 0.4.2): an optional UTF-8 byte order mark at byte 0, then
     * any number of ASCII space, tab, CR or LF, then {@code <}. No window of 512 bytes, and no other white space.
     */
    @ParameterizedTest
    @MethodSource("theCoresFormatInputs")
    void theFormatTestIsTheCores(String label, byte[] sbom, boolean xml) {
        assertThat(SbomValueCount.isXml(sbom)).as(label).isEqualTo(xml);
    }

    static Stream<Arguments> theCoresFormatInputs() {
        byte[] bom = {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF};
        return Stream.of(
                Arguments.of("600 spaces then an element", utf8(" ".repeat(600) + "<bom/>"), true),
                Arguments.of("a byte order mark, then white space", concat(bom, utf8("\n\t <bom/>")), true),
                Arguments.of("a space, then a byte order mark", concat(utf8(" "), bom, utf8("<bom/>")), false),
                Arguments.of("an em space (U+2003)", utf8((char) 0x2003 + "<bom/>"), false),
                Arguments.of("an empty object", utf8("{}"), false));
    }

    private static byte[] concat(byte[]... parts) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    /**
     * When the pass cannot read the bytes it stops and says the SBOM is under its cap, having counted what came
     * before the problem: the core then fails at the same place, so its answer stands.
     */
    @ParameterizedTest
    @ValueSource(strings = {"{\"a\": [1, 2, 3", "{\"a\": tru}", "a deploy", "<bom><a></bom>",
            "<!DOCTYPE bom [<!ENTITY x \"y\">]><bom>&x;</bom>", "<bom attr=\"1\" attr=\"2\"/>"})
    void unreadableInputIsLeftToTheCore(String text) {
        assertThat(SbomValueCount.exceeds(utf8(text), 1_000, 1_000)).isFalse();
    }

    @Test
    void unreadableInputCountsWhatCameBeforeTheProblem() {
        assertThat(SbomValueCount.jsonTokens(utf8("[1, 2, 3, }"), 100)).isEqualTo(4);
        assertThat(SbomValueCount.exceeds(utf8("[1, 2, 3, }"), 3, 3)).isTrue();
        assertThat(SbomValueCount.xmlValues(utf8("<a><b/><c/></x>"), 100)).isEqualTo(3);
    }

    /**
     * The pass never gives up where the core's Jackson 2 mapper reads on: nesting as deep as its default (Jackson 3's
     * own is shallower), and numbers and names as long. Otherwise a document could stop the pass early and still be
     * read whole by the core. A string is the exception: past its limit the pass refuses the SBOM, it does not give up.
     */
    @Test
    void theJsonPassAllowsAtLeastWhatTheCoresMapperAllows() {
        var core = com.fasterxml.jackson.core.StreamReadConstraints.defaults();
        var pass = SbomValueCount.JSON_LIMITS;

        assertThat(pass.getMaxNestingDepth()).isEqualTo(SbomValueCount.JSON_MAX_DEPTH)
                .isGreaterThanOrEqualTo(core.getMaxNestingDepth());
        assertThat(pass.getMaxNumberLength()).isGreaterThanOrEqualTo(core.getMaxNumberLength());
        assertThat(pass.getMaxNameLength()).isGreaterThanOrEqualTo(core.getMaxNameLength());
        assertThat(pass.getMaxDocumentLength()).isEqualTo(core.getMaxDocumentLength()).isEqualTo(-1);
        assertThat(pass.getMaxStringLength()).isEqualTo(SbomValueCount.MAX_STRING).isEqualTo(1_000_000);
    }

    /**
     * An SPDX 2.3 document with {@code documentDescribes} entries and relationships of one type, each to an element
     * of its own.
     */
    static byte[] spdx(int documentDescribes, int relationships, String type) {
        StringBuilder json = new StringBuilder("{\"spdxVersion\": \"SPDX-2.3\", \"SPDXID\": \"SPDXRef-DOCUMENT\", "
                + "\"packages\": [{\"SPDXID\": \"SPDXRef-a\", \"name\": \"a\"}], \"documentDescribes\": [");
        for (int i = 0; i < documentDescribes; i++) {
            json.append(i == 0 ? "" : ", ").append("\"SPDXRef-d").append(i).append('"');
        }
        json.append("], \"relationships\": [");
        for (int i = 0; i < relationships; i++) {
            json.append(i == 0 ? "" : ", ").append("{\"spdxElementId\": \"SPDXRef-DOCUMENT\", \"relationshipType\": \"")
                    .append(type).append("\", \"relatedSpdxElement\": \"SPDXRef-r").append(i).append("\"}");
        }
        return utf8(json.append("]}").toString());
    }

    @Test
    void jsonNestedDeeperThanJackson3sDefaultIsStillCounted() {
        int depth = 900;
        byte[] deep = utf8("[".repeat(depth) + "]".repeat(depth));

        assertThat(SbomValueCount.jsonTokens(deep, 10_000)).isEqualTo(2L * depth);
    }

    /** The XML pass reads with exactly the core's StAX settings, so neither reads further than the other. */
    @Test
    void theXmlPassUsesTheCoresParserSettings() throws Exception {
        Method coreFactory = Class.forName("com.witnyx.core.sbom.CycloneDxXmlReader").getDeclaredMethod("factory");
        coreFactory.setAccessible(true);
        XMLInputFactory core = (XMLInputFactory) coreFactory.invoke(null);
        XMLInputFactory pass = SbomValueCount.factory();

        for (String property : List.of(XMLInputFactory.SUPPORT_DTD, XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES,
                XMLInputFactory.IS_NAMESPACE_AWARE, XMLConstants.ACCESS_EXTERNAL_DTD,
                XMLConstants.ACCESS_EXTERNAL_SCHEMA, "jdk.xml.maxElementDepth")) {
            assertThat(String.valueOf(pass.getProperty(property))).as(property)
                    .isEqualTo(String.valueOf(core.getProperty(property)));
        }
        assertThat(pass.getClass()).isEqualTo(core.getClass());
    }
}
