package com.witnyx.cloud.ingest;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.PurlQualifiers;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static com.witnyx.cloud.ingest.SbomIntakeTest.SMALL_SBOM_SHA256;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

/**
 * The value caps of plan C5B1, rulings W15 and W20, at their real values: a part exactly at its cap is read as before,
 * and one value more is {@code 413 too_large} with the part's own message and no field, before any tree of it is
 * built.
 * Malformed parts keep their answers.
 */
class PartValueCapsTest {

    /**
     * A CycloneDX JSON SBOM of exactly {@code tokens} tokens: one component, then zeros in a member the core ignores.
     * The frame is 16 tokens: the object, three names and their values, the components array with its one object of
     * one member, and the {@code x} array's name and brackets.
     */
    static byte[] jsonSbom(long tokens) {
        return ("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":[{\"name\":\"a\"}],\"x\":["
                + zeros(tokens - 16) + "]}").getBytes(StandardCharsets.UTF_8);
    }

    /**
     * A CycloneDX XML SBOM of exactly {@code values} values: seven for the frame (bom and its namespace declaration,
     * which counts twice, components, component, name and its text), then empty elements the core ignores.
     */
    static byte[] xmlSbom(long values) {
        return ("<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\"><components><component><name>a</name>"
                + "</component></components>" + "<x/>".repeat(Math.toIntExact(values - 7)) + "</bom>")
                .getBytes(StandardCharsets.UTF_8);
    }

    /**
     * A report v1 for the SBOM of {@code sbomSha256}, of exactly {@code tokens} tokens: 17 for the frame (the object,
     * the schema, the tool object with its name, the sbom object with its hash, and the findings array's name and
     * brackets), then zeros as findings.
     */
    static byte[] report(long tokens, String sbomSha256) {
        return ("{\"schema\":\"" + ReportCheck.SCHEMA_V1 + "\",\"tool\":{\"name\":\"witnyx\"},\"sbom\":{\"sha256\":\""
                + sbomSha256 + "\"},\"findings\":[" + zeros(tokens - 17) + "]}").getBytes(StandardCharsets.UTF_8);
    }

    /** A CycloneDX JSON SBOM of one component with this package URL. */
    private static byte[] withPurl(String purl) {
        return ("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":[{\"name\":\"n\",\"purl\":\""
                + purl + "\"}]}").getBytes(StandardCharsets.UTF_8);
    }

    /** The bytes this thread has allocated so far. */
    private static long allocated() {
        return ((com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean()).getCurrentThreadAllocatedBytes();
    }

    private static String zeros(long count) {
        return count == 0 ? "" : "0" + ",0".repeat(Math.toIntExact(count - 1));
    }

    private static void assertTooManyValues(IngestException e, String message) {
        assertThat(e).as("refused").isNotNull();
        assertThat(e.error()).isEqualTo(IngestError.TOO_LARGE);
        assertThat(e.field()).isNull();
        assertThat(e.getMessage()).isEqualTo(message);
        assertThat(e.getCause()).isNull();
    }

    @Test
    void theFramesHoldTheirStatedCounts() {
        assertThat(SbomValueCount.jsonTokens(jsonSbom(20), 1_000)).isEqualTo(20);
        assertThat(SbomValueCount.xmlValues(xmlSbom(20), 1_000)).isEqualTo(20);
        assertThat(SbomValueCount.jsonTokens(report(20, SMALL_SBOM_SHA256), 1_000)).isEqualTo(20);
    }

    @Test
    void aJsonSbomOfExactlyItsCapIsReadAndOneTokenMoreIsTooLarge() {
        ParsedSbom atCap = SbomIntake.read(jsonSbom(SbomIntake.MAX_JSON_TOKENS));

        assertThat(atCap.components()).isOne();
        assertTooManyValues(catchThrowableOfType(IngestException.class,
                        () -> SbomIntake.read(jsonSbom(SbomIntake.MAX_JSON_TOKENS + 1))),
                "the SBOM holds more values than the service accepts");
    }

    @Test
    void anXmlSbomOfExactlyItsCapIsReadAndOneValueMoreIsTooLarge() {
        ParsedSbom atCap = SbomIntake.read(xmlSbom(SbomIntake.MAX_XML_VALUES));

        assertThat(atCap.format()).isEqualTo("cyclonedx");
        assertThat(atCap.components()).isOne();
        assertTooManyValues(catchThrowableOfType(IngestException.class,
                        () -> SbomIntake.read(xmlSbom(SbomIntake.MAX_XML_VALUES + 1))),
                "the SBOM holds more values than the service accepts");
    }

    @Test
    void aReportOfExactlyItsCapPassesAndOneTokenMoreIsTooLarge() {
        ReportCheck.check(report(StrictJson.MAX_TOKENS, SMALL_SBOM_SHA256), SMALL_SBOM_SHA256);

        assertTooManyValues(catchThrowableOfType(IngestException.class,
                        () -> ReportCheck.check(report(StrictJson.MAX_TOKENS + 1, SMALL_SBOM_SHA256), SMALL_SBOM_SHA256)),
                "the report holds more values than the service accepts");
    }

    /**
     * The part's byte cap keeps a real upload's metadata far below the cap; the refusal still has the metadata's own
     * message. At the cap the member is checked as before.
     */
    @Test
    void metadataOverTheCapIsTooLargeAndAtTheCapItsMembersAreChecked() {
        // { uploadVersion 1 environment production event deploy x [ ... ] } : eleven tokens of frame
        String frame = "{\"uploadVersion\": 1, \"environment\": \"production\", \"event\": \"deploy\", \"x\": [";

        IngestException atCap = catchThrowableOfType(IngestException.class, () -> UploadMetadata.parse(
                (frame + zeros(StrictJson.MAX_TOKENS - 11) + "]}").getBytes(StandardCharsets.UTF_8)));
        assertThat(atCap.error()).isEqualTo(IngestError.METADATA_INVALID);
        assertThat(atCap.getMessage()).isEqualTo("metadata has a member the contract does not define");
        assertTooManyValues(catchThrowableOfType(IngestException.class, () -> UploadMetadata.parse(
                        (frame + zeros(StrictJson.MAX_TOKENS - 10) + "]}").getBytes(StandardCharsets.UTF_8))),
                "the metadata holds more values than the service accepts");
    }

    /**
     * Plan C5B1, ruling R3: the review's SBOM, one component whose XML package URL is 50 MiB of {@code x/}. It used to
     * pass the count with 3,209 values, and the core's canonical form then split it into 26 million strings. Now the
     * pass refuses it, and reads it in pieces: the whole refusal allocates less than 64 MiB beside the upload's bytes.
     */
    @Test
    void theReviewsFiftyMegabytePackageUrlIsRefusedBeforeTheCoreReadsIt() {
        String head = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\">"
                + "<components><component type=\"library\"><name>n</name><version>1</version><purl>pkg:t/";
        String tail = "n@1</purl></component></components></bom>";
        byte[] sbom = (head + "x/".repeat((52_428_800 - head.length() - tail.length()) / 2) + tail)
                .getBytes(StandardCharsets.UTF_8);
        AtomicInteger calls = new AtomicInteger();
        long before = allocated();

        IngestException e = catchThrowableOfType(IngestException.class, () -> SbomIntake.read(sbom, (bytes, source) -> {
            calls.incrementAndGet();
            throw new IllegalStateException("not reached");
        }));

        assertThat(allocated() - before).as("bytes allocated").isLessThan(64L * 1024 * 1024);
        assertTooManyValues(e, "the SBOM holds more values than the service accepts");
        assertThat(calls).hasValue(0);
    }

    /** In JSON the same package URL was bounded only by the core's Jackson 2 limit of 20 million characters. */
    @Test
    void aJsonStringLongerThanAMillionCharactersIsRefused() {
        String purl = "pkg:t/" + "x/".repeat(500_000) + "n@1";

        assertThat(SbomIntake.read(withPurl(purl.substring(0, 1_000_000))).components()).isOne();
        assertTooManyValues(catchThrowableOfType(IngestException.class, () -> SbomIntake.read(withPurl(purl))),
                "the SBOM holds more values than the service accepts");
    }

    /**
     * Within a million characters, a package URL too long to keep (over {@link SbomIntake#MAX_TEXT}) is dropped
     * without building its canonical form, which for this one would be 400,000 strings: the drop allocates less than
     * a mebibyte (plan C5B1, ruling R26).
     */
    @Test
    void aPackageUrlTooLongToKeepIsDroppedWithoutItsCanonicalForm() {
        Purl purl = new Purl("npm", "x/".repeat(400_000) + "y", "n", "1");
        Purl kept = new Purl("npm", "@scope", "n", "1");
        assertThat(SbomIntake.storablePurl(purl, PurlQualifiers.NONE)).isNull();

        long before = allocated();
        String dropped = SbomIntake.storablePurl(purl, PurlQualifiers.NONE);
        long used = allocated() - before;

        assertThat(dropped).isNull();
        assertThat(used).as("bytes allocated by the drop").isLessThan(1L << 20);
        assertThat(SbomIntake.canonicalLengthAtLeast(purl)).isGreaterThan(SbomIntake.MAX_TEXT);
        assertThat(SbomIntake.canonicalLengthAtLeast(new Purl("npm", null, "n", "1"))).isEqualTo("pkg:npm/n@1".length());
        assertThat(SbomIntake.storablePurl(kept, PurlQualifiers.NONE)).isEqualTo("pkg:npm/%40scope/n@1");
        for (Purl p : List.of(kept, new Purl("maven", "a//b//", "n", null), new Purl("npm", null, "a b", "1:2~3"),
                new Purl("pypi", "x", "N_a", "1"))) {
            assertThat(SbomIntake.canonicalLengthAtLeast(p)).as(p.canonical())
                    .isLessThanOrEqualTo(p.canonical().length());
        }
        ParsedSbom read = SbomIntake.read(withPurl("pkg:npm/" + "x/".repeat(400_000) + "n@1"));
        assertThat(read.componentsWithPurl()).isZero();
        assertThat(read.rows().getFirst().purl()).isNull();
    }

    /** Plan C5B1, ruling R7, the review's shape made small: describing 10,000 elements reads, one more is refused. */
    @Test
    void anSpdxSbomDescribingTenThousandElementsIsReadAndOneMoreIsTooLarge() {
        assertThat(SbomIntake.read(SbomValueCountTest.spdx(0, 10_000, "DESCRIBES")).format()).isEqualTo("spdx");
        assertTooManyValues(catchThrowableOfType(IngestException.class,
                        () -> SbomIntake.read(SbomValueCountTest.spdx(0, 10_001, "DESCRIBES"))),
                "the SBOM holds more values than the service accepts");
    }

    /** Ruling R23: the core trims the type before it matches it, so a padded {@code DESCRIBES} is bounded too. */
    @Test
    void anSpdxSbomWithAPaddedDescribesIsBoundedAsTheCoreReadsIt() {
        assertThat(SbomIntake.read(SbomValueCountTest.spdx(0, 10_000, " DESCRIBES")).format()).isEqualTo("spdx");
        assertTooManyValues(catchThrowableOfType(IngestException.class,
                        () -> SbomIntake.read(SbomValueCountTest.spdx(0, 10_001, " DESCRIBES"))),
                "the SBOM holds more values than the service accepts");
    }

    /**
     * Ruling R24: refs that would make the core's immutable set probe more than 10^9 times, and the 65th distinct
     * package URL with one hash code, are refused with the SBOM's message before the core reads them.
     */
    @ParameterizedTest
    @MethodSource("collidingSboms")
    void refsAndPackageUrlsThatCollideInTheCoresSetsAreRefusedBeforeTheCoreReadsThem(byte[] sbom) {
        AtomicInteger calls = new AtomicInteger();

        IngestException e = catchThrowableOfType(IngestException.class, () -> SbomIntake.read(sbom, (bytes, source) -> {
            calls.incrementAndGet();
            throw new IllegalStateException("not reached");
        }));

        assertTooManyValues(e, "the SBOM holds more values than the service accepts");
        assertThat(calls).hasValue(0);
    }

    static Stream<Arguments> collidingSboms() {
        StringBuilder refs = new StringBuilder("{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", "
                + "\"components\": [{\"type\": \"library\", \"name\": \"n\"}], \"dependencies\": [");
        for (int i = 0; i < 32_000; i++) {
            refs.append(i == 0 ? "" : ", ").append("{\"ref\": \"").append(SbomValueCountTest.oneHash(i, 20)).append("\"}");
        }
        StringBuilder purls = new StringBuilder("<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\"><components>");
        for (int i = 0; i < 65; i++) {
            purls.append("<component type=\"library\"><name>n</name><purl>pkg:generic/g/")
                    .append(SbomValueCountTest.oneHash(i, 7)).append("@1</purl></component>");
        }
        return Stream.of(
                Arguments.of(Named.of("32,000 refs with one hash code",
                        refs.append("]}").toString().getBytes(StandardCharsets.UTF_8))),
                Arguments.of(Named.of("65 package URLs with one hash code",
                        purls.append("</components></bom>").toString().getBytes(StandardCharsets.UTF_8))));
    }

    @Test
    void aPackageUrlWithManySlashesAfterItsSchemeIsRefused() {
        byte[] sbom = withPurl("pkg:" + "/".repeat(500_000) + "npm/n@1");

        assertTooManyValues(catchThrowableOfType(IngestException.class, () -> SbomIntake.read(sbom)),
                "the SBOM holds more values than the service accepts");
    }

    /** A report's or the metadata's string of more than a million characters is refused with the part's message. */
    @Test
    void aReportOrMetadataStringLongerThanAMillionCharactersIsTooLarge() {
        String frame = "{\"schema\":\"" + ReportCheck.SCHEMA_V1 + "\",\"tool\":{\"name\":\"witnyx\"},"
                + "\"sbom\":{\"sha256\":\"" + SMALL_SBOM_SHA256 + "\"},\"note\":\"";

        ReportCheck.check((frame + "x".repeat(1_000_000) + "\"}").getBytes(StandardCharsets.UTF_8), SMALL_SBOM_SHA256);
        assertTooManyValues(catchThrowableOfType(IngestException.class, () -> ReportCheck.check(
                        (frame + "x".repeat(1_000_001) + "\"}").getBytes(StandardCharsets.UTF_8), SMALL_SBOM_SHA256)),
                "the report holds more values than the service accepts");
        assertTooManyValues(catchThrowableOfType(IngestException.class, () -> UploadMetadata.parse(
                        ("{\"uploadVersion\": 1, \"environment\": \"" + "x".repeat(1_000_001) + "\"}")
                                .getBytes(StandardCharsets.UTF_8))),
                "the metadata holds more values than the service accepts");
    }

    @Test
    void anSbomOverItsCapNeverReachesTheCore() {
        AtomicInteger calls = new AtomicInteger();

        assertThatThrownBy(() -> SbomIntake.read(jsonSbom(SbomIntake.MAX_JSON_TOKENS + 1), (bytes, source) -> {
            calls.incrementAndGet();
            throw new IllegalStateException("not reached");
        })).isInstanceOf(IngestException.class);
        assertThat(calls).hasValue(0);
    }

    @Test
    void strictJsonReadsExactlyItsCapAndRefusesOneTokenMore() {
        // [ zeros ] : two tokens of frame
        byte[] atCap = ("[" + zeros(StrictJson.MAX_TOKENS - 2) + "]").getBytes(StandardCharsets.UTF_8);
        byte[] over = ("[" + zeros(StrictJson.MAX_TOKENS - 1) + "]").getBytes(StandardCharsets.UTF_8);

        assertThat(StrictJson.read(atCap).size()).isEqualTo(Math.toIntExact(StrictJson.MAX_TOKENS - 2));
        assertThatThrownBy(() -> StrictJson.read(over)).isInstanceOf(IllegalArgumentException.class)
                .hasMessage(StrictJson.TOO_MANY_VALUES);
    }

    /** Jackson's other read limits keep their answer: a document nested deeper than 500 levels is not JSON. */
    @Test
    void strictJsonsOtherLimitsStillMeanNotJson() {
        byte[] deep = ("[".repeat(600) + "]".repeat(600)).getBytes(StandardCharsets.UTF_8);

        assertThatThrownBy(() -> StrictJson.read(deep)).hasMessage("not json");
        assertThatThrownBy(() -> ReportCheck.check(deep, SMALL_SBOM_SHA256)).isInstanceOf(IngestException.class)
                .extracting(e -> ((IngestException) e).error()).isEqualTo(IngestError.REPORT_NOT_JSON);
    }

    @ParameterizedTest
    @MethodSource("malformedSboms")
    void aMalformedSbomKeepsItsAnswer(byte[] sbom, IngestError error) {
        IngestException e = catchThrowableOfType(IngestException.class, () -> SbomIntake.read(sbom));

        assertThat(e).isNotNull();
        assertThat(e.error()).isEqualTo(error);
        assertThat(e.field()).isNull();
    }

    static Stream<Arguments> malformedSboms() {
        return Stream.of(
                malformed("empty", "", IngestError.SBOM_NOT_PARSED),
                malformed("not JSON or XML", "a deploy", IngestError.SBOM_NOT_PARSED),
                malformed("cut JSON", "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":[",
                        IngestError.SBOM_NOT_PARSED),
                malformed("JSON nested deeper than the core reads",
                        "{\"bomFormat\":\"CycloneDX\",\"x\":" + "[".repeat(1_100) + "]".repeat(1_100) + "}",
                        IngestError.SBOM_NOT_PARSED),
                malformed("cut XML", "<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\"><components>",
                        IngestError.SBOM_NOT_PARSED),
                malformed("XML with a DOCTYPE", "<!DOCTYPE bom [<!ENTITY x \"y\">]><bom>&x;</bom>",
                        IngestError.SBOM_NOT_PARSED),
                malformed("XML nested deeper than the core reads",
                        "<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\">" + "<a>".repeat(300) + "</a>".repeat(300)
                                + "</bom>", IngestError.SBOM_NOT_PARSED),
                malformed("SPDX 2.1", "{\"spdxVersion\":\"SPDX-2.1\"}", IngestError.SBOM_UNSUPPORTED),
                malformed("no components", "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":[]}",
                        IngestError.SBOM_EMPTY));
    }

    private static Arguments malformed(String name, String sbom, IngestError error) {
        return Arguments.of(Named.of(name, sbom.getBytes(StandardCharsets.UTF_8)), error);
    }

    /** A JSON SBOM nested deeper than Jackson 3's default (500) but within the core's (1000) is counted and read. */
    @Test
    void jsonNestedWithinTheCoresDepthIsReadAsBefore() {
        byte[] sbom = ("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"x\":" + "[".repeat(900) + "]".repeat(900)
                + ",\"components\":[{\"name\":\"a\"}]}").getBytes(StandardCharsets.UTF_8);

        assertThat(SbomIntake.read(sbom).components()).isOne();
        assertThat(Sha256.hex(sbom)).isEqualTo(SbomIntake.read(sbom).sha256());
    }
}
