package com.witnyx.cloud.ingest;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.stream.Stream;

import static com.witnyx.cloud.ingest.SbomIntakeTest.SMALL_SBOM_SHA256;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.junit.jupiter.params.provider.Arguments.arguments;

/** Ruling 12: strict JSON, the v1 schema and tool name, and the uploaded SBOM's hash. Nothing more. */
class ReportCheckTest {

    /** The report {@code witnyx check} wrote for {@code cyclonedx-small.json}; valid against report v1. */
    private static final String REPORT =
            new String(SbomIntakeTest.fixture("cyclonedx-small-report.json"), StandardCharsets.UTF_8);

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /** The fixture with one exact piece of text replaced, which must occur in it. */
    private static byte[] reportWith(String text, String replacement) {
        assertThat(REPORT).contains(text);
        return utf8(REPORT.replace(text, replacement));
    }

    private static IngestError refusal(byte[] report, String sbomSha256) {
        IngestException e = catchThrowableOfType(IngestException.class, () -> ReportCheck.check(report, sbomSha256));
        assertThat(e).as("refused").isNotNull();
        assertThat(e.getMessage()).isEqualTo(e.error().message());
        assertThat(e.field()).isNull();
        return e.error();
    }

    @Test
    void theReportForTheUploadedSbomPasses() {
        assertThatCode(() -> ReportCheck.check(utf8(REPORT), SMALL_SBOM_SHA256)).doesNotThrowAnyException();
    }

    @Test
    void membersBeyondTheThreeCheckedAreNotValidated() {
        byte[] report = utf8("{\"schema\": \"" + ReportCheck.SCHEMA_V1 + "\", \"tool\": {\"name\": \"witnyx\"}, "
                + "\"sbom\": {\"sha256\": \"" + SMALL_SBOM_SHA256 + "\"}, \"anything\": [1, {\"x\": null}]}");

        assertThatCode(() -> ReportCheck.check(report, SMALL_SBOM_SHA256)).doesNotThrowAnyException();
    }

    @Test
    void aReportForAnotherSbomIsAMismatch() {
        assertThat(refusal(utf8(REPORT), "0".repeat(64))).isEqualTo(IngestError.REPORT_SBOM_MISMATCH);
    }

    @Test
    void theHashIsComparedExactly() {
        byte[] upper = reportWith(SMALL_SBOM_SHA256, SMALL_SBOM_SHA256.toUpperCase(Locale.ROOT));

        assertThat(refusal(upper, SMALL_SBOM_SHA256)).isEqualTo(IngestError.REPORT_SBOM_MISMATCH);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "not json", "{\"schema\": ", "{} {}"})
    void anythingButStrictJsonIsNotJson(String text) {
        assertThat(refusal(utf8(text), SMALL_SBOM_SHA256)).isEqualTo(IngestError.REPORT_NOT_JSON);
    }

    @Test
    void aDuplicateMemberIsNotJson() {
        byte[] report = reportWith("\"findings\": [],", "\"findings\": [], \"findings\": [],");

        assertThat(refusal(report, SMALL_SBOM_SHA256)).isEqualTo(IngestError.REPORT_NOT_JSON);
    }

    @Test
    void utf16IsNotJson() {
        assertThat(refusal(REPORT.getBytes(StandardCharsets.UTF_16), SMALL_SBOM_SHA256))
                .isEqualTo(IngestError.REPORT_NOT_JSON);
    }

    private static final String SCHEMA = "\"schema\": \"" + ReportCheck.SCHEMA_V1 + "\"";
    private static final String TOOL = "\"tool\": {\"name\": \"witnyx\", \"version\": \"0.4.0\"}";
    private static final String SHA256 = "\"sha256\": \"" + SMALL_SBOM_SHA256 + "\"";

    /** {@code (text in the fixture, its replacement)}: each makes the report something other than a report v1. */
    static Stream<Arguments> notV1() {
        return Stream.of(
                arguments(SCHEMA, SCHEMA.replace("v1.json", "v2.json")),
                arguments(SCHEMA, "\"schemaVersion\": 1"),
                arguments(SCHEMA, "\"schema\": [\"" + ReportCheck.SCHEMA_V1 + "\"]"),
                arguments(TOOL, TOOL.replace("witnyx", "other-tool")),
                arguments(TOOL, "\"tool\": \"witnyx\""),
                arguments(SHA256, SHA256.replace("sha256", "digest")),
                arguments(SHA256, "\"sha256\": 25"));
    }

    @ParameterizedTest
    @MethodSource("notV1")
    void aReportThatIsNotV1IsRefused(String text, String replacement) {
        assertThat(refusal(reportWith(text, replacement), SMALL_SBOM_SHA256)).isEqualTo(IngestError.REPORT_NOT_V1);
    }

    /**
     * Plan K2, Interface 2: the same string as {@code Report.SCHEMA} and {@code UploadRules.REPORT_SCHEMA} in
     * {@code witnyx/witnyx}. No test sees both repositories; plan K2's Task 3 checks the three with grep.
     */
    @Test
    void theReportIdentifierIsTheOneTheCliWrites() {
        assertThat(ReportCheck.SCHEMA_V1).isEqualTo("https://witnyx.dev/schemas/report/v1.json");
    }

    /** Plan K2, ruling R5: the identifier from before the move is refused like any other wrong {@code schema}. */
    @Test
    void aReportWithTheOldIdentifierIsRefused() {
        byte[] report = reportWith(SCHEMA, "\"schema\": \"https://witnyx.com/schemas/report/v1.json\"");

        assertThat(refusal(report, SMALL_SBOM_SHA256)).isEqualTo(IngestError.REPORT_NOT_V1);
    }

    @ParameterizedTest
    @ValueSource(strings = {"[]", "\"" + ReportCheck.SCHEMA_V1 + "\"", "null"})
    void aJsonValueThatIsNoObjectIsNotV1(String text) {
        assertThat(refusal(utf8(text), SMALL_SBOM_SHA256)).isEqualTo(IngestError.REPORT_NOT_V1);
    }

    /** A report whose one finding has this package URL; the rest is the fixture's. */
    private static byte[] reportWithFindingPurl(String purl) {
        return reportWith("\"findings\": [],", "\"findings\": [{\"id\": \"CVE-2026-1\", \"component\": {\"purl\": \""
                + purl + "\"}}],");
    }

    private static IngestException purlRefusal(String purl) {
        IngestException e = catchThrowableOfType(IngestException.class,
                () -> ReportCheck.check(reportWithFindingPurl(purl), SMALL_SBOM_SHA256));
        assertThat(e).as("refused").isNotNull();
        return e;
    }

    @Test
    void aReportWithAnOverLongFindingPurlIsRefusedNamingTheBound() {
        String purl = "pkg:npm/" + "a".repeat(PurlBounds.MAX_LENGTH - "pkg:npm/".length() + 1);

        IngestException e = purlRefusal(purl);

        assertThat(e.error().status()).isEqualTo(400);
        assertThat(e.getMessage()).contains("2048 characters").doesNotContain("aaaa");
        assertThat(e.field()).isNull();
    }

    @Test
    void aReportWithAFindingPurlOfTooManySlashesIsRefusedNamingTheBound() {
        IngestException e = purlRefusal("pkg:" + "/".repeat(PurlBounds.MAX_SLASHES + 1) + "npm/a@1");

        assertThat(e.error().status()).isEqualTo(400);
        assertThat(e.getMessage()).contains("16 slashes");
        assertThat(e.field()).isNull();
    }

    @Test
    void aReportWithFindingPurlsAtExactlyTheBoundsPasses() {
        String longest = "pkg:npm/" + "a".repeat(PurlBounds.MAX_LENGTH - "pkg:npm/".length());
        String slashiest = "pkg:" + "/".repeat(PurlBounds.MAX_SLASHES) + "npm/a@1";

        assertThat(longest).hasSize(PurlBounds.MAX_LENGTH);
        assertThatCode(() -> ReportCheck.check(reportWithFindingPurl(longest), SMALL_SBOM_SHA256))
                .doesNotThrowAnyException();
        assertThatCode(() -> ReportCheck.check(reportWithFindingPurl(slashiest), SMALL_SBOM_SHA256))
                .doesNotThrowAnyException();
    }

    @Test
    void findingsWithoutAComponentOrAPurlStillPass() {
        byte[] report = reportWith("\"findings\": [],", "\"findings\": [{\"id\": \"A\"}, {\"component\": {}}, "
                + "{\"component\": {\"purl\": 5}}, {\"component\": \"x\"}, \"text\"],");

        assertThatCode(() -> ReportCheck.check(report, SMALL_SBOM_SHA256)).doesNotThrowAnyException();
    }
}
