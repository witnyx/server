package com.witnyx.cloud.ingest;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.ingest.ParsedSbom.ComponentRow;
import com.witnyx.core.error.ErrorCode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

@ExtendWith(OutputCaptureExtension.class)
class SbomIntakeTest {

    /** Task 1's fixture: CycloneDX 1.6 JSON, three components, two with a versioned package URL. */
    static final String SMALL_SBOM_SHA256 = "25f0f653d9c9fb7a2e40b51c25915a17e4ce868168ed7137f0506555de042cce";

    static byte[] fixture(String name) {
        try (InputStream in = SbomIntakeTest.class.getResourceAsStream("/sbom/" + name)) {
            if (in == null) {
                throw new IllegalStateException("no fixture " + name);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** A CycloneDX 1.6 JSON SBOM with these components, given as JSON objects. */
    private static byte[] cycloneDx(String specVersion, String... components) {
        return ("{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"" + specVersion + "\", \"version\": 1, "
                + "\"components\": [" + String.join(", ", components) + "]}").getBytes(StandardCharsets.UTF_8);
    }

    private static String component(String name, String version, String purl) {
        return "{\"type\": \"library\", \"name\": \"" + name + "\", \"version\": \"" + version + "\""
                + (purl == null ? "" : ", \"purl\": \"" + purl + "\"") + "}";
    }

    /** The JSON escape of one UTF-16 code unit, built without writing a backslash-u in this source. */
    private static String escaped(int codeUnit) {
        return String.valueOf((char) 0x5C) + "u" + String.format("%04x", codeUnit);
    }

    private static IngestException refusal(byte[] sbom) {
        IngestException e = catchThrowableOfType(IngestException.class, () -> SbomIntake.read(sbom));
        assertThat(e).as("refused").isNotNull();
        return e;
    }

    @Test
    void theSmallCycloneDxJsonIsReadInSbomOrder() {
        ParsedSbom sbom = SbomIntake.read(fixture("cyclonedx-small.json"));

        assertThat(sbom.sha256()).isEqualTo(SMALL_SBOM_SHA256);
        assertThat(sbom.format()).isEqualTo("cyclonedx");
        assertThat(sbom.specVersion()).isEqualTo("1.6");
        assertThat(sbom.components()).isEqualTo(3);
        assertThat(sbom.componentsWithPurl()).isEqualTo(2);
        assertThat(sbom.rows()).containsExactly(
                new ComponentRow(0, "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "log4j-core", "2.14.1"),
                new ComponentRow(1, "pkg:npm/lodash@4.17.20", "lodash", "4.17.20"),
                new ComponentRow(2, null, "billing-rules", "3.2.0"));
    }

    /** The canonical form drops qualifiers; a package URL without a version is no package URL here. */
    @Test
    void cycloneDxXmlIsReadAndPackageUrlsAreCanonical() {
        byte[] bytes = fixture("cyclonedx-small.xml");

        ParsedSbom sbom = SbomIntake.read(bytes);

        assertThat(sbom.sha256()).isEqualTo(Sha256.hex(bytes));
        assertThat(sbom.format()).isEqualTo("cyclonedx");
        assertThat(sbom.specVersion()).isEqualTo("1.6");
        assertThat(sbom.components()).isEqualTo(2);
        assertThat(sbom.componentsWithPurl()).isEqualTo(1);
        assertThat(sbom.rows()).containsExactly(
                new ComponentRow(0, "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1", "log4j-core", "2.17.1"),
                new ComponentRow(1, null, "left-pad", "1.3.0"));
    }

    @Test
    void spdx23JsonIsReadWithoutItsDescribedPackage() {
        ParsedSbom sbom = SbomIntake.read(fixture("spdx-2.3-small.json"));

        assertThat(sbom.format()).isEqualTo("spdx");
        assertThat(sbom.specVersion()).isEqualTo("2.3");
        assertThat(sbom.components()).isEqualTo(2);
        assertThat(sbom.componentsWithPurl()).isEqualTo(2);
        assertThat(sbom.rows()).containsExactly(
                new ComponentRow(0, "pkg:pypi/django@4.2.0", "Django", "4.2.0"),
                new ComponentRow(1, "pkg:npm/%40angular/core@17.0.0", "@angular/core", "17.0.0"));
    }

    @ParameterizedTest
    @CsvSource({
            "spdx-2.1.json,       SBOM_UNSUPPORTED",
            "not-an-sbom.json,    SBOM_UNSUPPORTED",
            "cyclonedx-empty.json, SBOM_EMPTY"})
    void aFixtureTheCoreRefusesGetsItsCode(String fixture, IngestError expected) {
        IngestException e = refusal(fixture(fixture));

        assertThat(e.error()).isEqualTo(expected);
        assertThat(e.getMessage()).isEqualTo(expected.message());
        assertThat(e.getCause()).isNull();
    }

    /** The core says WX-SBOM-PARSE for all of these; its message would quote the input, so it is never used. */
    @ParameterizedTest
    @ValueSource(strings = {
            "", "  \n ", "{\"bomFormat\": \"CycloneDX\", \"secret-marker\"", "secret-marker", "[1, 2]",
            "<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\"><components>secret-marker",
            "<?xml version=\"1.0\"?><!DOCTYPE bom [<!ENTITY secret-marker SYSTEM \"file:///etc/passwd\">]>"
                    + "<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\"><components/></bom>"})
    void whatTheCoreCannotParseIsNotParsed(String text) {
        IngestException e = refusal(text.getBytes(StandardCharsets.UTF_8));

        assertThat(e.error()).isEqualTo(IngestError.SBOM_NOT_PARSED);
        assertThat(e.getMessage()).isEqualTo("the SBOM could not be parsed").doesNotContain("secret-marker");
        assertThat(e.getCause()).isNull();
    }

    @Test
    void xmlThatIsNotCycloneDxIsUnsupported() {
        IngestException e = refusal("<html><body>secret-marker</body></html>".getBytes(StandardCharsets.UTF_8));

        assertThat(e.error()).isEqualTo(IngestError.SBOM_UNSUPPORTED);
        assertThat(e.getMessage()).doesNotContain("secret-marker");
    }

    @ParameterizedTest
    @EnumSource(ErrorCode.class)
    void everyCoreCodeMapsToAnUploadError(ErrorCode code) {
        IngestError expected = switch (code) {
            case SBOM_UNSUPPORTED -> IngestError.SBOM_UNSUPPORTED;
            case SBOM_EMPTY -> IngestError.SBOM_EMPTY;
            default -> IngestError.SBOM_NOT_PARSED;
        };

        assertThat(SbomIntake.error(code)).isEqualTo(expected);
        assertThat(SbomIntake.error(null)).isEqualTo(IngestError.SBOM_NOT_PARSED);
    }

    /**
     * SBOM text that PostgreSQL or evidence would refuse is made storable: U+0000 and a lone surrogate become
     * U+FFFD and a long name is cut.
     */
    @Test
    void sbomTextIsMadeStorable() {
        String replacement = String.valueOf((char) 0xFFFD);
        byte[] bytes = cycloneDx("1.6",
                component("nul" + escaped(0x0000) + "name", "1.0" + escaped(0xD800), "pkg:npm/a@1.0"),
                component("n".repeat(3000), "v".repeat(2049), null));

        ParsedSbom sbom = SbomIntake.read(bytes);

        assertThat(sbom.specVersion()).isEqualTo("1.6");
        assertThat(sbom.rows()).containsExactly(
                new ComponentRow(0, "pkg:npm/a@1.0", "nul" + replacement + "name", "1.0" + replacement),
                new ComponentRow(1, null, "n".repeat(SbomIntake.MAX_TEXT), "v".repeat(SbomIntake.MAX_TEXT)));
    }

    /** The spec version goes into permanent evidence, so only a version-shaped one is kept. */
    @ParameterizedTest
    @ValueSource(strings = {"1.6", "1.10", "2.3", "1.6.1"})
    void aVersionShapedSpecVersionIsKept(String version) {
        assertThat(SbomIntake.read(cycloneDx(version, component("a", "1", null))).specVersion()).isEqualTo(version);
    }

    @Test
    void aSpecVersionThatIsNotVersionShapedIsNull() {
        for (String hostile : new String[] {"1." + "6".repeat(300), "Acme Corp", "", "v1.6", "1.6-beta",
                "1.6" + escaped(0x0001) + "x", "1.6" + escaped(0x202E) + "x", "1.6" + escaped(0xD800) + "x"}) {
            assertThat(SbomIntake.read(cycloneDx(hostile, component("a", "1", null))).specVersion())
                    .as(hostile).isNull();
        }
        // The core may trim or drop such a character itself; whatever it passes on is kept only when version-shaped.
        for (String hostile : new String[] {"1.6" + escaped(0x0001), "1.6" + escaped(0x000A), "1.6 ", escaped(0x202E) + "1.6"}) {
            assertThat(SbomIntake.read(cycloneDx(hostile, component("a", "1", null))).specVersion())
                    .as(hostile).satisfiesAnyOf(v -> assertThat(v).isNull(), v -> assertThat(v).isEqualTo("1.6"));
        }
    }

    /** A package URL is never cut, since a cut one would name another version: it is dropped instead. */
    @Test
    void aPackageUrlThatCannotBeKeptWholeCountsAsNone() {
        String longVersion = "1." + "9".repeat(SbomIntake.MAX_TEXT);
        String oddType = "pkg:np" + (char) 0xE9 + "m/x@1.0";
        byte[] bytes = cycloneDx("1.6",
                component("long", longVersion, "pkg:npm/long@" + longVersion),
                component("odd", "1.0", oddType),
                component("fine", "1.0", "pkg:npm/fine@1.0"));

        ParsedSbom sbom = SbomIntake.read(bytes);

        assertThat(sbom.rows()).extracting(ComponentRow::purl).containsExactly(null, null, "pkg:npm/fine@1.0");
        assertThat(sbom.components()).isEqualTo(3);
        assertThat(sbom.componentsWithPurl()).isEqualTo(1);
    }

    /**
     * Syft writes an RPM's epoch only as a qualifier, and OSV's ranges carry it in their versions (issue #10), so
     * the epoch is kept when it changes the version rpm or dpkg compares. Besides {@code distro}, no other qualifier
     * is kept.
     */
    @Test
    void anEpochThatChangesTheVersionIsKept() {
        byte[] bytes = cycloneDx("1.6",
                component("openssl", "1:1.1.1k-9.el8_7",
                        "pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7?arch=x86_64&epoch=1"),
                component("tzdata", "2023c-1.el8", "pkg:rpm/almalinux/tzdata@2023c-1.el8?arch=noarch&epoch=0"),
                component("curl", "1:7.61.1-30.el8", "pkg:rpm/almalinux/curl@1%3A7.61.1-30.el8?epoch=1"),
                component("bash", "2:5.2-1", "pkg:deb/debian/bash@5.2-1?epoch=2"),
                component("left-pad", "1.3.0", "pkg:npm/left-pad@1.3.0?epoch=1"));

        assertThat(SbomIntake.read(bytes).rows()).extracting(ComponentRow::purl).containsExactly(
                "pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7?epoch=1",
                // rpm and dpkg read a missing epoch as 0
                "pkg:rpm/almalinux/tzdata@2023c-1.el8",
                // a version with an epoch of its own keeps it
                "pkg:rpm/almalinux/curl@1:7.61.1-30.el8",
                "pkg:deb/debian/bash@5.2-1?epoch=2",
                // only rpm and deb versions have an epoch
                "pkg:npm/left-pad@1.3.0");
    }

    /**
     * The {@code distro} qualifier is kept too (issue #16): it names the distribution release a Linux package was built
     * for, so known-when reads only the OSV entries for it. It comes before the epoch, as the purl spec's canonical
     * form sorts qualifiers, percent-encoded as the core encodes a package URL. An empty one is not kept.
     */
    @Test
    void theDistroIsKeptBeforeTheEpoch() {
        byte[] bytes = cycloneDx("1.6",
                component("openssl", "1:1.1.1k-9.el8_7",
                        "pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7?arch=x86_64&distro=almalinux-8&epoch=1"),
                component("openssl", "3.0.11-1~deb12u2",
                        "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12"),
                component("busybox", "1.36.1-r29", "pkg:apk/alpine/busybox@1.36.1-r29?arch=x86_64&distro=3.20.3"),
                component("openssl", "3.0.2-0ubuntu1.16",
                        "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.16?DISTRO=fips-preview%2Fjammy%20lts"),
                component("bash", "5.2-1", "pkg:deb/debian/bash@5.2-1?distro=&epoch=2"));

        assertThat(SbomIntake.read(bytes).rows()).extracting(ComponentRow::purl).containsExactly(
                "pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7?distro=almalinux-8&epoch=1",
                "pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12",
                "pkg:apk/alpine/busybox@1.36.1-r29?distro=3.20.3",
                "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.16?distro=fips-preview%2Fjammy%20lts",
                "pkg:deb/debian/bash@5.2-1?epoch=2");
    }

    /** A distro that would make the package URL too long is left out, and the package URL kept without it. */
    @Test
    void aDistroThatMakesThePackageUrlTooLongIsLeftOut() {
        // "pkg:rpm/", the name, "@1.0-1" and "?epoch=1": 2,048 characters
        String name = "a".repeat(SbomIntake.MAX_TEXT - 22);
        byte[] bytes = cycloneDx("1.6",
                component("long", "1:1.0-1", "pkg:rpm/" + name + "@1.0-1?distro=almalinux-8&epoch=1"),
                component("short", "1.0-1", "pkg:rpm/short@1.0-1?distro=" + "d".repeat(SbomIntake.MAX_TEXT)));

        assertThat(SbomIntake.read(bytes).rows()).extracting(ComponentRow::purl)
                .containsExactly("pkg:rpm/" + name + "@1.0-1?epoch=1", "pkg:rpm/short@1.0-1");
    }

    /** The epoch is part of the version, so a package URL too long to keep with it is dropped, never kept without. */
    @Test
    void aPackageUrlTooLongWithItsEpochCountsAsNone() {
        // "pkg:rpm/", the name, "@1.0-1" and "?epoch=1": 2,048 characters with the shorter name, 2,049 with the other
        String fits = "a".repeat(SbomIntake.MAX_TEXT - 22);
        String over = "b".repeat(SbomIntake.MAX_TEXT - 21);
        byte[] bytes = cycloneDx("1.6",
                component("fits", "1:1.0-1", "pkg:rpm/" + fits + "@1.0-1?epoch=1"),
                component("over", "1:1.0-1", "pkg:rpm/" + over + "@1.0-1?epoch=1"));

        assertThat(SbomIntake.read(bytes).rows()).extracting(ComponentRow::purl)
                .containsExactly("pkg:rpm/" + fits + "@1.0-1?epoch=1", null);
    }

    @Test
    void textIsCutWithoutSplittingASurrogatePair() {
        String face = new String(Character.toChars(0x1F600));

        assertThat(SbomIntake.text("a".repeat(2047) + face, 2048)).isEqualTo("a".repeat(2047));
        assertThat(SbomIntake.text("a".repeat(2046) + face, 2048)).isEqualTo("a".repeat(2046) + face);
        assertThat(SbomIntake.text(face + face, 3)).isEqualTo(face);
        assertThat(SbomIntake.text("abc", 2048)).isEqualTo("abc");
        assertThat(SbomIntake.text(null, 2048)).isNull();
    }

    @Test
    void loneSurrogatesAndNulBecomeTheReplacementCharacter() {
        String replacement = String.valueOf((char) 0xFFFD);
        String text = "a" + (char) 0xDC00 + "b" + (char) 0xD83D + (char) 0x0000;

        assertThat(SbomIntake.text(text, 2048)).isEqualTo("a" + replacement + "b" + replacement + replacement);
    }

    /** A defect in the reader is still a 400 for the customer, but the operator sees its class, never its text. */
    @Test
    void anUnexpectedReaderFailureIsLoggedByItsClassOnly(CapturedOutput output) {
        IngestException e = catchThrowableOfType(IngestException.class, () -> SbomIntake.read(
                new byte[] {'{', '}'}, (bytes, source) -> {
                    throw new IllegalStateException("secret-marker");
                }));

        assertThat(e).isNotNull();
        assertThat(e.error()).isEqualTo(IngestError.SBOM_NOT_PARSED);
        assertThat(e.getCause()).isNull();
        assertThat(output.getAll())
                .contains("WARN")
                .contains("ingest: the SBOM reader failed with java.lang.IllegalStateException; "
                        + "answered sbom_not_parsed")
                .doesNotContain("secret-marker");
    }

    /** An unreadable SBOM is the customer's: the core's exception is answered silently. */
    @Test
    void aCoreRefusalLogsNothing(CapturedOutput output) {
        IngestException e = refusal(fixture("cyclonedx-empty.json"));

        assertThat(e.error()).isEqualTo(IngestError.SBOM_EMPTY);
        assertThat(output.getAll()).doesNotContain("WARN");
        assertThat(refusal("secret-marker".getBytes(StandardCharsets.UTF_8)).error())
                .isEqualTo(IngestError.SBOM_NOT_PARSED);
        assertThat(output.getAll()).doesNotContain("WARN").doesNotContain("secret-marker");
    }
}
