package com.witnyx.cloud.archiver;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The sanity check on a fetched body (spec section 6.3, ruling 11). Its result goes into evidence, so every
 * expected value is exact. The fixtures have the shapes of ENISA's {@code /api/kev/dump} (a JSON array) and of
 * the CISA KEV catalog (an object whose {@code vulnerabilities} member is the array).
 */
class SnapshotValidatorTest {

    private static final URI URL = URI.create("https://feeds.example.test/feed.json");

    private static final SnapshotValidator.Result NOT_JSON =
            new SnapshotValidator.Result(false, "invalid: not json", null);
    private static final SnapshotValidator.Result POINTER_NOT_FOUND =
            new SnapshotValidator.Result(false, "invalid: pointer not found", null);
    private static final SnapshotValidator.Result NOT_AN_ARRAY =
            new SnapshotValidator.Result(false, "invalid: not an array", null);

    @Test
    void anEnisaDumpWithEnoughEntriesIsOk() {
        SnapshotValidator.Result result = SnapshotValidator.validate(enisaDump(), source("", 3));

        assertThat(result).isEqualTo(new SnapshotValidator.Result(true, "ok", 3));
    }

    @Test
    void aCisaCatalogWithEnoughVulnerabilitiesIsOk() {
        SnapshotValidator.Result result = SnapshotValidator.validate(cisaKev(), source("/vulnerabilities", 2));

        assertThat(result).isEqualTo(new SnapshotValidator.Result(true, "ok", 2));
    }

    @Test
    void fewerItemsThanTheMinimumIsInvalidButStillCounted() {
        SnapshotValidator.Result result = SnapshotValidator.validate(enisaDump(), source("", 4));

        assertThat(result).isEqualTo(new SnapshotValidator.Result(false, "invalid: too few items", 3));
    }

    @Test
    void anEmptyArrayHasTooFewItems() {
        SnapshotValidator.Result result = SnapshotValidator.validate(utf8("[]"), source("", 1));

        assertThat(result).isEqualTo(new SnapshotValidator.Result(false, "invalid: too few items", 0));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "/vulns", "/Vulnerabilities", "/vulnerabilities/2", "/vulnerabilities/-", "/vulnerabilities/01",
            "/vulnerabilities/x", "/count/x", "/title/0", "/vulnerabilities/99999999999999999999"})
    void aPointerToNothingInTheCatalogIsNotFound(String pointer) {
        assertThat(SnapshotValidator.validate(cisaKev(), source(pointer, 1))).isEqualTo(POINTER_NOT_FOUND);
    }

    @Test
    void aMemberNameDoesNotSelectFromAnArray() {
        SnapshotValidator.Result result = SnapshotValidator.validate(enisaDump(), source("/vulnerabilities", 1));

        assertThat(result).isEqualTo(POINTER_NOT_FOUND);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "/count", "/title", "/vulnerabilities/0", "/vulnerabilities/1/cveID"})
    void aPointerToAnObjectOrAScalarIsNotAnArray(String pointer) {
        assertThat(SnapshotValidator.validate(cisaKev(), source(pointer, 1))).isEqualTo(NOT_AN_ARRAY);
    }

    @Test
    void aScalarRootIsNotAnArray() {
        assertThat(SnapshotValidator.validate(utf8("1781"), source("", 1))).isEqualTo(NOT_AN_ARRAY);
    }

    @Test
    void aPointerCanStepThroughArrayIndexes() {
        SnapshotValidator.Result result = SnapshotValidator.validate(cisaKev(), source("/vulnerabilities/0/cwes", 3));

        assertThat(result).isEqualTo(new SnapshotValidator.Result(true, "ok", 3));
    }

    @Test
    void escapedPointerTokensAreDecoded() {
        byte[] body = utf8("{\"a/b\": {\"m~n\": [1, 2]}, \"a~1b\": 0}");

        SnapshotValidator.Result result = SnapshotValidator.validate(body, source("/a~1b/m~0n", 2));

        assertThat(result).isEqualTo(new SnapshotValidator.Result(true, "ok", 2));
    }

    @Test
    void numbersOutsideTheEvidenceModelAreStillJson() {
        byte[] body = utf8("[1.5, 2e3, -0.0, 123456789012345678901234567890]");

        SnapshotValidator.Result result = SnapshotValidator.validate(body, source("", 4));

        assertThat(result).isEqualTo(new SnapshotValidator.Result(true, "ok", 4));
    }

    @Test
    void aUtf8ByteOrderMarkIsIgnored() {
        byte[] body = {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF, '[', '1', ']'};

        SnapshotValidator.Result result = SnapshotValidator.validate(body, source("", 1));

        assertThat(result).isEqualTo(new SnapshotValidator.Result(true, "ok", 1));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "", "   ", "<html><body>Service Unavailable</body></html>", "[1, 2", "[1, 2] x", "[1] [2]",
            "{\"vulnerabilities\": [1]} }", "[NaN]", "{'a': 1}", "[1, 2,]", "// list\n[1]"})
    void textThatIsNotOneJsonValueIsNotJson(String text) {
        assertThat(SnapshotValidator.validate(utf8(text), source("", 1))).isEqualTo(NOT_JSON);
    }

    @Test
    void invalidUtf8IsNotJson() {
        byte[] body = {'[', '"', 'a', (byte) 0xFF, '"', ']'};

        assertThat(SnapshotValidator.validate(body, source("", 1))).isEqualTo(NOT_JSON);
    }

    @ParameterizedTest
    @ValueSource(strings = {"UTF-16BE", "UTF-16LE", "UTF-16", "UTF-32BE", "UTF-32LE"})
    void jsonInUtf16OrUtf32IsNotJson(String charset) {
        byte[] body = "[\"CVE-2021-44228\"]".getBytes(Charset.forName(charset));

        assertThat(SnapshotValidator.validate(body, source("", 1))).isEqualTo(NOT_JSON);
    }

    @Test
    void aTruncatedCatalogIsNotJsonEvenThoughItsArrayIsComplete() {
        String text = new String(cisaKev(), StandardCharsets.UTF_8).strip();
        byte[] truncated = utf8(text.substring(0, text.length() - 1));

        assertThat(SnapshotValidator.validate(truncated, source("/vulnerabilities", 1))).isEqualTo(NOT_JSON);
    }

    @Test
    void contentAfterAMissingPointerStillHasToBeJson() {
        byte[] body = utf8("{\"a\": 1} garbage");

        assertThat(SnapshotValidator.validate(body, source("/b", 1))).isEqualTo(NOT_JSON);
    }

    @Test
    void nestingUpToJacksonsDepthLimitIsJson() {
        byte[] body = utf8("[".repeat(500) + "]".repeat(500));

        assertThat(SnapshotValidator.validate(body, source("", 1)))
                .isEqualTo(new SnapshotValidator.Result(true, "ok", 1));
    }

    @Test
    void nestingDeeperThanJacksonsDepthLimitIsNotJson() {
        byte[] body = utf8("[".repeat(501) + "]".repeat(501));

        assertThat(SnapshotValidator.validate(body, source("", 1))).isEqualTo(NOT_JSON);
    }

    private static SourceDefinition source(String itemsPointer, int minItems) {
        return new SourceDefinition("test-feed", URL, 1_000_000, itemsPointer, minItems);
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    static byte[] enisaDump() {
        return resource("/archiver/enisa-kev-dump.json");
    }

    static byte[] cisaKev() {
        return resource("/archiver/cisa-kev.json");
    }

    private static byte[] resource(String name) {
        try (InputStream in = SnapshotValidatorTest.class.getResourceAsStream(name)) {
            if (in == null) {
                throw new IllegalStateException("missing test resource " + name);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
