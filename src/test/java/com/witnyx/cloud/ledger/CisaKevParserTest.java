package com.witnyx.cloud.ledger;

import com.witnyx.cloud.crypto.Sha256;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

/** CISA KEV snapshots: each listed CVE is an observation that it is exploited (spec section 6.3, ruling 27). */
class CisaKevParserTest {

    private static final Instant RECORDED_AT = Instant.parse("2026-11-16T07:15:02.345Z");

    private final CisaKevParser parser = new CisaKevParser();

    @Test
    void itReadsTheCisaKevSnapshots() {
        assertThat(parser.snapshotSource()).isEqualTo("cisa-kev");
    }

    @Test
    void eachListedCveIsAnObservedExploitedListingAsOfTheSnapshot() throws LedgerRejectedException {
        byte[] body = resource("/archiver/cisa-kev.json");
        String sha256 = Sha256.hex(body);

        List<Observation> observations = parser.parse(input(body));

        assertThat(observations).containsExactly(
                new Observation("cisa-kev", "observed", "CVE-2021-44228", List.of("CVE-2021-44228"), null, null,
                        true, RECORDED_AT, sha256, null),
                new Observation("cisa-kev", "observed", "CVE-2023-4966", List.of("CVE-2023-4966"), null, null,
                        true, RECORDED_AT, sha256, null));
    }

    @Test
    void anEmptyListGivesNothing() throws LedgerRejectedException {
        assertThat(parser.parse(input("{\"count\":0,\"vulnerabilities\":[]}"))).isEmpty();
    }

    @Test
    void itemsWithoutACveIdAreSkippedAndTheOthersKept() throws LedgerRejectedException {
        String body = """
                {"vulnerabilities":[
                  {"vendorProject":"none"},
                  {"cveID":null},
                  {"cveID":202144228},
                  {"cveID":["CVE-2021-44228"]},
                  {"cveID":"cve-2021-44228"},
                  {"cveID":" CVE-2021-44228"},
                  {"cveID":"CVE-2021-44228 "},
                  {"cveID":"CVE-21-44228"},
                  {"cveID":"CVE-2021-123"},
                  {"cveId":"CVE-2021-44228"},
                  "CVE-2021-44228",
                  ["CVE-2021-44228"],
                  null,
                  {"cveID":"CVE-2023-4966"}
                ]}""";

        assertThat(parser.parse(input(body))).extracting(Observation::recordId).containsExactly("CVE-2023-4966");
    }

    @Test
    void aCveListedTwiceGivesOneObservation() throws LedgerRejectedException {
        String body = "{\"vulnerabilities\":[{\"cveID\":\"CVE-2023-4966\"},{\"cveID\":\"CVE-2021-44228\"},"
                + "{\"cveID\":\"CVE-2023-4966\"}]}";

        assertThat(parser.parse(input(body))).extracting(Observation::recordId)
                .containsExactly("CVE-2023-4966", "CVE-2021-44228");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "[{\"cveID\":\"CVE-2021-44228\"}]",
            "\"vulnerabilities\"",
            "null",
            "{}",
            "{\"vulnerabilities\":null}",
            "{\"vulnerabilities\":{\"cveID\":\"CVE-2021-44228\"}}",
            "{\"vulnerabilities\":\"CVE-2021-44228\"}",
            "{\"Vulnerabilities\":[{\"cveID\":\"CVE-2021-44228\"}]}"})
    void aRootOrListOfTheWrongShapeIsAnUnexpectedShape(String body) {
        assertThat(rejection(body)).isEqualTo(Rejection.UNEXPECTED_SHAPE);
    }

    @Test
    void aDuplicateMemberRejectsTheWholeSnapshot() {
        String body = "{\"vulnerabilities\":[{\"cveID\":\"CVE-2021-44228\"},"
                + "{\"cveID\":\"CVE-2023-4966\",\"cveID\":\"CVE-2023-3519\"}]}";

        assertThat(rejection(body)).isEqualTo(Rejection.DUPLICATE_MEMBER);
    }

    @Test
    void aBodyThatIsNotJsonIsRejected() {
        assertThat(rejection("{\"vulnerabilities\":[")).isEqualTo(Rejection.NOT_JSON);
    }

    private Rejection rejection(String body) {
        LedgerRejectedException e = catchThrowableOfType(LedgerRejectedException.class,
                () -> parser.parse(input(body)));
        assertThat(e).as("rejected").isNotNull();
        return e.rejection();
    }

    private static ParseInput input(String body) {
        return input(body.getBytes(StandardCharsets.UTF_8));
    }

    private static ParseInput input(byte[] body) {
        return new ParseInput("cisa-kev", 42, RECORDED_AT, Sha256.hex(body), body, null, null, Map.of());
    }

    static byte[] resource(String name) {
        try (InputStream in = CisaKevParserTest.class.getResourceAsStream(name)) {
            if (in == null) {
                throw new IllegalStateException("missing test resource " + name);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
