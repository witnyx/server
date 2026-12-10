package com.witnyx.cloud.ledger;

import com.witnyx.cloud.crypto.Sha256;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.assertj.core.api.Assertions.tuple;

/**
 * ENISA's exploited list: each listed CVE is an observation that it is exploited, with its EUVD ID as an alias
 * (spec section 6.3, ruling 27: an ENISA-only listing counts).
 */
class EnisaKevParserTest {

    private static final Instant RECORDED_AT = Instant.parse("2026-11-16T07:15:01.234Z");

    private final EnisaKevParser parser = new EnisaKevParser();

    @Test
    void itReadsTheEnisaKevSnapshots() {
        assertThat(parser.snapshotSource()).isEqualTo("enisa-kev");
    }

    @Test
    void eachListedCveIsAnObservedExploitedListingWithItsEuvdAlias() throws LedgerRejectedException {
        byte[] body = CisaKevParserTest.resource("/archiver/enisa-kev-dump.json");
        String sha256 = Sha256.hex(body);

        List<Observation> observations = parser.parse(input(body));

        assertThat(observations).containsExactly(
                new Observation("enisa-kev", "observed", "CVE-2021-44228",
                        List.of("CVE-2021-44228", "EUVD-2021-34768"), null, null, true, RECORDED_AT, sha256, null),
                new Observation("enisa-kev", "observed", "CVE-2023-3519",
                        List.of("CVE-2023-3519", "EUVD-2023-44176"), null, null, true, RECORDED_AT, sha256, null),
                new Observation("enisa-kev", "observed", "CVE-2023-4966",
                        List.of("CVE-2023-4966", "EUVD-2023-54802"), null, null, true, RECORDED_AT, sha256, null));
    }

    @Test
    void anEmptyListGivesNothing() throws LedgerRejectedException {
        assertThat(parser.parse(input("[]"))).isEmpty();
    }

    @Test
    void theEuvdIdIsOptionalAndOnlyAValidOneBecomesAnAlias() throws LedgerRejectedException {
        String body = """
                [
                  {"cveId":"CVE-2021-0001"},
                  {"cveId":"CVE-2021-0002","euvdId":null},
                  {"cveId":"CVE-2021-0003","euvdId":"euvd-2021-1"},
                  {"cveId":"CVE-2021-0004","euvdId":"EUVD-21-1"},
                  {"cveId":"CVE-2021-0005","euvdId":20211},
                  {"cveId":"CVE-2021-0006","euvdId":"EUVD-2021-1 "},
                  {"cveId":"CVE-2021-0007","euvdId":"EUVD-2021-7"}
                ]""";

        assertThat(parser.parse(input(body))).extracting(Observation::aliases).containsExactly(
                List.of("CVE-2021-0001"),
                List.of("CVE-2021-0002"),
                List.of("CVE-2021-0003"),
                List.of("CVE-2021-0004"),
                List.of("CVE-2021-0005"),
                List.of("CVE-2021-0006"),
                List.of("CVE-2021-0007", "EUVD-2021-7"));
    }

    @Test
    void itemsWithoutACveIdAreSkippedAndTheOthersKept() throws LedgerRejectedException {
        String body = """
                [
                  {"euvdId":"EUVD-2025-1"},
                  {"cveId":null,"euvdId":"EUVD-2025-2"},
                  {"cveId":2021,"euvdId":"EUVD-2025-3"},
                  {"cveId":"cve-2021-44228"},
                  {"cveId":"CVE-2021-44228\\n"},
                  {"cveID":"CVE-2021-44228"},
                  "CVE-2021-44228",
                  null,
                  {"cveId":"CVE-2023-3519","euvdId":"EUVD-2023-44176"}
                ]""";

        assertThat(parser.parse(input(body))).extracting(Observation::recordId).containsExactly("CVE-2023-3519");
    }

    @Test
    void aCveListedTwiceGivesOneObservationWithEveryEuvdId() throws LedgerRejectedException {
        String body = "[{\"cveId\":\"CVE-2023-3519\",\"euvdId\":\"EUVD-2023-44176\"},"
                + "{\"cveId\":\"CVE-2021-44228\"},"
                + "{\"cveId\":\"CVE-2023-3519\",\"euvdId\":\"EUVD-2023-1\"}]";

        assertThat(parser.parse(input(body))).extracting(Observation::recordId, Observation::aliases).containsExactly(
                tuple("CVE-2023-3519",
                        List.of("CVE-2023-3519", "EUVD-2023-1", "EUVD-2023-44176")),
                tuple("CVE-2021-44228", List.of("CVE-2021-44228")));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"vulnerabilities\":[]}",
            "{\"cveId\":\"CVE-2021-44228\"}",
            "\"CVE-2021-44228\"",
            "null",
            "1"})
    void aRootThatIsNotAListIsAnUnexpectedShape(String body) {
        assertThat(rejection(body)).isEqualTo(Rejection.UNEXPECTED_SHAPE);
    }

    @Test
    void aDuplicateMemberRejectsTheWholeSnapshot() {
        assertThat(rejection("[{\"cveId\":\"CVE-2021-44228\",\"euvdId\":\"EUVD-2021-1\",\"euvdId\":\"EUVD-2021-2\"}]"))
                .isEqualTo(Rejection.DUPLICATE_MEMBER);
    }

    @Test
    void aBodyThatIsNotJsonIsRejected() {
        assertThat(rejection("<html>maintenance</html>")).isEqualTo(Rejection.NOT_JSON);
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
        return new ParseInput("enisa-kev", 41, RECORDED_AT, Sha256.hex(body), body, null, null, Map.of());
    }
}
