package com.witnyx.cloud.ledger.nvd;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.ledger.LedgerRejectedException;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.ledger.ParseInput;
import com.witnyx.cloud.ledger.Rejection;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * NVD records become one reconstructed {@code nvd} observation as of the CVE's publication date (spec section 6.3,
 * ruling 22); the change history is stored for the dossier and gives none.
 */
class NvdParserTest {

    private static final Instant RECORDED_AT = Instant.parse("2026-11-16T02:42:07.123Z");
    private static final String LOG4SHELL = "CVE-2021-44228";
    private static final String RUN_START = "2026-11-16T02:42:00.000Z";
    private static final String CVE_KEY = "cve:" + LOG4SHELL + "@" + RUN_START;
    private static final String HISTORY_KEY = "history:" + LOG4SHELL + "@" + RUN_START;

    private final NvdParser parser = new NvdParser();

    @Test
    void itReadsTheNvdSnapshots() {
        assertThat(parser.snapshotSource()).isEqualTo("nvd");
    }

    /** The real answer of 16 Nov 2026: published {@code 2021-12-10T10:15:09.143}, which NVD writes in UTC. */
    @Test
    void theRealRecordIsOneObservationAsOfItsPublication() throws LedgerRejectedException {
        byte[] body = fixture("cve-CVE-2021-44228.json");

        assertThat(parser.parse(input(body, CVE_KEY))).containsExactly(new Observation("nvd", "reconstructed",
                LOG4SHELL, List.of(LOG4SHELL), null, null, false, Instant.parse("2021-12-10T10:15:09.143Z"),
                Sha256.hex(body), "nvd:cves/2.0:CVE-2021-44228"));
    }

    /** The history is stored for the dossier's change dates; it is not an observation, whatever it holds. */
    @ParameterizedTest
    @ValueSource(strings = {"cvehistory-CVE-2021-44228.json", "cve-CVE-2021-44228.json"})
    void aHistoryGivesNothing(String fixture) throws LedgerRejectedException {
        assertThat(parser.parse(input(fixture(fixture), HISTORY_KEY))).isEmpty();
        assertThat(parser.parse(input(utf8("not json"), HISTORY_KEY))).isEmpty();
    }

    /** NVD writes {@code published} without a zone, in UTC, with up to three fraction digits. */
    @ParameterizedTest
    @CsvSource({
            "2021-12-10T10:15:09.143, 2021-12-10T10:15:09.143Z",
            "2021-12-10T10:15:09.14, 2021-12-10T10:15:09.140Z",
            "2021-12-10T10:15:09.1, 2021-12-10T10:15:09.100Z",
            "2021-12-10T10:15:09, 2021-12-10T10:15:09Z",
            "1999-01-01T00:00:00.000, 1999-01-01T00:00:00Z",
            "2024-02-29T23:59:59.999, 2024-02-29T23:59:59.999Z"})
    void publishedIsReadAsUtc(String published, String expected) throws LedgerRejectedException {
        List<Observation> observations = parser.parse(input(utf8(answer(LOG4SHELL, published)), CVE_KEY));

        assertThat(observations).extracting(Observation::asOf).containsExactly(Instant.parse(expected));
    }

    @ParameterizedTest
    @ValueSource(strings = {"2021-12-10T10:15:09.1430", "2021-12-10T10:15:09.143Z", "2021-12-10T10:15:09+00:00",
            "2021-12-10 10:15:09.143", "2021-12-10T10:15", "2021-12-10", "2021-13-10T10:15:09.143",
            "2023-02-29T10:15:09.143", "2021-12-10T24:00:00.000", "2021-12-10T10:15:09.", "", " 2021-12-10T10:15:09"})
    void aPublishedValueOfAnotherFormIsRejected(String published) {
        assertRejected(answer(LOG4SHELL, published), CVE_KEY);
    }

    /** The answer must be about the CVE the item asked for. */
    @ParameterizedTest
    @ValueSource(strings = {"CVE-2021-45046", "cve-2021-44228", "CVE-2021-442280", "GHSA-jfh8-c2jp-5v3q"})
    void aRecordOfAnotherIdIsRejected(String id) {
        assertRejected(answer(id, "2021-12-10T10:15:09.143"), CVE_KEY);
    }

    /** NVD answers a CVE it does not have yet with no results: nothing, so the snapshotter asks again. */
    @ParameterizedTest
    @ValueSource(strings = {
            "{\"resultsPerPage\":0,\"startIndex\":0,\"totalResults\":0,\"vulnerabilities\":[]}",
            "{\"totalResults\":0}"})
    void noResultsGiveNothing(String body) throws LedgerRejectedException {
        assertThat(parser.parse(input(utf8(body), CVE_KEY))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "[]",
            "null",
            "{}",
            "{\"totalResults\":null}",
            "{\"totalResults\":\"1\"}",
            "{\"totalResults\":1.5}",
            "{\"totalResults\":-1}",
            "{\"totalResults\":1}",
            "{\"totalResults\":1,\"vulnerabilities\":null}",
            "{\"totalResults\":1,\"vulnerabilities\":{}}",
            "{\"totalResults\":1,\"vulnerabilities\":[]}",
            "{\"totalResults\":1,\"vulnerabilities\":[7]}",
            "{\"totalResults\":1,\"vulnerabilities\":[{}]}",
            "{\"totalResults\":1,\"vulnerabilities\":[{\"cve\":[]}]}",
            "{\"totalResults\":1,\"vulnerabilities\":[{\"cve\":{\"published\":\"2021-12-10T10:15:09.143\"}}]}",
            "{\"totalResults\":1,\"vulnerabilities\":[{\"cve\":{\"id\":\"CVE-2021-44228\"}}]}",
            "{\"totalResults\":1,\"vulnerabilities\":[{\"cve\":{\"id\":\"CVE-2021-44228\",\"published\":null}}]}",
            "{\"totalResults\":1,\"vulnerabilities\":[{\"cve\":{\"id\":\"CVE-2021-44228\",\"published\":7}}]}"})
    void anAnswerOfAnotherShapeIsRejected(String body) {
        assertRejected(body, CVE_KEY);
    }

    /**
     * Only the snapshotter's keys, {@code cve:<CVE>@<run start>} and {@code history:<CVE>@<run start>}, say what was
     * asked.
     */
    @ParameterizedTest
    @ValueSource(strings = {"CVE-2021-44228@2026-11-16T02:42:00.000Z", "cve:CVE-2021-44228", "cve:CVE-2021-44228@",
            "cve:@2026-11-16T02:42:00.000Z", "cve:CVE-21-44228@2026-11-16T02:42:00.000Z",
            "cve:cve-2021-44228@2026-11-16T02:42:00.000Z", "CVE:CVE-2021-44228@2026-11-16T02:42:00.000Z",
            "cve:CVE-2021-44228@yesterday", "cve:CVE-2021-44228@2026-11-16T02:42:00.000Z@2026-11-16T02:42:00.000Z",
            "history:CVE-2021-44228", "history:GHSA-jfh8-c2jp-5v3q@2026-11-16T02:42:00.000Z",
            "record:CVE-2021-44228@2026-11-16T02:42:00.000Z"})
    void anItemKeyThatNamesNoCveIsRejected(String itemKey) {
        assertRejected(answer(LOG4SHELL, "2021-12-10T10:15:09.143"), itemKey);
    }

    @Test
    void aSnapshotWithoutAnItemKeyIsRejected() {
        byte[] body = fixture("cve-CVE-2021-44228.json");
        ParseInput single = new ParseInput("nvd", 42, RECORDED_AT, Sha256.hex(body), body, null, null, Map.of());

        assertThatThrownBy(() -> parser.parse(single))
                .isInstanceOf(LedgerRejectedException.class)
                .extracting(e -> ((LedgerRejectedException) e).rejection())
                .isEqualTo(Rejection.UNEXPECTED_SHAPE);
    }

    @Test
    void brokenJsonAndDuplicateMembersAreRejectedAsLedgerJsonSays() {
        assertThatThrownBy(() -> parser.parse(input(utf8("{\"totalResults\":"), CVE_KEY)))
                .isInstanceOf(LedgerRejectedException.class)
                .extracting(e -> ((LedgerRejectedException) e).rejection())
                .isEqualTo(Rejection.NOT_JSON);
        assertThatThrownBy(() -> parser.parse(input(utf8("{\"totalResults\":0,\"totalResults\":0}"), CVE_KEY)))
                .isInstanceOf(LedgerRejectedException.class)
                .extracting(e -> ((LedgerRejectedException) e).rejection())
                .isEqualTo(Rejection.DUPLICATE_MEMBER);
    }

    private void assertRejected(String body, String itemKey) {
        assertThatThrownBy(() -> parser.parse(input(utf8(body), itemKey)))
                .isInstanceOf(LedgerRejectedException.class)
                .extracting(e -> ((LedgerRejectedException) e).rejection())
                .isEqualTo(Rejection.UNEXPECTED_SHAPE);
    }

    /** NVD's answer for one CVE, as the real one is laid out. */
    private static String answer(String id, String published) {
        return "{\"resultsPerPage\":1,\"startIndex\":0,\"totalResults\":1,\"format\":\"NVD_CVE\",\"version\":\"2.0\","
                + "\"vulnerabilities\":[{\"cve\":{\"id\":\"" + id + "\",\"published\":\"" + published + "\"}}]}";
    }

    private static ParseInput input(byte[] body, String itemKey) {
        return new ParseInput("nvd", 42, RECORDED_AT, Sha256.hex(body), body, itemKey, null, Map.of());
    }

    private static byte[] fixture(String name) {
        try (InputStream in = NvdParserTest.class.getResourceAsStream("/ledger/nvd/" + name)) {
            if (in == null) {
                throw new IllegalStateException("no fixture " + name);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
}
