package com.witnyx.cloud.ledger.euvd;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.ledger.LedgerRejectedException;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.ledger.ParseInput;
import com.witnyx.cloud.ledger.Rejection;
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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * EUVD search answers become one observed {@code euvd} observation per record whose aliases name the CVE searched
 * for (spec section 6.3, rulings 21 and 27).
 */
class EuvdParserTest {

    private static final Instant RECORDED_AT = Instant.parse("2026-11-16T02:41:07.123Z");
    private static final String LOG4SHELL = "CVE-2021-44228";
    private static final String KEY = LOG4SHELL + "@2026-11-16T02:40:00.000Z";

    private final EuvdParser parser = new EuvdParser();

    @Test
    void itReadsTheEuvdSnapshots() {
        assertThat(parser.snapshotSource()).isEqualTo("euvd");
    }

    /**
     * The real answer of 16 Nov 2026: one record, whose aliases name Log4Shell and its GitHub advisory. EUVD marks it
     * exploited since 10 Dec 2021, which the observation leaves out: exploited comes only from the two exploited
     * lists (ruling 27).
     */
    @Test
    void theRealAnswerIsOneObservationOfTheEuvdRecord() throws LedgerRejectedException {
        byte[] body = fixture("search-CVE-2021-44228.json");

        List<Observation> observations = parser.parse(input(body, KEY));

        assertThat(observations).containsExactly(new Observation("euvd", "observed", "EUVD-2021-34768",
                List.of("GHSA-jfh8-c2jp-5v3q", LOG4SHELL), null, null, false, RECORDED_AT, Sha256.hex(body), null));
        assertThat(observations.getFirst().aliases())
                .containsExactly(LOG4SHELL, "EUVD-2021-34768", "GHSA-jfh8-c2jp-5v3q");
    }

    /** EUVD's text search also finds records that only mention the CVE, in a description or a reference. */
    @Test
    void aRecordWhoseAliasesDoNotNameTheCveIsIgnored() throws LedgerRejectedException {
        String body = """
                {"items": [
                  {"id": "EUVD-2021-40000", "aliases": "CVE-2021-45046\\n",
                   "description": "An incomplete fix for CVE-2021-44228 in Log4j 2.15.0"},
                  {"id": "EUVD-2021-34768", "aliases": "GHSA-jfh8-c2jp-5v3q\\nCVE-2021-44228\\n"},
                  {"id": "EUVD-2021-40001", "aliases": "CVE-2021-442280\\nCVE-2021-4422\\ncve-2021-44228\\n"}
                ], "total": 3}""";

        assertThat(parser.parse(input(utf8(body), KEY))).extracting(Observation::recordId)
                .containsExactly("EUVD-2021-34768");
    }

    /** The CVE comes from the item key: the same answer read for another CVE gives that CVE's records. */
    @Test
    void theCveComesFromTheItemKey() throws LedgerRejectedException {
        String body = """
                {"items": [
                  {"id": "EUVD-2021-40000", "aliases": "CVE-2021-45046"},
                  {"id": "EUVD-2021-34768", "aliases": "CVE-2021-44228"}
                ], "total": 2}""";

        assertThat(parser.parse(input(utf8(body), "CVE-2021-45046@2026-11-16T02:40:00.000Z")))
                .extracting(Observation::recordId).containsExactly("EUVD-2021-40000");
    }

    /** A later page's key, {@code <CVE>:p<n>@<run start>}, names the same CVE. */
    @Test
    void aLaterPagesKeyNamesTheSameCve() throws LedgerRejectedException {
        assertThat(parser.parse(input(fixture("search-CVE-2021-44228.json"), "CVE-2021-44228:p3@2026-11-16T02:40:00.000Z")))
                .extracting(Observation::recordId).containsExactly("EUVD-2021-34768");
    }

    /**
     * Aliases are one string, split on any white space; empty pieces and pieces that break the record ID rule
     * ({@code [A-Za-z][A-Za-z0-9._:-]{1,127}}) are dropped.
     */
    @Test
    void aliasesAreSplitOnAnyWhiteSpace() throws LedgerRejectedException {
        String body = "{\"items\":[{\"id\":\"EUVD-2021-34768\",\"aliases\":"
                + "\"\\r\\n GHSA-jfh8-c2jp-5v3q\\tCVE-2021-44228\\r\\n\\nPYSEC-2021-1 https://example.com/x 7z\\n\"}]}";

        assertThat(parser.parse(input(utf8(body), KEY)).getFirst().aliases())
                .containsExactly(LOG4SHELL, "EUVD-2021-34768", "GHSA-jfh8-c2jp-5v3q", "PYSEC-2021-1");
    }

    /** Each record that names the CVE is an observation, in answer order. */
    @Test
    void everyRecordNamingTheCveIsAnObservation() throws LedgerRejectedException {
        String body = """
                {"items": [
                  {"id": "EUVD-2021-34768", "aliases": "CVE-2021-44228"},
                  {"id": "EUVD-2025-1", "aliases": "CVE-2021-44228 GHSA-jfh8-c2jp-5v3q"}
                ]}""";

        assertThat(parser.parse(input(utf8(body), KEY))).extracting(Observation::recordId)
                .containsExactly("EUVD-2021-34768", "EUVD-2025-1");
    }

    /** An item without an EUVD ID or without aliases cannot be the CVE's record. */
    @ParameterizedTest
    @ValueSource(strings = {
            "{\"aliases\":\"CVE-2021-44228\"}",
            "{\"id\":null,\"aliases\":\"CVE-2021-44228\"}",
            "{\"id\":\"CVE-2021-44228\",\"aliases\":\"CVE-2021-44228\"}",
            "{\"id\":\"EUVD-21-1\",\"aliases\":\"CVE-2021-44228\"}",
            "{\"id\":\" EUVD-2021-34768\",\"aliases\":\"CVE-2021-44228\"}",
            "{\"id\":\"EUVD-2021-34768\"}",
            "{\"id\":\"EUVD-2021-34768\",\"aliases\":null}",
            "{\"id\":\"EUVD-2021-34768\",\"aliases\":\"\"}"})
    void anItemThatCannotBeTheRecordIsIgnored(String item) throws LedgerRejectedException {
        assertThat(parser.parse(input(utf8("{\"items\":[" + item + "]}"), KEY))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"{\"items\":[]}", "{\"items\":[],\"total\":0}"})
    void anAnswerWithoutItemsGivesNothing(String body) throws LedgerRejectedException {
        assertThat(parser.parse(input(utf8(body), KEY))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "[]",
            "null",
            "\"EUVD-2021-34768\"",
            "{}",
            "{\"items\":null}",
            "{\"items\":{}}",
            "{\"items\":\"EUVD-2021-34768\"}",
            "{\"items\":[7]}",
            "{\"items\":[[]]}",
            "{\"items\":[{\"id\":7,\"aliases\":\"CVE-2021-44228\"}]}",
            "{\"items\":[{\"id\":\"EUVD-2021-34768\",\"aliases\":[\"CVE-2021-44228\"]}]}",
            "{\"items\":[{\"id\":\"EUVD-2021-34768\",\"aliases\":{}}]}"})
    void anAnswerOfAnotherShapeIsRejected(String body) {
        assertThatThrownBy(() -> parser.parse(input(utf8(body), KEY)))
                .isInstanceOf(LedgerRejectedException.class)
                .extracting(e -> ((LedgerRejectedException) e).rejection())
                .isEqualTo(Rejection.UNEXPECTED_SHAPE);
    }

    /** Only the snapshotter's keys, {@code <CVE>@<run start>}, say which CVE was searched for. */
    @ParameterizedTest
    @ValueSource(strings = {"CVE-2021-44228", "CVE-2021-44228@", "@2026-11-16T02:40:00.000Z",
            "CVE-21-44228@2026-11-16T02:40:00.000Z", "GHSA-jfh8-c2jp-5v3q@2026-11-16T02:40:00.000Z",
            "CVE-2021-44228@yesterday", "CVE-2021-44228:p0@2026-11-16T02:40:00.000Z",
            "CVE-2021-44228:px@2026-11-16T02:40:00.000Z", "CVE-2021-44228@2026-11-16T02:40:00.000Z@2026-11-16T02:40:00.000Z"})
    void anItemKeyThatNamesNoCveIsRejected(String itemKey) {
        assertThatThrownBy(() -> parser.parse(input(fixture("search-CVE-2021-44228.json"), itemKey)))
                .isInstanceOf(LedgerRejectedException.class)
                .extracting(e -> ((LedgerRejectedException) e).rejection())
                .isEqualTo(Rejection.UNEXPECTED_SHAPE);
    }

    @Test
    void aSnapshotWithoutAnItemKeyIsRejected() {
        byte[] body = fixture("search-CVE-2021-44228.json");
        ParseInput single = new ParseInput("euvd", 42, RECORDED_AT, Sha256.hex(body), body, null, null, Map.of());

        assertThatThrownBy(() -> parser.parse(single))
                .isInstanceOf(LedgerRejectedException.class)
                .extracting(e -> ((LedgerRejectedException) e).rejection())
                .isEqualTo(Rejection.UNEXPECTED_SHAPE);
    }

    @Test
    void brokenJsonAndDuplicateMembersAreRejectedAsLedgerJsonSays() {
        assertThatThrownBy(() -> parser.parse(input(utf8("{\"items\":["), KEY)))
                .isInstanceOf(LedgerRejectedException.class)
                .extracting(e -> ((LedgerRejectedException) e).rejection())
                .isEqualTo(Rejection.NOT_JSON);
        assertThatThrownBy(() -> parser.parse(input(utf8("{\"items\":[],\"items\":[]}"), KEY)))
                .isInstanceOf(LedgerRejectedException.class)
                .extracting(e -> ((LedgerRejectedException) e).rejection())
                .isEqualTo(Rejection.DUPLICATE_MEMBER);
    }

    private static ParseInput input(byte[] body, String itemKey) {
        return new ParseInput("euvd", 42, RECORDED_AT, Sha256.hex(body), body, itemKey, null, Map.of());
    }

    private static byte[] fixture(String name) {
        try (InputStream in = EuvdParserTest.class.getResourceAsStream("/ledger/euvd/" + name)) {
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
