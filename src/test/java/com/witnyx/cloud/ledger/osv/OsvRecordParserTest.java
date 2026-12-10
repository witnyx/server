package com.witnyx.cloud.ledger.osv;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.json.CanonicalJson;
import com.witnyx.cloud.ledger.LedgerJson;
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

/** OSV records become one observed observation per affected package (spec section 6.3, rulings 25 and 28). */
class OsvRecordParserTest {

    private static final Instant RECORDED_AT = Instant.parse("2026-11-16T02:41:07.123Z");
    private static final String GHSA = "GHSA-jfh8-c2jp-5v3q";
    private static final String RECORD_KEY = GHSA + "@2025-10-22T19:37:02.616807Z";
    private static final String LOG4J_CORE = "maven:org.apache.logging.log4j:log4j-core";

    private final OsvRecordParser parser = new OsvRecordParser();

    @Test
    void itReadsTheOsvSnapshots() {
        assertThat(parser.snapshotSource()).isEqualTo("osv");
    }

    /** The real record: five affected entries, each a Maven package; everything but ranges and versions is left out. */
    @Test
    void eachAffectedPackageOfARecordIsAnObservation() throws LedgerRejectedException {
        byte[] body = fixture("GHSA-jfh8-c2jp-5v3q.json");
        String sha256 = Sha256.hex(body);

        List<Observation> observations = parser.parse(input(body, RECORD_KEY));

        assertThat(observations).extracting(Observation::packageKey).containsExactly(
                LOG4J_CORE, LOG4J_CORE, LOG4J_CORE,
                "maven:com.guicedee.services:log4j-core",
                "maven:org.xbib.elasticsearch:log4j");
        assertThat(observations.getFirst()).isEqualTo(new Observation("osv", "observed", GHSA,
                List.of("CVE-2021-44228"), LOG4J_CORE, json("""
                        {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]}],
                         "versions": ["2.13.0", "2.13.1", "2.13.2", "2.13.3", "2.14.0", "2.14.1"]}"""),
                false, RECORDED_AT, sha256, null));
        assertThat(observations.getFirst().aliases()).containsExactly("CVE-2021-44228", GHSA);
        assertThat(observations.get(4).affected()).isEqualTo(json("{\"ranges\": [], \"versions\": [\"6.3.2.1\"]}"));
        assertThat(observations).allSatisfy(observation -> {
            assertThat(observation.source()).isEqualTo("osv");
            assertThat(observation.grade()).isEqualTo("observed");
            assertThat(observation.recordId()).isEqualTo(GHSA);
            assertThat(observation.exploited()).isFalse();
            assertThat(observation.asOf()).isEqualTo(RECORDED_AT);
            assertThat(observation.artefactSha256()).isEqualTo(sha256);
            assertThat(observation.historyRef()).isNull();
        });
    }

    /** A query answer only says which records to fetch, whatever it holds. */
    @ParameterizedTest
    @ValueSource(strings = {"query@2026-11-16T02:40:00.000Z/0001", "query@2026-11-16T02:40:00.000Z/12345"})
    void aQueryAnswerGivesNothing(String itemKey) throws LedgerRejectedException {
        assertThat(parser.parse(input(fixture("querybatch-answer.json"), itemKey))).isEmpty();
        assertThat(parser.parse(input(fixture("GHSA-jfh8-c2jp-5v3q.json"), itemKey))).isEmpty();
        assertThat(parser.parse(input(utf8("not json"), itemKey))).isEmpty();
    }

    /** A record key never holds a {@code /}: a record whose ID is {@code query} is still a record. */
    @Test
    void aRecordKeyThatStartsLikeAQueryKeyIsARecord() throws LedgerRejectedException {
        String body = "{\"id\":\"query\",\"affected\":[{\"package\":{\"ecosystem\":\"npm\",\"name\":\"lodash\"}}]}";

        assertThat(parser.parse(input(utf8(body), "query@2026-11-16T02:40:00Z")))
                .extracting(Observation::recordId).containsExactly("query");
    }

    @Test
    void aWithdrawnRecordGivesNothing() throws LedgerRejectedException {
        String withdrawn = "{\"id\":\"GHSA-test\",\"withdrawn\":\"2024-05-01T00:00:00Z\","
                + "\"affected\":[{\"package\":{\"ecosystem\":\"npm\",\"name\":\"lodash\"}}]}";
        String notWithdrawn = "{\"id\":\"GHSA-test\",\"withdrawn\":null,"
                + "\"affected\":[{\"package\":{\"ecosystem\":\"npm\",\"name\":\"lodash\"}}]}";

        assertThat(parser.parse(input(utf8(withdrawn), RECORD_KEY))).isEmpty();
        assertThat(parser.parse(input(utf8(notWithdrawn), RECORD_KEY))).hasSize(1);
    }

    @ParameterizedTest
    @ValueSource(strings = {"{\"id\":\"GHSA-test\"}", "{\"id\":\"GHSA-test\",\"affected\":null}",
            "{\"id\":\"GHSA-test\",\"affected\":[]}"})
    void aRecordWithoutAffectedPackagesGivesNothing(String body) throws LedgerRejectedException {
        assertThat(parser.parse(input(utf8(body), RECORD_KEY))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "[]",
            "\"GHSA-jfh8-c2jp-5v3q\"",
            "{}",
            "{\"id\":null}",
            "{\"id\":7}",
            "{\"id\":\"\"}",
            "{\"id\":\"G\"}",
            "{\"id\":\"GHSA jfh8\"}",
            "{\"id\":\"9GHSA\"}",
            "{\"id\":\"../GHSA\"}",
            "{\"id\":\"GHSA-test\",\"aliases\":\"CVE-2021-44228\"}",
            "{\"id\":\"GHSA-test\",\"aliases\":{}}",
            "{\"id\":\"GHSA-test\",\"affected\":{\"package\":{}}}",
            "{\"id\":\"GHSA-test\",\"affected\":\"lodash\"}"
    })
    void aRecordOfTheWrongShapeIsRejected(String body) {
        assertThatThrownBy(() -> parser.parse(input(utf8(body), RECORD_KEY)))
                .isInstanceOf(LedgerRejectedException.class)
                .extracting(e -> ((LedgerRejectedException) e).rejection())
                .isEqualTo(Rejection.UNEXPECTED_SHAPE);
    }

    @Test
    void brokenJsonAndDuplicateMembersAreRejectedAsLedgerJsonSays() {
        assertThatThrownBy(() -> parser.parse(input(utf8("{\"id\":"), RECORD_KEY)))
                .isInstanceOf(LedgerRejectedException.class)
                .extracting(e -> ((LedgerRejectedException) e).rejection())
                .isEqualTo(Rejection.NOT_JSON);
        assertThatThrownBy(() -> parser.parse(input(utf8("{\"id\":\"GHSA-a\",\"id\":\"GHSA-b\"}"), RECORD_KEY)))
                .isInstanceOf(LedgerRejectedException.class)
                .extracting(e -> ((LedgerRejectedException) e).rejection())
                .isEqualTo(Rejection.DUPLICATE_MEMBER);
    }

    @Test
    void aliasesThatAreNotIdentifiersAreDropped() throws LedgerRejectedException {
        String body = "{\"id\":\"GHSA-test\",\"aliases\":[\"CVE-2021-44228\",\"not an alias\",7,null,\"../etc\","
                + "\"PYSEC-2021-1\",\"CVE-2021-44228\"],"
                + "\"affected\":[{\"package\":{\"ecosystem\":\"npm\",\"name\":\"lodash\"}}]}";

        assertThat(parser.parse(input(utf8(body), RECORD_KEY)).getFirst().aliases())
                .containsExactly("CVE-2021-44228", "GHSA-test", "PYSEC-2021-1");
    }

    @Test
    void anEntryWhosePackageHasNoKeyIsSkipped() throws LedgerRejectedException {
        String body = """
                {"id": "GHSA-test", "affected": [
                  {"package": {"ecosystem": "Debian:12", "name": "openssl"}},
                  {"ranges": []},
                  "lodash",
                  null,
                  {"package": "npm"},
                  {"package": {"ecosystem": "npm"}},
                  {"package": {"ecosystem": "npm", "name": 7}},
                  {"package": {"name": "lodash"}},
                  {"package": {"ecosystem": "npm", "name": "lodash"}},
                  {"package": {"ecosystem": "Debian:12", "name": "x", "purl": "pkg:deb/debian/openssl"}}
                ]}""";

        assertThat(parser.parse(input(utf8(body), RECORD_KEY))).extracting(Observation::packageKey)
                .containsExactly("npm:lodash", "deb:openssl");
    }

    /**
     * Only {@code type} and {@code events} of a range and the string versions are kept. An event needs exactly one
     * known kind with a string value; a range needs a string type and an events array. Text PostgreSQL cannot store
     * is dropped too.
     */
    @Test
    void onlyRangesAndVersionsAreKeptAndMalformedPartsAreDropped() throws LedgerRejectedException {
        String nul = "\\" + "u0000";
        String body = """
                {"id": "GHSA-test", "affected": [{
                  "package": {"ecosystem": "npm", "name": "lodash"},
                  "severity": [{"type": "CVSS_V3", "score": "x"}],
                  "ecosystem_specific": {"a": 1},
                  "database_specific": {"source": "https://example.com"},
                  "ranges": [
                    {"type": "GIT", "repo": "https://github.com/lodash/lodash", "events": [{"introduced": "abc"}]},
                    {"type": "ECOSYSTEM", "database_specific": {"b": 2}, "events": [
                      {"introduced": "0", "fixed": "1.0"},
                      {},
                      {"fixed": 2},
                      {"fixed": null},
                      "1.0",
                      {"introduced": "1NUL"},
                      {"limit": "*"},
                      {"fixed": "1.2", "note": "kept without the note"}
                    ]},
                    {"events": [{"introduced": "0"}]},
                    {"type": 7, "events": [{"introduced": "0"}]},
                    {"type": "SEMVER", "events": {"introduced": "0"}},
                    {"type": "SEMVER"},
                    "ECOSYSTEM"
                  ],
                  "versions": ["1.0", 2, null, {"v": "1.0"}, "1.1NUL", "1.1"]
                }]}""".replace("NUL", nul);

        Observation observation = parser.parse(input(utf8(body), RECORD_KEY)).getFirst();

        assertThat(observation.affected()).isEqualTo(json("""
                {"ranges": [
                   {"type": "GIT", "events": [{"introduced": "abc"}]},
                   {"type": "ECOSYSTEM", "events": [{"limit": "*"}, {"fixed": "1.2"}]}],
                 "versions": ["1.0", "1.1"]}"""));
    }

    @Test
    void rangesAndVersionsThatAreNotArraysAreEmpty() throws LedgerRejectedException {
        String body = "{\"id\":\"GHSA-test\",\"affected\":[{\"package\":{\"ecosystem\":\"npm\",\"name\":\"lodash\"},"
                + "\"ranges\":{\"type\":\"ECOSYSTEM\"},\"versions\":\"1.0\"}]}";

        assertThat(parser.parse(input(utf8(body), RECORD_KEY)).getFirst().affected())
                .isEqualTo(json("{\"ranges\": [], \"versions\": []}"));
    }

    /** The mapping the GitHub advisory history reuses: another source, grade, time and a history reference. */
    @Test
    void theMappingTakesTheSourceGradeTimeAndHistoryReference() throws LedgerRejectedException {
        byte[] body = fixture("GHSA-jfh8-c2jp-5v3q-a251e548.json");
        Instant committed = Instant.parse("2022-02-15T07:07:48Z");
        String historyRef = "github/advisory-database@a251e54891749aeb6ae0e46f83d2626779a76748";

        List<Observation> observations = OsvRecordParser.observations(LedgerJson.read(body), "ghsa",
                Observation.RECONSTRUCTED, committed, Sha256.hex(body), historyRef);

        assertThat(observations).containsExactly(new Observation("ghsa", "reconstructed", GHSA,
                List.of("CVE-2021-44228"), LOG4J_CORE, json("""
                        {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.15.0"}]}],
                         "versions": []}"""),
                false, committed, Sha256.hex(body), historyRef));
    }

    @Test
    void aSourceOrGradeOutsideTheLedgersIsAnArgumentError() {
        byte[] body = fixture("GHSA-jfh8-c2jp-5v3q-a251e548.json");

        assertThatThrownBy(() -> OsvRecordParser.observations(LedgerJson.read(body), "ghsa-history",
                Observation.RECONSTRUCTED, RECORDED_AT, Sha256.hex(body), null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> OsvRecordParser.observations(LedgerJson.read(body), "ghsa", "guessed",
                RECORDED_AT, Sha256.hex(body), null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private static ParseInput input(byte[] body, String itemKey) {
        return new ParseInput("osv", 42, RECORDED_AT, Sha256.hex(body), body, itemKey,
                "2025-10-22T19:37:02.616807Z", Map.of());
    }

    static byte[] fixture(String name) {
        try (InputStream in = OsvRecordParserTest.class.getResourceAsStream("/ledger/osv/" + name)) {
            if (in == null) {
                throw new IllegalStateException("no fixture " + name);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> json(String text) {
        return (Map<String, Object>) CanonicalJson.parse(text);
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
}
