package com.witnyx.cloud.ledger.history;

import com.witnyx.cloud.ledger.AffectedMatcher;
import com.witnyx.cloud.ledger.LedgerRejectedException;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.ledger.ParseInput;
import com.witnyx.cloud.ledger.Rejection;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Versions of a GitHub advisory file in git, read as reconstructed {@code ghsa} observations. The advisory is
 * Log4Shell's: its oldest version in {@code github/advisory-database} (commit a251e548 of 15 Feb 2022) said
 * "introduced 0, fixed 2.15.0" for log4j-core, while today's record no longer includes 2.12.2.
 */
class GhsaHistoryParserTest {

    private static final String JFH8 = "GHSA-jfh8-c2jp-5v3q";
    private static final String PATH =
            "advisories/github-reviewed/2021/12/GHSA-jfh8-c2jp-5v3q/GHSA-jfh8-c2jp-5v3q.json";
    private static final String OLDEST = "a251e54891749aeb6ae0e46f83d2626779a76748";
    private static final String SHA = "d".repeat(64);
    private static final String LOG4J_CORE = "maven:org.apache.logging.log4j:log4j-core";
    private static final Map<String, String> CONTEXT = Map.of("repository", "github/advisory-database");

    private final GhsaHistoryParser parser = new GhsaHistoryParser();

    @Test
    void itReadsGhsaHistorySnapshots() {
        assertThat(parser.snapshotSource()).isEqualTo("ghsa-history");
    }

    @Test
    void theOldestVersionOfLog4ShellsAdvisoryIncludedVersionsTodaysRecordDoesNot() throws Exception {
        List<Observation> oldest = parser.parse(version(OLDEST, "2022-02-15T07:07:48Z",
                LoopbackGithub.resource("/ledger/osv/GHSA-jfh8-c2jp-5v3q-a251e548.json")));
        List<Observation> today = parser.parse(version("b".repeat(40), "2025-10-22T19:14:52Z",
                LoopbackGithub.resource("/ledger/osv/GHSA-jfh8-c2jp-5v3q.json")));

        assertThat(oldest).singleElement().satisfies(observation -> {
            assertThat(observation.source()).isEqualTo("ghsa");
            assertThat(observation.grade()).isEqualTo("reconstructed");
            assertThat(observation.recordId()).isEqualTo(JFH8);
            assertThat(observation.aliases()).containsExactly("CVE-2021-44228", JFH8);
            assertThat(observation.packageKey()).isEqualTo(LOG4J_CORE);
            assertThat(observation.affected()).isEqualTo(Map.of("versions", List.of(), "ranges", List.of(Map.of(
                    "type", "ECOSYSTEM", "events", List.of(Map.of("introduced", "0"), Map.of("fixed", "2.15.0"))))));
            assertThat(observation.exploited()).isFalse();
            assertThat(observation.asOf()).isEqualTo(Instant.parse("2022-02-15T07:07:48Z"));
            assertThat(observation.artefactSha256()).isEqualTo(SHA);
            assertThat(observation.historyRef()).isEqualTo("github/advisory-database@" + OLDEST + ":" + PATH);
            assertThat(AffectedMatcher.affects(observation.affected(), "2.12.2", observation.packageKey())).isTrue();
        });
        assertThat(today).filteredOn(observation -> LOG4J_CORE.equals(observation.packageKey())).hasSize(3)
                .noneMatch(observation -> AffectedMatcher.affects(observation.affected(), "2.12.2",
                        observation.packageKey()))
                .anyMatch(observation -> AffectedMatcher.affects(observation.affected(), "2.14.1",
                        observation.packageKey()));
    }

    /** List items say which versions exist; they give no observation. */
    @ParameterizedTest
    @ValueSource(strings = {"commits:GHSA-jfh8-c2jp-5v3q@2025-10-22T19:37:02.616807Z/1",
            "a251e54891749aeb6ae0e46f83d2626779a76748",
            "a251e54891749aeb6ae0e46f83d2626779a76748:advisories/github-reviewed/2021/12/GHSA-jfh8-c2jp-5v3q/x.json"})
    void anyOtherItemGivesNoObservation(String key) throws Exception {
        ParseInput input = new ParseInput("ghsa-history", 1, Instant.parse("2026-11-16T02:41:00Z"), SHA,
                "[]".getBytes(StandardCharsets.UTF_8), key, null, CONTEXT);

        assertThat(parser.parse(input)).isEmpty();
    }

    @Test
    void aWithdrawnVersionGivesNone() throws Exception {
        byte[] body = ("{\"id\":\"" + JFH8 + "\",\"withdrawn\":\"2022-03-01T00:00:00Z\",\"affected\":[{\"package\":"
                + "{\"ecosystem\":\"Maven\",\"name\":\"org.apache.logging.log4j:log4j-core\"}}]}")
                .getBytes(StandardCharsets.UTF_8);

        assertThat(parser.parse(version(OLDEST, "2022-03-01T00:00:00Z", body))).isEmpty();
    }

    /** The file at a path names one advisory; a version with another {@code id} is not that advisory's history. */
    @ParameterizedTest
    @ValueSource(strings = {"{\"id\":\"GHSA-2222-3333-4444\",\"affected\":[]}", "{\"affected\":[]}",
            "{\"id\":7,\"affected\":[]}", "[]", "{\"id\":\"GHSA-jfh8-c2jp-5v3q\",\"affected\":{}}"})
    void aVersionOfAnotherAdvisoryOrShapeIsRejected(String body) {
        assertThatThrownBy(() -> parser.parse(version(OLDEST, "2022-02-15T07:07:48Z",
                body.getBytes(StandardCharsets.UTF_8))))
                .isInstanceOf(LedgerRejectedException.class)
                .extracting(e -> ((LedgerRejectedException) e).rejection())
                .isEqualTo(Rejection.UNEXPECTED_SHAPE);
    }

    @Test
    void aVersionThatIsNotJsonIsRejected() {
        assertThatThrownBy(() -> parser.parse(version(OLDEST, "2022-02-15T07:07:48Z",
                "404: Not Found".getBytes(StandardCharsets.UTF_8))))
                .isInstanceOf(LedgerRejectedException.class)
                .extracting(e -> ((LedgerRejectedException) e).rejection())
                .isEqualTo(Rejection.NOT_JSON);
    }

    @Test
    void aVersionWithoutItsCommitDateOrRepositoryIsRejected() {
        byte[] body = LoopbackGithub.resource("/ledger/osv/GHSA-jfh8-c2jp-5v3q-a251e548.json");
        String key = OLDEST + ":" + PATH;

        for (ParseInput input : List.of(
                new ParseInput("ghsa-history", 1, Instant.EPOCH, SHA, body, key, null, CONTEXT),
                new ParseInput("ghsa-history", 1, Instant.EPOCH, SHA, body, key, "2022-02-15", CONTEXT),
                new ParseInput("ghsa-history", 1, Instant.EPOCH, SHA, body, key, "2022-02-15T07:07:48Z", Map.of()),
                new ParseInput("ghsa-history", 1, Instant.EPOCH, SHA, body, key, "2022-02-15T07:07:48Z",
                        Map.of("repository", "github")))) {
            assertThatThrownBy(() -> parser.parse(input))
                    .isInstanceOf(LedgerRejectedException.class)
                    .extracting(e -> ((LedgerRejectedException) e).rejection())
                    .isEqualTo(Rejection.UNEXPECTED_SHAPE);
        }
    }

    private static ParseInput version(String commit, String at, byte[] body) {
        return new ParseInput("ghsa-history", 1, Instant.parse("2026-11-16T02:41:00Z"), SHA, body,
                commit + ":" + PATH, at, CONTEXT);
    }
}
