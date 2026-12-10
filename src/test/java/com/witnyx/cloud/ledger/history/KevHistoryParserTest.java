package com.witnyx.cloud.ledger.history;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.ledger.LedgerRejectedException;
import com.witnyx.cloud.ledger.LedgerStore;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.ledger.ParseInput;
import com.witnyx.cloud.ledger.Rejection;
import com.witnyx.cloud.ledger.StoredObservation;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static com.witnyx.cloud.ledger.history.LoopbackGithub.cve;
import static com.witnyx.cloud.ledger.history.LoopbackGithub.sha;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Versions of the KEV catalog in git, read as reconstructed {@code cisa-kev} observations (ruling 24). Only the
 * repository's first version ({@code firstCommit} in the context) dates a CVE by {@code dateAdded}. The last test
 * puts two versions through {@link LedgerStore} in order, as the builder does, to show that the first version that
 * lists a CVE keeps its date.
 */
class KevHistoryParserTest extends DatabaseTest {

    private static final Instant HISTORY_START = Instant.parse("2025-01-27T22:38:50Z");
    private static final String SHA = "e".repeat(64);
    private static final String FIRST = "2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f";
    /** The context as the importer records it: {@code historyStart} in UTC with milliseconds. */
    private static final Map<String, String> CONTEXT = Map.of("repository", "cisagov/kev-data",
            "path", "known_exploited_vulnerabilities.json", "historyStart", "2025-01-27T22:38:50.000Z",
            "firstCommit", FIRST);

    @Autowired
    LedgerStore ledger;

    private final KevHistoryParser parser = new KevHistoryParser();

    @Test
    void itReadsKevHistorySnapshots() {
        assertThat(parser.snapshotSource()).isEqualTo("kev-history");
    }

    /**
     * In the first version, a CVE added before the history began is dated by {@code dateAdded}, also one added
     * earlier the same day; a {@code dateAdded} that is not before the history start gives the commit's date.
     */
    @Test
    void inTheFirstVersionACveAddedBeforeTheHistoryGetsItsDateAdded() throws Exception {
        String early = cve();
        String sameDay = cve();
        String later = cve();

        List<Observation> observations = parser.parse(version(FIRST, HISTORY_START.toString(), catalog(
                early, "2021-11-03", sameDay, "2025-01-27", later, "2025-01-28")));

        assertThat(observations).extracting(Observation::recordId).containsExactly(early, sameDay, later);
        assertThat(observations.get(0).asOf()).isEqualTo(Instant.parse("2021-11-03T00:00:00Z"));
        assertThat(observations.get(0).historyRef()).isEqualTo("cisa-kev:dateAdded@" + FIRST);
        assertThat(observations.get(1).asOf()).isEqualTo(Instant.parse("2025-01-27T00:00:00Z"));
        assertThat(observations.get(1).historyRef()).isEqualTo("cisa-kev:dateAdded@" + FIRST);
        assertThat(observations.get(2).asOf()).isEqualTo(HISTORY_START);
        assertThat(observations.get(2).historyRef()).isEqualTo("cisagov/kev-data@" + FIRST);
    }

    /**
     * A CVE first listed in a later version gets that version's date, even when its {@code dateAdded} is before the
     * history start: the history did not show it earlier, and a later date is never wrong as a "no later than".
     */
    @Test
    void inALaterVersionEveryCveGetsTheCommitDateWhateverItsDateAdded() throws Exception {
        String commit = sha();
        String backdated = cve();
        String added = cve();

        List<Observation> observations = parser.parse(version(commit, "2025-03-04T18:00:00Z", catalog(
                backdated, "2021-11-03", added, "2025-03-04")));

        assertThat(observations).extracting(Observation::recordId).containsExactly(backdated, added);
        assertThat(observations).allSatisfy(observation -> {
            assertThat(observation.asOf()).isEqualTo(Instant.parse("2025-03-04T18:00:00Z"));
            assertThat(observation.historyRef()).isEqualTo("cisagov/kev-data@" + commit);
        });
    }

    @Test
    void everyObservationIsAReconstructedExploitedListingWithoutAPackage() throws Exception {
        String id = cve();

        Observation observation = parser.parse(version(sha(), "2025-03-04T18:00:00Z", catalog(id, "2025-03-04")))
                .getFirst();

        assertThat(observation.source()).isEqualTo("cisa-kev");
        assertThat(observation.grade()).isEqualTo("reconstructed");
        assertThat(observation.aliases()).containsExactly(id);
        assertThat(observation.packageKey()).isNull();
        assertThat(observation.affected()).isNull();
        assertThat(observation.exploited()).isTrue();
        assertThat(observation.artefactSha256()).isEqualTo(SHA);
    }

    /** In the first version, a {@code dateAdded} that is missing or not a calendar date gives the commit date. */
    @ParameterizedTest
    @ValueSource(strings = {"\"dateAdded\":null", "\"dateAdded\":20211103", "\"dateAdded\":\"2021-02-30\"",
            "\"dateAdded\":\"Nov 3, 2021\"", "\"dateAdded\":\"2021-11-03T00:00:00Z\"", "\"other\":1"})
    void aDateAddedThatIsNotADateGivesTheCommitDate(String member) throws Exception {
        String id = cve();
        byte[] body = ("{\"vulnerabilities\":[{\"cveID\":\"" + id + "\"," + member + "}]}")
                .getBytes(StandardCharsets.UTF_8);

        Observation observation = parser.parse(version(FIRST, HISTORY_START.toString(), body)).getFirst();

        assertThat(observation.asOf()).isEqualTo(HISTORY_START);
        assertThat(observation.historyRef()).isEqualTo("cisagov/kev-data@" + FIRST);
    }

    @Test
    void itemsWithoutACveIdAreSkippedAndACveListedTwiceCountsOnce() throws Exception {
        String id = cve();
        byte[] body = ("{\"vulnerabilities\":[{\"cveID\":\"" + id + "\",\"dateAdded\":\"2021-11-03\"},"
                + "{\"cveID\":\"not-a-cve\"},{\"cveID\":7},{},\"" + cve() + "\","
                + "{\"cveID\":\"" + id + "\",\"dateAdded\":\"2025-03-04\"}]}").getBytes(StandardCharsets.UTF_8);

        List<Observation> observations = parser.parse(version(FIRST, HISTORY_START.toString(), body));

        assertThat(observations).singleElement().satisfies(observation ->
                assertThat(observation.asOf()).isEqualTo(Instant.parse("2021-11-03T00:00:00Z")));
    }

    /** List items say which versions exist; they give no observation. */
    @ParameterizedTest
    @ValueSource(strings = {"commits@2026-11-16T02:40:00.000Z/1", "2dd57cf"})
    void aListItemGivesNoObservation(String key) throws Exception {
        ParseInput input = new ParseInput("kev-history", 1, Instant.parse("2026-11-16T02:41:00Z"), SHA,
                "[]".getBytes(StandardCharsets.UTF_8), key, null, CONTEXT);

        assertThat(parser.parse(input)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"[]", "{}", "{\"vulnerabilities\":{}}", "{\"vulnerabilities\":null}"})
    void aVersionOfAnotherShapeIsRejected(String body) {
        assertThatThrownBy(() -> parser.parse(version(sha(), "2025-03-04T18:00:00Z",
                body.getBytes(StandardCharsets.UTF_8))))
                .isInstanceOf(LedgerRejectedException.class)
                .extracting(e -> ((LedgerRejectedException) e).rejection())
                .isEqualTo(Rejection.UNEXPECTED_SHAPE);
    }

    @Test
    void aVersionWithADuplicateMemberIsRejected() {
        byte[] body = "{\"vulnerabilities\":[],\"vulnerabilities\":[]}".getBytes(StandardCharsets.UTF_8);

        assertThatThrownBy(() -> parser.parse(version(sha(), "2025-03-04T18:00:00Z", body)))
                .isInstanceOf(LedgerRejectedException.class)
                .extracting(e -> ((LedgerRejectedException) e).rejection())
                .isEqualTo(Rejection.DUPLICATE_MEMBER);
    }

    /** Without its commit date, history start, first commit or repository, a version cannot be dated or named. */
    @Test
    void aVersionWithoutItsRecordedContextIsRejected() {
        byte[] body = catalog(cve(), "2025-03-04");
        Map<String, String> noStart = new HashMap<>(CONTEXT);
        noStart.remove("historyStart");
        Map<String, String> noFirstCommit = new HashMap<>(CONTEXT);
        noFirstCommit.remove("firstCommit");
        Map<String, String> badFirstCommit = new HashMap<>(CONTEXT);
        badFirstCommit.put("firstCommit", "2dd57cf");
        Map<String, String> badRepository = new HashMap<>(CONTEXT);
        badRepository.put("repository", "../kev-data");
        String commit = sha();

        for (ParseInput input : List.of(
                new ParseInput("kev-history", 1, Instant.EPOCH, SHA, body, commit, null, CONTEXT),
                new ParseInput("kev-history", 1, Instant.EPOCH, SHA, body, commit, "yesterday", CONTEXT),
                new ParseInput("kev-history", 1, Instant.EPOCH, SHA, body, commit, "2025-03-04T18:00:00Z", noStart),
                new ParseInput("kev-history", 1, Instant.EPOCH, SHA, body, commit, "2025-03-04T18:00:00Z",
                        noFirstCommit),
                new ParseInput("kev-history", 1, Instant.EPOCH, SHA, body, commit, "2025-03-04T18:00:00Z",
                        badFirstCommit),
                new ParseInput("kev-history", 1, Instant.EPOCH, SHA, body, commit, "2025-03-04T18:00:00Z",
                        badRepository))) {
            assertThatThrownBy(() -> parser.parse(input))
                    .isInstanceOf(LedgerRejectedException.class)
                    .extracting(e -> ((LedgerRejectedException) e).rejection())
                    .isEqualTo(Rejection.UNEXPECTED_SHAPE);
        }
    }

    /**
     * Two versions in order, as the builder hands them over: the CVE both list keeps the first version's date and
     * reference, and the second version adds only the CVE it is first to list.
     */
    @Test
    void theFirstVersionThatListsACveKeepsItsDate() throws Exception {
        String both = cve();
        String second = cve();
        String v1 = sha();
        String v2 = sha();
        List<Observation> first = parser.parse(version(v1, "2025-02-10T18:00:00Z", catalog(both, "2025-02-10")));
        List<Observation> next = parser.parse(version(v2, "2025-02-11T18:00:00Z",
                catalog(both, "2025-02-10", second, "2025-02-11")));

        int addedFirst = ledger.insert(documentInput(1), 1, first);
        int addedNext = ledger.insert(documentInput(2), 2, next);

        assertThat(addedFirst).isOne();
        assertThat(addedNext).isOne();
        List<StoredObservation> rows = ledger.byIdentifiers(List.of(both, second));
        assertThat(rows).extracting(row -> row.observation().recordId()).containsExactly(both, second);
        assertThat(rows.getFirst().observation().asOf()).isEqualTo(Instant.parse("2025-02-10T18:00:00Z"));
        assertThat(rows.getFirst().observation().historyRef()).isEqualTo("cisagov/kev-data@" + v1);
        assertThat(rows.getFirst().systemSeq()).isEqualTo(1);
        assertThat(rows.get(1).observation().historyRef()).isEqualTo("cisagov/kev-data@" + v2);
    }

    private long documentInput(long systemSeq) {
        return ledger.recordInput("kev-history-parser-test:" + UUID.randomUUID(), "document", "kev-history",
                systemSeq, null, 0);
    }

    private static ParseInput version(String commit, String at, byte[] body) {
        return new ParseInput("kev-history", 1, Instant.parse("2026-11-16T02:41:00Z"), SHA, body, commit, at, CONTEXT);
    }

    /** A small catalog: CVE IDs, each followed by its {@code dateAdded}. */
    static byte[] catalog(String... cveThenDateAdded) {
        StringBuilder json = new StringBuilder("{\"title\":\"CISA Catalog of Known Exploited Vulnerabilities\","
                + "\"vulnerabilities\":[");
        for (int i = 0; i < cveThenDateAdded.length; i += 2) {
            json.append(i == 0 ? "" : ",").append("{\"cveID\":\"").append(cveThenDateAdded[i])
                    .append("\",\"dateAdded\":\"").append(cveThenDateAdded[i + 1]).append("\"}");
        }
        return json.append("]}").toString().getBytes(StandardCharsets.UTF_8);
    }
}
