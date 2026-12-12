package com.witnyx.cloud.ledger.osv;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.ProductionComponents;
import com.witnyx.cloud.ledger.BatchRecorder;
import com.witnyx.cloud.ledger.LedgerBuilder;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.ledger.LedgerStore;
import com.witnyx.cloud.ledger.osv.LoopbackOsv.Reply;
import com.witnyx.cloud.ledger.osv.OsvTargets.GhsaTarget;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.RecordingSleeper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.PlatformTransactionManager;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static com.witnyx.cloud.ledger.osv.LoopbackOsv.JFH8;
import static com.witnyx.cloud.ledger.osv.LoopbackOsv.LODASH;
import static com.witnyx.cloud.ledger.osv.LoopbackOsv.LOG4J_CORE;
import static com.witnyx.cloud.ledger.osv.LoopbackOsv.cve;
import static com.witnyx.cloud.ledger.osv.LoopbackOsv.ghsa;
import static com.witnyx.cloud.ledger.osv.LoopbackOsv.lodashRecord;
import static com.witnyx.cloud.ledger.osv.LoopbackOsv.modified;
import static com.witnyx.cloud.ledger.osv.LoopbackOsv.vulns;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Ruling 20: EUVD, NVD and the GitHub advisory history follow the latest OSV run. Each test records its own OSV runs
 * (on days of its own, so the query keys are its own) and reads the targets straight after, so the latest run is its
 * own.
 */
class OsvTargetsTest extends DatabaseTest {

    private static final Instant FIRST_DAY = Instant.parse("2027-01-01T02:40:00Z");
    private static final AtomicLong DAYS = new AtomicLong();
    private static final String JFH8_PATH = "advisories/github-reviewed/2021/12/" + JFH8 + "/" + JFH8 + ".json";

    @Autowired
    EvidenceLog evidence;

    @Autowired
    ArtefactStore store;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    PlatformTransactionManager transactions;

    @Autowired
    MutableClock clock;

    @Autowired
    TenantDirectory directory;

    @Autowired
    ApiKeys keys;

    @Autowired
    DeployRecorder deploys;

    @Autowired
    ProductionComponents production;

    @Autowired
    LedgerProperties ledgerProperties;

    @Autowired
    LedgerBuilder builder;

    @Autowired
    LedgerStore ledger;

    @Autowired
    OsvTargets targets;

    private LoopbackOsv osv;
    private BatchRecorder recorder;

    @BeforeEach
    void setUp() throws IOException {
        clock.set(FIRST_DAY.plus(Duration.ofDays(DAYS.getAndIncrement())));
        osv = new LoopbackOsv();
        recorder = LoopbackOsv.recorder(store, evidence, jdbc, transactions, new RecordingSleeper(), clock);
        LoopbackOsv.deployToProduction(directory, keys, deploys);
    }

    @AfterEach
    void tearDown() {
        osv.close();
    }

    /**
     * From one run: every ID listed; the CVE IDs among them and their records' aliases; and the advisories whose
     * stored record names their file.
     */
    @Test
    void theTargetsComeFromTheLatestAnswersAndTheRecordsTheyListed() {
        String at = modified();
        String pysec = "PYSEC-2099-" + System.nanoTime();
        String pysecCve = cve();
        String noSource = ghsa();
        String noSourceCve = cve();
        String notFetched = ghsa();
        String osvCve = cve();
        osv.answer(LOG4J_CORE, vulns(JFH8, at, pysec, at, noSource, at, notFetched, at));
        osv.answer(LODASH, vulns(osvCve, at));
        osv.record(JFH8, LoopbackOsv.resource("/ledger/osv/GHSA-jfh8-c2jp-5v3q.json"));
        osv.record(pysec, lodashRecord(pysec, null, pysecCve));
        osv.record(noSource, lodashRecord(noSource, null, noSourceCve));
        osv.record(osvCve, lodashRecord(osvCve, null));

        snapshot();

        assertThat(targets.latestVulnerabilityIds()).containsExactlyInAnyOrder(JFH8, pysec, noSource, notFetched,
                osvCve);
        assertThat(targets.cveIds()).containsExactlyInAnyOrder("CVE-2021-44228", pysecCve, noSourceCve, osvCve);
        assertThat(targets.ghsaTargets()).containsExactly(new GhsaTarget(JFH8, at, JFH8_PATH));
    }

    @Test
    void onlyTheLatestRunCounts() {
        String earlier = ghsa();
        String later = ghsa();
        String at = modified();
        osv.answer(LOG4J_CORE, vulns(earlier, at));
        snapshot();
        clock.advance(Duration.ofHours(1));
        osv.answer(LOG4J_CORE, vulns(later, at));

        snapshot();

        assertThat(targets.latestVulnerabilityIds()).containsExactly(later);
    }

    /** A run whose queries all failed stored no answer, so the run before it is still the latest. */
    @Test
    void aRunWithoutAStoredAnswerLeavesThePreviousAnswersInForce() {
        String listed = ghsa();
        osv.answer(LOG4J_CORE, vulns(listed, modified()));
        snapshot();
        clock.advance(Duration.ofHours(1));
        osv.answerEveryQuery(Reply.of(400, "{}"));

        snapshot();

        assertThat(targets.latestVulnerabilityIds()).containsExactly(listed);
    }

    /** One advisory listed for two packages with two {@code modified} values: the later one counts. */
    @Test
    void theLaterModifiedCountsWhenAnIdIsListedTwice() {
        String id = ghsa();
        String path = "advisories/github-reviewed/2099/01/" + id + "/" + id + ".json";
        String earlier = "2026-11-15T10:00:00Z";
        String later = "2026-11-15T10:00:00.5Z";
        osv.answer(LOG4J_CORE, vulns(id, earlier));
        osv.answer(LODASH, vulns(id, later));
        osv.record(id, lodashRecord(id, OsvTargets.ADVISORY_BLOB + path));

        snapshot();

        assertThat(targets.ghsaTargets()).containsExactly(new GhsaTarget(id, later, path));
    }

    /**
     * When the record at the listed {@code modified} is not stored (here OSV answered 404), the aliases still come
     * from the ledger's observations of an earlier version of it, but the advisory has no target.
     */
    @Test
    void aliasesFromTheLedgerCountWhenTheListedRecordIsNotStored() {
        String id = ghsa();
        String alias = cve();
        String path = "advisories/unreviewed/2099/01/" + id + "/" + id + ".json";
        osv.answer(LOG4J_CORE, vulns(id, modified()));
        osv.record(id, lodashRecord(id, OsvTargets.ADVISORY_BLOB + path, alias));
        snapshot();
        builder.buildPending();
        clock.advance(Duration.ofHours(1));
        osv.answer(LOG4J_CORE, vulns(id, modified()));
        osv.record(id, Reply.of(404, "{}"));

        snapshot();

        assertThat(targets.cveIds()).contains(alias);
        assertThat(targets.ghsaTargets()).isEmpty();
    }

    /**
     * Issue #17: a distribution record names its CVE in {@code upstream}. One flaw's CVE is a target, from the
     * stored record and from the ledger alike; the CVEs of an advisory for several flaws are not, as they join only
     * the exploited lists, which are fetched whole.
     */
    @Test
    void theCveUpstreamNamesForOneFlawIsATargetAndThoseOfSeveralFlawsAreNot() {
        String debian = "DEBIAN-" + cve();
        String debianCve = cve();
        String advisory = "RHSA-2099:" + System.nanoTime();
        String fixed = cve();
        String alsoFixed = cve();
        osv.answer(LOG4J_CORE, vulns(debian, modified(), advisory, modified()));
        osv.record(debian, upstreamRecord(debian, debianCve, "DEBIAN-" + debianCve));
        osv.record(advisory, upstreamRecord(advisory, fixed, alsoFixed));

        snapshot();

        assertThat(targets.cveIds()).containsExactly(debianCve);

        // a day later the records are not stored again (OSV answered 404): the ledger built from the first still
        // gives the one-flaw CVE, and still not the others
        builder.buildPending();
        clock.advance(Duration.ofHours(1));
        osv.answer(LOG4J_CORE, vulns(debian, modified(), advisory, modified()));
        osv.record(debian, Reply.of(404, "{}"));
        osv.record(advisory, Reply.of(404, "{}"));

        snapshot();

        assertThat(targets.cveIds()).containsExactly(debianCve);
    }

    /** The file must be in {@code github/advisory-database} and name the same advisory, in a reviewed or not folder. */
    @Test
    void anAdvisoryFileMustBeTheSameAdvisorysFile() {
        String at = modified();
        String reviewed = ghsa();
        String unreviewed = ghsa();
        String otherAdvisory = ghsa();
        String otherRepository = ghsa();
        String traversal = ghsa();
        String renamed = ghsa();
        String unreviewedPath = "advisories/unreviewed/2099/02/" + unreviewed + "/" + unreviewed + ".json";
        osv.answer(LOG4J_CORE, vulns(reviewed, at, unreviewed, at, otherAdvisory, at, otherRepository, at,
                traversal, at, renamed, at));
        osv.record(reviewed, lodashRecord(reviewed, OsvTargets.ADVISORY_BLOB + path(reviewed)));
        osv.record(unreviewed, lodashRecord(unreviewed, OsvTargets.ADVISORY_BLOB + unreviewedPath));
        osv.record(otherAdvisory, lodashRecord(otherAdvisory, OsvTargets.ADVISORY_BLOB + path(reviewed)));
        osv.record(otherRepository, lodashRecord(otherRepository,
                "https://github.com/someone/advisory-database/blob/main/" + path(otherRepository)));
        osv.record(traversal, lodashRecord(traversal,
                OsvTargets.ADVISORY_BLOB + "advisories/github-reviewed/2099/01/../../" + path(traversal)));
        osv.record(renamed, lodashRecord(ghsa(), OsvTargets.ADVISORY_BLOB + path(renamed)));

        snapshot();

        assertThat(targets.ghsaTargets()).containsExactlyInAnyOrder(
                new GhsaTarget(reviewed, at, path(reviewed)),
                new GhsaTarget(unreviewed, at, unreviewedPath));
    }

    @Test
    void aRecordThatIsNotJsonGivesNoAliasesAndNoTarget() {
        String id = ghsa();
        osv.answer(LOG4J_CORE, vulns(id, modified()));
        osv.record(id, ("{\"id\":\"" + id + "\",").getBytes(StandardCharsets.UTF_8));

        snapshot();

        assertThat(targets.latestVulnerabilityIds()).containsExactly(id);
        assertThat(targets.cveIds()).isEmpty();
        assertThat(targets.ghsaTargets()).isEmpty();
    }

    /** No OSV run recorded yet: nothing to follow, and nothing else is read. */
    @Test
    void everyTargetIsEmptyBeforeTheFirstRun() {
        JdbcClient noRows = mock(JdbcClient.class, RETURNS_DEEP_STUBS);
        when(noRows.sql(anyString()).params(OsvSnapshotter.SOURCE, OsvSnapshotter.SOURCE).query(String.class).list())
                .thenReturn(List.of());
        ArtefactStore artefacts = mock(ArtefactStore.class);
        LedgerStore observations = mock(LedgerStore.class);
        BatchRecorder fetches = mock(BatchRecorder.class);
        OsvTargets none = new OsvTargets(noRows, artefacts, observations, fetches);

        assertThat(none.latestVulnerabilityIds()).isEmpty();
        assertThat(none.cveIds()).isEmpty();
        assertThat(none.ghsaTargets()).isEmpty();
        verifyNoInteractions(artefacts, observations, fetches);
    }

    private void snapshot() {
        new OsvSnapshotter(new OsvProperties(true, osv.base(), 1000, 10, 20000, 1_000_000), ledgerProperties,
                production, recorder, clock).snapshot();
    }

    /** A small OSV record for lodash that names its upstream IDs and no aliases, as distribution records do. */
    private static byte[] upstreamRecord(String id, String... upstream) {
        return ("{\"id\":\"" + id + "\",\"upstream\":[\"" + String.join("\",\"", upstream) + "\"],"
                + "\"affected\":[{\"package\":{\"ecosystem\":\"npm\",\"name\":\"lodash\"},"
                + "\"ranges\":[{\"type\":\"SEMVER\",\"events\":[{\"introduced\":\"0\"},{\"fixed\":\"4.17.21\"}]}]}]}")
                .getBytes(StandardCharsets.UTF_8);
    }

    private static String path(String ghsa) {
        return "advisories/github-reviewed/2099/01/" + ghsa + "/" + ghsa + ".json";
    }
}
