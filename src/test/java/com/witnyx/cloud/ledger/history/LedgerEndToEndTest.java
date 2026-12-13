package com.witnyx.cloud.ledger.history;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.ProductionComponents;
import com.witnyx.cloud.ledger.BatchRecorder;
import com.witnyx.cloud.ledger.KnownWhen;
import com.witnyx.cloud.ledger.KnownWhen.Sighting;
import com.witnyx.cloud.ledger.KnownWhen.Sighting.Precision;
import com.witnyx.cloud.ledger.KnownWhen.Vulnerability;
import com.witnyx.cloud.ledger.KnownWhenService;
import com.witnyx.cloud.ledger.LedgerBuilder;
import com.witnyx.cloud.ledger.LedgerJobs;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.ledger.LedgerStore;
import com.witnyx.cloud.ledger.LoopbackCveFeeds;
import com.witnyx.cloud.ledger.LoopbackCveFeeds.Reply;
import com.witnyx.cloud.ledger.euvd.EuvdProperties;
import com.witnyx.cloud.ledger.euvd.EuvdSnapshotter;
import com.witnyx.cloud.ledger.history.GithubProperties.GhsaHistory;
import com.witnyx.cloud.ledger.history.GithubProperties.KevHistory;
import com.witnyx.cloud.ledger.history.LoopbackGithub.Commit;
import com.witnyx.cloud.ledger.nvd.NvdProperties;
import com.witnyx.cloud.ledger.nvd.NvdSnapshotter;
import com.witnyx.cloud.ledger.osv.OsvProperties;
import com.witnyx.cloud.ledger.osv.OsvSnapshotter;
import com.witnyx.cloud.ledger.osv.OsvTargets;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.RecordingSleeper;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.PurlQualifiers;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.PlatformTransactionManager;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static com.witnyx.cloud.ledger.history.KevHistoryParserTest.catalog;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The whole ledger on Log4Shell: the daily snapshot run ({@link LedgerJobs#snapshot()}, which ends with the build)
 * with the real OSV, EUVD and NVD snapshotters and the KEV history importer against loopback stand-ins, then
 * known-when for log4j-core 2.14.1, inside the record's range 2.13.0 to 2.15.0.
 * <p>
 * The stand-ins serve the recorded Log4Shell answers ({@code /ledger/osv}, {@code /ledger/euvd},
 * {@code /ledger/nvd}) and a KEV catalog that lists the CVE as added on 10 Dec 2021, as CISA's does. The database
 * is shared, and other tests record these same documents, so this test gives Log4Shell IDs of its own: every
 * {@code CVE-2021-44228} in the answers becomes a random {@code CVE-2099-} ID and every {@code GHSA-jfh8-c2jp-5v3q}
 * a random GHSA ID. Its observations are then its own rows (the ledger keeps one row per content), and it reads only
 * the vulnerability with its own CVE. It lives here because the GitHub stand-in is package-private.
 */
@ExtendWith(OutputCaptureExtension.class)
class LedgerEndToEndTest extends DatabaseTest {

    private static final Instant RUN = Instant.parse("2027-06-01T02:50:00Z");
    private static final String LOG4SHELL = "CVE-2021-44228";
    private static final String JFH8 = "GHSA-jfh8-c2jp-5v3q";
    private static final String EUVD_ID = "EUVD-2021-34768";
    private static final String LOG4J_CORE = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";
    private static final String KEV_REPOSITORY = "cisagov/kev-data";
    private static final String KEV_PATH = "known_exploited_vulnerabilities.json";
    private static final Instant HISTORY_START = Instant.parse("2025-01-27T22:38:50Z");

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

    @Autowired
    KnownWhenService knownWhen;

    private final RecordingSleeper sleeper = new RecordingSleeper();
    private LoopbackCveFeeds feeds;
    private LoopbackGithub github;
    private BatchRecorder recorder;

    @BeforeEach
    void setUp() throws IOException {
        clock.set(RUN);
        feeds = new LoopbackCveFeeds();
        github = new LoopbackGithub();
        recorder = LoopbackCveFeeds.recorder(store, evidence, jdbc, transactions, sleeper, clock);
        LoopbackCveFeeds.deployToProduction(directory, keys, deploys);
    }

    @AfterEach
    void tearDown() {
        feeds.close();
        github.close();
    }

    @Test
    void theSourcesLineUpOnLog4ShellWithTheirGrades(CapturedOutput output) {
        String cve = LoopbackGithub.cve();
        String ghsa = LoopbackGithub.ghsa();
        byte[] osvRecord = renamed("/ledger/osv/GHSA-jfh8-c2jp-5v3q.json", cve, ghsa);
        byte[] euvdAnswer = renamed("/ledger/euvd/search-CVE-2021-44228.json", cve, ghsa);
        byte[] nvdRecord = renamed("/ledger/nvd/cve-CVE-2021-44228.json", cve, ghsa);
        feeds.listInOsv(ghsa, LoopbackCveFeeds.modified());
        feeds.osvRecord(ghsa, osvRecord);
        feeds.euvd(cve, new Reply(200, euvdAnswer));
        feeds.nvdCve(cve, new Reply(200, nvdRecord));
        feeds.nvdHistory(cve, new Reply(200, renamed("/ledger/nvd/cvehistory-CVE-2021-44228.json", cve, ghsa)));
        String firstCommit = LoopbackGithub.sha();
        List<Commit> kevHistory = LoopbackGithub.commits(2, firstCommit, HISTORY_START);
        github.history(KEV_PATH, kevHistory);
        byte[] firstCatalog = catalog(cve, "2021-12-10");
        github.file(KEV_REPOSITORY, firstCommit, KEV_PATH, firstCatalog);
        github.file(KEV_REPOSITORY, kevHistory.getFirst().sha(), KEV_PATH,
                catalog(cve, "2021-12-10", LoopbackGithub.cve(), "2025-01-28"));
        long systemChain = evidence.systemChainId();
        long headBefore = evidence.head(systemChain).map(EvidenceEntry::seq).orElse(0L);

        jobs(firstCommit).snapshot();

        assertThat(output).doesNotContain("ledger: snapshotter").contains("ledger: the snapshot run added");
        List<EvidenceEntry> entries = evidence.entries(systemChain, headBefore + 1, 10);
        assertThat(entries).extracting(entry -> entry.subject().get("source"))
                .containsExactly("osv", "euvd", "nvd", "kev-history", "kev-history");
        EvidenceEntry osvEntry = entries.get(0);
        EvidenceEntry euvdEntry = entries.get(1);
        EvidenceEntry nvdEntry = entries.get(2);
        EvidenceEntry kevVersions = entries.get(4);

        KnownWhen answer = knownWhen.knownWhen(Purl.parse(LOG4J_CORE), PurlQualifiers.NONE);

        List<Vulnerability> ours = answer.vulnerabilities().stream()
                .filter(vulnerability -> vulnerability.ids().contains(cve))
                .toList();
        assertThat(ours).hasSize(1);
        Sighting kev = new Sighting("cisa-kev", cve, "reconstructed", Instant.parse("2021-12-10T00:00:00Z"),
                Sha256.hex(firstCatalog), "cisa-kev:dateAdded@" + firstCommit, kevVersions.seq());
        Sighting euvd = new Sighting("euvd", EUVD_ID, "observed", euvdEntry.recordedAt(), Sha256.hex(euvdAnswer),
                null, euvdEntry.seq());
        Sighting osv = new Sighting("osv", ghsa, "observed", osvEntry.recordedAt(), Sha256.hex(osvRecord), null,
                osvEntry.seq());
        Sighting nvd = new Sighting("nvd", cve, "reconstructed", Instant.parse("2021-12-10T10:15:09.143Z"),
                Sha256.hex(nvdRecord), "nvd:cves/2.0:" + cve, nvdEntry.seq());
        assertThat(ours.getFirst()).isEqualTo(new Vulnerability(List.of(cve, EUVD_ID, ghsa),
                List.of(kev, euvd, osv, nvd), kev));
        assertThat(ours.getFirst().listed()).extracting(Sighting::precision)
                .containsExactly(Precision.DAY, Precision.INSTANT, Precision.INSTANT, Precision.INSTANT);
        assertThat(ours.getFirst().exploited().precision()).isEqualTo(Precision.DAY);
    }

    /** The daily run as the application schedules it, enabled, with this test's four sources. */
    private LedgerJobs jobs(String kevFirstCommit) {
        LedgerProperties enabled = new LedgerProperties(true, "-", "-", Duration.ofHours(23),
                ledgerProperties.productionEnvironments());
        OsvSnapshotter osv = new OsvSnapshotter(new OsvProperties(true, feeds.base(), 1000, 10, 20000, 1_000_000),
                ledgerProperties, production, recorder, clock);
        EuvdSnapshotter euvd = new EuvdSnapshotter(new EuvdProperties(true, feeds.base(), Duration.ZERO, 2000,
                1_000_000, EuvdProperties.Order.LEAST_RECENTLY_SEARCHED, Duration.ofDays(1)), targets, recorder, jdbc,
                clock);
        NvdSnapshotter nvd = new NvdSnapshotter(new NvdProperties(true, feeds.base(), "", Duration.ZERO,
                Duration.ZERO, 500, 1_000_000), targets, ledger, recorder, clock);
        KevHistoryImporter kev = new KevHistoryImporter(new GithubProperties(github.apiBase(), github.rawBase(), "",
                Duration.ZERO, 1000,
                new KevHistory(true, KEV_REPOSITORY, KEV_PATH, Instant.parse("2025-01-01T00:00:00Z"),
                        HISTORY_START, kevFirstCommit, 1_000_000),
                new GhsaHistory(true, "github/advisory-database", 200, 1_000_000)), recorder, clock);
        // out of order on purpose: the run sorts them by order()
        return new LedgerJobs(enabled, builder, List.of(kev, nvd, euvd, osv), clock);
    }

    /** The recorded answer at {@code path} with Log4Shell's CVE and GHSA IDs replaced by this test's. */
    private static byte[] renamed(String path, String cve, String ghsa) {
        String text = new String(LoopbackCveFeeds.resource(path), StandardCharsets.UTF_8);
        assertThat(text).contains(LOG4SHELL);
        return text.replace(LOG4SHELL, cve).replace(JFH8, ghsa).getBytes(StandardCharsets.UTF_8);
    }
}
