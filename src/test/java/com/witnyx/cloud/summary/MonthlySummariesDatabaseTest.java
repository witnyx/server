package com.witnyx.cloud.summary;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.dossier.KnownWhenCitations;
import com.witnyx.cloud.dossier.SourceCoverage;
import com.witnyx.cloud.dossier.TenantHistoryReader;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.ledger.LedgerStore;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.cloud.summary.MonthlySummary.Findings;
import com.witnyx.cloud.summary.MonthlySummary.Place;
import com.witnyx.cloud.summary.MonthlySummary.PlaceCount;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.web.EvidenceFixtures;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.YearMonth;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static com.witnyx.cloud.ledger.Observation.OBSERVED;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * {@link MonthlySummaries#build} over a real record (plan C5B2, ruling 5, amendments A1 and A11): uploads through
 * {@code DeployRecorder} and findings opened as the radar opens them ({@link EvidenceFixtures}), read back through
 * {@code TenantHistoryReader}, and the known-exploited time from ledger rows through {@code KnownWhenCitations}.
 * <p>
 * The database is shared and keeps its rows, so each test makes its own tenant, and its ledger rows name packages
 * ({@code npm:monthly-summaries-<uuid>}) and CVE IDs ({@code CVE-2093-} and 15 random digits) of its own. Its system
 * entries name the source {@code monthly-summaries-test}, which no ledger parser reads and no coverage counts; the
 * artefacts they name are not stored, since the citations read hashes only. The test profile's production
 * environment is {@code production}.
 */
class MonthlySummariesDatabaseTest extends DatabaseTest {

    private static final String SOURCE = "monthly-summaries-test";
    private static final YearMonth SEPTEMBER = YearMonth.of(2026, 9);
    private static final YearMonth NOVEMBER = YearMonth.of(2026, 11);
    /** Every version before 2.0.0. */
    private static final Map<String, Object> BEFORE_2 = Map.of("ranges", List.of(Map.of("type", "SEMVER",
            "events", List.of(Map.of("introduced", "0"), Map.of("fixed", "2.0.0")))), "versions", List.of());

    @Autowired
    MonthlySummaries summaries;

    @Autowired
    TenantDirectory directory;

    @Autowired
    TenantScope scope;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    ApiKeys keys;

    @Autowired
    EvidenceLog evidence;

    @Autowired
    FindingStore findings;

    @Autowired
    LedgerStore ledger;

    @Autowired
    TenantHistoryReader reader;

    @Autowired
    KnownWhenCitations knownWhen;

    @Autowired
    LedgerProperties ledgerProperties;

    @Autowired
    MutableClock clock;

    private EvidenceFixtures fixtures;

    @BeforeEach
    void makeTheFixtures() {
        fixtures = new EvidenceFixtures(recorder, keys, evidence, findings, directory, scope);
    }

    @AfterEach
    void resetTheClock() {
        clock.set(TEST_START);
    }

    /**
     * Amendment A1, as the controller ruled it: of the three findings open at the end of September, one has an
     * exploited sighting in the ledger in September, one was opened as exploited although the ledger's sighting is
     * only in October, and one has neither. The first two are known exploited.
     */
    @Test
    void aSummaryCountsWhatTheChainRecordedAndTheLedgersExploitedSightingsBeforeTheEnd() {
        TenantInfo tenant = directory.createTenant("Summary tenant " + UUID.randomUUID());
        UUID shop = directory.createService(tenant.id(), "shop-api").id();
        String exploited = name();
        String later = name();
        String plain = name();
        String exploitedCve = cve();
        String laterCve = cve();
        String plainCve = cve();
        clock.set(Instant.parse("2026-08-31T23:59:59.999Z"));
        fixtures.deploy(tenant.id(), shop, "production");
        clock.set(Instant.parse("2026-09-02T10:00:00Z"));
        DeployReceipt deploy = fixtures.deploy(tenant.id(), shop, "production", purl(exploited), purl(later),
                purl(plain));
        clock.set(Instant.parse("2026-09-03T10:00:00Z"));
        fixtures.upload(tenant.id(), shop, "{\"uploadVersion\":1,\"environment\":\"production\",\"event\":"
                + "\"release\"}", EvidenceFixtures.sbom(), null);
        clock.set(Instant.parse("2026-09-04T10:00:00Z"));
        fixtures.gap(tenant.id(), shop, "production", "timeout", Instant.parse("2026-09-04T09:00:00Z"));
        clock.set(Instant.parse("2026-09-05T10:00:00Z"));
        fixtures.openFinding(tenant.id(), shop, "production", deploy.deployId(), 0, false, List.of(exploitedCve));
        fixtures.openFinding(tenant.id(), shop, "production", deploy.deployId(), 1, true, List.of(laterCve));
        fixtures.openFinding(tenant.id(), shop, "production", deploy.deployId(), 2, false, List.of(plainCve));
        listed(exploited, exploitedCve, Instant.parse("2026-09-20T08:00:00.250Z"));
        listed(later, laterCve, Instant.parse("2026-10-02T08:00:00.250Z"));
        listed(plain, plainCve, null);
        clock.set(Instant.parse("2026-10-01T06:05:00Z"));
        List<SourceCoverage> coverage = List.of(new SourceCoverage("osv", null, null, 0, List.of()));

        MonthlySummary summary = summaries.build(tenant.id(), SEPTEMBER, MonthlySummaries.end(SEPTEMBER), coverage);

        assertThat(summary.tenant()).isEqualTo(tenant.id());
        assertThat(summary.tenantName()).isEqualTo(tenant.name());
        assertThat(summary.from()).isEqualTo(Instant.parse("2026-09-01T00:00:00Z"));
        assertThat(summary.to()).isEqualTo(Instant.parse("2026-10-01T00:00:00Z"));
        assertThat(summary.madeAt()).isEqualTo(Instant.parse("2026-10-01T06:05:00Z"));
        Place production = new Place(shop, "shop-api", "production");
        assertThat(summary.deploys()).containsExactly(new PlaceCount(production, 2));
        assertThat(summary.releases()).containsExactly(new PlaceCount(production, 1));
        assertThat(summary.uploadFailures()).containsExactly(new PlaceCount(production, 1));
        assertThat(summary.withoutDeploy()).isEmpty();
        assertThat(summary.findings()).isEqualTo(new Findings(3, 0, 0, 0, 0, 3, 2));
        assertThat(summary.coverage()).isEqualTo(coverage);
    }

    /**
     * Review ruling R12: one build asks the ledger once for each package URL and identifiers, however many open
     * findings share them; each finding still counts.
     */
    @Test
    void oneBuildAsksTheLedgerOncePerPackageUrlAndIdentifiers() {
        TenantInfo tenant = directory.createTenant("Summary tenant " + UUID.randomUUID());
        UUID shop = directory.createService(tenant.id(), "shop-api").id();
        String shared = name();
        String other = name();
        String cve = cve();
        String secondCve = cve();
        clock.set(Instant.parse("2026-09-02T10:00:00Z"));
        DeployReceipt deploy = fixtures.deploy(tenant.id(), shop, "production", purl(shared), purl(shared),
                purl(other));
        fixtures.openFinding(tenant.id(), shop, "production", deploy.deployId(), 0, cve);
        fixtures.openFinding(tenant.id(), shop, "production", deploy.deployId(), 1, cve);
        fixtures.openFinding(tenant.id(), shop, "production", deploy.deployId(), 2, cve);
        fixtures.openFinding(tenant.id(), shop, "production", deploy.deployId(), 0, secondCve);
        listed(shared, cve, Instant.parse("2026-09-20T08:00:00.250Z"));
        clock.set(Instant.parse("2026-10-01T06:05:00Z"));
        KnownWhenCitations citations = spy(knownWhen);
        MonthlySummaries counting = new MonthlySummaries(reader, citations, ledgerProperties, clock);

        MonthlySummary summary = counting.build(tenant.id(), SEPTEMBER, MonthlySummaries.end(SEPTEMBER), List.of());

        assertThat(summary.findings()).isEqualTo(new Findings(4, 0, 0, 0, 0, 4, 2));
        verify(citations, times(1)).forFinding(purl(shared), List.of(cve));
        verify(citations, times(1)).forFinding(purl(other), List.of(cve));
        verify(citations, times(1)).forFinding(purl(shared), List.of(secondCve));
        verifyNoMoreInteractions(citations);
    }

    /** The current month's summary ends at now; a service with no deploy this month is listed. */
    @Test
    void theCurrentMonthEndsAtNow() {
        TenantInfo tenant = directory.createTenant("Summary tenant " + UUID.randomUUID());
        UUID shop = directory.createService(tenant.id(), "shop-api").id();
        UUID billing = directory.createService(tenant.id(), "billing").id();
        clock.set(Instant.parse("2026-10-20T10:00:00Z"));
        fixtures.deploy(tenant.id(), billing, "production");
        clock.set(Instant.parse("2026-11-03T08:00:00Z"));
        fixtures.deploy(tenant.id(), shop, "production");
        clock.set(Instant.parse("2026-11-20T10:00:00Z"));
        Instant now = clock.instant();

        MonthlySummary summary = summaries.build(tenant.id(), NOVEMBER, now, List.of());

        assertThat(summary.to()).isEqualTo(now);
        assertThat(summary.deploys()).containsExactly(new PlaceCount(new Place(shop, "shop-api", "production"), 1));
        assertThat(summary.withoutDeploy()).containsExactly(new Place(billing, "billing", "production"));
        assertThatIllegalArgumentException()
                .isThrownBy(() -> summaries.build(tenant.id(), NOVEMBER, now.plusMillis(1), List.of()))
                .withMessage("to must not be after now");
    }

    @Test
    void anUnknownTenantIsRefused() {
        clock.set(Instant.parse("2026-10-01T06:05:00Z"));

        assertThatIllegalArgumentException().isThrownBy(() -> summaries.build(UUID.randomUUID(), SEPTEMBER,
                MonthlySummaries.end(SEPTEMBER), List.of())).withMessage("unknown tenant");
    }

    /** The end is checked before anything is read: an unknown tenant is not named. */
    @Test
    void anEndOutsideTheMonthIsRefused() {
        clock.set(Instant.parse("2026-10-01T06:05:00Z"));
        UUID tenant = UUID.randomUUID();
        Instant beforeTheMonth = MonthlySummaries.start(SEPTEMBER).minusMillis(1);
        Instant afterTheMonth = MonthlySummaries.end(SEPTEMBER).plusMillis(1);

        assertThatIllegalArgumentException()
                .isThrownBy(() -> summaries.build(tenant, SEPTEMBER, beforeTheMonth, List.of()))
                .withMessage("to must be within the month");
        assertThatIllegalArgumentException()
                .isThrownBy(() -> summaries.build(tenant, SEPTEMBER, afterTheMonth, List.of()))
                .withMessage("to must be within the month");
    }

    /**
     * Ledger rows for {@code npm:<name>}: an OSV record listing {@code cve} for every version before 2.0.0, from a
     * batch run, and, when {@code exploitedAt} is given, ENISA's exploited listing of {@code cve} as of that time,
     * from an archived snapshot.
     */
    private void listed(String name, String cve, Instant exploitedAt) {
        long osvSeq = systemEntry("manifest");
        insert(osvSeq, new Observation("osv", OBSERVED, "MST-" + UUID.randomUUID(), List.of(cve), "npm:" + name,
                BEFORE_2, false, Instant.parse("2026-09-01T02:50:12.345Z"), sha256(), null));
        if (exploitedAt != null) {
            String body = sha256();
            long enisaSeq = systemEntry("body", body);
            insert(enisaSeq, new Observation("enisa-kev", OBSERVED, cve, List.of(), null, null, true, exploitedAt,
                    body, null));
        }
    }

    private long systemEntry(String artefact) {
        return systemEntry(artefact, sha256());
    }

    /** A system entry of this test's source whose one artefact, a manifest or a body, has that hash. */
    private long systemEntry(String artefact, String sha256) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("source", SOURCE);
        subject.put("url", "http://127.0.0.1/monthly-summaries");
        subject.put("validation", "ok");
        return evidence.append(evidence.systemChainId(), EvidenceType.SOURCE_SNAPSHOT, subject,
                List.of(new ArtefactRef(artefact, sha256)), "system").seq();
    }

    /** Records one document input and inserts the observation for it, as the builder does. */
    private void insert(long systemSeq, Observation observation) {
        long input = ledger.recordInput(SOURCE + ":" + UUID.randomUUID(), "document", SOURCE, systemSeq, null, 1);
        assertThat(ledger.insert(input, systemSeq, List.of(observation))).isEqualTo(1);
    }

    private static String purl(String name) {
        return "pkg:npm/" + name + "@1.3.0";
    }

    private static String name() {
        return "monthly-summaries-" + UUID.randomUUID();
    }

    private static String cve() {
        return "CVE-2093-" + ThreadLocalRandom.current().nextLong(100_000_000_000_000L, 1_000_000_000_000_000L);
    }

    private static String sha256() {
        return Sha256.hex(UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8));
    }
}
