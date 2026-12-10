package com.witnyx.cloud.dossier;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.anchor.Anchor;
import com.witnyx.cloud.anchor.AnchorProperties;
import com.witnyx.cloud.anchor.AnchorService;
import com.witnyx.cloud.anchor.ConfiguredTimestampClient;
import com.witnyx.cloud.anchor.Rfc3161TimestampClient;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.SbomIntake;
import com.witnyx.cloud.ingest.UploadMetadata;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.ledger.LedgerStore;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.radar.Radar;
import com.witnyx.cloud.radar.Remediation;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.RecordingSleeper;
import com.witnyx.cloud.testing.TestTimestampAuthority;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import java.util.stream.LongStream;
import java.util.stream.Stream;

import static com.witnyx.cloud.ledger.Observation.OBSERVED;
import static com.witnyx.cloud.ledger.Observation.RECONSTRUCTED;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.assertj.core.api.Assertions.tuple;

/**
 * {@link DossierAssembler#assemble} over a real record: deploys through {@link DeployRecorder}, findings opened by
 * {@link Radar} and closed by {@link Remediation} from ledger rows of this test's own packages, an alert and its
 * acknowledgement appended as plan C3 appends them, and anchors from two test timestamp authorities through
 * {@link AnchorService}: an interim one (not qualified) and a qualified one.
 * <p>
 * The database is shared and keeps its rows. Each test has a tenant of its own and works at clock times centuries
 * ahead (a random hour of the years 2300 to 2399), so the coverage windows it asks about hold no other test's
 * snapshots. Its system entries name the source {@code dossier-assembler-test}, which no ledger parser reads and no
 * coverage counts, and it asserts on the system seqs it wrote only. Each test first anchors whatever earlier tests
 * left pending, so the anchors it makes cover only its own chains and the system chain.
 */
class DossierAssemblerTest extends DatabaseTest {

    private static final String SOURCE = "dossier-assembler-test";
    private static final byte[] TRUST = "trust bundle of the qualified provider".getBytes(StandardCharsets.UTF_8);
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final Instant OSV_AT = Instant.parse("2026-11-02T02:50:12.345Z");
    private static final Instant GHSA_AT = Instant.parse("2026-11-03T08:10:00.500Z");
    private static final Instant RECONSTRUCTED_AT = Instant.parse("2022-01-05T17:20:31Z");
    private static final Instant ENISA_AT = Instant.parse("2026-10-20T08:00:00.250Z");
    private static final Instant NVD_AT = Instant.parse("2026-11-04T11:00:00Z");
    private static final String GHSA_REF = "github/advisory-database@6c1d8e1b2f0a4c3e9d7b5a8f1e2c3d4b5a6f7e8d"
            + ":advisories/github-reviewed/2022/01/advisory.json";
    /** Every version before 2.0.0. */
    private static final Map<String, Object> BEFORE_2 = Map.of("ranges", List.of(Map.of("type", "SEMVER",
            "events", List.of(Map.of("introduced", "0"), Map.of("fixed", "2.0.0")))), "versions", List.of());
    private static final Duration HOUR = Duration.ofHours(1);
    private static final Duration DAY = Duration.ofHours(24);

    @Autowired
    DossierAssembler assembler;

    @Autowired
    TenantHistoryReader reader;

    @Autowired
    KnownWhenCitations knownWhen;

    @Autowired
    SourceCoverageReader coverage;

    @Autowired
    AnchorCitations citations;

    @Autowired
    TenantDirectory directory;

    @Autowired
    TenantScope tenantScope;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    ApiKeys keys;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    Radar radar;

    @Autowired
    Remediation remediation;

    @Autowired
    EvidenceLog evidence;

    @Autowired
    LedgerStore ledger;

    @Autowired
    LedgerProperties ledgerProperties;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    ArtefactStore store;

    @Autowired
    MutableClock clock;

    @Autowired
    RecordingSleeper sleeper;

    private Instant base;
    private TestTimestampAuthority qualifiedAuthority;
    private TestTimestampAuthority interimAuthority;

    @BeforeEach
    void startWithNothingPending() {
        base = Instant.parse("2300-01-01T00:00:00Z")
                .plus(Duration.ofHours(ThreadLocalRandom.current().nextLong(100L * 365 * 24)));
        clock.set(base);
        qualifiedAuthority = TestTimestampAuthority.start(clock);
        interimAuthority = TestTimestampAuthority.start(clock);
        qualifiedService().anchorPending();
        sleeper.clear();
    }

    @AfterEach
    void stopAuthoritiesAndResetTheClock() {
        qualifiedAuthority.close();
        interimAuthority.close();
        clock.set(TEST_START);
    }

    @Test
    void aServicePeriodHoldsWhatWasRecordedFromItsStartUpToItsEnd() {
        Story story = new Story();

        Dossier dossier = assembler.assemble(story.tenant.id, story.fromT2());

        assertThat(dossier.generatedAt()).isEqualTo(story.to);
        assertThat(dossier.tenant()).isEqualTo(story.tenant.ref());
        assertThat(dossier.scope()).isEqualTo(story.fromT2());
        assertThat(dossier.serviceName()).isEqualTo("shop-api");
        EvidenceEntry head = tenantScope.call(story.tenant.id, () -> evidence.head(story.tenant.chain())).orElseThrow();
        assertThat(dossier.chain()).isEqualTo(new ChainRef(story.tenant.chain(), head.seq(), head.hash()));
        // d2 and the staging deploy at exactly from are in; the staging deploy at exactly to is out
        assertThat(dossier.deploys()).extracting(DeployRecord::deploy).containsExactly(story.d1.deployId(),
                story.d2.deployId(), story.stagingAtFrom.deployId(), story.d3.deployId(), story.d4.deployId(),
                story.release.deployId());
        assertThat(dossier.currentAtStart()).containsExactly(story.d1.deployId());
        assertThat(dossier.uploadGaps()).extracting(UploadGapRecord::reason).containsExactly("timeout");
        // finding A closed at exactly from is in; finding C, opened at exactly to, is out
        assertThat(dossier.findings()).extracting(FindingRecord::finding)
                .containsExactly(story.findingA, story.findingB);
    }

    @Test
    void aFindingClosedJustBeforeTheStartIsLeftOutAndTheDeploysTheOthersCiteAreListed() {
        Story story = new Story();

        Dossier dossier = assembler.assemble(story.tenant.id, story.justAfterT2());

        assertThat(dossier.findings()).extracting(FindingRecord::finding).containsExactly(story.findingB);
        assertThat(dossier.currentAtStart()).containsExactly(story.d2.deployId());
        // d1 is neither in the period nor in production at its start: finding B was opened from it
        assertThat(dossier.deploys()).extracting(DeployRecord::deploy).containsExactly(story.d1.deployId(),
                story.d2.deployId(), story.d3.deployId(), story.d4.deployId(), story.release.deployId());
    }

    @Test
    void periodsOfTwentyFourHoursOrMoreWithoutADeployAreQuiet() {
        Story story = new Story();

        Dossier fromT2 = assembler.assemble(story.tenant.id, story.fromT2());
        Dossier justAfterT2 = assembler.assemble(story.tenant.id, story.justAfterT2());

        // t2 to t3 is exactly 24 hours, t3 to t4 one millisecond less; the release in the last stretch is no deploy
        assertThat(fromT2.quietPeriods()).containsExactly(
                new QuietPeriod("production", story.t2, story.t3),
                new QuietPeriod("production", story.t4, story.to));
        assertThat(justAfterT2.quietPeriods()).containsExactly(new QuietPeriod("production", story.t4, story.to));
    }

    @Test
    void eachProductionEnvironmentHasItsOwnDeployAtTheStartAndItsOwnQuietPeriods() {
        DossierAssembler twoEnvironments = new DossierAssembler(reader, knownWhen, coverage, citations, directory,
                evidence, new LedgerProperties(false, "-", "-", Duration.ofHours(23),
                List.of("eu-production", "production")), clock, tenantScope);
        Tenant tenant = new Tenant();
        Uploader shop = tenant.service("shop-api");
        Uploader billing = tenant.service("billing");
        String purl = "pkg:npm/dossier-assembler-" + UUID.randomUUID() + "@1.0.0";
        Instant start = base.plus(HOUR);
        clock.set(start);
        DeployReceipt production = shop.deploy("production", purl);
        clock.set(start.plus(HOUR));
        DeployReceipt eu = shop.deploy("eu-production", purl);
        clock.set(start.plus(Duration.ofHours(2)));
        shop.upload("production", "release", null, purl);
        clock.set(start.plus(Duration.ofHours(3)));
        billing.deploy("production", purl);
        Instant from = start.plus(Duration.ofHours(4));
        clock.set(start.plus(Duration.ofHours(5)));
        DeployReceipt euLater = shop.deploy("eu-production", purl);
        clock.set(start.plus(Duration.ofHours(10)));
        billing.upload("production", "deploy", gap("other"), purl);
        clock.set(start.plus(Duration.ofHours(20)));
        DeployReceipt staging = shop.deploy("staging", purl);
        Instant to = start.plus(Duration.ofHours(30));
        clock.set(to);

        Dossier dossier = twoEnvironments.assemble(tenant.id, DossierScope.service(shop.service, from, to));

        // in the configuration's order; the release and the other service's deploys are never in production here
        assertThat(dossier.currentAtStart()).containsExactly(eu.deployId(), production.deployId());
        assertThat(dossier.deploys()).extracting(DeployRecord::deploy).containsExactly(production.deployId(),
                eu.deployId(), euLater.deployId(), staging.deployId());
        assertThat(dossier.quietPeriods()).containsExactly(
                new QuietPeriod("eu-production", start.plus(Duration.ofHours(5)), to),
                new QuietPeriod("production", from, to));
        assertThat(dossier.uploadGaps()).isEmpty();
    }

    @Test
    void eachFindingCarriesTodaysLedgerAnswerAndTheDossierTheCoverageOfThePeriod() {
        Story story = new Story();
        RecordingCoverage asked = new RecordingCoverage();

        Dossier dossier = assemblerWith(asked).assemble(story.tenant.id, story.fromT2());

        FindingRecord a = dossier.findings().get(0);
        FindingRecord b = dossier.findings().get(1);
        assertThat(a.knownWhen()).isEqualTo(knownWhen.forFinding(story.a.purl("1.3.0"), a.ids()).orElseThrow());
        assertThat(b.knownWhen()).isEqualTo(knownWhen.forFinding(story.b.purl("1.3.0"), b.ids()).orElseThrow());
        assertThat(a.knownWhen().listed()).extracting(SightingRecord::source, SightingRecord::systemSeq)
                .containsExactly(tuple("osv", story.osvSeq));
        // the reconstructed GitHub date came after the finding opened; its basis still names the observed one
        assertThat(b.knownWhen().listed()).extracting(SightingRecord::source, SightingRecord::systemSeq)
                .containsExactly(tuple("enisa-kev", story.enisaSeq), tuple("osv", story.osvSeq),
                        tuple("ghsa", story.reconstructedSeq), tuple("nvd", story.nvdSeq));
        assertThat(b.knownWhen().exploited().systemSeq()).isEqualTo(story.enisaSeq);
        assertThat(b.basis()).extracting(BasisRef::source, BasisRef::systemSeq)
                .containsExactly(tuple("osv", story.osvSeq), tuple("ghsa", story.ghsaSeq));
        assertThat(asked.periods).containsExactly(List.of(story.t2, story.to));
        assertThat(dossier.coverage()).isEqualTo(coverage.coverage(story.t2, story.to));
        assertThat(dossier.coverage()).extracting(SourceCoverage::source)
                .containsExactlyElementsOf(SourceCoverageReader.SOURCES);
    }

    @Test
    void everyCitedEntryNamesItsFirstAnchorAndItsFirstQualifiedAnchor() {
        Story story = new Story();
        long tenant = story.tenant.chain();
        long system = evidence.systemChainId();
        Long interim = story.interim.id();
        Long qualified = story.qualified.id();

        Dossier dossier = assembler.assemble(story.tenant.id, story.fromT2());

        // tenant seq 1 (the first gap) and the staging deploy at to are not cited; finding C's opening is the head
        List<EntryAnchoring> expected = new ArrayList<>();
        for (long seq = 2; seq <= 9; seq++) {
            expected.add(new EntryAnchoring(tenant, seq, interim, qualified));
        }
        expected.add(new EntryAnchoring(tenant, 10, qualified, qualified));
        for (long seq = 11; seq <= 13; seq++) {
            expected.add(new EntryAnchoring(tenant, seq, null, null));
        }
        expected.add(new EntryAnchoring(tenant, 15, null, null));
        // ghsaSeq is cited by finding B's basis only
        for (long seq : new long[] {story.osvSeq, story.ghsaSeq, story.enisaSeq, story.reconstructedSeq}) {
            expected.add(new EntryAnchoring(system, seq, interim, qualified));
        }
        expected.add(new EntryAnchoring(system, story.nvdSeq, null, null));
        expected.sort(Comparator.comparingLong(EntryAnchoring::chain).thenComparingLong(EntryAnchoring::seq));
        assertThat(dossier.anchoring()).containsExactlyElementsOf(expected);
    }

    @Test
    void aSystemRunReachesTheQualifiedAnchorsLeafWhenAnInterimAnchorCameFirst() {
        Story story = new Story();
        long system = evidence.systemChainId();

        Dossier dossier = assembler.assemble(story.tenant.id, story.fromT2());

        // the interim anchor is the cited entries' first anchor; the qualified one, later, has the higher leaf
        assertThat(systemLeaf(dossier, story.interim.id(), system)).isEqualTo(story.fillerSeq);
        assertThat(systemLeaf(dossier, story.qualified.id(), system)).isEqualTo(story.betweenAnchorsSeq);
        // neither filler is cited; nvd's entry has no anchor yet, so it stands alone
        assertThat(dossier.systemSeqs()).containsExactlyElementsOf(Stream.concat(
                LongStream.rangeClosed(story.osvSeq, story.betweenAnchorsSeq).boxed(), Stream.of(story.nvdSeq))
                .toList());
    }

    @Test
    void aSystemRunOnlyAnInterimAnchorCoversEndsAtThatAnchorsLeaf() {
        Story story = new Story();
        long system = evidence.systemChainId();
        clock.set(story.to.plus(HOUR));
        long laterFillerSeq = bodyEntry(sha256());
        Anchor laterInterim = interimService().anchorPending().orElseThrow();

        Dossier dossier = assembler.assemble(story.tenant.id, story.fromT2());

        assertThat(dossier.anchoring()).filteredOn(entry -> entry.seq() == story.nvdSeq && entry.chain() == system)
                .containsExactly(new EntryAnchoring(system, story.nvdSeq, laterInterim.id(), null));
        assertThat(dossier.anchors()).extracting(AnchorRecord::id)
                .containsExactly(story.interim.id(), story.qualified.id(), laterInterim.id());
        assertThat(dossier.systemSeqs()).containsExactlyElementsOf(Stream.concat(
                LongStream.rangeClosed(story.osvSeq, story.betweenAnchorsSeq).boxed(),
                LongStream.rangeClosed(story.nvdSeq, laterFillerSeq).boxed()).toList());
    }

    /**
     * An anchor that commits while the assembler reads the anchoring, here right after the read of the first cited
     * system entry X, is not seen by the reads after it: the assembler counts only the anchors up to the highest id
     * it read once at the start. So X and the later cited entry Y, which no anchor covered at the start, are both
     * unanchored; never X without an anchor below Y's anchor's leaf, which {@code verify.sh} fails.
     */
    @Test
    void anAnchorCommittedDuringTheAssemblyIsNotSeenByTheLaterReads() {
        Vulnerable v = Vulnerable.next();
        long x = batchEntry();
        insert(x, v.osv(sha256()));
        bodyEntry(sha256());
        long y = batchEntry();
        insert(y, v.ghsa(OBSERVED, GHSA_AT, null));
        Tenant tenant = new Tenant();
        Instant start = base.plus(HOUR);
        clock.set(start);
        tenant.service("shop-api").deploy("production", v.purl("1.3.0"));
        radar.matchTenant(tenant.id);
        clock.set(start.plus(HOUR));
        long system = evidence.systemChainId();
        List<Anchor> committed = new ArrayList<>();
        AnchorCitations racing = new AnchorCitations(qualifiedService(), store) {
            @Override
            public EntryAnchoring anchoring(long chain, long seq, long cut) {
                EntryAnchoring read = super.anchoring(chain, seq, cut);
                if (chain == system && seq == x) {
                    committed.add(qualifiedService().anchorPending().orElseThrow());
                }
                return read;
            }
        };
        DossierAssembler assembler = new DossierAssembler(reader, knownWhen, coverage, racing, directory, evidence,
                ledgerProperties, clock, tenantScope);

        Dossier dossier = assembler.assemble(tenant.id, DossierScope.vulnerability(v.cve()));

        assertThat(committed).hasSize(1);
        assertThat(dossier.anchoring()).filteredOn(entry -> entry.chain() == system).containsExactly(
                new EntryAnchoring(system, x, null, null), new EntryAnchoring(system, y, null, null));
        assertThat(dossier.anchoring()).extracting(EntryAnchoring::anchor).containsOnlyNulls();
        assertThat(dossier.anchors()).isEmpty();
        assertThat(dossier.systemSeqs()).containsExactly(x, y);
    }

    @Test
    void eachNamedAnchorIsIncludedOnceWithTheLeavesOfBothChains() {
        Story story = new Story();
        long tenant = story.tenant.chain();
        long system = evidence.systemChainId();

        Dossier dossier = assembler.assemble(story.tenant.id, story.fromT2());

        assertThat(dossier.anchors()).containsExactly(
                tenantScope.call(story.tenant.id, () -> citations.record(story.interim.id(), List.of(tenant, system))),
                tenantScope.call(story.tenant.id,
                        () -> citations.record(story.qualified.id(), List.of(tenant, system))));
        assertThat(dossier.anchors().get(0).leaves()).extracting(LeafRecord::chain, LeafRecord::seq)
                .containsExactlyInAnyOrder(tuple(tenant, 9L), tuple(system, story.fillerSeq));
        assertThat(dossier.anchors().get(1).leaves()).extracting(LeafRecord::chain, LeafRecord::seq)
                .containsExactlyInAnyOrder(tuple(tenant, 10L), tuple(system, story.betweenAnchorsSeq));
        assertThat(dossier.anchors()).extracting(AnchorRecord::qualified).containsExactly(false, true);
        // the interim anchor is the first anchor of everything finding A cites but the head, which has none yet; the
        // qualified one is named all the same
        Dossier findingA = assembler.assemble(story.tenant.id, DossierScope.vulnerability(story.a.cve()));
        assertThat(findingA.anchoring()).extracting(EntryAnchoring::anchor).containsOnly(story.interim.id(), null);
        assertThat(findingA.anchors()).extracting(AnchorRecord::id)
                .containsExactly(story.interim.id(), story.qualified.id());
    }

    @Test
    void theChainHeadIsAlwaysCitedSoItsAnchorCoversTheEntriesAfterTheSelectedOnes() {
        Tenant tenant = new Tenant();
        Uploader shop = tenant.service("shop-api");
        Uploader billing = tenant.service("billing");
        String purl = "pkg:npm/dossier-assembler-" + UUID.randomUUID() + "@1.0.0";
        Instant start = base.plus(HOUR);
        clock.set(start);
        DeployReceipt shopDeploy = shop.deploy("production", purl);
        clock.set(start.plus(Duration.ofMinutes(10)));
        DeployReceipt billingDeploy = billing.deploy("production", purl);
        clock.set(start.plus(Duration.ofMinutes(20)));
        // an earlier dossier's export entry, as the exporter appends it
        EvidenceEntry export = tenant.append(EvidenceType.EXPORT, map(
                        "export", UUID.randomUUID().toString(),
                        "scope", "service",
                        "service", shop.service.toString(),
                        "vulnerability", null,
                        "from", "2300-01-01T00:00:00.000Z",
                        "to", "2300-01-02T00:00:00.000Z",
                        "throughSeq", billingDeploy.evidenceSeq(),
                        "checksums", sha256(),
                        "format", "dossier-v1"),
                List.of(), "system");
        Instant to = start.plus(HOUR);
        clock.set(to);
        DossierScope scope = DossierScope.service(shop.service, start, to);

        Dossier unanchored = assembler.assemble(tenant.id, scope);
        Anchor anchor = qualifiedService().anchorPending().orElseThrow();
        Dossier anchored = assembler.assemble(tenant.id, scope);

        long chain = tenant.chain();
        // the other service's deploy is not cited; the export entry, the head, is
        assertThat(unanchored.chain().headSeq()).isEqualTo(export.seq());
        assertThat(unanchored.anchoring()).containsExactly(
                new EntryAnchoring(chain, shopDeploy.evidenceSeq(), null, null),
                new EntryAnchoring(chain, export.seq(), null, null));
        assertThat(unanchored.anchors()).isEmpty();
        assertThat(anchored.anchoring()).containsExactly(
                new EntryAnchoring(chain, shopDeploy.evidenceSeq(), anchor.id(), anchor.id()),
                new EntryAnchoring(chain, export.seq(), anchor.id(), anchor.id()));
        assertThat(anchored.anchors()).singleElement().satisfies(record -> {
            assertThat(record.id()).isEqualTo(anchor.id());
            assertThat(record.leaves()).extracting(LeafRecord::chain, LeafRecord::seq)
                    .contains(tuple(chain, export.seq()));
        });
    }

    @Test
    void aVulnerabilityScopeHoldsEveryFindingThatNamesItInAnyServiceIgnoringCase() {
        Vulnerable v = Vulnerable.next();
        Vulnerable other = Vulnerable.next();
        long osvSeq = batchEntry();
        insert(osvSeq, v.osv(sha256()), other.osv(sha256()));
        Tenant tenant = new Tenant();
        Uploader shop = tenant.service("shop-api");
        Uploader billing = tenant.service("billing");
        Instant start = base.plus(HOUR);
        clock.set(start);
        DeployReceipt shopDeploy = shop.deploy("production", v.purl("1.3.0"), other.purl("1.3.0"));
        clock.set(start.plus(HOUR));
        DeployReceipt billingDeploy = billing.upload("production", "deploy", gap("network"), v.purl("1.3.0"));
        clock.set(start.plus(Duration.ofHours(2)));
        radar.matchTenant(tenant.id);
        clock.set(start.plus(Duration.ofHours(3)));
        DeployReceipt billingFix = billing.deploy("production", v.purl("2.0.0"));
        clock.set(start.plus(Duration.ofHours(4)));
        remediation.processTenant(tenant.id);
        Instant now = start.plus(Duration.ofHours(5));
        clock.set(now);
        List<FindingRecord> naming = reader.read(tenant.id).findings().stream()
                .filter(finding -> finding.ids().contains(v.cve())).toList();
        // the radar matches the services in name order
        assertThat(naming).extracting(FindingRecord::service).containsExactly(billing.service, shop.service);

        RecordingCoverage asked = new RecordingCoverage();

        Dossier byCve = assemblerWith(asked).assemble(tenant.id,
                DossierScope.vulnerability(v.cve().toLowerCase(Locale.ROOT)));
        Dossier byRecord = assembler.assemble(tenant.id,
                DossierScope.vulnerability(v.record().toUpperCase(Locale.ROOT)));
        Dossier shopOnly = assembler.assemble(tenant.id, DossierScope.service(shop.service, start, now));

        assertThat(byCve.findings()).extracting(FindingRecord::finding)
                .containsExactly(naming.get(0).finding(), naming.get(1).finding());
        assertThat(byRecord.findings()).isEqualTo(byCve.findings());
        assertThat(byCve.findings()).allSatisfy(finding -> assertThat(finding.knownWhen())
                .isEqualTo(knownWhen.forFinding(finding.component().purl(), finding.ids()).orElseThrow()));
        assertThat(byCve.serviceName()).isNull();
        // the opening deploys and the closing one
        assertThat(byCve.deploys()).extracting(DeployRecord::deploy)
                .containsExactly(shopDeploy.deployId(), billingDeploy.deployId(), billingFix.deployId());
        assertThat(byCve.currentAtStart()).isEmpty();
        assertThat(byCve.quietPeriods()).isEmpty();
        assertThat(byCve.uploadGaps()).isEmpty();
        assertThat(byCve.generatedAt()).isEqualTo(now);
        // from the earliest finding's opening to the dossier's time
        assertThat(asked.periods).containsExactly(List.of(start.plus(Duration.ofHours(2)), now));
        assertThat(byCve.coverage()).isEqualTo(coverage.coverage(start.plus(Duration.ofHours(2)), now));
        // a service scope holds that service's findings only
        assertThat(shopOnly.findings()).extracting(FindingRecord::service).containsExactly(shop.service, shop.service);
    }

    @Test
    void aVulnerabilityScopeAlsoMatchesTheIdentifiersOfTodaysLedgerAnswer() {
        Vulnerable v = Vulnerable.next();
        Vulnerable other = Vulnerable.next();
        insert(batchEntry(), v.osv(sha256()), other.osv(sha256()));
        Tenant tenant = new Tenant();
        Uploader shop = tenant.service("shop-api");
        Instant start = base.plus(HOUR);
        clock.set(start);
        DeployReceipt deploy = shop.deploy("production", v.purl("1.3.0"), other.purl("1.3.0"));
        radar.matchTenant(tenant.id);
        // GitHub's advisory reaches the ledger after the finding opened: only today's answer names it
        insert(batchEntry(), v.ghsa(OBSERVED, GHSA_AT, null));
        // a finding with no ledger answer today: its component has no package URL
        String unanswered = Vulnerable.next().cve();
        tenant.append(EvidenceType.FINDING_OPENED, map(
                        "finding", UUID.randomUUID().toString(),
                        "service", shop.service.toString(),
                        "environment", "production",
                        "deploy", deploy.deployId().toString(),
                        "component", 7,
                        "vulnerability", List.of(unanswered),
                        "idsCut", false,
                        "exploited", false,
                        "basis", List.of()),
                List.of(), "system");
        clock.set(start.plus(HOUR));

        Dossier byAdvisory = assembler.assemble(tenant.id,
                DossierScope.vulnerability(v.advisory().toLowerCase(Locale.ROOT)));
        Dossier byOwnIdentifier = assembler.assemble(tenant.id, DossierScope.vulnerability(unanswered));

        assertThat(byAdvisory.findings()).singleElement().satisfies(finding -> {
            assertThat(finding.ids()).containsExactly(v.cve(), v.record());
            assertThat(finding.knownWhen().ids()).contains(v.advisory());
        });
        assertThat(byAdvisory.deploys()).extracting(DeployRecord::deploy).containsExactly(deploy.deployId());
        assertThat(byOwnIdentifier.findings()).singleElement().satisfies(finding -> {
            assertThat(finding.ids()).containsExactly(unanswered);
            assertThat(finding.knownWhen()).isNull();
        });
    }

    @Test
    void aVulnerabilityNoFindingNamesCitesOnlyTheHeadAndHasCoverageAtTheDossiersTime() {
        Tenant tenant = new Tenant();
        Instant now = base.plus(HOUR);
        clock.set(now);
        DeployReceipt deploy = tenant.service("shop-api").deploy("production", Vulnerable.next().purl("1.3.0"));
        RecordingCoverage asked = new RecordingCoverage();

        Dossier dossier = assemblerWith(asked).assemble(tenant.id,
                DossierScope.vulnerability(Vulnerable.next().cve()));

        assertThat(dossier.findings()).isEmpty();
        assertThat(dossier.deploys()).isEmpty();
        assertThat(dossier.anchoring())
                .containsExactly(new EntryAnchoring(tenant.chain(), deploy.evidenceSeq(), null, null));
        assertThat(dossier.anchors()).isEmpty();
        assertThat(dossier.systemSeqs()).isEmpty();
        assertThat(asked.periods).containsExactly(List.of(now, now));
        assertThat(dossier.coverage()).isEqualTo(coverage.coverage(now, now));
    }

    @Test
    void refusesAnUnknownTenant() {
        clock.set(base.plus(HOUR));

        assertThatIllegalArgumentException().isThrownBy(() -> assembler.assemble(UUID.randomUUID(),
                        DossierScope.service(UUID.randomUUID(), base, base.plus(HOUR))))
                .withMessage("unknown tenant");
        assertThatIllegalArgumentException().isThrownBy(() -> assembler.assemble(UUID.randomUUID(),
                        DossierScope.vulnerability("CVE-2093-000000000000000")))
                .withMessage("unknown tenant");
    }

    @Test
    void refusesAServiceTheTenantDoesNotHave() {
        Tenant tenant = new Tenant();
        Uploader othersService = new Tenant().service("shop-api");
        clock.set(base.plus(HOUR));

        assertThatIllegalArgumentException().isThrownBy(() -> assembler.assemble(tenant.id,
                        DossierScope.service(UUID.randomUUID(), base, base.plus(HOUR))))
                .withMessage("unknown service");
        assertThatIllegalArgumentException().isThrownBy(() -> assembler.assemble(tenant.id,
                        DossierScope.service(othersService.service, base, base.plus(HOUR))))
                .withMessage("unknown service");
    }

    @Test
    void refusesAPeriodEndingAfterNowAndAcceptsOneEndingNow() {
        Tenant tenant = new Tenant();
        Uploader shop = tenant.service("shop-api");
        Instant now = base.plus(HOUR);
        clock.set(now);

        assertThatIllegalArgumentException().isThrownBy(() -> assembler.assemble(tenant.id,
                        DossierScope.service(shop.service, base, now.plusMillis(1))))
                .withMessage("to must not be after now");
        Dossier endingNow = assembler.assemble(tenant.id, DossierScope.service(shop.service, base, now));
        assertThat(endingNow.scope().to()).isEqualTo(now);
        // an empty chain has no head to cite
        assertThat(endingNow.chain()).isEqualTo(new ChainRef(tenant.chain(), 0, null));
        assertThat(endingNow.anchoring()).isEmpty();
    }

    @Test
    void aNotAffectedDecisionListsItsDeployAndCitesItsEntryEvenOutsideThePeriod() {
        Vulnerable v = Vulnerable.next();
        insert(batchEntry(), v.osv(sha256()));
        Tenant tenant = new Tenant();
        Uploader shop = tenant.service("shop-api");
        Instant start = base.plus(HOUR);
        clock.set(start);
        DeployReceipt first = shop.deploy("production", v.purl("1.3.0"));
        radar.matchTenant(tenant.id);
        UUID finding = reader.read(tenant.id).findings().getFirst().finding();
        Instant to = start.plus(HOUR);
        clock.set(start.plus(Duration.ofHours(2)));
        DeployReceipt later = shop.deploy("production", v.purl("1.3.0"));
        EvidenceEntry decision = tenant.append(EvidenceType.NOT_AFFECTED_RECORDED, map(
                        "finding", finding.toString(),
                        "deploy", later.deployId().toString(),
                        "reportFinding", 0),
                List.of(new ArtefactRef("report", sha256())), "system");
        Anchor anchor = qualifiedService().anchorPending().orElseThrow();

        Dossier dossier = assembler.assemble(tenant.id, DossierScope.service(shop.service, start, to));

        assertThat(dossier.deploys()).extracting(deploy -> deploy.deploy())
                .contains(first.deployId(), later.deployId());
        assertThat(dossier.findings()).singleElement().satisfies(each ->
                assertThat(each.notAffected()).singleElement().satisfies(item -> {
                    assertThat(item.deploy()).isEqualTo(later.deployId());
                    assertThat(item.entry().seq()).isEqualTo(decision.seq());
                }));
        assertThat(dossier.anchoring()).contains(
                new EntryAnchoring(tenant.chain(), decision.seq(), anchor.id(), anchor.id()));
    }

    @Test
    void aPeriodEndingAfterNowIsRefusedBeforeTheTenantAndServiceAreLookedUp() {
        Instant now = base.plus(HOUR);
        clock.set(now);

        assertThatIllegalArgumentException().isThrownBy(() -> assembler.assemble(UUID.randomUUID(),
                        DossierScope.service(UUID.randomUUID(), base, now.plusMillis(1))))
                .withMessage("to must not be after now");
    }

    @Test
    void aProductionEnvironmentListedTwiceIsReadOnce() {
        DossierAssembler listedTwice = new DossierAssembler(reader, knownWhen, coverage, citations, directory,
                evidence, new LedgerProperties(false, "-", "-", Duration.ofHours(23),
                List.of("production", "production")), clock, tenantScope);
        Tenant tenant = new Tenant();
        Uploader shop = tenant.service("shop-api");
        String purl = "pkg:npm/dossier-assembler-" + UUID.randomUUID() + "@1.0.0";
        Instant start = base.plus(HOUR);
        clock.set(start);
        DeployReceipt deploy = shop.deploy("production", purl);
        Instant from = start.plus(Duration.ofHours(1));
        Instant to = start.plus(Duration.ofHours(30));
        clock.set(to);

        Dossier dossier = listedTwice.assemble(tenant.id, DossierScope.service(shop.service, from, to));

        assertThat(dossier.currentAtStart()).hasSize(1);
        assertThat(dossier.quietPeriods()).containsExactly(new QuietPeriod("production", from, to));
        assertThat(dossier.deploys()).extracting(each -> each.deploy()).containsExactly(deploy.deployId());
    }

    @Test
    void refusesAFindingThatCitesADeployTheChainDoesNotHold() {
        Vulnerable v = Vulnerable.next();
        insert(batchEntry(), v.osv(sha256()));
        Tenant tenant = new Tenant();
        clock.set(base.plus(HOUR));
        tenant.service("shop-api").deploy("production", v.purl("1.3.0"));
        radar.matchTenant(tenant.id);
        UUID finding = reader.read(tenant.id).findings().getFirst().finding();
        tenant.append(EvidenceType.NOT_AFFECTED_RECORDED, map(
                        "finding", finding.toString(),
                        "deploy", UUID.randomUUID().toString(),
                        "reportFinding", 0),
                List.of(new ArtefactRef("report", sha256())), "system");

        assertThatIllegalStateException()
                .isThrownBy(() -> assembler.assemble(tenant.id, DossierScope.vulnerability(v.cve())))
                .withMessage("cited deploy not in the chain");
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void logsCountsAndTheTenantIdOnly(CapturedOutput output) {
        Story story = new Story();

        Dossier dossier = assembler.assemble(story.tenant.id, story.fromT2());

        List<String> lines = output.getAll().lines().filter(line -> line.contains("dossier: ")).toList();
        assertThat(lines).singleElement().asString().contains("dossier: tenant " + story.tenant.id + ": 6 deploys, "
                + "2 findings, 2 anchors, " + dossier.systemSeqs().size() + " system entries");
        assertThat(lines.getFirst()).doesNotContain(story.tenant.info.name()).doesNotContain("shop-api")
                .doesNotContain(story.a.name());
    }

    /**
     * One service's record over four days, in production and staging, with three vulnerable packages. The tenant
     * chain, seq by seq, and the clock (t0 is an hour after the test's base):
     * <ol>
     *   <li>t0: upload gap reported with d1 (reason network)</li>
     *   <li>t0: d1, production deploy of a 1.3.0 and b 1.3.0</li>
     *   <li>t0+1h: the radar opens finding A (a)</li>
     *   <li>t0+1h: and finding B (b, exploited)</li>
     *   <li>t0+90m: an accepted alert about finding B</li>
     *   <li>t0+100m: its acknowledgement</li>
     *   <li>t2 = t0+2h: d2, production deploy of a 2.0.0 and b 1.3.0</li>
     *   <li>t2: a staging deploy</li>
     *   <li>t2+1h: remediation: finding A fixed by d2, closed at t2. The interim anchor follows at t2+2h</li>
     *   <li>t3 = t2+24h: d3, production deploy of b 1.3.0. The qualified anchor follows at t3+30m</li>
     *   <li>t4 = t3+24h-1ms: d4, production deploy of b 1.3.0 and c 1.3.0</li>
     *   <li>t4+1h: upload gap reported with the release (reason timeout)</li>
     *   <li>t4+1h: a production release</li>
     *   <li>to = t4+25h: a staging deploy</li>
     *   <li>to: the radar opens finding C (c)</li>
     * </ol>
     * The system chain: OSV's batch run (a, b and c), GitHub's (b), ENISA's exploited list (b), all before t0;
     * GitHub's history run with an earlier, reconstructed date for b, after the first radar run; a filler entry
     * cited by nothing, before the interim anchor; another one between the two anchors, so the qualified anchor's
     * system leaf is higher than the interim anchor's; and NVD's record of b, after the qualified anchor.
     */
    private final class Story {

        final Vulnerable a = Vulnerable.next();
        final Vulnerable b = Vulnerable.next();
        final Vulnerable c = Vulnerable.next();
        final Tenant tenant = new Tenant();
        final Uploader shop = tenant.service("shop-api");
        final Instant t0 = base.plus(HOUR);
        final Instant t2 = t0.plus(Duration.ofHours(2));
        final Instant t3 = t2.plus(DAY);
        final Instant t4 = t3.plus(DAY).minusMillis(1);
        final Instant to = t4.plus(Duration.ofHours(25));
        final long osvSeq;
        final long ghsaSeq;
        final long enisaSeq;
        final long reconstructedSeq;
        final long fillerSeq;
        final long betweenAnchorsSeq;
        final long nvdSeq;
        final DeployReceipt d1;
        final DeployReceipt d2;
        final DeployReceipt stagingAtFrom;
        final DeployReceipt d3;
        final DeployReceipt d4;
        final DeployReceipt release;
        final Anchor interim;
        final Anchor qualified;
        final UUID findingA;
        final UUID findingB;

        Story() {
            osvSeq = batchEntry();
            insert(osvSeq, a.osv(sha256()), b.osv(sha256()), c.osv(sha256()));
            ghsaSeq = batchEntry();
            insert(ghsaSeq, b.ghsa(OBSERVED, GHSA_AT, null));
            String enisaBody = sha256();
            enisaSeq = bodyEntry(enisaBody);
            insert(enisaSeq, new Observation("enisa-kev", OBSERVED, b.cve(), List.of(), null, null, true, ENISA_AT,
                    enisaBody, null));
            String ana = identities.create(tenant.id, "Ana Lima", "ana@example.com");

            clock.set(t0);
            d1 = shop.upload("production", "deploy", gap("network"), a.purl("1.3.0"), b.purl("1.3.0"));
            clock.set(t0.plus(HOUR));
            radar.matchTenant(tenant.id);
            reconstructedSeq = batchEntry();
            insert(reconstructedSeq, b.ghsa(RECONSTRUCTED, RECONSTRUCTED_AT, GHSA_REF));
            List<FindingRecord> opened = reader.read(tenant.id).findings();
            findingA = opened.get(0).finding();
            findingB = opened.get(1).finding();
            UUID message = UUID.randomUUID();
            clock.set(t0.plus(Duration.ofMinutes(90)));
            tenant.append(EvidenceType.ALERT_SENT, map(
                    "message", message.toString(),
                    "recipient", ana,
                    "delivery", "accepted",
                    "findings", List.of(map("finding", findingB.toString(), "reason", "new"))), List.of(), "system");
            clock.set(t0.plus(Duration.ofMinutes(100)));
            tenant.append(EvidenceType.ALERT_ACKNOWLEDGED,
                    map("finding", findingB.toString(), "message", message.toString()), List.of(), ana);

            clock.set(t2);
            d2 = shop.deploy("production", a.purl("2.0.0"), b.purl("1.3.0"));
            stagingAtFrom = shop.deploy("staging", b.purl("1.3.0"));
            clock.set(t2.plus(HOUR));
            remediation.processTenant(tenant.id);
            fillerSeq = bodyEntry(sha256());
            clock.set(t2.plus(Duration.ofHours(2)));
            interim = interimService().anchorPending().orElseThrow();

            clock.set(t3);
            betweenAnchorsSeq = bodyEntry(sha256());
            d3 = shop.deploy("production", b.purl("1.3.0"));
            clock.set(t3.plus(Duration.ofMinutes(30)));
            qualified = qualifiedService().anchorPending().orElseThrow();
            String nvdBody = sha256();
            nvdSeq = bodyEntry(nvdBody);
            insert(nvdSeq, new Observation("nvd", OBSERVED, b.cve(), List.of(), null, null, false, NVD_AT, nvdBody,
                    null));

            clock.set(t4);
            d4 = shop.deploy("production", b.purl("1.3.0"), c.purl("1.3.0"));
            clock.set(t4.plus(HOUR));
            release = shop.upload("production", "release", gap("timeout"), b.purl("1.3.0"));
            clock.set(to);
            shop.deploy("staging", b.purl("1.3.0"));
            radar.matchTenant(tenant.id);

            assertThat(tenantScope.call(tenant.id, () -> evidence.entries(tenant.chain(), 1, 100)))
                    .extracting(EvidenceEntry::type).containsExactly(
                    EvidenceType.UPLOAD_GAP_REPORTED, EvidenceType.DEPLOY, EvidenceType.FINDING_OPENED,
                    EvidenceType.FINDING_OPENED, EvidenceType.ALERT_SENT, EvidenceType.ALERT_ACKNOWLEDGED,
                    EvidenceType.DEPLOY, EvidenceType.DEPLOY, EvidenceType.FIXED, EvidenceType.DEPLOY,
                    EvidenceType.DEPLOY, EvidenceType.UPLOAD_GAP_REPORTED, EvidenceType.DEPLOY, EvidenceType.DEPLOY,
                    EvidenceType.FINDING_OPENED);
            assertThat(opened).hasSize(2);
            assertThat(opened.get(0).ids()).contains(a.cve());
            assertThat(opened.get(1).ids()).contains(b.cve());
        }

        /** [t2, to): d2 is recorded at exactly the start. */
        DossierScope fromT2() {
            return DossierScope.service(shop.service, t2, to);
        }

        /** [t2 + 1 ms, to): d2 is in production at the start, and finding A was closed just before it. */
        DossierScope justAfterT2() {
            return DossierScope.service(shop.service, t2.plusMillis(1), to);
        }
    }

    /** A new tenant of this test. */
    private final class Tenant {

        final TenantInfo info = directory.createTenant("Dossier " + UUID.randomUUID());
        final UUID id = info.id();

        long chain() {
            return info.evidenceChainId();
        }

        TenantRef ref() {
            return new TenantRef(id, info.name(), chain());
        }

        /** Appends to the tenant's chain in its scope, as the writers do. */
        EvidenceEntry append(EvidenceType type, Map<String, Object> subject, List<ArtefactRef> artefacts,
                             String actor) {
            return tenantScope.call(id, () -> evidence.append(chain(), type, subject, artefacts, actor));
        }

        Uploader service(String name) {
            return new Uploader(id, name);
        }
    }

    /** A service of a tenant, with an upload key, that uploads through the real {@link DeployRecorder}. */
    private final class Uploader {

        final UUID service;
        final ApiKeyPrincipal key;

        Uploader(UUID tenant, String name) {
            service = directory.createService(tenant, name).id();
            NewApiKey created = keys.create(tenant, service);
            key = new ApiKeyPrincipal(created.id(), created.prefix(), tenant, service);
        }

        /** An upload without commit, CI time or report; {@code gaps} is the JSON of its gaps, or null. */
        DeployReceipt upload(String environment, String event, String gaps, String... purls) {
            byte[] metadata = ("{\"uploadVersion\":1,\"environment\":\"" + environment + "\",\"event\":\"" + event
                    + "\"" + (gaps == null ? "" : ",\"gaps\":[" + gaps + "]") + "}").getBytes(StandardCharsets.UTF_8);
            byte[] sbom = sbom(purls);
            return recorder.record(key, UploadMetadata.parse(metadata), metadata, SbomIntake.read(sbom), sbom, null);
        }

        DeployReceipt deploy(String environment, String... purls) {
            return upload(environment, "deploy", null, purls);
        }
    }

    /** The coverage reader, which also records each period it is asked about as {@code [from, to]}. */
    private final class RecordingCoverage extends SourceCoverageReader {

        final List<List<Instant>> periods = new ArrayList<>();

        RecordingCoverage() {
            super(evidence, store);
        }

        @Override
        public List<SourceCoverage> coverage(Instant from, Instant to) {
            periods.add(List.of(from, to));
            return super.coverage(from, to);
        }
    }

    /** The seq of the system-chain leaf of the dossier's anchor {@code anchorId}. */
    private static long systemLeaf(Dossier dossier, long anchorId, long systemChain) {
        AnchorRecord anchor = dossier.anchors().stream().filter(each -> each.id() == anchorId).findFirst()
                .orElseThrow();
        return anchor.leaves().stream().filter(leaf -> leaf.chain() == systemChain).findFirst().orElseThrow().seq();
    }

    /** An assembler like the bean, with {@code sources} as its coverage reader. */
    private DossierAssembler assemblerWith(SourceCoverageReader sources) {
        return new DossierAssembler(reader, knownWhen, sources, citations, directory, evidence, ledgerProperties,
                clock, tenantScope);
    }

    /**
     * A package of this test's own with one vulnerability: a CVE ({@code CVE-2093-} and 15 random digits, a year no
     * other test uses), an OSV record and a GitHub advisory, each affecting every version before 2.0.0.
     */
    private record Vulnerable(String name, String cve, String record, String advisory) {

        static Vulnerable next() {
            return new Vulnerable("dossier-assembler-" + UUID.randomUUID(),
                    "CVE-2093-" + ThreadLocalRandom.current().nextLong(100_000_000_000_000L, 1_000_000_000_000_000L),
                    "DAT-" + UUID.randomUUID(), "GHSA-" + UUID.randomUUID());
        }

        String purl(String version) {
            return "pkg:npm/" + name + "@" + version;
        }

        Observation osv(String document) {
            return new Observation("osv", OBSERVED, record, List.of(cve), "npm:" + name, BEFORE_2, false, OSV_AT,
                    document, null);
        }

        Observation ghsa(String grade, Instant asOf, String historyRef) {
            return new Observation("ghsa", grade, advisory, List.of(cve), "npm:" + name, BEFORE_2, false, asOf,
                    sha256(), historyRef);
        }
    }

    /** One upload gap as the CLI reports it: an upload that failed an hour earlier, by the CI's clock. */
    private String gap(String reason) {
        return "{\"failedAt\":\"" + clock.instant().minus(HOUR) + "\",\"environment\":\"production\","
                + "\"event\":\"deploy\",\"reason\":\"" + reason + "\"}";
    }

    /** A CycloneDX 1.6 SBOM with one library per package URL. */
    private static byte[] sbom(String... purls) {
        StringBuilder components = new StringBuilder();
        for (int i = 0; i < purls.length; i++) {
            components.append(i == 0 ? "" : ",").append("{\"type\":\"library\",\"name\":\"component-").append(i)
                    .append("\",\"version\":\"1\",\"purl\":\"").append(purls[i]).append("\"}");
        }
        return ("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"serialNumber\":\"urn:uuid:" + UUID.randomUUID()
                + "\",\"version\":1,\"components\":[" + components + "]}").getBytes(StandardCharsets.UTF_8);
    }

    /** A batch run's entry, shaped as {@code BatchRun} appends it: its manifest lists the documents. */
    private long batchEntry() {
        Map<String, Object> subject = map("source", SOURCE, "url", "http://127.0.0.1/dossier-assembler",
                "items", 1, "stored", 1, "failed", 0, "validation", "ok");
        return evidence.append(evidence.systemChainId(), EvidenceType.SOURCE_SNAPSHOT, subject,
                List.of(new ArtefactRef("manifest", sha256())), "system").seq();
    }

    /** An archiver snapshot's entry, shaped as {@code Archiver} appends it: its body is the document. */
    private long bodyEntry(String bodySha256) {
        Map<String, Object> subject = map("source", SOURCE, "url", "http://127.0.0.1/dossier-assembler.json",
                "httpStatus", 200, "contentType", "application/json", "bytes", 2, "validation", "ok",
                "itemCount", 1, "attempts", 1);
        return evidence.append(evidence.systemChainId(), EvidenceType.SOURCE_SNAPSHOT, subject,
                List.of(new ArtefactRef("body", bodySha256)), "system").seq();
    }

    /** Records one document input and inserts the observations for it, as the ledger builder does. */
    private void insert(long systemSeq, Observation... observations) {
        long input = ledger.recordInput(SOURCE + ":" + UUID.randomUUID(), "document", SOURCE, systemSeq, null,
                observations.length);
        assertThat(ledger.insert(input, systemSeq, List.of(observations))).isEqualTo(observations.length);
    }

    /** The qualified provider, with a certificate chain: it makes qualified anchors. */
    private AnchorService qualifiedService() {
        return anchorService(configured(qualifiedAuthority, "qualified-tsa", true, TRUST));
    }

    /** A primary that is not qualified and has no certificate chain: it makes interim anchors. */
    private AnchorService interimService() {
        return anchorService(configured(interimAuthority, "interim-tsa", false, null));
    }

    private AnchorService anchorService(ConfiguredTimestampClient client) {
        AnchorProperties properties = new AnchorProperties(true, "-", Duration.ofHours(1), Duration.ofHours(3), 3,
                Duration.ofSeconds(20), List.of());
        return new AnchorService(jdbc, store, List.of(client), properties, clock, sleeper);
    }

    private ConfiguredTimestampClient configured(TestTimestampAuthority authority, String name, boolean qualified,
                                                 byte[] trustPem) {
        return new ConfiguredTimestampClient(new Rfc3161TimestampClient(name, authority.url(), qualified, HTTP,
                Duration.ofSeconds(5), List.of(authority.certificate()), clock, new SecureRandom()), trustPem);
    }

    /** A map in this order. */
    private static Map<String, Object> map(Object... keysAndValues) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i < keysAndValues.length; i += 2) {
            map.put((String) keysAndValues[i], keysAndValues[i + 1]);
        }
        return map;
    }

    private static String sha256() {
        return Sha256.hex(UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8));
    }
}
