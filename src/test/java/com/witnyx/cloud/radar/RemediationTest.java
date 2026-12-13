package com.witnyx.cloud.radar;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.ParsedSbom;
import com.witnyx.cloud.ingest.SbomIntake;
import com.witnyx.cloud.ingest.UploadMetadata;
import com.witnyx.cloud.ledger.KnownWhen;
import com.witnyx.cloud.ledger.KnownWhenService;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.ledger.LedgerStore;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.PurlQualifiers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static com.witnyx.cloud.ledger.Observation.OBSERVED;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Remediation (spec section 11, "remediation diffs"; plan C3, rulings 3 and 8) against ledger rows and deploys of
 * the test's own. The database is shared and keeps its rows, so each test uses packages
 * {@code npm:remediation-test-<uuid>}, record IDs {@code RMD-<uuid>} and CVE IDs {@code CVE-2096-} with 15 random
 * digits, which no other class uses, and ledger inputs of kind {@code document} only. Deploys go through
 * {@link DeployRecorder} into the environments {@code remediation} and {@code remediation-eu}, which no ledger setting
 * names: the radar that opens the findings and the remediation under test are built here with those two as their
 * production environments. One test checks the Spring bean against {@code production} with an SBOM without
 * components.
 */
class RemediationTest extends DatabaseTest {

    private static final String ENVIRONMENT = "remediation";
    private static final String ENVIRONMENT_EU = "remediation-eu";
    private static final String STAGING = "remediation-staging";
    private static final LedgerProperties LEDGER = new LedgerProperties(false, "-", "-", Duration.ofHours(1),
            List.of(ENVIRONMENT, ENVIRONMENT_EU));
    private static final String AFFECTED = "1.17.3";
    private static final String ALSO_AFFECTED = "1.18.5";
    private static final String FIXED = "2.4.1";
    private static final Instant T1 = Instant.parse("2026-11-01T00:00:00Z");
    private static final Instant DEPLOYED = Instant.parse("2026-11-16T08:30:00Z");
    private static final Instant RUN = Instant.parse("2026-11-16T09:55:00Z");
    private static final String SHA_A = "a".repeat(64);
    /** Every version before 2.0.0. */
    private static final Map<String, Object> BEFORE_2 = range("0", "2.0.0");
    /** The 2.x line. */
    private static final Map<String, Object> LINE_2 = range("2.0.0", "3.0.0");

    @Autowired
    Remediation springRemediation;

    @Autowired
    ProductionDeploys deploys;

    @Autowired
    FindingStore findings;

    @Autowired
    KnownWhenService knownWhen;

    @Autowired
    EvidenceLog evidence;

    @Autowired
    TenantDirectory directory;

    @Autowired
    TenantScope scope;

    @Autowired
    RadarProgress progress;

    @Autowired
    ArtefactStore artefacts;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    ApiKeys keys;

    @Autowired
    LedgerStore ledger;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    MutableClock clock;

    private Radar radar;
    private Remediation remediation;

    @BeforeEach
    void setUp() {
        clock.set(TEST_START);
        radar = radar(deploys);
        remediation = remediation(knownWhen, progress, Remediation.PAGE_SIZE);
    }

    /** A radar whose production environments are this class's two. */
    private Radar radar(ProductionDeploys reader) {
        return new Radar(reader, findings, knownWhen, evidence, directory, scope, artefacts, LEDGER);
    }

    /** A remediation whose production environments are this class's two. */
    private Remediation remediation(KnownWhenService answers, RadarProgress cursor, int pageSize) {
        return new Remediation(deploys, findings, answers, evidence, directory, scope, cursor, LEDGER, pageSize);
    }

    /** A tenant with an upload key for each service; the first service is {@code shop-api}. */
    private final class Tenant {
        final TenantInfo info = directory.createTenant("Remediation " + UUID.randomUUID());
        final UUID id = info.id();
        private final List<ApiKeyPrincipal> principals = new ArrayList<>();

        Tenant() {
            this("shop-api");
        }

        Tenant(String... services) {
            for (String name : services) {
                UUID service = directory.createService(id, name).id();
                NewApiKey key = keys.create(id, service);
                principals.add(new ApiKeyPrincipal(key.id(), key.prefix(), id, service));
            }
        }

        /** Records a deploy of {@code shop-api} in {@code remediation} with one component per package URL. */
        DeployReceipt deploy(String... purls) {
            return upload(0, ENVIRONMENT, "deploy", purls);
        }

        DeployReceipt upload(int service, String environment, String event, String... purls) {
            byte[] sbom = sbom(purls);
            return upload(service, environment, event, SbomIntake.read(sbom), sbom);
        }

        DeployReceipt upload(int service, String environment, String event, ParsedSbom sbom, byte[] sbomBytes) {
            byte[] metadata = ("{\"uploadVersion\":1,\"environment\":\"" + environment + "\",\"event\":\"" + event
                    + "\"}").getBytes(StandardCharsets.UTF_8);
            return recorder.record(principals.get(service), UploadMetadata.parse(metadata), metadata, sbom,
                    sbomBytes, null);
        }

        /** What the job does for the tenant (Task 8): remediation first, then matching. */
        void runJob() {
            remediation.processTenant(id);
            radar.matchTenant(id);
        }

        Finding onlyOpen() {
            List<Finding> open = findings.open(id);
            assertThat(open).hasSize(1);
            return open.getFirst();
        }

        Finding finding(UUID finding) {
            return findings.find(id, finding).orElseThrow();
        }

        List<EvidenceEntry> entries(EvidenceType type) {
            return scope.call(id, () -> evidence.entries(info.evidenceChainId(), 1, 1000)).stream()
                    .filter(entry -> entry.type() == type)
                    .toList();
        }

        long headSeq() {
            return scope.call(id, () -> evidence.head(info.evidenceChainId())).orElseThrow().seq();
        }

        long cursor() {
            return progress.deploySeq(id);
        }
    }

    // --- the three cases of spec section 11 ---

    @Test
    void aFixedVersionClosesTheFindingAsFixedAtTheTimeOfTheDeploy() {
        String name = name();
        insert(141, osv(record(), name, BEFORE_2, cve()));
        Tenant tenant = new Tenant();
        tenant.deploy(purl(name, AFFECTED));
        tenant.runJob();
        Finding opened = tenant.onlyOpen();
        clock.set(DEPLOYED);
        DeployReceipt fix = tenant.deploy(purl(name, FIXED));
        clock.set(RUN);

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 1, 0, 0));

        List<EvidenceEntry> fixed = tenant.entries(EvidenceType.FIXED);
        assertThat(fixed).hasSize(1);
        EvidenceEntry entry = fixed.getFirst();
        assertThat(entry.subject()).isEqualTo(Map.of(
                "finding", opened.id().toString(),
                "deploy", fix.deployId().toString()));
        assertThat(entry.actor()).isEqualTo("system");
        assertThat(entry.artefacts()).isEmpty();
        assertThat(entry.recordedAt()).isEqualTo(RUN);
        assertThat(tenant.entries(EvidenceType.REMOVED)).isEmpty();
        // closed at the deploy's received_at, not at the time of the run
        assertThat(tenant.finding(opened.id()))
                .extracting(Finding::closedAs, Finding::closedDeploy, Finding::closedSeq, Finding::closedAt)
                .containsExactly("fixed", fix.deployId(), entry.seq(), DEPLOYED);
        assertThat(findings.open(tenant.id)).isEmpty();
        assertThat(tenant.cursor()).isEqualTo(fix.evidenceSeq());
    }

    @Test
    void aPackageNoLongerDeployedClosesTheFindingAsRemoved() {
        String name = name();
        String other = name();
        insert(142, osv(record(), name, BEFORE_2, cve()));
        Tenant tenant = new Tenant();
        tenant.deploy(purl(name, AFFECTED), purl(other, AFFECTED));
        tenant.runJob();
        Finding opened = tenant.onlyOpen();
        clock.set(DEPLOYED);
        DeployReceipt removal = tenant.deploy(purl(other, AFFECTED));
        clock.set(RUN);

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 0, 1, 0));

        List<EvidenceEntry> removed = tenant.entries(EvidenceType.REMOVED);
        assertThat(removed).hasSize(1);
        EvidenceEntry entry = removed.getFirst();
        assertThat(entry.subject()).isEqualTo(Map.of(
                "finding", opened.id().toString(),
                "deploy", removal.deployId().toString()));
        assertThat(entry.actor()).isEqualTo("system");
        assertThat(entry.artefacts()).isEmpty();
        assertThat(entry.recordedAt()).isEqualTo(RUN);
        assertThat(tenant.entries(EvidenceType.FIXED)).isEmpty();
        assertThat(tenant.finding(opened.id()))
                .extracting(Finding::closedAs, Finding::closedDeploy, Finding::closedSeq, Finding::closedAt)
                .containsExactly("removed", removal.deployId(), entry.seq(), DEPLOYED);
        assertThat(tenant.cursor()).isEqualTo(removal.evidenceSeq());
    }

    @Test
    void theSameAffectedVersionAgainRecordsNothingAndTheCursorStillMoves() {
        String name = name();
        insert(143, osv(record(), name, BEFORE_2, cve()));
        Tenant tenant = new Tenant();
        tenant.deploy(purl(name, AFFECTED));
        tenant.runJob();
        Finding opened = tenant.onlyOpen();
        DeployReceipt again = tenant.deploy(purl(name, AFFECTED));
        long head = tenant.headSeq();

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 0, 0, 0));

        assertThat(tenant.headSeq()).isEqualTo(head);
        assertThat(tenant.finding(opened.id())).isEqualTo(opened);
        assertThat(tenant.cursor()).isEqualTo(again.evidenceSeq());
    }

    // --- what counts as still affected ---

    @Test
    void aVersionChangeThatLeavesAnAffectedVersionDeployedRecordsNothing() {
        String name = name();
        insert(144, osv(record(), name, BEFORE_2, cve()));
        Tenant tenant = new Tenant();
        tenant.deploy(purl(name, AFFECTED));
        tenant.runJob();
        Finding opened = tenant.onlyOpen();
        long head = tenant.headSeq();
        tenant.deploy(purl(name, ALSO_AFFECTED));
        // one component of the package is fixed, the other is not
        DeployReceipt mixed = tenant.deploy(purl(name, FIXED), purl(name, AFFECTED));

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(2, 0, 0, 0));

        assertThat(tenant.headSeq()).as("only the two deploy entries").isEqualTo(head + 2);
        assertThat(tenant.finding(opened.id())).isEqualTo(opened);
        assertThat(tenant.cursor()).isEqualTo(mixed.evidenceSeq());

        DeployReceipt fix = tenant.deploy(purl(name, FIXED));
        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 1, 0, 0));
        assertThat(tenant.finding(opened.id()).closedDeploy()).isEqualTo(fix.deployId());
    }

    @Test
    void aNewVersionIsFixedUnlessAVulnerabilitySharingAnIdentifierAffectsIt() {
        String fixedName = name();
        String stillName = name();
        String fixedCve = cve();
        String stillCve = cve();
        insert(145, osv(record(), fixedName, BEFORE_2, fixedCve), osv(record(), stillName, BEFORE_2, stillCve));
        // On the 2.x line, the first package has a vulnerability of its own; the second has another record of the
        // same vulnerability, which shares its CVE with the finding.
        String otherRecord = record();
        insert(146, osv(otherRecord, fixedName, LINE_2, cve()), osv(record(), stillName, LINE_2, stillCve));
        Tenant tenant = new Tenant();
        tenant.deploy(purl(fixedName, AFFECTED), purl(stillName, AFFECTED));
        tenant.runJob();
        List<Finding> opened = findings.open(tenant.id);
        assertThat(opened).hasSize(2);
        DeployReceipt upgrade = tenant.deploy(purl(fixedName, FIXED), purl(stillName, FIXED));
        assertThat(knownWhen.knownWhen(Purl.tryParse(purl(fixedName, FIXED)).orElseThrow(), PurlQualifiers.NONE).vulnerabilities())
                .as("the new version is affected, by another vulnerability")
                .singleElement().satisfies(vulnerability -> assertThat(vulnerability.ids()).contains(otherRecord));

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 1, 0, 0));

        Finding fixedFinding = opened.stream().filter(f -> f.ids().contains(fixedCve)).findFirst().orElseThrow();
        assertThat(tenant.finding(fixedFinding.id()).closedAs()).isEqualTo("fixed");
        assertThat(findings.open(tenant.id)).singleElement()
                .satisfies(finding -> assertThat(finding.ids()).contains(stillCve));
        assertThat(tenant.entries(EvidenceType.FIXED)).singleElement()
                .satisfies(entry -> assertThat(entry.subject()).containsEntry("deploy", upgrade.deployId().toString())
                        .containsEntry("finding", fixedFinding.id().toString()));
    }

    // --- an RPM epoch written as a package URL qualifier (issue #10) ---

    /** Syft writes epoch 1 as a qualifier, and OSV writes the fix as 1:1.0-2: without the epoch, 1.0-2 is below it. */
    @Test
    void anRpmVersionWhoseEpochReachesTheFixClosesTheFindingAsFixed() {
        String name = name();
        insert(158, rpm(record(), name, "1:1.0-2", cve()));
        Tenant tenant = new Tenant();
        tenant.deploy(rpmPurl(name, "1.0-1"));
        tenant.runJob();
        Finding opened = tenant.onlyOpen();
        tenant.deploy(rpmPurl(name, "1.0-2"));

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 1, 0, 0));
        assertThat(tenant.finding(opened.id()).closedAs()).isEqualTo("fixed");
    }

    // --- a version that is no longer read as affected (issue #16) ---

    /**
     * A later deploy still runs the version the finding was opened on, and the ledger no longer reads it as affected:
     * the finding closes as {@code not_applicable}, not {@code fixed}, since what is known changed, not the deploy.
     * Here the record's only entry is for AlmaLinux 9. The first deploy's package URL names no release, so the entry
     * is read; the later one names AlmaLinux 8, so it is not. The version is the same.
     */
    @Test
    void theSameVersionNoLongerReadAsAffectedClosesTheFindingAsNotApplicable() {
        String name = name();
        insert(160, rpmIn(record(), name, "1:1.0-2", "AlmaLinux:9", cve()));
        Tenant tenant = new Tenant();
        tenant.deploy(rpmPurl(name, "1.0-1"));
        tenant.runJob();
        Finding opened = tenant.onlyOpen();
        clock.set(DEPLOYED);
        DeployReceipt later = tenant.deploy(almaLinux8(name, "1.0-1"));
        clock.set(RUN);

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 0, 0, 1));

        List<EvidenceEntry> notApplicable = tenant.entries(EvidenceType.NOT_APPLICABLE);
        assertThat(notApplicable).singleElement().satisfies(entry -> {
            assertThat(entry.subject()).isEqualTo(Map.of(
                    "finding", opened.id().toString(),
                    "deploy", later.deployId().toString()));
            assertThat(entry.actor()).isEqualTo("system");
            assertThat(entry.artefacts()).isEmpty();
            assertThat(entry.recordedAt()).isEqualTo(RUN);
        });
        assertThat(tenant.entries(EvidenceType.FIXED)).isEmpty();
        assertThat(tenant.finding(opened.id()))
                .extracting(Finding::closedAs, Finding::closedDeploy, Finding::closedSeq, Finding::closedAt)
                .containsExactly("not_applicable", later.deployId(), notApplicable.getFirst().seq(), DEPLOYED);
        radar.matchTenant(tenant.id);
        assertThat(findings.open(tenant.id)).isEmpty();
    }

    /**
     * A deploy that changes the version closes the finding as {@code fixed}, even when the rule that leaves the entry
     * out is what makes the new version unaffected.
     */
    @Test
    void aNewVersionNoLongerReadAsAffectedClosesTheFindingAsFixed() {
        String name = name();
        insert(161, rpmIn(record(), name, "1:1.0-9", "AlmaLinux:9", cve()));
        Tenant tenant = new Tenant();
        tenant.deploy(rpmPurl(name, "1.0-1"));
        tenant.runJob();
        Finding opened = tenant.onlyOpen();
        tenant.deploy(almaLinux8(name, "1.0-2"));

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 1, 0, 0));
        assertThat(tenant.finding(opened.id()).closedAs()).isEqualTo("fixed");
        assertThat(tenant.entries(EvidenceType.NOT_APPLICABLE)).isEmpty();
    }

    /**
     * The version compared is the one the package URLs name, without their epoch qualifier: a package URL stored
     * before issue #10 has none, whatever its SBOM said. So a finding opened on {@code openssl@1.0-1} stays the same
     * version when the next deploy stores {@code openssl@1.0-1?distro=almalinux-8&epoch=1}: never called fixed when
     * nothing but what is stored changed.
     */
    @Test
    void anOpeningStoredWithoutItsEpochIsStillTheSameVersion() {
        String name = name();
        insert(163, rpmIn(record(), name, "1:1.0-2", "AlmaLinux:9", cve()));
        Tenant tenant = new Tenant();
        tenant.deploy("pkg:rpm/almalinux/" + name + "@1.0-1?arch=x86_64");
        tenant.runJob();
        Finding opened = tenant.onlyOpen();
        tenant.deploy(almaLinux8(name, "1.0-1"));

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 0, 0, 1));
        assertThat(tenant.finding(opened.id()).closedAs()).isEqualTo("not_applicable");
    }

    /**
     * When the deploy runs the opening version beside others of the same package, and none of them is affected, the
     * opening version is still there: {@code not_applicable}.
     */
    @Test
    void theOpeningVersionBesideAnotherStillClosesTheFindingAsNotApplicable() {
        String name = name();
        insert(162, rpmIn(record(), name, "1:1.0-2", "AlmaLinux:9", cve()));
        Tenant tenant = new Tenant();
        tenant.deploy(rpmPurl(name, "1.0-1"));
        tenant.runJob();
        Finding opened = tenant.onlyOpen();
        tenant.deploy(almaLinux8(name, "1.0-3"), almaLinux8(name, "1.0-1"));

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 0, 0, 1));
        assertThat(tenant.finding(opened.id()).closedAs()).isEqualTo("not_applicable");
    }

    /** {@link Purl}'s equality leaves the qualifiers out, so the answers are kept by the package URL as stored. */
    @Test
    void twoComponentsThatDifferOnlyByEpochAreAskedAboutApart() {
        String name = name();
        insert(159, rpm(record(), name, "1:1.0-2", cve()));
        Tenant tenant = new Tenant();
        tenant.deploy(rpmPurl(name, "1.0-1"));
        tenant.runJob();
        Finding opened = tenant.onlyOpen();
        // 1:1.0-2 is fixed, and 1.0-2 in epoch 0 is still affected
        tenant.deploy(rpmPurl(name, "1.0-2"), "pkg:rpm/almalinux/" + name + "@1.0-2");

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 0, 0, 0));
        assertThat(findings.open(tenant.id)).extracting(Finding::id).containsExactly(opened.id());
    }

    @Test
    void aComponentOfThePackageWithoutAVersionKeepsTheFindingOpen() {
        String name = name();
        insert(147, osv(record(), name, BEFORE_2, cve()));
        Tenant tenant = new Tenant();
        tenant.deploy(purl(name, AFFECTED));
        tenant.runJob();
        Finding opened = tenant.onlyOpen();
        // Built by hand: the upload stores only package URLs the core wrote, so this comes from an older row or a
        // bug. The package is there, but no version can be asked about: neither removed nor known to be fixed.
        byte[] sbomBytes = ("sbom " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8);
        ParsedSbom sbom = new ParsedSbom(Sha256.hex(sbomBytes), "cyclonedx", "1.6", 2, 2, List.of(
                new ParsedSbom.ComponentRow(0, purl(name, FIXED), "a", FIXED),
                new ParsedSbom.ComponentRow(1, "pkg:npm/" + name, "b", null)));
        DeployReceipt deploy = tenant.upload(0, ENVIRONMENT, "deploy", sbom, sbomBytes);

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 0, 0, 0));

        assertThat(tenant.finding(opened.id())).isEqualTo(opened);
        assertThat(tenant.cursor()).isEqualTo(deploy.evidenceSeq());
    }

    // --- which deploys judge which findings ---

    @Test
    void aDeployOfAnotherEnvironmentOrServiceLeavesTheFindingAlone() {
        String name = name();
        String other = name();
        insert(148, osv(record(), name, BEFORE_2, cve()));
        Tenant tenant = new Tenant("shop-api", "billing");
        tenant.deploy(purl(name, AFFECTED));
        tenant.runJob();
        Finding opened = tenant.onlyOpen();
        long head = tenant.headSeq();
        tenant.upload(0, ENVIRONMENT_EU, "deploy", purl(other, AFFECTED));
        DeployReceipt billing = tenant.upload(1, ENVIRONMENT, "deploy", purl(other, AFFECTED));
        // not a production environment: never read
        tenant.upload(0, STAGING, "deploy", purl(other, AFFECTED));

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(2, 0, 0, 0));

        assertThat(tenant.headSeq()).as("only the three deploy entries").isEqualTo(head + 3);
        assertThat(tenant.finding(opened.id())).isEqualTo(opened);
        assertThat(tenant.cursor()).isEqualTo(billing.evidenceSeq());
    }

    @Test
    void aReleaseEventIsIgnored() {
        String name = name();
        insert(149, osv(record(), name, BEFORE_2, cve()));
        Tenant tenant = new Tenant();
        DeployReceipt deploy = tenant.deploy(purl(name, AFFECTED));
        tenant.runJob();
        Finding opened = tenant.onlyOpen();
        tenant.upload(0, ENVIRONMENT, "release", purl(name(), AFFECTED));

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(0, 0, 0, 0));

        assertThat(tenant.finding(opened.id())).isEqualTo(opened);
        assertThat(tenant.cursor()).isEqualTo(deploy.evidenceSeq());
    }

    @Test
    void aFindingIsNotJudgedByTheDeployItWasOpenedFromOrByAnEarlierOne() {
        String name = name();
        insert(150, osv(record(), name, BEFORE_2, cve()));
        Tenant tenant = new Tenant();
        DeployReceipt earlier = tenant.deploy(purl(name(), AFFECTED));
        DeployReceipt opening = tenant.deploy(purl(name, AFFECTED));
        radar.matchTenant(tenant.id);
        Finding opened = tenant.onlyOpen();
        assertThat(opened.openedDeploy()).isEqualTo(opening.deployId());
        // Judged against a ledger that knows nothing, the earlier deploy would give removed and the opening one
        // fixed: neither may judge the finding.
        KnownWhenService knowsNothing = new KnownWhenService(ledger) {
            @Override
            public KnownWhen knownWhen(Purl purl, PurlQualifiers qualifiers) {
                return new KnownWhen(purl.canonical(), List.of());
            }
        };

        assertThat(remediation(knowsNothing, progress, Remediation.PAGE_SIZE).processTenant(tenant.id))
                .isEqualTo(new RemediationResult(2, 0, 0, 0));

        assertThat(tenant.finding(opened.id())).isEqualTo(opened);
        assertThat(tenant.cursor()).isEqualTo(opening.evidenceSeq());
        assertThat(earlier.evidenceSeq()).isLessThan(opening.evidenceSeq());
    }

    @Test
    void aFindingIsJudgedByItsOpeningDeployEvenWhenItsEntryCameAfterALaterDeploy() {
        String name = name();
        insert(151, osv(record(), name, BEFORE_2, cve()));
        Tenant tenant = new Tenant();
        DeployReceipt first = tenant.deploy(purl(name, AFFECTED));
        List<ProductionDeploy> seenBeforeTheFix = deploys.latest(tenant.id, LEDGER.productionEnvironments());
        // The fix arrives while the radar is between reading the latest deploys and matching them.
        DeployReceipt fix = tenant.deploy(purl(name, FIXED));
        radar(new ProductionDeploys(jdbc, scope) {
            @Override
            public List<ProductionDeploy> latest(UUID tenantId, List<String> environments) {
                return seenBeforeTheFix;
            }
        }).matchTenant(tenant.id);
        Finding opened = tenant.onlyOpen();
        assertThat(opened.openedDeploy()).isEqualTo(first.deployId());
        assertThat(opened.openedSeq()).isGreaterThan(fix.evidenceSeq());

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(2, 1, 0, 0));

        assertThat(tenant.finding(opened.id()))
                .extracting(Finding::closedAs, Finding::closedDeploy, Finding::closedAt)
                .containsExactly("fixed", fix.deployId(), fix.receivedAt());
    }

    @Test
    void severalDeploysAreProcessedInEvidenceOrderAndAClosedFindingStaysClosed() {
        String name = name();
        insert(152, osv(record(), name, BEFORE_2, cve()));
        Tenant tenant = new Tenant();
        tenant.deploy(purl(name, AFFECTED));
        tenant.runJob();
        Finding opened = tenant.onlyOpen();
        clock.set(DEPLOYED.plus(Duration.ofHours(1)));
        DeployReceipt fix = tenant.deploy(purl(name, FIXED));
        // the host clock stepped back: evidence order, not received_at, is the order of the deploys
        clock.set(DEPLOYED);
        DeployReceipt back = tenant.deploy(purl(name, AFFECTED));
        clock.set(RUN);

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(2, 1, 0, 0));

        assertThat(tenant.finding(opened.id()))
                .extracting(Finding::closedAs, Finding::closedDeploy, Finding::closedAt)
                .containsExactly("fixed", fix.deployId(), DEPLOYED.plus(Duration.ofHours(1)));
        assertThat(tenant.entries(EvidenceType.FIXED)).hasSize(1);
        // the affected version came back: nothing reopens here; the radar's next run opens a new finding
        assertThat(findings.open(tenant.id)).isEmpty();
        assertThat(tenant.cursor()).isEqualTo(back.evidenceSeq());
    }

    @Test
    void aSecondRunDoesNothingAndTheCursorNeverMovesBack() {
        String name = name();
        insert(153, osv(record(), name, BEFORE_2, cve()));
        Tenant tenant = new Tenant();
        DeployReceipt first = tenant.deploy(purl(name, AFFECTED));
        tenant.runJob();
        Finding opened = tenant.onlyOpen();
        DeployReceipt fix = tenant.deploy(purl(name, FIXED));
        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 1, 0, 0));
        Finding closed = tenant.finding(opened.id());
        long head = tenant.headSeq();

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(0, 0, 0, 0));
        assertThat(tenant.headSeq()).isEqualTo(head);
        assertThat(tenant.cursor()).isEqualTo(fix.evidenceSeq());

        // a stale move to an earlier deploy is ignored, so no deploy is processed twice
        progress.advance(tenant.id, first.evidenceSeq());
        assertThat(tenant.cursor()).isEqualTo(fix.evidenceSeq());
        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(0, 0, 0, 0));
        assertThat(tenant.headSeq()).isEqualTo(head);
        assertThat(tenant.finding(opened.id())).isEqualTo(closed);
    }

    @Test
    void deploysAreReadInPagesUntilAPageIsShort() {
        String name = name();
        insert(154, osv(record(), name, BEFORE_2, cve()));
        Tenant tenant = new Tenant();
        tenant.deploy(purl(name, AFFECTED));
        radar.matchTenant(tenant.id);
        Finding opened = tenant.onlyOpen();
        tenant.deploy(purl(name, AFFECTED));
        tenant.deploy(purl(name, ALSO_AFFECTED));
        DeployReceipt fix = tenant.deploy(purl(name, FIXED));
        tenant.deploy(purl(name, FIXED));
        DeployReceipt sixth = tenant.deploy(purl(name, FIXED));
        Remediation paged = remediation(knownWhen, progress, 2);

        // three full pages of two, then an empty one
        assertThat(paged.processTenant(tenant.id)).isEqualTo(new RemediationResult(6, 1, 0, 0));

        assertThat(tenant.finding(opened.id()).closedDeploy()).isEqualTo(fix.deployId());
        assertThat(tenant.cursor()).isEqualTo(sixth.evidenceSeq());

        // a short page ends the run
        DeployReceipt seventh = tenant.deploy(purl(name, FIXED));
        assertThat(paged.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 0, 0, 0));
        assertThat(tenant.cursor()).isEqualTo(seventh.evidenceSeq());
    }

    // --- tenants, failures and evidence ---

    @Test
    void twoTenantsAreProcessedApart() {
        String name = name();
        insert(155, osv(record(), name, BEFORE_2, cve()));
        Tenant mine = new Tenant();
        Tenant theirs = new Tenant();
        mine.deploy(purl(name, AFFECTED));
        theirs.deploy(purl(name, AFFECTED));
        radar.matchTenant(mine.id);
        radar.matchTenant(theirs.id);
        Finding myFinding = mine.onlyOpen();
        Finding theirFinding = theirs.onlyOpen();
        mine.deploy(purl(name, FIXED));
        theirs.deploy(purl(name, FIXED));

        assertThat(remediation.processTenant(mine.id)).isEqualTo(new RemediationResult(2, 1, 0, 0));

        assertThat(mine.finding(myFinding.id()).closedAs()).isEqualTo("fixed");
        assertThat(theirs.finding(theirFinding.id())).isEqualTo(theirFinding);
        assertThat(theirs.entries(EvidenceType.FIXED)).isEmpty();
        assertThat(theirs.cursor()).isZero();

        assertThat(remediation.processTenant(theirs.id)).isEqualTo(new RemediationResult(2, 1, 0, 0));
        assertThat(theirs.finding(theirFinding.id()).closedAs()).isEqualTo("fixed");
        assertThat(mine.entries(EvidenceType.FIXED)).hasSize(1);
    }

    @Test
    void aFailedDeployRollsBackItsEntriesAndItsCursorMoveAndTheNextRunDoesItAgain() {
        String fixedName = name();
        String removedName = name();
        insert(156, osv(record(), fixedName, BEFORE_2, cve()), osv(record(), removedName, BEFORE_2, cve()));
        Tenant tenant = new Tenant();
        tenant.deploy(purl(fixedName, AFFECTED), purl(removedName, AFFECTED));
        tenant.runJob();
        List<Finding> opened = findings.open(tenant.id);
        assertThat(opened).hasSize(2);
        Finding toFix = opened.stream().filter(f -> f.packageKey().equals("npm:" + fixedName)).findFirst()
                .orElseThrow();
        Finding toRemove = opened.stream().filter(f -> f.packageKey().equals("npm:" + removedName)).findFirst()
                .orElseThrow();
        DeployReceipt fix = tenant.deploy(purl(fixedName, FIXED), purl(removedName, AFFECTED));
        DeployReceipt removal = tenant.deploy(purl(fixedName, FIXED));
        // The cursor move of the second deploy is written, and then fails: the whole deploy must roll back.
        RadarProgress failing = new RadarProgress(jdbc, scope, clock) {
            @Override
            public void advance(UUID tenantId, long seq) {
                super.advance(tenantId, seq);
                if (seq == removal.evidenceSeq()) {
                    throw new IllegalStateException("the cursor move fails");
                }
            }
        };

        assertThatThrownBy(() -> remediation(knownWhen, failing, Remediation.PAGE_SIZE).processTenant(tenant.id))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("the cursor move fails");

        assertThat(tenant.finding(toFix.id()).closedAs()).as("the deploy before it stays recorded").isEqualTo("fixed");
        assertThat(tenant.entries(EvidenceType.FIXED)).hasSize(1);
        assertThat(tenant.finding(toRemove.id())).isEqualTo(toRemove);
        assertThat(tenant.entries(EvidenceType.REMOVED)).isEmpty();
        assertThat(tenant.cursor()).isEqualTo(fix.evidenceSeq());
        assertThat(tenant.headSeq()).isEqualTo(tenant.entries(EvidenceType.FIXED).getFirst().seq());

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 0, 1, 0));
        assertThat(tenant.finding(toRemove.id()))
                .extracting(Finding::closedAs, Finding::closedDeploy, Finding::closedAt)
                .containsExactly("removed", removal.deployId(), removal.receivedAt());
        assertThat(tenant.entries(EvidenceType.REMOVED)).hasSize(1);
        assertThat(tenant.cursor()).isEqualTo(removal.evidenceSeq());
    }

    @Test
    void evidenceNamesNoPackageUrlOrVersion() {
        String fixedName = name();
        String removedName = name();
        insert(157, osv(record(), fixedName, BEFORE_2, cve()), osv(record(), removedName, BEFORE_2, cve()));
        Tenant tenant = new Tenant();
        tenant.deploy(purl(fixedName, AFFECTED), purl(removedName, ALSO_AFFECTED));
        tenant.runJob();
        tenant.deploy(purl(fixedName, FIXED));

        assertThat(remediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 1, 1, 0));

        List<EvidenceEntry> written = new ArrayList<>(tenant.entries(EvidenceType.FIXED));
        written.addAll(tenant.entries(EvidenceType.REMOVED));
        assertThat(written).hasSize(2).allSatisfy(entry -> assertThat(entry.canonical())
                .doesNotContain(fixedName, removedName, "pkg:", "npm:", AFFECTED, ALSO_AFFECTED, FIXED));
    }

    // --- wiring ---

    @Test
    void theBeanReadsTheLedgersProductionEnvironments() {
        Tenant tenant = new Tenant();
        byte[] sbomBytes = ("sbom " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8);
        ParsedSbom empty = new ParsedSbom(Sha256.hex(sbomBytes), "cyclonedx", "1.6", 0, 0, List.of());
        DeployReceipt production = tenant.upload(0, "production", "deploy", empty, sbomBytes);
        tenant.upload(0, ENVIRONMENT, "deploy", empty, sbomBytes);

        assertThat(springRemediation.processTenant(tenant.id)).isEqualTo(new RemediationResult(1, 0, 0, 0));

        assertThat(tenant.cursor()).isEqualTo(production.evidenceSeq());
    }

    @Test
    void anUnknownTenantIsRefused() {
        assertThatThrownBy(() -> remediation.processTenant(UUID.randomUUID()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unknown tenant");
    }

    // --- fixtures ---

    private static String name() {
        return "remediation-test-" + UUID.randomUUID();
    }

    private static String purl(String name, String version) {
        return "pkg:npm/" + name + "@" + version;
    }

    private static String record() {
        return "RMD-" + UUID.randomUUID();
    }

    private static String cve() {
        return "CVE-2096-" + ThreadLocalRandom.current().nextLong(100_000_000_000_000L, 1_000_000_000_000_000L);
    }

    /** An OSV {@code affected} entry: every version from {@code introduced} up to, not including, {@code fixed}. */
    private static Map<String, Object> range(String introduced, String fixed) {
        return Map.of("ranges", List.of(Map.of("type", "SEMVER",
                "events", List.of(Map.of("introduced", introduced), Map.of("fixed", fixed)))), "versions", List.of());
    }

    /** An OSV record about {@code npm:<name>}, observed at T1. */
    private static Observation osv(String record, String name, Map<String, Object> affected, String... aliases) {
        return new Observation("osv", OBSERVED, record, List.of(aliases), "npm:" + name, affected, false, T1, SHA_A,
                null);
    }

    /** An AlmaLinux package URL in epoch 1, written as syft writes it. */
    private static String rpmPurl(String name, String version) {
        return "pkg:rpm/almalinux/" + name + "@" + version + "?arch=x86_64&epoch=1";
    }

    /** An AlmaLinux 8 package URL in epoch 1, written as syft writes it, with its {@code distro}. */
    private static String almaLinux8(String name, String version) {
        return "pkg:rpm/almalinux/" + name + "@" + version + "?arch=x86_64&distro=almalinux-8&epoch=1";
    }

    /** An OSV record about {@code rpm:<name>} fixed in {@code fixed}, observed at T1, as OSV writes an RPM range. */
    private static Observation rpm(String record, String name, String fixed, String... aliases) {
        return rpmIn(record, name, fixed, null, aliases);
    }

    /** As {@link #rpm(String, String, String, String...)}, from an entry for {@code ecosystem}, or null for none. */
    private static Observation rpmIn(String record, String name, String fixed, String ecosystem, String... aliases) {
        return new Observation("osv", OBSERVED, record, List.of(aliases), "rpm:" + name, Map.of("ranges",
                List.of(Map.of("type", "ECOSYSTEM", "events",
                        List.of(Map.of("introduced", "0"), Map.of("fixed", fixed)))), "versions", List.of()),
                false, T1, SHA_A, null, List.of(), ecosystem);
    }

    /** Records one document input and inserts the observations for it, as the builder does. */
    private void insert(long systemSeq, Observation... observations) {
        long input = ledger.recordInput("remediation-test:" + UUID.randomUUID(), "document", "remediation-test",
                systemSeq, null, observations.length);
        assertThat(ledger.insert(input, systemSeq, List.of(observations))).isEqualTo(observations.length);
    }

    /** A CycloneDX 1.6 SBOM with one library per package URL, each with the version its package URL names. */
    private static byte[] sbom(String... purls) {
        StringBuilder components = new StringBuilder();
        for (int i = 0; i < purls.length; i++) {
            components.append(i == 0 ? "" : ",")
                    .append("{\"type\":\"library\",\"name\":\"component-").append(i)
                    .append("\",\"version\":\"").append(purls[i].substring(purls[i].lastIndexOf('@') + 1))
                    .append("\",\"purl\":\"").append(purls[i]).append("\"}");
        }
        return ("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"serialNumber\":\"urn:uuid:" + UUID.randomUUID()
                + "\",\"version\":1,\"components\":[" + components + "]}").getBytes(StandardCharsets.UTF_8);
    }
}
