package com.witnyx.cloud.radar;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.artefact.ArtefactCorruptedException;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.ParsedSbom;
import com.witnyx.cloud.ingest.ReportCheck;
import com.witnyx.cloud.ingest.SbomIntake;
import com.witnyx.cloud.ingest.UploadMetadata;
import com.witnyx.cloud.ledger.KnownWhen.Sighting;
import com.witnyx.cloud.ledger.KnownWhen.Vulnerability;
import com.witnyx.cloud.ledger.KnownWhenService;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.ledger.LedgerStore;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static com.witnyx.cloud.ledger.Observation.OBSERVED;
import static com.witnyx.cloud.ledger.Observation.RECONSTRUCTED;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

/**
 * Matching (plan C3, rulings 1, 5, 6 and 7) against ledger rows and deploys of the test's own. The database is
 * shared and keeps its rows, so each test uses packages {@code npm:radar-test-<uuid>}, record IDs {@code RDR-<uuid>}
 * and CVE IDs {@code CVE-2097-} with 15 random digits, which no other class uses, and ledger inputs of kind
 * {@code document} only. Deploys go through {@link DeployRecorder} into the environment {@code radar-match}, which no
 * ledger setting names, so they never reach the ledger's production list: the radar under test is built here with
 * that environment as its only production one. One test checks the Spring bean against {@code production} with an
 * SBOM without components.
 */
class RadarTest extends DatabaseTest {

    private static final String ENVIRONMENT = "radar-match";
    private static final String VERSION = "1.42.17";
    private static final Instant T1 = Instant.parse("2026-11-01T00:00:00Z");
    private static final Instant T2 = Instant.parse("2026-11-02T00:00:00Z");
    private static final Instant T3 = Instant.parse("2026-11-03T00:00:00Z");
    private static final Instant RUN = Instant.parse("2026-11-16T09:55:00Z");
    private static final String SHA_A = "a".repeat(64);
    private static final String SHA_B = "b".repeat(64);
    private static final String KEV_HISTORY_REF = "cisa-kev:dateAdded@2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f";
    private static final String APPROVER = "Dana Example <dana@example.com>";
    /** Every version before 2.0.0. */
    private static final Map<String, Object> BEFORE_2 = Map.of("ranges", List.of(Map.of("type", "SEMVER",
            "events", List.of(Map.of("introduced", "0"), Map.of("fixed", "2.0.0")))), "versions", List.of());

    @Autowired
    Radar springRadar;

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
    ArtefactStore artefacts;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    ApiKeys keys;

    @Autowired
    LedgerStore ledger;

    @Autowired
    MutableClock clock;

    private Radar radar;

    @BeforeEach
    void setUp() {
        clock.set(TEST_START);
        radar = radar(artefacts);
    }

    /** A radar whose only production environment is {@code radar-match}. */
    private Radar radar(ArtefactStore store) {
        return new Radar(deploys, findings, knownWhen, evidence, directory, scope, store,
                new LedgerProperties(false, "-", "-", Duration.ofHours(1), List.of(ENVIRONMENT)));
    }

    /** A tenant with one service and an upload key for it. */
    private final class Tenant {
        final TenantInfo info = directory.createTenant("Radar match " + UUID.randomUUID());
        final UUID id = info.id();
        final UUID service = directory.createService(id, "shop-api").id();
        private final ApiKeyPrincipal key;

        Tenant() {
            NewApiKey created = keys.create(id, service);
            key = new ApiKeyPrincipal(created.id(), created.prefix(), id, service);
        }

        /** Records a deploy of the SBOM, read as an upload reads it, with an optional report. */
        DeployReceipt deploy(byte[] sbom, byte[] report) {
            return deploy(ENVIRONMENT, SbomIntake.read(sbom), sbom, report);
        }

        DeployReceipt deploy(String environment, ParsedSbom sbom, byte[] sbomBytes, byte[] report) {
            byte[] metadata = ("{\"uploadVersion\":1,\"environment\":\"" + environment + "\",\"event\":\"deploy\"}")
                    .getBytes(StandardCharsets.UTF_8);
            return recorder.record(key, UploadMetadata.parse(metadata), metadata, sbom, sbomBytes, report);
        }

        List<EvidenceEntry> entries(EvidenceType type) {
            return scope.call(id, () -> evidence.entries(info.evidenceChainId(), 1, 1000)).stream()
                    .filter(entry -> entry.type() == type)
                    .toList();
        }

        long headSeq() {
            return scope.call(id, () -> evidence.head(info.evidenceChainId())).orElseThrow().seq();
        }

        Finding onlyFinding() {
            List<Finding> open = findings.open(id);
            assertThat(open).hasSize(1);
            return open.getFirst();
        }
    }

    // --- opening and joining ---

    @Test
    void aFindingOpensOnceAndTheNextRunAddsNothing() {
        String name = name();
        String record = record();
        String cve = cve();
        insert(71, osv(record, name, cve));
        Tenant tenant = new Tenant();
        DeployReceipt deploy = tenant.deploy(sbom(purl(name, VERSION)), null);
        clock.set(RUN);

        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 1, 0, 0));

        Finding finding = tenant.onlyFinding();
        EvidenceEntry opened = tenant.entries(EvidenceType.FINDING_OPENED).getFirst();
        assertThat(finding).isEqualTo(new Finding(finding.id(), tenant.id, tenant.service, ENVIRONMENT,
                "npm:" + name, List.of(cve, record), deploy.deployId(), 0, opened.seq(), RUN,
                null, null, null, null, null, null, null, null, null, null, null));
        assertThat(opened.actor()).isEqualTo("system");
        assertThat(opened.artefacts()).isEmpty();
        assertThat(opened.recordedAt()).isEqualTo(RUN);
        assertThat(opened.subject()).isEqualTo(Map.of(
                "finding", finding.id().toString(),
                "service", tenant.service.toString(),
                "environment", ENVIRONMENT,
                "deploy", deploy.deployId().toString(),
                "component", 0L,
                "vulnerability", List.of(cve, record),
                "idsCut", false,
                "exploited", false,
                "basis", List.of(Map.of("source", "osv", "record", record, "systemSeq", 71L))));
        long head = tenant.headSeq();

        clock.set(RUN.plus(Duration.ofHours(1)));
        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 0, 0, 0));

        assertThat(tenant.headSeq()).isEqualTo(head);
        assertThat(findings.open(tenant.id)).containsExactly(finding);
    }

    @Test
    void twoComponentsOfOnePackageWithOneVulnerabilityGiveOneFinding() {
        String name = name();
        String otherName = name();
        String cve = cve();
        insert(72, osv(record(), name, cve), osv(record(), otherName, cve));
        Tenant tenant = new Tenant();
        tenant.deploy(sbom(purl(name, "1.0.0"), purl(name, "1.5.0"), purl(otherName, VERSION)), null);

        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 3, 0, 2, 0, 0));

        // the same vulnerability on another package is a finding of its own
        assertThat(findings.open(tenant.id))
                .extracting(Finding::packageKey, Finding::openedComponent)
                .containsExactly(tuple("npm:" + name, 0), tuple("npm:" + otherName, 2));
    }

    @Test
    void aVulnerabilityWhoseIdsOverlapAnOpenFindingJoinsIt() {
        String name = name();
        String record = record();
        String cve = cve();
        insert(73, osv(record, name, cve));
        Tenant tenant = new Tenant();
        tenant.deploy(sbom(purl(name, VERSION)), null);
        radar.matchTenant(tenant.id);
        Finding first = tenant.onlyFinding();
        // A GitHub advisory with the same CVE: the vulnerability's identifiers grow and still share two with the
        // finding. An unrelated record about the same package is another vulnerability.
        String advisory = "GHSA-" + UUID.randomUUID();
        String unrelated = record();
        insert(74, new Observation("ghsa", RECONSTRUCTED, advisory, List.of(cve), "npm:" + name, BEFORE_2, false, T2,
                SHA_B, null), osv(unrelated, name));

        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 1, 0, 0));

        List<Finding> open = findings.open(tenant.id);
        assertThat(open).hasSize(2);
        assertThat(open.getFirst()).isEqualTo(first);
        assertThat(first.ids()).containsExactly(cve, record);
        assertThat(open.get(1).ids()).containsExactly(unrelated);
    }

    @Test
    void aClosedFindingIsNotReused() {
        String name = name();
        String cve = cve();
        insert(75, osv(record(), name, cve));
        Tenant tenant = new Tenant();
        DeployReceipt deploy = tenant.deploy(sbom(purl(name, VERSION)), null);
        radar.matchTenant(tenant.id);
        Finding closed = tenant.onlyFinding();
        findings.close(tenant.id, closed.id(), "fixed", deploy.deployId(), deploy.evidenceSeq(), deploy.receivedAt());

        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 1, 0, 0));

        Finding reopened = tenant.onlyFinding();
        assertThat(reopened.id()).isNotEqualTo(closed.id());
        assertThat(reopened.ids()).isEqualTo(closed.ids());
        assertThat(tenant.entries(EvidenceType.FINDING_OPENED)).hasSize(2);
    }

    @Test
    void aComponentWithoutObservationsOrWithoutAPackageUrlOpensNothing() {
        Tenant tenant = new Tenant();
        tenant.deploy(sbom(purl(name(), VERSION), null), null);

        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 0, 0, 0));

        assertThat(findings.open(tenant.id)).isEmpty();
        assertThat(tenant.entries(EvidenceType.FINDING_OPENED)).isEmpty();
    }

    @Test
    void aComponentThatCannotBeAskedAboutIsSkippedAndCounted() {
        String name = name();
        insert(76, osv(record(), name, cve()));
        Tenant tenant = new Tenant();
        // Built by hand: the upload stores only package URLs the core wrote, so these come from an older row or a bug.
        byte[] sbomBytes = ("sbom " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8);
        ParsedSbom sbom = new ParsedSbom(Sha256.hex(sbomBytes), "cyclonedx", "1.6", 5, 4, List.of(
                new ParsedSbom.ComponentRow(0, "not-a-package-url", "a", VERSION),
                new ParsedSbom.ComponentRow(1, "pkg:npm/" + name, "b", null),
                new ParsedSbom.ComponentRow(2, "pkg:npm/radar-test-%00@" + VERSION, "c", VERSION),
                new ParsedSbom.ComponentRow(3, null, "d", VERSION),
                new ParsedSbom.ComponentRow(4, purl(name, VERSION), "e", VERSION)));
        tenant.deploy(ENVIRONMENT, sbom, sbomBytes, null);

        // no package URL, no version, a name with NUL (no package key), and no package URL at all (not read)
        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 3, 1, 0, 0));

        assertThat(tenant.onlyFinding().openedComponent()).isEqualTo(4);
    }

    /** Syft writes an RPM's epoch as a qualifier, and OSV writes it in its versions (issue #10). */
    @Test
    void anEpochQualifierDecidesWhetherARangeIncludesTheVersion() {
        String patched = name();
        String affected = name();
        insert(95, rpm(record(), patched, "0", "1:1.0-2", cve()), rpm(record(), affected, "1:1.0-1", "1:1.0-3", cve()));
        Tenant tenant = new Tenant();
        tenant.deploy(sbom(rpmPurl(patched, "1.0-2"), rpmPurl(affected, "1.0-2")), null);

        // 1:1.0-2 is the first package's fix and inside the second package's range
        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 2, 0, 1, 0, 0));
        assertThat(tenant.onlyFinding().packageKey()).isEqualTo("rpm:" + affected);
    }

    // --- the subject of finding_opened ---

    @Test
    void theBasisNamesTheRangedSightingsAndAFindingCanOpenExploited() {
        String name = name();
        String record = record();
        String advisory = "GHSA-" + UUID.randomUUID();
        String cve = cve();
        insert(81, osv(record, name, cve));
        insert(82, new Observation("ghsa", RECONSTRUCTED, advisory, List.of(cve), "npm:" + name, BEFORE_2, false, T1,
                SHA_B, null));
        insert(83, new Observation("cisa-kev", RECONSTRUCTED, cve, List.of(), null, null, true, T1, SHA_B,
                KEV_HISTORY_REF));
        insert(84, new Observation("nvd", RECONSTRUCTED, cve, List.of(), null, null, false, T1, SHA_B, null));
        Tenant tenant = new Tenant();
        tenant.deploy(sbom(purl(name, VERSION)), null);

        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 1, 0, 0));

        Finding finding = tenant.onlyFinding();
        assertThat(finding.exploitedAsOf()).isEqualTo(T1);
        assertThat(finding.exploitedSource()).isEqualTo("cisa-kev");
        Map<String, Object> subject = tenant.entries(EvidenceType.FINDING_OPENED).getFirst().subject();
        assertThat(subject).containsEntry("exploited", true)
                .containsEntry("vulnerability", List.of(cve, advisory, record))
                .containsEntry("basis", List.of(
                        Map.of("source", "osv", "record", record, "systemSeq", 81L),
                        Map.of("source", "ghsa", "record", advisory, "systemSeq", 82L)));
    }

    @Test
    void theBasisHoldsTheRangedSightingsOnlyAndAtMostTen() {
        List<Sighting> listed = new ArrayList<>();
        listed.add(sighting("cisa-kev", "CVE-2097-000000000000003", 1));
        for (int i = 0; i < 12; i++) {
            listed.add(sighting(i % 2 == 0 ? "osv" : "ghsa", "RDR-" + i, 10 + i));
        }
        listed.add(sighting("nvd", "CVE-2097-000000000000003", 2));

        List<Map<String, Object>> basis = Radar.basis(new Vulnerability(List.of("CVE-2097-000000000000003"), listed,
                null));

        assertThat(basis).hasSize(Radar.MAX_BASIS);
        assertThat(basis.getFirst()).isEqualTo(Map.of("source", "osv", "record", "RDR-0", "systemSeq", 10L));
        assertThat(basis.getLast()).isEqualTo(Map.of("source", "ghsa", "record", "RDR-9", "systemSeq", 19L));
    }

    @Test
    void aFindingKeepsAtMostFiftyIdsAndItsEntrySaysTheyWereCut() {
        String name = name();
        String record = record();
        String prefix = "RDA-" + UUID.randomUUID() + "-";
        List<String> aliases = IntStream.range(0, 60).mapToObj(i -> prefix + "%02d".formatted(i)).toList();
        insert(85, new Observation("osv", OBSERVED, record, aliases, "npm:" + name, BEFORE_2, false, T1, SHA_A,
                null));
        Tenant tenant = new Tenant();
        tenant.deploy(sbom(purl(name, VERSION)), null);

        radar.matchTenant(tenant.id);

        // 61 identifiers, sorted: the 60 aliases come before the record ID
        assertThat(tenant.onlyFinding().ids()).isEqualTo(aliases.subList(0, 50));
        Map<String, Object> subject = tenant.entries(EvidenceType.FINDING_OPENED).getFirst().subject();
        assertThat(subject).containsEntry("idsCut", true).containsEntry("vulnerability", aliases.subList(0, 50));
        assertThat(radar.matchTenant(tenant.id).opened()).isZero();
    }

    // --- exploited ---

    @Test
    void anOpenFindingIsMarkedExploitedTheFirstTimeOnly() {
        String name = name();
        String cve = cve();
        insert(86, osv(record(), name, cve));
        Tenant tenant = new Tenant();
        tenant.deploy(sbom(purl(name, VERSION)), null);
        radar.matchTenant(tenant.id);
        assertThat(tenant.onlyFinding().exploitedAsOf()).isNull();
        long head = tenant.headSeq();
        insert(87, new Observation("enisa-kev", OBSERVED, cve, List.of(), null, null, true, T3, SHA_B, null));

        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 0, 0, 1));

        Finding finding = tenant.onlyFinding();
        assertThat(finding.exploitedAsOf()).isEqualTo(T3);
        assertThat(finding.exploitedSource()).isEqualTo("enisa-kev");
        assertThat(tenant.headSeq()).as("marking writes no entry").isEqualTo(head);

        // an earlier exploited date found later does not rewrite the first marking
        insert(88, new Observation("cisa-kev", RECONSTRUCTED, cve, List.of(), null, null, true, T1, SHA_B,
                KEV_HISTORY_REF));
        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 0, 0, 0));
        assertThat(tenant.onlyFinding()).isEqualTo(finding);
    }

    /**
     * Issue #17: before the parser kept {@code upstream}, Debian's record and its advisory opened two findings.
     * Read again with it, they are one vulnerability that overlaps both, and CISA's listing marks both exploited.
     * Neither is merged or closed: findings are evidence.
     */
    @Test
    void aVulnerabilityThatOverlapsTwoOpenFindingsMarksBoth() {
        String name = name();
        String cve = cve();
        String debian = "DEBIAN-" + cve;
        String advisory = "DSA-" + UUID.randomUUID();
        insert(89, osv(debian, name), osv(advisory, name));
        Tenant tenant = new Tenant();
        tenant.deploy(sbom(purl(name, VERSION)), null);
        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 2, 0, 0));
        insert(90, withUpstream(osv(debian, name), cve), withUpstream(osv(advisory, name), cve),
                new Observation("cisa-kev", OBSERVED, cve, List.of(), null, null, true, T3, SHA_B, null));

        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 0, 0, 2));

        assertThat(findings.open(tenant.id))
                .extracting(Finding::ids, Finding::exploitedAsOf, Finding::exploitedSource)
                .containsExactlyInAnyOrder(
                        tuple(List.of(debian), T3, "cisa-kev"),
                        tuple(List.of(advisory), T3, "cisa-kev"));
    }

    // --- not affected (ruling 7) ---

    @Test
    void anApprovedDecisionInTheLatestReportIsRecordedOncePerDeploy() {
        String name = name();
        String record = record();
        String cve = cve();
        insert(89, osv(record, name, cve));
        Tenant tenant = new Tenant();
        byte[] sbom = sbom(purl(name, VERSION));
        // index 0 is a proposal, not a decision; index 1 names the CVE in lower case, as an alias
        byte[] report = report(sbom,
                reportFinding("pending_review", record, purl(name, VERSION)),
                reportFinding("not_affected", "GHSA-" + UUID.randomUUID(), purl(name, VERSION), cve.toLowerCase()));
        DeployReceipt first = tenant.deploy(sbom, report);

        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 1, 1, 0));

        Finding finding = tenant.onlyFinding();
        EvidenceEntry recorded = tenant.entries(EvidenceType.NOT_AFFECTED_RECORDED).getFirst();
        assertThat(recorded.subject()).isEqualTo(Map.of("finding", finding.id().toString(),
                "deploy", first.deployId().toString(), "reportFinding", 1L));
        assertThat(recorded.artefacts()).containsExactly(new ArtefactRef("report", Sha256.hex(report)));
        assertThat(recorded.actor()).isEqualTo("system");
        assertThat(recorded.seq()).isGreaterThan(finding.openedSeq());
        assertThat(finding.notAffectedDeploy()).isEqualTo(first.deployId());
        assertThat(finding.notAffectedSeq()).isEqualTo(recorded.seq());

        // the same deploy is not recorded twice
        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 0, 0, 0));
        assertThat(tenant.entries(EvidenceType.NOT_AFFECTED_RECORDED)).hasSize(1);

        // a second deploy with the same decision moves the mark to it
        DeployReceipt second = tenant.deploy(sbom, report);
        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 0, 1, 0));
        EvidenceEntry moved = tenant.entries(EvidenceType.NOT_AFFECTED_RECORDED).getLast();
        assertThat(moved.subject()).containsEntry("deploy", second.deployId().toString());
        assertThat(tenant.onlyFinding()).extracting(Finding::notAffectedDeploy, Finding::notAffectedSeq)
                .containsExactly(second.deployId(), moved.seq());

        // a later deploy without the decision records nothing, and the mark stays on the deploy that had it
        tenant.deploy(sbom(purl(name, VERSION)), null);
        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 0, 0, 0));
        assertThat(tenant.onlyFinding().notAffectedDeploy()).isEqualTo(second.deployId());
    }

    @Test
    void aDecisionAboutAnotherPackageOrVulnerabilityIsNotApplied() {
        String name = name();
        String record = record();
        insert(90, osv(record, name, cve()));
        Tenant tenant = new Tenant();
        byte[] sbom = sbom(purl(name, VERSION));
        byte[] report = report(sbom,
                reportFinding("not_affected", record, purl(name(), VERSION)),
                reportFinding("not_affected", cve(), purl(name, VERSION)),
                reportFinding("not_affected", record, "not a package URL"));
        tenant.deploy(sbom, report);

        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 1, 0, 0));

        assertThat(tenant.onlyFinding().notAffectedDeploy()).isNull();
        assertThat(tenant.entries(EvidenceType.NOT_AFFECTED_RECORDED)).isEmpty();
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aReportMissingFromTheStoreGivesNoDecision(CapturedOutput output) {
        String name = name();
        String record = record();
        insert(91, osv(record, name, cve()));
        Tenant tenant = new Tenant();
        byte[] sbom = sbom(purl(name, VERSION));
        DeployReceipt deploy = tenant.deploy(sbom,
                report(sbom, reportFinding("not_affected", record, purl(name, VERSION))));

        assertThat(radar(storeWhoseGetAnswers(Optional::empty)).matchTenant(tenant.id))
                .isEqualTo(new RadarResult(1, 1, 0, 1, 0, 0));

        assertThat(output.getAll()).contains("radar: the report of deploy " + deploy.deployId()
                + " is not in the store; no not-affected decision is read");
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void aReportThatCannotBeReadGivesNoDecisionAndTheDeployIsStillMatched(CapturedOutput output) {
        String name = name();
        String record = record();
        insert(94, osv(record, name, cve()));
        Tenant tenant = new Tenant();
        byte[] sbom = sbom(purl(name, VERSION));
        DeployReceipt deploy = tenant.deploy(sbom,
                report(sbom, reportFinding("not_affected", record, purl(name, VERSION))));
        // what a store's message could hold, such as a path: it must not reach the log
        String message = "store-message-" + UUID.randomUUID();
        ArtefactStore failing = storeWhoseGetAnswers(() -> {
            throw new ArtefactCorruptedException(message);
        });

        assertThat(radar(failing).matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 1, 0, 0));

        assertThat(tenant.onlyFinding().notAffectedDeploy()).isNull();
        assertThat(tenant.entries(EvidenceType.FINDING_OPENED)).hasSize(1);
        assertThat(tenant.entries(EvidenceType.NOT_AFFECTED_RECORDED)).isEmpty();
        assertThat(output.getAll())
                .contains("radar: the report of deploy " + deploy.deployId() + " could not be read ("
                        + ArtefactCorruptedException.class.getName() + "); no not-affected decision is read")
                .doesNotContain(message);
    }

    @Test
    void evidenceNamesNoPackageUrlVersionOrPerson() {
        String name = name();
        String record = record();
        insert(92, osv(record, name, cve()));
        Tenant tenant = new Tenant();
        byte[] sbom = sbom(purl(name, VERSION));
        tenant.deploy(sbom, report(sbom, reportFinding("not_affected", record, purl(name, VERSION))));

        assertThat(radar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 1, 0, 1, 1, 0));

        List<EvidenceEntry> written = new ArrayList<>(tenant.entries(EvidenceType.FINDING_OPENED));
        written.addAll(tenant.entries(EvidenceType.NOT_AFFECTED_RECORDED));
        assertThat(written).hasSize(2).allSatisfy(entry -> assertThat(entry.canonical())
                .doesNotContain(name, "pkg:", "npm:", VERSION, "Dana", "example.com"));
    }

    // --- tenants and wiring ---

    @Test
    void servicesAndEnvironmentsOfOneTenantAreMatchedApart() {
        String name = name();
        String record = record();
        String cve = cve();
        insert(94, osv(record, name, cve));
        String otherEnvironment = "radar-match-2";
        Radar both = new Radar(deploys, findings, knownWhen, evidence, directory, scope, artefacts,
                new LedgerProperties(false, "-", "-", Duration.ofHours(1), List.of(ENVIRONMENT, otherEnvironment)));
        Tenant tenant = new Tenant();
        UUID otherService = directory.createService(tenant.id, "shop-web").id();
        NewApiKey created = keys.create(tenant.id, otherService);
        ApiKeyPrincipal otherKey = new ApiKeyPrincipal(created.id(), created.prefix(), tenant.id, otherService);
        byte[] sbom = sbom(purl(name, VERSION));
        byte[] metadata = ("{\"uploadVersion\":1,\"environment\":\"" + ENVIRONMENT + "\",\"event\":\"deploy\"}")
                .getBytes(StandardCharsets.UTF_8);

        // the same vulnerable package in two services and in two environments of one service
        tenant.deploy(sbom, null);
        tenant.deploy(otherEnvironment, SbomIntake.read(sbom), sbom, null);
        recorder.record(otherKey, UploadMetadata.parse(metadata), metadata, SbomIntake.read(sbom), sbom, null);

        assertThat(both.matchTenant(tenant.id).opened()).isEqualTo(3);
        assertThat(findings.open(tenant.id)).extracting(Finding::serviceId, Finding::environment)
                .containsExactlyInAnyOrder(tuple(tenant.service, ENVIRONMENT), tuple(tenant.service, otherEnvironment),
                        tuple(otherService, ENVIRONMENT));

        // a decision in one service's report marks that service's finding only
        byte[] report = report(sbom, reportFinding("not_affected", record, purl(name, VERSION)));
        DeployReceipt decided = tenant.deploy(sbom, report);
        assertThat(both.matchTenant(tenant.id)).extracting(RadarResult::opened, RadarResult::notAffected)
                .containsExactly(0, 1);

        assertThat(findings.open(tenant.id)).hasSize(3);
        assertThat(findings.open(tenant.id, tenant.service, ENVIRONMENT)).singleElement()
                .extracting(Finding::notAffectedDeploy).isEqualTo(decided.deployId());
        assertThat(findings.open(tenant.id, tenant.service, otherEnvironment)).singleElement()
                .extracting(Finding::notAffectedDeploy).isNull();
        assertThat(findings.open(tenant.id, otherService, ENVIRONMENT)).singleElement()
                .extracting(Finding::notAffectedDeploy).isNull();
    }

    @Test
    void twoTenantsAreMatchedApart() {
        String name = name();
        insert(93, osv(record(), name, cve()));
        Tenant mine = new Tenant();
        Tenant theirs = new Tenant();
        mine.deploy(sbom(purl(name, VERSION)), null);
        theirs.deploy(sbom(purl(name, VERSION)), null);

        assertThat(radar.matchTenant(mine.id).opened()).isOne();

        Finding finding = mine.onlyFinding();
        assertThat(findings.open(theirs.id)).isEmpty();
        assertThat(theirs.entries(EvidenceType.FINDING_OPENED)).isEmpty();
        assertThat(radar.matchTenant(theirs.id).opened()).isOne();
        Finding theirFinding = theirs.onlyFinding();
        assertThat(theirFinding.id()).isNotEqualTo(finding.id());
        assertThat(findings.find(mine.id, theirFinding.id())).isEmpty();
        assertThat(findings.open(mine.id)).containsExactly(finding);
    }

    @Test
    void theBeanReadsTheLedgersProductionEnvironments() {
        Tenant tenant = new Tenant();
        byte[] sbomBytes = ("sbom " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8);
        ParsedSbom empty = new ParsedSbom(Sha256.hex(sbomBytes), "cyclonedx", "1.6", 0, 0, List.of());
        tenant.deploy("production", empty, sbomBytes, null);
        tenant.deploy(ENVIRONMENT, empty, sbomBytes, null);

        assertThat(springRadar.matchTenant(tenant.id)).isEqualTo(new RadarResult(1, 0, 0, 0, 0, 0));
    }

    @Test
    void anUnknownTenantIsRefused() {
        assertThatThrownBy(() -> radar.matchTenant(UUID.randomUUID()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unknown tenant");
    }

    // --- fixtures ---

    private static String name() {
        return "radar-test-" + UUID.randomUUID();
    }

    private static String purl(String name, String version) {
        return "pkg:npm/" + name + "@" + version;
    }

    private static String record() {
        return "RDR-" + UUID.randomUUID();
    }

    private static String cve() {
        return "CVE-2097-" + ThreadLocalRandom.current().nextLong(100_000_000_000_000L, 1_000_000_000_000_000L);
    }

    /** An OSV record about {@code npm:<name>} that affects every version before 2.0.0, observed at T1. */
    private static Observation osv(String record, String name, String... aliases) {
        return new Observation("osv", OBSERVED, record, List.of(aliases), "npm:" + name, BEFORE_2, false, T1, SHA_A,
                null);
    }

    /** The same observation read again with the CVE and GHSA IDs of its record's {@code upstream}. */
    private static Observation withUpstream(Observation observation, String... upstream) {
        return new Observation(observation.source(), observation.grade(), observation.recordId(),
                observation.aliases(), observation.packageKey(), observation.affected(), observation.exploited(),
                observation.asOf(), observation.artefactSha256(), observation.historyRef(), List.of(upstream));
    }

    /** An AlmaLinux package URL in epoch 1, written as syft writes it. */
    private static String rpmPurl(String name, String version) {
        return "pkg:rpm/almalinux/" + name + "@" + version + "?arch=x86_64&epoch=1";
    }

    /** An OSV record about {@code rpm:<name>}, observed at T1, with an RPM range as OSV writes it. */
    private static Observation rpm(String record, String name, String introduced, String fixed, String... aliases) {
        return new Observation("osv", OBSERVED, record, List.of(aliases), "rpm:" + name, Map.of("ranges",
                List.of(Map.of("type", "ECOSYSTEM", "events",
                        List.of(Map.of("introduced", introduced), Map.of("fixed", fixed)))), "versions", List.of()),
                false, T1, SHA_A, null);
    }

    /** A store that stores as the real one does, but answers every {@code get} from {@code answer}. */
    private ArtefactStore storeWhoseGetAnswers(Supplier<Optional<byte[]>> answer) {
        return new ArtefactStore() {
            @Override
            public String put(byte[] content) {
                return artefacts.put(content);
            }

            @Override
            public Optional<byte[]> get(String sha256) {
                return answer.get();
            }

            @Override
            public boolean exists(String sha256) {
                return artefacts.exists(sha256);
            }
        };
    }

    private static Sighting sighting(String source, String record, long systemSeq) {
        return new Sighting(source, record, OBSERVED, T1, SHA_A, null, systemSeq);
    }

    /** Records one document input and inserts the observations for it, as the builder does. */
    private void insert(long systemSeq, Observation... observations) {
        long input = ledger.recordInput("radar-test:" + UUID.randomUUID(), "document", "radar-test", systemSeq, null,
                observations.length);
        assertThat(ledger.insert(input, systemSeq, List.of(observations))).isEqualTo(observations.length);
    }

    /** A CycloneDX 1.6 SBOM with one library per package URL; null gives a library without one. */
    private static byte[] sbom(String... purls) {
        StringBuilder components = new StringBuilder();
        for (int i = 0; i < purls.length; i++) {
            components.append(i == 0 ? "" : ",")
                    .append("{\"type\":\"library\",\"name\":\"component-").append(i)
                    .append("\",\"version\":\"").append(VERSION).append('"');
            if (purls[i] != null) {
                components.append(",\"purl\":\"").append(purls[i]).append('"');
            }
            components.append('}');
        }
        return ("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"serialNumber\":\"urn:uuid:" + UUID.randomUUID()
                + "\",\"version\":1,\"components\":[" + components + "]}").getBytes(StandardCharsets.UTF_8);
    }

    /** A report v1 about {@code sbom} with these findings; it passes the upload's report check. */
    private static byte[] report(byte[] sbom, String... findings) {
        byte[] report = ("{\"schema\":\"" + ReportCheck.SCHEMA_V1 + "\",\"tool\":{\"name\":\"witnyx\","
                + "\"version\":\"0.4.0\"},\"sbom\":{\"sha256\":\"" + Sha256.hex(sbom) + "\"},\"findings\":["
                + String.join(",", findings) + "]}").getBytes(StandardCharsets.UTF_8);
        ReportCheck.check(report, Sha256.hex(sbom));
        return report;
    }

    /** One report finding of kind {@code vulnerability}, with a person's approval, as the CLI writes it. */
    private static String reportFinding(String status, String id, String purl, String... aliases) {
        String aliasList = Arrays.stream(aliases).map(alias -> "\"" + alias + "\"").collect(Collectors.joining(","));
        return "{\"id\":\"" + id + "\",\"kind\":\"vulnerability\",\"severity\":\"high\",\"status\":\"" + status
                + "\",\"component\":{\"purl\":\"" + purl + "\"},\"details\":{\"aliases\":[" + aliasList + "],"
                + "\"assessment\":{\"justification\":\"vulnerable_code_not_in_execute_path\","
                + "\"assessedBy\":\"claude-code\",\"approvedBy\":\"" + APPROVER + "\","
                + "\"approvedOn\":\"2026-11-01\",\"expires\":\"2027-05-01\"}}}";
    }
}
