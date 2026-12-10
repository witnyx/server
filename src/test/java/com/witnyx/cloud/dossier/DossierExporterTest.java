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
import com.witnyx.cloud.ingest.ReportCheck;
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
import com.witnyx.cloud.testing.VerifyContainer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.UnaryOperator;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static com.witnyx.cloud.evidence.EvidenceType.ALERT_ACKNOWLEDGED;
import static com.witnyx.cloud.evidence.EvidenceType.ALERT_SENT;
import static com.witnyx.cloud.evidence.EvidenceType.DEPLOY;
import static com.witnyx.cloud.evidence.EvidenceType.EXPORT;
import static com.witnyx.cloud.evidence.EvidenceType.FINDING_OPENED;
import static com.witnyx.cloud.evidence.EvidenceType.FIXED;
import static com.witnyx.cloud.ledger.Observation.OBSERVED;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

/**
 * {@link DossierExporter#export} over a real record (rulings 3, 4 and 14): each zip is unzipped and checked file by
 * file, and {@code verify.sh} checks it in a clean container without network (ruling 13).
 * <p>
 * Each test builds one service's small record ({@link Story}): deploys through {@link DeployRecorder}, a finding
 * opened by {@link Radar} from ledger rows of the test's own package and fixed by {@link Remediation}, an accepted
 * alert and its acknowledgement appended as plan C3 appends them, and the two system entries behind the ledger's
 * dates. It works at a random hour of the years 2400 to 2499, so the coverage windows it asks about hold no other
 * test's snapshots; its system entries name the source {@code dossier-exporter-test}, which no ledger parser reads
 * and no coverage counts. Anchors come from a {@link TestTimestampAuthority#startWithCa} provider: each test first
 * anchors whatever earlier tests left pending, and the record is anchored after its last event when the test wants
 * it, so everything before the {@code export} entry is timestamped. The authority's CA certificate, written outside
 * the dossier's folder, is the verifier's trust file.
 */
class DossierExporterTest extends DatabaseTest {

    private static final String SOURCE = "dossier-exporter-test";
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final Duration HOUR = Duration.ofHours(1);
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("uuuu-MM-dd").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);
    private static final String UUID_PATTERN = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
    /** Every version before 2.0.0. */
    private static final Map<String, Object> BEFORE_2 = Map.of("ranges", List.of(Map.of("type", "SEMVER",
            "events", List.of(Map.of("introduced", "0"), Map.of("fixed", "2.0.0")))), "versions", List.of());

    private static VerifyContainer box;

    @Autowired
    DossierExporter exporter;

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
    ArtefactStore store;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    MutableClock clock;

    @Autowired
    RecordingSleeper sleeper;

    @TempDir
    Path temp;

    private Instant base;
    private TestTimestampAuthority authority;
    private AnchorService anchors;

    @BeforeAll
    static void startTheContainer() {
        box = VerifyContainer.start();
    }

    @AfterAll
    static void stopTheContainer() {
        if (box != null) {
            box.close();
        }
    }

    @BeforeEach
    void anchorWhatOthersLeftPending() throws Exception {
        base = Instant.parse("2400-01-01T00:00:00Z")
                .plus(Duration.ofHours(ThreadLocalRandom.current().nextLong(100L * 365 * 24)));
        clock.set(base);
        authority = TestTimestampAuthority.startWithCa(clock);
        AnchorProperties properties = new AnchorProperties(true, "-", HOUR, Duration.ofHours(3), 3,
                Duration.ofSeconds(20), List.of());
        anchors = new AnchorService(jdbc, store, List.of(new ConfiguredTimestampClient(
                new Rfc3161TimestampClient("exporter-tsa", authority.url(), true, HTTP, Duration.ofSeconds(5),
                        List.of(authority.caCertificate()), clock, new SecureRandom()),
                pem(authority.caCertificate()))), properties, clock, sleeper);
        anchors.anchorPending();
        sleeper.clear();
    }

    @AfterEach
    void anchorWhatThisTestLeftPendingAndResetTheClock() {
        anchors.anchorPending();
        authority.close();
        clock.set(TEST_START);
    }

    /**
     * The zip holds one folder, its entry first, then exactly the files of layout v1 in path order, each compressed
     * and with the dossier's time; each file is what its writer gives for the assembled dossier. {@code SHA256SUMS}
     * lists every file but itself and {@code evidence/entries.jsonl}. The export runs a day after the period, and
     * the folder still names the period's days.
     */
    @Test
    void aServiceDossierHoldsExactlyTheFilesOfLayoutOne() throws Exception {
        Story story = new Story();
        story.anchorAfterTheEvents();
        Instant exportedAt = story.to.plus(Duration.ofDays(1));
        clock.set(exportedAt);
        Recording recording = new Recording(UnaryOperator.identity());
        Sink zip = new Sink();

        ExportResult result = exporterWith(recording, store, DossierExporter.PAGE_SIZE)
                .export(story.tenant.id(), story.scope(), "system", zip);

        Dossier dossier = recording.dossier;
        String folder = "dossier-" + story.service + "-" + DAY.format(story.from) + "-" + DAY.format(story.to);
        assertThat(result.folder()).isEqualTo(folder).isEqualTo(DossierExporter.folderName(dossier));
        assertThat(dossier.findings()).singleElement().satisfies(finding -> {
            assertThat(finding.acknowledged()).isNotNull();
            assertThat(finding.closed().as()).isEqualTo("fixed");
            assertThat(finding.knownWhen()).isNotNull();
        });
        long anchor = story.anchor.id();
        SortedSet<String> paths = new TreeSet<>(List.of("README-verify.md", "SHA256SUMS", "dossier.json",
                "dossier.pdf", "evidence/entries.jsonl", "evidence/system.jsonl", "ledger/citations.txt", "verify.sh",
                "anchors/" + anchor + "/anchor.txt", "anchors/" + anchor + "/token.tsr",
                "anchors/" + anchor + "/trust.pem"));
        List<String> artefacts = story.deployArtefacts();
        // d1's metadata, SBOM and report, and d2's SBOM: both deploys' metadata are the same bytes, shipped once
        assertThat(artefacts).hasSize(4);
        artefacts.forEach(sha256 -> paths.add("artefacts/" + sha256));

        Unzipped unzipped = unzip(zip.toByteArray(), folder);

        List<String> names = new ArrayList<>(List.of(folder + "/"));
        paths.forEach(path -> names.add(folder + "/" + path));
        assertThat(unzipped.entries()).extracting(ZipEntry::getName).containsExactlyElementsOf(names);
        assertThat(unzipped.entries()).allSatisfy(entry -> {
            assertThat(entry.getMethod()).isEqualTo(ZipEntry.DEFLATED);
            assertThat(entry.getLastModifiedTime().toInstant()).isEqualTo(dossier.generatedAt());
        });
        assertThat(dossier.generatedAt()).isEqualTo(exportedAt);

        Path dir = unzipped.folder();
        assertThat(read(dir, "README-verify.md")).isEqualTo(DossierLayout.readme());
        assertThat(read(dir, "verify.sh")).isEqualTo(DossierLayout.verifyScript());
        assertThat(read(dir, "dossier.json")).isEqualTo(DossierJson.write(dossier));
        assertThat(read(dir, "dossier.pdf")).isEqualTo(DossierPdf.render(dossier));
        assertThat(read(dir, "evidence/system.jsonl"))
                .isEqualTo(DossierLayout.jsonl(evidence.entries(evidence.systemChainId(), story.osvSeq, 2)));
        for (String sha256 : artefacts) {
            assertThat(read(dir, "artefacts/" + sha256)).isEqualTo(store.get(sha256).orElseThrow());
        }
        AnchorRecord record = dossier.anchors().getFirst();
        assertThat(dossier.anchors()).extracting(AnchorRecord::id).containsExactly(anchor);
        AnchorBytes bytes = citations.bytes(record);
        assertThat(read(dir, "anchors/" + anchor + "/anchor.txt")).isEqualTo(DossierLayout.anchorText(record));
        assertThat(read(dir, "anchors/" + anchor + "/token.tsr")).isEqualTo(bytes.token());
        assertThat(read(dir, "anchors/" + anchor + "/trust.pem")).isEqualTo(bytes.trust());
        KnownWhenRecord answer = dossier.findings().getFirst().knownWhen();
        List<SightingRecord> sightings = new ArrayList<>(answer.listed());
        sightings.add(answer.exploited());
        assertThat(read(dir, "ledger/citations.txt")).isEqualTo(DossierLayout.citations(sightings));
        assertThat(Files.readString(dir.resolve("ledger/citations.txt")))
                .contains(" " + story.osvSeq + " ").contains(" " + story.enisaSeq + " ");

        List<String> sums = Files.readAllLines(dir.resolve("SHA256SUMS"), StandardCharsets.US_ASCII);
        SortedSet<String> summed = new TreeSet<>(paths);
        summed.removeAll(List.of("SHA256SUMS", "evidence/entries.jsonl"));
        assertThat(sums).extracting(line -> line.substring(66)).containsExactlyElementsOf(summed);
        for (String line : sums) {
            assertThat(line.substring(0, 66)).isEqualTo(Sha256.hex(read(dir, line.substring(66))) + "  ");
        }
    }

    /**
     * The last line of {@code evidence/entries.jsonl} is the {@code export} entry: by the given actor, without
     * artefacts, its subject ruling 4's members with the hash of {@code SHA256SUMS} first, as {@code verify.sh} reads
     * it. The result names that entry and the zip's bytes, and the caller's stream stays open.
     */
    @Test
    void theLastEntryIsTheExportEntryThatNamesTheChecksums() throws Exception {
        Story story = new Story();
        story.anchorAfterTheEvents();
        clock.set(story.to);
        Sink zip = new Sink();

        ExportResult result = exporter.export(story.tenant.id(), story.scope(), "system", zip);

        Path dir = unzip(zip.toByteArray(), result.folder()).folder();
        String checksums = Sha256.hex(read(dir, "SHA256SUMS"));
        List<EvidenceEntry> chain = story.entries(1, 100);
        assertThat(chain).extracting(EvidenceEntry::type).containsExactly(DEPLOY, FINDING_OPENED, ALERT_SENT,
                ALERT_ACKNOWLEDGED, DEPLOY, FIXED, EXPORT);
        assertThat(read(dir, "evidence/entries.jsonl")).isEqualTo(DossierLayout.jsonl(chain));
        EvidenceEntry export = chain.getLast();
        assertThat(export.actor()).isEqualTo("system");
        assertThat(export.artefacts()).isEmpty();
        assertThat(export.subject()).containsOnlyKeys("export", "scope", "service", "vulnerability", "from", "to",
                "throughSeq", "checksums", "format");
        assertThat((String) export.subject().get("export")).matches(UUID_PATTERN);
        assertThat(export.subject())
                .containsEntry("scope", "service")
                .containsEntry("service", story.service.toString())
                .containsEntry("vulnerability", null)
                .containsEntry("from", TIME.format(story.from))
                .containsEntry("to", TIME.format(story.to))
                .containsEntry("throughSeq", 6L)
                .containsEntry("checksums", checksums)
                .containsEntry("format", "dossier-v1");
        assertThat(export.canonical()).contains(",\"subject\":{\"checksums\":\"" + checksums + "\",");
        assertThat(result.exportSeq()).isEqualTo(export.seq()).isEqualTo(7);
        assertThat(result.checksumsSha256()).isEqualTo(checksums);
        assertThat(result.zipSha256()).isEqualTo(Sha256.hex(zip.toByteArray()));
        assertThat(result.bytes()).isEqualTo(zip.size());
        assertThat(zip.closed).isFalse();
    }

    /**
     * The dossier describes the chain up to the head it read (seq 6). An entry another writer appends after that is
     * still in {@code evidence/entries.jsonl}, before the {@code export} entry, so the chain stays whole.
     */
    @Test
    void anEntryAppendedAfterAssemblingComesBeforeTheExportEntry() throws Exception {
        Story story = new Story();
        story.anchorAfterTheEvents();
        clock.set(story.to);
        Recording recording = new Recording(dossier -> {
            story.append(ALERT_SENT, Map.of("message", UUID.randomUUID().toString()), List.of(),
                    "system");
            return dossier;
        });
        Sink zip = new Sink();

        ExportResult result = exporterWith(recording, store, DossierExporter.PAGE_SIZE)
                .export(story.tenant.id(), story.scope(), "system", zip);

        assertThat(recording.dossier.chain().headSeq()).isEqualTo(6);
        List<EvidenceEntry> chain = story.entries(1, 100);
        assertThat(chain).extracting(EvidenceEntry::type).endsWith(FIXED, ALERT_SENT, EXPORT);
        assertThat(chain.getLast().subject()).containsEntry("throughSeq", 6L);
        assertThat(result.exportSeq()).isEqualTo(8);
        Path dir = unzip(zip.toByteArray(), result.folder()).folder();
        assertThat(read(dir, "evidence/entries.jsonl")).isEqualTo(DossierLayout.jsonl(chain));
    }

    /** One entry per read: the tenant's chain and the system run are read in pages and come out whole. */
    @Test
    void theChainsAreReadInPages() throws Exception {
        Story story = new Story();
        story.anchorAfterTheEvents();
        clock.set(story.to);
        Sink zip = new Sink();

        ExportResult result = exporterWith(assembler, store, 1).export(story.tenant.id(), story.scope(), "system",
                zip);

        Path dir = unzip(zip.toByteArray(), result.folder()).folder();
        assertThat(read(dir, "evidence/entries.jsonl"))
                .isEqualTo(DossierLayout.jsonl(story.entries(1, 7)));
        assertThat(read(dir, "evidence/system.jsonl"))
                .isEqualTo(DossierLayout.jsonl(evidence.entries(evidence.systemChainId(), story.osvSeq, 2)));
    }

    /**
     * A not-affected decision's report is shipped: {@code artefacts/<sha256>} holds the report's bytes and
     * {@code SHA256SUMS} lists it.
     */
    @Test
    void aNotAffectedDecisionsReportIsShippedAndSummed() throws Exception {
        Story story = new Story(true);
        story.anchorAfterTheEvents();
        clock.set(story.to);
        Recording recording = new Recording(UnaryOperator.identity());
        Sink zip = new Sink();

        ExportResult result = exporterWith(recording, store, DossierExporter.PAGE_SIZE)
                .export(story.tenant.id(), story.scope(), "system", zip);

        List<NotAffectedRecord> decisions = recording.dossier.findings().stream()
                .flatMap(finding -> finding.notAffected().stream()).toList();
        assertThat(decisions).hasSize(1);
        String sha256 = decisions.getFirst().report();
        assertThat(sha256).isEqualTo(Sha256.hex(story.decision));
        Path dir = unzip(zip.toByteArray(), result.folder()).folder();
        assertThat(read(dir, "artefacts/" + sha256)).isEqualTo(story.decision);
        assertThat(Files.readAllLines(dir.resolve("SHA256SUMS"), StandardCharsets.US_ASCII))
                .contains(sha256 + "  artefacts/" + sha256);
    }

    /** The tenant's chain comes back with its last row replaced: it is not the {@code export} entry. */
    @Test
    void aTenantChainThatDoesNotEndWithTheExportEntryIsReportedAsFailed() {
        Story story = new Story();
        story.anchorAfterTheEvents();
        clock.set(story.to);
        EvidenceLog misread = new MisreadingLog(chainId -> chainId != evidence.systemChainId(), list -> {
            List<EvidenceEntry> changed = new ArrayList<>(list);
            if (changed.size() > 1) {
                changed.set(changed.size() - 1, changed.get(changed.size() - 2));
            }
            return changed;
        });
        Sink zip = new Sink();

        assertThatIllegalStateException()
                .isThrownBy(() -> new DossierExporter(assembler, misread, store, citations, tenantScope)
                        .export(story.tenant.id(), story.scope(), "system", zip))
                .withMessage("the chain does not read back as written");
        assertThat(story.head().orElseThrow().type()).isEqualTo(FIXED);
        assertThat(zip.size()).isZero();
    }

    /** The system entries come back in another order than asked for: each one's seq is checked. */
    @Test
    void aSystemRunThatReadsOutOfOrderIsReportedAsFailed() {
        Story story = new Story();
        story.anchorAfterTheEvents();
        clock.set(story.to);
        EvidenceLog misread = new MisreadingLog(chainId -> chainId == evidence.systemChainId(), list -> {
            List<EvidenceEntry> changed = new ArrayList<>(list);
            java.util.Collections.reverse(changed);
            return changed;
        });
        Sink zip = new Sink();

        assertThatIllegalStateException()
                .isThrownBy(() -> new DossierExporter(assembler, misread, store, citations, tenantScope)
                        .export(story.tenant.id(), story.scope(), "system", zip))
                .withMessage("the chain does not read back as written");
        assertThat(story.head().orElseThrow().type()).isEqualTo(FIXED);
        assertThat(zip.size()).isZero();
    }

    /** The log, reading the chains {@code which} picks as {@code misread} changes the page. */
    private final class MisreadingLog extends EvidenceLog {

        private final java.util.function.LongPredicate which;
        private final UnaryOperator<List<EvidenceEntry>> misread;

        MisreadingLog(java.util.function.LongPredicate which, UnaryOperator<List<EvidenceEntry>> misread) {
            super(jdbc, clock);
            this.which = which;
            this.misread = misread;
        }

        @Override
        public long systemChainId() {
            return evidence.systemChainId();
        }

        @Override
        public EvidenceEntry append(long chainId, EvidenceType type, Map<String, ?> subject,
                                    List<ArtefactRef> artefacts, String actor) {
            return evidence.append(chainId, type, subject, artefacts, actor);
        }

        @Override
        public List<EvidenceEntry> entries(long chainId, long fromSeq, int limit) {
            List<EvidenceEntry> page = evidence.entries(chainId, fromSeq, limit);
            return which.test(chainId) ? misread.apply(page) : page;
        }
    }

    /**
     * Anchored after its last event, the dossier verifies against the authority's CA certificate (exit 0); without
     * the trust file, the same dossier is only consistent (exit 3).
     */
    @Test
    void verifyShVerifiesTheDossierAgainstTheVerifiersTrustFile() throws Exception {
        Story story = new Story();
        story.anchorAfterTheEvents();
        clock.set(story.to);
        Sink zip = new Sink();

        ExportResult result = exporter.export(story.tenant.id(), story.scope(), "system", zip);

        Path dir = unzip(zip.toByteArray(), result.folder()).folder();
        VerifyContainer.Result checked = box.verify(dir, trustFile());
        VerifyContainer.Result alone = box.verify(dir);

        assertThat(failures(checked)).isEmpty();
        assertThat(lastLine(checked)).isEqualTo(VerifyScriptTest.ENTRIES_TIMESTAMPED);
        assertThat(checked.exitCode()).isZero();
        assertThat(failures(alone)).isEmpty();
        assertThat(lastLine(alone)).isEqualTo("dossier consistent; the timestamp signers were checked only against "
                + "certificates shipped in the dossier: run again with -t <your trust file>");
        assertThat(alone.exitCode()).isEqualTo(3);
    }

    /** Exported before any anchor covers the record, the dossier holds no anchor: consistent, not timestamped. */
    @Test
    void aDossierExportedBeforeTheAnchorIsNotYetTimestamped() throws Exception {
        Story story = new Story();
        clock.set(story.to);
        Sink zip = new Sink();

        ExportResult result = exporter.export(story.tenant.id(), story.scope(), "system", zip);

        Path dir = unzip(zip.toByteArray(), result.folder()).folder();
        assertThat(dir.resolve("anchors")).doesNotExist();
        VerifyContainer.Result checked = box.verify(dir, trustFile());

        assertThat(failures(checked)).isEmpty();
        assertThat(lastLine(checked)).isEqualTo("dossier consistent; it holds no anchor, so none of its entries is "
                + "timestamped: export again after the next hourly anchor");
        assertThat(checked.exitCode()).isEqualTo(4);
    }

    /**
     * Record, anchor, export, anchor, export: the second dossier's {@code evidence/entries.jsonl} holds the first
     * {@code export} entry (seq 7), which no event cites. The dossier cites the head it describes, that entry, so the
     * anchor after it is included, and the second dossier verifies.
     */
    @Test
    void aSecondExportAfterTheNextAnchorVerifies() throws Exception {
        Story story = new Story();
        story.anchorAfterTheEvents();
        clock.set(story.to);
        ExportResult first = exporter.export(story.tenant.id(), story.scope(), "system", new Sink());
        clock.set(story.to.plus(HOUR));
        Anchor next = anchors.anchorPending().orElseThrow();
        clock.set(story.to.plus(Duration.ofHours(2)));
        Sink zip = new Sink();

        ExportResult second = exporter.export(story.tenant.id(), story.scope(), "system", zip);

        assertThat(first.exportSeq()).isEqualTo(7);
        assertThat(second.exportSeq()).isEqualTo(8);
        EvidenceEntry firstExport = story.entries(7, 1).getFirst();
        assertThat(firstExport.type()).isEqualTo(EXPORT);
        Path dir = unzip(zip.toByteArray(), second.folder()).folder();
        assertThat(Files.readAllLines(dir.resolve("evidence/entries.jsonl"), StandardCharsets.UTF_8))
                .hasSize(8).element(6).isEqualTo(firstExport.canonical());
        assertThat(dir.resolve("anchors/" + story.anchor.id() + "/anchor.txt")).exists();
        assertThat(dir.resolve("anchors/" + next.id() + "/anchor.txt")).exists();
        VerifyContainer.Result checked = box.verify(dir, trustFile());

        assertThat(failures(checked)).isEmpty();
        // Which anchor first timestamps which entries, with the times the entries were recorded.
        List<Instant> recorded = story.entries(1, 6).stream().map(EvidenceEntry::recordedAt).sorted()
                .toList();
        assertThat(checked.output()).contains(
                "ok: tenant chain: entries 1 to 7 link to a leaf of an anchor whose token verified\n"
                        + VerifyScriptTest.firstTimestamped("tenant", 1, 6, time(recorded.getFirst()),
                        time(recorded.getLast()), story.anchor.id(), time(story.anchor.genTime())) + "\n"
                        + VerifyScriptTest.firstTimestamped("tenant", 7, 7, time(firstExport.recordedAt()), null,
                        next.id(), time(next.genTime())) + "\n"
                        + "note: tenant chain: entry 8 is the export entry, which is never timestamped in its own "
                        + "dossier\n");
        assertThat(lastLine(checked)).isEqualTo(VerifyScriptTest.ENTRIES_TIMESTAMPED);
        assertThat(checked.exitCode()).isZero();
    }

    private static String time(Instant instant) {
        return VerifyScriptTest.EVIDENCE_TIME.format(instant);
    }

    /**
     * A dossier for one vulnerability, asked for by a person: the folder is named by the identifier in lowercase and
     * the dossier's day, the {@code export} entry names the identifier as given and no service or period, and the
     * dossier verifies.
     */
    @Test
    void aVulnerabilityDossierIsNamedByItsIdentifierAndVerifies() throws Exception {
        Story story = new Story();
        story.anchorAfterTheEvents();
        clock.set(story.to);
        Sink zip = new Sink();

        ExportResult result = exporter.export(story.tenant.id(), DossierScope.vulnerability(story.cve), story.ana,
                zip);

        assertThat(result.folder()).isEqualTo("dossier-" + story.cve.toLowerCase(Locale.ROOT) + "-"
                + DAY.format(story.to));
        EvidenceEntry export = story.head().orElseThrow();
        assertThat(export.seq()).isEqualTo(result.exportSeq());
        assertThat(export.actor()).isEqualTo(story.ana);
        assertThat(export.subject())
                .containsEntry("scope", "vulnerability")
                .containsEntry("service", null)
                .containsEntry("vulnerability", story.cve)
                .containsEntry("from", null)
                .containsEntry("to", null)
                .containsEntry("throughSeq", 6L);
        Path dir = unzip(zip.toByteArray(), result.folder()).folder();
        VerifyContainer.Result checked = box.verify(dir, trustFile());
        assertThat(failures(checked)).isEmpty();
        assertThat(lastLine(checked)).isEqualTo(VerifyScriptTest.ENTRIES_TIMESTAMPED);
        assertThat(checked.exitCode()).isZero();
    }

    /**
     * A folder name holds only {@code [a-z0-9.-]}: the colon of a Red Hat advisory, which Windows refuses in a folder
     * name, becomes {@code -}. The {@code export} entry keeps the identifier as given.
     */
    @Test
    void aVulnerabilityFolderNameHoldsOnlySafeCharacters() throws Exception {
        TenantInfo tenant = directory.createTenant("Dossier export " + UUID.randomUUID());
        Sink zip = new Sink();

        ExportResult result = exporter.export(tenant.id(), DossierScope.vulnerability("RHSA-2023:1234"), "system",
                zip);

        String folder = "dossier-rhsa-2023-1234-" + DAY.format(base);
        assertThat(result.folder()).isEqualTo(folder);
        assertThat(unzip(zip.toByteArray(), folder).entries().getFirst().getName()).isEqualTo(folder + "/");
        assertThat(tenantScope.call(tenant.id(), () -> evidence.head(tenant.evidenceChainId())).orElseThrow().subject())
                .containsEntry("vulnerability", "RHSA-2023:1234");
    }

    /** Every file is built before the {@code export} entry is appended: a missing artefact appends nothing. */
    @Test
    void aMissingArtefactStopsTheExportBeforeTheExportEntry() {
        Story story = new Story();
        story.anchorAfterTheEvents();
        clock.set(story.to);
        String missing = story.d2.sbomSha256();
        Sink zip = new Sink();
        DossierExporter withoutTheSbom = new DossierExporter(assembler, evidence, without(missing), citations,
                tenantScope);

        assertThatIllegalStateException()
                .isThrownBy(() -> withoutTheSbom.export(story.tenant.id(), story.scope(), "system", zip))
                .withMessage("artefact missing");
        assertThat(story.head().orElseThrow().type()).isEqualTo(FIXED);
        assertThat(zip.size()).isZero();
    }

    /** A cited system entry the system chain does not have stops the export before the {@code export} entry. */
    @Test
    void aMissingSystemEntryStopsTheExportBeforeTheExportEntry() {
        TenantInfo tenant = directory.createTenant("Dossier export " + UUID.randomUUID());
        UUID service = directory.createService(tenant.id(), "shop-api").id();
        clock.set(base.plus(HOUR));
        long pastTheHead = evidence.head(evidence.systemChainId()).orElseThrow().seq() + 1;
        Recording recording = new Recording(dossier -> withSystemSeqs(dossier, List.of(pastTheHead)));
        Sink zip = new Sink();

        assertThatIllegalStateException()
                .isThrownBy(() -> exporterWith(recording, store, DossierExporter.PAGE_SIZE)
                        .export(tenant.id(), DossierScope.service(service, base, base.plus(HOUR)), "system", zip))
                .withMessage("system entry missing");
        assertThat(tenantScope.call(tenant.id(), () -> evidence.head(tenant.evidenceChainId()))).isEmpty();
        assertThat(zip.size()).isZero();
    }

    /**
     * The actor is checked with {@code EvidenceLog}'s rule before anything is read: even for an unknown tenant and a
     * period that ends after now, the refusal is the actor's, and nothing is appended or written.
     */
    @Test
    void aBadActorIsRefusedBeforeAnythingIsReadOrWritten() {
        TenantInfo tenant = directory.createTenant("Dossier export " + UUID.randomUUID());
        UUID service = directory.createService(tenant.id(), "shop-api").id();
        DossierScope endsAfterNow = DossierScope.service(service, base, base.plus(HOUR));
        Sink zip = new Sink();

        for (String actor : Arrays.asList(null, "", "System", "user:", "user:Ana", "ana@example.com",
                "user:" + "a".repeat(65))) {
            for (UUID id : List.of(tenant.id(), UUID.randomUUID())) {
                assertThatIllegalArgumentException().isThrownBy(() -> exporter.export(id, endsAfterNow, actor, zip))
                        .withMessage("actor must be system or user:<id>");
            }
        }
        assertThat(tenantScope.call(tenant.id(), () -> evidence.head(tenant.evidenceChainId()))).isEmpty();
        assertThat(zip.size()).isZero();
    }

    /**
     * One service's record in production. The tenant chain, seq by seq, and the clock:
     * <ol>
     *   <li>base + 1h: d1, a deploy of the package at 1.3.0, with a report</li>
     *   <li>base + 2h: the radar opens the finding</li>
     *   <li>base + 150m: an accepted alert about it, to Ana</li>
     *   <li>base + 160m: Ana's acknowledgement</li>
     *   <li>base + 4h: d2, a deploy of the package at 2.0.0</li>
     *   <li>base + 5h: remediation: the finding is fixed by d2</li>
     * </ol>
     * The system chain, at base: an OSV batch run whose manifest lists the package's record, then an ENISA snapshot
     * whose body lists its CVE as exploited. {@link #anchorAfterTheEvents} anchors at base + 6h. The period is
     * [base, base + 7h).
     */
    private final class Story {

        final String name = "dossier-exporter-" + UUID.randomUUID();
        final String cve = "CVE-2092-"
                + ThreadLocalRandom.current().nextLong(100_000_000_000_000L, 1_000_000_000_000_000L);
        final TenantInfo tenant = directory.createTenant("Dossier export " + UUID.randomUUID());
        final long chain = tenant.evidenceChainId();
        final UUID service = directory.createService(tenant.id(), "shop-api").id();
        final String ana = identities.create(tenant.id(), "Ana Lima", "ana@example.com");
        final Instant from = base;
        final Instant to = base.plus(Duration.ofHours(7));
        final ApiKeyPrincipal key;
        final long osvSeq;
        final long enisaSeq;
        final DeployReceipt d1;
        final DeployReceipt d2;
        Anchor anchor;

        /** The report d1 uploads, when the story has a not-affected decision in it. */
        byte[] decision;
        private final boolean decided;

        Story() {
            this(false);
        }

        /** With {@code decided}, d1's report approves the finding as not affected. */
        Story(boolean decided) {
            this.decided = decided;
            NewApiKey created = keys.create(tenant.id(), service);
            key = new ApiKeyPrincipal(created.id(), created.prefix(), tenant.id(), service);
            osvSeq = systemEntry("manifest", sha256());
            String record = "DEX-" + UUID.randomUUID();
            insert(osvSeq, new Observation("osv", OBSERVED, record, List.of(cve), "npm:" + name,
                    BEFORE_2, false, base.minus(Duration.ofDays(3)), sha256(), null));
            String enisaBody = sha256();
            enisaSeq = systemEntry("body", enisaBody);
            insert(enisaSeq, new Observation("enisa-kev", OBSERVED, cve, List.of(), null, null, true,
                    base.minus(Duration.ofDays(1)), enisaBody, null));

            clock.set(base.plus(HOUR));
            d1 = deploy("1.3.0", decided ? null : ("report " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8),
                    record);
            clock.set(base.plus(Duration.ofHours(2)));
            radar.matchTenant(tenant.id());
            UUID finding = reader.read(tenant.id()).findings().getFirst().finding();
            UUID message = UUID.randomUUID();
            clock.set(base.plus(Duration.ofMinutes(150)));
            append(ALERT_SENT, map(
                    "message", message.toString(),
                    "recipient", ana,
                    "delivery", "accepted",
                    "findings", List.of(map("finding", finding.toString(), "reason", "new"))), List.of(), "system");
            clock.set(base.plus(Duration.ofMinutes(160)));
            append(ALERT_ACKNOWLEDGED,
                    map("finding", finding.toString(), "message", message.toString()), List.of(), ana);
            clock.set(base.plus(Duration.ofHours(4)));
            d2 = deploy("2.0.0", null, null);
            clock.set(base.plus(Duration.ofHours(5)));
            remediation.processTenant(tenant.id());

            assertThat(entries(1, 100)).extracting(EvidenceEntry::type)
                    .containsExactlyElementsOf(decided
                            ? List.of(DEPLOY, FINDING_OPENED, EvidenceType.NOT_AFFECTED_RECORDED, ALERT_SENT,
                                    ALERT_ACKNOWLEDGED, DEPLOY, FIXED)
                            : List.of(DEPLOY, FINDING_OPENED, ALERT_SENT, ALERT_ACKNOWLEDGED, DEPLOY, FIXED));
        }

        /** Anchors at base + 6h: the anchor covers every entry of the record and both system entries. */
        void anchorAfterTheEvents() {
            clock.set(base.plus(Duration.ofHours(6)));
            anchor = anchors.anchorPending().orElseThrow();
        }

        DossierScope scope() {
            return DossierScope.service(service, from, to);
        }

        /** The chain's entries from {@code fromSeq}, read in the tenant's scope, as row-level security asks. */
        List<EvidenceEntry> entries(long fromSeq, int limit) {
            return tenantScope.call(tenant.id(), () -> evidence.entries(chain, fromSeq, limit));
        }

        Optional<EvidenceEntry> head() {
            return tenantScope.call(tenant.id(), () -> evidence.head(chain));
        }

        /** Appends to the chain in the tenant's scope, as the writers do. */
        EvidenceEntry append(EvidenceType type, Map<String, ?> subject, List<ArtefactRef> artefacts, String actor) {
            return tenantScope.call(tenant.id(), () -> evidence.append(chain, type, subject, artefacts, actor));
        }

        /** The SHA-256 of every artefact the record's deploy entries name: metadata, SBOM and report. */
        List<String> deployArtefacts() {
            return entries(1, 100).stream().filter(entry -> entry.type() == DEPLOY)
                    .flatMap(entry -> entry.artefacts().stream()).map(ArtefactRef::sha256).distinct().toList();
        }

        /** A null {@code report} with a {@code record} is the not-affected decision about that advisory record. */
        private DeployReceipt deploy(String version, byte[] report, String record) {
            byte[] metadata = "{\"uploadVersion\":1,\"environment\":\"production\",\"event\":\"deploy\"}"
                    .getBytes(StandardCharsets.UTF_8);
            byte[] sbom = ("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"serialNumber\":\"urn:uuid:"
                    + UUID.randomUUID() + "\",\"version\":1,\"components\":[{\"type\":\"library\",\"name\":\""
                    + "component\",\"version\":\"1\",\"purl\":\"pkg:npm/" + name + "@" + version + "\"}]}")
                    .getBytes(StandardCharsets.UTF_8);
            if (report == null && record != null) {
                String purl = "pkg:npm/" + name + "@" + version;
                report = ("{\"schema\":\"" + ReportCheck.SCHEMA_V1 + "\",\"tool\":{\"name\":\"witnyx\","
                        + "\"version\":\"0.4.0\"},\"sbom\":{\"sha256\":\"" + Sha256.hex(sbom) + "\"},\"findings\":["
                        + "{\"id\":\"" + record + "\",\"kind\":\"vulnerability\",\"severity\":\"high\","
                        + "\"status\":\"not_affected\",\"component\":{\"purl\":\"" + purl + "\"},"
                        + "\"details\":{\"aliases\":[\"" + cve + "\"],\"assessment\":{\"justification\":"
                        + "\"vulnerable_code_not_in_execute_path\",\"assessedBy\":\"claude-code\","
                        + "\"approvedBy\":\"Dana Example <dana@example.com>\",\"approvedOn\":\"2026-11-01\","
                        + "\"expires\":\"2027-05-01\"}}}]}").getBytes(StandardCharsets.UTF_8);
                ReportCheck.check(report, Sha256.hex(sbom));
                decision = report;
            }
            return recorder.record(key, UploadMetadata.parse(metadata), metadata, SbomIntake.read(sbom), sbom,
                    report);
        }
    }

    /** The assembler, keeping the dossier it returns; {@code after} runs on it first, as another writer would. */
    private final class Recording extends DossierAssembler {

        private final UnaryOperator<Dossier> after;
        Dossier dossier;

        Recording(UnaryOperator<Dossier> after) {
            super(reader, knownWhen, coverage, citations, directory, evidence, ledgerProperties, clock, tenantScope);
            this.after = after;
        }

        @Override
        public Dossier assemble(UUID tenant, DossierScope scope) {
            dossier = after.apply(super.assemble(tenant, scope));
            return dossier;
        }
    }

    /** The caller's stream: bytes in memory, and whether anyone closed it. */
    private static final class Sink extends ByteArrayOutputStream {

        boolean closed;

        @Override
        public void close() {
            closed = true;
        }
    }

    /** The zip's entries in order, and its one folder once unzipped. */
    private record Unzipped(Path folder, List<ZipEntry> entries) {
    }

    /**
     * Unzips into a new folder of the test's temporary folder. An entry whose path leaves the dossier's folder (an
     * absolute path, or {@code ..}) is refused before anything is written for it.
     */
    private Unzipped unzip(byte[] zip, String folder) throws IOException {
        Path root = Files.createTempDirectory(temp, "unzipped-");
        Path dossier = root.resolve(folder);
        List<ZipEntry> entries = new ArrayList<>();
        try (ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(zip), StandardCharsets.UTF_8)) {
            for (ZipEntry entry = in.getNextEntry(); entry != null; entry = in.getNextEntry()) {
                Path target = root.resolve(entry.getName()).normalize();
                if (!target.startsWith(dossier)) {
                    throw new IllegalStateException("a zip entry outside the dossier's folder");
                }
                entries.add(entry);
                if (entry.isDirectory()) {
                    Files.createDirectories(target);
                } else {
                    Files.createDirectories(target.getParent());
                    Files.write(target, in.readAllBytes());
                }
            }
        }
        return new Unzipped(dossier, entries);
    }

    private static byte[] read(Path folder, String path) throws IOException {
        return Files.readAllBytes(folder.resolve(path));
    }

    /** The authority's CA certificate, written outside every dossier folder. */
    private Path trustFile() throws Exception {
        Path file = temp.resolve("verifier").resolve("provider-roots.pem");
        Files.createDirectories(file.getParent());
        Files.write(file, pem(authority.caCertificate()));
        return file;
    }

    private static List<String> failures(VerifyContainer.Result result) {
        return result.output().lines().filter(line -> line.startsWith("FAILED: ")).toList();
    }

    private static String lastLine(VerifyContainer.Result result) {
        return result.output().lines().toList().getLast();
    }

    private DossierExporter exporterWith(DossierAssembler assembler, ArtefactStore artefacts, int pageSize) {
        return new DossierExporter(assembler, evidence, artefacts, citations, tenantScope, pageSize);
    }

    /** The test's store, without the artefact {@code missing}. */
    private ArtefactStore without(String missing) {
        return new ArtefactStore() {
            @Override
            public String put(byte[] content) {
                return store.put(content);
            }

            @Override
            public Optional<byte[]> get(String sha256) {
                return sha256.equals(missing) ? Optional.empty() : store.get(sha256);
            }

            @Override
            public boolean exists(String sha256) {
                return !sha256.equals(missing) && store.exists(sha256);
            }
        };
    }

    /** The dossier, citing the system entries at {@code systemSeqs} instead. */
    private static Dossier withSystemSeqs(Dossier d, List<Long> systemSeqs) {
        return new Dossier(d.generatedAt(), d.tenant(), d.scope(), d.serviceName(), d.chain(), d.deploys(),
                d.currentAtStart(), d.quietPeriods(), d.uploadGaps(), d.findings(), d.coverage(), d.anchoring(),
                d.anchors(), systemSeqs);
    }

    /** A system entry of this test's source, with one artefact: {@code body} or {@code manifest}. */
    private long systemEntry(String artefact, String sha256) {
        Map<String, Object> subject = map("source", SOURCE, "url", "http://127.0.0.1/dossier-exporter",
                "validation", "ok");
        return evidence.append(evidence.systemChainId(), EvidenceType.SOURCE_SNAPSHOT, subject,
                List.of(new ArtefactRef(artefact, sha256)), "system").seq();
    }

    /** Records one document input and inserts the observations for it, as the ledger builder does. */
    private void insert(long systemSeq, Observation... observations) {
        long input = ledger.recordInput(SOURCE + ":" + UUID.randomUUID(), "document", SOURCE, systemSeq, null,
                observations.length);
        assertThat(ledger.insert(input, systemSeq, List.of(observations))).isEqualTo(observations.length);
    }

    /** The certificates as PEM, the way {@code openssl x509 -outform PEM} writes them. */
    private static byte[] pem(X509Certificate... certificates) throws Exception {
        Base64.Encoder base64 = Base64.getMimeEncoder(64, new byte[] {'\n'});
        StringBuilder text = new StringBuilder();
        for (X509Certificate certificate : certificates) {
            text.append("-----BEGIN CERTIFICATE-----\n")
                    .append(base64.encodeToString(certificate.getEncoded()))
                    .append("\n-----END CERTIFICATE-----\n");
        }
        return text.toString().getBytes(StandardCharsets.US_ASCII);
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
