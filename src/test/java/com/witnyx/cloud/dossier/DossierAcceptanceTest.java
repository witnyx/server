package com.witnyx.cloud.dossier;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.admin.AdminCommands;
import com.witnyx.cloud.alert.AckToken;
import com.witnyx.cloud.alert.AckTokens;
import com.witnyx.cloud.alert.AlertDispatcher;
import com.witnyx.cloud.alert.AlertMailer;
import com.witnyx.cloud.alert.AlertProperties;
import com.witnyx.cloud.alert.AlertRecipients;
import com.witnyx.cloud.alert.DispatchResult;
import com.witnyx.cloud.alert.EnabledAckTokens;
import com.witnyx.cloud.anchor.Anchor;
import com.witnyx.cloud.anchor.AnchorLeaf;
import com.witnyx.cloud.anchor.AnchorProperties;
import com.witnyx.cloud.anchor.AnchorService;
import com.witnyx.cloud.anchor.ConfiguredTimestampClient;
import com.witnyx.cloud.anchor.Rfc3161TimestampClient;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.archiver.Archiver;
import com.witnyx.cloud.archiver.ArchiverProperties;
import com.witnyx.cloud.archiver.SourceDefinition;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceIntegrity;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.feeds.FeedFetcher;
import com.witnyx.cloud.ingest.ProductionComponents;
import com.witnyx.cloud.ingest.StrictJson;
import com.witnyx.cloud.json.CanonicalJson;
import com.witnyx.cloud.ledger.KnownWhen.Sighting;
import com.witnyx.cloud.ledger.KnownWhen.Vulnerability;
import com.witnyx.cloud.ledger.KnownWhenService;
import com.witnyx.cloud.ledger.LedgerBuilder;
import com.witnyx.cloud.ledger.LedgerJobs;
import com.witnyx.cloud.ledger.LedgerProperties;
import com.witnyx.cloud.ledger.LoopbackCveFeeds;
import com.witnyx.cloud.ledger.osv.OsvProperties;
import com.witnyx.cloud.ledger.osv.OsvSnapshotter;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.cloud.radar.ProductionDeploys;
import com.witnyx.cloud.radar.Radar;
import com.witnyx.cloud.radar.RadarResult;
import com.witnyx.cloud.radar.Remediation;
import com.witnyx.cloud.radar.RemediationResult;
import com.witnyx.cloud.radar.ResponseClock;
import com.witnyx.cloud.summary.MonthlySummaries;
import com.witnyx.cloud.summary.SummaryRecipients;
import com.witnyx.cloud.tenant.IdentityDirectory;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.LoopbackSmtp;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.Multipart;
import com.witnyx.cloud.testing.RecordingSleeper;
import com.witnyx.cloud.testing.TestTimestampAuthority;
import com.witnyx.cloud.testing.VerifyContainer;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.PurlQualifiers;
import com.sun.net.httpserver.HttpServer;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.transaction.PlatformTransactionManager;
import tools.jackson.databind.JsonNode;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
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
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import java.util.stream.LongStream;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static com.witnyx.cloud.evidence.EvidenceType.ALERT_ACKNOWLEDGED;
import static com.witnyx.cloud.evidence.EvidenceType.ALERT_SENT;
import static com.witnyx.cloud.evidence.EvidenceType.DEPLOY;
import static com.witnyx.cloud.evidence.EvidenceType.FINDING_OPENED;
import static com.witnyx.cloud.evidence.EvidenceType.FIXED;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

/**
 * Spec section 11's acceptance test, end to end (ruling 17): an upload to the real endpoint, the radar opening a
 * finding, the alert email, the acknowledgement through the link in it, an upload of the fixed version, the export
 * and {@code verify.sh} in a clean container; then one flipped byte in any file of the dossier makes it fail.
 *
 * <p>The walk is the class's setup, since both tests need its dossier: each step is asserted as it is taken, so a
 * broken step fails the class there. Every piece is the application's own, called as its jobs call it, with
 * loopback stand-ins for the outside: CISA's catalog and OSV on {@code 127.0.0.1}, a {@link LoopbackSmtp} for the
 * email, a {@link TestTimestampAuthority} for the anchor, and a {@link VerifyContainer} without network for the
 * verifier's machine. The jobs are called directly at times set on the test clock, so nothing waits.
 *
 * <p>The database is shared. Everything is the class's own: a tenant, the package
 * {@code npm:dossier-acceptance-<uuid>}, the OSV record {@code RLA-<uuid>} and a CVE {@code CVE-2091-} with 15 random
 * digits. The walk runs at a random hour of the years 2500 to 2599, which no other class uses, so the coverage
 * windows it reads hold no other test's snapshots, and other tests' windows never hold its {@code cisa-kev} and
 * {@code osv} entries. Its environment is {@code production}, the test profile's production environment, so the
 * application's radar, remediation and assembler see the deploys as they do in service, and the OSV run asks about
 * every package in production, as it does in service. The radar's steps run for this tenant only; the ledger build
 * and the anchor take whatever is pending, other classes' entries included, and only this class's are asserted.
 */
@Import(EnabledAckTokens.class)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class DossierAcceptanceTest extends DatabaseTest {

    private static final String SERVICE = "shop-api";
    private static final String PERSON = "Lena Ortiz";
    private static final String EMAIL = "lena@example.com";
    private static final String FROM = "alerts@witnyx.example";
    private static final String USER_AGENT = "witnyx-acceptance-test/0.1";
    private static final String CATALOG_PATH = "/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    private static final String LINK = "Acknowledge: ";
    /** Where the export entry's subject starts: its first member is the hash of {@code SHA256SUMS} (ruling 4). */
    private static final String EXPORT_SUBJECT = ",\"subject\":{\"checksums\":\"";
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("uuuu-MM-dd").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter PDF_TIME =
            DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss.SSS 'UTC'", Locale.ROOT).withZone(ZoneOffset.UTC);

    /* The walk, as times after the base hour; the period of the dossier is the day from the base hour. */
    private static final Duration KEV_SNAPSHOT = Duration.ofMinutes(15);
    private static final Duration UPLOADED = Duration.ofHours(1);
    private static final Duration DAILY_RUN = Duration.ofMinutes(170);
    private static final Duration RADAR_RUN = Duration.ofHours(3);
    private static final Duration ACKNOWLEDGED = Duration.ofMinutes(200).plusSeconds(30).plusMillis(456);
    private static final Duration FIX_UPLOADED = Duration.ofHours(5).plusMillis(250);
    private static final Duration NEXT_RADAR_RUN = Duration.ofHours(6);
    private static final Duration ANCHORED = Duration.ofMinutes(380);
    private static final Duration PERIOD = Duration.ofDays(1);

    @LocalServerPort
    int port;

    @Autowired
    TenantDirectory directory;

    @Autowired
    ApiKeys keys;

    @Autowired
    IdentityDirectory identities;

    @Autowired
    AlertRecipients recipients;

    @Autowired
    SummaryRecipients summaryRecipients;

    @Autowired
    MonthlySummaries summaries;

    @Autowired
    SourceCoverageReader coverage;

    @Autowired
    AckTokens tokens;

    @Autowired
    EvidenceLog evidence;

    @Autowired
    ArtefactStore store;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    PlatformTransactionManager transactions;

    @Autowired
    LedgerProperties ledgerProperties;

    @Autowired
    LedgerBuilder builder;

    @Autowired
    ProductionComponents production;

    @Autowired
    KnownWhenService knownWhen;

    @Autowired
    Radar radar;

    @Autowired
    Remediation remediation;

    @Autowired
    FindingStore findings;

    @Autowired
    ProductionDeploys deploys;

    @Autowired
    TenantScope scope;

    @Autowired
    ResponseClock responseClock;

    @Autowired
    EvidenceIntegrity integrity;

    @Autowired
    DossierExporter exporter;

    @Autowired
    MutableClock clock;

    @Autowired
    RecordingSleeper sleeper;

    @TempDir
    static Path temp;

    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
    private final String name = "dossier-acceptance-" + UUID.randomUUID();
    private final String record = "RLA-" + UUID.randomUUID();
    private final String cve = "CVE-2091-"
            + ThreadLocalRandom.current().nextLong(100_000_000_000_000L, 1_000_000_000_000_000L);
    /** CISA's catalog: one vulnerability, this class's CVE. The ledger dates the listing by the snapshot. */
    private final byte[] catalog = ("{\"title\":\"CISA Catalog of Known Exploited Vulnerabilities\",\"count\":1,"
            + "\"vulnerabilities\":[{\"cveID\":\"" + cve + "\",\"vendorProject\":\"Acceptance\",\"product\":\""
            + name + "\",\"dateAdded\":\"2500-01-01\"}]}").getBytes(StandardCharsets.UTF_8);
    /** OSV's record: every version of the package before 2.0.0 is affected. */
    private final byte[] osvRecord = ("{\"id\":\"" + record + "\",\"modified\":\"" + LoopbackCveFeeds.modified()
            + "\",\"aliases\":[\"" + cve + "\"],\"affected\":[{\"package\":{\"ecosystem\":\"npm\",\"name\":\"" + name
            + "\"},\"ranges\":[{\"type\":\"SEMVER\",\"events\":[{\"introduced\":\"0\"},{\"fixed\":\"2.0.0\"}]}]}]}")
            .getBytes(StandardCharsets.UTF_8);

    private Instant base;
    private VerifyContainer box;
    private LoopbackSmtp smtp;
    private LoopbackCveFeeds feeds;
    private HttpServer cisa;
    private TestTimestampAuthority authority;
    private AnchorService anchors;

    private TenantInfo tenant;
    private UUID service;
    private String apiKey;
    private String person;
    private EvidenceEntry kev;
    private EvidenceEntry osv;
    private List<String> ids;
    private Upload vulnerable;
    private Upload fix;
    private List<EvidenceEntry> chain;
    private Anchor anchor;
    private Path dossier;
    private Path trustFile;

    @BeforeAll
    void walkThePathAndExport() throws Exception {
        base = Instant.parse("2500-01-01T00:00:00Z")
                .plus(Duration.ofHours(ThreadLocalRandom.current().nextLong(100L * 365 * 24)));
        clock.set(base);
        box = VerifyContainer.start();
        smtp = LoopbackSmtp.start();
        feeds = new LoopbackCveFeeds();
        feeds.listInOsv(record, LoopbackCveFeeds.modified());
        feeds.osvRecord(record, osvRecord);
        cisa = catalogServer();
        authority = TestTimestampAuthority.startWithCa(clock);
        anchors = anchorService();

        // 1. CISA's catalog lists the CVE as exploited: the archiver's run records the catalog on the system chain
        clock.set(at(KEV_SNAPSHOT));
        List<EvidenceEntry> archived = archiver().runAll();

        assertThat(archived).singleElement().satisfies(entry -> {
            assertThat(entry.type()).isEqualTo(EvidenceType.SOURCE_SNAPSHOT);
            assertThat(entry.subject()).containsEntry("source", "cisa-kev").containsEntry("validation", "ok");
            assertThat(entry.artefacts()).containsExactly(new ArtefactRef("body", Sha256.hex(catalog)));
        });
        kev = archived.getFirst();

        // 2. the customer: a tenant, a production service, an API key, and a person who gets the alert emails
        tenant = directory.createTenant("Acceptance " + UUID.randomUUID());
        service = directory.createService(tenant.id(), SERVICE).id();
        apiKey = keys.create(tenant.id(), service).key();
        person = identities.create(tenant.id(), PERSON, EMAIL);
        recipients.add(tenant.id(), person, null);

        // 3. the CI uploads a deploy whose SBOM holds version 1.4.2, to the real endpoint
        clock.set(at(UPLOADED));
        vulnerable = upload("1.4.2");

        // 1, continued. The daily ledger run asks OSV about the versions in production (now 1.4.2 among them),
        // fetches its record, and builds observations from both snapshots: the ledger knows that 1.4.2 is affected
        // and exploited, and that 2.0.1 is not affected
        clock.set(at(DAILY_RUN));
        dailyLedgerRun();

        osv = osvEntryAfter(kev);
        Vulnerability known = theVulnerability(vulnerable.purl()).orElseThrow();
        Sighting listedByCisa = new Sighting("cisa-kev", cve, "observed", kev.recordedAt(), Sha256.hex(catalog), null,
                kev.seq());
        Sighting listedByOsv = new Sighting("osv", record, "observed", osv.recordedAt(), Sha256.hex(osvRecord), null,
                osv.seq());
        assertThat(known.ids()).containsExactlyInAnyOrder(cve, record);
        assertThat(known.listed()).containsExactly(listedByCisa, listedByOsv);
        assertThat(known.exploited()).isEqualTo(listedByCisa);
        assertThat(theVulnerability("pkg:npm/" + name + "@2.0.1")).isEmpty();
        ids = known.ids();

        // 4. the radar's run opens the finding, and the alert email reaches Lena with one acknowledge link
        clock.set(at(RADAR_RUN));
        AlertDispatcher alerts = dispatcher();

        assertThat(radarRun(alerts)).isEqualTo(new Run(new RemediationResult(1, 0, 0, 0),
                new RadarResult(1, 1, 0, 1, 0, 0), new DispatchResult(1, 1, 0, 0, 0)));
        assertThat(smtp.messages()).singleElement().satisfies(email -> {
            assertThat(email.recipients()).containsExactly(EMAIL);
            assertThat(email.body()).contains("Reason: now known exploited\r\n", "Service: shop-api\r\n",
                    "Package: " + vulnerable.purl() + "\r\n");
        });
        List<String> links = smtp.messages().getFirst().body().lines()
                .filter(line -> line.startsWith(LINK)).map(line -> line.substring(LINK.length())).toList();
        assertThat(links).singleElement().asString().startsWith("http://127.0.0.1:" + port + "/ack/");

        // 5. Lena opens the link and presses the button: POST /ack/{token}
        clock.set(at(ACKNOWLEDGED));
        HttpResponse<String> page = http.send(HttpRequest.newBuilder(URI.create(links.getFirst()))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.noBody())
                .build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));

        assertThat(page.statusCode()).isEqualTo(200);
        assertThat(page.body()).contains("<h1>Acknowledgement recorded</h1>");

        // 6. the CI uploads the fixed version 2.0.1, and the next run records the fix and sends nothing
        clock.set(at(FIX_UPLOADED));
        fix = upload("2.0.1");
        clock.set(at(NEXT_RADAR_RUN));

        assertThat(radarRun(alerts)).isEqualTo(new Run(new RemediationResult(1, 1, 0, 0),
                new RadarResult(1, 1, 0, 0, 0, 0), new DispatchResult(0, 0, 0, 0, 0)));
        assertThat(smtp.messages()).hasSize(1);
        chain = scope.call(tenant.id(), () -> evidence.entries(tenant.evidenceChainId(), 1, 100));
        assertThat(chain).extracting(EvidenceEntry::type)
                .containsExactly(DEPLOY, FINDING_OPENED, ALERT_SENT, ALERT_ACKNOWLEDGED, DEPLOY, FIXED);

        // 7. the hourly anchor, after the last event: it covers the whole tenant chain and both system entries
        clock.set(at(ANCHORED));
        anchor = anchors.anchorPending().orElseThrow();

        assertThat(anchor.leaves()).filteredOn(leaf -> leaf.chainId() == tenant.evidenceChainId())
                .extracting(AnchorLeaf::seq, AnchorLeaf::entryHash)
                .containsExactly(tuple(6L, chain.getLast().hash()));
        assertThat(systemLeaf()).isGreaterThanOrEqualTo(osv.seq());

        // 8. the owner exports the service's dossier for the day with dossier-export, and the verifier unzips it
        clock.set(at(PERIOD));
        String folder = "dossier-" + service + "-" + DAY.format(base) + "-" + DAY.format(at(PERIOD));
        Path zip = Files.createDirectories(temp.resolve("exports")).resolve(folder + ".zip");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();

        int code = new AdminCommands(directory, keys, identities, recipients, summaryRecipients, summaries, coverage,
                responseClock, integrity, exporter, clock)
                .run(List.of("dossier-export", tenant.id().toString(), "service", service.toString(),
                                base.toString(), at(PERIOD).toString(), zip.toString()),
                        new PrintStream(out, true, StandardCharsets.UTF_8),
                        new PrintStream(err, true, StandardCharsets.UTF_8));

        assertThat(err.toString(StandardCharsets.UTF_8)).isEmpty();
        assertThat(code).isZero();
        assertThat(out.toString(StandardCharsets.UTF_8)).isEqualTo("exported " + folder + " seq=7 sha256="
                + Sha256.hex(Files.readAllBytes(zip)) + " bytes=" + Files.size(zip) + "\n");
        dossier = unzip(zip, folder);
        trustFile = Files.createDirectories(temp.resolve("verifier")).resolve("provider-roots.pem");
        Files.write(trustFile, pem(authority.caCertificate()));
    }

    @AfterAll
    void anchorWhatTheClassLeftPendingAndStopTheStandIns() {
        // the export entry, so that no later class anchors it at a time of its own; whatever throws, every stand-in
        // stops and the shared clock leaves the year 2500 for the classes that run after this one
        try {
            if (anchors != null) {
                anchors.anchorPending();
            }
        } finally {
            try {
                stopTheStandIns();
            } finally {
                clock.set(TEST_START);
            }
        }
    }

    /** Stops every stand-in, even after one did not stop; the first failure is thrown, with the others added. */
    private void stopTheStandIns() {
        AutoCloseable catalog = cisa == null ? null : () -> cisa.stop(0);
        IllegalStateException failure = null;
        for (AutoCloseable standIn : new AutoCloseable[] {authority, feeds, smtp, box, http, catalog}) {
            try {
                if (standIn != null) {
                    standIn.close();
                }
            } catch (Exception e) {
                if (failure == null) {
                    failure = new IllegalStateException("a stand-in did not stop", e);
                } else {
                    failure.addSuppressed(e);
                }
            }
        }
        if (failure != null) {
            throw failure;
        }
    }

    /**
     * Steps 9 and 10: {@code verify.sh} verifies the dossier against the verifier's own trust file, and without it
     * reports exit 3; the dossier's JSON and PDF tell the story of the walk, cite every entry by the one anchor, and
     * hold no email address.
     */
    @Test
    void theDossierVerifiesInACleanContainerAndTellsTheStory() throws Exception {
        long anchorId = anchor.id();
        assertThat(files(dossier)).containsExactlyInAnyOrder("README-verify.md", "SHA256SUMS", "dossier.json",
                "dossier.pdf", "verify.sh", "evidence/entries.jsonl", "evidence/system.jsonl", "ledger/citations.txt",
                "anchors/" + anchorId + "/anchor.txt", "anchors/" + anchorId + "/token.tsr",
                "anchors/" + anchorId + "/trust.pem", "artefacts/" + vulnerable.metadata(),
                "artefacts/" + vulnerable.sbom(), "artefacts/" + fix.metadata(), "artefacts/" + fix.sbom());

        VerifyContainer.Result checked = box.verify(dossier, trustFile);
        VerifyContainer.Result alone = box.verify(dossier);

        assertThat(failures(checked)).isEmpty();
        // the one anchor first timestamps every entry before the export entry, with their recorded times beside it
        List<Instant> recorded = chain.stream().map(EvidenceEntry::recordedAt).sorted().toList();
        assertThat(checked.output()).contains(VerifyScriptTest.firstTimestamped("tenant", 1, 6,
                time(recorded.getFirst()), time(recorded.getLast()), anchorId, time(anchor.genTime())) + "\n");
        assertThat(checked.output()).doesNotContain(" was recorded at ");
        assertThat(lastLine(checked)).isEqualTo(VerifyScriptTest.ENTRIES_TIMESTAMPED);
        assertThat(checked.exitCode()).isZero();
        assertThat(failures(alone)).isEmpty();
        assertThat(lastLine(alone)).isEqualTo("dossier consistent; the timestamp signers were checked only against "
                + "certificates shipped in the dossier: run again with -t <your trust file>");
        assertThat(alone.exitCode()).isEqualTo(3);

        // dossier.json: the deploys, and the finding from its identifiers to its response clock
        JsonNode json = StrictJson.read(Files.readAllBytes(dossier.resolve("dossier.json")));
        long tenantChain = tenant.evidenceChainId();
        String finding = (String) chain.get(1).subject().get("finding");
        String message = (String) chain.get(2).subject().get("message");
        Map<String, Object> listedByCisa = map("source", "cisa-kev", "record", cve, "grade", "observed",
                "asOf", time(kev.recordedAt()), "dayPrecision", false, "historyRef", null,
                "document", Sha256.hex(catalog), "systemSeq", kev.seq(), "via", "body",
                "viaSha256", Sha256.hex(catalog));
        Map<String, Object> listedByOsv = map("source", "osv", "record", record, "grade", "observed",
                "asOf", time(osv.recordedAt()), "dayPrecision", false, "historyRef", null,
                "document", Sha256.hex(osvRecord), "systemSeq", osv.seq(), "via", "manifest",
                "viaSha256", artefact(osv, "manifest"));
        assertThat(json.get("statement").stringValue()).isEqualTo(Dossier.STATEMENT);
        assertThat(json.get("tenant")).isEqualTo(tree(map("id", tenant.id().toString(), "name", tenant.name(),
                "chain", tenantChain)));
        assertThat(json.get("scope")).isEqualTo(tree(map("kind", "service", "service", service.toString(),
                "vulnerability", null, "from", time(base), "to", time(at(PERIOD)))));
        assertThat(json.get("chain")).isEqualTo(tree(map("chain", tenantChain, "headSeq", 6L,
                "headHash", chain.getLast().hash())));
        assertThat(json.get("deploys")).isEqualTo(tree(List.of(deployRecord(vulnerable, chain.get(0)),
                deployRecord(fix, chain.get(4)))));
        assertThat(json.get("findings")).isEqualTo(tree(List.of(map(
                "finding", finding,
                "service", service.toString(),
                "serviceName", SERVICE,
                "environment", "production",
                "ids", ids,
                "idsCut", false,
                "component", map("deploy", vulnerable.deploy().toString(), "position", 0L,
                        "purl", vulnerable.purl()),
                "opened", entryRef(chain.get(1)),
                "exploitedAtOpen", true,
                "basis", List.of(map("source", "osv", "record", record, "systemSeq", osv.seq())),
                "notAffected", List.of(),
                "alerts", List.of(map("entry", entryRef(chain.get(2)), "message", message, "recipient", person,
                        "recipientName", PERSON, "reason", "exploited", "delivery", "accepted")),
                "acknowledged", map("entry", entryRef(chain.get(3)), "message", message, "actor", person,
                        "name", PERSON),
                "closed", map("entry", entryRef(chain.get(5)), "as", "fixed", "deploy", fix.deploy().toString(),
                        "at", time(at(FIX_UPLOADED))),
                "clock", map("opened", time(at(RADAR_RUN)), "firstAcceptedAlert", time(at(RADAR_RUN)),
                        "acknowledged", time(at(ACKNOWLEDGED)), "closed", time(at(FIX_UPLOADED)),
                        "timeToAcknowledge", "PT20M30.456S", "timeToFix", "PT2H0.25S", "fixMeasuredFrom", "alert"),
                "knownWhen", map("ids", ids, "listed", List.of(listedByCisa, listedByOsv),
                        "exploited", listedByCisa)))));

        // every cited entry, the tenant's six and the two system entries, is covered by the one anchor
        long systemChain = evidence.systemChainId();
        List<Map<String, Object>> anchoring = new ArrayList<>();
        LongStream.rangeClosed(1, 6).forEach(seq -> anchoring.add(map("chain", tenantChain, "seq", seq,
                "anchor", anchorId, "qualifiedAnchor", anchorId)));
        for (EvidenceEntry cited : List.of(kev, osv)) {
            anchoring.add(map("chain", systemChain, "seq", cited.seq(), "anchor", anchorId,
                    "qualifiedAnchor", anchorId));
        }
        assertThat(json.get("anchoring")).containsExactlyInAnyOrderElementsOf(tree(anchoring));
        assertThat(json.get("anchors")).singleElement().satisfies(described -> {
            assertThat(described.get("id").longValue()).isEqualTo(anchorId);
            assertThat(described.get("provider").stringValue()).isEqualTo("acceptance-tsa");
            assertThat(described.get("qualified").booleanValue()).isTrue();
        });
        assertThat(json.get("systemSeqs"))
                .isEqualTo(tree(LongStream.rangeClosed(kev.seq(), systemLeaf()).boxed().toList()));
        // and the two runs that fed the ledger count as snapshots of their sources in the period
        assertThat(json.get("coverage"))
                .extracting(source -> source.get("source").stringValue() + " " + source.get("snapshots").intValue())
                .contains("cisa-kev 1", "osv 1");

        // dossier.pdf: the statement verbatim, and the same facts for people; a line that wraps continues on a line
        // marked "| ", joined to it here. The coverage names the first cisa-kev snapshot as the dossier holds it:
        // with its anchors when it is the cited entry (kev, when no other test recorded a cisa-kev run before this
        // one), else as not in this dossier.
        String pdfText;
        try (PDDocument document = Loader.loadPDF(Files.readAllBytes(dossier.resolve("dossier.pdf")))) {
            pdfText = new PDFTextStripper().getText(document);
        }
        assertThat(pdfText.replaceAll("\\s+", " ")).contains(Dossier.STATEMENT);
        String pdf = pdfText.replaceAll("\\R\\h*\\|\\h*", " ").replaceAll("\\s+", " ");
        JsonNode kevCoverage = null;
        for (JsonNode source : json.get("coverage")) {
            if (source.get("source").stringValue().equals("cisa-kev")) {
                kevCoverage = source;
            }
        }
        assertThat(kevCoverage).isNotNull();
        long firstKev = kevCoverage.get("firstSnapshotSeq").longValue();
        assertThat(firstKev).isLessThanOrEqualTo(kev.seq());
        assertThat(pdf).contains(
                "cisa-kev: first snapshot " + pdfTime(Instant.parse(kevCoverage.get("firstSnapshot").stringValue()))
                        + ", system seq " + firstKev + ", " + (firstKev == kev.seq()
                        ? "anchor " + anchorId + ", qualified " + anchorId : "not in this dossier"),
                "Service: \"shop-api\" (" + service + ")",
                "identifiers: " + String.join(", ", ids),
                "component: \"" + vulnerable.purl() + "\"",
                "cisa-kev: " + cve + ", observed, " + pdfTime(kev.recordedAt()),
                "osv: " + record + ", observed, " + pdfTime(osv.recordedAt()),
                "exploited: cisa-kev " + cve + ", observed, " + pdfTime(kev.recordedAt()),
                "alert " + pdfTime(at(RADAR_RUN)) + ", delivery accepted, reason exploited to \"" + PERSON + "\" ("
                        + person + ")",
                "acknowledged " + pdfTime(at(ACKNOWLEDGED)) + " by \"" + PERSON + "\" (" + person + ")",
                "closed as fixed by deploy " + fix.deploy() + " that deploy was recorded "
                        + pdfTime(at(FIX_UPLOADED)),
                "time to acknowledge 20m 30.456s, from the first accepted alert",
                "time to fix 2h 0.250s, from the first accepted alert");

        // a dossier names people, never their email addresses (spec section 6.4)
        for (String file : files(dossier)) {
            assertThat(new String(Files.readAllBytes(dossier.resolve(file)), StandardCharsets.ISO_8859_1))
                    .as(file).doesNotContain(EMAIL);
        }
    }

    /**
     * Step 11: for every file, a copy of the dossier with one flipped byte in that file makes {@code verify.sh -t}
     * exit 1, and the untouched copy still exits 0. In {@code verify.sh} the byte is in a comment, so the script
     * still runs; in {@code evidence/entries.jsonl} it is before the last line, plus one case in the {@code export}
     * entry's {@code checksums} value. All copies are checked in one run of the container. A tampered copy must also
     * print a {@code FAILED: } line and end with the exit-1 line, so that the script stopping for some other reason
     * with exit 1 does not pass.
     */
    @Test
    void oneFlippedByteInAnyFileMakesVerifyShFail() throws Exception {
        Path cases = Files.createDirectories(temp.resolve("tampered"));
        String failed = "1 failed dossier NOT verified";
        Map<String, String> expected = new TreeMap<>();
        copy(dossier, cases.resolve("untouched"));
        expected.put("untouched", "0 passed " + VerifyScriptTest.ENTRIES_TIMESTAMPED);
        for (String file : files(dossier)) {
            String name = file.replace('/', '+');
            flip(copy(dossier, cases.resolve(name)).resolve(file), byteToFlip(file));
            expected.put(name, failed);
        }
        String entries = Files.readString(dossier.resolve("evidence/entries.jsonl"), StandardCharsets.ISO_8859_1);
        int exportSubject = entries.indexOf(EXPORT_SUBJECT, entries.lastIndexOf('\n', entries.length() - 2));
        assertThat(exportSubject).isPositive();
        flip(copy(dossier, cases.resolve("export-entry-checksums")).resolve("evidence/entries.jsonl"),
                exportSubject + EXPORT_SUBJECT.length());
        expected.put("export-entry-checksums", failed);

        // Per copy: its name, the exit code, whether a line starts "FAILED: ", and the last line.
        VerifyContainer.Result loop = box.run("sh", "-c", "cd / && for d in \"$0\"/*/; do "
                + "out=$(sh \"$d\"verify.sh -t \"$1\" 2>&1); code=$?; d=${d%/}; "
                + "if printf '%s\\n' \"$out\" | grep '^FAILED: ' > /dev/null; then seen=failed; else seen=passed; fi; "
                + "printf '%s %s %s %s\\n' \"${d##*/}\" \"$code\" \"$seen\" \"$(printf '%s\\n' \"$out\" | sed -n '$p')\"; "
                + "done", box.copy(cases), box.copy(trustFile));

        assertThat(loop.exitCode()).isZero();
        Map<String, String> outcomes = new TreeMap<>();
        loop.output().lines().map(line -> line.split(" ", 2))
                .forEach(pair -> outcomes.put(pair[0], pair[1]));
        assertThat(outcomes).hasSize(17).isEqualTo(expected);
    }

    /** Where one byte of {@code file} is flipped: in a comment of the script, before the last line of the chain. */
    private int byteToFlip(String file) throws IOException {
        String text = Files.readString(dossier.resolve(file), StandardCharsets.ISO_8859_1);
        int middle = text.length() / 2;
        return switch (file) {
            case "verify.sh" -> text.indexOf("\n# ") + 3;
            case "evidence/entries.jsonl" -> {
                assertThat(middle).isLessThan(text.lastIndexOf('\n', text.length() - 2));
                yield middle;
            }
            default -> middle;
        };
    }

    /** The lowest bit of the byte at {@code at}, flipped: one changed byte, the same length. */
    private static void flip(Path file, int at) throws IOException {
        byte[] bytes = Files.readAllBytes(file);
        bytes[at] ^= 0x01;
        Files.write(file, bytes);
    }

    /** The application's three radar steps for this tenant, in the order of {@code RadarJob.runTenant}. */
    private Run radarRun(AlertDispatcher alerts) {
        return new Run(remediation.processTenant(tenant.id()), radar.matchTenant(tenant.id()),
                alerts.dispatchTenant(tenant.id()));
    }

    /** What one run of the radar's steps did. */
    private record Run(RemediationResult remediation, RadarResult matching, DispatchResult alerts) {
    }

    /** One upload by the CI: what it sent and what the endpoint recorded. */
    private record Upload(UUID deploy, String purl, String commit, Instant reportedAt, String metadata, String sbom) {
    }

    /**
     * Uploads a deploy of {@code shop-api} to production with one component at {@code version}, as upload contract
     * v1 says: {@code POST /api/v1/deploys} with the API key and a {@link Multipart} body of the metadata and the
     * SBOM. The metadata carries a commit and the CI's own time, two seconds before the upload.
     */
    private Upload upload(String version) throws Exception {
        String purl = "pkg:npm/" + name + "@" + version;
        String commit = Sha256.hex(UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8)).substring(0, 40);
        Instant reportedAt = clock.instant().minusSeconds(2);
        byte[] metadata = ("{\"uploadVersion\":1,\"environment\":\"production\",\"event\":\"deploy\",\"commit\":\""
                + commit + "\",\"reportedAt\":\"" + time(reportedAt) + "\"}").getBytes(StandardCharsets.UTF_8);
        byte[] sbom = ("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"serialNumber\":\"urn:uuid:"
                + UUID.randomUUID() + "\",\"version\":1,\"components\":[{\"type\":\"library\",\"name\":\"" + name
                + "\",\"version\":\"" + version + "\",\"purl\":\"" + purl + "\"}]}").getBytes(StandardCharsets.UTF_8);
        Multipart body = new Multipart().part("metadata", metadata).part("sbom", sbom);

        HttpResponse<byte[]> response = http.send(HttpRequest.newBuilder(
                        URI.create("http://127.0.0.1:" + port + "/api/v1/deploys"))
                .header("Authorization", "Bearer " + apiKey)
                .header("Content-Type", body.contentType())
                .POST(HttpRequest.BodyPublishers.ofByteArray(body.body()))
                .build(), HttpResponse.BodyHandlers.ofByteArray());

        assertThat(response.statusCode()).isEqualTo(201);
        JsonNode answer = StrictJson.read(response.body());
        assertThat(answer.get("service").stringValue()).isEqualTo(service.toString());
        assertThat(answer.get("receivedAt").stringValue()).isEqualTo(time(clock.instant()));
        assertThat(answer.at("/sbom/sha256").stringValue()).isEqualTo(Sha256.hex(sbom));
        return new Upload(UUID.fromString(answer.get("deploy").stringValue()), purl, commit, reportedAt,
                Sha256.hex(metadata), Sha256.hex(sbom));
    }

    /**
     * The daily ledger run as the application schedules it, enabled, with the OSV snapshotter on the loopback
     * stand-in: the snapshot, then the build of everything recorded since the last build.
     */
    private void dailyLedgerRun() {
        OsvSnapshotter osvSnapshotter = new OsvSnapshotter(new OsvProperties(true, feeds.base(), 1000, 10, 20000,
                1_000_000), ledgerProperties, production,
                LoopbackCveFeeds.recorder(store, evidence, jdbc, transactions, sleeper, clock), clock);
        LedgerProperties enabled = new LedgerProperties(true, "-", "-", Duration.ofHours(23),
                ledgerProperties.productionEnvironments());
        new LedgerJobs(enabled, builder, List.of(osvSnapshotter), clock).snapshot();
    }

    /** The OSV run's one entry on the system chain after {@code after}. */
    private EvidenceEntry osvEntryAfter(EvidenceEntry after) {
        List<EvidenceEntry> runs = evidence.entries(evidence.systemChainId(), after.seq() + 1, 100).stream()
                .filter(entry -> "osv".equals(entry.subject().get("source"))).toList();
        assertThat(runs).singleElement().satisfies(entry -> {
            assertThat(entry.type()).isEqualTo(EvidenceType.SOURCE_SNAPSHOT);
            assertThat(entry.subject()).containsEntry("validation", "ok");
        });
        return runs.getFirst();
    }

    /** Today's ledger answer for {@code purl}: the vulnerability with this class's CVE, if any. */
    private Optional<Vulnerability> theVulnerability(String purl) {
        List<Vulnerability> ours = knownWhen.knownWhen(Purl.parse(purl), PurlQualifiers.parse(purl)).vulnerabilities().stream()
                .filter(vulnerability -> vulnerability.ids().contains(cve)).toList();
        assertThat(ours).hasSizeLessThanOrEqualTo(1);
        return ours.stream().findFirst();
    }

    /**
     * The alert step as the application builds it, with alerts on, a sender to the loopback mail server and the
     * running server as the acknowledge base URL. The server checks links with {@link EnabledAckTokens}' key, so the
     * links are signed with that bean; they name this server, and the email's link is posted to as it stands.
     */
    private AlertDispatcher dispatcher() {
        // alerts on need a key of their own; the links are signed with the server's instead, below
        byte[] key = new byte[AlertProperties.MIN_KEY_BYTES];
        new SecureRandom().nextBytes(key);
        AlertProperties properties = new AlertProperties(true, FROM, URI.create("http://127.0.0.1:" + port),
                Base64.getEncoder().encodeToString(key), Duration.ofDays(30), 24, 50);
        AckTokens links = new AckTokens(properties, clock) {
            @Override
            public String sign(AckToken token) {
                return tokens.sign(token);
            }
        };
        JavaMailSenderImpl sender = new JavaMailSenderImpl();
        sender.setHost("127.0.0.1");
        sender.setPort(smtp.port());
        Properties timeouts = new Properties();
        timeouts.setProperty("mail.smtp.connectiontimeout", "5000");
        timeouts.setProperty("mail.smtp.timeout", "5000");
        sender.setJavaMailProperties(timeouts);
        return new AlertDispatcher(properties, recipients, findings, deploys, identities, directory, scope, evidence,
                links, new AlertMailer(sender, clock), jdbc, ledgerProperties, clock);
    }

    /** The archiver with one source, CISA's catalog on the loopback server, and a fetcher that may use plain http. */
    private Archiver archiver() {
        SourceDefinition cisaKev = new SourceDefinition("cisa-kev",
                URI.create("http://127.0.0.1:" + cisa.getAddress().getPort() + CATALOG_PATH), 1_000_000,
                "/vulnerabilities", 1);
        FeedFetcher fetcher = new FeedFetcher(HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER)
                .build(), USER_AGENT, Duration.ofSeconds(5), true);
        return new Archiver(new ArchiverProperties(true, false, "-", Duration.ofHours(6), 1, Duration.ZERO,
                USER_AGENT, List.of(cisaKev)), fetcher, store, evidence, sleeper);
    }

    /** CISA's catalog on {@code 127.0.0.1}: one vulnerability, this class's CVE. */
    private HttpServer catalogServer() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        server.createContext(CATALOG_PATH, exchange -> {
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, catalog.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(catalog);
            }
        });
        server.start();
        return server;
    }

    /** The anchor job's service with one qualified provider: the test authority, its CA certificate stored. */
    private AnchorService anchorService() throws Exception {
        AnchorProperties properties = new AnchorProperties(true, "-", Duration.ofHours(1), Duration.ofHours(3), 3,
                Duration.ofSeconds(20), List.of());
        return new AnchorService(jdbc, store, List.of(new ConfiguredTimestampClient(
                new Rfc3161TimestampClient("acceptance-tsa", authority.url(), true, http, Duration.ofSeconds(5),
                        List.of(authority.caCertificate()), clock, new SecureRandom()),
                pem(authority.caCertificate()))), properties, clock, sleeper);
    }

    /** The system chain's leaf in the anchor of step 7. */
    private long systemLeaf() {
        return anchor.leaves().stream().filter(leaf -> leaf.chainId() == evidence.systemChainId())
                .mapToLong(AnchorLeaf::seq).findFirst().orElseThrow();
    }

    /** {@code dossier.json}'s description of the deploy that {@code upload} made, recorded as {@code entry}. */
    private Map<String, Object> deployRecord(Upload upload, EvidenceEntry entry) {
        return map("entry", entryRef(entry), "deploy", upload.deploy().toString(), "service", service.toString(),
                "serviceName", SERVICE, "environment", "production", "event", "deploy", "commit", upload.commit(),
                "reportedAt", time(upload.reportedAt()), "metadata", upload.metadata(), "sbom", upload.sbom(),
                "report", null, "components", 1L, "componentsWithPurl", 1L);
    }

    private static Map<String, Object> entryRef(EvidenceEntry entry) {
        return map("chain", entry.chainId(), "seq", entry.seq(), "hash", entry.hash(),
                "recordedAt", time(entry.recordedAt()));
    }

    private static String artefact(EvidenceEntry entry, String name) {
        return entry.artefacts().stream().filter(ref -> ref.name().equals(name)).map(ArtefactRef::sha256)
                .findFirst().orElseThrow();
    }

    /** Unzips {@code zip}, refusing an entry outside the folder named {@code folder}; returns that folder. */
    private static Path unzip(Path zip, String folder) throws IOException {
        Path root = Files.createDirectories(temp.resolve("unzipped"));
        Path target = root.resolve(folder);
        try (ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(Files.readAllBytes(zip)),
                StandardCharsets.UTF_8)) {
            for (ZipEntry entry = in.getNextEntry(); entry != null; entry = in.getNextEntry()) {
                Path path = root.resolve(entry.getName()).normalize();
                assertThat(path).startsWithRaw(target);
                if (entry.isDirectory()) {
                    Files.createDirectories(path);
                } else {
                    Files.createDirectories(path.getParent());
                    Files.write(path, in.readAllBytes());
                }
            }
        }
        return target;
    }

    /** The paths of every file under {@code folder}, with {@code /}, sorted. */
    private static List<String> files(Path folder) throws IOException {
        try (Stream<Path> paths = Files.walk(folder)) {
            return paths.filter(Files::isRegularFile)
                    .map(path -> folder.relativize(path).toString().replace(File.separatorChar, '/'))
                    .sorted().toList();
        }
    }

    /** A copy of {@code folder} at {@code target}. */
    private static Path copy(Path folder, Path target) throws IOException {
        try (Stream<Path> paths = Files.walk(folder)) {
            for (Path path : paths.toList()) {
                Path to = target.resolve(folder.relativize(path).toString());
                if (Files.isDirectory(path)) {
                    Files.createDirectories(to);
                } else {
                    Files.copy(path, to);
                }
            }
        }
        return target;
    }

    private static List<String> failures(VerifyContainer.Result result) {
        return result.output().lines().filter(line -> line.startsWith("FAILED: ")).toList();
    }

    private static String lastLine(VerifyContainer.Result result) {
        return result.output().lines().toList().getLast();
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

    /** A value of the canonical JSON model, read back as a tree to compare with {@code dossier.json}'s. */
    private static JsonNode tree(Object value) {
        return StrictJson.read(CanonicalJson.canonicalBytes(value));
    }

    /** A map in this order; values may be null. */
    private static Map<String, Object> map(Object... keysAndValues) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i < keysAndValues.length; i += 2) {
            map.put((String) keysAndValues[i], keysAndValues[i + 1]);
        }
        return map;
    }

    private Instant at(Duration sinceBase) {
        return base.plus(sinceBase);
    }

    private static String time(Instant instant) {
        return TIME.format(instant);
    }

    private static String pdfTime(Instant instant) {
        return PDF_TIME.format(instant);
    }
}
