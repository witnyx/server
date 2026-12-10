package com.witnyx.cloud.dossier;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.anchor.Anchor;
import com.witnyx.cloud.anchor.AnchorLeaf;
import com.witnyx.cloud.anchor.AnchorProperties;
import com.witnyx.cloud.anchor.AnchorService;
import com.witnyx.cloud.anchor.ConfiguredTimestampClient;
import com.witnyx.cloud.anchor.Rfc3161TimestampClient;
import com.witnyx.cloud.anchor.TimestampResult;
import com.witnyx.cloud.apikey.ApiKeyPrincipal;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.apikey.NewApiKey;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Hex;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.ingest.ParsedSbom;
import com.witnyx.cloud.ingest.UploadMetadata;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.testing.RecordingSleeper;
import com.witnyx.cloud.testing.TestTimestampAuthority;
import com.witnyx.cloud.testing.VerifyContainer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.io.File;
import java.io.IOException;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@code verify.sh} on real dossiers, in a clean {@code postgres:18} container without network (ruling 13).
 *
 * <p>The class builds the system side once: two system entries (one with a {@code body}, one with a
 * {@code manifest}) and an anchor over them and four other chains, from a test authority with a CA. Each test then
 * makes its own customer: a tenant with a deploy through {@code DeployRecorder} (its {@code metadata}, {@code sbom}
 * and {@code report} artefacts) and two more entries, anchored by an anchor of its own (unless the test wants none),
 * and writes its own dossier folder: every file, {@code SHA256SUMS}, a new {@code export} entry naming it, and the
 * tenant chain from seq 1 to that entry. A tenant per test keeps every entry before the export anchored, whatever
 * ran before. The clock stands in March 2024, so the authority's certificates expired long before today: the token
 * checks pass only because they use {@code -attime}.
 *
 * <p>Tests that change a file do it after the folder is written, so the change shows as a failure. Tests that need a
 * different but self-consistent dossier change the files before {@code SHA256SUMS} is made.
 */
class VerifyScriptTest extends DatabaseTest {

    private static final Instant T0 = Instant.parse("2024-03-01T09:00:00Z");
    private static final String GEN_TIME = "2024-03-01T09:00:00.000Z";
    /** The recorded time of every entry the class writes at {@link #T0}. */
    private static final String AT_T0 = "2024-03-01T09:00:00.000Z";
    private static final String ENVIRONMENT = "verify-script";
    private static final String LATER = ": export again after the next hourly anchor";
    /**
     * The last line of exit 0: what the anchors show, and what only the export entry binds, which is not yet
     * timestamped.
     */
    static final String ENTRIES_TIMESTAMPED = "entries timestamped: every entry before the export entry is covered "
            + "by an anchor whose token verified against your trust file, which shows when they existed, not who wrote "
            + "them; dossier.json, dossier.pdf, ledger/citations.txt, README-verify.md, verify.sh, the provider and "
            + "qualified lines of anchor.txt and the export entry itself are bound only by the export entry, which is "
            + "not yet timestamped";
    /** What the per-anchor line says of the provider and qualified lines, which nothing checks. */
    static final String NAMED = "; anchor.txt names provider verify-tsa, qualified true (not checked: compare the "
            + "signer's fingerprint above with the provider's published certificate)";
    /** Evidence times, as entries and anchor.txt write them. */
    static final DateTimeFormatter EVIDENCE_TIME =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    private static VerifyContainer box;
    private static Fixture fixture;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    EvidenceLog log;

    @Autowired
    ArtefactStore store;

    @Autowired
    MutableClock clock;

    @Autowired
    RecordingSleeper sleeper;

    @Autowired
    TenantDirectory directory;

    @Autowired
    ApiKeys keys;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    TenantScope scope;

    @TempDir
    Path temp;

    @BeforeAll
    static void startTheContainer() {
        box = VerifyContainer.start();
    }

    @AfterAll
    static void stopEverything() {
        if (fixture != null) {
            fixture.close();
        }
        if (box != null) {
            box.close();
        }
    }

    @BeforeEach
    void buildTheSystemSideOnce() throws Exception {
        clock.set(T0);
        if (fixture == null) {
            fixture = new Fixture();
        }
    }

    @Test
    void aRealDossierVerifiesWithTheVerifiersTrustFile() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        assertThat(result.output()).isEqualTo(String.join("\n", expected(customer, dossier, true)) + "\n");
        assertThat(result.exitCode()).isZero();
    }

    @Test
    void withoutATrustFileTheSameDossierIsOnlyConsistent() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));

        VerifyContainer.Result result = box.verify(dossier.folder());

        assertThat(result.output()).isEqualTo(String.join("\n", expected(customer, dossier, false)) + "\n");
        assertThat(result.exitCode()).isEqualTo(3);
    }

    @Test
    void aDossierWithoutAnAnchorIsNeverVerified() throws Exception {
        Customer customer = new Customer(false);
        Map<String, byte[]> files = files(customer);
        files.keySet().removeIf(path -> path.startsWith("anchors/"));
        files.put(DossierLayout.SYSTEM, new byte[0]);
        files.put(DossierLayout.CITATIONS, new byte[0]);
        Written dossier = write(customer, files);

        VerifyContainer.Result checked = box.verify(dossier.folder(), trustFile());
        VerifyContainer.Result alone = box.verify(dossier.folder());

        assertThat(checked.output()).isEqualTo(String.join("\n",
                "ok: SHA256SUMS lists 9 files, each with its SHA-256, and the folder holds no other file",
                "ok: evidence/entries.jsonl: tenant chain " + customer.chain + ", entries 1 to 4, each linked to the "
                        + "one before",
                "ok: the last entry (seq 4) is the export entry, and it names this SHA256SUMS",
                "ok: evidence/system.jsonl holds no system entries",
                "note: the dossier holds no anchor",
                "note: tenant chain: entries 1 to 3 were not yet timestamped when the dossier was made",
                "note: tenant chain: entry 4 is the export entry, which is never timestamped in its own dossier",
                "ok: artefacts: 3 files, each named by its SHA-256 and by an entry of evidence/entries.jsonl",
                "ok: ledger/citations.txt holds no citations",
                "dossier consistent; it holds no anchor, so none of its entries is timestamped" + LATER) + "\n");
        assertThat(checked.exitCode()).isEqualTo(4);
        assertThat(failures(alone)).isEmpty();
        assertThat(alone.exitCode()).isEqualTo(3);
    }

    @Test
    void tenantEntriesAfterTheLastAnchorAreNotVerified() throws Exception {
        Customer customer = new Customer(true);
        customer.appendUnanchored();
        customer.appendUnanchored();
        Written dossier = write(customer, files(customer));

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        assertThat(failures(result)).isEmpty();
        assertThat(result.output()).contains(
                "ok: tenant chain: entries 1 to 3 link to a leaf of an anchor whose token verified\n"
                        + firstTimestamped("tenant", 1, 3, AT_T0, AT_T0, customer.anchorId(), GEN_TIME) + "\n"
                        + "note: tenant chain: entries 4 to 5 were not yet timestamped when the dossier was made\n"
                        + "note: tenant chain: entry 6 is the export entry, which is never timestamped in its own "
                        + "dossier\n");
        assertThat(lastLine(result)).isEqualTo("dossier consistent; tenant entries 4 to 5 are not yet timestamped"
                + LATER);
        assertThat(result.exitCode()).isEqualTo(4);
    }

    @Test
    void aCitedSystemEntryNoAnchorCoversIsNotVerified() throws Exception {
        Customer customer = new Customer(true);
        Map<String, byte[]> files = files(customer);
        String lateSha256 = store.put(("late " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8));
        EvidenceEntry late = log.append(fixture.systemChain, EvidenceType.SOURCE_SNAPSHOT, Map.of(
                "source", "verify-script-test", "url", "http://127.0.0.1/feed.json", "validation", "ok"),
                List.of(new ArtefactRef("body", lateSha256)), "system");
        List<EvidenceEntry> system = new ArrayList<>(fixture.systemEntries);
        system.add(late);
        List<SightingRecord> sightings = new ArrayList<>(fixture.sightings);
        sightings.add(new SightingRecord("euvd", "EUVD-2024-12345", "observed", T0, false, null, lateSha256,
                late.seq(), "body", lateSha256));
        files.put(DossierLayout.SYSTEM, DossierLayout.jsonl(system));
        files.put(DossierLayout.CITATIONS, DossierLayout.citations(sightings));
        Written dossier = write(customer, files);

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        assertThat(failures(result)).isEmpty();
        assertThat(result.output()).contains(
                "ok: system chain: every entry up to seq " + fixture.systemLeafSeq
                        + " links to a leaf of an anchor whose token verified\n"
                        + firstTimestamped("system", fixture.systemEntries.getFirst().seq(), fixture.systemLeafSeq,
                                AT_T0, AT_T0, fixture.systemAnchor.id(), GEN_TIME) + "\n"
                        + "note: system chain: entry " + late.seq() + " was not yet timestamped when the dossier was "
                        + "made\n",
                "ok: ledger/citations.txt: 3 citations, each naming an artefact of its system entry\n");
        assertThat(lastLine(result)).isEqualTo("dossier consistent; system entry " + late.seq()
                + " is not yet timestamped" + LATER);
        assertThat(result.exitCode()).isEqualTo(4);
    }

    /**
     * A holder can rewrite entries and have them timestamped long after the times they claim. The token is genuine,
     * so the dossier still exits 0, but the notes put the entries' recorded times beside the time of the anchor that
     * first timestamps them. Here the dossier's one anchor is made 300 days after its entries were recorded.
     */
    @Test
    void anAnchorMadeLongAfterItsEntriesShowsInTheNotes() throws Exception {
        Instant later = T0.plus(Duration.ofDays(300));
        Customer customer = new Customer(true, later);
        Map<String, byte[]> files = files(customer);
        files.keySet().removeIf(path -> path.startsWith("anchors/" + fixture.systemAnchor.id() + "/"));
        files.put(DossierLayout.SYSTEM, new byte[0]);
        files.put(DossierLayout.CITATIONS, new byte[0]);
        Written dossier = write(customer, files);

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        String genTime = EVIDENCE_TIME.format(later);
        assertThat(genTime).isEqualTo("2024-12-26T09:00:00.000Z");
        assertThat(failures(result)).isEmpty();
        assertThat(result.output()).contains(
                "ok: anchor " + customer.anchorId() + ": the token signs the root at " + genTime
                        + ", checked against the trust file" + NAMED + "\n",
                "ok: tenant chain: entries 1 to 3 link to a leaf of an anchor whose token verified\n"
                        + "note: tenant chain: entries 1 to 3, recorded between 2024-03-01T09:00:00.000Z and "
                        + "2024-03-01T09:00:00.000Z, first timestamped in this dossier by anchor " + customer.anchorId()
                        + " at 2024-12-26T09:00:00.000Z\n"
                        + "note: tenant chain: entry 4 is the export entry, which is never timestamped in its own "
                        + "dossier\n");
        assertThat(result.output()).doesNotContain("note: system chain").doesNotContain(" was recorded at ");
        assertThat(lastLine(result)).isEqualTo(ENTRIES_TIMESTAMPED);
        assertThat(result.exitCode()).isZero();
    }

    /**
     * The re-review's forge: entries 1 and 3 recorded now, entry 2 recorded months before, and one fresh anchor over
     * seq 3. The range's note shows the earliest and the latest recorded time of all three entries, not those of its
     * ends, and entry 2 gets a note of its own for going back in time. Entry 3 is after entry 2, so it gets none. The
     * notes change no exit code.
     */
    @Test
    void anEntryRecordedBeforeTheOneBeforeItShowsInTheRangeAndInANoteOfItsOwn() throws Exception {
        Instant monthsBefore = Instant.parse("2024-01-01T09:00:00Z");
        Instant anchoredAt = T0.plus(Duration.ofMinutes(30));
        Customer customer = new Customer(true, anchoredAt, monthsBefore);
        Map<String, byte[]> files = files(customer);
        files.keySet().removeIf(path -> path.startsWith("anchors/" + fixture.systemAnchor.id() + "/"));
        files.put(DossierLayout.SYSTEM, new byte[0]);
        files.put(DossierLayout.CITATIONS, new byte[0]);
        Written dossier = write(customer, files);

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        assertThat(failures(result)).isEmpty();
        assertThat(result.output()).contains(
                "ok: tenant chain: entries 1 to 3 link to a leaf of an anchor whose token verified\n"
                        + "note: tenant chain: entries 1 to 3, recorded between 2024-01-01T09:00:00.000Z and "
                        + "2024-03-01T09:00:00.000Z, first timestamped in this dossier by anchor " + customer.anchorId()
                        + " at 2024-03-01T09:30:00.000Z\n"
                        + recordedBefore("tenant", 2, "2024-01-01T09:00:00.000Z", AT_T0) + "\n"
                        + "note: tenant chain: entry 4 is the export entry, which is never timestamped in its own "
                        + "dossier\n");
        assertThat(result.output().lines().filter(line -> line.contains(" was recorded at "))).hasSize(1);
        assertThat(lastLine(result)).isEqualTo(ENTRIES_TIMESTAMPED);
        assertThat(result.exitCode()).isZero();
    }

    /**
     * Within a run of system entries, an entry recorded before the entry just before it gets the same note, after the
     * system chain's other notes of which anchor first timestamps what, and changes no exit code.
     */
    @Test
    void aSystemEntryRecordedBeforeTheOneBeforeItInItsRunShowsInANote() throws Exception {
        Customer customer = new Customer(true);
        Map<String, byte[]> files = files(customer);
        String sha256 = store.put(("stepped back " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8));
        Map<String, Object> subject = Map.of(
                "source", "verify-script-test", "url", "http://127.0.0.1/feed.json", "validation", "ok");
        EvidenceEntry before = log.append(fixture.systemChain, EvidenceType.SOURCE_SNAPSHOT, subject,
                List.of(new ArtefactRef("body", sha256)), "system");
        clock.set(T0.minus(Duration.ofDays(1)));
        EvidenceEntry stepped = log.append(fixture.systemChain, EvidenceType.SOURCE_SNAPSHOT, subject,
                List.of(new ArtefactRef("body", sha256)), "system");
        clock.set(T0);
        assertThat(stepped.seq()).isEqualTo(before.seq() + 1);
        List<EvidenceEntry> system = new ArrayList<>(fixture.systemEntries);
        system.add(before);
        system.add(stepped);
        files.put(DossierLayout.SYSTEM, DossierLayout.jsonl(system));
        Written dossier = write(customer, files);

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        assertThat(failures(result)).isEmpty();
        assertThat(result.output()).contains(
                "ok: system chain: every entry up to seq " + fixture.systemLeafSeq
                        + " links to a leaf of an anchor whose token verified\n"
                        + firstTimestamped("system", fixture.systemEntries.getFirst().seq(), fixture.systemLeafSeq,
                                AT_T0, AT_T0, fixture.systemAnchor.id(), GEN_TIME) + "\n"
                        + recordedBefore("system", stepped.seq(), "2024-02-29T09:00:00.000Z", AT_T0) + "\n"
                        + "note: system chain: entries " + before.seq() + " to " + stepped.seq() + " were not yet "
                        + "timestamped when the dossier was made\n");
        assertThat(result.output().lines().filter(line -> line.contains(" was recorded at "))).hasSize(1);
        assertThat(lastLine(result)).isEqualTo("dossier consistent; system entries " + before.seq() + " to "
                + stepped.seq() + " are not yet timestamped" + LATER);
        assertThat(result.exitCode()).isEqualTo(4);
    }

    @Test
    void theFingerprintsAreThoseOfTheCertificates() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));

        List<String> lines = box.verify(dossier.folder(), trustFile()).output().lines().toList();

        assertThat(lines)
                .contains("note: anchor " + customer.anchorId() + ": token signer: SHA-256 fingerprint "
                        + fingerprint(fixture.authority.certificate()) + ", subject " + TestTimestampAuthority.SUBJECT)
                .contains("note: anchor " + customer.anchorId() + ": trust.pem certificate 1: SHA-256 fingerprint "
                        + fingerprint(fixture.authority.caCertificate()) + ", subject "
                        + TestTimestampAuthority.CA_SUBJECT);
        VerifyContainer.Result openssl = box.run("sh", "-c", "openssl x509 -in \"$0\" -noout -fingerprint -sha256",
                box.copy(trustFile()));
        assertThat(openssl.output().strip())
                .isEqualToIgnoringCase("sha256 Fingerprint=" + fingerprint(fixture.authority.caCertificate()));
    }

    @Test
    void aForgersCertificateChainIsConsistentButFailsAgainstTheVerifiersTrustFile() throws Exception {
        Customer customer = new Customer(true);
        Map<String, byte[]> files = files(customer);
        String forgersRoot;
        try (TestTimestampAuthority forger = TestTimestampAuthority.startWithCa(clock)) {
            forgersRoot = fingerprint(forger.caCertificate());
            TimestampResult forged = client(forger, "verify-tsa").timestamp(Hex.parse(customer.anchor.root()));
            byte[] forgedTrust = pem(forger.caCertificate());
            AnchorRecord claimed = new AnchorRecord(customer.anchorId(), customer.anchor.root(),
                    customer.anchor.treeSize(), customer.anchor.provider(), true, forged.genTime(),
                    Sha256.hex(forged.tokenDer()), Sha256.hex(forgedTrust), customer.anchor.leaves());
            files.put(anchorFile(customer.anchorId(), DossierLayout.ANCHOR_TEXT), DossierLayout.anchorText(claimed));
            files.put(anchorFile(customer.anchorId(), DossierLayout.TOKEN), forged.tokenDer());
            files.put(anchorFile(customer.anchorId(), DossierLayout.TRUST), forgedTrust);
        }
        Written dossier = write(customer, files);

        VerifyContainer.Result alone = box.verify(dossier.folder());
        VerifyContainer.Result checked = box.verify(dossier.folder(), trustFile());

        assertThat(failures(alone)).isEmpty();
        assertThat(alone.exitCode()).isEqualTo(3);
        // The forger copied the names; only the fingerprint tells the certificates apart.
        assertThat(alone.output()).contains("note: anchor " + customer.anchorId()
                + ": trust.pem certificate 1: SHA-256 fingerprint " + forgersRoot + ", subject "
                + TestTimestampAuthority.CA_SUBJECT + "\n");
        assertThat(forgersRoot).isNotEqualTo(fingerprint(fixture.authority.caCertificate()));
        assertThat(failures(checked)).containsExactly("FAILED: anchor " + customer.anchorId()
                + ": the token does not verify for the root at gen-time against the trust file");
        assertFailed(checked);
    }

    @Test
    void itRunsFromAnyFolderWithRelativePaths() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));
        String copy = box.copy(dossier.folder()).substring("/copies/".length());
        String trust = box.copy(trustFile()).substring("/copies/".length());

        // From /copies: the script, the trust file and the folder all as relative paths.
        VerifyContainer.Result result = box.run("sh", "-c",
                "cd /copies && sh \"$0\"/verify.sh -t \"$1\" \"$0\" 2>&1", copy, trust);

        assertThat(lastLine(result)).isEqualTo(ENTRIES_TIMESTAMPED);
        assertThat(result.exitCode()).isZero();
    }

    /**
     * Forgers' paths, each in a copy of one dossier, all checked in one run of the container. A copy that a forger
     * would make self-consistent gets a new {@code SHA256SUMS} and an export entry naming it ({@link #resum}); each
     * fails with its own line, and every line of every run is an {@code ok:}, {@code FAILED:} or {@code note:} line
     * before the verdict. Three copies show what still passes: one without artefacts, one whose
     * {@code dossier.json} was rewritten, and one whose {@code anchor.txt} names another provider, not qualified; the
     * exit-0 line says that the last two are bound only by the export entry. The script runs as a user that is not
     * root, so a folder of mode 000 cannot be read.
     */
    @Test
    void eachForgersPathFailsWithItsOwnLine() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));
        Path cases = Files.createDirectories(temp.resolve("cases"));
        long anchor = customer.anchorId();
        String anchorText = anchorFile(anchor, DossierLayout.ANCHOR_TEXT);
        String nul = String.valueOf((char) 0) + "{\"forged\":2}";
        String cr = String.valueOf((char) 13) + "{\"forged\":2}";

        variant(dossier, cases, "untouched");
        // An anchored line of each chain file: the tenant's leaf (line 3) and the system leaf (line 2).
        appendToLine(variant(dossier, cases, "nul-in-entries").resolve(DossierLayout.ENTRIES), 3, nul);
        appendToLine(variant(dossier, cases, "cr-in-entries").resolve(DossierLayout.ENTRIES), 3, cr);
        Path nulInSystem = variant(dossier, cases, "nul-in-system");
        appendToLine(nulInSystem.resolve(DossierLayout.SYSTEM), 2, nul);
        resum(nulInSystem);
        Path crInSystem = variant(dossier, cases, "cr-in-system");
        appendToLine(crInSystem.resolve(DossierLayout.SYSTEM), 2, cr);
        resum(crInSystem);
        // A link and a name holding a newline are made inside the container.
        variant(dossier, cases, "symlink");
        variant(dossier, cases, "newline-name");
        Path unsafe = variant(dossier, cases, "unsafe-sums-line");
        Files.writeString(unsafe.resolve(DossierLayout.CHECKSUMS), "a".repeat(64) + "  ../outside\n",
                StandardOpenOption.APPEND);
        seal(unsafe);
        Path duplicate = variant(dossier, cases, "duplicate-sums-line");
        String firstSum = Files.readAllLines(duplicate.resolve(DossierLayout.CHECKSUMS)).getFirst();
        Files.writeString(duplicate.resolve(DossierLayout.CHECKSUMS), firstSum + "\n", StandardOpenOption.APPEND);
        seal(duplicate);
        Path shortRun = variant(dossier, cases, "short-system-run");
        List<EvidenceEntry> withEarlier = new ArrayList<>(List.of(fixture.earlier));
        withEarlier.addAll(fixture.systemEntries);
        Files.write(shortRun.resolve(DossierLayout.SYSTEM), DossierLayout.jsonl(withEarlier));
        resum(shortRun);
        Path outsideTree = variant(dossier, cases, "index-out-of-tree");
        replaceInFile(outsideTree.resolve(anchorText), " 3 " + customer.anchor.leaves().getFirst().entryHash() + " "
                + customer.anchor.leaves().getFirst().index() + "\n", " 3 "
                + customer.anchor.leaves().getFirst().entryHash() + " " + customer.anchor.treeSize() + "\n");
        resum(outsideTree);
        Path forms = variant(dossier, cases, "gen-time-forms-differ");
        replaceInFile(forms.resolve(anchorText), " " + GEN_TIME + "\n", " 2024-03-01T09:00:01.000Z\n");
        resum(forms);
        Path renamed = variant(dossier, cases, "anchor-folder-name");
        Files.move(renamed.resolve("anchors/" + anchor), renamed.resolve("anchors/" + anchor + "a"));
        resum(renamed);
        // Two chains besides the tenant's in the anchors, and no system entries to say which is the system's.
        AnchorRecord threeChains = fixture.everyLeaf.record(anchor,
                List.of(customer.chain, customer.others.get(0), customer.others.get(1)));
        List<Long> foreign = threeChains.leaves().stream().filter(leaf -> leaf.chain() != customer.chain)
                .sorted(Comparator.comparingInt(LeafRecord::index)).map(LeafRecord::chain).toList();
        assertThat(foreign).hasSize(2);
        Path third = variant(dossier, cases, "third-chain");
        Files.write(third.resolve(DossierLayout.SYSTEM), new byte[0]);
        Files.write(third.resolve(DossierLayout.CITATIONS), new byte[0]);
        deleteTree(third.resolve("anchors/" + fixture.systemAnchor.id()));
        Files.write(third.resolve(anchorText), DossierLayout.anchorText(threeChains));
        resum(third);
        Path besideSystem = variant(dossier, cases, "third-chain-beside-system");
        Files.write(besideSystem.resolve(anchorText), DossierLayout.anchorText(
                fixture.everyLeaf.record(anchor, List.of(customer.chain, customer.others.getFirst()))));
        resum(besideSystem);
        // The export entry, the one line no anchor covers, rewritten to name an artefact of the forger's.
        Path exportArtefact = variant(dossier, cases, "export-artefact");
        byte[] forged = "forged report\n".getBytes(StandardCharsets.US_ASCII);
        String forgedSha256 = Sha256.hex(forged);
        Files.write(exportArtefact.resolve(DossierLayout.artefactPath(forgedSha256)), forged);
        rewriteExportLine(exportArtefact, Pattern.quote("\"artefacts\":[]"),
                "\"artefacts\":[{\"name\":\"report\",\"sha256\":\"" + forgedSha256 + "\"}]");
        resum(exportArtefact);
        // The export entry's recordedAt, not in the fixed form uuuu-MM-ddTHH:mm:ss.SSSZ that keeps string order time
        // order: the line is not a canonical entry.
        rewriteExportLine(variant(dossier, cases, "recorded-without-millis"), Pattern.quote("\"recordedAt\":\""
                + AT_T0 + "\""), "\"recordedAt\":\"2024-03-01T09:00:00Z\"");
        rewriteExportLine(variant(dossier, cases, "recorded-short-month"), Pattern.quote("\"recordedAt\":\""
                + AT_T0 + "\""), "\"recordedAt\":\"2024-3-01T09:00:00.000Z\"");
        // A seq far beyond the lines the file holds: the notes look only at the entries held, so the script still
        // ends at once.
        rewriteExportLine(variant(dossier, cases, "huge-export-seq"), Pattern.quote("\"seq\":4,"),
                "\"seq\":900000000000,");
        // A chain or seq of more than 15 digits is not exact in awk's numbers (from 2^53 on, s + 1 == s): such a line
        // is not a canonical entry, so no loop can stall on it. One system line alone makes a run of its own.
        String systemLine = Files.readAllLines(dossier.folder().resolve(DossierLayout.SYSTEM)).getLast();
        for (String seq : List.of("9007199254740992", "100000000000000000000")) {
            Path longSystemSeq = variant(dossier, cases, "system-seq-" + seq.length() + "-digits");
            String forgedLine = systemLine.replace("\"seq\":" + fixture.systemLeafSeq + ",", "\"seq\":" + seq + ",");
            assertThat(forgedLine).isNotEqualTo(systemLine);
            Files.writeString(longSystemSeq.resolve(DossierLayout.SYSTEM), forgedLine + "\n", StandardOpenOption.APPEND);
            resum(longSystemSeq);
        }
        rewriteExportLine(variant(dossier, cases, "tenant-seq-16-digits"), Pattern.quote("\"seq\":4,"),
                "\"seq\":9007199254740992,");
        // anchor.txt: a leaf seq of 16 digits; a tree size past 64 bits and one with a leading zero, which shell
        // arithmetic cannot take.
        String tenantLeaf = " 3 " + customer.anchor.leaves().getFirst().entryHash() + " "
                + customer.anchor.leaves().getFirst().index() + "\n";
        Path longLeafSeq = variant(dossier, cases, "leaf-seq-16-digits");
        replaceInFile(longLeafSeq.resolve(anchorText), tenantLeaf, tenantLeaf.replace(" 3 ", " 9007199254740992 "));
        resum(longLeafSeq);
        Path hugeTree = variant(dossier, cases, "tree-size-21-digits");
        replaceInFile(hugeTree.resolve(anchorText), "\ntree-size " + customer.anchor.treeSize() + "\n",
                "\ntree-size 100000000000000000000\n");
        resum(hugeTree);
        Path octalTree = variant(dossier, cases, "tree-size-leading-zero");
        replaceInFile(octalTree.resolve(anchorText), "\ntree-size " + customer.anchor.treeSize() + "\n",
                "\ntree-size 08\n");
        resum(octalTree);
        Path noArtefacts = variant(dossier, cases, "no-artefacts");
        deleteTree(noArtefacts.resolve("artefacts"));
        resum(noArtefacts);
        Path editedJson = variant(dossier, cases, "edited-json");
        Files.writeString(editedJson.resolve(DossierLayout.JSON), "{\"dossier\":2}\n");
        resum(editedJson);
        // anchor.txt's provider and qualified lines, which no anchor binds, changed.
        Path relabelled = variant(dossier, cases, "relabelled-provider");
        replaceInFile(relabelled.resolve(anchorText), "provider verify-tsa\nqualified true\n",
                "provider other-tsa\nqualified false\n");
        resum(relabelled);
        // Files that layout v1 always holds, removed.
        Path noPdf = variant(dossier, cases, "no-pdf");
        Files.delete(noPdf.resolve(DossierLayout.PDF));
        resum(noPdf);
        Path noCitations = variant(dossier, cases, "no-citations");
        Files.delete(noCitations.resolve(DossierLayout.CITATIONS));
        resum(noCitations);
        Path noSystem = variant(dossier, cases, "no-system");
        Files.delete(noSystem.resolve(DossierLayout.SYSTEM));
        Files.write(noSystem.resolve(DossierLayout.CITATIONS), new byte[0]);
        deleteTree(noSystem.resolve("anchors/" + fixture.systemAnchor.id()));
        resum(noSystem);
        // A folder that cannot be read: made inside the container, of mode 000, inside artefacts/.
        variant(dossier, cases, "unreadable-folder");

        Map<String, VerifyContainer.Result> results = verifyEach(cases, "ln -s /etc/passwd \"$0\"/symlink/link && "
                + "printf x > \"$0\"/newline-name/'a" + "\n" + "b' && mkdir \"$0\"/unreadable-folder/artefacts/locked "
                + "&& chmod 000 \"$0\"/unreadable-folder/artefacts/locked");

        assertThat(results).hasSize(32);
        results.forEach((name, result) -> {
            List<String> lines = result.output().lines().toList();
            assertThat(lines.subList(0, lines.size() - 1)).as(name).allMatch(line -> line.startsWith("ok: ")
                    || line.startsWith("FAILED: ") || line.startsWith("note: "));
        });
        String failed = "FAILED: anchor " + anchor + ": ";
        assertPassed(results.get("untouched"));
        // The script reads a copy with each control byte written as "?", so a NUL hides nothing from any awk (macOS's
        // drops what follows one): the line then fails like one holding a carriage return.
        for (String name : List.of("nul-in-entries", "cr-in-entries")) {
            assertFailedWith(results.get(name),
                    "FAILED: evidence/entries.jsonl holds a control character",
                    "FAILED: evidence/entries.jsonl line 3 is not a canonical evidence entry",
                    "FAILED: evidence/entries.jsonl line 4: prev is not the SHA-256 of line 3",
                    failed + "the leaf for chain " + customer.chain + " seq 3 names entry 3 of evidence/entries.jsonl, "
                            + "which is missing");
        }
        for (String name : List.of("nul-in-system", "cr-in-system")) {
            assertFailedWith(results.get(name),
                    "FAILED: evidence/system.jsonl holds a control character",
                    "FAILED: evidence/system.jsonl line 2 is not a canonical evidence entry",
                    "FAILED: ledger/citations.txt line 1: system seq " + fixture.systemLeafSeq
                            + " is not in evidence/system.jsonl");
        }
        assertFailedWith(results.get("symlink"), "FAILED: link is neither a file nor a folder");
        assertFailedWith(results.get("newline-name"), "FAILED: a?b is in the folder but not listed in SHA256SUMS");
        assertFailedWith(results.get("unsafe-sums-line"), "FAILED: SHA256SUMS line 16 is not \"<sha256>  <path>\" "
                + "with a safe path");
        assertFailedWith(results.get("duplicate-sums-line"), "FAILED: SHA256SUMS lists README-verify.md twice");
        assertFailedWith(results.get("short-system-run"), "FAILED: evidence/system.jsonl: entry "
                + fixture.earlier.seq() + " does not link to a leaf of an anchor whose token verified");
        assertFailedWith(results.get("index-out-of-tree"), failed + "anchor.txt is not in the anchor format");
        assertFailedWith(results.get("gen-time-forms-differ"), failed + "the two forms of gen-time in anchor.txt "
                + "differ");
        assertFailedWith(results.get("anchor-folder-name"), "FAILED: anchors/" + anchor + "a is not an anchor folder");
        assertFailedWith(results.get("third-chain"), failed + "it has a leaf for chain " + foreign.get(1)
                + ", which this dossier does not hold");
        assertFailedWith(results.get("third-chain-beside-system"), failed + "it has a leaf for chain "
                + customer.others.getFirst() + ", which this dossier does not hold");
        assertFailedWith(results.get("export-artefact"),
                "FAILED: the export entry names artefacts, which it must not",
                "FAILED: " + DossierLayout.artefactPath(forgedSha256) + ": no entry before the export entry names it");
        for (String name : List.of("recorded-without-millis", "recorded-short-month")) {
            assertFailedWith(results.get(name),
                    "FAILED: evidence/entries.jsonl line 4 is not a canonical evidence entry",
                    "FAILED: the last entry of evidence/entries.jsonl is not an export entry");
        }
        assertFailedWith(results.get("huge-export-seq"),
                "FAILED: evidence/entries.jsonl line 4 has seq 900000000000; expected 4");
        for (String name : List.of("system-seq-16-digits", "system-seq-21-digits")) {
            assertFailedWith(results.get(name), "FAILED: evidence/system.jsonl line 3 is not a canonical evidence entry");
        }
        assertFailedWith(results.get("tenant-seq-16-digits"),
                "FAILED: evidence/entries.jsonl line 4 is not a canonical evidence entry",
                "FAILED: the last entry of evidence/entries.jsonl is not an export entry");
        for (String name : List.of("leaf-seq-16-digits", "tree-size-21-digits", "tree-size-leading-zero")) {
            assertFailedWith(results.get(name), failed + "anchor.txt is not in the anchor format");
        }
        assertPassed(results.get("no-artefacts"));
        assertThat(results.get("no-artefacts").output()).contains("ok: artefacts: 0 files, each named by its "
                + "SHA-256 and by an entry of evidence/entries.jsonl\n");
        assertPassed(results.get("edited-json"));
        // The token still verifies: the changed lines are printed as what anchor.txt names, not as checked.
        assertPassed(results.get("relabelled-provider"));
        assertThat(results.get("relabelled-provider").output()).contains("ok: anchor " + anchor
                + ": the token signs the root at " + GEN_TIME + ", checked against the trust file; anchor.txt names "
                + "provider other-tsa, qualified false (not checked: compare the signer's fingerprint above with the "
                + "provider's published certificate)\n");
        assertFailedWith(results.get("no-pdf"), "FAILED: dossier.pdf is missing");
        assertFailedWith(results.get("no-citations"), "FAILED: ledger/citations.txt is missing");
        assertFailedWith(results.get("no-system"), "FAILED: evidence/system.jsonl is missing");
        // As a user who cannot read the folder (not root): find's own messages never show.
        assertFailedWith(results.get("unreadable-folder"),
                "FAILED: the folder could not be read in full",
                "FAILED: the artefacts folder could not be read in full");
        assertThat(results.get("unreadable-folder").output()).doesNotContain("find:").doesNotContain("Permission");
    }

    @Test
    void aFlippedByteInAnArtefactFails() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));
        String artefact = DossierLayout.artefactPath(customer.artefacts.getFirst());
        flip(dossier.folder().resolve(artefact), 0);

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        assertThat(failures(result)).containsExactly(
                "FAILED: " + artefact + " does not match its line in SHA256SUMS",
                "FAILED: " + artefact + ": its content does not match its name");
        assertFailed(result);
    }

    @ParameterizedTest
    @ValueSource(strings = {DossierLayout.JSON, DossierLayout.PDF, DossierLayout.README, DossierLayout.SCRIPT})
    void aFlippedByteInAFileOnlySha256SumsCoversFails(String path) throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));
        Path file = dossier.folder().resolve(path);
        // The script's second line is a comment, so a changed script still runs.
        int offset = path.equals(DossierLayout.SCRIPT) ? Files.readString(file).indexOf("checks one dossier") : 3;
        flip(file, offset);

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        assertThat(failures(result)).containsExactly("FAILED: " + path + " does not match its line in SHA256SUMS");
        assertFailed(result);
    }

    @Test
    void aFlippedByteInTheTokenFails() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));
        String token = anchorFile(customer.anchorId(), DossierLayout.TOKEN);
        // The last byte of the token is the last byte of its signature.
        flip(dossier.folder().resolve(token), (int) Files.size(dossier.folder().resolve(token)) - 1);

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        String anchor = "FAILED: anchor " + customer.anchorId() + ": ";
        assertThat(failures(result)).containsExactly(
                "FAILED: " + token + " does not match its line in SHA256SUMS",
                anchor + "token.tsr is not the token that anchor.txt names",
                anchor + "the token does not verify for the root at gen-time against the trust file");
        assertThat(result.output()).contains("note: anchor " + customer.anchorId()
                + ": the token's signer cannot be identified; certificate carried by the token 1: SHA-256 fingerprint ");
        assertFailed(result);
    }

    @Test
    void aFlippedByteInTheCertificateChainFails() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));
        String trust = anchorFile(customer.anchorId(), DossierLayout.TRUST);
        // The first character of the base64 text: the certificate no longer reads.
        flip(dossier.folder().resolve(trust), Files.readString(dossier.folder().resolve(trust)).indexOf('\n') + 1);

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        assertThat(failures(result)).containsExactly(
                "FAILED: " + trust + " does not match its line in SHA256SUMS",
                "FAILED: anchor " + customer.anchorId()
                        + ": trust.pem is not the certificate chain that anchor.txt names");
        assertFailed(result);
    }

    @Test
    void aFlippedByteInTheAnchorsRootFails() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));
        String text = anchorFile(customer.anchorId(), DossierLayout.ANCHOR_TEXT);
        flipDigitOfLine(dossier.folder().resolve(text), "root ");

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        String anchor = "FAILED: anchor " + customer.anchorId() + ": ";
        assertThat(failures(result)).containsExactly(
                "FAILED: " + text + " does not match its line in SHA256SUMS",
                anchor + "the proof of the leaf for chain " + customer.chain + " seq 3 does not lead to the root",
                anchor + "the token does not verify for the root at gen-time against the trust file");
        assertFailed(result);
    }

    @Test
    void aFlippedByteInAProofFails() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));
        // The system anchor's first proof line belongs to its one leaf in the dossier, the system chain's.
        String text = anchorFile(fixture.systemAnchor.id(), DossierLayout.ANCHOR_TEXT);
        flipDigitOfLine(dossier.folder().resolve(text), "proof ");

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        assertThat(failures(result)).containsExactly(
                "FAILED: " + text + " does not match its line in SHA256SUMS",
                "FAILED: anchor " + fixture.systemAnchor.id() + ": the proof of the leaf for chain "
                        + fixture.systemChain + " seq " + fixture.systemLeafSeq + " does not lead to the root");
        assertFailed(result);
    }

    @Test
    void aFlippedByteInATenantEntryFails() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));
        Path entries = dossier.folder().resolve(DossierLayout.ENTRIES);
        List<String> lines = Files.readAllLines(entries);
        int secondLine = lines.getFirst().length() + 1;
        // A letter inside the subject of seq 2, which an anchor covers.
        flip(entries, secondLine + lines.get(1).indexOf("\"subject\":{\"") + 13);

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        assertThat(failures(result)).containsExactly(
                "FAILED: evidence/entries.jsonl line 3: prev is not the SHA-256 of line 2");
        assertFailed(result);
    }

    @Test
    void aRemovedTenantEntryFails() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));
        Path entries = dossier.folder().resolve(DossierLayout.ENTRIES);
        List<String> lines = new ArrayList<>(Files.readAllLines(entries));
        lines.remove(1);
        Files.writeString(entries, String.join("\n", lines) + "\n");

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        assertThat(failures(result)).containsExactly(
                "FAILED: evidence/entries.jsonl line 2: prev is not the SHA-256 of line 1",
                "FAILED: evidence/entries.jsonl line 2 has seq 3; expected 2");
        assertFailed(result);
    }

    @Test
    void aFlippedByteInASystemEntryFails() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));
        Path system = dossier.folder().resolve(DossierLayout.SYSTEM);
        flip(system, Files.readAllLines(system).getFirst().indexOf("\"subject\":{\"") + 13);

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        assertThat(failures(result)).containsExactly(
                "FAILED: evidence/system.jsonl does not match its line in SHA256SUMS",
                "FAILED: evidence/system.jsonl line 2 (seq " + fixture.systemLeafSeq
                        + "): prev is not the SHA-256 of the line before");
        assertFailed(result);
    }

    @Test
    void aFlippedByteInACitationFails() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));
        Path citations = dossier.folder().resolve(DossierLayout.CITATIONS);
        String first = Files.readAllLines(citations).getFirst();
        // The first line is the cisa-kev sighting, cited by its manifest. Flip a digit of the manifest's hash.
        String manifest = first.substring(first.lastIndexOf(' ') + 1);
        flip(citations, first.lastIndexOf(' ') + 1 + firstDigit(manifest));

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        assertThat(first).startsWith("cisa-kev ");
        assertThat(failures(result)).containsExactly(
                "FAILED: ledger/citations.txt does not match its line in SHA256SUMS",
                "FAILED: ledger/citations.txt line 1: system entry " + fixture.systemLeafSeq
                        + " has no manifest artefact with that SHA-256");
        assertFailed(result);
    }

    @Test
    void aFlippedByteInSha256SumsFails() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));
        Path sums = dossier.folder().resolve(DossierLayout.CHECKSUMS);
        String first = Files.readAllLines(sums).getFirst();
        flip(sums, firstDigit(first));

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        assertThat(first).endsWith("  " + DossierLayout.README);
        assertThat(failures(result)).containsExactly(
                "FAILED: README-verify.md does not match its line in SHA256SUMS",
                "FAILED: the export entry names another SHA256SUMS");
        assertFailed(result);
    }

    @Test
    void anUnlistedFileFails() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));
        Files.writeString(dossier.folder().resolve("notes.txt"), "added later\n");

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        assertThat(failures(result)).containsExactly("FAILED: notes.txt is in the folder but not listed in SHA256SUMS");
        assertFailed(result);
    }

    @Test
    void aCitationOfASystemEntryTheDossierDoesNotHoldFails() throws Exception {
        Customer customer = new Customer(true);
        Map<String, byte[]> files = files(customer);
        long absent = fixture.systemEntries.getFirst().seq() - 1;
        List<SightingRecord> sightings = new ArrayList<>(fixture.sightings);
        sightings.add(new SightingRecord("osv", "GHSA-2222-3333-4444", "observed", T0, false, null,
                fixture.bodySha256, absent, "body", fixture.bodySha256));
        files.put(DossierLayout.CITATIONS, DossierLayout.citations(sightings));
        Written dossier = write(customer, files);
        List<String> lines = Files.readAllLines(dossier.folder().resolve(DossierLayout.CITATIONS));
        int line = lines.indexOf(lines.stream().filter(each -> each.contains("GHSA-2222")).findFirst().orElseThrow());

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        assertThat(failures(result)).containsExactly("FAILED: ledger/citations.txt line " + (line + 1)
                + ": system seq " + absent + " is not in evidence/system.jsonl");
        assertFailed(result);
    }

    @Test
    void anAnchorWithoutACertificateChainIsCheckedOnlyWithATrustFile() throws Exception {
        Customer customer = new Customer(true);
        Map<String, byte[]> files = files(customer);
        AnchorRecord anchor = customer.anchor;
        AnchorRecord withoutTrust = new AnchorRecord(anchor.id(), anchor.root(), anchor.treeSize(),
                anchor.provider(), true, anchor.genTime(), anchor.token(), null, anchor.leaves());
        files.put(anchorFile(anchor.id(), DossierLayout.ANCHOR_TEXT), DossierLayout.anchorText(withoutTrust));
        files.remove(anchorFile(anchor.id(), DossierLayout.TRUST));
        Written dossier = write(customer, files);

        VerifyContainer.Result checked = box.verify(dossier.folder(), trustFile());
        VerifyContainer.Result alone = box.verify(dossier.folder());

        assertThat(failures(checked)).isEmpty();
        assertThat(checked.output()).contains("ok: anchor " + anchor.id() + ": the token signs the root at "
                + GEN_TIME + ", checked against the trust file" + NAMED + "\n");
        assertThat(lastLine(checked)).isEqualTo(ENTRIES_TIMESTAMPED);
        assertThat(checked.exitCode()).isZero();
        assertThat(failures(alone)).containsExactly("FAILED: anchor " + anchor.id()
                + ": no certificate chain is stored with this anchor, so without -t its token cannot be checked");
        assertThat(alone.exitCode()).isEqualTo(1);
    }

    @Test
    void aTokenCheckedAtAnotherTimeFails() throws Exception {
        Customer customer = new Customer(true);
        Map<String, byte[]> files = files(customer);
        AnchorRecord anchor = customer.anchor;
        // Two days before the clock: before the authority's certificates were valid.
        AnchorRecord early = new AnchorRecord(anchor.id(), anchor.root(), anchor.treeSize(), anchor.provider(), true,
                T0.minus(Duration.ofDays(2)), anchor.token(), anchor.trust(), anchor.leaves());
        files.put(anchorFile(anchor.id(), DossierLayout.ANCHOR_TEXT), DossierLayout.anchorText(early));
        Written dossier = write(customer, files);

        VerifyContainer.Result result = box.verify(dossier.folder(), trustFile());

        String failed = "FAILED: anchor " + anchor.id() + ": ";
        assertThat(failures(result)).containsExactly(
                failed + "gen-time in anchor.txt is not the time in token.tsr",
                failed + "the token does not verify for the root at gen-time against the trust file");
        assertFailed(result);
    }

    @Test
    void wrongArgumentsExitWithTwo() throws Exception {
        Customer customer = new Customer(true);
        Written dossier = write(customer, files(customer));
        String copy = box.copy(dossier.folder());
        String usage = "usage: sh verify.sh [-t TRUSTFILE] [FOLDER]\n";

        assertThat(script(copy, "-x")).isEqualTo(new VerifyContainer.Result(2, usage));
        assertThat(script(copy, "-t")).isEqualTo(new VerifyContainer.Result(2, usage));
        assertThat(script(copy, copy, copy)).isEqualTo(new VerifyContainer.Result(2, usage));
        assertThat(script(copy, "-t", "/no/such/trust.pem")).isEqualTo(new VerifyContainer.Result(2,
                "cannot verify: the trust file given with -t cannot be read\n"));
        assertThat(script(copy, "-t", copy + "/" + DossierLayout.JSON)).isEqualTo(new VerifyContainer.Result(2,
                "cannot verify: the trust file given with -t holds no PEM certificate\n"));
    }

    @Test
    void aFolderThatIsNotADossierExitsWithTwo() throws Exception {
        Path folder = Files.createDirectories(temp.resolve("not-a-dossier"));
        Files.write(folder.resolve(DossierLayout.SCRIPT), DossierLayout.verifyScript());

        VerifyContainer.Result result = box.verify(folder, trustFile());

        assertThat(result).isEqualTo(new VerifyContainer.Result(2,
                "cannot verify: SHA256SUMS is missing, so this folder is not a dossier\n"));
    }

    @Test
    void aMissingToolExitsWithTwo() throws Exception {
        Customer customer = new Customer(true);
        String copy = box.copy(write(customer, files(customer)).folder());
        // Every tool the script needs but openssl, on a PATH of its own.
        box.run("sh", "-c", "mkdir -p /no-openssl && for tool in awk cat cut find grep mkdir rm sed sort tr xargs; "
                + "do ln -sf \"$(command -v \"$tool\")\" /no-openssl/\"$tool\"; done");

        VerifyContainer.Result result = box.run("env", "PATH=/no-openssl", "/bin/sh", copy + "/verify.sh");

        assertThat(result).isEqualTo(new VerifyContainer.Result(2,
                "cannot verify: the tool openssl is not installed\n"));
    }

    @Test
    void anOpensslOlderThanThreeExitsWithTwo() throws Exception {
        Customer customer = new Customer(true);
        String copy = box.copy(write(customer, files(customer)).folder());
        box.run("sh", "-c", "mkdir -p /libressl && printf '#!/bin/sh\\necho LibreSSL 3.3.6\\n' > /libressl/openssl "
                + "&& chmod +x /libressl/openssl");

        VerifyContainer.Result result = box.run("sh", "-c", "PATH=/libressl:$PATH sh \"$0\"/verify.sh", copy);

        assertThat(result).isEqualTo(new VerifyContainer.Result(2, "cannot verify: OpenSSL 3.0 or later is needed\n"));
    }

    /** The lines of the passing run: with the trust file (exit 0), or without it (exit 3). */
    private static List<String> expected(Customer customer, Written dossier, boolean trustFile) throws Exception {
        Fixture f = fixture;
        long last = dossier.exportSeq();
        List<String> lines = new ArrayList<>(List.of(
                "ok: SHA256SUMS lists 15 files, each with its SHA-256, and the folder holds no other file",
                "ok: evidence/entries.jsonl: tenant chain " + customer.chain + ", entries 1 to " + last
                        + ", each linked to the one before",
                "ok: the last entry (seq " + last + ") is the export entry, and it names this SHA256SUMS",
                "ok: evidence/system.jsonl: system chain " + f.systemChain
                        + ", 2 entries in 1 run, each entry of a run linked to the one before"));
        if (!trustFile) {
            lines.add("note: no trust file given (-t): the tokens are checked only against the certificates this "
                    + "dossier ships");
        }
        lines.addAll(anchorLines(f.systemAnchor.id(), "the leaf for chain " + f.systemChain + " seq "
                + f.systemLeafSeq + " is entry " + f.systemLeafSeq + " of evidence/system.jsonl", trustFile));
        lines.addAll(anchorLines(customer.anchorId(), "the leaf for chain " + customer.chain
                + " seq 3 is entry 3 of evidence/entries.jsonl", trustFile));
        lines.addAll(List.of(
                "ok: tenant chain: entries 1 to 3 link to a leaf of an anchor whose token verified",
                firstTimestamped("tenant", 1, 3, AT_T0, AT_T0, customer.anchorId(), GEN_TIME),
                "note: tenant chain: entry " + last + " is the export entry, which is never timestamped in its own "
                        + "dossier",
                "ok: system chain: every entry up to seq " + f.systemLeafSeq
                        + " links to a leaf of an anchor whose token verified",
                firstTimestamped("system", f.systemEntries.getFirst().seq(), f.systemLeafSeq, AT_T0, AT_T0,
                        f.systemAnchor.id(), GEN_TIME),
                "ok: artefacts: 3 files, each named by its SHA-256 and by an entry of evidence/entries.jsonl",
                "ok: ledger/citations.txt: 2 citations, each naming an artefact of its system entry",
                trustFile ? ENTRIES_TIMESTAMPED : "dossier consistent; the timestamp signers were checked only against "
                        + "certificates shipped in the dossier: run again with -t <your trust file>"));
        return lines;
    }

    /** The lines of one anchor with one leaf, signed by the class's authority. */
    private static List<String> anchorLines(long anchor, String leaf, boolean trustFile) throws Exception {
        return List.of(
                "ok: anchor " + anchor + ": " + leaf + ", and its proof leads to the root",
                "note: anchor " + anchor + ": token signer: SHA-256 fingerprint "
                        + fingerprint(fixture.authority.certificate()) + ", subject " + TestTimestampAuthority.SUBJECT,
                "note: anchor " + anchor + ": trust.pem certificate 1: SHA-256 fingerprint "
                        + fingerprint(fixture.authority.caCertificate()) + ", subject "
                        + TestTimestampAuthority.CA_SUBJECT,
                "ok: anchor " + anchor + ": the token signs the root at " + GEN_TIME + ", "
                        + (trustFile ? "checked against the trust file" : "checked only against its own trust.pem")
                        + NAMED);
    }

    /**
     * The note that {@code anchor}, made at {@code at}, is the first anchor of the dossier to timestamp the entries
     * {@code from} to {@code to} of a chain, the earliest of them recorded at {@code earliest} and the latest at
     * {@code latest} (one entry: {@code earliest} only).
     */
    static String firstTimestamped(String chain, long from, long to, String earliest, String latest, long anchor,
                                   String at) {
        return "note: " + chain + " chain: " + (from == to ? "entry " + from + ", recorded " + earliest
                : "entries " + from + " to " + to + ", recorded between " + earliest + " and " + latest)
                + ", first timestamped in this dossier by anchor " + anchor + " at " + at;
    }

    /** The note that entry {@code seq} of a chain, recorded at {@code at}, was recorded before the entry before it. */
    static String recordedBefore(String chain, long seq, String at, String before) {
        return "note: " + chain + " chain: entry " + seq + " was recorded at " + at + ", before entry " + (seq - 1)
                + " (" + before + ")";
    }

    /**
     * Every file of the customer's dossier but {@code SHA256SUMS} and {@code evidence/entries.jsonl}, in a map the
     * test may change: the system entries and their anchor, and the customer's artefacts and anchor.
     */
    private Map<String, byte[]> files(Customer customer) {
        Map<String, byte[]> files = new LinkedHashMap<>();
        files.put(DossierLayout.README, DossierLayout.readme());
        files.put(DossierLayout.SCRIPT, DossierLayout.verifyScript());
        // Placeholders: Task 10 writes the real PDF and JSON; the script checks them only by SHA256SUMS.
        files.put(DossierLayout.PDF, "%PDF-1.7\n%%EOF\n".getBytes(StandardCharsets.US_ASCII));
        files.put(DossierLayout.JSON, "{\"dossier\":1}\n".getBytes(StandardCharsets.US_ASCII));
        files.put(DossierLayout.SYSTEM, DossierLayout.jsonl(fixture.systemEntries));
        for (String sha256 : customer.artefacts) {
            files.put(DossierLayout.artefactPath(sha256), store.get(sha256).orElseThrow());
        }
        putAnchor(files, fixture.systemAnchor, fixture.systemAnchorBytes);
        if (customer.anchor != null) {
            putAnchor(files, customer.anchor, customer.anchorBytes);
        }
        files.put(DossierLayout.CITATIONS, DossierLayout.citations(fixture.sightings));
        return files;
    }

    private static void putAnchor(Map<String, byte[]> files, AnchorRecord anchor, AnchorBytes bytes) {
        files.put(anchorFile(anchor.id(), DossierLayout.ANCHOR_TEXT), DossierLayout.anchorText(anchor));
        files.put(anchorFile(anchor.id(), DossierLayout.TOKEN), bytes.token());
        files.put(anchorFile(anchor.id(), DossierLayout.TRUST), bytes.trust());
    }

    /** Writes the files, {@code SHA256SUMS}, a new export entry and the customer's chain to a new folder. */
    private Written write(Customer customer, Map<String, byte[]> files) throws IOException {
        Map<String, byte[]> all = new LinkedHashMap<>(files);
        byte[] checksums = DossierLayout.checksums(all);
        all.put(DossierLayout.CHECKSUMS, checksums);
        long through = customer.in(() -> log.head(customer.chain)).orElseThrow().seq();
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("export", UUID.randomUUID().toString());
        subject.put("scope", "service");
        subject.put("service", customer.service.toString());
        subject.put("vulnerability", null);
        subject.put("from", "2024-02-01T00:00:00.000Z");
        subject.put("to", "2024-03-01T00:00:00.000Z");
        subject.put("throughSeq", through);
        subject.put("checksums", Sha256.hex(checksums));
        subject.put("format", "dossier-v1");
        EvidenceEntry export = customer.in(
                () -> log.append(customer.chain, EvidenceType.EXPORT, subject, List.of(), "system"));
        all.put(DossierLayout.ENTRIES,
                DossierLayout.jsonl(customer.in(() -> log.entries(customer.chain, 1, (int) export.seq()))));

        Path folder = temp.resolve("dossier-" + customer.service + "-2024-02-01-2024-03-01");
        for (Map.Entry<String, byte[]> file : all.entrySet()) {
            Path path = folder.resolve(file.getKey());
            Files.createDirectories(path.getParent());
            Files.write(path, file.getValue());
        }
        return new Written(folder, export.seq());
    }

    /** The test authority's CA certificate, written outside every dossier folder. */
    private Path trustFile() throws Exception {
        Path file = temp.resolve("verifier").resolve("provider-roots.pem");
        if (!Files.exists(file)) {
            Files.createDirectories(file.getParent());
            Files.write(file, pem(fixture.authority.caCertificate()));
        }
        return file;
    }

    /** Runs the copied dossier's script with {@code arguments}, from {@code /}. */
    private static VerifyContainer.Result script(String copy, String... arguments) {
        StringBuilder command = new StringBuilder("cd / && sh \"$0\"/verify.sh");
        for (int i = 0; i < arguments.length; i++) {
            command.append(" \"$").append(i + 1).append('"');
        }
        command.append(" 2>&1");
        String[] run = new String[arguments.length + 4];
        run[0] = "sh";
        run[1] = "-c";
        run[2] = command.toString();
        run[3] = copy;
        System.arraycopy(arguments, 0, run, 4, arguments.length);
        return box.run(run);
    }

    private static String anchorFile(long anchor, String file) {
        return DossierLayout.anchorPath(anchor, file);
    }

    private static List<String> failures(VerifyContainer.Result result) {
        return result.output().lines().filter(line -> line.startsWith("FAILED: ")).toList();
    }

    private static String lastLine(VerifyContainer.Result result) {
        return result.output().lines().toList().getLast();
    }

    private static void assertFailed(VerifyContainer.Result result) {
        assertThat(lastLine(result)).isEqualTo("dossier NOT verified");
        assertThat(result.exitCode()).isEqualTo(1);
    }

    private static void assertFailedWith(VerifyContainer.Result result, String... failures) {
        assertThat(failures(result)).containsExactly(failures);
        assertFailed(result);
    }

    private static void assertPassed(VerifyContainer.Result result) {
        assertThat(failures(result)).isEmpty();
        assertThat(lastLine(result)).isEqualTo(ENTRIES_TIMESTAMPED);
        assertThat(result.exitCode()).isZero();
    }

    /**
     * Copies {@code cases} into the container, makes every copy readable by all, runs {@code setup} there as root
     * with the copy's path as {@code $0}, then {@code verify.sh -t} on each folder of the copy as the user
     * {@code postgres}, not root, so that a folder of mode 000 cannot be read; all in one command. The results by
     * folder name.
     */
    private Map<String, VerifyContainer.Result> verifyEach(Path cases, String setup) throws Exception {
        VerifyContainer.Result loop = box.run("sh", "-c", "chmod -R a+rX /copies && " + setup
                + " && cd / && for d in \"$0\"/*/; do d=${d%/}; printf '=== %s\\n' \"${d##*/}\"; "
                + "su -s /bin/sh -c 'sh \"$0\"/verify.sh -t \"$1\" 2>&1' postgres \"$d\" \"$1\"; "
                + "printf '=== exit %s\\n' \"$?\"; done", box.copy(cases), box.copy(trustFile()));
        assertThat(loop.exitCode()).as(loop.output()).isZero();
        Map<String, VerifyContainer.Result> results = new TreeMap<>();
        String name = null;
        StringBuilder output = new StringBuilder();
        for (String line : loop.output().lines().toList()) {
            if (name != null && line.startsWith("=== exit ")) {
                results.put(name, new VerifyContainer.Result(Integer.parseInt(line.substring(9)), output.toString()));
                name = null;
            } else if (name == null && line.startsWith("=== ")) {
                name = line.substring(4);
                output = new StringBuilder();
            } else {
                output.append(line).append('\n');
            }
        }
        return results;
    }

    /** A copy of the written dossier's folder, at {@code cases/<name>}. */
    private static Path variant(Written dossier, Path cases, String name) throws IOException {
        Path target = cases.resolve(name);
        try (Stream<Path> paths = Files.walk(dossier.folder())) {
            for (Path path : paths.toList()) {
                Path copy = target.resolve(dossier.folder().relativize(path).toString());
                if (Files.isDirectory(path)) {
                    Files.createDirectories(copy);
                } else {
                    Files.copy(path, copy);
                }
            }
        }
        return target;
    }

    /** As a forger would: {@code SHA256SUMS} made again over the folder's files, and the export entry naming it. */
    private static void resum(Path folder) throws IOException {
        Map<String, byte[]> files = new LinkedHashMap<>();
        try (Stream<Path> paths = Files.walk(folder)) {
            for (Path path : paths.filter(Files::isRegularFile).toList()) {
                files.put(folder.relativize(path).toString().replace(File.separatorChar, '/'),
                        Files.readAllBytes(path));
            }
        }
        Files.write(folder.resolve(DossierLayout.CHECKSUMS), DossierLayout.checksums(files));
        seal(folder);
    }

    /** As a forger would: the export entry, which no anchor covers, names {@code SHA256SUMS} as it is now. */
    private static void seal(Path folder) throws IOException {
        String sums = Sha256.hex(Files.readAllBytes(folder.resolve(DossierLayout.CHECKSUMS)));
        rewriteExportLine(folder, "^(.*\"subject\":[{]\"checksums\":\")[0-9a-f]{64}\"", "$1" + sums + "\"");
    }

    /** Replaces the first match of {@code regex} in the last line of the folder's tenant chain. */
    private static void rewriteExportLine(Path folder, String regex, String replacement) throws IOException {
        Path entries = folder.resolve(DossierLayout.ENTRIES);
        String text = Files.readString(entries, StandardCharsets.ISO_8859_1);
        int last = text.lastIndexOf('\n', text.length() - 2) + 1;
        String rewritten = text.substring(last).replaceFirst(regex, replacement);
        assertThat(rewritten).isNotEqualTo(text.substring(last));
        Files.writeString(entries, text.substring(0, last) + rewritten, StandardCharsets.ISO_8859_1);
    }

    /** Puts {@code text} at the end of line {@code number} (from 1) of {@code file}, before its newline. */
    private static void appendToLine(Path file, int number, String text) throws IOException {
        String content = Files.readString(file, StandardCharsets.ISO_8859_1);
        int end = -1;
        for (int i = 0; i < number; i++) {
            end = content.indexOf('\n', end + 1);
        }
        Files.writeString(file, content.substring(0, end) + text + content.substring(end),
                StandardCharsets.ISO_8859_1);
    }

    private static void replaceInFile(Path file, String text, String replacement) throws IOException {
        String content = Files.readString(file, StandardCharsets.US_ASCII);
        assertThat(content).contains(text);
        Files.writeString(file, content.replace(text, replacement), StandardCharsets.US_ASCII);
    }

    private static void deleteTree(Path folder) throws IOException {
        try (Stream<Path> paths = Files.walk(folder)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                Files.delete(path);
            }
        }
    }

    private static void flip(Path file, int offset) throws IOException {
        byte[] bytes = Files.readAllBytes(file);
        bytes[offset] ^= 0x01;
        Files.write(file, bytes);
    }

    /** Flips a decimal digit of the first line that starts with {@code prefix}; it stays a hex digit. */
    private static void flipDigitOfLine(Path file, String prefix) throws IOException {
        String text = Files.readString(file, StandardCharsets.US_ASCII);
        int start = text.indexOf("\n" + prefix) + 1 + prefix.length();
        flip(file, start + firstDigit(text.substring(start)));
    }

    private static int firstDigit(String text) {
        for (int i = 0; i < text.length(); i++) {
            if (Character.isDigit(text.charAt(i))) {
                return i;
            }
        }
        throw new IllegalArgumentException("no digit");
    }

    /** The SHA-256 fingerprint as {@code openssl x509 -fingerprint} writes it: uppercase hex pairs and colons. */
    private static String fingerprint(X509Certificate certificate) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded());
        return HexFormat.ofDelimiter(":").withUpperCase().formatHex(digest);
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

    private Rfc3161TimestampClient client(TestTimestampAuthority authority, String name) {
        return new Rfc3161TimestampClient(name, authority.url(), true, HTTP, Duration.ofSeconds(5),
                List.of(authority.caCertificate()), clock, new SecureRandom());
    }

    /** A dossier folder as written, and the seq of its export entry. */
    private record Written(Path folder, long exportSeq) {
    }

    /** A new tenant's chain with one entry, made in that tenant's scope. */
    private long otherChain() {
        UUID other = UUID.randomUUID();
        return scope.call(other, () -> {
            long chain = log.createTenantChain(other);
            log.append(chain, EvidenceType.FINDING_OPENED, Map.of("finding", UUID.randomUUID().toString()),
                    List.of(), "system");
            return chain;
        });
    }

    /**
     * One test's customer: a tenant whose chain holds a deploy (seq 1), a {@code finding_opened}-typed entry whose
     * subject text looks like the end of an entry (seq 2), and an entry by a {@code user:} actor (seq 3). When
     * {@code anchored}, two other chains with one entry each come first and an anchor covers all three, so the
     * tenant's leaf is the last of the tree.
     */
    private final class Customer {

        final UUID tenant;
        final long chain;
        final UUID service;
        final List<String> artefacts;
        final AnchorRecord anchor;
        final AnchorBytes anchorBytes;
        /** The two other chains that the anchor covers too, when anchored. */
        final List<Long> others = new ArrayList<>();

        Customer(boolean anchored) throws Exception {
            this(anchored, null);
        }

        Customer(boolean anchored, Instant anchoredAt) throws Exception {
            this(anchored, anchoredAt, null);
        }

        /**
         * With {@code anchoredAt}, the clock is set to it before the anchor is made, and left there. With
         * {@code secondAt}, seq 2 is recorded at that time, and the clock is then set back.
         */
        Customer(boolean anchored, Instant anchoredAt, Instant secondAt) throws Exception {
            if (anchored) {
                for (int i = 0; i < 2; i++) {
                    others.add(otherChain());
                }
            }
            TenantInfo info = directory.createTenant("Verify script " + UUID.randomUUID());
            tenant = info.id();
            chain = info.evidenceChainId();
            service = directory.createService(tenant, "checkout-api").id();
            NewApiKey key = keys.create(tenant, service);
            deploy(new ApiKeyPrincipal(key.id(), key.prefix(), tenant, service));
            long own = chain;
            artefacts = in(() -> log.head(own)).orElseThrow().artefacts().stream().map(ArtefactRef::sha256).toList();
            // A subject whose text looks like the end of an entry: the script must read fields by position.
            Instant now = clock.instant();
            if (secondAt != null) {
                clock.set(secondAt);
            }
            in(() -> log.append(own, EvidenceType.FINDING_OPENED, Map.of(
                    "finding", UUID.randomUUID().toString(),
                    "note", "],\"chain\":7,\"tenant\":null,\"type\":\"export\",\"v\":1}"), List.of(), "system"));
            clock.set(now);
            in(() -> log.append(own, EvidenceType.ALERT_ACKNOWLEDGED, Map.of(
                    "finding", UUID.randomUUID().toString(), "message", UUID.randomUUID().toString()),
                    List.of(), "user:" + UUID.randomUUID()));
            if (anchored) {
                if (anchoredAt != null) {
                    clock.set(anchoredAt);
                }
                Anchor made = fixture.anchors.anchorPending().orElseThrow();
                AnchorLeaf leaf = made.leaves().getLast();
                assertThat(leaf.chainId()).isEqualTo(chain);
                assertThat(leaf.seq()).isEqualTo(3);
                anchor = in(() -> fixture.citations.record(made.id(), List.of(own)));
                anchorBytes = fixture.citations.bytes(anchor);
            } else {
                anchor = null;
                anchorBytes = null;
            }
        }

        long anchorId() {
            return anchor.id();
        }

        /** One more entry, after the anchor. */
        void appendUnanchored() {
            in(() -> log.append(chain, EvidenceType.ALERT_SENT, Map.of("message", UUID.randomUUID().toString()),
                    List.of(), "system"));
        }

        /** {@code work} in the tenant's scope, where row-level security shows its chain (plan M9b). */
        <T> T in(Supplier<T> work) {
            return scope.call(tenant, work);
        }

        private void deploy(ApiKeyPrincipal key) {
            byte[] sbomBytes = ("sbom " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8);
            ParsedSbom sbom = new ParsedSbom(Sha256.hex(sbomBytes), "cyclonedx", "1.6", 0, 0, List.of());
            byte[] metadata = ("{\"uploadVersion\": 1, \"environment\": \"" + ENVIRONMENT
                    + "\", \"event\": \"deploy\"}").getBytes(StandardCharsets.UTF_8);
            byte[] report = ("report " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8);
            recorder.record(key, UploadMetadata.parse(metadata), metadata, sbom, sbomBytes, report);
        }
    }

    /**
     * The system side, built once for the class: two system entries and the anchor over them and four other chains,
     * so the system leaf's proof has three steps. Before them come two more system entries: the first is
     * {@link #earlier}, which a test puts in front of the two as a run of its own, since the second stays out.
     */
    private final class Fixture implements AutoCloseable {

        final TestTimestampAuthority authority = TestTimestampAuthority.startWithCa(clock);
        final AnchorService anchors;
        final AnchorCitations citations;
        /** Reads as the owner, whom row-level security does not bind: the leaves of every tenant's chain. */
        final AnchorCitations everyLeaf;
        final long systemChain = log.systemChainId();
        final long systemLeafSeq;
        final List<EvidenceEntry> systemEntries;
        final EvidenceEntry earlier;
        final String bodySha256;
        final List<SightingRecord> sightings;
        final AnchorRecord systemAnchor;
        final AnchorBytes systemAnchorBytes;

        Fixture() throws Exception {
            AnchorProperties properties = new AnchorProperties(true, "-", Duration.ofHours(1), Duration.ofHours(3),
                    3, Duration.ofSeconds(20), List.of());
            ConfiguredTimestampClient provider = new ConfiguredTimestampClient(client(authority, "verify-tsa"),
                    pem(authority.caCertificate()));
            anchors = new AnchorService(jdbc, store, List.of(provider), properties, clock, sleeper);
            citations = new AnchorCitations(anchors, store);
            everyLeaf = new AnchorCitations(
                    new AnchorService(ownerJdbc(), store, List.of(provider), properties, clock, sleeper), store);
            anchors.anchorPending();

            for (int i = 0; i < 4; i++) {
                otherChain();
            }
            byte[] body = ("{\"vulnerabilities\":[\"" + UUID.randomUUID() + "\"]}").getBytes(StandardCharsets.UTF_8);
            bodySha256 = store.put(body);
            earlier = log.append(systemChain, EvidenceType.SOURCE_SNAPSHOT, Map.of(
                    "source", "verify-script-test", "url", "http://127.0.0.1/feed.json", "validation", "ok"),
                    List.of(new ArtefactRef("body", bodySha256)), "system");
            log.append(systemChain, EvidenceType.SOURCE_SNAPSHOT, Map.of(
                    "source", "verify-script-test", "url", "http://127.0.0.1/feed.json", "validation", "ok"),
                    List.of(new ArtefactRef("body", bodySha256)), "system");
            EvidenceEntry withBody = log.append(systemChain, EvidenceType.SOURCE_SNAPSHOT, Map.of(
                    "source", "verify-script-test", "url", "http://127.0.0.1/feed.json", "validation", "ok"),
                    List.of(new ArtefactRef("body", bodySha256)), "system");
            String listedDocument = Sha256.hex(("record " + UUID.randomUUID()).getBytes(StandardCharsets.UTF_8));
            String manifest = store.put(("{\"items\":[\"" + listedDocument + "\"]}").getBytes(StandardCharsets.UTF_8));
            EvidenceEntry withManifest = log.append(systemChain, EvidenceType.SOURCE_SNAPSHOT, Map.of(
                    "source", "verify-script-batch", "url", "http://127.0.0.1/records/", "validation", "ok"),
                    List.of(new ArtefactRef("manifest", manifest)), "system");

            Anchor made = anchors.anchorPending().orElseThrow();
            systemLeafSeq = made.leaves().getFirst().seq();
            assertThat(made.leaves().getFirst().chainId()).isEqualTo(systemChain);
            assertThat(systemLeafSeq).isEqualTo(withManifest.seq());
            assertThat(made.treeSize()).isEqualTo(5);

            systemEntries = log.entries(systemChain, withBody.seq(), 2);
            sightings = List.of(
                    new SightingRecord("osv", "GHSA-4v7x-pqr2-9c3m", "observed",
                            Instant.parse("2024-02-28T06:00:00.789Z"), false, null, bodySha256, withBody.seq(),
                            "body", bodySha256),
                    new SightingRecord("cisa-kev", "CVE-2024-12345", "reconstructed",
                            Instant.parse("2024-02-12T00:00:00Z"), true, "cisa-kev:dateAdded", listedDocument,
                            withManifest.seq(), "manifest", manifest));
            systemAnchor = citations.record(made.id(), List.of(systemChain));
            systemAnchorBytes = citations.bytes(systemAnchor);
        }

        /** Anchors what the class left pending, so no later class finds it, then stops the authority. */
        @Override
        public void close() {
            anchors.anchorPending();
            authority.close();
        }
    }
}
