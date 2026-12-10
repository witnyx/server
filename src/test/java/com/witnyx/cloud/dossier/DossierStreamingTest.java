package com.witnyx.cloud.dossier;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.apikey.ApiKeys;
import com.witnyx.cloud.artefact.ArtefactCorruptedException;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.artefact.FileArtefactStore;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ingest.DeployReceipt;
import com.witnyx.cloud.ingest.DeployRecorder;
import com.witnyx.cloud.radar.FindingStore;
import com.witnyx.cloud.tenant.TenantDirectory;
import com.witnyx.cloud.tenant.TenantInfo;
import com.witnyx.cloud.tenant.TenantScope;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.cloud.web.EvidenceFixtures;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The exporter streams artefacts (plan C5A, ruling 17 and amendments A13 to A15, A28): the same bytes as plan C4's
 * write from memory, no artefact read whole, the download named before the first byte, and a zip that is never
 * finished when an artefact or the caller's stream fails after the {@code export} entry. Each test builds its own
 * tenant's record with {@link EvidenceFixtures}: two deploys whose SBOMs are larger than the stream's buffer, and a
 * finding.
 */
@ExtendWith(OutputCaptureExtension.class)
class DossierStreamingTest extends DatabaseTest {

    /** The end-of-central-directory record's signature: the last thing a finished zip holds. */
    private static final byte[] END_OF_ZIP = {0x50, 0x4b, 0x05, 0x06};

    @Autowired
    DossierExporter exporter;

    @Autowired
    DossierAssembler assembler;

    @Autowired
    AnchorCitations citations;

    @Autowired
    EvidenceLog evidence;

    @Autowired
    ArtefactStore store;

    @Autowired
    TenantDirectory directory;

    @Autowired
    TenantScope scope;

    @Autowired
    DeployRecorder recorder;

    @Autowired
    ApiKeys keys;

    @Autowired
    FindingStore findings;

    @Autowired
    MutableClock clock;

    @TempDir
    Path temp;

    private EvidenceFixtures fixtures;

    @BeforeEach
    void startAtTheTestStart() {
        clock.set(TEST_START);
        fixtures = new EvidenceFixtures(recorder, keys, evidence, findings, directory, scope);
    }

    @AfterEach
    void resetTheClock() {
        clock.set(TEST_START);
    }

    /**
     * Amendment A28: a streamed export, unzipped and written again by a copy of plan C4's write from memory, gives
     * the same bytes. Both SBOMs are larger than the stream's buffer, so each is copied in several reads.
     */
    @Test
    void aStreamedExportHasTheBytesOfPlanC4sWriteFromMemory() throws IOException {
        Record record = record();
        ByteArrayOutputStream zip = new ByteArrayOutputStream();

        ExportResult result = exporter.export(record.tenant().id(), record.scope(), "system", zip);

        Unzipped unzipped = unzip(zip.toByteArray());
        assertThat(unzipped.folder()).isEqualTo(result.folder());
        assertThat(unzipped.files()).containsKeys("artefacts/" + record.first().sbomSha256(),
                "artefacts/" + record.second().sbomSha256());
        assertThat(unzipped.files().get("artefacts/" + record.first().sbomSha256()).length)
                .isGreaterThan(2 * DossierExporter.STREAM_BUFFER);
        assertThat(inMemoryWrite(unzipped.folder(), unzipped.time(), unzipped.files())).isEqualTo(zip.toByteArray());
    }

    /**
     * Amendment A17: the one log line, after the zip, names the tenant, the {@code export} entry, the counts and the
     * zip's SHA-256, and nothing a customer typed.
     */
    @Test
    void theOneLogLineNamesTheTenantTheEntryAndTheZipsSha256(CapturedOutput output) {
        Record record = record();
        ByteArrayOutputStream zip = new ByteArrayOutputStream();

        ExportResult result = exporter.export(record.tenant().id(), record.scope(), "system", zip);

        List<String> lines = output.getAll().lines().filter(line -> line.contains("dossier export: tenant "
                + record.tenant().id())).toList();
        assertThat(lines).singleElement().satisfies(line -> assertThat(line).contains(" INFO ").endsWith(
                "dossier export: tenant " + record.tenant().id() + ": export entry " + result.exportSeq() + ", "
                        + (record.artefacts().size() + 8) + " files, " + zip.size() + " bytes, zip sha256 "
                        + Sha256.hex(zip.toByteArray())));
        assertThat(output.getAll()).doesNotContain(record.tenant().name()).doesNotContain("shop-api");
    }

    /** The exporter opens each artefact as a stream and never asks the store for one whole. */
    @Test
    void noArtefactIsReadWhole() {
        Record record = record();
        ArtefactStore streamingOnly = new Delegating(store) {
            @Override
            public Optional<byte[]> get(String sha256) {
                throw new AssertionError("an artefact was read whole");
            }
        };
        ByteArrayOutputStream zip = new ByteArrayOutputStream();

        ExportResult result = with(streamingOnly).export(record.tenant().id(), record.scope(), "system", zip);

        assertThat(result.bytes()).isEqualTo(zip.size()).isPositive();
    }

    /**
     * Amendment A15: {@code beforeWrite} gets the folder once the {@code export} entry is the chain's head and before
     * the zip's first byte.
     */
    @Test
    void beforeWriteGetsTheFolderAfterTheAppendAndBeforeTheFirstByte() {
        Record record = record();
        ByteArrayOutputStream zip = new ByteArrayOutputStream();
        AtomicReference<String> named = new AtomicReference<>();

        ExportResult result = exporter.export(record.tenant().id(), record.scope(), "system", zip, folder -> {
            assertThat(head(record).type()).isEqualTo(EvidenceType.EXPORT);
            assertThat(zip.size()).isZero();
            named.set(folder);
        });

        assertThat(named.get()).isEqualTo(result.folder());
        assertThat(result.exportSeq()).isEqualTo(head(record).seq());
    }

    /** A {@code beforeWrite} that throws stops the export with nothing written; the entry is already appended. */
    @Test
    void aBeforeWriteThatThrowsWritesNothing() {
        Record record = record();
        ByteArrayOutputStream zip = new ByteArrayOutputStream();

        assertThatThrownBy(() -> exporter.export(record.tenant().id(), record.scope(), "system", zip, folder -> {
            throw new IllegalStateException("the answer could not be begun");
        })).isInstanceOf(IllegalStateException.class).hasMessage("the answer could not be begun");
        assertThat(zip.size()).isZero();
        assertThat(head(record).type()).isEqualTo(EvidenceType.EXPORT);
    }

    /**
     * Amendment A14: an artefact changed on disk since it was stored is found as it streams, after the
     * {@code export} entry. The zip is left unfinished: it has no end record, and it does not open.
     */
    @Test
    void anArtefactChangedOnDiskGivesTheExportEntryAndAZipThatDoesNotOpen() throws IOException {
        Record record = record();
        FileArtefactStore copy = new FileArtefactStore(temp.resolve("store"));
        for (String sha256 : record.artefacts()) {
            copy.put(store.get(sha256).orElseThrow());
        }
        String changed = record.second().sbomSha256();
        Path file = temp.resolve("store/sha256").resolve(changed.substring(0, 2)).resolve(changed.substring(2, 4))
                .resolve(changed);
        byte[] bytes = Files.readAllBytes(file);
        bytes[bytes.length / 2] ^= 1;
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        Files.write(file, bytes);
        ByteArrayOutputStream zip = new ByteArrayOutputStream();

        assertThatThrownBy(() -> with(copy).export(record.tenant().id(), record.scope(), "user:" + UUID.randomUUID(),
                zip))
                .isInstanceOf(ArtefactCorruptedException.class)
                .hasMessage("artefact " + changed + " does not match its hash");

        assertThat(head(record).type()).isEqualTo(EvidenceType.EXPORT);
        assertThat(head(record).actor()).startsWith("user:");
        assertThat(zip.size()).isPositive();
        assertUnfinished(zip.toByteArray());
    }

    /** The store loses an artefact between the check before the append and its turn in the zip. */
    @Test
    void anArtefactLostAfterTheCheckGivesTheExportEntryAndAZipThatDoesNotOpen() throws IOException {
        Record record = record();
        String lost = record.second().sbomSha256();
        ArtefactStore losing = new Delegating(store) {
            @Override
            public Optional<InputStream> open(String sha256) {
                return sha256.equals(lost) ? Optional.empty() : super.open(sha256);
            }
        };
        ByteArrayOutputStream zip = new ByteArrayOutputStream();

        assertThatThrownBy(() -> with(losing).export(record.tenant().id(), record.scope(), "system", zip))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("artefact missing");

        assertThat(head(record).type()).isEqualTo(EvidenceType.EXPORT);
        assertUnfinished(zip.toByteArray());
    }

    /**
     * Amendment A14: once the caller's stream fails, nothing more reaches it. The zip is never finished, so no end
     * record follows the failure.
     */
    @Test
    void aCallersStreamThatFailsHalfWayGetsNothingMore() {
        Record record = record();
        FailingAfter sink = new FailingAfter(4096);

        assertThatThrownBy(() -> exporter.export(record.tenant().id(), record.scope(), "system", sink))
                .isInstanceOf(UncheckedIOException.class)
                .hasMessage("the dossier zip could not be written");

        assertThat(sink.failures).isOne();
        assertThat(sink.written.size()).isPositive().isLessThanOrEqualTo(4096);
        assertThat(head(record).type()).isEqualTo(EvidenceType.EXPORT);
        assertThat(endsWithEndRecord(sink.written.toByteArray())).isFalse();
    }

    /** A record whose second deploy's SBOM is the one tests change or lose. */
    private record Record(TenantInfo tenant, UUID service, DeployReceipt first, DeployReceipt second,
                          List<String> artefacts, DossierScope scope) {
    }

    /**
     * A new tenant: at TEST_START + 1h a deploy of 1,500 components, at + 2h a deploy of 1,500 others and a finding on
     * it; the clock then at + 3h, and the scope [TEST_START, + 3h).
     */
    private Record record() {
        TenantInfo tenant = directory.createTenant("Dossier streaming " + UUID.randomUUID());
        UUID service = directory.createService(tenant.id(), "shop-api").id();
        clock.set(TEST_START.plus(Duration.ofHours(1)));
        DeployReceipt first = fixtures.deploy(tenant.id(), service, "production", purls("first", 1500));
        clock.set(TEST_START.plus(Duration.ofHours(2)));
        DeployReceipt second = fixtures.deploy(tenant.id(), service, "production", purls("second", 1500));
        fixtures.openFinding(tenant.id(), service, "production", second.deployId(), 3,
                "CVE-2093-" + (100_000 + Math.floorMod(UUID.randomUUID().hashCode(), 900_000)));
        clock.set(TEST_START.plus(Duration.ofHours(3)));
        List<String> artefacts = scope.call(tenant.id(), () -> evidence.entries(tenant.evidenceChainId(), 1, 100))
                .stream()
                .filter(entry -> entry.type() == EvidenceType.DEPLOY)
                .flatMap(entry -> entry.artefacts().stream()).map(ArtefactRef::sha256).distinct().toList();
        return new Record(tenant, service, first, second, artefacts,
                DossierScope.service(service, TEST_START, TEST_START.plus(Duration.ofHours(3))));
    }

    private static String[] purls(String deploy, int count) {
        String[] purls = new String[count];
        for (int i = 0; i < count; i++) {
            purls[i] = "pkg:npm/dossier-streaming-" + deploy + "-component-" + i + "@1.0." + i;
        }
        return purls;
    }

    private EvidenceEntry head(Record record) {
        return scope.call(record.tenant().id(), () -> evidence.head(record.tenant().evidenceChainId())).orElseThrow();
    }

    private DossierExporter with(ArtefactStore artefacts) {
        return new DossierExporter(assembler, evidence, artefacts, citations, scope);
    }

    /** No end record, and no reader opens it as a zip. */
    private void assertUnfinished(byte[] zip) throws IOException {
        assertThat(endsWithEndRecord(zip)).isFalse();
        Path file = Files.write(Files.createTempFile(temp, "unfinished-", ".zip"), zip);
        assertThatThrownBy(() -> {
            try (ZipFile opened = new ZipFile(file.toFile())) {
                opened.size();
            }
        }).isInstanceOf(ZipException.class);
    }

    /** True when the bytes end with an end-of-central-directory record without a comment, as a finished zip does. */
    private static boolean endsWithEndRecord(byte[] zip) {
        int at = zip.length - 22;
        if (at < 0) {
            return false;
        }
        for (int i = 0; i < END_OF_ZIP.length; i++) {
            if (zip[at + i] != END_OF_ZIP[i]) {
                return false;
            }
        }
        return true;
    }

    /** The zip's one folder, its entries' time, and every file under it by path. */
    private record Unzipped(String folder, Instant time, SortedMap<String, byte[]> files) {
    }

    private static Unzipped unzip(byte[] zip) throws IOException {
        String folder = null;
        Instant time = null;
        SortedMap<String, byte[]> files = new TreeMap<>();
        List<String> order = new ArrayList<>();
        try (ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(zip), StandardCharsets.UTF_8)) {
            for (ZipEntry entry = in.getNextEntry(); entry != null; entry = in.getNextEntry()) {
                if (folder == null) {
                    assertThat(entry.isDirectory()).isTrue();
                    folder = entry.getName().substring(0, entry.getName().length() - 1);
                    time = entry.getLastModifiedTime().toInstant();
                    continue;
                }
                String path = entry.getName().substring(folder.length() + 1);
                order.add(path);
                files.put(path, in.readAllBytes());
            }
        }
        assertThat(order).as("the zip's files are in path order").isSorted();
        return new Unzipped(folder, time, files);
    }

    /**
     * Plan C4's {@code DossierExporter.write}, as it was before artefacts were streamed: the folder's entry, then each
     * file from memory in path order, each with {@code time} and compressed, then the zip closed.
     */
    private static byte[] inMemoryWrite(String folder, Instant time, SortedMap<String, byte[]> files)
            throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        FileTime modified = FileTime.from(time);
        try (ZipOutputStream zip = new ZipOutputStream(out, StandardCharsets.UTF_8)) {
            zip.setMethod(ZipOutputStream.DEFLATED);
            zip.putNextEntry(entry(folder + "/", modified));
            zip.closeEntry();
            for (Map.Entry<String, byte[]> file : files.entrySet()) {
                zip.putNextEntry(entry(folder + "/" + file.getKey(), modified));
                zip.write(file.getValue());
                zip.closeEntry();
            }
        }
        return out.toByteArray();
    }

    private static ZipEntry entry(String name, FileTime modified) {
        ZipEntry entry = new ZipEntry(name);
        entry.setLastModifiedTime(modified);
        return entry;
    }

    /** A store that passes every call to another. */
    private static class Delegating implements ArtefactStore {

        private final ArtefactStore store;

        Delegating(ArtefactStore store) {
            this.store = store;
        }

        @Override
        public String put(byte[] content) {
            return store.put(content);
        }

        @Override
        public Optional<byte[]> get(String sha256) {
            return store.get(sha256);
        }

        @Override
        public boolean exists(String sha256) {
            return store.exists(sha256);
        }

        @Override
        public Optional<InputStream> open(String sha256) {
            return store.open(sha256);
        }
    }

    /** The caller's stream: it keeps the bytes and fails every write once {@code limit} bytes would be passed. */
    private static final class FailingAfter extends OutputStream {

        private final int limit;
        final ByteArrayOutputStream written = new ByteArrayOutputStream();
        int failures;

        FailingAfter(int limit) {
            this.limit = limit;
        }

        @Override
        public void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            if (written.size() + len > limit) {
                failures++;
                throw new IOException("the disk is full");
            }
            written.write(b, off, len);
        }
    }
}
