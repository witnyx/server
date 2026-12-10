package com.witnyx.cloud.dossier;

import com.witnyx.cloud.artefact.ArtefactCorruptedException;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Hex;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.tenant.TenantScope;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.attribute.FileTime;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Exports one tenant's dossier as a zip of layout v1 (rulings 3, 4 and 14), in this order:
 * <ol>
 *   <li>the {@link DossierAssembler} assembles the dossier for the scope;</li>
 *   <li>every file the service writes itself is built in memory: the guide and the script, {@code dossier.json} and
 *       {@code dossier.pdf}, the cited system entries, each named anchor's description, token and certificate chain,
 *       and the ledger citations. Each artefact the listed deploys and not-affected decisions name is only checked
 *       to exist: its name is its SHA-256, so {@code SHA256SUMS} lists it without reading it;</li>
 *   <li>an {@code export} entry is appended to the tenant's chain, carrying the SHA-256 of {@code SHA256SUMS}, so the
 *       chain binds every file (ruling 4);</li>
 *   <li>the tenant's chain is read from seq 1 to that entry, entries another writer appended meanwhile included, as
 *       {@code evidence/entries.jsonl} (ruling 3). The append and this read run in one transaction of the tenant's
 *       scope, where its chain is visible once the evidence tables have row-level security (plan M9b, ruling
 *       M9b-1). The export holds the chain row's lock from the append while it reads the tenant chain, so that
 *       tenant's other appends wait until the export ends;</li>
 *   <li>the zip is written: one folder ({@link #folderName}), then each file in path order, every entry with the
 *       dossier's time and compressed. Each artefact is streamed from the store and hashed as it goes, so an export
 *       holds no artefact in memory (plan C5A, ruling 17); an SBOM may be 50 MiB.</li>
 * </ol>
 * The actor is checked before anything is read, and every file is built or found before the entry is appended, so a
 * refusal or a missing artefact appends nothing; so does a chain that reads short, or does not end with the
 * {@code export} entry, which rolls the append back with it. A failure after that transaction (the caller's stream, an
 * artefact whose bytes no longer match its name) leaves the {@code export} entry in the chain: the record then shows
 * an export that was not delivered. A failure while the zip is written leaves it unfinished, so it never
 * looks complete (plan C5A, amendment A14). The same dossier gives the same bytes as before artefacts were streamed.
 * The caller's stream is flushed, never closed. The one log line, once the zip is written, holds the tenant's id,
 * the {@code export} entry's seq, counts and the zip's SHA-256, so the operator can tell a file someone shows them
 * from the one that was made (plan C5A, amendment A17); nothing else about an export is logged.
 */
@Service
public class DossierExporter {

    /** The format the {@code export} entry names. */
    static final String FORMAT = "dossier-v1";
    /** Entries per read of a chain. */
    static final int PAGE_SIZE = 1000;
    /** Bytes per read of an artefact while it is streamed into the zip. */
    static final int STREAM_BUFFER = 64 * 1024;

    private static final Logger LOG = LoggerFactory.getLogger(DossierExporter.class);
    /** What a chain that does not read back as it was written is reported as. */
    private static final String CHAIN_UNREAD = "the chain does not read back as written";
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("uuuu-MM-dd").withZone(ZoneOffset.UTC);
    /** A character a folder name never holds: an identifier's {@code :} or {@code _}. */
    private static final Pattern NOT_IN_FOLDER = Pattern.compile("[^a-z0-9.-]");

    private final DossierAssembler assembler;
    private final EvidenceLog evidence;
    private final ArtefactStore artefacts;
    private final AnchorCitations anchors;
    private final TenantScope tenantScope;
    private final int pageSize;

    @Autowired
    public DossierExporter(DossierAssembler assembler, EvidenceLog evidence, ArtefactStore artefacts,
                           AnchorCitations anchors, TenantScope scope) {
        this(assembler, evidence, artefacts, anchors, scope, PAGE_SIZE);
    }

    /** As the public constructor, reading {@code pageSize} entries at a time; for tests. */
    DossierExporter(DossierAssembler assembler, EvidenceLog evidence, ArtefactStore artefacts,
                    AnchorCitations anchors, TenantScope scope, int pageSize) {
        this.assembler = assembler;
        this.evidence = evidence;
        this.artefacts = artefacts;
        this.anchors = anchors;
        this.tenantScope = scope;
        this.pageSize = pageSize;
    }

    /**
     * Exports the tenant's dossier for {@code scope} to {@code zip}, appending the {@code export} entry by
     * {@code actor}.
     *
     * @param actor {@code system} (the admin command) or the person's {@code user:<uuid>}
     * @throws IllegalArgumentException for another actor, before anything is read, and the assembler's refusals (an
     *                                  unknown tenant or service, a period that ends after now); nothing is
     *                                  appended then. The one exception: a refusal of the tenant chain as read
     *                                  back ({@link DossierLayout#jsonl}) comes after the {@code export} entry is
     *                                  appended
     * @throws IllegalStateException    when a cited system entry, artefact or anchor artefact is missing (nothing
     *                                  is appended then, unless the store loses an artefact between its check and
     *                                  its turn in the zip), or when the tenant's chain reads shorter than its
     *                                  {@code export} entry (the append is rolled back then)
     * @throws ArtefactCorruptedException when an artefact's bytes, as streamed, do not hash to its name; the
     *                                  {@code export} entry is appended then, and the zip is left unfinished
     * @throws UncheckedIOException     when {@code zip} cannot be written or an artefact cannot be read; the zip is
     *                                  left unfinished
     */
    public ExportResult export(UUID tenant, DossierScope scope, String actor, OutputStream zip) {
        return export(tenant, scope, actor, zip, folder -> {
        });
    }

    /**
     * As {@link #export(UUID, DossierScope, String, OutputStream)}, calling {@code beforeWrite} with the zip's folder
     * name ({@link #folderName}) once the {@code export} entry is appended and the tenant's chain read, before the
     * first byte of the zip (plan C5A, amendment A15): the web app names the download and begins its answer there.
     * Nothing is written when {@code beforeWrite} throws, but the {@code export} entry is appended by then.
     */
    public ExportResult export(UUID tenant, DossierScope scope, String actor, OutputStream zip,
                               Consumer<String> beforeWrite) {
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(scope, "scope");
        Objects.requireNonNull(zip, "zip");
        Objects.requireNonNull(beforeWrite, "beforeWrite");
        if (!EvidenceLog.isActor(actor)) {
            throw new IllegalArgumentException("actor must be system or user:<id>");
        }
        Dossier dossier = assembler.assemble(tenant, scope);
        SortedMap<String, String> streamed = new TreeMap<>();
        SortedMap<String, byte[]> files = files(dossier, streamed);
        SortedMap<String, String> hashes = new TreeMap<>(streamed);
        files.forEach((path, bytes) -> hashes.put(path, Sha256.hex(bytes)));
        byte[] checksums = DossierLayout.checksumsOfHashes(hashes);
        files.put(DossierLayout.CHECKSUMS, checksums);
        String checksumsSha256 = Sha256.hex(checksums);

        long chain = dossier.tenant().chain();
        Exported exported = tenantScope.call(tenant, () -> {
            EvidenceEntry entry = evidence.append(chain, EvidenceType.EXPORT,
                    subject(dossier.scope(), dossier.chain().headSeq(), checksumsSha256), List.of(), actor);
            return new Exported(entry, tenantChain(chain, entry));
        });
        EvidenceEntry export = exported.entry();
        files.put(DossierLayout.ENTRIES, DossierLayout.jsonl(exported.chain()));

        String folder = folderName(dossier);
        beforeWrite.accept(folder);
        Counting counted = new Counting(zip);
        MessageDigest digest = sha256();
        write(new DigestOutputStream(counted, digest), folder, dossier.generatedAt(), files, streamed);
        String zipSha256 = Hex.of(digest.digest());
        LOG.info("dossier export: tenant {}: export entry {}, {} files, {} bytes, zip sha256 {}", tenant,
                export.seq(), files.size() + streamed.size(), counted.bytes, zipSha256);
        return new ExportResult(folder, export.seq(), checksumsSha256, zipSha256, counted.bytes);
    }

    /**
     * The zip's one folder (ruling 14): {@code dossier-<service id>-<from day>-<to day>} for a service and period, or
     * {@code dossier-<identifier in lowercase>-<day of the dossier's time>} for a vulnerability; days in UTC,
     * {@code uuuu-MM-dd}. Every character outside {@code [a-z0-9.-]} becomes {@code -}: an identifier may hold
     * {@code :}, which a folder name cannot hold on Windows ({@code RHSA-2023:1234} gives
     * {@code dossier-rhsa-2023-1234-<day>}).
     */
    public static String folderName(Dossier dossier) {
        DossierScope scope = dossier.scope();
        String name = scope.kind() == DossierScope.Kind.SERVICE
                ? scope.service() + "-" + DAY.format(scope.from()) + "-" + DAY.format(scope.to())
                : scope.vulnerability().toLowerCase(Locale.ROOT) + "-" + DAY.format(dossier.generatedAt());
        return "dossier-" + NOT_IN_FOLDER.matcher(name).replaceAll("-");
    }

    /**
     * Every file of the dossier but {@code SHA256SUMS} and {@code evidence/entries.jsonl}: the files the service
     * writes, by path, returned with their bytes; and each cited artefact, put into {@code streamed} by path with its
     * SHA-256 once the store has it.
     *
     * @throws IllegalStateException when the store does not have a cited artefact, or a system entry is missing
     */
    private SortedMap<String, byte[]> files(Dossier dossier, SortedMap<String, String> streamed) {
        SortedMap<String, byte[]> files = new TreeMap<>();
        files.put(DossierLayout.README, DossierLayout.readme());
        files.put(DossierLayout.SCRIPT, DossierLayout.verifyScript());
        files.put(DossierLayout.JSON, DossierJson.write(dossier));
        files.put(DossierLayout.PDF, DossierPdf.render(dossier));
        files.put(DossierLayout.SYSTEM, DossierLayout.jsonl(systemEntries(dossier.systemSeqs())));
        for (String sha256 : citedArtefacts(dossier)) {
            if (!artefacts.exists(sha256)) {
                throw new IllegalStateException("artefact missing");
            }
            streamed.put(DossierLayout.artefactPath(sha256), sha256);
        }
        for (AnchorRecord anchor : dossier.anchors()) {
            AnchorBytes bytes = anchors.bytes(anchor);
            files.put(DossierLayout.anchorPath(anchor.id(), DossierLayout.ANCHOR_TEXT),
                    DossierLayout.anchorText(anchor));
            files.put(DossierLayout.anchorPath(anchor.id(), DossierLayout.TOKEN), bytes.token());
            if (bytes.trust() != null) {
                files.put(DossierLayout.anchorPath(anchor.id(), DossierLayout.TRUST), bytes.trust());
            }
        }
        List<SightingRecord> sightings = new ArrayList<>();
        for (FindingRecord finding : dossier.findings()) {
            KnownWhenRecord answer = finding.knownWhen();
            if (answer != null) {
                sightings.addAll(answer.listed());
                if (answer.exploited() != null) {
                    sightings.add(answer.exploited());
                }
            }
        }
        files.put(DossierLayout.CITATIONS, DossierLayout.citations(sightings));
        return files;
    }

    /**
     * The system entries at {@code seqs}, in seq order, read a run of consecutive seqs at a time. A chain has no
     * gaps, so a run that reads short ends past the chain's head.
     *
     * @throws IllegalStateException when the system chain has no entry at one of them
     */
    private List<EvidenceEntry> systemEntries(List<Long> seqs) {
        long chain = evidence.systemChainId();
        List<Long> sorted = List.copyOf(new TreeSet<>(seqs));
        List<EvidenceEntry> entries = new ArrayList<>();
        int i = 0;
        while (i < sorted.size()) {
            long first = sorted.get(i);
            int run = 1;
            while (run < pageSize && i + run < sorted.size() && sorted.get(i + run) == first + run) {
                run++;
            }
            List<EvidenceEntry> page = evidence.entries(chain, first, run);
            if (page.size() < run) {
                throw new IllegalStateException("system entry missing");
            }
            for (int k = 0; k < run; k++) {
                if (page.get(k).seq() != first + k) {
                    throw new IllegalStateException(CHAIN_UNREAD);
                }
            }
            entries.addAll(page);
            i += run;
        }
        return entries;
    }

    /** The SHA-256 of every artefact the dossier's deploys and not-affected decisions name, once each, sorted. */
    private static SortedSet<String> citedArtefacts(Dossier dossier) {
        SortedSet<String> cited = new TreeSet<>();
        for (DeployRecord deploy : dossier.deploys()) {
            cited.add(deploy.metadata());
            cited.add(deploy.sbom());
            if (deploy.report() != null) {
                cited.add(deploy.report());
            }
        }
        for (FindingRecord finding : dossier.findings()) {
            for (NotAffectedRecord decision : finding.notAffected()) {
                cited.add(decision.report());
            }
        }
        return cited;
    }

    /** The {@code export} entry's subject (ruling 4), its members in the ruling's order. */
    private static Map<String, Object> subject(DossierScope scope, long throughSeq, String checksums) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("export", UUID.randomUUID().toString());
        subject.put("scope", scope.kind().wireName());
        subject.put("service", scope.service() == null ? null : scope.service().toString());
        subject.put("vulnerability", scope.vulnerability());
        subject.put("from", scope.from() == null ? null : TIME.format(scope.from()));
        subject.put("to", scope.to() == null ? null : TIME.format(scope.to()));
        subject.put("throughSeq", throughSeq);
        subject.put("checksums", checksums);
        subject.put("format", FORMAT);
        return subject;
    }

    /**
     * The tenant's chain from seq 1 to the {@code export} entry.
     *
     * @throws IllegalStateException when a page comes back short, or the last entry is not {@code export}
     */
    private List<EvidenceEntry> tenantChain(long chain, EvidenceEntry export) {
        long through = export.seq();
        List<EvidenceEntry> entries = new ArrayList<>();
        long next = 1;
        while (next <= through) {
            int limit = (int) Math.min(pageSize, through - next + 1);
            List<EvidenceEntry> page = evidence.entries(chain, next, limit);
            if (page.size() < limit) {
                throw new IllegalStateException("the tenant chain is shorter than its export entry; verify the chain");
            }
            entries.addAll(page);
            next += limit;
        }
        EvidenceEntry last = entries.isEmpty() ? null : entries.getLast();
        if (last == null || last.seq() != export.seq() || !last.hash().equals(export.hash())) {
            throw new IllegalStateException(CHAIN_UNREAD);
        }
        return entries;
    }

    /**
     * Writes the zip: the folder's entry, then each file under it in path order, each with {@code time} as its
     * modification time and compressed; a file of {@code files} from its bytes, an artefact of {@code streamed} from
     * the store. Closing the zip finishes it and frees its compressor; {@link Counting} keeps the caller's stream
     * open.
     *
     * <p>On a failure the zip is abandoned (amendment A14): {@link Abandonable} refuses every later write, and the zip
     * is never finished or closed, so its central directory never reaches the caller and no reader opens it as a
     * whole dossier. The compressor is then freed by the garbage collector.
     */
    private void write(OutputStream out, String folder, Instant time, SortedMap<String, byte[]> files,
                       SortedMap<String, String> streamed) {
        FileTime modified = FileTime.from(time);
        SortedSet<String> paths = new TreeSet<>(files.keySet());
        paths.addAll(streamed.keySet());
        Abandonable guarded = new Abandonable(out);
        ZipOutputStream zip = new ZipOutputStream(guarded, StandardCharsets.UTF_8);
        try {
            zip.setMethod(ZipOutputStream.DEFLATED);
            zip.putNextEntry(entry(folder + "/", modified));
            zip.closeEntry();
            for (String path : paths) {
                zip.putNextEntry(entry(folder + "/" + path, modified));
                byte[] bytes = files.get(path);
                if (bytes != null) {
                    zip.write(bytes);
                } else {
                    stream(streamed.get(path), zip);
                }
                zip.closeEntry();
            }
            zip.close();
        } catch (IOException e) {
            guarded.abandon();
            throw new UncheckedIOException("the dossier zip could not be written", e);
        } catch (RuntimeException e) {
            guarded.abandon();
            throw e;
        }
    }

    /**
     * Copies the artefact from the store into the zip's open entry, hashing it as it goes, and compares the hash
     * with its name once the last byte is written.
     *
     * @throws IllegalStateException      when the store no longer has it
     * @throws ArtefactCorruptedException when its bytes do not hash to its name
     * @throws UncheckedIOException       when it cannot be read
     * @throws IOException                when the zip cannot be written
     */
    private void stream(String sha256, OutputStream zip) throws IOException {
        MessageDigest digest = sha256();
        byte[] buffer = new byte[STREAM_BUFFER];
        InputStream in = artefacts.open(sha256).orElseThrow(() -> new IllegalStateException("artefact missing"));
        try (in) {
            for (int n = read(in, buffer, sha256); n >= 0; n = read(in, buffer, sha256)) {
                digest.update(buffer, 0, n);
                zip.write(buffer, 0, n);
            }
        }
        if (!Hex.of(digest.digest()).equals(sha256)) {
            throw new ArtefactCorruptedException("artefact " + sha256 + " does not match its hash");
        }
    }

    private static int read(InputStream in, byte[] buffer, String sha256) {
        try {
            return in.read(buffer);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read artefact " + sha256, e);
        }
    }

    private static ZipEntry entry(String name, FileTime modified) {
        ZipEntry entry = new ZipEntry(name);
        entry.setLastModifiedTime(modified);
        return entry;
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("this Java runtime has no SHA-256", e);
        }
    }

    /**
     * Passes writes on until {@link #abandon()}; from then on every write, flush and close fails and passes nothing
     * on, so nothing more of an abandoned zip reaches the caller's stream (amendment A14).
     */
    private static final class Abandonable extends FilterOutputStream {

        private boolean abandoned;

        Abandonable(OutputStream out) {
            super(out);
        }

        void abandon() {
            abandoned = true;
        }

        @Override
        public void write(int b) throws IOException {
            refuseOnceAbandoned();
            out.write(b);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            refuseOnceAbandoned();
            out.write(b, off, len);
        }

        @Override
        public void flush() throws IOException {
            refuseOnceAbandoned();
            out.flush();
        }

        @Override
        public void close() throws IOException {
            refuseOnceAbandoned();
            out.close();
        }

        private void refuseOnceAbandoned() throws IOException {
            if (abandoned) {
                throw new IOException("the dossier zip was abandoned");
            }
        }
    }

    /** The {@code export} entry, and the tenant's chain from seq 1 to it. */
    private record Exported(EvidenceEntry entry, List<EvidenceEntry> chain) {
    }

    /** Counts the bytes written to the caller's stream; closing it only flushes, so that stream stays open. */
    private static final class Counting extends FilterOutputStream {

        long bytes;

        Counting(OutputStream out) {
            super(out);
        }

        @Override
        public void write(int b) throws IOException {
            out.write(b);
            bytes++;
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            out.write(b, off, len);
            bytes += len;
        }

        @Override
        public void close() throws IOException {
            flush();
        }
    }
}
