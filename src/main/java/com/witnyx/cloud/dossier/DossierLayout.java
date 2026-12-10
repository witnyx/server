package com.witnyx.cloud.dossier;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.EvidenceEntry;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The files of a dossier, layout v1: their paths inside the dossier's folder, and the bytes of the text files this
 * class writes. Every text file is UTF-8, with a {@code '\n'} after every line. {@code verify.sh} reads these
 * formats with POSIX tools, field by field, so each writer refuses a value that would break a line or a field.
 */
public final class DossierLayout {

    public static final String README = "README-verify.md";
    public static final String SCRIPT = "verify.sh";
    public static final String PDF = "dossier.pdf";
    public static final String JSON = "dossier.json";
    public static final String CHECKSUMS = "SHA256SUMS";
    public static final String ENTRIES = "evidence/entries.jsonl";
    public static final String SYSTEM = "evidence/system.jsonl";
    public static final String CITATIONS = "ledger/citations.txt";

    /** The anchor's description, in the anchor's folder. */
    public static final String ANCHOR_TEXT = "anchor.txt";
    /** The DER-encoded RFC 3161 token, in the anchor's folder. */
    public static final String TOKEN = "token.tsr";
    /** The provider's certificate chain, in the anchor's folder; absent when the anchor has none. */
    public static final String TRUST = "trust.pem";

    private static final Set<String> ANCHOR_FILES = Set.of(ANCHOR_TEXT, TOKEN, TRUST);
    private static final DateTimeFormatter INSTANT =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("uuuu-MM-dd").withZone(ZoneOffset.UTC);
    /** A relative path of safe characters; {@link #safePath} also refuses {@code .} and {@code ..}. */
    private static final Pattern PATH = Pattern.compile("[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*");
    /** One field of a line: never a space, a newline or anything outside ASCII. */
    private static final Pattern WORD = Pattern.compile("[A-Za-z0-9._:-]+");
    /** A citation's source, as {@code verify.sh} reads it. */
    private static final Pattern SOURCE = Pattern.compile("[a-z0-9-]+");
    /** A citation's grade, as {@code verify.sh} reads it. */
    private static final Pattern GRADE = Pattern.compile("[a-z]+");
    /** A timestamp provider's configured name ({@code AnchorProperties}). */
    private static final Pattern PROVIDER = Pattern.compile("[a-z0-9-]{1,40}");
    /** The {@code recordedAt} key of a canonical entry line, and its value. */
    private static final Pattern RECORDED_KEY = Pattern.compile("\"recordedAt\":\"([^\"]*)\"");
    /**
     * An entry's {@code recordedAt}, as {@code verify.sh} reads it: {@code uuuu-MM-ddTHH:mm:ss.SSSZ}, which keeps
     * string order time order.
     */
    private static final Pattern RECORDED_AT =
            Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{3}Z");
    /** The largest chain or seq {@code verify.sh} reads: 15 digits, which awk's numbers hold exactly. */
    private static final long LARGEST_NUMBER = 999_999_999_999_999L;

    private DossierLayout() {
    }

    /**
     * {@code artefacts/<sha256>}.
     *
     * @throws IllegalArgumentException unless {@code sha256} is 64 lowercase hex characters
     */
    public static String artefactPath(String sha256) {
        return "artefacts/" + sha256(sha256);
    }

    /**
     * {@code anchors/<anchor id>/<file>}, where {@code file} is {@link #ANCHOR_TEXT}, {@link #TOKEN} or
     * {@link #TRUST}.
     *
     * @throws IllegalArgumentException for an anchor id below 1 or another file name
     */
    public static String anchorPath(long anchorId, String file) {
        if (anchorId < 1) {
            throw new IllegalArgumentException("anchor ids start at 1");
        }
        if (!ANCHOR_FILES.contains(file)) {
            throw new IllegalArgumentException("unknown anchor file");
        }
        return "anchors/" + anchorId + "/" + file;
    }

    /**
     * Each entry's stored canonical text, then {@code '\n'}, in the given order.
     *
     * @throws IllegalArgumentException when an entry's {@code recordedAt} is not {@code uuuu-MM-ddTHH:mm:ss.SSSZ}
     *                                  (a year past 9999, say), or its chain or seq is above 999999999999999: a
     *                                  line {@code verify.sh} refuses
     */
    public static byte[] jsonl(List<EvidenceEntry> entries) {
        StringBuilder out = new StringBuilder();
        for (EvidenceEntry entry : entries) {
            chainOrSeq(entry.chainId());
            chainOrSeq(entry.seq());
            // The first such key is the entry's own: the keys before it never hold one, and the subject comes after.
            Matcher recorded = RECORDED_KEY.matcher(entry.canonical());
            if (!recorded.find() || !RECORDED_AT.matcher(recorded.group(1)).matches()) {
                throw new IllegalArgumentException("an entry's recordedAt must be uuuu-MM-ddTHH:mm:ss.SSSZ");
            }
            out.append(entry.canonical()).append('\n');
        }
        return out.toString().getBytes(StandardCharsets.UTF_8);
    }

    /**
     * {@code anchor.txt}: one field per line, in the layout's order, then each leaf in index order followed by its
     * proof hashes. {@code gen-time} gives the token time rounded down to the second, then the time with
     * milliseconds; {@code trust} is {@code -} when the anchor has no certificate chain.
     *
     * @throws IllegalArgumentException when the anchor id is below 1, the tree has no leaf, a leaf's index is not
     *                                  below the tree size, a leaf's chain or seq is above 999999999999999, a hash
     *                                  is not 64 lowercase hex characters, or the provider is not a configured
     *                                  name: each a file {@code verify.sh} refuses
     */
    public static byte[] anchorText(AnchorRecord anchor) {
        if (anchor.id() < 1) {
            throw new IllegalArgumentException("anchor ids start at 1");
        }
        if (anchor.treeSize() < 1) {
            throw new IllegalArgumentException("a tree has at least one leaf");
        }
        if (!PROVIDER.matcher(anchor.provider()).matches()) {
            throw new IllegalArgumentException("provider must be a configured name");
        }
        StringBuilder out = new StringBuilder();
        out.append("anchor ").append(anchor.id()).append('\n');
        out.append("root ").append(sha256(anchor.root())).append('\n');
        out.append("tree-size ").append(anchor.treeSize()).append('\n');
        out.append("gen-time ").append(anchor.genTime().getEpochSecond()).append(' ')
                .append(INSTANT.format(anchor.genTime())).append('\n');
        out.append("provider ").append(anchor.provider()).append('\n');
        out.append("qualified ").append(anchor.qualified()).append('\n');
        out.append("token ").append(sha256(anchor.token())).append('\n');
        out.append("trust ").append(anchor.trust() == null ? "-" : sha256(anchor.trust())).append('\n');
        List<LeafRecord> leaves = anchor.leaves().stream().sorted(Comparator.comparingInt(LeafRecord::index)).toList();
        for (LeafRecord leaf : leaves) {
            if (leaf.index() < 0 || leaf.index() >= anchor.treeSize()) {
                throw new IllegalArgumentException("a leaf index must be below the tree size");
            }
            chainOrSeq(leaf.chain());
            chainOrSeq(leaf.seq());
            out.append("leaf ").append(leaf.chain()).append(' ').append(leaf.seq()).append(' ')
                    .append(sha256(leaf.entryHash())).append(' ').append(leaf.index()).append('\n');
            for (String hash : leaf.proof()) {
                out.append("proof ").append(sha256(hash)).append('\n');
            }
        }
        return out.toString().getBytes(StandardCharsets.UTF_8);
    }

    /**
     * {@code ledger/citations.txt}: one line per sighting, {@code <source> <record> <grade> <as of> <system seq>
     * <document> <via> <via sha256>}, sorted in byte order, without repeats. {@code <as of>} is the date
     * {@code uuuu-MM-dd} for a day-precision sighting, else the instant with milliseconds. No sightings give an
     * empty file.
     *
     * @throws IllegalArgumentException as {@code verify.sh} would refuse the line: when the source is not of
     *                                  {@code [a-z0-9-]}, the record not one word of {@code [A-Za-z0-9._:-]}, the
     *                                  grade not of {@code [a-z]}, {@code via} not {@code body} or
     *                                  {@code manifest}, or a hash not 64 lowercase hex
     */
    public static byte[] citations(List<SightingRecord> sightings) {
        TreeSet<String> lines = new TreeSet<>();
        for (SightingRecord sighting : sightings) {
            if (!sighting.via().equals("body") && !sighting.via().equals("manifest")) {
                throw new IllegalArgumentException("via must be body or manifest");
            }
            if (!SOURCE.matcher(sighting.source()).matches()) {
                throw new IllegalArgumentException("a citation source must be lowercase letters, digits and hyphens");
            }
            if (!GRADE.matcher(sighting.grade()).matches()) {
                throw new IllegalArgumentException("a citation grade must be lowercase letters");
            }
            lines.add(String.join(" ",
                    sighting.source(),
                    word(sighting.record()),
                    sighting.grade(),
                    asOf(sighting),
                    Long.toString(sighting.systemSeq()),
                    sha256(sighting.document()),
                    sighting.via(),
                    sha256(sighting.viaSha256())));
        }
        StringBuilder out = new StringBuilder();
        for (String line : lines) {
            out.append(line).append('\n');
        }
        return out.toString().getBytes(StandardCharsets.UTF_8);
    }

    /**
     * {@code SHA256SUMS}: {@code <sha256>  <path>} for every file but {@link #CHECKSUMS} and {@link #ENTRIES},
     * sorted by path in byte order.
     *
     * @throws IllegalArgumentException for a path that is absolute, holds {@code .} or {@code ..} as a part, or
     *                                  has a character outside {@code [A-Za-z0-9._/-]}
     */
    public static byte[] checksums(Map<String, byte[]> files) {
        SortedMap<String, String> hashes = new TreeMap<>();
        for (Map.Entry<String, byte[]> file : files.entrySet()) {
            hashes.put(file.getKey(), Sha256.hex(file.getValue()));
        }
        return checksumsOfHashes(hashes);
    }

    /**
     * {@code SHA256SUMS} from each file's SHA-256 rather than its bytes, so a file need not be in memory: an
     * artefact's name is its SHA-256 (plan C5A, amendment A13). The same lines as {@link #checksums}.
     *
     * @param hashes each path and the lowercase hex SHA-256 of its bytes
     * @throws IllegalArgumentException for a path {@link #checksums} refuses, or a hash that is not 64 lowercase hex
     *                                  characters
     */
    public static byte[] checksumsOfHashes(SortedMap<String, String> hashes) {
        // Paths are ASCII once checked, so String order is byte order.
        TreeMap<String, String> sorted = new TreeMap<>();
        for (Map.Entry<String, String> file : hashes.entrySet()) {
            sorted.put(safePath(file.getKey()), file.getValue());
        }
        StringBuilder out = new StringBuilder();
        for (Map.Entry<String, String> file : sorted.entrySet()) {
            if (file.getKey().equals(CHECKSUMS) || file.getKey().equals(ENTRIES)) {
                continue;
            }
            out.append(sha256(file.getValue())).append("  ").append(file.getKey()).append('\n');
        }
        return out.toString().getBytes(StandardCharsets.US_ASCII);
    }

    /** The bytes of {@code verify.sh}, the resource {@code dossier/verify.sh}. */
    public static byte[] verifyScript() {
        return resource("dossier/verify.sh");
    }

    /** The bytes of {@code README-verify.md}, the resource {@code dossier/README-verify.md}. */
    public static byte[] readme() {
        return resource("dossier/README-verify.md");
    }

    private static String asOf(SightingRecord sighting) {
        Instant asOf = sighting.asOf();
        return sighting.dayPrecision() ? DAY.format(asOf) : INSTANT.format(asOf);
    }

    private static void chainOrSeq(long number) {
        if (number > LARGEST_NUMBER) {
            throw new IllegalArgumentException("a chain or seq must be at most 999999999999999");
        }
    }

    private static String word(String field) {
        if (!WORD.matcher(field).matches()) {
            throw new IllegalArgumentException("a citation field must be one word");
        }
        return field;
    }

    private static String sha256(String hash) {
        if (!Sha256.isHex(hash)) {
            throw new IllegalArgumentException("a hash must be 64 lowercase hex characters");
        }
        return hash;
    }

    private static String safePath(String path) {
        if (!PATH.matcher(path).matches()) {
            throw new IllegalArgumentException("unsafe dossier path");
        }
        for (String part : path.split("/")) {
            if (part.equals(".") || part.contains("..")) {
                throw new IllegalArgumentException("unsafe dossier path");
            }
        }
        return path;
    }

    private static byte[] resource(String name) {
        try (InputStream in = DossierLayout.class.getClassLoader().getResourceAsStream(name)) {
            if (in == null) {
                throw new IllegalStateException("dossier resource missing");
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException("dossier resource unreadable", e);
        }
    }
}
