package com.witnyx.cloud.dossier;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The writers of layout v1: exact bytes, order, refusals, and the two resources. */
class DossierLayoutTest {

    private static final Instant GEN_TIME = Instant.parse("2026-11-07T13:00:00.456Z");

    @Test
    void thePathsAreThoseOfLayoutOne() {
        assertThat(List.of(DossierLayout.README, DossierLayout.SCRIPT, DossierLayout.PDF, DossierLayout.JSON,
                DossierLayout.CHECKSUMS, DossierLayout.ENTRIES, DossierLayout.SYSTEM, DossierLayout.CITATIONS))
                .containsExactly("README-verify.md", "verify.sh", "dossier.pdf", "dossier.json", "SHA256SUMS",
                        "evidence/entries.jsonl", "evidence/system.jsonl", "ledger/citations.txt");
        assertThat(DossierLayout.artefactPath(hex('a'))).isEqualTo("artefacts/" + hex('a'));
        assertThat(DossierLayout.anchorPath(7, DossierLayout.ANCHOR_TEXT)).isEqualTo("anchors/7/anchor.txt");
        assertThat(DossierLayout.anchorPath(7, DossierLayout.TOKEN)).isEqualTo("anchors/7/token.tsr");
        assertThat(DossierLayout.anchorPath(7, DossierLayout.TRUST)).isEqualTo("anchors/7/trust.pem");
    }

    @Test
    void pathHelpersRefuseWhatIsNotAHashOrAnAnchorFile() {
        assertThatThrownBy(() -> DossierLayout.artefactPath(hex('A')))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a hash must be 64 lowercase hex characters");
        assertThatThrownBy(() -> DossierLayout.artefactPath("../" + hex('a').substring(3)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> DossierLayout.anchorPath(0, DossierLayout.TOKEN))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("anchor ids start at 1");
        assertThatThrownBy(() -> DossierLayout.anchorPath(7, "../token.tsr"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unknown anchor file");
    }

    @Test
    void jsonlIsEachCanonicalTextOnItsOwnLine() {
        String first = "{\"recordedAt\":\"2026-11-07T13:00:00.456Z\",\"seq\":1}";
        String second = "{\"name\":\"M" + (char) 0xFC + "ller\",\"recordedAt\":\"2026-11-07T13:00:00.457Z\",\"seq\":2}";

        byte[] bytes = DossierLayout.jsonl(List.of(entry(first), entry(second)));

        assertThat(bytes).isEqualTo((first + "\n" + second + "\n").getBytes(StandardCharsets.UTF_8));
        assertThat(DossierLayout.jsonl(List.of())).isEmpty();
    }

    /**
     * {@code verify.sh} reads an entry only with {@code recordedAt} in the fixed form {@code uuuu-MM-ddTHH:mm:ss.SSSZ},
     * which keeps string order time order: the writer refuses any other, such as a year past 9999.
     */
    @ParameterizedTest
    @ValueSource(strings = {"2026-11-17T10:07:51Z", "2026-1-01T10:07:51.000Z", "+10000-01-01T00:00:00.000Z",
            "2026-11-17T10:07:51.0000Z", "2026-11-17 10:07:51.000Z", ""})
    void jsonlRefusesARecordedAtTheScriptWouldRefuse(String recordedAt) {
        EvidenceEntry good = entry("{\"recordedAt\":\"2026-11-07T13:00:00.456Z\",\"seq\":1}");
        EvidenceEntry bad = entry("{\"actor\":\"system\",\"recordedAt\":\"" + recordedAt + "\",\"seq\":2}");

        assertThatThrownBy(() -> DossierLayout.jsonl(List.of(good, bad)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("an entry's recordedAt must be uuuu-MM-ddTHH:mm:ss.SSSZ");
        assertThatThrownBy(() -> DossierLayout.jsonl(List.of(entry("{\"seq\":1}"))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("an entry's recordedAt must be uuuu-MM-ddTHH:mm:ss.SSSZ");
    }

    @Test
    void anchorTextIsOneFieldPerLineWithTheLeavesInIndexOrder() {
        AnchorRecord anchor = new AnchorRecord(7, hex('e'), 6, "verify-tsa", true, GEN_TIME, hex('a'), hex('b'),
                List.of(new LeafRecord(42, 13, hex('d'), 5, List.of(hex('1'), hex('2'))),
                        new LeafRecord(1, 1250, hex('c'), 0, List.of(hex('3'), hex('4'), hex('5')))));

        assertThat(text(DossierLayout.anchorText(anchor))).isEqualTo("""
                anchor 7
                root %s
                tree-size 6
                gen-time 1794056400 2026-11-07T13:00:00.456Z
                provider verify-tsa
                qualified true
                token %s
                trust %s
                leaf 1 1250 %s 0
                proof %s
                proof %s
                proof %s
                leaf 42 13 %s 5
                proof %s
                proof %s
                """.formatted(hex('e'), hex('a'), hex('b'), hex('c'), hex('3'), hex('4'), hex('5'), hex('d'),
                hex('1'), hex('2')));
    }

    @Test
    void anchorTextWritesADashForAnAnchorWithoutACertificateChain() {
        AnchorRecord anchor = new AnchorRecord(9, hex('e'), 1, "interim-tsa", false,
                Instant.parse("1970-01-01T00:00:01.999Z"), hex('a'), null, List.of());

        assertThat(text(DossierLayout.anchorText(anchor))).isEqualTo("""
                anchor 9
                root %s
                tree-size 1
                gen-time 1 1970-01-01T00:00:01.999Z
                provider interim-tsa
                qualified false
                token %s
                trust -
                """.formatted(hex('e'), hex('a')));
    }

    @Test
    void anchorTextRefusesAHashOrAProviderThatWouldBreakALine() {
        AnchorRecord badProof = new AnchorRecord(7, hex('e'), 2, "verify-tsa", true, GEN_TIME, hex('a'), null,
                List.of(new LeafRecord(1, 1, hex('c'), 0, List.of(hex('3') + "\nleaf"))));
        AnchorRecord badProvider = new AnchorRecord(7, hex('e'), 2, "verify tsa", true, GEN_TIME, hex('a'), null,
                List.of());

        assertThatThrownBy(() -> DossierLayout.anchorText(badProof))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a hash must be 64 lowercase hex characters");
        assertThatThrownBy(() -> DossierLayout.anchorText(badProvider))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("provider must be a configured name");
    }

    /**
     * {@code verify.sh} reads a chain or seq of at most 15 digits, which awk's numbers hold exactly: the writers
     * refuse a larger one in an entry line and in a leaf line of {@code anchor.txt}, and take the largest.
     */
    @Test
    void theWritersRefuseAChainOrSeqOfMoreThanFifteenDigits() {
        long largest = 999_999_999_999_999L;
        String line = "{\"recordedAt\":\"2026-11-07T13:00:00.456Z\",\"seq\":1}";
        for (EvidenceEntry entry : List.of(entry(largest + 1, 1, line), entry(1, largest + 1, line),
                entry(Long.MAX_VALUE, Long.MAX_VALUE, line))) {
            assertThatThrownBy(() -> DossierLayout.jsonl(List.of(entry)))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("a chain or seq must be at most 999999999999999");
        }
        assertThat(DossierLayout.jsonl(List.of(entry(largest, largest, line)))).isEqualTo(bytes(line + "\n"));

        for (long[] chainAndSeq : new long[][] {{largest + 1, 1}, {1, largest + 1}}) {
            AnchorRecord anchor = new AnchorRecord(7, hex('e'), 1, "verify-tsa", true, GEN_TIME, hex('a'), null,
                    List.of(new LeafRecord(chainAndSeq[0], chainAndSeq[1], hex('c'), 0, List.of())));
            assertThatThrownBy(() -> DossierLayout.anchorText(anchor))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("a chain or seq must be at most 999999999999999");
        }
        assertThat(text(DossierLayout.anchorText(new AnchorRecord(7, hex('e'), 1, "verify-tsa", true, GEN_TIME,
                hex('a'), null, List.of(new LeafRecord(largest, largest, hex('c'), 0, List.of()))))))
                .contains("\nleaf 999999999999999 999999999999999 " + hex('c') + " 0\n");
    }

    /** What {@code verify.sh} refuses in {@code anchor.txt}: an id below 1, an empty tree, a leaf outside it. */
    @Test
    void anchorTextRefusesAnIdATreeSizeOrALeafIndexTheScriptWouldRefuse() {
        assertThatThrownBy(() -> DossierLayout.anchorText(anchor(0, 2, 1)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("anchor ids start at 1");
        assertThatThrownBy(() -> DossierLayout.anchorText(new AnchorRecord(7, hex('e'), 0, "verify-tsa", true,
                GEN_TIME, hex('a'), null, List.of())))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a tree has at least one leaf");
        for (int index : new int[] {2, 3, -1}) {
            assertThatThrownBy(() -> DossierLayout.anchorText(anchor(7, 2, index)))
                    .as("index %d", index)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("a leaf index must be below the tree size");
        }
        assertThat(text(DossierLayout.anchorText(anchor(1, 2, 1)))).startsWith("anchor 1\n").contains(" 1\nproof ");
    }

    @Test
    void citationsAreSortedInByteOrderWithoutRepeatsAndADayIsADate() {
        SightingRecord osv = new SightingRecord("osv", "GHSA-4v7x-pqr2-9c3m", "observed",
                Instant.parse("2024-02-28T06:00:00.789Z"), false, null, hex('1'), 1201, "body", hex('1'));
        SightingRecord kev = new SightingRecord("cisa-kev", "CVE-2024-12345", "reconstructed",
                Instant.parse("2024-02-12T00:00:00Z"), true, "cisa-kev:dateAdded", hex('3'), 1300, "manifest",
                hex('4'));
        SightingRecord euvd = new SightingRecord("euvd", "EUVD-2024-12345", "observed",
                Instant.parse("2024-02-29T23:59:59.999999Z"), false, null, hex('5'), 999, "body", hex('5'));

        byte[] bytes = DossierLayout.citations(List.of(osv, kev, euvd, osv));

        assertThat(text(bytes)).isEqualTo(
                "cisa-kev CVE-2024-12345 reconstructed 2024-02-12 1300 " + hex('3') + " manifest " + hex('4') + "\n"
                        + "euvd EUVD-2024-12345 observed 2024-02-29T23:59:59.999Z 999 " + hex('5') + " body "
                        + hex('5') + "\n"
                        + "osv GHSA-4v7x-pqr2-9c3m observed 2024-02-28T06:00:00.789Z 1201 " + hex('1') + " body "
                        + hex('1') + "\n");
        assertThat(DossierLayout.citations(List.of())).isEmpty();
    }

    @Test
    void citationsRefuseAFieldThatWouldBreakTheLine() {
        assertThatThrownBy(() -> DossierLayout.citations(List.of(sighting("osv", "GHSA two", "body"))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a citation field must be one word");
        assertThatThrownBy(() -> DossierLayout.citations(List.of(sighting("osv", "GHSA-1", "snapshot"))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("via must be body or manifest");
        assertThatThrownBy(() -> DossierLayout.citations(List.of(sighting("osv", "GHSA-1" + "\n", "body"))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a citation field must be one word");
    }

    /**
     * {@code verify.sh} reads a source as {@code [a-z0-9-]+} and a grade as {@code [a-z]+}: the writer refuses what
     * the script would, and every hash that is not 64 lowercase hex. A record id keeps its wider pattern.
     */
    @Test
    void citationsRefuseASourceGradeOrHashTheScriptWouldRefuse() {
        for (String source : List.of("osv" + "\n", "OSV", "cisa_kev", "cisa.kev", "cisa:kev", "")) {
            assertThatThrownBy(() -> DossierLayout.citations(List.of(sighting(source, "GHSA-1", "body"))))
                    .as(source)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("a citation source must be lowercase letters, digits and hyphens");
        }
        for (String grade : List.of("Observed", "re-constructed", "observed.", "")) {
            assertThatThrownBy(() -> DossierLayout.citations(List.of(new SightingRecord("osv", "GHSA-1", grade,
                    GEN_TIME, false, null, hex('1'), 1, "body", hex('1')))))
                    .as(grade)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("a citation grade must be lowercase letters");
        }
        assertThatThrownBy(() -> DossierLayout.citations(List.of(new SightingRecord("osv", "GHSA-1", "observed",
                GEN_TIME, false, null, hex('1').substring(1), 1, "body", hex('1')))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a hash must be 64 lowercase hex characters");
        assertThatThrownBy(() -> DossierLayout.citations(List.of(new SightingRecord("osv", "GHSA-1", "observed",
                GEN_TIME, false, null, hex('1'), 1, "manifest", hex('A')))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a hash must be 64 lowercase hex characters");
        assertThat(text(DossierLayout.citations(List.of(sighting("cisa-kev2", "RHSA-2023:1234.x_y", "body")))))
                .startsWith("cisa-kev2 RHSA-2023:1234.x_y observed ");
    }

    @Test
    void checksumsListEveryFileButThemselvesAndTheTenantChainInPathOrder() {
        Map<String, byte[]> files = new LinkedHashMap<>();
        files.put(DossierLayout.SCRIPT, bytes("abc"));
        files.put(DossierLayout.CHECKSUMS, bytes("ignored"));
        files.put(DossierLayout.ENTRIES, bytes("ignored"));
        files.put(DossierLayout.JSON, bytes(""));
        files.put(DossierLayout.artefactPath(hex('f')), bytes("abc"));
        files.put(DossierLayout.anchorPath(12, DossierLayout.TOKEN), bytes(""));
        files.put(DossierLayout.README, bytes("abc"));

        String abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        String empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assertThat(text(DossierLayout.checksums(files))).isEqualTo(
                abc + "  README-verify.md\n"
                        + empty + "  anchors/12/token.tsr\n"
                        + abc + "  artefacts/" + hex('f') + "\n"
                        + empty + "  dossier.json\n"
                        + abc + "  verify.sh\n");
    }

    @ParameterizedTest
    @ValueSource(strings = {"/etc/passwd", "a/../b", "..", "a..b", "./a", "a/./b", "a//b", "a/", "a b", "a\nb",
            "C:x", ""})
    void checksumsRefuseAPathTheScriptWouldRefuse(String path) {
        assertThatThrownBy(() -> DossierLayout.checksums(Map.of(path, bytes("x"))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unsafe dossier path");
    }

    /** An artefact's name is its hash: the lines from the hashes are the lines from the bytes (amendment A13). */
    @Test
    void checksumsOfHashesGiveTheSameLinesAsChecksumsOfTheBytes() {
        Map<String, byte[]> files = new LinkedHashMap<>();
        files.put(DossierLayout.SCRIPT, bytes("abc"));
        files.put(DossierLayout.CHECKSUMS, bytes("ignored"));
        files.put(DossierLayout.ENTRIES, bytes("ignored"));
        files.put(DossierLayout.JSON, bytes(""));
        files.put(DossierLayout.artefactPath(hex('f')), bytes("abc"));
        files.put(DossierLayout.README, bytes("abc"));
        TreeMap<String, String> hashes = new TreeMap<>(Comparator.reverseOrder());
        files.forEach((path, content) -> hashes.put(path, Sha256.hex(content)));

        assertThat(DossierLayout.checksumsOfHashes(hashes)).isEqualTo(DossierLayout.checksums(files));
    }

    @Test
    void checksumsOfHashesRefuseAHashTheScriptWouldRefuseAndAnUnsafePath() {
        for (String hash : List.of(hex('A'), hex('a').substring(1), "", hex('a') + "\n")) {
            assertThatThrownBy(() -> DossierLayout.checksumsOfHashes(new TreeMap<>(Map.of(DossierLayout.JSON, hash))))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("a hash must be 64 lowercase hex characters");
        }
        assertThatThrownBy(() -> DossierLayout.checksumsOfHashes(new TreeMap<>(Map.of("a/../b", hex('a')))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("unsafe dossier path");
    }

    @Test
    void theResourcesArePrintableAsciiWithNewlines() {
        String script = text(DossierLayout.verifyScript());
        String readme = text(DossierLayout.readme());

        assertThat(script).startsWith("#!/bin/sh\n").endsWith("\n");
        assertThat(readme).startsWith("# ").endsWith("\n");
        for (String resource : List.of(script, readme)) {
            assertThat(resource.chars().filter(c -> c != '\n' && (c < 0x20 || c > 0x7E)).count()).isZero();
        }
    }

    @Test
    void theScriptUsesNoShellExtensionsAndNoToolBeyondItsList() {
        String script = text(DossierLayout.verifyScript());

        for (String extension : List.of("[[", "local ", "$'", "echo -e", "source ", "<<<",
                "bash", "mktemp", "sha256sum", "shasum", "xxd", "jq ", "base64", "curl", "wget")) {
            assertThat(script).as(extension).doesNotContain(extension);
        }
    }

    @Test
    void theGuideCarriesTheStatementAndNoForbiddenClaim() {
        String readme = text(DossierLayout.readme());
        String lower = readme.toLowerCase(Locale.ROOT);

        assertThat(readme).contains(Dossier.STATEMENT).contains("sh verify.sh -t ");
        for (String claim : List.of("court-proof", "guarantee", "compliant", "compliance", "legally binding")) {
            assertThat(lower).as(claim).doesNotContain(claim);
        }
        assertThat(readme).doesNotContainPattern("\\bCRA\\b");
    }

    /** An anchor of {@code treeSize} leaves with one leaf, at {@code index}. */
    private static AnchorRecord anchor(long id, int treeSize, int index) {
        return new AnchorRecord(id, hex('e'), treeSize, "verify-tsa", true, GEN_TIME, hex('a'), null,
                List.of(new LeafRecord(1, 1, hex('c'), index, List.of(hex('3')))));
    }

    private static SightingRecord sighting(String source, String record, String via) {
        return new SightingRecord(source, record, "observed", GEN_TIME, false, null, hex('1'), 1, via, hex('1'));
    }

    private static EvidenceEntry entry(String canonical) {
        return entry(1, 1, canonical);
    }

    private static EvidenceEntry entry(long chain, long seq, String canonical) {
        return new EvidenceEntry(chain, null, seq, EvidenceType.SOURCE_SNAPSHOT, GEN_TIME, "system", Map.of(),
                List.of(), EvidenceEntry.GENESIS_PREV, hex('0'), canonical);
    }

    private static String hex(char digit) {
        return String.valueOf(digit).repeat(64);
    }

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static String text(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }
}
