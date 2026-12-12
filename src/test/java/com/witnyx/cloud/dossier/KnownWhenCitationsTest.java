package com.witnyx.cloud.dossier;

import com.witnyx.cloud.DatabaseTest;
import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.evidence.EvidenceType;
import com.witnyx.cloud.ledger.KnownWhen.Vulnerability;
import com.witnyx.cloud.ledger.KnownWhenService;
import com.witnyx.cloud.ledger.LedgerStore;
import com.witnyx.cloud.ledger.Observation;
import com.witnyx.cloud.testing.MutableClock;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.PurlQualifiers;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import static com.witnyx.cloud.ledger.Observation.OBSERVED;
import static com.witnyx.cloud.ledger.Observation.RECONSTRUCTED;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * Known-when citations through the ledger tables and the system chain (rulings 6 and 7). The database is shared and
 * keeps its rows, so each test uses packages ({@code npm:known-when-citations-<uuid>}), record IDs
 * ({@code KWC-<uuid>}, {@code GHSA-<uuid>}) and CVE IDs ({@code CVE-2094-} and 15 random digits) of its own, and input
 * rows of kind {@code document} only. It appends its own system entries and reads them by their seqs. They are shaped
 * like an archiver snapshot (a {@code body}) and a batch run (a {@code manifest}), but name the source
 * {@code known-when-citations-test}, which no ledger parser reads and no coverage counts. The artefacts they name are
 * not stored: the citations read hashes only.
 */
class KnownWhenCitationsTest extends DatabaseTest {

    private static final String SOURCE = "known-when-citations-test";
    private static final Instant OSV_AT = Instant.parse("2026-11-02T02:50:12.345Z");
    private static final Instant OSV_LATER = Instant.parse("2026-11-03T02:50:12.345Z");
    private static final Instant ENISA_AT = Instant.parse("2026-10-20T08:00:00.250Z");
    private static final Instant GHSA_AT = Instant.parse("2022-01-05T17:20:31Z");
    /** A pre-2025 KEV {@code dateAdded}: a calendar date, stored as 00:00 UTC. */
    private static final Instant DATE_ADDED = Instant.parse("2021-12-10T00:00:00Z");
    private static final String KEV_REF = "cisa-kev:dateAdded@2dd57cfafb7bfc237b22d9cb0749fe44923d8c3f";
    private static final String GHSA_REF = "github/advisory-database@6c1d8e1b2f0a4c3e9d7b5a8f1e2c3d4b5a6f7e8d"
            + ":advisories/github-reviewed/2022/01/advisory.json";
    /** A seq the system chain never reaches. */
    private static final long NO_SUCH_SEQ = 4_000_000_000_000_000_000L;
    /** Every version before 2.0.0. */
    private static final Map<String, Object> BEFORE_2 = Map.of("ranges", List.of(Map.of("type", "SEMVER",
            "events", List.of(Map.of("introduced", "0"), Map.of("fixed", "2.0.0")))), "versions", List.of());

    @Autowired
    KnownWhenCitations citations;

    @Autowired
    KnownWhenService knownWhen;

    @Autowired
    LedgerStore ledger;

    @Autowired
    EvidenceLog evidence;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    MutableClock clock;

    @Test
    void aBatchRunsSightingCitesTheRunsManifest() {
        String name = name();
        String record = recordId();
        String cve = cve();
        String document = sha256();
        String manifest = sha256();
        long seq = batchEntry(manifest);
        insert(seq, osv(record, cve, name, OSV_AT, document));

        assertThat(citations.forFinding(purl(name), List.of(cve))).contains(new KnownWhenRecord(
                List.of(cve, record),
                List.of(new SightingRecord("osv", record, OBSERVED, OSV_AT, false, null, document, seq, "manifest",
                        manifest)),
                null));
    }

    @Test
    void anArchivedSnapshotsSightingCitesItsBody() {
        String name = name();
        String record = recordId();
        String cve = cve();
        String osvDocument = sha256();
        String osvManifest = sha256();
        String enisaBody = sha256();
        long osvSeq = batchEntry(osvManifest);
        long enisaSeq = bodyEntry(enisaBody);
        insert(osvSeq, osv(record, cve, name, OSV_AT, osvDocument));
        // ENISA's exploited list, archived as one document: the snapshot's body
        insert(enisaSeq, new Observation("enisa-kev", OBSERVED, cve, List.of(), null, null, true, ENISA_AT,
                enisaBody, null));

        SightingRecord enisa = new SightingRecord("enisa-kev", cve, OBSERVED, ENISA_AT, false, null, enisaBody,
                enisaSeq, "body", enisaBody);
        assertThat(citations.forFinding(purl(name), List.of(cve))).contains(new KnownWhenRecord(
                List.of(cve, record),
                List.of(enisa, new SightingRecord("osv", record, OBSERVED, OSV_AT, false, null, osvDocument, osvSeq,
                        "manifest", osvManifest)),
                enisa));
    }

    @Test
    void aKevDateAddedIsADaySightingAndOtherHistoryDatesAreInstants() {
        String name = name();
        String record = recordId();
        String ghsaRecord = "GHSA-" + UUID.randomUUID();
        String cve = cve();
        String osvDocument = sha256();
        String osvManifest = sha256();
        String ghsaDocument = sha256();
        String ghsaManifest = sha256();
        String kevDocument = sha256();
        String kevManifest = sha256();
        long osvSeq = batchEntry(osvManifest);
        long ghsaSeq = batchEntry(ghsaManifest);
        long kevSeq = batchEntry(kevManifest);
        insert(osvSeq, osv(record, cve, name, OSV_AT, osvDocument));
        // a ghsa-history run: reconstructed from a commit, an instant
        insert(ghsaSeq, new Observation("ghsa", RECONSTRUCTED, ghsaRecord, List.of(cve), "npm:" + name, BEFORE_2,
                false, GHSA_AT, ghsaDocument, GHSA_REF));
        // a kev-history run: the catalog's first version gives the pre-2025 dateAdded, a calendar date
        insert(kevSeq, new Observation("cisa-kev", RECONSTRUCTED, cve, List.of(), null, null, true, DATE_ADDED,
                kevDocument, KEV_REF));
        long systemChain = evidence.systemChainId();
        EvidenceLog log = spy(new EvidenceLog(jdbc, clock));

        SightingRecord kev = new SightingRecord("cisa-kev", cve, RECONSTRUCTED, DATE_ADDED, true, KEV_REF,
                kevDocument, kevSeq, "manifest", kevManifest);
        assertThat(new KnownWhenCitations(knownWhen, log).forFinding(purl(name), List.of(cve)))
                .contains(new KnownWhenRecord(
                        List.of(cve, ghsaRecord, record),
                        List.of(kev,
                                new SightingRecord("osv", record, OBSERVED, OSV_AT, false, null, osvDocument, osvSeq,
                                        "manifest", osvManifest),
                                new SightingRecord("ghsa", ghsaRecord, RECONSTRUCTED, GHSA_AT, false, GHSA_REF,
                                        ghsaDocument, ghsaSeq, "manifest", ghsaManifest)),
                        kev));
        // cited twice, as listed and as exploited, and read once
        verify(log).entries(systemChain, kevSeq, 1);
    }

    @Test
    void theFindingsIdentifiersMatchWhateverTheirCase() {
        String name = name();
        String record = recordId();
        String cve = cve();
        long seq = batchEntry(sha256());
        insert(seq, osv(record, cve, name, OSV_AT, sha256()));

        assertThat(citations.forFinding(purl(name), List.of(cve.toLowerCase(Locale.ROOT))))
                .map(KnownWhenRecord::ids)
                .contains(List.of(cve, record));
        assertThat(citations.forFinding(purl(name), List.of(record.toUpperCase(Locale.ROOT))))
                .map(KnownWhenRecord::ids)
                .contains(List.of(cve, record));
    }

    @Test
    void theVulnerabilitySharingAnIdentifierIsKeptEvenWhenItIsNotFirst() {
        String name = name();
        String first = recordId();
        String second = recordId();
        String firstCve = cve();
        String secondCve = cve();
        String firstDocument = sha256();
        String secondDocument = sha256();
        String manifest = sha256();
        // one OSV run lists both records
        long seq = batchEntry(manifest);
        insert(seq, osv(first, firstCve, name, OSV_AT, firstDocument),
                osv(second, secondCve, name, OSV_LATER, secondDocument));
        assertThat(knownWhen.knownWhen(Purl.parse(purl(name)), PurlQualifiers.NONE).vulnerabilities())
                .extracting(Vulnerability::ids)
                .containsExactly(List.of(firstCve, first), List.of(secondCve, second));

        assertThat(citations.forFinding(purl(name), List.of("CVE-2094-000000000000000", secondCve)))
                .contains(new KnownWhenRecord(
                        List.of(secondCve, second),
                        List.of(new SightingRecord("osv", second, OBSERVED, OSV_LATER, false, null, secondDocument,
                                seq, "manifest", manifest)),
                        null));
        assertThat(citations.forFinding(purl(name), List.of(firstCve)))
                .map(KnownWhenRecord::ids)
                .contains(List.of(firstCve, first));
    }

    /** A finding's package URL keeps the epoch it was stored with, and OSV writes the fix as 1:1.0-2 (issue #10). */
    @Test
    void theEpochOfTheStoredPackageUrlCounts() {
        String name = name();
        String record = recordId();
        String cve = cve();
        insert(batchEntry(sha256()), new Observation("osv", OBSERVED, record, List.of(cve), "rpm:" + name,
                Map.of("ranges", List.of(Map.of("type", "ECOSYSTEM", "events",
                        List.of(Map.of("introduced", "0"), Map.of("fixed", "1:1.0-2")))), "versions", List.of()),
                false, OSV_AT, sha256(), null));
        String stored = "pkg:rpm/almalinux/" + name + "@1.0-2";

        assertThat(citations.forFinding(stored + "?epoch=1", List.of(cve))).isEmpty();
        assertThat(citations.forFinding(stored, List.of(cve))).map(KnownWhenRecord::ids).contains(List.of(cve, record));
    }

    @Test
    void noAnswerForANullUnparsableOrVersionlessPackageUrl() {
        String name = name();
        String cve = cve();
        insert(batchEntry(sha256()), osv(recordId(), cve, name, OSV_AT, sha256()));

        assertThat(citations.forFinding(null, List.of(cve))).isEmpty();
        assertThat(citations.forFinding("not a package URL", List.of(cve))).isEmpty();
        assertThat(citations.forFinding("pkg:npm", List.of(cve))).isEmpty();
        // the ledger cannot be asked about a package without a version
        assertThat(citations.forFinding("pkg:npm/" + name, List.of(cve))).isEmpty();
    }

    @Test
    void noAnswerWhenNoVulnerabilitySharesAnIdentifier() {
        String name = name();
        insert(batchEntry(sha256()), osv(recordId(), cve(), name, OSV_AT, sha256()));

        assertThat(citations.forFinding(purl(name), List.of(cve()))).isEmpty();
        assertThat(citations.forFinding(purl(name), List.of())).isEmpty();
        assertThat(citations.forFinding("pkg:npm/" + name() + "@1.3.0", List.of(cve()))).isEmpty();
    }

    @Test
    void theFindingsIdentifiersAreRequired() {
        assertThatNullPointerException().isThrownBy(() -> citations.forFinding(purl(name()), null))
                .withMessage("ids");
    }

    @Test
    void aSystemEntryHoldingNeitherTheDocumentNorAManifestIsRefused() {
        String otherSnapshot = name();
        String cve = cve();
        // an archiver snapshot of another document
        insert(bodyEntry(sha256()), osv(recordId(), cve, otherSnapshot, OSV_AT, sha256()));
        String noEntry = name();
        String otherCve = cve();
        insert(NO_SUCH_SEQ, osv(recordId(), otherCve, noEntry, OSV_AT, sha256()));

        assertThatIllegalStateException().isThrownBy(() -> citations.forFinding(purl(otherSnapshot), List.of(cve)))
                .withMessage("ledger cites an entry without its document");
        assertThatIllegalStateException().isThrownBy(() -> citations.forFinding(purl(noEntry), List.of(otherCve)))
                .withMessage("ledger cites an entry without its document");
    }

    /** A batch run's entry, shaped as {@code BatchRun} appends it: its manifest lists the documents. */
    private long batchEntry(String manifestSha256) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("source", SOURCE);
        subject.put("url", "http://127.0.0.1/known-when-citations");
        subject.put("items", 1);
        subject.put("stored", 1);
        subject.put("failed", 0);
        subject.put("validation", "ok");
        return evidence.append(evidence.systemChainId(), EvidenceType.SOURCE_SNAPSHOT, subject,
                List.of(new ArtefactRef("manifest", manifestSha256)), "system").seq();
    }

    /** An archiver snapshot's entry, shaped as {@code Archiver} appends it: its body is the document. */
    private long bodyEntry(String bodySha256) {
        Map<String, Object> subject = new LinkedHashMap<>();
        subject.put("source", SOURCE);
        subject.put("url", "http://127.0.0.1/known-when-citations.json");
        subject.put("httpStatus", 200);
        subject.put("contentType", "application/json");
        subject.put("bytes", 2);
        subject.put("validation", "ok");
        subject.put("itemCount", 1);
        subject.put("attempts", 1);
        return evidence.append(evidence.systemChainId(), EvidenceType.SOURCE_SNAPSHOT, subject,
                List.of(new ArtefactRef("body", bodySha256)), "system").seq();
    }

    /** Records one document input and inserts the observations for it, as the builder does. */
    private void insert(long systemSeq, Observation... observations) {
        long input = ledger.recordInput(SOURCE + ":" + UUID.randomUUID(), "document", SOURCE, systemSeq, null,
                observations.length);
        assertThat(ledger.insert(input, systemSeq, List.of(observations))).isEqualTo(observations.length);
    }

    /** An OSV record about {@code npm:<name>}, affecting every version before 2.0.0. */
    private static Observation osv(String record, String cve, String name, Instant asOf, String document) {
        return new Observation("osv", OBSERVED, record, List.of(cve), "npm:" + name, BEFORE_2, false, asOf, document,
                null);
    }

    private static String purl(String name) {
        return "pkg:npm/" + name + "@1.3.0";
    }

    private static String name() {
        return "known-when-citations-" + UUID.randomUUID();
    }

    private static String recordId() {
        return "KWC-" + UUID.randomUUID();
    }

    private static String cve() {
        return "CVE-2094-" + ThreadLocalRandom.current().nextLong(100_000_000_000_000L, 1_000_000_000_000_000L);
    }

    private static String sha256() {
        return Sha256.hex(UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8));
    }
}
