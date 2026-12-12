package com.witnyx.cloud.dossier;

import com.witnyx.cloud.evidence.ArtefactRef;
import com.witnyx.cloud.evidence.EvidenceEntry;
import com.witnyx.cloud.evidence.EvidenceLog;
import com.witnyx.cloud.ledger.KnownWhen.Sighting;
import com.witnyx.cloud.ledger.KnownWhen.Sighting.Precision;
import com.witnyx.cloud.ledger.KnownWhen.Vulnerability;
import com.witnyx.cloud.ledger.KnownWhenService;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.PurlQualifiers;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Today's ledger answer for one finding, with the system entry behind each date (rulings 6 and 7).
 *
 * <p>The finding's component is asked about with {@link KnownWhenService#knownWhen}, with the epoch its package URL
 * was stored with, and the first vulnerability of the answer, in the ledger's order, that shares an identifier with
 * the finding (ignoring case) is kept. A package URL that is null, does not parse or has no version gives no answer,
 * as the radar skips such a component; so does an answer in which no vulnerability shares an identifier with the
 * finding, after a ledger correction for example.
 *
 * <p>Each sighting names the system entry that recorded its document and the artefact of that entry which holds or
 * lists the document: the artefact whose SHA-256 is the document's ({@code body}: an archiver snapshot is the
 * document itself), else the entry's {@code manifest} (a batch run's manifest lists the document). Only hashes are
 * compared: neither the document nor the manifest is read, and a manifest, which mixes every tenant's data, never
 * leaves the service (c2-followups).
 */
@Service
public class KnownWhenCitations {

    private static final String MANIFEST = "manifest";
    private static final String NO_DOCUMENT = "ledger cites an entry without its document";

    private final KnownWhenService knownWhen;
    private final EvidenceLog evidence;

    public KnownWhenCitations(KnownWhenService knownWhen, EvidenceLog evidence) {
        this.knownWhen = Objects.requireNonNull(knownWhen, "knownWhen");
        this.evidence = Objects.requireNonNull(evidence, "evidence");
    }

    /**
     * The ledger's answer for a finding, or empty when there is none (above).
     *
     * @param purl the package URL of the finding's opening component, or null when it has none
     * @param ids  the finding's identifiers
     * @return the vulnerability's identifiers as the ledger gives them, its sightings in the ledger's source order
     *         and its exploited sighting, each with its citation
     * @throws IllegalStateException when the system entry a sighting names is missing, or holds neither the
     *                               sighting's document nor a manifest
     */
    public Optional<KnownWhenRecord> forFinding(String purl, List<String> ids) {
        Objects.requireNonNull(ids, "ids");
        Optional<Purl> parsed = Purl.tryParse(purl).filter(KnownWhenCitations::hasVersion);
        if (parsed.isEmpty()) {
            return Optional.empty();
        }
        Set<String> wanted = new HashSet<>();
        for (String id : ids) {
            wanted.add(id.toLowerCase(Locale.ROOT));
        }
        for (Vulnerability vulnerability : knownWhen.knownWhen(parsed.get(), PurlQualifiers.parse(purl))
                .vulnerabilities()) {
            if (sharesOne(vulnerability.ids(), wanted)) {
                return Optional.of(record(vulnerability));
            }
        }
        return Optional.empty();
    }

    private KnownWhenRecord record(Vulnerability vulnerability) {
        long systemChain = evidence.systemChainId();
        // a sighting listed and exploited, or two from one batch run, cite one entry: read it once
        Map<Long, EvidenceEntry> entries = new HashMap<>();
        List<SightingRecord> listed = new ArrayList<>(vulnerability.listed().size());
        for (Sighting sighting : vulnerability.listed()) {
            listed.add(cite(sighting, systemChain, entries));
        }
        Sighting exploited = vulnerability.exploited();
        return new KnownWhenRecord(vulnerability.ids(), listed,
                exploited == null ? null : cite(exploited, systemChain, entries));
    }

    private SightingRecord cite(Sighting sighting, long systemChain, Map<Long, EvidenceEntry> entries) {
        EvidenceEntry entry = entries.computeIfAbsent(sighting.systemSeq(), seq -> systemEntry(systemChain, seq));
        ArtefactRef via = via(entry, sighting.artefactSha256());
        return new SightingRecord(sighting.source(), sighting.recordId(), sighting.grade(), sighting.asOf(),
                sighting.precision() == Precision.DAY, sighting.historyRef(), sighting.artefactSha256(),
                sighting.systemSeq(), via.name(), via.sha256());
    }

    private EvidenceEntry systemEntry(long systemChain, long seq) {
        return evidence.entries(systemChain, seq, 1).stream()
                .filter(entry -> entry.seq() == seq)
                .findFirst()
                .orElseThrow(() -> new IllegalStateException(NO_DOCUMENT));
    }

    /** The entry's artefact that is the document, else its manifest, which lists the document. */
    private static ArtefactRef via(EvidenceEntry entry, String document) {
        ArtefactRef manifest = null;
        for (ArtefactRef artefact : entry.artefacts()) {
            if (artefact.sha256().equals(document)) {
                return artefact;
            }
            if (manifest == null && artefact.name().equals(MANIFEST)) {
                manifest = artefact;
            }
        }
        if (manifest == null) {
            throw new IllegalStateException(NO_DOCUMENT);
        }
        return manifest;
    }

    /** True when one of {@code ids} is in {@code wanted}, which holds lower-case identifiers. */
    private static boolean sharesOne(List<String> ids, Set<String> wanted) {
        for (String id : ids) {
            if (wanted.contains(id.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasVersion(Purl purl) {
        return purl.version() != null && !purl.version().isBlank();
    }
}
