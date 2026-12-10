package com.witnyx.cloud.dossier;

import com.witnyx.cloud.anchor.Anchor;
import com.witnyx.cloud.anchor.AnchorLeaf;
import com.witnyx.cloud.anchor.AnchorService;
import com.witnyx.cloud.artefact.ArtefactStore;
import org.springframework.stereotype.Service;

import java.util.Collection;
import java.util.List;
import java.util.Set;

/**
 * The anchors a dossier names for the entries it cites (ruling 5). Reads only; the anchors are written by the
 * anchor job.
 */
@Service
public class AnchorCitations {

    private final AnchorService anchors;
    private final ArtefactStore artefacts;

    public AnchorCitations(AnchorService anchors, ArtefactStore artefacts) {
        this.anchors = anchors;
        this.artefacts = artefacts;
    }

    /**
     * The highest anchor id so far, 0 when there is none: the cut that every {@link #anchoring} read of one dossier
     * takes, so that an anchor committing between two reads is seen by neither.
     */
    public long cut() {
        return anchors.highestId();
    }

    /**
     * The first anchor, and the first qualified anchor, that cover the entry, among the anchors at or below
     * {@code cut} ({@link #cut}, read once per dossier). Each is null when no such anchor exists; the two may be the
     * same anchor. Both are read in one statement, so they never disagree.
     * A tenant chain's leaves are visible only inside its tenant's scope; outside it this reads as not anchored.
     */
    public EntryAnchoring anchoring(long chain, long seq, long cut) {
        AnchorService.CoveringIds ids = anchors.coveringIds(chain, seq, cut);
        return new EntryAnchoring(chain, seq, ids.first(), ids.qualified());
    }

    /**
     * The anchor with the leaves of {@code chains} that it has, in index order, each with its Merkle proof. A
     * chain without a leaf in the anchor is absent. The tree size is the stored one.
     *
     * @throws IllegalArgumentException for an unknown anchor
     * @throws IllegalStateException    when a kept leaf's anchor does not hold (its inclusion proof does not give the
     *                                  stored root)
     */
    public AnchorRecord record(long anchorId, Collection<Long> chains) {
        Anchor anchor = anchors.anchor(anchorId).orElseThrow(() -> new IllegalArgumentException("unknown anchor"));
        Set<Long> wanted = Set.copyOf(chains);
        List<LeafRecord> leaves = anchor.leaves().stream()
                .filter(leaf -> wanted.contains(leaf.chainId()))
                .map(leaf -> leafRecord(anchorId, leaf))
                .toList();
        return new AnchorRecord(anchor.id(), anchor.root(), anchor.treeSize(), anchor.provider(),
                anchor.qualified(), anchor.genTime(), anchor.tokenSha256(), anchor.trustSha256(), leaves);
    }

    /**
     * The token and the certificate chain of the anchor, as stored.
     *
     * @throws IllegalStateException when the token, or the certificate chain the anchor names, is not in the store
     */
    public AnchorBytes bytes(AnchorRecord anchor) {
        byte[] token = artefacts.get(anchor.token()).orElseThrow(AnchorCitations::missing);
        byte[] trust = anchor.trust() == null
                ? null
                : artefacts.get(anchor.trust()).orElseThrow(AnchorCitations::missing);
        return new AnchorBytes(token, trust);
    }

    private LeafRecord leafRecord(long anchorId, AnchorLeaf leaf) {
        return new LeafRecord(leaf.chainId(), leaf.seq(), leaf.entryHash(), leaf.index(),
                anchors.inclusionProof(anchorId, leaf.chainId()));
    }

    private static IllegalStateException missing() {
        return new IllegalStateException("anchor artefact missing");
    }
}
