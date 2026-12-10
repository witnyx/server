package com.witnyx.cloud.evidence;

import com.witnyx.cloud.anchor.MerkleTree;
import com.witnyx.cloud.anchor.TimestampTokens;
import com.witnyx.cloud.artefact.ArtefactCorruptedException;
import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Hex;
import com.witnyx.cloud.tenant.TenantScope;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.tsp.TSPException;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenInfo;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * The integrity check in service (plan C4, ruling 15; c1-followups): it re-checks every chain and every anchor
 * from the stored rows and artefacts, and reports what it finds. It changes nothing.
 *
 * <p>Every chain, of every tenant, is listed with its tenant by the definer function {@code witnyx_chain_tenants}
 * (plan M9b, ruling M9b-2). Each chain is checked by {@link EvidenceLog#verify(long)}, in its own REPEATABLE READ
 * transaction: the system chain outside any scope, and each tenant chain in a snapshot of its tenant's scope
 * ({@link TenantScope#callInSnapshot}, ruling M9b-3). So the check must not run inside another transaction. Then every
 * anchor, in ID order and read in pages (anchors grow by one an hour), is checked as
 * {@link IntegrityReport.AnchorProblem} lists, with every leaf of its tree as {@code witnyx_anchor_tree} gives it;
 * only its first problem is reported. The token is checked as {@code Rfc3161TimestampClient} checked it when the
 * anchor was made, with the same code ({@link TimestampTokens}) and two differences: nothing is compared with this
 * server's clock, and the certificate path is built at the token's {@code genTime}, as
 * {@code openssl ts -verify -attime} does (ruling 16), so an anchor still passes after its provider's certificate
 * expired. Revocation is not checked. Every failure of a token check, including an unchecked exception from
 * BouncyCastle on malformed input, gives the check's fixed word.
 *
 * <p>Logs: one error line per broken chain and per failed anchor, with its IDs and the fixed problem word only,
 * and one information line with the counts.
 */
@Service
public class EvidenceIntegrity {

    private static final Logger log = LoggerFactory.getLogger(EvidenceIntegrity.class);

    /** Anchors read per query. */
    static final int PAGE_SIZE = 500;

    static final String LEAVES_DO_NOT_GIVE_THE_ROOT = "leaves do not give the root";
    static final String LEAF_ENTRY_MISSING = "leaf entry missing";
    static final String LEAF_HASH_MISMATCH = "leaf hash mismatch";
    static final String TOKEN_MISSING = "token missing";
    static final String TOKEN_UNREADABLE = "token unreadable";
    static final String IMPRINT_MISMATCH = "imprint mismatch";
    static final String GEN_TIME_MISMATCH = "gen time mismatch";
    static final String SIGNATURE_INVALID = "signature invalid";
    static final String CERTIFICATE_CHAIN_MISSING = "certificate chain missing";
    static final String CERTIFICATE_NOT_TRUSTED = "certificate not trusted";

    /** Every chain, by id, with its tenant; null for the system chain. */
    private static final String CHAINS = "SELECT chain_id, tenant_id FROM witnyx_chain_tenants()";
    private static final String ANCHORS_AFTER = "SELECT id, root, tree_size, gen_time, token_sha256, trust_sha256 "
            + "FROM anchors WHERE id > ? ORDER BY id LIMIT ?";
    /** Each leaf, by index, with the stored hash of the entry it names; null when that entry is missing. */
    private static final String LEAVES_WITH_ENTRIES = "SELECT leaf_index, entry_hash, stored_hash "
            + "FROM witnyx_anchor_tree(?)";

    private static final RowMapper<StoredAnchor> ANCHOR_ROW = (rs, n) -> new StoredAnchor(
            rs.getLong("id"), rs.getString("root"), rs.getInt("tree_size"),
            rs.getObject("gen_time", OffsetDateTime.class).toInstant(),
            rs.getString("token_sha256"), rs.getString("trust_sha256"));
    private static final RowMapper<Leaf> LEAF_ROW = (rs, n) -> new Leaf(
            rs.getInt("leaf_index"), rs.getString("entry_hash"), rs.getString("stored_hash"));
    private static final RowMapper<Chain> CHAIN_ROW = (rs, n) -> new Chain(
            rs.getLong("chain_id"), rs.getObject("tenant_id", UUID.class));

    private final EvidenceLog evidence;
    private final JdbcClient jdbc;
    private final ArtefactStore artefacts;
    private final TenantScope scope;
    private final int pageSize;

    @Autowired
    public EvidenceIntegrity(EvidenceLog evidence, JdbcClient jdbc, ArtefactStore artefacts, TenantScope scope) {
        this(evidence, jdbc, artefacts, scope, PAGE_SIZE);
    }

    /** For tests: anchors read {@code pageSize} at a time. */
    EvidenceIntegrity(EvidenceLog evidence, JdbcClient jdbc, ArtefactStore artefacts, TenantScope scope,
                      int pageSize) {
        this.evidence = evidence;
        this.jdbc = jdbc;
        this.artefacts = artefacts;
        this.scope = scope;
        this.pageSize = pageSize;
    }

    /**
     * Checks every chain, then every anchor.
     *
     * @throws IllegalStateException when called inside a transaction
     */
    public IntegrityReport check() {
        if (TransactionSynchronizationManager.isActualTransactionActive()) {
            throw new IllegalStateException("the integrity check runs outside any transaction");
        }
        List<ChainVerification> chains = new ArrayList<>();
        int broken = 0;
        for (Chain chain : jdbc.sql(CHAINS).query(CHAIN_ROW).list()) {
            long chainId = chain.id();
            ChainVerification verification = chain.tenant() == null
                    ? evidence.verify(chainId)
                    : scope.callInSnapshot(chain.tenant(), () -> evidence.verify(chainId));
            if (!verification.intact()) {
                broken++;
                log.error("evidence-check: chain {} broken at seq {}: {}",
                        chainId, verification.firstBadSeq(), verification.problem());
            }
            chains.add(verification);
        }
        List<IntegrityReport.AnchorProblem> problems = new ArrayList<>();
        int checked = 0;
        long after = 0;
        while (true) {
            List<StoredAnchor> page = jdbc.sql(ANCHORS_AFTER).params(after, pageSize).query(ANCHOR_ROW).list();
            for (StoredAnchor anchor : page) {
                String problem = problem(anchor);
                if (problem != null) {
                    log.error("evidence-check: anchor {} failed: {}", anchor.id(), problem);
                    problems.add(new IntegrityReport.AnchorProblem(anchor.id(), problem));
                }
                checked++;
                after = anchor.id();
            }
            if (page.size() < pageSize) {
                break;
            }
        }
        log.info("evidence-check: {} chains, {} broken; {} anchors, {} failed",
                chains.size(), broken, checked, problems.size());
        return new IntegrityReport(chains, problems, checked);
    }

    /** The anchor's first problem, or null when it passes every check. */
    private String problem(StoredAnchor anchor) {
        List<Leaf> leaves = jdbc.sql(LEAVES_WITH_ENTRIES).param(anchor.id()).query(LEAF_ROW).list();
        if (!givesRoot(anchor, leaves)) {
            return LEAVES_DO_NOT_GIVE_THE_ROOT;
        }
        for (Leaf leaf : leaves) {
            if (leaf.storedHash() == null) {
                return LEAF_ENTRY_MISSING;
            }
            if (!leaf.storedHash().equals(leaf.entryHash())) {
                return LEAF_HASH_MISMATCH;
            }
        }
        return tokenProblem(anchor);
    }

    /** The leaves are numbered 0 to {@code treeSize - 1}, and their tree hash is the stored root. */
    private static boolean givesRoot(StoredAnchor anchor, List<Leaf> leaves) {
        if (leaves.size() != anchor.treeSize()) {
            return false;
        }
        List<byte[]> leafData = new ArrayList<>();
        for (Leaf leaf : leaves) {
            if (leaf.index() != leafData.size()) {
                return false;
            }
            leafData.add(Hex.parse(leaf.entryHash()));
        }
        return Hex.of(MerkleTree.root(leafData)).equals(anchor.root());
    }

    private String tokenProblem(StoredAnchor anchor) {
        Optional<byte[]> der;
        try {
            der = artefacts.get(anchor.tokenSha256());
        } catch (ArtefactCorruptedException e) {
            return TOKEN_UNREADABLE;
        }
        if (der.isEmpty()) {
            return TOKEN_MISSING;
        }
        TimeStampToken token;
        try {
            token = new TimeStampToken(new CMSSignedData(der.get()));
        } catch (CMSException | TSPException | IOException | RuntimeException e) {
            // BouncyCastle's ASN.1 parser also throws unchecked exceptions on malformed input.
            return TOKEN_UNREADABLE;
        }
        TimeStampTokenInfo info = token.getTimeStampInfo();
        if (!NISTObjectIdentifiers.id_sha256.equals(info.getMessageImprintAlgOID())
                || !MessageDigest.isEqual(info.getMessageImprintDigest(), Hex.parse(anchor.root()))) {
            return IMPRINT_MISMATCH;
        }
        Instant genTime = info.getGenTime().toInstant();
        // AnchorService stored the token's genTime as BouncyCastle reads it, to the millisecond.
        if (!genTime.truncatedTo(ChronoUnit.MILLIS).equals(anchor.genTime().truncatedTo(ChronoUnit.MILLIS))) {
            return GEN_TIME_MISMATCH;
        }
        Optional<X509Certificate> signer = signerCertificate(token);
        if (signer.isEmpty() || !signatureVerifies(token, signer.get())) {
            return SIGNATURE_INVALID;
        }
        if (anchor.trustSha256() == null) {
            return null;
        }
        Optional<byte[]> trustPem;
        try {
            trustPem = artefacts.get(anchor.trustSha256());
        } catch (ArtefactCorruptedException e) {
            return CERTIFICATE_NOT_TRUSTED;
        }
        if (trustPem.isEmpty()) {
            return CERTIFICATE_CHAIN_MISSING;
        }
        return chainsTo(signer.get(), token, trustPem.get(), genTime) ? null : CERTIFICATE_NOT_TRUSTED;
    }

    /**
     * The certificate the token's signer ID names, among the certificates it carries; empty when it is absent or
     * cannot be read.
     */
    private static Optional<X509Certificate> signerCertificate(TimeStampToken token) {
        try {
            return TimestampTokens.signerCertificate(token);
        } catch (CertificateException | RuntimeException e) {
            // BouncyCastle also throws unchecked exceptions on malformed input.
            return Optional.empty();
        }
    }

    /** The checks {@link TimestampTokens#checkSignature} makes, the critical timeStamping usage first. */
    private static boolean signatureVerifies(TimeStampToken token, X509Certificate signer) {
        try {
            return TimestampTokens.checkSignature(token, signer) == TimestampTokens.SignatureCheck.VALID;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * A PKIX path from the signer certificate to a certificate of {@code trustPem}, through the certificates the
     * token carries, at {@code at}, revocation checking off; false when {@code trustPem} holds no certificate.
     */
    private static boolean chainsTo(X509Certificate signer, TimeStampToken token, byte[] trustPem, Instant at) {
        try {
            Set<TrustAnchor> trustAnchors = new HashSet<>();
            for (X509Certificate certificate : TimestampTokens.certificatesIn(trustPem)) {
                trustAnchors.add(new TrustAnchor(certificate, null));
            }
            return TimestampTokens.chainsTo(signer, token, trustAnchors, at);
        } catch (CertificateException | RuntimeException e) {
            return false;
        }
    }

    private record StoredAnchor(long id, String root, int treeSize, Instant genTime, String tokenSha256,
                                String trustSha256) {
    }

    private record Leaf(int index, String entryHash, String storedHash) {
    }

    /** A chain and its tenant; null for the system chain. */
    private record Chain(long id, UUID tenant) {
    }
}
