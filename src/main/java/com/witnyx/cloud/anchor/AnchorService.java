package com.witnyx.cloud.anchor;

import com.witnyx.cloud.artefact.ArtefactStore;
import com.witnyx.cloud.crypto.Hex;
import com.witnyx.cloud.time.Sleeper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.SqlTypeValue;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Anchors the evidence log (spec section 6.2, rulings 7 to 9): a Merkle tree over the head of every pending chain,
 * and one RFC 3161 timestamp on the root.
 *
 * <p>Which chains are pending depends on the provider (spec section 7, "The next qualified anchor covers the
 * backlog"; plan C2, ruling 30). Per chain the job reads the highest seq that any anchor covers and the highest
 * seq that a qualified anchor covers.
 * <ul>
 *   <li>A qualified primary's tree holds every chain whose {@code head_seq} is above its qualified coverage. So a
 *   chain that only a fallback anchor covered gets a qualified anchor too, at the same head when nothing was
 *   appended since.</li>
 *   <li>A primary that is not qualified (an interim provider) and the fallbacks hold every chain whose head is
 *   above any anchor's coverage, as in plan C1.</li>
 * </ul>
 * A chain with entries that was never anchored is above both. Each leaf is the 32 bytes of the head hash, and
 * leaves are ordered by chain ID. The heads of every chain, of every tenant, are read in one call of the definer
 * function {@code witnyx_anchor_heads}, outside any transaction, so the provider call holds no lock; entries appended
 * meanwhile wait for the next anchor. The anchor and its leaves are written together, in one call of
 * {@code witnyx_anchor_add}, which takes as a leaf only a stored entry or its chain's recorded head (plan M9b, ruling
 * M9b-2). Anchoring does not check the chains: a damaged chain is anchored as it stands, at its recorded head, and
 * {@code EvidenceLog.verify} reports it.
 *
 * <p>Providers (spec section 7, "Timestamp provider down"): the primary gets {@code attempts} tries,
 * {@code retryDelay} apart. When it gives no token, the fallbacks are asked only if some chain has an entry that
 * no anchor covers, and the oldest such entry is at least {@code fallbackAfter} old; each fallback gets the same
 * tries, in order, on the tree of those chains alone. A chain that a fallback anchor already covers waits for the
 * primary, however long it is down: its entries are already timestamped. The anchor records the provider's name
 * and {@code qualified} flag, and stores the provider's {@code trust-pem} bytes, as read when its client was
 * built, beside the token: the certificate chain stays with the anchor after the operator changes the file. When
 * no provider gives a token, nothing is written and the chains stay pending for the next run.
 *
 * <p>One application instance runs (ruling 13). Within it, a run that starts while another is in progress does
 * nothing, so two runs never anchor the same heads twice. It logs a warning; if the run in progress started more
 * than {@code stale-after} ago (by the injected clock), it logs one error with that age in minutes instead, since
 * that run is probably stuck (spec section 7: nothing stops silently).
 */
@Service
public class AnchorService {

    private static final Logger log = LoggerFactory.getLogger(AnchorService.class);

    /**
     * Every chain pending for the primary, of every tenant; the parameter says whether the primary is qualified. With
     * each chain, the highest seq any anchor covers, and the time of the first entry that no anchor covers (null when
     * the head is covered, or when that entry is missing). Migration V10 holds the query.
     */
    private static final String PENDING_HEADS = "SELECT chain_id AS id, head_seq, head_hash, covered_seq, "
            + "first_unanchored_at FROM witnyx_anchor_heads(?)";

    /**
     * One call, so the anchor and its leaves are written together or not at all: the anchor's values, then the
     * leaves' chains, seqs and hashes, a leaf's index being its position. It returns the anchor's id.
     */
    private static final String INSERT_ANCHOR = "SELECT witnyx_anchor_add(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

    /** Every leaf of an anchor, of every tenant's chain, by index; only its hash, never its chain or seq. */
    private static final String TREE = "SELECT leaf_index, entry_hash FROM witnyx_anchor_tree(?)";

    private static final String ANCHOR_BY_ID = "SELECT id, created_at, root, tree_size, provider, qualified, "
            + "gen_time, token_sha256, trust_sha256 FROM anchors WHERE id = ?";
    private static final String LEAVES_BY_ANCHOR = "SELECT leaf_index, chain_id, seq, entry_hash "
            + "FROM anchor_leaves WHERE anchor_id = ? ORDER BY leaf_index";
    private static final String FIRST_COVERING = "SELECT anchor_id FROM anchor_leaves "
            + "WHERE chain_id = ? AND seq >= ? ORDER BY anchor_id LIMIT 1";

    private static final String FIRST_QUALIFIED_COVERING = "SELECT l.anchor_id FROM anchor_leaves l "
            + "JOIN anchors a ON a.id = l.anchor_id "
            + "WHERE l.chain_id = ? AND l.seq >= ? AND a.qualified ORDER BY l.anchor_id LIMIT 1";

    private static final String COVERING_IDS = "SELECT min(l.anchor_id), "
            + "min(l.anchor_id) FILTER (WHERE a.qualified) FROM anchor_leaves l "
            + "JOIN anchors a ON a.id = l.anchor_id WHERE l.chain_id = ? AND l.seq >= ? AND l.anchor_id <= ?";

    private static final String HIGHEST_ID = "SELECT coalesce(max(id), 0) FROM anchors";

    private static final RowMapper<Head> HEAD_ROW = (rs, n) -> new Head(rs.getLong("id"), rs.getLong("head_seq"),
            rs.getString("head_hash"), rs.getLong("covered_seq"), instant(rs, "first_unanchored_at"));
    private static final RowMapper<AnchorLeaf> LEAF_ROW = (rs, n) -> new AnchorLeaf(
            rs.getInt("leaf_index"), rs.getLong("chain_id"), rs.getLong("seq"), rs.getString("entry_hash"));
    private static final RowMapper<TreeLeaf> TREE_ROW = (rs, n) -> new TreeLeaf(
            rs.getInt("leaf_index"), rs.getString("entry_hash"));
    private static final RowMapper<AnchorRow> ANCHOR_ROW = (rs, n) -> new AnchorRow(
            rs.getLong("id"), instant(rs, "created_at"), rs.getString("root"), rs.getInt("tree_size"),
            rs.getString("provider"), rs.getBoolean("qualified"), instant(rs, "gen_time"),
            rs.getString("token_sha256"), rs.getString("trust_sha256"));

    private final JdbcClient jdbc;
    private final ArtefactStore artefacts;
    private final List<ConfiguredTimestampClient> clients;
    private final AnchorProperties properties;
    private final Clock clock;
    private final Sleeper sleeper;
    /** When the run in progress started; null between runs. */
    private final AtomicReference<Instant> runStartedAt = new AtomicReference<>();

    /** {@code clients} holds the primary first, then the fallbacks in order, as {@link TimestampConfig} builds it. */
    public AnchorService(JdbcClient jdbc, ArtefactStore artefacts, List<ConfiguredTimestampClient> clients,
                         AnchorProperties properties, Clock clock, Sleeper sleeper) {
        this.jdbc = jdbc;
        this.artefacts = artefacts;
        this.clients = List.copyOf(clients);
        this.properties = properties;
        this.clock = clock;
        this.sleeper = sleeper;
    }

    /**
     * Anchors every pending chain. Empty when no provider is configured, when another run is in progress, when
     * nothing is pending, or when no provider gave a token.
     */
    public Optional<Anchor> anchorPending() {
        if (clients.isEmpty()) {
            log.warn("anchor: no primary timestamp provider configured");
            return Optional.empty();
        }
        if (!runStartedAt.compareAndSet(null, clock.instant())) {
            logSkipped();
            return Optional.empty();
        }
        try {
            boolean qualifiedPrimary = clients.getFirst().client().qualified();
            return anchorHeads(jdbc.sql(PENDING_HEADS).param(qualifiedPrimary).query(HEAD_ROW).list());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.warn("anchor: interrupted; the chains stay pending");
            return Optional.empty();
        } finally {
            runStartedAt.set(null);
        }
    }

    /** A warning, or one error when the run in progress started more than {@code stale-after} ago. */
    private void logSkipped() {
        Instant startedAt = runStartedAt.get();
        Duration age = startedAt == null ? Duration.ZERO : Duration.between(startedAt, clock.instant());
        if (age.compareTo(properties.staleAfter()) > 0) {
            log.error("anchor: the run in progress started {} minutes ago and has not finished; this run does nothing",
                    age.toMinutes());
        } else {
            log.warn("anchor: another run is in progress; this run does nothing");
        }
    }

    /**
     * The audit path, as hex, that proves the chain's leaf is in the anchor's tree (RFC 9162 section 2.1.3). Verify
     * it against the anchor's stored {@code treeSize}. The chain's leaf is one the caller can see ({@link #anchor});
     * the tree's leaf hashes, of every chain, come from {@code witnyx_anchor_tree}.
     *
     * @throws IllegalArgumentException for an unknown anchor, or a chain without a leaf in it that the caller can see
     * @throws IllegalStateException    when the stored leaves do not give the stored root and tree size
     */
    public List<String> inclusionProof(long anchorId, long chainId) {
        Anchor anchor = anchor(anchorId)
                .orElseThrow(() -> new IllegalArgumentException("unknown anchor " + anchorId));
        AnchorLeaf leaf = anchor.leaves().stream().filter(candidate -> candidate.chainId() == chainId).findFirst()
                .orElseThrow(() -> new IllegalArgumentException(
                        "anchor " + anchorId + " has no leaf for chain " + chainId));
        List<byte[]> leafData = new ArrayList<>();
        for (TreeLeaf each : jdbc.sql(TREE).param(anchorId).query(TREE_ROW).list()) {
            if (each.index() != leafData.size()) {
                throw damaged(anchorId);
            }
            leafData.add(Hex.parse(each.entryHash()));
        }
        if (leafData.size() != anchor.treeSize() || !Hex.of(MerkleTree.root(leafData)).equals(anchor.root())) {
            throw damaged(anchorId);
        }
        return MerkleTree.inclusionProof(leaf.index(), leafData).stream().map(Hex::of).toList();
    }

    /**
     * The earliest anchor with a leaf for the chain at {@code seq} or later: entry {@code seq} existed no later
     * than its {@code genTime}. Empty while the entry is not anchored yet.
     * A tenant chain's leaves are visible only inside its tenant's scope; outside it this reads as not anchored.
     *
     * @throws IllegalArgumentException when {@code seq} is below 1
     */
    public Optional<Anchor> firstAnchorCovering(long chainId, long seq) {
        if (seq < 1) {
            throw new IllegalArgumentException("seq starts at 1");
        }
        return jdbc.sql(FIRST_COVERING).params(chainId, seq).query(Long.class).optional().flatMap(this::anchor);
    }

    /**
     * The highest anchor id so far, or 0 when there is no anchor: a cut for {@link #coveringIds}. Anchors are made
     * one run at a time, each with its leaves in one statement, so every anchor at or below the id read here has
     * committed, and every anchor that commits later has a higher id.
     */
    public long highestId() {
        return jdbc.sql(HIGHEST_ID).query(Long.class).single();
    }

    /**
     * The ids of the first anchor, and the first qualified anchor, with a leaf for the chain at {@code seq} or
     * later, counting only the anchors whose id is at or below {@code upTo} ({@link #highestId}, read once), so that
     * reads for several entries see the same anchors whatever commits between them. Both are read in one statement,
     * so the two always agree. Each is null when no such anchor exists.
     * A tenant chain's leaves are visible only inside its tenant's scope; outside it this reads as not anchored.
     *
     * @throws IllegalArgumentException when {@code seq} is below 1
     */
    public CoveringIds coveringIds(long chainId, long seq, long upTo) {
        if (seq < 1) {
            throw new IllegalArgumentException("seq starts at 1");
        }
        return jdbc.sql(COVERING_IDS).params(chainId, seq, upTo)
                .query((rs, n) -> new CoveringIds((Long) rs.getObject(1), (Long) rs.getObject(2))).single();
    }

    /** The result of {@link #coveringIds}. */
    public record CoveringIds(Long first, Long qualified) {
    }

    /**
     * The earliest anchor with a leaf for the chain at {@code seq} or later whose provider is qualified. Empty
     * while no qualified anchor covers the entry; it may be the same anchor as {@link #firstAnchorCovering}.
     * A tenant chain's leaves are visible only inside its tenant's scope; outside it this reads as not anchored.
     *
     * @throws IllegalArgumentException when {@code seq} is below 1
     */
    public Optional<Anchor> firstQualifiedAnchorCovering(long chainId, long seq) {
        if (seq < 1) {
            throw new IllegalArgumentException("seq starts at 1");
        }
        return jdbc.sql(FIRST_QUALIFIED_COVERING).params(chainId, seq).query(Long.class).optional()
                .flatMap(this::anchor);
    }

    /**
     * The primary on the tree of {@code pending}; if it gives no token and the fallbacks are due, each fallback in
     * order on the tree of the pending chains that have an entry no anchor covers.
     */
    private Optional<Anchor> anchorHeads(List<Head> pending) throws InterruptedException {
        if (pending.isEmpty()) {
            log.debug("anchor: nothing pending");
            return Optional.empty();
        }
        byte[] root = root(pending);
        Optional<Signed> signed = tryProvider(clients.getFirst(), root);
        if (signed.isPresent()) {
            return Optional.of(write(pending, root, signed.get()));
        }
        List<Head> unanchored = pending.stream().filter(Head::hasUnanchoredEntries).toList();
        if (fallbacksDue(unanchored)) {
            byte[] fallbackRoot = root(unanchored);
            for (ConfiguredTimestampClient fallback : clients.subList(1, clients.size())) {
                signed = tryProvider(fallback, fallbackRoot);
                if (signed.isPresent()) {
                    return Optional.of(write(unanchored, fallbackRoot, signed.get()));
                }
            }
        }
        log.warn("anchor: no provider gave a timestamp; {} chains stay pending", pending.size());
        return Optional.empty();
    }

    /**
     * Whether the fallbacks may be asked: some pending chain has an entry that no anchor covers, and the oldest
     * such entry is at least {@code fallbackAfter} old. Chains that only a fallback covered do not count.
     */
    private boolean fallbacksDue(List<Head> unanchored) {
        String primary = clients.getFirst().client().name();
        if (unanchored.isEmpty()) {
            log.warn("anchor: primary provider {} unavailable; every pending chain is covered by an anchor that is "
                    + "not qualified, so no fallback is asked", primary);
            return false;
        }
        Duration age = Duration.between(oldestUnanchored(unanchored), clock.instant());
        if (age.compareTo(properties.fallbackAfter()) < 0) {
            log.warn("anchor: primary provider {} unavailable; the oldest unanchored entry is {} old, fallbacks "
                    + "start at {}", primary, age, properties.fallbackAfter());
            return false;
        }
        return true;
    }

    /** Writes the anchor and its leaves, one per head in order, with the token and its provider's bundle. */
    private Anchor write(List<Head> heads, byte[] root, Signed signed) {
        TimestampResult token = signed.token();
        byte[] trustPem = signed.by().trustPem();
        String tokenSha256 = artefacts.put(token.tokenDer());
        String trustSha256 = trustPem == null ? null : artefacts.put(trustPem);

        List<AnchorLeaf> leaves = new ArrayList<>();
        for (Head head : heads) {
            leaves.add(new AnchorLeaf(leaves.size(), head.chainId(), head.seq(), head.hash()));
        }
        Instant createdAt = clock.instant().truncatedTo(ChronoUnit.MILLIS);
        long id = jdbc.sql(INSERT_ANCHOR)
                .params(timestamptz(createdAt), Hex.of(root), token.provider(), token.qualified(),
                        timestamptz(token.genTime()), tokenSha256, trustSha256,
                        array("bigint", leaves.stream().map(AnchorLeaf::chainId).toArray(Long[]::new)),
                        array("bigint", leaves.stream().map(AnchorLeaf::seq).toArray(Long[]::new)),
                        array("text", leaves.stream().map(AnchorLeaf::entryHash).toArray(String[]::new)))
                .query(Long.class).single();
        log.info("anchor: anchor {} covers {} chains; provider {}, qualified {}",
                id, leaves.size(), token.provider(), token.qualified());
        return new Anchor(id, createdAt, Hex.of(root), leaves.size(), token.provider(),
                token.qualified(), token.genTime(), tokenSha256, trustSha256, leaves);
    }

    /** The tree hash over the head hashes, in order. */
    private static byte[] root(List<Head> heads) {
        return MerkleTree.root(heads.stream().map(head -> Hex.parse(head.hash())).toList());
    }

    /** Up to {@code attempts} tries, {@code retryDelay} apart. Only the failure kind (or, for an unexpected exception, its class name) is logged. */
    private Optional<Signed> tryProvider(ConfiguredTimestampClient configured, byte[] digest)
            throws InterruptedException {
        TimestampClient client = configured.client();
        for (int attempt = 1; attempt <= properties.attempts(); attempt++) {
            if (attempt > 1) {
                sleeper.sleep(properties.retryDelay());
            }
            try {
                return Optional.of(new Signed(client.timestamp(digest), configured));
            } catch (TimestampException e) {
                log.warn("anchor: provider {} failed with {} (try {} of {})",
                        client.name(), e.kind(), attempt, properties.attempts());
            } catch (RuntimeException e) {
                // One bad provider response must not stop the retries or the fallback; the message is not logged.
                log.warn("anchor: provider {} failed with {} (try {} of {})",
                        client.name(), e.getClass().getSimpleName(), attempt, properties.attempts());
            }
        }
        return Optional.empty();
    }

    /**
     * The {@code recorded_at} of the oldest first unanchored entry. That entry is missing only from a damaged
     * chain; if it is missing from every chain given, the backlog counts as new.
     */
    private Instant oldestUnanchored(List<Head> heads) {
        return heads.stream().map(Head::firstUnanchoredAt).filter(Objects::nonNull)
                .min(Comparator.naturalOrder())
                .orElseGet(clock::instant);
    }

    /**
     * The anchor row first, then the leaves the caller can see: they were committed with it, so they are all there,
     * but inside a tenant's scope only its own chain's and the system chain's are visible once the evidence tables
     * have row-level security (plan M9b, ruling M9b-1).
     */
    public Optional<Anchor> anchor(long anchorId) {
        return jdbc.sql(ANCHOR_BY_ID).param(anchorId).query(ANCHOR_ROW).optional()
                .map(row -> row.with(jdbc.sql(LEAVES_BY_ANCHOR).param(anchorId).query(LEAF_ROW).list()));
    }

    private static IllegalStateException damaged(long anchorId) {
        return new IllegalStateException("anchor " + anchorId + " does not match its stored leaves");
    }

    private static OffsetDateTime timestamptz(Instant instant) {
        return OffsetDateTime.ofInstant(instant, ZoneOffset.UTC);
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        OffsetDateTime value = rs.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }

    /** A PostgreSQL array parameter. */
    private static SqlTypeValue array(String elementType, Object[] elements) {
        return (ps, index, sqlType, typeName) ->
                ps.setArray(index, ps.getConnection().createArrayOf(elementType, elements));
    }

    /**
     * A pending chain's head, the highest seq any anchor covers, and the time of its first entry above that seq
     * (null when there is none, or when it is missing).
     */
    private record Head(long chainId, long seq, String hash, long coveredSeq, Instant firstUnanchoredAt) {

        /** True when the chain has an entry that no anchor covers, so the fallbacks may anchor it. */
        boolean hasUnanchoredEntries() {
            return seq > coveredSeq;
        }
    }

    /** A leaf of an anchor's tree as {@code witnyx_anchor_tree} gives it: its index and hash only. */
    private record TreeLeaf(int index, String entryHash) {
    }

    /** A checked token, and the configured client that produced it. */
    private record Signed(TimestampResult token, ConfiguredTimestampClient by) {
    }

    private record AnchorRow(long id, Instant createdAt, String root, int treeSize, String provider,
                             boolean qualified, Instant genTime, String tokenSha256, String trustSha256) {

        Anchor with(List<AnchorLeaf> leaves) {
            return new Anchor(id, createdAt, root, treeSize, provider, qualified, genTime, tokenSha256,
                    trustSha256, leaves);
        }
    }
}
