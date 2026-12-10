package com.witnyx.cloud.evidence;

import com.witnyx.cloud.crypto.Sha256;
import com.witnyx.cloud.json.CanonicalJson;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The hash-chained, append-only evidence log (spec section 6.1, rulings 5 and 6): one chain per tenant plus the
 * system chain. Each entry stores the canonical text it hashed and the previous entry's hash. The database refuses
 * UPDATE, DELETE and TRUNCATE of entries, and the application role may only read, append and move a chain's head.
 */
@Service
public class EvidenceLog {

    private static final DateTimeFormatter RECORDED_AT =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);
    /** A pseudonymous user ID only: never a name or an email address (spec section 6.4). */
    private static final Pattern ACTOR = Pattern.compile("system|user:[a-z0-9][a-z0-9-]{0,63}");
    private static final Set<String> KEYS =
            Set.of("v", "chain", "tenant", "seq", "type", "recordedAt", "actor", "subject", "artefacts", "prev");
    private static final Set<String> ARTEFACT_KEYS = Set.of("name", "sha256");
    private static final int MAX_LIMIT = 1000;
    private static final int VERIFY_PAGE = 500;

    private static final String SEQ_GAP = "seq gap";
    private static final String HASH_MISMATCH = "hash mismatch";
    private static final String NOT_CANONICAL = "not canonical";
    private static final String FIELD_MISMATCH = "field mismatch";
    private static final String PREV_MISMATCH = "prev mismatch";
    private static final String HEAD_MISMATCH = "head mismatch";

    private static final String CHAIN_COLUMNS = "SELECT id, tenant_id, head_seq, head_hash FROM evidence_chains WHERE id = ?";
    private static final String ENTRY_COLUMNS = "SELECT seq, type, recorded_at, canonical, hash, prev_hash "
            + "FROM evidence_entries WHERE chain_id = ? AND seq >= ? ORDER BY seq LIMIT ?";

    private static final RowMapper<Chain> CHAIN_ROW = (rs, n) -> new Chain(
            rs.getLong("id"),
            Optional.ofNullable(rs.getObject("tenant_id", UUID.class)).map(UUID::toString).orElse(null),
            rs.getLong("head_seq"),
            rs.getString("head_hash"));
    private static final RowMapper<Row> ENTRY_ROW = (rs, n) -> new Row(
            rs.getLong("seq"),
            rs.getString("type"),
            rs.getObject("recorded_at", OffsetDateTime.class).toInstant(),
            rs.getString("canonical"),
            rs.getString("hash"),
            rs.getString("prev_hash"));

    private final JdbcClient jdbc;
    private final Clock clock;

    public EvidenceLog(JdbcClient jdbc, Clock clock) {
        this.jdbc = jdbc;
        this.clock = clock;
    }

    /** The ID of the system chain, which the migration creates. */
    public long systemChainId() {
        return jdbc.sql("SELECT id FROM evidence_chains WHERE kind = 'system'").query(Long.class).single();
    }

    /** Creates the chain of {@code tenant}; {@link IllegalArgumentException} if the tenant has one already. */
    public long createTenantChain(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        return jdbc.sql("""
                        INSERT INTO evidence_chains (kind, tenant_id, created_at) VALUES ('tenant', ?, ?)
                        ON CONFLICT (tenant_id) DO NOTHING RETURNING id""")
                .params(tenant, OffsetDateTime.ofInstant(now(), ZoneOffset.UTC))
                .query(Long.class).optional()
                .orElseThrow(() -> new IllegalArgumentException("tenant " + tenant + " already has an evidence chain"));
    }

    /** Whether {@code actor} is one {@link #append} accepts: {@code system} or {@code user:<id>}. */
    public static boolean isActor(String actor) {
        return actor != null && ACTOR.matcher(actor).matches();
    }

    /**
     * Appends an entry to the chain. The chain row is locked {@code FOR UPDATE}, so concurrent appends to one chain
     * take turns and the seq stays gap-free. {@code recordedAt} is the clock's instant truncated to milliseconds.
     *
     * @param actor {@code "system"} or {@code "user:<id>"}, where the ID is 1 to 64 of {@code [a-z0-9-]}, starting
     *              with a letter or digit
     * @throws IllegalArgumentException for an unknown chain, another actor, or a subject outside the canonical
     *                                  JSON model; nothing is written then
     */
    @Transactional
    public EvidenceEntry append(long chainId, EvidenceType type, Map<String, ?> subject, List<ArtefactRef> artefacts,
                                String actor) {
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(subject, "subject");
        Objects.requireNonNull(artefacts, "artefacts");
        if (!isActor(actor)) {
            throw new IllegalArgumentException("actor must be system or user:<id>");
        }
        Chain chain = jdbc.sql(CHAIN_COLUMNS + " FOR UPDATE").param(chainId).query(CHAIN_ROW).optional()
                .orElseThrow(() -> unknownChain(chainId));
        long seq = chain.headSeq() + 1;
        String prev = chain.headHash() == null ? EvidenceEntry.GENESIS_PREV : chain.headHash();
        Instant recordedAt = now();

        List<Map<String, Object>> refs = new ArrayList<>();
        for (ArtefactRef ref : artefacts) {
            refs.add(Map.of("name", ref.name(), "sha256", ref.sha256()));
        }
        Map<String, Object> tree = new LinkedHashMap<>();
        tree.put("v", 1);
        tree.put("chain", chainId);
        tree.put("tenant", chain.tenant());
        tree.put("seq", seq);
        tree.put("type", type.wireName());
        tree.put("recordedAt", RECORDED_AT.format(recordedAt));
        tree.put("actor", actor);
        tree.put("subject", subject);
        tree.put("artefacts", refs);
        tree.put("prev", prev);
        String canonical = CanonicalJson.canonicalize(tree);
        String hash = Sha256.hex(canonical.getBytes(StandardCharsets.UTF_8));

        jdbc.sql("""
                        INSERT INTO evidence_entries (chain_id, seq, type, recorded_at, canonical, hash, prev_hash)
                        VALUES (?, ?, ?, ?, ?, ?, ?)""")
                .params(chainId, seq, type.wireName(), OffsetDateTime.ofInstant(recordedAt, ZoneOffset.UTC),
                        canonical, hash, prev)
                .update();
        jdbc.sql("UPDATE evidence_chains SET head_seq = ?, head_hash = ? WHERE id = ?")
                .params(seq, hash, chainId)
                .update();
        return entry(chain, new Row(seq, type.wireName(), recordedAt, canonical, hash, prev));
    }

    /** The chain's latest entry, or empty for a chain without entries. */
    public Optional<EvidenceEntry> head(long chainId) {
        Chain chain = chain(chainId);
        if (chain.headSeq() == 0) {
            return Optional.empty();
        }
        return rows(chainId, chain.headSeq(), 1).stream()
                .filter(row -> row.seq() == chain.headSeq())
                .findFirst()
                .map(row -> entry(chain, row));
    }

    /**
     * Up to {@code limit} entries from {@code fromSeq} on, ordered by seq.
     *
     * @throws IllegalArgumentException for an unknown chain, {@code fromSeq < 1} or a limit outside 1 to 1000
     * @throws IllegalStateException    when a stored entry no longer reads as an entry; {@link #verify} says why
     */
    public List<EvidenceEntry> entries(long chainId, long fromSeq, int limit) {
        if (fromSeq < 1) {
            throw new IllegalArgumentException("fromSeq starts at 1");
        }
        if (limit < 1 || limit > MAX_LIMIT) {
            throw new IllegalArgumentException("limit must be 1 to " + MAX_LIMIT);
        }
        Chain chain = chain(chainId);
        return rows(chainId, fromSeq, limit).stream().map(row -> entry(chain, row)).toList();
    }

    /**
     * Re-checks the whole chain from its stored rows, in one snapshot of the database. See
     * {@link ChainVerification} for the checks and the problem strings.
     */
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public ChainVerification verify(long chainId) {
        Chain chain = chain(chainId);
        long expectedSeq = 1;
        String prev = EvidenceEntry.GENESIS_PREV;
        long checked = 0;
        while (true) {
            List<Row> page = rows(chainId, expectedSeq, VERIFY_PAGE);
            for (Row row : page) {
                if (row.seq() != expectedSeq) {
                    return broken(chainId, checked, expectedSeq, SEQ_GAP);
                }
                String problem = problem(chain, row, prev);
                if (problem != null) {
                    return broken(chainId, checked, row.seq(), problem);
                }
                prev = row.hash();
                expectedSeq++;
                checked++;
            }
            if (page.size() < VERIFY_PAGE) {
                break;
            }
        }
        long lastSeq = expectedSeq - 1;
        String lastHash = lastSeq == 0 ? null : prev;
        if (chain.headSeq() != lastSeq || !Objects.equals(chain.headHash(), lastHash)) {
            long firstBad = chain.headSeq() == lastSeq ? lastSeq : Math.min(chain.headSeq(), lastSeq) + 1;
            return broken(chainId, checked, firstBad, HEAD_MISMATCH);
        }
        return new ChainVerification(chainId, true, checked, null, null);
    }

    private static String problem(Chain chain, Row row, String expectedPrev) {
        if (!Sha256.hex(row.canonical().getBytes(StandardCharsets.UTF_8)).equals(row.hash())) {
            return HASH_MISMATCH;
        }
        Object tree;
        try {
            tree = CanonicalJson.parse(row.canonical());
            if (!CanonicalJson.canonicalize(tree).equals(row.canonical())) {
                return NOT_CANONICAL;
            }
        } catch (IllegalArgumentException e) {
            return NOT_CANONICAL;
        }
        if (!fieldsMatch(chain, row, tree)) {
            return FIELD_MISMATCH;
        }
        if (!row.prevHash().equals(expectedPrev)) {
            return PREV_MISMATCH;
        }
        return null;
    }

    private static boolean fieldsMatch(Chain chain, Row row, Object parsed) {
        if (!(parsed instanceof Map<?, ?> tree) || !tree.keySet().equals(KEYS)) {
            return false;
        }
        return Long.valueOf(1).equals(tree.get("v"))
                && Long.valueOf(chain.id()).equals(tree.get("chain"))
                && Objects.equals(chain.tenant(), tree.get("tenant"))
                && Long.valueOf(row.seq()).equals(tree.get("seq"))
                && row.type().equals(tree.get("type")) && isKnownType(row.type())
                && RECORDED_AT.format(row.recordedAt()).equals(tree.get("recordedAt"))
                && tree.get("actor") instanceof String actor && ACTOR.matcher(actor).matches()
                && tree.get("subject") instanceof Map<?, ?>
                && tree.get("artefacts") instanceof List<?> refs && refs.stream().allMatch(EvidenceLog::isArtefactRef)
                && row.prevHash().equals(tree.get("prev"));
    }

    private static boolean isKnownType(String wireName) {
        try {
            EvidenceType.fromWireName(wireName);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static boolean isArtefactRef(Object item) {
        if (!(item instanceof Map<?, ?> ref) || !ref.keySet().equals(ARTEFACT_KEYS)
                || !(ref.get("name") instanceof String name) || !(ref.get("sha256") instanceof String sha256)) {
            return false;
        }
        try {
            new ArtefactRef(name, sha256);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private Chain chain(long chainId) {
        return jdbc.sql(CHAIN_COLUMNS).param(chainId).query(CHAIN_ROW).optional()
                .orElseThrow(() -> unknownChain(chainId));
    }

    private List<Row> rows(long chainId, long fromSeq, int limit) {
        return jdbc.sql(ENTRY_COLUMNS).params(chainId, fromSeq, limit).query(ENTRY_ROW).list();
    }

    /** An entry from a stored row: the columns, plus actor, subject and artefacts from the canonical text. */
    private static EvidenceEntry entry(Chain chain, Row row) {
        try {
            Map<?, ?> tree = (Map<?, ?>) CanonicalJson.parse(row.canonical());
            List<ArtefactRef> artefacts = new ArrayList<>();
            for (Object item : (List<?>) tree.get("artefacts")) {
                Map<?, ?> ref = (Map<?, ?>) item;
                artefacts.add(new ArtefactRef((String) ref.get("name"), (String) ref.get("sha256")));
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> subject = (Map<String, Object>) tree.get("subject");
            return new EvidenceEntry(chain.id(), chain.tenant(), row.seq(), EvidenceType.fromWireName(row.type()),
                    row.recordedAt(), (String) tree.get("actor"), subject, artefacts, row.prevHash(), row.hash(),
                    row.canonical());
        } catch (ClassCastException | NullPointerException | IllegalArgumentException e) {
            throw new IllegalStateException(
                    "evidence entry " + chain.id() + "/" + row.seq() + " cannot be read; verify the chain", e);
        }
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MILLIS);
    }

    private static ChainVerification broken(long chainId, long checked, long firstBadSeq, String problem) {
        return new ChainVerification(chainId, false, checked, firstBadSeq, problem);
    }

    private static IllegalArgumentException unknownChain(long chainId) {
        return new IllegalArgumentException("unknown evidence chain " + chainId);
    }

    private record Chain(long id, String tenant, long headSeq, String headHash) {
    }

    private record Row(long seq, String type, Instant recordedAt, String canonical, String hash, String prevHash) {
    }
}
