-- Anchors (spec section 6.2, rulings 7 to 9): every hour, an RFC 9162 Merkle tree over the head hash of each
-- chain that changed since the last anchor, and one RFC 3161 timestamp on its root. The token itself is an
-- artefact; token_sha256 names it. trust_sha256 names the artefact holding the exact trust-pem bytes the
-- provider's client was built with (its certificate chain), or is NULL when the provider has none. Both tables
-- are append-only, like the evidence they prove.

CREATE TABLE anchors (
    id           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    created_at   timestamptz NOT NULL,
    root         text        NOT NULL CHECK (root ~ '^[0-9a-f]{64}$'),
    -- Proofs take the tree size from here, never from whoever presents them: an RFC 9162 inclusion proof does
    -- not fully bind it.
    tree_size    integer     NOT NULL CHECK (tree_size >= 1),
    provider     text        NOT NULL CHECK (provider ~ '^[a-z0-9-]{1,40}$'),
    qualified    boolean     NOT NULL,
    gen_time     timestamptz NOT NULL,
    token_sha256 text        NOT NULL CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
    trust_sha256 text        CHECK (trust_sha256 ~ '^[0-9a-f]{64}$')
);

-- One leaf per chain per anchor: the chain's head when the anchor was made. leaf_index is the leaf's position
-- in the tree; leaves are ordered by chain ID (ruling 7).
CREATE TABLE anchor_leaves (
    anchor_id  bigint  NOT NULL REFERENCES anchors (id),
    leaf_index integer NOT NULL CHECK (leaf_index >= 0),
    chain_id   bigint  NOT NULL REFERENCES evidence_chains (id),
    seq        bigint  NOT NULL CHECK (seq >= 1),
    entry_hash text    NOT NULL CHECK (entry_hash ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (anchor_id, leaf_index),
    CONSTRAINT anchor_leaves_one_per_chain UNIQUE (anchor_id, chain_id)
);

-- The highest anchored seq of a chain, and the first anchor covering an entry.
CREATE INDEX anchor_leaves_chain_seq ON anchor_leaves (chain_id, seq);

-- evidence_refuse_change() comes from V2: it refuses the statement whatever its rows.
CREATE TRIGGER anchors_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON anchors
    FOR EACH STATEMENT EXECUTE FUNCTION evidence_refuse_change();

CREATE TRIGGER anchor_leaves_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON anchor_leaves
    FOR EACH STATEMENT EXECUTE FUNCTION evidence_refuse_change();

-- Row-level security (plan M9b, ruling M9b-1), ENABLE, not FORCE, as in V2. Everyone may read every anchor: an anchor
-- names no chain, and its tree size is already in every dossier. A leaf is read only with its chain: the system chain
-- and the current tenant's, as V2's policies show them. Neither table has a policy for adding rows; the application
-- adds them only through witnyx_anchor_add, whose owner is not bound.
ALTER TABLE anchors ENABLE ROW LEVEL SECURITY;
ALTER TABLE anchor_leaves ENABLE ROW LEVEL SECURITY;
CREATE POLICY anchors_read ON anchors FOR SELECT USING (true);
CREATE POLICY anchor_leaves_read ON anchor_leaves FOR SELECT
    USING (chain_id IN (SELECT c.id FROM evidence_chains c
                        WHERE c.tenant_id IS NULL OR c.tenant_id = witnyx_current_tenant()));

-- The application only reads. It appends an anchor and its leaves through witnyx_anchor_add (V10, plan M9b, ruling
-- M9b-2), which takes as a leaf only a stored entry or its chain's recorded head.
GRANT SELECT ON anchors TO ${app_role};
GRANT SELECT ON anchor_leaves TO ${app_role};
