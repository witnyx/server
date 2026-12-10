-- The definer role and final revocation (plan C5B1, ruling 13, amendment A25), and the evidence record's four definer
-- functions (plan M9b, ruling M9b-2).
--
-- The nine SECURITY DEFINER functions are the only ways past row-level security: witnyx_api_key and
-- witnyx_production_purls (plan C2), witnyx_tenant_ids (C3) and witnyx_login (C5A), made before this migration;
-- witnyx_anchor_heads, witnyx_anchor_add, witnyx_anchor_tree and witnyx_chain_tenants (M9b), made below; and
-- witnyx_sign_up (M7), made in V12. They run as their owner. The first four were made by the superuser who runs the
-- migrations, so it owned them until now. From here on all of them belong to witnyx_definer, a role that cannot log
-- in, bypasses row-level security so the functions still read across tenants, and holds only the table rights their
-- bodies need. Nobody can become it: it cannot log in, has no password and has no member. It is a member of no role,
-- so it holds no rights but its own.
--
-- This migration runs as the database owner, a superuser in compose and in the tests. Only a superuser, or a role
-- that itself bypasses row-level security, may make a role that bypasses it.

-- A role belongs to the whole server, not to one database. On a server upgraded to this version the role is new
-- and is made here. On a server whose database volume was created with deploy/db-init/02-definer-role.sql it exists
-- already. Either way, the attributes are set again right after, so a role made by hand with other attributes is put
-- right.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'witnyx_definer') THEN
        CREATE ROLE witnyx_definer;
    END IF;
END
$$;

ALTER ROLE witnyx_definer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS;

-- The functions' fixed search path names public. PUBLIC may use the schema too, but the role gets it in its own
-- right, as the application role does (V1), so the functions keep working if that is ever taken from PUBLIC. No
-- CREATE: the role makes nothing.
GRANT USAGE ON SCHEMA public TO witnyx_definer;

-- The table rights, read from each function's body, and no others. witnyx_api_key reads api_keys;
-- witnyx_production_purls reads deploys and deploy_components; witnyx_tenant_ids reads tenants;
-- witnyx_login reads identity_logins and identities and adds a row to identity_logins. No UPDATE or DELETE
-- anywhere, and no sequence: identity_logins has none. Bypassing row-level security does not skip these grants.
GRANT SELECT ON api_keys TO witnyx_definer;
GRANT SELECT ON deploys, deploy_components TO witnyx_definer;
GRANT SELECT ON tenants TO witnyx_definer;
GRANT SELECT ON identities TO witnyx_definer;
GRANT SELECT, INSERT ON identity_logins TO witnyx_definer;

-- A new owner keeps each function's SECURITY DEFINER, its fixed search path and its grants: EXECUTE stays revoked
-- from PUBLIC and granted to the application role only. CREATE OR REPLACE FUNCTION keeps the owner too. A migration
-- that drops one of these functions and creates it again makes the migrating superuser its owner, so it must end
-- with ALTER FUNCTION ... OWNER TO witnyx_definer, its grants, and a grant to the role for any table the new
-- body reads.
ALTER FUNCTION witnyx_api_key(text) OWNER TO witnyx_definer;
ALTER FUNCTION witnyx_production_purls(text[]) OWNER TO witnyx_definer;
ALTER FUNCTION witnyx_tenant_ids() OWNER TO witnyx_definer;
ALTER FUNCTION witnyx_login(text, text, text, timestamptz) OWNER TO witnyx_definer;

-- Plan M9b (ruling M9b-2): the evidence record's reads across tenants, so that row-level security on the evidence
-- tables changes nothing the anchor job and the integrity check do. Between them they show the application role chain
-- ids and their tenants, head seqs, entry hashes and the time of a chain's first unanchored entry, never an entry's
-- content. Like the functions above, each runs as its owner, with a fixed search path and schema-qualified tables.

-- Every chain pending for the anchor job's primary provider; p_qualified says whether the primary is qualified. With
-- each chain, the highest seq any anchor covers, and the time of the first entry that no anchor covers (null when the
-- head is covered, or when that entry is missing). The highest qualified seq is read with ORDER BY ... LIMIT 1 rather
-- than max(), so PostgreSQL can walk the (chain_id, seq) index down and stop at the first qualified leaf.
CREATE FUNCTION witnyx_anchor_heads(p_qualified boolean)
    RETURNS TABLE (chain_id bigint, head_seq bigint, head_hash text, covered_seq bigint,
                   first_unanchored_at timestamptz)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, public, pg_temp
    AS $$
        SELECT c.id, c.head_seq, c.head_hash, coalesce(covered.seq, 0), e.recorded_at
        FROM public.evidence_chains c
        LEFT JOIN LATERAL (SELECT max(l.seq) AS seq FROM public.anchor_leaves l WHERE l.chain_id = c.id) covered
            ON true
        LEFT JOIN LATERAL (SELECT l.seq FROM public.anchor_leaves l JOIN public.anchors a ON a.id = l.anchor_id
                           WHERE l.chain_id = c.id AND a.qualified
                           ORDER BY l.seq DESC LIMIT 1) qualified ON true
        LEFT JOIN public.evidence_entries e ON e.chain_id = c.id AND e.seq = coalesce(covered.seq, 0) + 1
        WHERE c.head_seq > CASE WHEN p_qualified THEN coalesce(qualified.seq, 0) ELSE coalesce(covered.seq, 0) END
        ORDER BY c.id
    $$;

-- The anchor job's write: the anchor and its leaves in one call, so they are written together or not at all. The
-- leaves come as three arrays of one length, at least 1, with the leaf at position n (from 1) getting leaf_index
-- n - 1; the tree size is their length. Each leaf must be a value the database already holds, so the application role
-- can never anchor a hash of its own making (controller ruling 9 on M9b-2): either a stored entry (its chain, its seq
-- and that entry's hash), or its chain's recorded head (head_seq and head_hash in evidence_chains). The second is for a
-- damaged chain whose head entry was removed or changed by hand: the anchor job reads the heads from evidence_chains
-- and anchors such a chain as it stands, so the other chains are still anchored and the integrity check reports the
-- damage. The root is not computed here: the integrity check compares it with the leaves. Returns the anchor's id.
CREATE FUNCTION witnyx_anchor_add(p_created_at timestamptz, p_root text, p_provider text, p_qualified boolean,
                                  p_gen_time timestamptz, p_token_sha256 text, p_trust_sha256 text,
                                  p_chain_ids bigint[], p_seqs bigint[], p_entry_hashes text[])
    RETURNS bigint
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, public, pg_temp
    AS $$
    DECLARE
        v_size   integer := cardinality(p_chain_ids);
        v_anchor bigint;
    BEGIN
        IF coalesce(v_size, 0) < 1 OR cardinality(p_seqs) IS DISTINCT FROM v_size
                OR cardinality(p_entry_hashes) IS DISTINCT FROM v_size THEN
            RAISE EXCEPTION 'the leaves'' arrays must be of one length, at least 1';
        END IF;
        IF EXISTS (SELECT 1 FROM unnest(p_chain_ids, p_seqs, p_entry_hashes) AS leaf (chain_id, seq, entry_hash)
                   WHERE NOT EXISTS (SELECT 1 FROM public.evidence_entries e
                                     WHERE e.chain_id = leaf.chain_id AND e.seq = leaf.seq
                                       AND e.hash = leaf.entry_hash)
                     AND NOT EXISTS (SELECT 1 FROM public.evidence_chains c
                                     WHERE c.id = leaf.chain_id AND c.head_seq = leaf.seq
                                       AND c.head_hash = leaf.entry_hash)) THEN
            RAISE EXCEPTION 'a leaf is not a stored evidence entry';
        END IF;
        INSERT INTO public.anchors
            (created_at, root, tree_size, provider, qualified, gen_time, token_sha256, trust_sha256)
            VALUES (p_created_at, p_root, v_size, p_provider, p_qualified, p_gen_time, p_token_sha256, p_trust_sha256)
            RETURNING id INTO v_anchor;
        INSERT INTO public.anchor_leaves (anchor_id, leaf_index, chain_id, seq, entry_hash)
            SELECT v_anchor, leaf.n - 1, leaf.chain_id, leaf.seq, leaf.entry_hash
            FROM unnest(p_chain_ids, p_seqs, p_entry_hashes) WITH ORDINALITY AS leaf (chain_id, seq, entry_hash, n);
        RETURN v_anchor;
    END
    $$;

-- An anchor's leaves, by index, each with the stored hash of the entry it names (null when that entry is missing):
-- the integrity check compares the two, and an inclusion proof needs every leaf's hash. No chain id and no seq.
CREATE FUNCTION witnyx_anchor_tree(p_anchor_id bigint)
    RETURNS TABLE (leaf_index integer, entry_hash text, stored_hash text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, public, pg_temp
    AS $$
        SELECT l.leaf_index, l.entry_hash, e.hash
        FROM public.anchor_leaves l
        LEFT JOIN public.evidence_entries e ON e.chain_id = l.chain_id AND e.seq = l.seq
        WHERE l.anchor_id = p_anchor_id
        ORDER BY l.leaf_index
    $$;

-- Every chain, by id, with its tenant (null for the system chain): the integrity check verifies each tenant's chain in
-- a scope of that tenant.
CREATE FUNCTION witnyx_chain_tenants()
    RETURNS TABLE (chain_id bigint, tenant_id uuid)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, public, pg_temp
    AS $$
        SELECT c.id, c.tenant_id FROM public.evidence_chains c ORDER BY c.id
    $$;

-- As above: the definer role owns them, and only the application may call them (functions are executable by PUBLIC by
-- default).
ALTER FUNCTION witnyx_anchor_heads(boolean) OWNER TO witnyx_definer;
ALTER FUNCTION witnyx_anchor_add(timestamptz, text, text, boolean, timestamptz, text, text, bigint[], bigint[], text[])
    OWNER TO witnyx_definer;
ALTER FUNCTION witnyx_anchor_tree(bigint) OWNER TO witnyx_definer;
ALTER FUNCTION witnyx_chain_tenants() OWNER TO witnyx_definer;
REVOKE ALL ON FUNCTION witnyx_anchor_heads(boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION witnyx_anchor_add(timestamptz, text, text, boolean, timestamptz, text, text, bigint[], bigint[],
                                         text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION witnyx_anchor_tree(bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION witnyx_chain_tenants() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION witnyx_anchor_heads(boolean) TO ${app_role};
GRANT EXECUTE ON FUNCTION witnyx_anchor_add(timestamptz, text, text, boolean, timestamptz, text, text, bigint[],
                                            bigint[], text[]) TO ${app_role};
GRANT EXECUTE ON FUNCTION witnyx_anchor_tree(bigint) TO ${app_role};
GRANT EXECUTE ON FUNCTION witnyx_chain_tenants() TO ${app_role};

-- Their table rights, read from the bodies, and no others: witnyx_anchor_heads and witnyx_anchor_add read
-- evidence_chains and evidence_entries, witnyx_anchor_tree evidence_entries, witnyx_chain_tenants evidence_chains;
-- witnyx_anchor_heads reads anchors and anchor_leaves; witnyx_anchor_add adds an anchor (reading back its id) and its
-- leaves; witnyx_anchor_tree reads anchor_leaves. V12 grants SELECT on evidence_chains again, with the INSERT that
-- witnyx_sign_up needs. No UPDATE or DELETE, and no sequence: the identity column of anchors needs none.
GRANT SELECT ON evidence_chains, evidence_entries TO witnyx_definer;
GRANT SELECT, INSERT ON anchors, anchor_leaves TO witnyx_definer;

-- C2 follow-up: a key's revocation is final in the database, not only in ApiKeys. Once revoked_at is set it never
-- changes and is never set back to NULL, so no statement, from the application or by hand, brings a revoked key back
-- or moves the time it was revoked. Writing the same value again changes nothing and is allowed. ApiKeys revokes
-- only a key whose revoked_at is NULL, so revoking a key twice touches no row and never meets the refusal.
CREATE FUNCTION api_keys_check_revocation() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, public, pg_temp
    AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'UPDATE on api_keys refused: a revocation is final';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER api_keys_revocation_final
    BEFORE UPDATE ON api_keys
    FOR EACH ROW EXECUTE FUNCTION api_keys_check_revocation();

-- ENABLE ALWAYS: the trigger fires even under session_replication_role = replica, which a superuser may set to skip
-- ordinary triggers. The table's owner can still disable or drop it, as with every trigger in this schema.
ALTER TABLE api_keys ENABLE ALWAYS TRIGGER api_keys_revocation_final;
