-- Evidence log (spec section 6.1, rulings 5 to 7): one hash-chained, append-only chain per tenant,
-- plus one system chain for the archiver. Each entry stores the canonical JSON text it hashed.

-- The tenant of the current transaction, or NULL. TenantScope sets it with set_config(..., true), which lasts
-- until the transaction ends. After that a pooled connection reads the empty string, not NULL, hence NULLIF.
-- It is made here, first, because the evidence tables' policies below use it (plan M9b, ruling M9b-1); the tenant
-- tables of V4 and later use it too.
CREATE FUNCTION witnyx_current_tenant() RETURNS uuid
    LANGUAGE sql STABLE
    SET search_path = pg_catalog, public, pg_temp
    AS $$ SELECT NULLIF(current_setting('witnyx.tenant', true), '')::uuid $$;

CREATE TABLE evidence_chains (
    id         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind       text        NOT NULL CHECK (kind IN ('system', 'tenant')),
    tenant_id  uuid        UNIQUE,
    created_at timestamptz NOT NULL,
    head_seq   bigint      NOT NULL DEFAULT 0 CHECK (head_seq >= 0),
    head_hash  text        CHECK (head_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT evidence_chains_tenant_matches_kind CHECK ((kind = 'system') = (tenant_id IS NULL)),
    CONSTRAINT evidence_chains_head_complete CHECK ((head_seq = 0) = (head_hash IS NULL))
);

-- Exactly one system chain.
CREATE UNIQUE INDEX evidence_chains_one_system ON evidence_chains (kind) WHERE kind = 'system';

CREATE TABLE evidence_entries (
    chain_id    bigint      NOT NULL REFERENCES evidence_chains (id),
    seq         bigint      NOT NULL CHECK (seq >= 1),
    type        text        NOT NULL,
    recorded_at timestamptz NOT NULL,
    canonical   text        NOT NULL,
    hash        text        NOT NULL UNIQUE CHECK (hash ~ '^[0-9a-f]{64}$'),
    prev_hash   text        NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (chain_id, seq)
);

-- Every trigger function below runs with a fixed search path and names its tables with their schema: the path
-- puts pg_temp last, so a temporary table or function of the same name can never stand in for the real one.

-- Refuses the statement whatever its rows: evidence is never changed or removed (spec section 7).
CREATE FUNCTION evidence_refuse_change() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, public, pg_temp
    AS $$
BEGIN
    RAISE EXCEPTION '% on % refused: evidence is append-only', TG_OP, TG_TABLE_NAME;
END;
$$;

CREATE TRIGGER evidence_entries_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON evidence_entries
    FOR EACH STATEMENT EXECUTE FUNCTION evidence_refuse_change();

CREATE TRIGGER evidence_chains_no_delete
    BEFORE DELETE OR TRUNCATE ON evidence_chains
    FOR EACH STATEMENT EXECUTE FUNCTION evidence_refuse_change();

-- A chain starts empty: its head is set only by appending entries, never when the row is inserted.
CREATE FUNCTION evidence_chains_check_new() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, public, pg_temp
    AS $$
BEGIN
    IF NEW.head_seq IS DISTINCT FROM 0 OR NEW.head_hash IS NOT NULL THEN
        RAISE EXCEPTION 'INSERT on evidence_chains refused: a new chain starts with no head';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER evidence_chains_start_empty
    BEFORE INSERT ON evidence_chains
    FOR EACH ROW EXECUTE FUNCTION evidence_chains_check_new();

-- A chain row changes only when an entry is appended: the head moves forward by one, to that entry.
CREATE FUNCTION evidence_chains_check_head() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, public, pg_temp
    AS $$
BEGIN
    IF NEW.kind <> OLD.kind OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
            OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'UPDATE on evidence_chains refused: only the head may change';
    END IF;
    IF NEW.head_seq <> OLD.head_seq + 1 THEN
        RAISE EXCEPTION 'UPDATE on evidence_chains refused: the head moves forward one entry at a time';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.evidence_entries
                   WHERE chain_id = NEW.id AND seq = NEW.head_seq AND hash = NEW.head_hash) THEN
        RAISE EXCEPTION 'UPDATE on evidence_chains refused: the head must be an existing entry';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER evidence_chains_head_only
    BEFORE UPDATE ON evidence_chains
    FOR EACH ROW EXECUTE FUNCTION evidence_chains_check_head();

INSERT INTO evidence_chains (kind, created_at) VALUES ('system', now());

-- Row-level security (plan M9b, ruling M9b-1). ENABLE, not FORCE, as on the tenant tables (V4): the owner (Flyway,
-- the ops scripts) and the definer functions of later migrations are not bound. The application role may read and
-- move the head of the system chain and of its own tenant's chain, and add only its own tenant's; it reads and adds
-- the entries of those chains alone. With no tenant set, that is the system chain only.
ALTER TABLE evidence_chains ENABLE ROW LEVEL SECURITY;
ALTER TABLE evidence_entries ENABLE ROW LEVEL SECURITY;
CREATE POLICY evidence_chains_read ON evidence_chains FOR SELECT
    USING (tenant_id IS NULL OR tenant_id = witnyx_current_tenant());
CREATE POLICY evidence_chains_add ON evidence_chains FOR INSERT
    WITH CHECK (tenant_id = witnyx_current_tenant());
CREATE POLICY evidence_chains_move_head ON evidence_chains FOR UPDATE
    USING (tenant_id IS NULL OR tenant_id = witnyx_current_tenant())
    WITH CHECK (tenant_id IS NULL OR tenant_id = witnyx_current_tenant());
CREATE POLICY evidence_entries_current ON evidence_entries
    USING (chain_id IN (SELECT c.id FROM evidence_chains c
                        WHERE c.tenant_id IS NULL OR c.tenant_id = witnyx_current_tenant()))
    WITH CHECK (chain_id IN (SELECT c.id FROM evidence_chains c
                             WHERE c.tenant_id IS NULL OR c.tenant_id = witnyx_current_tenant()));

-- The application may read and append, and move a chain's head. Nothing else.
-- SELECT ... FOR UPDATE on evidence_chains needs the column UPDATE grant; the identity column needs no
-- sequence grant.
GRANT SELECT, INSERT ON evidence_entries TO ${app_role};
GRANT SELECT, INSERT ON evidence_chains TO ${app_role};
GRANT UPDATE (head_seq, head_hash) ON evidence_chains TO ${app_role};
