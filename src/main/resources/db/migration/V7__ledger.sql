-- The known-when ledger (spec section 6.3, rulings 16, 17 and 25).
--
-- Fetch first, derive later. Every ledger fetch is stored as an artefact and recorded on the system chain before
-- anything is derived from it. ledger_fetches lists the items of batch snapshots whose bodies were stored, so a
-- snapshotter can skip what it fetched before. ledger_inputs records each recorded entry or stored document the
-- builder has read, and ledger_observations what it derived from them. The bytes stay archived and anchored, so
-- the ledger can always be derived again from the evidence.
--
-- Insert-only. A row here says what a source said at a time, so it is never changed or removed: the owner is
-- stopped by triggers, the application role by having only SELECT and INSERT. Deriving the ledger again after a
-- parser fix is a deliberate step of the owner's, with the triggers disabled (runbook).

-- One row per (source, item_key): the first time a batch run stored that item. Later runs that fetch the same key
-- again keep this row (ON CONFLICT DO NOTHING), so it answers "fetched before?" with the first fetch.
CREATE TABLE ledger_fetches (
    source          text        NOT NULL,
    item_key        text        NOT NULL,
    artefact_sha256 text        NOT NULL,
    system_seq      bigint      NOT NULL,
    fetched_at      timestamptz NOT NULL,
    PRIMARY KEY (source, item_key),
    CONSTRAINT ledger_fetches_source_format CHECK (source ~ '^[a-z0-9-]{1,40}$'),
    -- PostgreSQL's regular expressions allow at most 255 repetitions, so the length is checked on its own.
    CONSTRAINT ledger_fetches_item_key_format
        CHECK (char_length(item_key) BETWEEN 1 AND 300 AND item_key ~ '^[A-Za-z0-9._:@+/-]+$'),
    CONSTRAINT ledger_fetches_artefact_hex CHECK (artefact_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ledger_fetches_system_seq_positive CHECK (system_seq >= 1)
);

-- One row per input the builder processed: a recorded entry ('entry') or one stored document of it ('document').
-- input_key is unique, so each input is derived once. A rejected input keeps its reason, a fixed word from the
-- ledger's Rejection vocabulary; an input that is ok has none.
CREATE TABLE ledger_inputs (
    id           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    input_key    text        NOT NULL,
    kind         text        NOT NULL,
    source       text        NOT NULL,
    system_seq   bigint      NOT NULL,
    status       text        NOT NULL,
    reason       text,
    observations integer     NOT NULL,
    processed_at timestamptz NOT NULL,
    CONSTRAINT ledger_inputs_input_key_unique UNIQUE (input_key),
    CONSTRAINT ledger_inputs_input_key_length CHECK (char_length(input_key) BETWEEN 1 AND 400),
    CONSTRAINT ledger_inputs_kind_known CHECK (kind IN ('entry', 'document')),
    CONSTRAINT ledger_inputs_source_format CHECK (source ~ '^[a-z0-9-]{1,40}$'),
    CONSTRAINT ledger_inputs_system_seq_positive CHECK (system_seq >= 1),
    CONSTRAINT ledger_inputs_status_known CHECK (status IN ('ok', 'rejected')),
    CONSTRAINT ledger_inputs_reason_when_rejected CHECK ((status = 'ok') = (reason IS NULL)),
    CONSTRAINT ledger_inputs_observations_not_negative CHECK (observations >= 0)
);

-- One row per distinct thing a source said. as_of is when the source said it: the snapshot's time for an
-- observed row, the history's date for a reconstructed one.
CREATE TABLE ledger_observations (
    id              bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source          text        NOT NULL,
    grade           text        NOT NULL,
    record_id       text        NOT NULL,
    aliases         text[]      NOT NULL,
    package_key     text,
    affected        jsonb,
    exploited       boolean     NOT NULL,
    as_of           timestamptz NOT NULL,
    artefact_sha256 text        NOT NULL,
    history_ref     text,
    system_seq      bigint      NOT NULL,
    content_sha256  text        NOT NULL,
    input_id        bigint      NOT NULL REFERENCES ledger_inputs (id),
    CONSTRAINT ledger_observations_source_known
        CHECK (source IN ('cisa-kev', 'enisa-kev', 'osv', 'ghsa', 'euvd', 'nvd')),
    CONSTRAINT ledger_observations_grade_known CHECK (grade IN ('observed', 'reconstructed')),
    CONSTRAINT ledger_observations_record_id_format CHECK (record_id ~ '^[A-Za-z][A-Za-z0-9._:-]{1,127}$'),
    CONSTRAINT ledger_observations_aliases_hold_record CHECK (record_id = ANY (aliases)),
    -- The dedupe index below reads a NULL package_key as the empty string, so the empty string is not a key.
    CONSTRAINT ledger_observations_package_key_not_empty CHECK (package_key <> ''),
    CONSTRAINT ledger_observations_artefact_hex CHECK (artefact_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ledger_observations_content_hex CHECK (content_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT ledger_observations_system_seq_positive CHECK (system_seq >= 1)
);

-- Ruling 25: one row per content. content_sha256 covers aliases, package_key, affected and exploited, so a source
-- that repeats itself adds nothing, and a row is added only when what it says changes. Inputs are processed in
-- order (system-chain seq, then manifest item order, which is oldest first for history), and a duplicate is
-- skipped, never updated, so the first row of each content keeps the earliest as_of.
CREATE UNIQUE INDEX ledger_observations_dedupe
    ON ledger_observations (source, grade, record_id, coalesce(package_key, ''), content_sha256);

-- Known-when looks observations up by package (OSV and GitHub advisory rows), then by identifier (the other
-- sources join through aliases).
CREATE INDEX ledger_observations_package ON ledger_observations (package_key);
CREATE INDEX ledger_observations_aliases ON ledger_observations USING gin (aliases);

-- evidence_refuse_change() comes from V2: it refuses the statement whatever its rows.
CREATE TRIGGER ledger_fetches_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON ledger_fetches
    FOR EACH STATEMENT EXECUTE FUNCTION evidence_refuse_change();

CREATE TRIGGER ledger_inputs_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON ledger_inputs
    FOR EACH STATEMENT EXECUTE FUNCTION evidence_refuse_change();

CREATE TRIGGER ledger_observations_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON ledger_observations
    FOR EACH STATEMENT EXECUTE FUNCTION evidence_refuse_change();

-- The application may read and append. INSERT ... ON CONFLICT DO NOTHING needs no more than INSERT, and the
-- identity columns need no sequence grant.
GRANT SELECT, INSERT ON ledger_fetches TO ${app_role};
GRANT SELECT, INSERT ON ledger_inputs TO ${app_role};
GRANT SELECT, INSERT ON ledger_observations TO ${app_role};
