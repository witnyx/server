-- Radar, alerts and remediation (spec sections 3, 5, 6.1, 6.4, 7 and 11; plan C3 rulings 2, 4, 5 and 7 to 11). The
-- evidence entries finding_opened, not_affected_recorded, alert_sent, alert_acknowledged, fixed and removed are the
-- record; these tables hold what the radar, the alerts and the acknowledge page query. Every row belongs to one
-- tenant, under row-level security as in V4.

-- True when every element of p_ids is a ledger record ID (the pattern of V7's ledger_observations_record_id_format)
-- and none is NULL. A check constraint cannot hold a subquery, so findings_ids_format calls this. It reads no table.
CREATE FUNCTION findings_ids_valid(p_ids text[]) RETURNS boolean
    LANGUAGE sql IMMUTABLE
    SET search_path = pg_catalog, public, pg_temp
    AS $$
        SELECT NOT EXISTS (
            SELECT 1 FROM unnest(p_ids) AS id
            WHERE id IS NULL OR id !~ '^[A-Za-z][A-Za-z0-9._:-]{1,127}$')
    $$;

-- A finding is one vulnerability (identifiers that share an alias) on one package in one service and production
-- environment (ruling 5). ids are its identifiers when it opened, sorted, at most 50. The opening columns name the
-- deploy, the component's position in that deploy's SBOM and the finding_opened entry's seq; the package URL stays
-- in the stored SBOM. Each later event fills its own group of columns at once: exploited (the first exploited
-- marking), not affected (the latest deploy whose report marks it, ruling 7), acknowledged (by user:<uuid>) and
-- closed (fixed or removed, at the deploy's received_at, ruling 8). Every *_seq is an evidence seq on the tenant's
-- chain. The composite foreign keys make the service and each deploy the finding's own tenant's; the service's own
-- foreign key makes the tenant exist.
CREATE TABLE findings (
    id                  uuid        PRIMARY KEY,
    tenant_id           uuid        NOT NULL,
    service_id          uuid        NOT NULL,
    environment         text        NOT NULL,
    package_key         text        NOT NULL,
    ids                 text[]      NOT NULL,
    opened_deploy       uuid        NOT NULL,
    opened_component    integer     NOT NULL,
    opened_seq          bigint      NOT NULL,
    opened_at           timestamptz NOT NULL,
    exploited_as_of     timestamptz,
    exploited_source    text,
    not_affected_deploy uuid,
    not_affected_seq    bigint,
    acknowledged_seq    bigint,
    acknowledged_by     text,
    acknowledged_at     timestamptz,
    closed_as           text,
    closed_deploy       uuid,
    closed_seq          bigint,
    closed_at           timestamptz,
    CONSTRAINT findings_environment_shape CHECK (environment ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    -- In UTF-8 bytes, as PackageKey.MAX_BYTES counts them.
    CONSTRAINT findings_package_key_length CHECK (octet_length(package_key) BETWEEN 1 AND 2048),
    CONSTRAINT findings_ids_count CHECK (cardinality(ids) BETWEEN 1 AND 50 AND array_ndims(ids) = 1),
    CONSTRAINT findings_ids_format CHECK (findings_ids_valid(ids)),
    CONSTRAINT findings_opened_component_range CHECK (opened_component >= 0),
    CONSTRAINT findings_opened_seq_range CHECK (opened_seq >= 1),
    CONSTRAINT findings_exploited_source_value CHECK (exploited_source IN ('cisa-kev', 'enisa-kev')),
    CONSTRAINT findings_not_affected_seq_range CHECK (not_affected_seq >= 1),
    CONSTRAINT findings_acknowledged_seq_range CHECK (acknowledged_seq >= 1),
    CONSTRAINT findings_acknowledged_by_shape
        CHECK (acknowledged_by ~ '^user:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    CONSTRAINT findings_closed_as_value CHECK (closed_as IN ('fixed', 'removed')),
    CONSTRAINT findings_closed_seq_range CHECK (closed_seq >= 1),
    CONSTRAINT findings_exploited_complete CHECK ((exploited_as_of IS NULL) = (exploited_source IS NULL)),
    CONSTRAINT findings_not_affected_complete CHECK ((not_affected_deploy IS NULL) = (not_affected_seq IS NULL)),
    CONSTRAINT findings_acknowledged_complete
        CHECK ((acknowledged_seq IS NULL) = (acknowledged_by IS NULL)
            AND (acknowledged_seq IS NULL) = (acknowledged_at IS NULL)),
    CONSTRAINT findings_closed_complete
        CHECK ((closed_as IS NULL) = (closed_deploy IS NULL)
            AND (closed_as IS NULL) = (closed_seq IS NULL)
            AND (closed_as IS NULL) = (closed_at IS NULL)),
    CONSTRAINT findings_id_tenant UNIQUE (id, tenant_id),
    CONSTRAINT findings_own_service FOREIGN KEY (service_id, tenant_id) REFERENCES services (id, tenant_id),
    CONSTRAINT findings_own_opened_deploy FOREIGN KEY (opened_deploy, tenant_id) REFERENCES deploys (id, tenant_id),
    CONSTRAINT findings_own_not_affected_deploy
        FOREIGN KEY (not_affected_deploy, tenant_id) REFERENCES deploys (id, tenant_id),
    CONSTRAINT findings_own_closed_deploy FOREIGN KEY (closed_deploy, tenant_id) REFERENCES deploys (id, tenant_id)
);

-- The open findings of a service and environment, which matching joins and remediation closes.
CREATE INDEX findings_open ON findings (tenant_id, service_id, environment) WHERE closed_as IS NULL;

-- Who gets alerts (ruling 9): a person of the tenant, for one service or, with no service, for all of them. A
-- foreign key with a NULL column is not checked, so "all services" needs no service row. The unique constraint
-- treats NULL as a value, so a person is a recipient for all services at most once. The composite foreign key makes
-- the person the tenant's own, and erasing the person (spec section 6.4) removes their rows; the evidence keeps only
-- the actor. That key needs (id, tenant_id) of identities to be unique, as V4 did for evidence_chains; adding the
-- constraint only builds an index.
ALTER TABLE identities ADD CONSTRAINT identities_id_tenant UNIQUE (id, tenant_id);

CREATE TABLE alert_recipients (
    tenant_id   uuid        NOT NULL,
    identity_id uuid        NOT NULL,
    service_id  uuid,
    created_at  timestamptz NOT NULL,
    CONSTRAINT alert_recipients_one_per_service UNIQUE NULLS NOT DISTINCT (tenant_id, identity_id, service_id),
    CONSTRAINT alert_recipients_own_identity
        FOREIGN KEY (identity_id, tenant_id) REFERENCES identities (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT alert_recipients_own_service FOREIGN KEY (service_id, tenant_id) REFERENCES services (id, tenant_id)
);

-- One row per finding in each alert email (ruling 11), written with the email's alert_sent entry (alert_seq): to
-- whom, why, and what the SMTP server answered (ruling 13). The alerts read it to decide what to send again (ruling
-- 10). A later attempt is a new row; no row ever changes.
CREATE TABLE alert_deliveries (
    id           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id    uuid        NOT NULL,
    message_id   uuid        NOT NULL,
    finding_id   uuid        NOT NULL,
    recipient    text        NOT NULL,
    reason       text        NOT NULL,
    delivery     text        NOT NULL,
    alert_seq    bigint      NOT NULL,
    attempted_at timestamptz NOT NULL,
    CONSTRAINT alert_deliveries_recipient_shape
        CHECK (recipient ~ '^user:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    CONSTRAINT alert_deliveries_reason_value CHECK (reason IN ('new', 'exploited')),
    CONSTRAINT alert_deliveries_delivery_value CHECK (delivery IN ('accepted', 'refused', 'failed')),
    CONSTRAINT alert_deliveries_alert_seq_range CHECK (alert_seq >= 1),
    CONSTRAINT alert_deliveries_one_per_message UNIQUE (message_id, finding_id),
    CONSTRAINT alert_deliveries_own_finding FOREIGN KEY (finding_id, tenant_id) REFERENCES findings (id, tenant_id)
);

-- A finding's deliveries, for the alerts and the response clock.
CREATE INDEX alert_deliveries_finding ON alert_deliveries (tenant_id, finding_id);

-- Remediation's cursor (ruling 8): the evidence seq of the last production deploy it processed for the tenant, or 0
-- before the first. It moves in the same transaction as that deploy's entries.
CREATE TABLE radar_progress (
    tenant_id  uuid        PRIMARY KEY,
    deploy_seq bigint      NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT radar_progress_deploy_seq_range CHECK (deploy_seq >= 0),
    CONSTRAINT radar_progress_own_tenant FOREIGN KEY (tenant_id) REFERENCES tenants (id)
);

-- As in V4: enabled, not forced, so the owner and the definer function below are not bound by the policies, and
-- the application role is.
ALTER TABLE findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_recipients ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE radar_progress ENABLE ROW LEVEL SECURITY;

CREATE POLICY findings_current ON findings
    USING (tenant_id = witnyx_current_tenant())
    WITH CHECK (tenant_id = witnyx_current_tenant());

CREATE POLICY alert_recipients_current ON alert_recipients
    USING (tenant_id = witnyx_current_tenant())
    WITH CHECK (tenant_id = witnyx_current_tenant());

CREATE POLICY alert_deliveries_current ON alert_deliveries
    USING (tenant_id = witnyx_current_tenant())
    WITH CHECK (tenant_id = witnyx_current_tenant());

CREATE POLICY radar_progress_current ON radar_progress
    USING (tenant_id = witnyx_current_tenant())
    WITH CHECK (tenant_id = witnyx_current_tenant());

-- Ruling 4: findings is a projection of the evidence, and a finding is never removed. evidence_refuse_change()
-- comes from V2: it refuses the statement whatever its rows.
CREATE TRIGGER findings_no_delete
    BEFORE DELETE OR TRUNCATE ON findings
    FOR EACH STATEMENT EXECUTE FUNCTION evidence_refuse_change();

-- Ruling 4: a later event is recorded once. A column that is set never changes, so an exploited marking, an
-- acknowledgement or a close is never undone or rewritten, and the opening columns, which are never null, never
-- change at all. The one exception is the not-affected mark (ruling 7): it names the latest deploy whose report
-- marks the finding, so it may move to a later entry, never back and never away. The rows are compared as JSON so
-- that the rule covers every column by name.
CREATE FUNCTION findings_check_update() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, public, pg_temp
    AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM jsonb_each(to_jsonb(OLD) - 'not_affected_deploy' - 'not_affected_seq') AS old_column
               WHERE old_column.value <> 'null'::jsonb
                 AND old_column.value IS DISTINCT FROM (to_jsonb(NEW) -> old_column.key)) THEN
        RAISE EXCEPTION 'UPDATE on findings refused: a column that is set never changes';
    END IF;
    IF OLD.not_affected_seq IS NOT NULL
            AND (NEW.not_affected_deploy, NEW.not_affected_seq)
                IS DISTINCT FROM (OLD.not_affected_deploy, OLD.not_affected_seq)
            AND (NEW.not_affected_seq > OLD.not_affected_seq) IS NOT TRUE THEN
        RAISE EXCEPTION 'UPDATE on findings refused: the not-affected mark moves only to a later entry';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER findings_set_once
    BEFORE UPDATE ON findings
    FOR EACH ROW EXECUTE FUNCTION findings_check_update();

CREATE TRIGGER alert_deliveries_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON alert_deliveries
    FOR EACH STATEMENT EXECUTE FUNCTION evidence_refuse_change();

-- The application adds findings and records later events in the eleven columns that hold them; the trigger keeps
-- each set once. Those column grants also allow SELECT ... FOR UPDATE. It adds and removes recipients, appends
-- deliveries (the identity column needs no sequence grant) and moves the cursor. Nothing else.
GRANT SELECT, INSERT ON findings TO ${app_role};
GRANT UPDATE (exploited_as_of, exploited_source, not_affected_deploy, not_affected_seq, acknowledged_seq,
              acknowledged_by, acknowledged_at, closed_as, closed_deploy, closed_seq, closed_at)
    ON findings TO ${app_role};
GRANT SELECT, INSERT, DELETE ON alert_recipients TO ${app_role};
GRANT SELECT, INSERT ON alert_deliveries TO ${app_role};
GRANT SELECT, INSERT, UPDATE (deploy_seq, updated_at) ON radar_progress TO ${app_role};

-- The third way past row-level security (ruling 2). The radar serves every tenant, one scope each, so it must first
-- learn which tenants there are, and with no tenant set the application sees none. This returns tenant IDs only (no
-- name, chain or service), in ID order. As with C2's two functions, it runs as its owner, with a fixed search path
-- and a schema-qualified table.
CREATE FUNCTION witnyx_tenant_ids()
    RETURNS TABLE (tenant_id uuid)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, public, pg_temp
    AS $$
        SELECT t.id FROM public.tenants t ORDER BY t.id
    $$;

-- Functions are executable by PUBLIC by default; only the application may call this one.
REVOKE ALL ON FUNCTION witnyx_tenant_ids() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION witnyx_tenant_ids() TO ${app_role};

-- C2 follow-up: the ledger builder's cursor (the highest seq among 'entry' inputs) and ledger-check read only the
-- entry rows of ledger_inputs, which also gains one row per stored document.
CREATE INDEX ledger_inputs_entries ON ledger_inputs (system_seq) WHERE kind = 'entry';
