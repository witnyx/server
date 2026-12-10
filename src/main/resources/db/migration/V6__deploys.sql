-- Deploys (spec sections 5, 6.1 and 7, rulings 4, 6, 11 and 19). One row per accepted upload and one row per
-- component of its SBOM. The deploy evidence entry and the stored artefacts are the record; these rows are what
-- later code queries, such as the versioned package URLs in production. Every row belongs to one tenant, under
-- row-level security as in V4.

-- The checks repeat the upload contract (version 1), so a row the application could not have accepted is refused
-- here too. received_at is the deploy entry's recorded_at; reported_at is the CI's own clock, "reported by
-- customer" (spec section 7). evidence_chain_id and evidence_seq name the deploy entry. The composite foreign
-- keys make the service and the chain the deploy's own tenant's.
CREATE TABLE deploys (
    id                uuid        PRIMARY KEY,
    tenant_id         uuid        NOT NULL,
    service_id        uuid        NOT NULL,
    environment       text        NOT NULL,
    event             text        NOT NULL,
    commit_sha        text,
    reported_at       timestamptz,
    received_at       timestamptz NOT NULL,
    sbom_sha256       text        NOT NULL,
    report_sha256     text,
    metadata_sha256   text        NOT NULL,
    sbom_format       text        NOT NULL,
    component_count   integer     NOT NULL,
    evidence_chain_id bigint      NOT NULL,
    evidence_seq      bigint      NOT NULL,
    api_key_id        uuid        NOT NULL,
    CONSTRAINT deploys_environment_shape CHECK (environment ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    CONSTRAINT deploys_event_value CHECK (event IN ('deploy', 'release')),
    CONSTRAINT deploys_commit_shape CHECK (commit_sha ~ '^[0-9a-f]{7,64}$'),
    CONSTRAINT deploys_sbom_sha256_shape CHECK (sbom_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT deploys_report_sha256_shape CHECK (report_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT deploys_metadata_sha256_shape CHECK (metadata_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT deploys_sbom_format_value CHECK (sbom_format IN ('cyclonedx', 'spdx')),
    CONSTRAINT deploys_component_count_range CHECK (component_count >= 0),
    CONSTRAINT deploys_evidence_seq_range CHECK (evidence_seq >= 1),
    CONSTRAINT deploys_evidence_entry UNIQUE (evidence_chain_id, evidence_seq),
    CONSTRAINT deploys_id_tenant UNIQUE (id, tenant_id),
    CONSTRAINT deploys_own_service FOREIGN KEY (service_id, tenant_id) REFERENCES services (id, tenant_id),
    CONSTRAINT deploys_own_chain FOREIGN KEY (evidence_chain_id, tenant_id) REFERENCES evidence_chains (id, tenant_id),
    CONSTRAINT deploys_api_key FOREIGN KEY (api_key_id) REFERENCES api_keys (id)
);

-- The current production deploy of a service (ruling 19): its latest deploy event in an environment, the one with
-- the highest evidence seq. A service's deploys are all on its tenant's chain, where the seq is the order of
-- arrival; received_at could step back with the host clock, the seq cannot.
CREATE INDEX deploys_latest ON deploys (service_id, environment, evidence_seq DESC)
    WHERE event = 'deploy';

-- position is the component's place in the SBOM, from 0. purl is the core's canonical package URL of a component
-- that has one with a version, otherwise NULL. name and version are customer text, cut to 2,048 characters by the
-- application; they never go into evidence (ruling 11).
CREATE TABLE deploy_components (
    deploy_id uuid    NOT NULL,
    tenant_id uuid    NOT NULL,
    position  integer NOT NULL,
    purl      text,
    name      text,
    version   text,
    PRIMARY KEY (deploy_id, position),
    CONSTRAINT deploy_components_position_range CHECK (position >= 0),
    CONSTRAINT deploy_components_name_length CHECK (char_length(name) <= 2048),
    CONSTRAINT deploy_components_version_length CHECK (char_length(version) <= 2048),
    CONSTRAINT deploy_components_own_deploy FOREIGN KEY (deploy_id, tenant_id) REFERENCES deploys (id, tenant_id)
);

-- As in V4: enabled, not forced, so the owner and the definer function below are not bound by the policies, and
-- the application role is.
ALTER TABLE deploys ENABLE ROW LEVEL SECURITY;
ALTER TABLE deploy_components ENABLE ROW LEVEL SECURITY;

CREATE POLICY deploys_current ON deploys
    USING (tenant_id = witnyx_current_tenant())
    WITH CHECK (tenant_id = witnyx_current_tenant());

CREATE POLICY deploy_components_current ON deploy_components
    USING (tenant_id = witnyx_current_tenant())
    WITH CHECK (tenant_id = witnyx_current_tenant());

-- A deploy is recorded once and never changed: the application may read and add rows, nothing else.
GRANT SELECT, INSERT ON deploys TO ${app_role};
GRANT SELECT, INSERT ON deploy_components TO ${app_role};

-- The second way past row-level security (ruling 6). The ledger asks OSV about every versioned package URL in
-- production, whichever tenant deployed it, so it needs them across tenants, and only them: the function returns
-- package URLs, never a tenant, a service or a deploy. For each service and environment in p_environments it takes
-- the latest deploy event by the chain alone (the highest evidence seq, as for the index above), and returns the
-- distinct non-null package URLs of those deploys in byte order. Release events never count. As with
-- witnyx_api_key, it runs as its owner, with a fixed search path and schema-qualified tables.
CREATE FUNCTION witnyx_production_purls(p_environments text[])
    RETURNS TABLE (purl text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, public, pg_temp
    AS $$
        SELECT c.purl
        FROM (
            SELECT DISTINCT ON (d.service_id, d.environment) d.id, d.tenant_id
            FROM public.deploys d
            WHERE d.event = 'deploy' AND d.environment = ANY (p_environments)
            ORDER BY d.service_id, d.environment, d.evidence_seq DESC
        ) latest
        JOIN public.deploy_components c ON c.deploy_id = latest.id AND c.tenant_id = latest.tenant_id
        WHERE c.purl IS NOT NULL
        GROUP BY c.purl
        ORDER BY c.purl COLLATE "C"
    $$;

-- Functions are executable by PUBLIC by default; only the application may call this one.
REVOKE ALL ON FUNCTION witnyx_production_purls(text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION witnyx_production_purls(text[]) TO ${app_role};
