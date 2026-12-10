-- Tenants, their services and the identity table (spec sections 6.4 and 8, rulings 6, 7 and 31). Every row here
-- belongs to one tenant, and row-level security shows a transaction only the rows of the tenant TenantScope set
-- for it. With no tenant set, these tables show no rows and accept none.

-- witnyx_current_tenant(), the tenant of the current transaction or NULL, which the policies below use, is in V2
-- (plan M9b, ruling M9b-1): the evidence tables' policies use it too.

-- Ruling 7: a tenant names its chain, and the composite foreign key below makes it that tenant's own chain. The
-- system chain's NULL tenant matches no tenant. Adding the constraint only builds an index, so none of V2's
-- triggers fire.
ALTER TABLE evidence_chains ADD CONSTRAINT evidence_chains_id_tenant UNIQUE (id, tenant_id);

-- Length counts characters, as Java's code point count does. The application also refuses control and format
-- characters in the name.
CREATE TABLE tenants (
    id                uuid        PRIMARY KEY,
    name              text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    evidence_chain_id bigint      NOT NULL UNIQUE,
    created_at        timestamptz NOT NULL,
    CONSTRAINT tenants_own_chain FOREIGN KEY (evidence_chain_id, id) REFERENCES evidence_chains (id, tenant_id)
);

-- A service is what deploys (spec section 5). (id, tenant_id) is unique so that api_keys and deploys can name a
-- service of their own tenant with a composite foreign key.
CREATE TABLE services (
    id         uuid        PRIMARY KEY,
    tenant_id  uuid        NOT NULL REFERENCES tenants (id),
    name       text        NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    created_at timestamptz NOT NULL,
    CONSTRAINT services_name_per_tenant UNIQUE (tenant_id, name),
    CONSTRAINT services_id_tenant UNIQUE (id, tenant_id)
);

-- Spec section 6.4: evidence names a person only as user:<id>; this row maps the ID to a name and an email
-- address. Erasing the person deletes the row, and the evidence stays intact.
CREATE TABLE identities (
    id           uuid        PRIMARY KEY,
    tenant_id    uuid        NOT NULL REFERENCES tenants (id),
    display_name text        NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 200),
    email        text        NOT NULL CHECK (char_length(email) BETWEEN 3 AND 254),
    created_at   timestamptz NOT NULL
);

-- ENABLE, not FORCE: the owner (Flyway, and the definer functions of later migrations) is not bound by these
-- policies. The application role does not own the tables and has no BYPASSRLS, so it is bound. Foreign key checks
-- bypass row-level security, so they see every tenant's rows.
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE services ENABLE ROW LEVEL SECURITY;
ALTER TABLE identities ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenants_current ON tenants
    USING (id = witnyx_current_tenant())
    WITH CHECK (id = witnyx_current_tenant());

CREATE POLICY services_current ON services
    USING (tenant_id = witnyx_current_tenant())
    WITH CHECK (tenant_id = witnyx_current_tenant());

CREATE POLICY identities_current ON identities
    USING (tenant_id = witnyx_current_tenant())
    WITH CHECK (tenant_id = witnyx_current_tenant());

-- The application may read and add tenants and services, and erase identities. Nothing is ever updated.
GRANT SELECT, INSERT ON tenants TO ${app_role};
GRANT SELECT, INSERT ON services TO ${app_role};
GRANT SELECT, INSERT, DELETE ON identities TO ${app_role};
