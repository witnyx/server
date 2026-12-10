-- API keys (spec section 8, ruling 9). A key uploads deploys for one service of one tenant. The key itself is
-- shown once, when it is made, and never stored: the table holds its SHA-256 and its prefix, which is shown so a
-- person can tell keys apart.

-- prefix is "wxk_" and the next 8 characters of the key; key_sha256 is the lowercase hex SHA-256 of the whole
-- key. The composite foreign key makes the service one of the key's own tenant.
CREATE TABLE api_keys (
    id         uuid        PRIMARY KEY,
    tenant_id  uuid        NOT NULL,
    service_id uuid        NOT NULL,
    prefix     text        NOT NULL,
    key_sha256 text        NOT NULL,
    created_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CONSTRAINT api_keys_prefix_shape CHECK (prefix ~ '^wxk_[A-Za-z0-9_-]{8}$'),
    CONSTRAINT api_keys_key_sha256_shape CHECK (key_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT api_keys_prefix_unique UNIQUE (prefix),
    CONSTRAINT api_keys_key_sha256_unique UNIQUE (key_sha256),
    CONSTRAINT api_keys_own_service FOREIGN KEY (service_id, tenant_id) REFERENCES services (id, tenant_id)
);

-- As in V4: enabled, not forced, so the owner and the definer function below are not bound by the policy, and the
-- application role is.
ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;

CREATE POLICY api_keys_current ON api_keys
    USING (tenant_id = witnyx_current_tenant())
    WITH CHECK (tenant_id = witnyx_current_tenant());

-- The application adds keys and revokes them. It can change no other column, and never deletes a key, so a
-- revoked key's prefix stays taken and its row stays as a record.
GRANT SELECT, INSERT, UPDATE (revoked_at) ON api_keys TO ${app_role};

-- The one way to read a key across tenants. An upload names no tenant: the key is all it brings, so the tenant is
-- unknown until the key is found, and under row-level security the application, with no tenant set, sees no key.
-- This function runs as its owner, who is not bound by the policy, and returns only the row whose hash matches,
-- revoked or not, so the caller can tell the two apart. It takes the hash, so the key never reaches the database.
-- The fixed search path and the schema-qualified table stop a caller's own objects from standing in for ours.
CREATE FUNCTION witnyx_api_key(p_key_sha256 text)
    RETURNS TABLE (key_id uuid, prefix text, tenant_id uuid, service_id uuid, revoked boolean)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, public, pg_temp
    AS $$
        SELECT k.id, k.prefix, k.tenant_id, k.service_id, k.revoked_at IS NOT NULL
        FROM public.api_keys k
        WHERE k.key_sha256 = p_key_sha256
    $$;

-- Functions are executable by PUBLIC by default; only the application may call this one.
REVOKE ALL ON FUNCTION witnyx_api_key(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION witnyx_api_key(text) TO ${app_role};
