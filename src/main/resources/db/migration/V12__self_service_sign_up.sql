-- Self-service sign-up for the beta (plan M7; clean-slate spec section 8.4 and D27). A person who signs in with a
-- verified email address that no link and no invitation knows may create a workspace: one transaction makes the
-- tenant's evidence chain, the tenant, the person, their sign-in link and the record of the two documents they
-- accepted. The tenant is not known until then, which is why this needs the fifth definer function (ruling M7-1).

-- What a person accepted, and when (ruling M7-2): one row per document and version. The person is named only as
-- evidence names them, user:<uuid>, with no foreign key, so the row outlives the person's erasure (spec section 6.4)
-- and stays the tenant's record that the agreement was accepted, as summary_deliveries keeps its recipient (V11).
-- Rows are never changed or deleted.
CREATE TABLE document_acceptances (
    id          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   uuid        NOT NULL,
    accepted_by text        NOT NULL,
    document    text        NOT NULL,
    version     text        NOT NULL,
    accepted_at timestamptz NOT NULL,
    CONSTRAINT document_acceptances_accepted_by_shape
        CHECK (accepted_by ~ '^user:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    CONSTRAINT document_acceptances_document_value CHECK (document IN ('beta-terms', 'processing-agreement')),
    CONSTRAINT document_acceptances_version_shape CHECK (version ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$'),
    CONSTRAINT document_acceptances_once UNIQUE (tenant_id, accepted_by, document, version),
    CONSTRAINT document_acceptances_own_tenant FOREIGN KEY (tenant_id) REFERENCES tenants (id)
);

-- As in V4: enabled, not forced, so the owner and the definer function are not bound by the policy, and the
-- application role is.
ALTER TABLE document_acceptances ENABLE ROW LEVEL SECURITY;

CREATE POLICY document_acceptances_current ON document_acceptances
    USING (tenant_id = witnyx_current_tenant())
    WITH CHECK (tenant_id = witnyx_current_tenant());

-- Append-only, like summary_deliveries: evidence_refuse_change() comes from V2 and refuses the statement whatever its
-- rows, for the owner too.
CREATE TRIGGER document_acceptances_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON document_acceptances
    FOR EACH STATEMENT EXECUTE FUNCTION evidence_refuse_change();

-- The application reads its own tenant's rows. Only the function below adds one.
GRANT SELECT ON document_acceptances TO ${app_role};

-- The fifth way past row-level security (ruling M7-1). In one transaction, after an advisory lock that every sign-up
-- takes, so two sign-ups never both take the last place:
-- 1. 'already-linked' when the provider account (p_issuer, p_subject) is linked to someone;
-- 2. 'invited' when a person without a link has the address (as witnyx_login compares them: printable ASCII,
--    ignoring the case of its ASCII letters): signing in again links them to that invitation;
-- 3. 'full' when p_max_workspaces tenants or more exist, the owner's own included;
-- 4. 'daily-limit' when p_max_per_day workspaces or more accepted the beta terms in the 24 hours up to p_at;
-- 5. otherwise 'created': the tenant's evidence chain (empty, as EvidenceLog.createTenantChain makes it), the tenant,
--    the person, their sign-in link and the two acceptances, all at p_at, and the new person and tenant.
-- A refusal changes nothing. The lock is held until the transaction ends, and each statement reads what committed
-- before it, so the function refuses to run at any isolation level but READ COMMITTED. Like witnyx_login it
-- trusts its caller to pass only an address the provider says is verified, and names that are checked already (the
-- sign-up controller validates the names and the versions, and SignUps passes them on unchanged); the tables' own
-- checks refuse anything else. Both caps must be given: a null would make a comparison unknown and let a sign-up
-- through, so it raises. A wait for the lock ends after 30 seconds, well inside the application's 120-second statement
-- timeout, so a sign-up behind a stuck one fails with a clear error instead of holding a connection for two minutes. It runs as its owner, with a fixed search path and
-- schema-qualified tables; every column is qualified, since the result's columns are variables.
CREATE FUNCTION witnyx_sign_up(p_issuer text, p_subject text, p_email text, p_display_name text,
                                    p_workspace_name text, p_terms_version text, p_dpa_version text,
                                    p_at timestamptz, p_max_workspaces integer, p_max_per_day integer)
    RETURNS TABLE (outcome text, identity_id uuid, tenant_id uuid)
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, public, pg_temp
    SET lock_timeout = '30s'
    AS $$
    DECLARE
        v_tenant     uuid := gen_random_uuid();
        v_identity   uuid := gen_random_uuid();
        v_chain      bigint;
        v_constraint text;
    BEGIN
        IF current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE EXCEPTION 'witnyx_sign_up runs only at READ COMMITTED';
        END IF;
        IF p_max_workspaces IS NULL OR p_max_per_day IS NULL THEN
            RAISE EXCEPTION 'witnyx_sign_up needs both caps';
        END IF;
        -- One lock for every sign-up: the key is fixed, and no other code takes an advisory lock.
        PERFORM pg_advisory_xact_lock(7316800001);
        IF EXISTS (SELECT 1 FROM public.identity_logins l WHERE l.issuer = p_issuer AND l.subject = p_subject) THEN
            outcome := 'already-linked';
            RETURN NEXT;
            RETURN;
        END IF;
        IF p_email ~ '^[ -~]+$' AND EXISTS (
                SELECT 1 FROM public.identities i
                WHERE i.email ~ '^[ -~]+$'
                  AND lower(i.email COLLATE "C") = lower(p_email COLLATE "C")
                  AND NOT EXISTS (SELECT 1 FROM public.identity_logins o WHERE o.identity_id = i.id)) THEN
            outcome := 'invited';
            RETURN NEXT;
            RETURN;
        END IF;
        IF (SELECT count(*) FROM public.tenants t) >= p_max_workspaces THEN
            outcome := 'full';
            RETURN NEXT;
            RETURN;
        END IF;
        IF (SELECT count(DISTINCT a.tenant_id) FROM public.document_acceptances a
            WHERE a.document = 'beta-terms'
              AND a.accepted_at > p_at - interval '24 hours' AND a.accepted_at <= p_at) >= p_max_per_day THEN
            outcome := 'daily-limit';
            RETURN NEXT;
            RETURN;
        END IF;
        BEGIN
            INSERT INTO public.evidence_chains (kind, tenant_id, created_at) VALUES ('tenant', v_tenant, p_at)
                RETURNING id INTO v_chain;
            INSERT INTO public.tenants (id, name, evidence_chain_id, created_at)
                VALUES (v_tenant, p_workspace_name, v_chain, p_at);
            INSERT INTO public.identities (id, tenant_id, display_name, email, created_at)
                VALUES (v_identity, v_tenant, p_display_name, p_email, p_at);
            INSERT INTO public.identity_logins (identity_id, tenant_id, issuer, subject, linked_at)
                VALUES (v_identity, v_tenant, p_issuer, p_subject, p_at);
            INSERT INTO public.document_acceptances (tenant_id, accepted_by, document, version, accepted_at)
                VALUES (v_tenant, 'user:' || v_identity, 'beta-terms', p_terms_version, p_at),
                       (v_tenant, 'user:' || v_identity, 'processing-agreement', p_dpa_version, p_at);
        EXCEPTION WHEN unique_violation THEN
            -- A sign-in of the same account linked it a moment ago: this block's rows are gone, nothing else was
            -- written. Any other duplicate is a fault and goes on.
            GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
            IF v_constraint IS DISTINCT FROM 'identity_logins_one_per_account' THEN
                RAISE;
            END IF;
            outcome := 'already-linked';
            RETURN NEXT;
            RETURN;
        END;
        outcome := 'created';
        identity_id := v_identity;
        tenant_id := v_tenant;
        RETURN NEXT;
    END
    $$;

-- As V10 says for a definer function made after it: the definer role owns it, only the application may call it, and
-- the role gets the table rights the body needs and no others. The role already reads tenants, identities and
-- identity_logins and adds to identity_logins (V10); it now also adds tenants and people, makes a chain (reading
-- back its id) and reads and adds acceptances. No UPDATE or DELETE, and no sequence: identity columns need none.
ALTER FUNCTION witnyx_sign_up(text, text, text, text, text, text, text, timestamptz, integer, integer)
    OWNER TO witnyx_definer;
REVOKE ALL ON FUNCTION witnyx_sign_up(text, text, text, text, text, text, text, timestamptz, integer, integer)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION witnyx_sign_up(text, text, text, text, text, text, text, timestamptz, integer, integer)
    TO ${app_role};
GRANT SELECT, INSERT ON evidence_chains TO witnyx_definer;
GRANT INSERT ON tenants, identities TO witnyx_definer;
GRANT SELECT, INSERT ON document_acceptances TO witnyx_definer;
