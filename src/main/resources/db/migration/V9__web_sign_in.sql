-- Sign-in to the web app (plan C5A, rulings 9 and 22, amendments A10, A22, A23 and A32). The owner invites a person
-- with identity-create; their first sign-in through the OIDC provider links the provider's account (issuer and
-- subject) to that person here. Later sign-ins find the link by issuer and subject. Each row belongs to one tenant,
-- under row-level security as in V4, and goes when the person is erased.

-- One provider account per person, and one person per provider account: a person belongs to one tenant in C5A, so
-- an account linked in one tenant stays there. The composite foreign key makes the person the row's own tenant's.
CREATE TABLE identity_logins (
    identity_id uuid        PRIMARY KEY,
    tenant_id   uuid        NOT NULL,
    issuer      text        NOT NULL,
    subject     text        NOT NULL,
    linked_at   timestamptz NOT NULL,
    CONSTRAINT identity_logins_issuer_size CHECK (char_length(issuer) BETWEEN 1 AND 1024),
    CONSTRAINT identity_logins_subject_size CHECK (char_length(subject) BETWEEN 1 AND 255),
    CONSTRAINT identity_logins_one_per_account UNIQUE (issuer, subject),
    CONSTRAINT identity_logins_own_identity
        FOREIGN KEY (identity_id, tenant_id) REFERENCES identities (id, tenant_id) ON DELETE CASCADE
);

ALTER TABLE identity_logins ENABLE ROW LEVEL SECURITY;

CREATE POLICY identity_logins_current ON identity_logins
    USING (tenant_id = witnyx_current_tenant())
    WITH CHECK (tenant_id = witnyx_current_tenant());

-- The application reads a tenant's links (identity-list) and deletes one (identity-unlink). Only the function below
-- adds a link.
GRANT SELECT, DELETE ON identity_logins TO ${app_role};

-- The fourth way past row-level security (ruling 9): at sign-in the tenant is not known until the link is found.
-- 1. The link of the provider account (p_issuer, p_subject), if there is one.
-- 2. Otherwise, when p_email is given, the people with no link whose address equals it, ignoring the case of its
--    ASCII letters; both addresses must be printable ASCII. With exactly one such person, the account is linked to
--    them (ON CONFLICT DO NOTHING: a concurrent sign-in may have linked either side first), and the link of this
--    account is read again, so a row comes back only if this account holds it. With more than one, no one is linked
--    and one row of nulls says why: the address was invited more than once.
-- 3. Otherwise no row.
-- The function trusts its caller to pass p_email only when the provider says the address is verified (the ID
-- token's email_verified): it cannot check that itself. Like the other three, it runs as its owner, with a fixed
-- search path and schema-qualified tables; every column is qualified, since the result's columns are variables.
CREATE FUNCTION witnyx_login(p_issuer text, p_subject text, p_email text, p_at timestamptz)
    RETURNS TABLE (identity_id uuid, tenant_id uuid)
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, public, pg_temp
    AS $$
    DECLARE
        v_matches  bigint;
        v_identity uuid;
        v_tenant   uuid;
    BEGIN
        RETURN QUERY SELECT l.identity_id, l.tenant_id FROM public.identity_logins l
            WHERE l.issuer = p_issuer AND l.subject = p_subject;
        IF FOUND OR p_email IS NULL OR p_email !~ '^[ -~]+$' THEN
            RETURN;
        END IF;
        SELECT count(*), (array_agg(i.id))[1], (array_agg(i.tenant_id))[1]
            INTO v_matches, v_identity, v_tenant
            FROM public.identities i
            WHERE i.email ~ '^[ -~]+$'
              AND lower(i.email COLLATE "C") = lower(p_email COLLATE "C")
              AND NOT EXISTS (SELECT 1 FROM public.identity_logins o WHERE o.identity_id = i.id);
        IF v_matches > 1 THEN
            identity_id := NULL;
            tenant_id := NULL;
            RETURN NEXT;
            RETURN;
        END IF;
        IF v_matches = 0 THEN
            RETURN;
        END IF;
        INSERT INTO public.identity_logins (identity_id, tenant_id, issuer, subject, linked_at)
            VALUES (v_identity, v_tenant, p_issuer, p_subject, p_at)
            ON CONFLICT DO NOTHING;
        RETURN QUERY SELECT l.identity_id, l.tenant_id FROM public.identity_logins l
            WHERE l.issuer = p_issuer AND l.subject = p_subject;
    END
    $$;

-- Functions are executable by PUBLIC by default; only the application may call this one.
REVOKE ALL ON FUNCTION witnyx_login(text, text, text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION witnyx_login(text, text, text, timestamptz) TO ${app_role};
