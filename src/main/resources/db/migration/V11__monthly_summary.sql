-- The monthly summary (plan C5B2, rulings 4 and 8, interface 2). A tenant's named people get a summary of each
-- calendar month by email. These tables say who gets it and what became of each attempt to send it; the summary
-- itself is read from the evidence, and sending it writes no evidence entry. Every row belongs to one tenant, under
-- row-level security as in V4.

-- Who gets the summary (ruling 4): one row per person, and nobody by default. The owner adds and removes people
-- with the admin commands, and each person switches it on or off for themself in the web app. The composite foreign
-- key makes the person the tenant's own (V8's identities_id_tenant), and erasing the person (spec section 6.4)
-- removes their row, as in alert_recipients.
CREATE TABLE summary_recipients (
    tenant_id   uuid        NOT NULL,
    identity_id uuid        NOT NULL,
    created_at  timestamptz NOT NULL,
    CONSTRAINT summary_recipients_one_per_person PRIMARY KEY (tenant_id, identity_id),
    CONSTRAINT summary_recipients_own_identity
        FOREIGN KEY (identity_id, tenant_id) REFERENCES identities (id, tenant_id) ON DELETE CASCADE
);

-- One row per attempt to send a month's summary to one person (ruling 8): the month (its first day, in UTC), the
-- person as evidence names them, the email's message id and what the SMTP server answered. A person with an
-- accepted or refused row for a month gets nothing more for it. A later attempt is a new row; no row ever changes.
-- The recipient has no foreign key, so an erased person's rows stay, naming only the pseudonymous actor.
CREATE TABLE summary_deliveries (
    id           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id    uuid        NOT NULL,
    month        date        NOT NULL,
    recipient    text        NOT NULL,
    message_id   uuid        NOT NULL,
    delivery     text        NOT NULL,
    attempted_at timestamptz NOT NULL,
    CONSTRAINT summary_deliveries_month_first_day CHECK (extract(day FROM month) = 1),
    CONSTRAINT summary_deliveries_recipient_shape
        CHECK (recipient ~ '^user:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    CONSTRAINT summary_deliveries_one_per_message UNIQUE (message_id),
    CONSTRAINT summary_deliveries_delivery_value CHECK (delivery IN ('accepted', 'refused', 'failed')),
    CONSTRAINT summary_deliveries_own_tenant FOREIGN KEY (tenant_id) REFERENCES tenants (id)
);

-- As in V4: enabled, not forced, so the owner is not bound by the policies, and the application role is.
ALTER TABLE summary_recipients ENABLE ROW LEVEL SECURITY;
ALTER TABLE summary_deliveries ENABLE ROW LEVEL SECURITY;

CREATE POLICY summary_recipients_current ON summary_recipients
    USING (tenant_id = witnyx_current_tenant())
    WITH CHECK (tenant_id = witnyx_current_tenant());

CREATE POLICY summary_deliveries_current ON summary_deliveries
    USING (tenant_id = witnyx_current_tenant())
    WITH CHECK (tenant_id = witnyx_current_tenant());

-- Ruling 8: append-only like alert_deliveries. evidence_refuse_change() comes from V2: it refuses the statement
-- whatever its rows.
CREATE TRIGGER summary_deliveries_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON summary_deliveries
    FOR EACH STATEMENT EXECUTE FUNCTION evidence_refuse_change();

-- The application adds and removes recipients and appends deliveries (the identity column needs no sequence
-- grant). Nothing else. No definer function reads these tables.
GRANT SELECT, INSERT, DELETE ON summary_recipients TO ${app_role};
GRANT SELECT, INSERT ON summary_deliveries TO ${app_role};
