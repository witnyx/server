-- Issue #16: a finding can close as not_applicable. A later deploy still runs the version the finding was opened on,
-- and the ledger no longer reads that version as affected, for instance since the entry that matched it is for
-- another distribution release. The deploy fixed nothing, so it is not closed as fixed. Its evidence entry has type
-- not_applicable; the evidence log's type column has no list of its own to change.
--
-- The constraint keeps its name, so its message names the same rule. Replacing it checks every row once; every row
-- holds fixed, removed or NULL.
ALTER TABLE findings
    DROP CONSTRAINT findings_closed_as_value,
    ADD CONSTRAINT findings_closed_as_value CHECK (closed_as IN ('fixed', 'removed', 'not_applicable'));
