-- Issue #17: the CVE and GitHub advisory IDs that an OSV record names in `upstream`. Distribution records (Debian,
-- Ubuntu, Red Hat, AlmaLinux, Rocky Linux) name their CVE there, not in `aliases`, so the other sources never
-- joined them.
--
-- The column keeps what OSV said, in OSV's order, each once. Which of the IDs are identifiers is decided when a row
-- is read, by witnyx-core's rule: those of one flaw are, those of an advisory for several flaws are only looked up
-- on the exploited lists. So a later change to the rule needs no ledger rebuild.
--
-- content_sha256 covers upstream only when it is not empty, so every row stored before keeps its hash. Rows stored
-- before have no upstream: deriving the ledger again fills it (the runbook's and the self-host guide's step).
--
-- Adding a column with a constant default rewrites no row, and is not an UPDATE: the append-only triggers do not
-- fire. The application role's table-level SELECT and INSERT cover the new column.
ALTER TABLE ledger_observations
    ADD COLUMN upstream text[] NOT NULL DEFAULT '{}',
    ADD CONSTRAINT ledger_observations_upstream_osv_only CHECK (source IN ('osv', 'ghsa') OR upstream = '{}');
