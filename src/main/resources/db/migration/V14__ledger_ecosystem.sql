-- Issue #16: the ecosystem of the OSV entry a row was read from, as OSV wrote it (`AlmaLinux:8`,
-- `Red Hat:enterprise_linux:8::baseos`, `Ubuntu:Pro:22.04:LTS`, `Maven`). For rpm, deb and apk packages the package
-- key leaves out the distribution, so the records of every release of every distribution of one package meet under
-- one key. The ecosystem says which distribution and release an entry is for; known-when then leaves out the
-- entries for others, by witnyx-core's rule, when the row is read. So a later change to the rule needs no ledger
-- rebuild.
--
-- content_sha256 covers the ecosystem only when it is not null, so every row stored before keeps its hash. Two
-- entries of one record that differ only in their ecosystem (Red Hat's E4S and TUS streams fix in the same version)
-- are now two rows. Rows stored before have no ecosystem and are read as before: deriving the ledger again fills it
-- (the runbook's and the self-host guide's step).
--
-- Adding a nullable column with no default rewrites no row, and is not an UPDATE: the append-only triggers do not
-- fire. The application role's table-level SELECT and INSERT cover the new column.
ALTER TABLE ledger_observations
    ADD COLUMN ecosystem text,
    ADD CONSTRAINT ledger_observations_ecosystem_osv_only CHECK (source IN ('osv', 'ghsa') OR ecosystem IS NULL),
    ADD CONSTRAINT ledger_observations_ecosystem_length CHECK (char_length(ecosystem) BETWEEN 1 AND 200);
