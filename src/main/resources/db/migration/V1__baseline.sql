-- Baseline: the schema version table exists from here on. Later migrations add the evidence tables.
-- The application connects as a separate role; it gets only the rights each later migration grants.
GRANT USAGE ON SCHEMA public TO ${app_role};
