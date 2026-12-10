-- Runs once when the test PostgreSQL container starts, as the container's superuser.
-- The application role may log in but owns nothing; Flyway runs as the superuser and grants it rights.
-- The role that owns the definer functions, witnyx_definer, is left to migration V10 (plan C5B1), so the
-- migration's CREATE branch, the path of a server upgraded in place, is the one the tests run (DefinerRoleTest).
-- As in deploy/db-init/01-app-role.sh, no role but the superuser may create temporary tables.
CREATE ROLE witnyx_app LOGIN PASSWORD 'app-test-password';
DO $$
BEGIN
    EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
END
$$;
