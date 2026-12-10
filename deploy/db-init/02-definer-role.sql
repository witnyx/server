-- Runs once, when the database volume is first created, after 01-app-role.sh. Makes the role that owns the nine
-- SECURITY DEFINER functions (plan C5B1, ruling 13). Migration V10 makes it too when it is missing, on a server
-- upgraded in place. But a role belongs to the whole server, so a dump does not hold it, while it names the role as
-- the functions' owner: a new server, or a restore drill, needs the role before pg_restore reads the dump. V10 then
-- finds it and sets the same attributes again. The owner runs this as a superuser, which making a role that bypasses
-- row-level security needs. The role has no password and cannot log in.
CREATE ROLE witnyx_definer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS;
