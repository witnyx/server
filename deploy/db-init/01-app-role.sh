#!/bin/sh
# Runs once, when the database volume is first created. Creates the limited role the application connects as.
# The password is passed as a psql variable, never pasted into the SQL text.
# No role but the owner (a superuser) may create temporary tables: a temporary table could otherwise shadow an
# evidence table for a function that names it without its schema.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -v app_password="$WITNYX_APP_PASSWORD" -v db_name="$POSTGRES_DB" <<'SQL'
CREATE ROLE witnyx_app LOGIN PASSWORD :'app_password';
REVOKE TEMPORARY ON DATABASE :"db_name" FROM PUBLIC;
SQL
