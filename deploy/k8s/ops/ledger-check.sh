#!/bin/sh
# Exits 0 when the ledger is up to date; 1 otherwise, with one FAILED line per problem (C2 runbook step 8).
# On Kubernetes the CronJob ledger-check runs it in the ops image as user 70 (plan K1, rulings R8, R12 and R13), with:
#   PGPASSWORD     the database owner's password (Secret db-owner); PGHOST the database (default: db)
#   DAILY_SOURCES  the ledger sources that must record a snapshot every day (default: kev-history)
#   /var/run/secrets/kubernetes.io/serviceaccount/  the ServiceAccount ledger-check's token, CA and namespace, which
#                  may read the log of app-0 and nothing else
set -eu
# The ledger sources that must record a snapshot every day (step 8.2 says when to add osv and euvd).
DAILY_SOURCES=${DAILY_SOURCES:-"kev-history"}
sql() {
    psql -h "${PGHOST:-db}" -U witnyx_owner -d witnyx -At -F ' ' -v ON_ERROR_STOP=1 -c "$1"
}
status=0
# 1. For the record: the newest snapshot of each ledger source.
sql "SELECT DISTINCT ON (source) 'ledger: ' || source || ' last recorded system entry ' || seq || ' at ' || recorded_at || ', ' || items || ' items, ' || stored || ' stored, ' || validation FROM (SELECT canonical::jsonb->'subject'->>'source' AS source, seq, recorded_at, canonical::jsonb->'subject'->>'items' AS items, canonical::jsonb->'subject'->>'stored' AS stored, canonical::jsonb->'subject'->>'validation' AS validation FROM evidence_entries WHERE type = 'source_snapshot') s WHERE source IN ('osv', 'euvd', 'nvd', 'ghsa-history', 'kev-history') ORDER BY source, seq DESC" || { echo "ledger: FAILED: cannot query the database"; exit 1; }
# 2. Every daily source stored something in the last 24 hours.
for source in $DAILY_SOURCES; do
    fresh=$(sql "SELECT EXISTS (SELECT 1 FROM evidence_entries WHERE type = 'source_snapshot' AND canonical::jsonb->'subject'->>'source' = '$source' AND (canonical::jsonb->'subject'->>'stored')::int > 0 AND recorded_at > now() - interval '24 hours')") || { echo "ledger: FAILED: cannot query the database"; exit 1; }
    if [ "$fresh" != t ]; then
        echo "ledger: FAILED: $source has no source_snapshot with a stored item in the last 24 hours"
        status=1
    fi
done
# 3. The builder's cursor is close to the system chain's head: no system entry waits more than 2 hours for it.
builder=$(sql "SELECT c.head_seq, b.cursor, EXISTS (SELECT 1 FROM evidence_entries e WHERE e.chain_id = c.id AND e.seq > b.cursor AND e.recorded_at <= now() - interval '2 hours') FROM evidence_chains c, (SELECT coalesce(max(system_seq), 0) AS cursor FROM ledger_inputs WHERE kind = 'entry') b WHERE c.kind = 'system'") || { echo "ledger: FAILED: cannot query the database"; exit 1; }
set -- $builder
head=$1 cursor=$2 late=$3
if [ "$late" = t ]; then
    echo "ledger: FAILED: the builder is at system entry $cursor of $head, and an entry after it is 2 hours old or more"
    status=1
else
    echo "ledger: the builder is at system entry $cursor of $head"
fi
# 4. No input was rejected in the last 24 hours.
rejected=$(sql "SELECT source || ': ' || count(*) || ' rejected (' || reason || '), system entries ' || min(system_seq) || ' to ' || max(system_seq) FROM ledger_inputs WHERE status = 'rejected' AND processed_at > now() - interval '24 hours' GROUP BY source, reason ORDER BY source, reason") || { echo "ledger: FAILED: cannot query the database"; exit 1; }
if [ -n "$rejected" ]; then
    echo "$rejected" | while IFS= read -r line; do echo "ledger: FAILED: $line"; done
    status=1
fi
# 5. The ledger logged no error in the last 24 hours.
# The app's log comes from the Kubernetes API (plan K1, ruling R13). The token goes to curl on its standard input,
# so it is never in the process list (printf is a shell builtin), and it is never printed.
SA=/var/run/secrets/kubernetes.io/serviceaccount
[ -r "$SA/token" ] && [ -r "$SA/ca.crt" ] && [ -r "$SA/namespace" ] \
    || { echo "ledger: FAILED: no service account token in $SA, so the app's log cannot be read"; exit 1; }
log=$(printf 'Authorization: Bearer %s\n' "$(cat "$SA/token")" | curl --fail --silent --show-error --cacert "$SA/ca.crt" -H @- "https://kubernetes.default.svc/api/v1/namespaces/$(cat "$SA/namespace")/pods/app-0/log?container=app&sinceSeconds=86400") \
    || { echo "ledger: FAILED: cannot read the app's log through the Kubernetes API"; exit 1; }
errors=$(printf '%s\n' "$log" | grep -E '^[^ ]+ +ERROR .* ledger: ' || true)
if [ -n "$errors" ]; then
    echo "ledger: FAILED: $(echo "$errors" | grep -c "") ERROR lines from the ledger in the last 24 hours; the last ones:"
    echo "$errors" | tail -n 5
    status=1
fi
exit "$status"
