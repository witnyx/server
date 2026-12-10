#!/bin/sh
# Exits 0 when the radar and the alerts are working; 1 otherwise, with one FAILED line per problem (C3 runbook step 8).
# On Kubernetes the CronJob radar-check runs it in the ops image as user 70 (plan K1, rulings R8, R12 and R13), with:
#   PGPASSWORD     the database owner's password (Secret db-owner); PGHOST the database (default: db)
#   ALERTS, MAX_ATTEMPTS and PRODUCTION  the settings below (defaults: off, 24 and 'production'). Where the
#                  runbook says to change one of their lines, change the CronJob's value instead.
#   /var/run/secrets/kubernetes.io/serviceaccount/  the ServiceAccount radar-check's token, CA and namespace, which
#                  may read the log of app-0 and nothing else
set -eu
# Set to on once alerts are enabled: findings that were never alerted then count as a problem. Step 5.6 of the runbook
# says to change this line by hand; if you forget, the unalerted-findings, exhausted-alerts and refused-delivery checks
# stay off.
ALERTS=${ALERTS:-off}
# Must equal witnyx.alerts.max-attempts (24 unless deploy/config/application.yml sets another value).
MAX_ATTEMPTS=${MAX_ATTEMPTS:-24}
# The environments that count as production, as in witnyx.ledger.production-environments (an SQL list).
PRODUCTION=${PRODUCTION:-"'production'"}
sql() {
    psql -h "${PGHOST:-db}" -U witnyx_owner -d witnyx -At -F ' ' -v ON_ERROR_STOP=1 -c "$1"
}
# The app's log of the last $1 seconds, read through the Kubernetes API as ledger-check.sh reads it (plan K1,
# ruling R13). The token goes to curl on its standard input, so it is never in the process list (printf is a
# shell builtin), and it is never printed.
SA=/var/run/secrets/kubernetes.io/serviceaccount
app_log() {
    printf 'Authorization: Bearer %s\n' "$(cat "$SA/token")" | curl --fail --silent --show-error --cacert "$SA/ca.crt" -H @- "https://kubernetes.default.svc/api/v1/namespaces/$(cat "$SA/namespace")/pods/app-0/log?container=app&sinceSeconds=$1"
}
status=0
# 1. For the record: the findings, the newest move of any cursor, and the newest entry of each C3 type.
sql "SELECT 'radar: ' || count(*) FILTER (WHERE closed_as IS NULL) || ' open findings, ' || count(*) FILTER (WHERE closed_as IS NOT NULL) || ' closed' FROM findings" || { echo "radar: FAILED: cannot query the database"; exit 1; }
sql "SELECT 'radar: newest cursor move ' || coalesce((SELECT max(updated_at)::text FROM radar_progress), 'never')" || { echo "radar: FAILED: cannot query the database"; exit 1; }
sql "SELECT 'radar: newest ' || type || ' entry ' || max(recorded_at) || ', ' || count(*) || ' in all' FROM evidence_entries WHERE type IN ('finding_opened', 'not_affected_recorded', 'alert_sent', 'alert_acknowledged', 'fixed', 'removed') GROUP BY type ORDER BY type" || { echo "radar: FAILED: cannot query the database"; exit 1; }
# 2. The radar ran in the last 2 hours: its summary line is in the log.
[ -r "$SA/token" ] && [ -r "$SA/ca.crt" ] && [ -r "$SA/namespace" ] \
    || { echo "radar: FAILED: no service account token in $SA, so the app's log cannot be read"; exit 1; }
log=$(app_log 7200) || { echo "radar: FAILED: cannot read the app's log through the Kubernetes API"; exit 1; }
ran=$(printf '%s\n' "$log" | grep -c -E '^[^ ]+ +INFO .* radar: [0-9]+ tenants ' || true)
if [ "$ran" = 0 ]; then
    echo "radar: FAILED: no radar summary line in the log of the last 2 hours"
    status=1
fi
# 3. Remediation keeps up: no production deploy waits 2 hours or more past its tenant's cursor.
late=$(sql "SELECT 'tenant ' || d.tenant_id || ': ' || count(*) || ' production deploys wait for remediation, the oldest since ' || min(d.received_at) FROM deploys d LEFT JOIN radar_progress p ON p.tenant_id = d.tenant_id WHERE d.event = 'deploy' AND d.environment IN ($PRODUCTION) AND d.evidence_seq > coalesce(p.deploy_seq, 0) AND d.received_at <= now() - interval '2 hours' GROUP BY d.tenant_id ORDER BY d.tenant_id") || { echo "radar: FAILED: cannot query the database"; exit 1; }
if [ -n "$late" ]; then
    echo "$late" | while IFS= read -r line; do echo "radar: FAILED: $line"; done
    status=1
fi
if [ "$ALERTS" = on ]; then
    # 4. Open findings that nobody was alerted about within a day.
    unalerted=$(sql "SELECT 'tenant ' || f.tenant_id || ': ' || count(*) || ' open findings without an accepted alert for more than a day, the oldest opened ' || min(f.opened_at) FROM findings f WHERE f.closed_as IS NULL AND f.acknowledged_seq IS NULL AND f.not_affected_deploy IS NULL AND f.opened_at <= now() - interval '1 day' AND NOT EXISTS (SELECT 1 FROM alert_deliveries d WHERE d.tenant_id = f.tenant_id AND d.finding_id = f.id AND d.delivery = 'accepted') GROUP BY f.tenant_id ORDER BY f.tenant_id") || { echo "alerts: FAILED: cannot query the database"; exit 1; }
    if [ -n "$unalerted" ]; then
        echo "$unalerted" | while IFS= read -r line; do echo "alerts: FAILED: $line"; done
        status=1
    fi
    # 4b. The (finding, recipient, reason) groups the alerts would still send but cannot, because the group has MAX_ATTEMPTS
    # rows or more: the finding is open (and, unless it is marked exploited, not acknowledged), not marked not affected for its latest production deploy, the
    # recipient still receives that service, and the reason is the one the alerts would pick now (exploited while the
    # finding is marked exploited and no exploited alert was accepted for that recipient, else new while it is not acknowledged and no alert of either
    # reason was accepted). A group with a refused row is not tried again either; check 5 shows that refusal for 24 hours, and after that only check 4 shows it, while the finding has no accepted alert.
    exhausted=$(sql "SELECT 'tenant ' || tenant_id || ': ' || count(*) || ' open findings used up the attempts of an alert (' || string_agg(finding_id::text, ', ' ORDER BY finding_id) || ')' FROM (SELECT DISTINCT f.tenant_id, f.id AS finding_id FROM findings f JOIN alert_deliveries d ON d.tenant_id = f.tenant_id AND d.finding_id = f.id WHERE f.closed_as IS NULL AND NOT coalesce(f.not_affected_deploy = (SELECT l.id FROM deploys l WHERE l.tenant_id = f.tenant_id AND l.service_id = f.service_id AND l.environment = f.environment AND l.event = 'deploy' AND l.environment IN ($PRODUCTION) ORDER BY l.evidence_seq DESC LIMIT 1), false) AND EXISTS (SELECT 1 FROM alert_recipients r WHERE r.tenant_id = f.tenant_id AND d.recipient = 'user:' || r.identity_id AND (r.service_id IS NULL OR r.service_id = f.service_id)) GROUP BY f.tenant_id, f.id, f.acknowledged_seq, f.exploited_as_of, d.recipient HAVING CASE WHEN f.exploited_as_of IS NOT NULL AND count(*) FILTER (WHERE d.reason = 'exploited' AND d.delivery = 'accepted') = 0 THEN count(*) FILTER (WHERE d.reason = 'exploited') >= $MAX_ATTEMPTS AND count(*) FILTER (WHERE d.reason = 'exploited' AND d.delivery = 'refused') = 0 WHEN f.acknowledged_seq IS NULL AND count(*) FILTER (WHERE d.delivery = 'accepted') = 0 THEN count(*) FILTER (WHERE d.reason = 'new') >= $MAX_ATTEMPTS AND count(*) FILTER (WHERE d.reason = 'new' AND d.delivery = 'refused') = 0 ELSE false END) x GROUP BY tenant_id ORDER BY tenant_id") || { echo "alerts: FAILED: cannot query the database"; exit 1; }
    if [ -n "$exhausted" ]; then
        echo "$exhausted" | while IFS= read -r line; do echo "alerts: FAILED: $line"; done
        status=1
    fi
    # 5. Deliveries refused in the last 24 hours (a refusal is not tried again), and, for the record, those that failed.
    refused=$(sql "SELECT 'tenant ' || tenant_id || ': ' || count(*) || ' deliveries refused, recipient ' || recipient || ', the newest at ' || max(attempted_at) FROM alert_deliveries WHERE delivery = 'refused' AND attempted_at > now() - interval '24 hours' GROUP BY tenant_id, recipient ORDER BY tenant_id, recipient") || { echo "alerts: FAILED: cannot query the database"; exit 1; }
    if [ -n "$refused" ]; then
        echo "$refused" | while IFS= read -r line; do echo "alerts: FAILED: $line"; done
        status=1
    fi
    sql "SELECT 'alerts: ' || count(*) || ' deliveries failed in the last 24 hours (they are tried again)' FROM alert_deliveries WHERE delivery = 'failed' AND attempted_at > now() - interval '24 hours'" || { echo "alerts: FAILED: cannot query the database"; exit 1; }
fi
# 6. No ERROR line in the last 24 hours; the WARN lines are counted for the record.
logs=$(app_log 86400) || { echo "radar: FAILED: cannot read the app's log through the Kubernetes API"; exit 1; }
warnings=$(echo "$logs" | grep -c -E '^[^ ]+ +WARN .* (radar|alerts): ' || true)
echo "radar: $warnings WARN lines from the radar and the alerts in the last 24 hours"
errors=$(echo "$logs" | grep -E '^[^ ]+ +ERROR .* (radar|alerts|ack): ' || true)
if [ -n "$errors" ]; then
    echo "radar: FAILED: $(echo "$errors" | grep -c "") ERROR lines in the last 24 hours; the last ones:"
    echo "$errors" | tail -n 5
    status=1
fi
exit "$status"
