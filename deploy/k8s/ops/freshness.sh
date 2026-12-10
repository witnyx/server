#!/bin/sh
# Exits 0 when every source (and, once expected, every chain's anchoring) is fresh; 1 otherwise (runbook step 9).
# On Kubernetes the CronJob freshness runs it in the ops image as user 70 (plan K1, rulings R8 and R12), with:
#   PGPASSWORD        the database owner's password (Secret db-owner); PGHOST the database (default: db)
#   SOURCES           the sources to check (default: "enisa-kev cisa-kev")
#   ANCHORS_EXPECTED  yes once a timestamp provider is configured and the first anchor exists (default: no)
set -eu
# The IDs under witnyx.archiver.sources.
SOURCES=${SOURCES:-"enisa-kev cisa-kev"}
ANCHORS_EXPECTED=${ANCHORS_EXPECTED:-no}
sql() {
    psql -h "${PGHOST:-db}" -U witnyx_owner -d witnyx -At -F ' ' -v ON_ERROR_STOP=1 -c "$1"
}
status=0
for source in $SOURCES; do
    fresh=$(sql "SELECT EXISTS (SELECT 1 FROM evidence_entries WHERE type = 'source_snapshot' AND canonical::jsonb->'subject'->>'source' = '$source' AND canonical::jsonb->'subject'->>'validation' = 'ok' AND recorded_at > now() - interval '7 hours')") || { echo "freshness: FAILED: cannot query the database"; exit 1; }
    if [ "$fresh" = t ]; then
        echo "freshness: $source has a valid snapshot less than 7 hours old"
    else
        echo "freshness: FAILED: $source has no source_snapshot with validation ok in the last 7 hours"
        status=1
    fi
done
if [ "$ANCHORS_EXPECTED" = yes ]; then
    # One line per chain whose oldest unanchored entry is 2 hours old or more: the chain ID and that entry's time.
    late=$(sql "SELECT c.id || ' ' || min(e.recorded_at) FROM evidence_chains c CROSS JOIN LATERAL (SELECT coalesce(max(l.seq), 0) AS seq FROM anchor_leaves l WHERE l.chain_id = c.id) a JOIN evidence_entries e ON e.chain_id = c.id AND e.seq > a.seq GROUP BY c.id HAVING min(e.recorded_at) <= now() - interval '2 hours' ORDER BY c.id") || { echo "freshness: FAILED: cannot query the database"; exit 1; }
    if [ -z "$late" ]; then
        echo "freshness: every chain's oldest unanchored entry is less than 2 hours old"
    else
        echo "$late" | while read -r chain since; do
            echo "freshness: FAILED: chain $chain has had an unanchored entry since $since"
        done
        status=1
    fi
fi
exit "$status"
