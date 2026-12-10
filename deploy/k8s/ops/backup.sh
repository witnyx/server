#!/bin/sh
# Nightly backup of the evidence to EU storage under another account (C1 runbook step 9, C2 runbook step 9).
# On Kubernetes the CronJob backup runs it in the ops image as user 70 (plan K1, rulings R8 and R12), with:
#   PGPASSWORD                the database owner's password (Secret db-owner); PGHOST the database (default: db)
#   BACKUP_DESTINATION        the storage's user@host, and BACKUP_PORT its SSH port (Secret backup-target)
#   /etc/witnyx-backup/  id_ed25519 and known_hosts (Secret backup-target), readable through the pod's fsGroup 70
#   /artefacts                the app's artefacts volume, read-only; its files are readable by the group 10001
#   /var/backups/witnyx  the volume backups, which keeps the dumps 7 days
set -eu
case "${BACKUP_DESTINATION:-}" in
    [A-Za-z0-9]*@[A-Za-z0-9]*) ;;
    *) echo "backup: FAILED: BACKUP_DESTINATION must be the storage's user@host"; exit 1 ;;
esac
case "${BACKUP_PORT:-}" in
    "" | *[!0-9]*) echo "backup: FAILED: BACKUP_PORT must be the storage's SSH port"; exit 1 ;;
esac
DEST=$BACKUP_DESTINATION
DEST_SSH="ssh -p $BACKUP_PORT -i /etc/witnyx-backup/id_ed25519 -o UserKnownHostsFile=/etc/witnyx-backup/known_hosts -o StrictHostKeyChecking=yes"
# One line per table: its name and its row count. The restore drill compares them with the restored copy.
COUNTS="SELECT 'evidence_chains', count(*) FROM evidence_chains UNION ALL SELECT 'evidence_entries', count(*) FROM evidence_entries UNION ALL SELECT 'anchors', count(*) FROM anchors UNION ALL SELECT 'anchor_leaves', count(*) FROM anchor_leaves UNION ALL SELECT 'tenants', count(*) FROM tenants UNION ALL SELECT 'services', count(*) FROM services UNION ALL SELECT 'identities', count(*) FROM identities UNION ALL SELECT 'api_keys', count(*) FROM api_keys UNION ALL SELECT 'deploys', count(*) FROM deploys UNION ALL SELECT 'deploy_components', count(*) FROM deploy_components UNION ALL SELECT 'ledger_fetches', count(*) FROM ledger_fetches UNION ALL SELECT 'ledger_inputs', count(*) FROM ledger_inputs UNION ALL SELECT 'ledger_observations', count(*) FROM ledger_observations UNION ALL SELECT 'findings', count(*) FROM findings UNION ALL SELECT 'alert_recipients', count(*) FROM alert_recipients UNION ALL SELECT 'alert_deliveries', count(*) FROM alert_deliveries UNION ALL SELECT 'radar_progress', count(*) FROM radar_progress UNION ALL SELECT 'identity_logins', count(*) FROM identity_logins UNION ALL SELECT 'summary_recipients', count(*) FROM summary_recipients UNION ALL SELECT 'summary_deliveries', count(*) FROM summary_deliveries UNION ALL SELECT 'document_acceptances', count(*) FROM document_acceptances"
counts() {
    psql -h "${PGHOST:-db}" -U witnyx_owner -d witnyx -At -F ' ' -v ON_ERROR_STOP=1 -c "$COUNTS"
}
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT=/var/backups/witnyx/witnyx-$STAMP
mkdir -p /var/backups/witnyx
# An upload can arrive at any time, so the counts are taken before and after the dump. The dump is kept only when
# they agree: then nothing changed while it was taken, and the counts are the dump's own.
tries=0
while :; do
    BEFORE=$(counts)
    pg_dump -h "${PGHOST:-db}" -U witnyx_owner -d witnyx -Fc > "$OUT.dump"
    AFTER=$(counts)
    [ "$BEFORE" = "$AFTER" ] && break
    tries=$((tries + 1))
    [ "$tries" -lt 3 ] || { echo "backup: FAILED: rows changed during each of 3 dumps"; exit 1; }
done
echo "$AFTER" > "$OUT.counts"
rsync -a -e "$DEST_SSH" "$OUT.dump" "$OUT.counts" "$DEST:witnyx/db/"
rsync -a --ignore-existing -e "$DEST_SSH" /artefacts/sha256/ "$DEST:witnyx/artefacts/sha256/"
# 10020 minutes are 6 days 23 hours: the daily run deletes a dump on its seventh day, so the server keeps its dumps 7 days (-mtime counts whole days and would keep one up to 8).
find /var/backups/witnyx -name 'witnyx-*' -mmin +10020 -delete
echo "backup: witnyx-$STAMP copied"
