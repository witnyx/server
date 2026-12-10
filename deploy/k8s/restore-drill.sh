#!/bin/sh
# The restore drill on the cluster (plan K1, ruling R16): C1 runbook step 9.5 with the checks of C2 runbook step 9.1,
# in a namespace of its own where compose used a project of its own. Run it on the owner's Mac.
#
#   deploy/k8s/restore-drill.sh DUMP COUNTS ARTEFACTS_DIR
#
#   DUMP COUNTS                  a dump and the counts file beside it, as backup.sh writes them
#                                (witnyx-<time>.dump and witnyx-<time>.counts), copied from the backup's storage
#   ARTEFACTS_DIR                a copy of the storage's artefacts: the folder that holds sha256/
#   WITNYX_DRILL_NAMESPACE  the drill's namespace (default witnyx-drill). It must not exist yet and must not be
#                                the service's own (WITNYX_NAMESPACE, default witnyx).
#
# 1. Makes the namespace and puts every NetworkPolicy of the base in it, before anything else runs there: no pod in the
#    cluster may then connect to the drill's database, which holds a copy of the service's data and sends only to DNS
#    (ruling R6). kubectl exec, which the drill uses, does not pass through them. Then it starts the base's database
#    (the objects labelled app.kubernetes.io/component=db), with throwaway passwords and a new volume of the class
#    witnyx-retain, so deploy/db-init makes the two roles before the restore. The passwords go from openssl into
#    a file of the private temporary folder, from there into the Secrets, and never to the terminal.
# 2. Restores DUMP with pg_restore --exit-on-error, as the owner on the database's local socket.
# 3. Runs the five checks of C2 runbook step 9.1 with its queries, through psql in db-0 as the owner on its local
#    socket: the counts, the chains, row-level security, the definer functions, and the artefacts, which shasum -a 256
#    checks on the Mac against ARTEFACTS_DIR. It stops at the first check that fails.
# 4. Sets the volumes of the claims it made to be deleted with them, then deletes the namespace and waits until those
#    volumes are gone, and removes its temporary folder, also on failure or a signal. It deletes only the namespace it
#    made, and only the volumes bound to that namespace's claims, which it reads while the namespace still exists: a
#    volume that an earlier namespace of the same name left behind (Retain) stays, with its evidence (spec section 3,
#    item 7). Each step of the clean-up that fails, a read or a change, prints one "restore-drill: FAILED: ..." line
#    that names what stays and the command that finishes it, and the drill then exits 1, even after five passing checks.
set -eu
. "$(dirname "$0")/lib.sh"
require_kubeconfig

[ "$#" -eq 3 ] || fail "usage: deploy/k8s/restore-drill.sh DUMP COUNTS ARTEFACTS_DIR"
DUMP=$1
COUNTS_FILE=$2
[ -f "$DUMP" ] || fail "no dump $DUMP"
[ -f "$COUNTS_FILE" ] || fail "no counts file $COUNTS_FILE"
[ -d "$3/sha256" ] || fail "no folder $3/sha256"
ARTEFACTS=$(cd "$3" && pwd)
command -v shasum > /dev/null || fail "shasum is missing"
command -v openssl > /dev/null || fail "openssl is missing"
SERVICE=$(namespace)
# From here on, namespace and wait_ready mean the drill's namespace.
WITNYX_NAMESPACE=${WITNYX_DRILL_NAMESPACE:-witnyx-drill}
NS=$(namespace)
[ "$NS" != "$SERVICE" ] || fail "the drill's namespace is the service's own: $NS"
! kubectl get namespace "$NS" -o name > /dev/null 2>&1 \
    || fail "the namespace $NS exists: the drill makes its own and deletes only that one"
kubectl get storageclass witnyx-retain -o name > /dev/null 2>&1 \
    || fail "no storage class witnyx-retain: deploy the service first (deploy/k8s/deploy.sh)"

MADE=
WORK=
# Set once the clean-up leaves something behind: the drill then exits 1, even after five passing checks.
LEFT=
# One line for each thing the clean-up leaves behind, with the command that finishes it; never a value of the data.
left() {
    LEFT=1
    printf 'restore-drill: FAILED: %s\n' "$1" >&2
}
cleanup() {
    if [ -n "$MADE" ]; then
        # Each claim of this namespace, by its uid, and the volume bound to it. A volume counts as the drill's only while
        # its claimRef names that same uid; a volume kept from an earlier namespace of this name names another claim.
        if ! claims=$(kubectl -n "$NS" get pvc -o jsonpath='{range .items[*]}{.metadata.uid}={.spec.volumeName}{" "}{end}'); then
            claims=
            left "could not read the claims of the namespace $NS, whose volumes may keep their data: kubectl get pv"
        fi
        # Kept by Retain, a volume outlives its claim, and deleting only the volume's object leaves its disk: a volume
        # goes with the namespace once its policy is Delete.
        TO_DELETE='{"spec":{"persistentVolumeReclaimPolicy":"Delete"}}'
        volumes=
        for claim in $claims; do
            volume=${claim#*=}
            [ -n "$volume" ] || continue
            if ! bound=$(kubectl get pv "$volume" -o jsonpath='{.spec.claimRef.uid}'); then
                left "could not read the volume $volume, which may keep its data: kubectl get pv $volume"
                continue
            fi
            [ "$bound" = "${claim%%=*}" ] || continue
            if kubectl patch pv "$volume" --type=merge -p "$TO_DELETE" > /dev/null; then
                volumes="$volumes $volume"
            else
                left "the volume $volume keeps its data: kubectl patch pv $volume --type=merge -p '$TO_DELETE'"
            fi
        done
        kubectl delete namespace "$NS" --wait=true --timeout=300s > /dev/null \
            || left "the namespace $NS is still there: kubectl delete namespace $NS"
        count=0
        for volume in $volumes; do
            if kubectl wait --for=delete "pv/$volume" --timeout=120s > /dev/null 2>&1; then
                count=$((count + 1))
            else
                left "the volume $volume is still there: kubectl delete pv $volume"
            fi
        done
        [ -n "$LEFT" ] || echo "restore-drill: deleted the namespace $NS and its $count volume(s)"
    fi
    [ -z "$WORK" ] || rm -rf "$WORK"
}
trap 'status=$?; cleanup; [ -z "$LEFT" ] || [ "$status" -ne 0 ] || status=1; exit "$status"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# 1. The namespace and its database. kustomize takes the base only by a relative path, so the temporary overlay lives
# two folders below the repository's root.
kubectl create namespace "$NS" > /dev/null
MADE=1
kubectl label namespace "$NS" app.kubernetes.io/part-of=witnyx > /dev/null
echo "restore-drill: made the namespace $NS"
mkdir -p "$ROOT/target"
umask 077
WORK=$(mktemp -d "$ROOT/target/k8s-drill.XXXXXX")
printf 'DB_OWNER_PASSWORD=%s\n' "$(openssl rand -hex 32)" > "$WORK/db-owner.env"
printf 'DB_APP_PASSWORD=%s\n' "$(openssl rand -hex 32)" > "$WORK/db-app.env"
for secret in db-owner db-app; do
    kubectl create secret generic "$secret" --from-env-file="$WORK/$secret.env" --dry-run=client -o yaml \
        | kubectl -n "$NS" apply --server-side --field-manager=witnyx-restore-drill -f - > /dev/null
    rm "$WORK/$secret.env"
done
cat > "$WORK/kustomization.yaml" <<EOF
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: $NS
resources:
  - ../../deploy/k8s/base
EOF
kubectl kustomize --load-restrictor LoadRestrictionsNone "$WORK" > "$WORK/rendered.yaml"
# The policies carry no component label, so they are picked by their kind: every document of the render whose kind is
# NetworkPolicy. A new policy of the base comes with them. The namespace must then hold the three that close the
# database, or the drill stops before the database starts.
awk 'function flush() { if (keep) printf "---\n%s", document; document = ""; keep = 0 }
    /^---$/ { flush(); next }
    { document = document $0 "\n" }
    /^kind: NetworkPolicy$/ { keep = 1 }
    END { flush() }' "$WORK/rendered.yaml" > "$WORK/policies.yaml"
[ -s "$WORK/policies.yaml" ] || fail "the base holds no NetworkPolicy: the restored data would be open to every pod"
kubectl apply -f "$WORK/policies.yaml"
kubectl -n "$NS" get networkpolicy default-deny-ingress db-from-clients db-egress-dns-only -o name > /dev/null \
    || fail "the namespace $NS lacks a policy that closes the database: the restored data would be open to every pod"
kubectl apply -l app.kubernetes.io/component=db -f "$WORK/rendered.yaml"
wait_ready pod/db-0 300

# 2. The restore.
kubectl -n "$NS" exec -i db-0 -c db -- pg_restore -U witnyx_owner -d witnyx --exit-on-error < "$DUMP" \
    || fail "pg_restore stopped at the error above"
echo "restore-drill: restored ${DUMP##*/}"

# 3. The checks of C2 runbook step 9.1.
sql() { kubectl -n "$NS" exec db-0 -c db -- psql -U witnyx_owner -d witnyx -At -F ' ' -v ON_ERROR_STOP=1 -c "$1" </dev/null; }
# 1. The row counts match those written beside the dump (the same query as backup.sh).
COUNTS=$(sql "SELECT 'evidence_chains', count(*) FROM evidence_chains UNION ALL SELECT 'evidence_entries', count(*) FROM evidence_entries UNION ALL SELECT 'anchors', count(*) FROM anchors UNION ALL SELECT 'anchor_leaves', count(*) FROM anchor_leaves UNION ALL SELECT 'tenants', count(*) FROM tenants UNION ALL SELECT 'services', count(*) FROM services UNION ALL SELECT 'identities', count(*) FROM identities UNION ALL SELECT 'api_keys', count(*) FROM api_keys UNION ALL SELECT 'deploys', count(*) FROM deploys UNION ALL SELECT 'deploy_components', count(*) FROM deploy_components UNION ALL SELECT 'ledger_fetches', count(*) FROM ledger_fetches UNION ALL SELECT 'ledger_inputs', count(*) FROM ledger_inputs UNION ALL SELECT 'ledger_observations', count(*) FROM ledger_observations UNION ALL SELECT 'findings', count(*) FROM findings UNION ALL SELECT 'alert_recipients', count(*) FROM alert_recipients UNION ALL SELECT 'alert_deliveries', count(*) FROM alert_deliveries UNION ALL SELECT 'radar_progress', count(*) FROM radar_progress UNION ALL SELECT 'identity_logins', count(*) FROM identity_logins UNION ALL SELECT 'summary_recipients', count(*) FROM summary_recipients UNION ALL SELECT 'summary_deliveries', count(*) FROM summary_deliveries UNION ALL SELECT 'document_acceptances', count(*) FROM document_acceptances")
[ "$COUNTS" = "$(cat "$COUNTS_FILE")" ] && echo "counts match: $(echo $COUNTS)" || fail "counts differ: $(echo $COUNTS)"
# 2. The chains: each query lists problems, so it must print nothing.
PROBLEMS=$(sql "
SELECT 'hash mismatch', chain_id, seq FROM evidence_entries
 WHERE hash <> encode(sha256(convert_to(canonical, 'UTF8')), 'hex')
UNION ALL
SELECT 'field mismatch', chain_id, seq FROM evidence_entries
 WHERE (canonical::jsonb->>'chain')::bigint <> chain_id OR (canonical::jsonb->>'seq')::bigint <> seq
    OR canonical::jsonb->>'type' <> type OR canonical::jsonb->>'prev' <> prev_hash
UNION ALL
SELECT 'prev mismatch', e.chain_id, e.seq FROM evidence_entries e
  LEFT JOIN evidence_entries p ON p.chain_id = e.chain_id AND p.seq = e.seq - 1
 WHERE e.prev_hash <> coalesce(p.hash, repeat('0', 64))
UNION ALL
SELECT 'seq gap', chain_id, max(seq) FROM evidence_entries GROUP BY chain_id HAVING count(*) <> max(seq)
UNION ALL
SELECT 'head mismatch', c.id, c.head_seq FROM evidence_chains c
  LEFT JOIN evidence_entries e ON e.chain_id = c.id AND e.seq = c.head_seq
 WHERE c.head_seq <> coalesce((SELECT max(x.seq) FROM evidence_entries x WHERE x.chain_id = c.id), 0)
    OR (c.head_seq > 0 AND e.hash IS DISTINCT FROM c.head_hash)
UNION ALL
SELECT 'leaf mismatch', l.chain_id, l.seq FROM anchor_leaves l
  LEFT JOIN evidence_entries e ON e.chain_id = l.chain_id AND e.seq = l.seq
 WHERE e.hash IS DISTINCT FROM l.entry_hash
UNION ALL
SELECT 'leaf count', a.id, a.tree_size FROM anchors a
 WHERE a.tree_size <> (SELECT count(*) FROM anchor_leaves l WHERE l.anchor_id = a.id)
UNION ALL
SELECT 'root mismatch', a.id, a.tree_size FROM anchors a JOIN anchor_leaves l ON l.anchor_id = a.id
 WHERE a.tree_size = 1 AND a.root <> encode(sha256('\x00'::bytea || decode(l.entry_hash, 'hex')), 'hex')
UNION ALL
SELECT 'deploy without its entry', d.evidence_chain_id, d.evidence_seq FROM deploys d
  LEFT JOIN evidence_entries e ON e.chain_id = d.evidence_chain_id AND e.seq = d.evidence_seq AND e.type = 'deploy'
 WHERE e.seq IS NULL")
[ -z "$PROBLEMS" ] && echo "chains check out" || fail "the chains: $PROBLEMS"
# 3. Row-level security is on for the eighteen tables.
[ "$(sql "SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relrowsecurity AND relname IN ('evidence_chains', 'evidence_entries', 'anchors', 'anchor_leaves', 'tenants', 'services', 'identities', 'api_keys', 'deploys', 'deploy_components', 'findings', 'alert_recipients', 'alert_deliveries', 'radar_progress', 'identity_logins', 'summary_recipients', 'summary_deliveries', 'document_acceptances')")" = 18 ] && echo "row-level security is on" || fail "row-level security is off for one of the eighteen tables"
# 4. The definer functions are exactly the nine, and each belongs to witnyx_definer, which deploy/db-init made before the restore.
[ "$(sql "SELECT string_agg(proname || ' ' || pg_get_userbyid(proowner), ', ' ORDER BY proname) FROM pg_proc WHERE pronamespace = 'public'::regnamespace AND prosecdef")" = "witnyx_anchor_add witnyx_definer, witnyx_anchor_heads witnyx_definer, witnyx_anchor_tree witnyx_definer, witnyx_api_key witnyx_definer, witnyx_chain_tenants witnyx_definer, witnyx_login witnyx_definer, witnyx_production_purls witnyx_definer, witnyx_sign_up witnyx_definer, witnyx_tenant_ids witnyx_definer" ] && echo "definer functions belong to witnyx_definer" || fail "a definer function is missing or has another owner"
# 5. Every artefact the evidence and the ledger name is in ARTEFACTS_DIR, with the right content.
sql "SELECT a->>'sha256' FROM evidence_entries, jsonb_array_elements(canonical::jsonb->'artefacts') a UNION SELECT token_sha256 FROM anchors UNION SELECT trust_sha256 FROM anchors WHERE trust_sha256 IS NOT NULL UNION SELECT artefact_sha256 FROM ledger_fetches UNION SELECT artefact_sha256 FROM ledger_observations" \
    > "$WORK/named"
while read -r H; do
    case "$H" in *[!0-9a-f]*) fail "the evidence names an artefact by something that is not a SHA-256" ;; esac
    [ "${#H}" -eq 64 ] || fail "the evidence names an artefact by something that is not a SHA-256"
    REST=${H#??}
    echo "$H  $ARTEFACTS/sha256/${H%"$REST"}/${REST%"${REST#??}"}/$H"
done < "$WORK/named" > "$WORK/named.sha256"
[ ! -s "$WORK/named.sha256" ] || shasum -a 256 -c --quiet "$WORK/named.sha256" \
    || fail "an artefact is missing from ARTEFACTS_DIR or has other content (above)"
echo "artefacts check out"
