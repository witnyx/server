#!/bin/sh
# A real restore into the service's own namespace (plan K3, ruling R10), the owner's step. It brings the database back
# from a dump of the nightly backup on a new volume, and keeps the volume it had, by the class's Retain, as the way
# back; with --volume it takes that way back. Run it on the owner's Mac, from the checkout of the running deploy, once
# deploy/k8s/restore-drill.sh has checked the same dump.
#
#   deploy/k8s/restore.sh --delete-the-database-claim DUMP
#   deploy/k8s/restore.sh --delete-the-database-claim --volume VOLUME
#
#   --delete-the-database-claim  required: both forms delete the claim data-db-0 of the running database; its volume
#                          stays
#   DUMP                   a dump as backup.sh writes it, witnyx-<time>.dump, copied from the backup's storage, with
#                          its counts file witnyx-<time>.counts beside it
#   --volume VOLUME        the way back: a volume that was the database's, as a restore names it. The database starts on
#                          it again as it was; nothing is restored into it.
#   WITNYX_NAMESPACE  the namespace (default witnyx), where deploy/k8s/deploy.sh has deployed the service
#
# The artefacts are not touched. They are named by their SHA-256 and only ever added, so the volume artefacts-app-0
# holds every artefact an earlier dump names. A lost artefacts volume is filled again from the storage's copy in a
# step of its own, not by this script.
#
# Before any change it checks the dump's name, its first bytes and the counts file beside it, and that the namespace
# holds the deployed service: the class witnyx-retain, whose provisioner names the overlay; the StatefulSet app and
# the CronJob backup, whose images name the two tags that run; the Secrets
# db-owner and db-app; the database's three network policies; and the claim data-db-0 bound to a volume of that class
# kept by Retain, or the record of a restore that stopped. No pod may run in the namespace but the app's and the
# database's. A record of a restore that stopped once its deploy had started, while the claim is bound to
# another volume than the recorded one and app-0 runs (the StatefulSet app at a replica or more), means that the app
# runs on the database that restore made and writes to it: the run refuses, since running again would put the dump in
# place of what the app wrote since, and going back would take that database out of service. The owner finishes that
# restore with the two commands its stop printed (docs/ops/k8s-runbook.md, step 12.18), or stops the app on purpose
# first (kubectl -n NAMESPACE scale statefulset app --replicas=0); the run then keeps that volume too and names it.
# Then, in an order that stays safe wherever it stops:
# 1. Records the database's volume in the namespace's annotation witnyx-restore-volume, unless a restore that
#    stopped left one there: the record names the way back until a run reaches its end.
# 2. Suspends each CronJob that is not suspended and labels it witnyx-restore=suspended, in one patch, so the end
#    resumes exactly those; a CronJob suspended before stays as it is. Then stops the app (replicas 0) and waits until
#    app-0 is gone. Nothing then writes to the database.
# 3. Deletes the StatefulSet db and waits until db-0 is gone, then deletes the claim data-db-0. Its volume stays,
#    Released and kept. Nothing else is deleted.
# 4. With DUMP: applies the overlay's database objects, as the restore drill does, so the StatefulSet makes a new claim
#    on a new volume and deploy/db-init makes the roles; checks that the new database holds no table; restores DUMP with
#    pg_restore --exit-on-error as the owner on db-0's local socket, and compares the tables' row counts with the
#    counts file. With --volume: lets VOLUME be bound again by a claim data-db-0 (its claimRef keeps the namespace and
#    the name, without the old claim's uid), applies the database's objects, and checks that the claim is bound to it.
# 5. Deploys the four tags that ran with deploy/k8s/deploy.sh: the migrations of that version run on the database, then
#    app-0 starts.
# 6. Resumes the CronJobs labelled witnyx-restore=suspended, removing the label, and removes the record. Those are
#    the two commands a stop from step 5 on prints:
#      for cronjob in $(kubectl -n NAMESPACE get cronjobs -l witnyx-restore=suspended \
#          -o jsonpath='{.items[*].metadata.name}'); do kubectl -n NAMESPACE patch cronjob "$cronjob" --type=merge \
#          -p '{"metadata":{"labels":{"witnyx-restore":null}},"spec":{"suspend":false}}'; done
#      kubectl annotate namespace NAMESPACE witnyx-restore-volume-
#
# It prints fixed lines and the names of volumes, CronJobs and tables, never a value of the data; pg_restore's own lines
# say why it stopped. Its last lines, and those of a stop, name every volume whose claim it deleted. If it stops after a
# change, it says what stays stopped and names the volume to go back to. Before step 5: run it again, which finds the
# record, or go back with --volume. From step 5 on, app-0 may already run on the new database: the stop also prints the
# two commands that finish the restore, the end of step 6, for when it does.
set -eu
. "$(dirname "$0")/lib.sh"
require_kubeconfig

USAGE="usage: deploy/k8s/restore.sh --delete-the-database-claim DUMP | --delete-the-database-claim --volume VOLUME"
[ "${1:-}" = --delete-the-database-claim ] || fail "$USAGE"
shift
DUMP=
VOLUME=
case "$#:${1:-}" in
    1:-*) fail "$USAGE" ;;
    1:?*) DUMP=$1 ;;
    2:--volume) VOLUME=$2 ;;
    *) fail "$USAGE" ;;
esac
# The same query as backup.sh: one line per table, its name and its row count.
COUNTS="SELECT 'evidence_chains', count(*) FROM evidence_chains UNION ALL SELECT 'evidence_entries', count(*) FROM evidence_entries UNION ALL SELECT 'anchors', count(*) FROM anchors UNION ALL SELECT 'anchor_leaves', count(*) FROM anchor_leaves UNION ALL SELECT 'tenants', count(*) FROM tenants UNION ALL SELECT 'services', count(*) FROM services UNION ALL SELECT 'identities', count(*) FROM identities UNION ALL SELECT 'api_keys', count(*) FROM api_keys UNION ALL SELECT 'deploys', count(*) FROM deploys UNION ALL SELECT 'deploy_components', count(*) FROM deploy_components UNION ALL SELECT 'ledger_fetches', count(*) FROM ledger_fetches UNION ALL SELECT 'ledger_inputs', count(*) FROM ledger_inputs UNION ALL SELECT 'ledger_observations', count(*) FROM ledger_observations UNION ALL SELECT 'findings', count(*) FROM findings UNION ALL SELECT 'alert_recipients', count(*) FROM alert_recipients UNION ALL SELECT 'alert_deliveries', count(*) FROM alert_deliveries UNION ALL SELECT 'radar_progress', count(*) FROM radar_progress UNION ALL SELECT 'identity_logins', count(*) FROM identity_logins UNION ALL SELECT 'summary_recipients', count(*) FROM summary_recipients UNION ALL SELECT 'summary_deliveries', count(*) FROM summary_deliveries UNION ALL SELECT 'document_acceptances', count(*) FROM document_acceptances"
if [ -n "$DUMP" ]; then
    case "${DUMP##*/}" in
        witnyx-*.dump) ;;
        *) fail "DUMP is a file witnyx-<time>.dump, as backup.sh names it: $DUMP" ;;
    esac
    COUNTS_FILE=${DUMP%.dump}.counts
    [ -f "$DUMP" ] || fail "no dump $DUMP"
    [ -f "$COUNTS_FILE" ] || fail "no counts file $COUNTS_FILE beside the dump"
    # A dump of pg_dump -Fc starts with these five bytes; nothing else of it is read here.
    [ "$(head -c 5 "$DUMP")" = PGDMP ] || fail "$DUMP is not a dump of pg_dump -Fc"
    TABLES=$(printf '%s\n' "$COUNTS" | grep -o "SELECT '[a-z_]*'" | cut -d "'" -f 2)
    [ "$(cut -d ' ' -f 1 "$COUNTS_FILE")" = "$TABLES" ] && ! grep -q -v -E '^[a-z_]+ [0-9]+$' "$COUNTS_FILE" \
        || fail "$COUNTS_FILE is not a counts file of backup.sh: one line per table, its name and its row count"
else
    case "$VOLUME" in
        "" | [!a-z0-9]* | *[!a-z0-9.-]*) fail "not a volume's name: $VOLUME" ;;
    esac
fi

# The deployed service, read before any change.
NS=$(namespace)
case "$(kubectl get storageclass witnyx-retain --ignore-not-found -o jsonpath='{.provisioner}')" in
    rancher.io/local-path) OVERLAY=local ;;
    csi.hetzner.cloud) OVERLAY=lean ;;
    "") fail "no storage class witnyx-retain: deploy the service first (deploy/k8s/deploy.sh)" ;;
    *) fail "the class witnyx-retain provisions with a driver that no overlay names" ;;
esac
# deploy.sh refuses this later, after the restore's changes: refuse it before any.
[ "$OVERLAY" != lean ] || [ "$NS" = witnyx ] || fail "the overlay lean needs the namespace witnyx, not $NS"
# The tag of the image NAME, from IMAGE, the image that an object of the namespace runs.
tag() {
    _tag=${2#"$1":}
    [ -n "$2" ] && [ "$_tag" != "$2" ] || fail "the namespace $NS runs no image $1: deploy the service first (deploy/k8s/deploy.sh)"
    echo "$_tag"
}
CLOUD_TAG=$(tag witnyx-cloud "$(kubectl -n "$NS" get statefulset app --ignore-not-found \
    -o jsonpath='{.spec.template.spec.containers[?(@.name=="app")].image}')")
OPS_TAG=$(tag witnyx-ops "$(kubectl -n "$NS" get cronjob backup --ignore-not-found \
    -o jsonpath='{.spec.jobTemplate.spec.template.spec.containers[?(@.name=="backup")].image}')")
for secret in db-owner db-app; do
    kubectl -n "$NS" get secret "$secret" -o name > /dev/null 2>&1 \
        || fail "no Secret $secret in the namespace $NS: run deploy/k8s/secrets.sh first"
done
kubectl -n "$NS" get networkpolicy default-deny-ingress db-from-clients db-egress-dns-only -o name > /dev/null \
    || fail "the namespace $NS lacks a policy that closes the database: deploy the service first (deploy/k8s/deploy.sh)"
# The pods of the namespace that run, or wait to, other than the app's and the database's: a run of a
# CronJob, the migrations or an admin command may use the database.
others() {
    _pods=$(kubectl -n "$NS" get pods \
        -o jsonpath='{range .items[*]}{.metadata.name}={.metadata.labels.app\.kubernetes\.io/component}={.status.phase}{"\n"}{end}')
    printf '%s\n' "$_pods" | awk -F = 'NF == 3 && $3 != "Succeeded" && $3 != "Failed" && $2 != "app" && $2 != "db" \
        { printf "%s%s", sep, $1; sep = " " }'
}
OTHERS=$(others)
[ -z "$OTHERS" ] || fail "a pod runs beside the service and may use the database: $OTHERS: wait until it ends"
# A volume's reclaim policy, class, phase and claim.
volume() {
    kubectl get pv "$1" --ignore-not-found \
        -o jsonpath='{.spec.persistentVolumeReclaimPolicy} {.spec.storageClassName} {.status.phase} {.spec.claimRef.namespace}/{.spec.claimRef.name}'
}
CLAIM=$(kubectl -n "$NS" get pvc data-db-0 --ignore-not-found -o jsonpath='{.status.phase} {.spec.volumeName}')
case "$CLAIM" in
    "Bound "?*) CURRENT=${CLAIM#Bound } ;;
    *) CURRENT= ;;
esac
[ -z "$CURRENT" ] || [ "$(volume "$CURRENT")" = "Retain witnyx-retain Bound $NS/data-db-0" ] \
    || fail "the volume $CURRENT of the claim data-db-0 is not kept by Retain in the class witnyx-retain"
RECORD=$(kubectl get namespace "$NS" -o jsonpath='{.metadata.annotations.witnyx-restore-volume}')
if [ -n "$RECORD" ]; then
    case "$(volume "$RECORD")" in
        "Retain witnyx-retain "*" $NS/data-db-0") ;;
        *) fail "the volume $RECORD, which a restore that stopped recorded, is not there as the database's: kubectl get pv $RECORD" ;;
    esac
    KEEP=$RECORD
elif [ -n "$CURRENT" ]; then
    KEEP=$CURRENT
else
    fail "the namespace $NS has no claim data-db-0 bound to a volume: deploy the service first (deploy/k8s/deploy.sh)"
fi
if [ -n "$VOLUME" ]; then
    case "$(volume "$VOLUME")" in
        "Retain witnyx-retain Released $NS/data-db-0" | "Retain witnyx-retain Available $NS/data-db-0") ;;
        "Retain witnyx-retain Bound $NS/data-db-0") [ "$VOLUME" = "$CURRENT" ] || fail "the volume $VOLUME is bound" ;;
        *) fail "the volume $VOLUME was not the database's in the namespace $NS, or is not kept by Retain" ;;
    esac
fi
# A restore that stopped once its deploy had started, with app-0 running on the database it made: refused, until the
# owner finishes that restore or stops the app.
if [ -n "$RECORD" ] && [ -n "$CURRENT" ] && [ "$CURRENT" != "$RECORD" ]; then
    REPLICAS=$(kubectl -n "$NS" get statefulset app -o jsonpath='{.spec.replicas}')
    PHASE=$(kubectl -n "$NS" get pod app-0 --ignore-not-found -o jsonpath='{.status.phase}')
    if [ "$PHASE" = Running ] && [ "$REPLICAS" != 0 ]; then
        fail "app-0 runs on the volume $CURRENT, the database of a restore that stopped after its deploy started: finish that restore (docs/ops/k8s-runbook.md, step 12.18), or stop the app first to restore again or go back: kubectl -n $NS scale statefulset app --replicas=0"
    fi
fi

WORK=
# What a run that stops leaves, once it has changed something; the volume whose claim it deleted; and whether its
# deploy has started, from which on app-0 may run on the database of the volume NEW.
LEFT=
RELEASED=
DEPLOYING=
NEW=
SUSPENDED="the CronJobs labelled witnyx-restore=suspended stay suspended"
RESUME='{"metadata":{"labels":{"witnyx-restore":null}},"spec":{"suspend":false}}'
# Names the volume this run released, unless it is the way back, named anyway, or bound again.
released() {
    if [ -n "$RELEASED" ] && [ "$RELEASED" != "$KEEP" ] && [ "$RELEASED" != "$NEW" ]; then
        echo "restore: the volume $RELEASED, released by this run, stays too (Retain)"
    fi
}
finish() {
    _status=$?
    [ -z "$WORK" ] || rm -rf "$WORK"
    if [ "$_status" -ne 0 ] && [ -n "$LEFT" ]; then
        echo "restore: stopped before its end: $LEFT" >&2
        released >&2
        if [ -n "$DEPLOYING" ]; then
            echo "restore: if app-0 runs, it runs on the database of the volume $NEW, the service's now: finish the restore with these two commands, which resume the CronJobs it suspended and remove its record" >&2
            echo "for cronjob in \$(kubectl -n $NS get cronjobs -l witnyx-restore=suspended -o jsonpath='{.items[*].metadata.name}'); do kubectl -n $NS patch cronjob \"\$cronjob\" --type=merge -p '$RESUME'; done" >&2
            echo "kubectl annotate namespace $NS witnyx-restore-volume-" >&2
            echo "restore: if app-0 does not run, run the restore again; either way the volume $KEEP stays the way back: deploy/k8s/restore.sh --delete-the-database-claim --volume $KEEP" >&2
        else
            echo "restore: the volume $KEEP stays the way back: run the restore again, or go back to it with deploy/k8s/restore.sh --delete-the-database-claim --volume $KEEP" >&2
        fi
    fi
    exit "$_status"
}
trap finish EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
# The overlay's database objects, rendered before any change. kustomize takes the overlay only by a relative path, so
# the temporary overlay lives two folders below the repository's root.
mkdir -p "$ROOT/target"
WORK=$(mktemp -d "$ROOT/target/k8s-restore.XXXXXX")
cat > "$WORK/kustomization.yaml" <<EOF
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: $NS
resources:
  - ../../deploy/k8s/overlays/$OVERLAY
EOF
kubectl kustomize --load-restrictor LoadRestrictionsNone "$WORK" > "$WORK/rendered.yaml"

# 1. The record.
LEFT=$SUSPENDED
if [ -n "$RECORD" ]; then
    echo "restore: a restore that stopped recorded the volume $KEEP, the database's before it: it stays as the way back (Retain)"
else
    kubectl annotate namespace "$NS" "witnyx-restore-volume=$KEEP" > /dev/null
    echo "restore: the volume $KEEP, the database's until now, stays as the way back (Retain)"
fi

# 2. The CronJobs, then the app.
CRONJOBS=$(kubectl -n "$NS" get cronjobs -o jsonpath='{range .items[*]}{.metadata.name}={.spec.suspend}{" "}{end}')
for cronjob in $CRONJOBS; do
    [ "${cronjob#*=}" != true ] || continue
    kubectl -n "$NS" patch cronjob "${cronjob%%=*}" --type=merge \
        -p '{"metadata":{"labels":{"witnyx-restore":"suspended"}},"spec":{"suspend":true}}' > /dev/null
    echo "restore: suspended the CronJob ${cronjob%%=*}"
done
OTHERS=$(others)
[ -z "$OTHERS" ] || fail "a pod started beside the service and may use the database: $OTHERS: wait until it ends"
kubectl -n "$NS" scale statefulset app --replicas=0 > /dev/null
LEFT="the StatefulSet app stays at 0 replicas, and $SUSPENDED"
kubectl -n "$NS" wait --for=delete pod/app-0 --timeout=180s > /dev/null || fail "app-0 is still there after 180 s"
echo "restore: app-0 is stopped"

# 3. The database's StatefulSet and claim; the volume stays.
kubectl -n "$NS" delete statefulset db --ignore-not-found --cascade=foreground --wait=true --timeout=180s > /dev/null
kubectl -n "$NS" wait --for=delete pod/db-0 --timeout=180s > /dev/null || fail "db-0 is still there after 180 s"
kubectl -n "$NS" delete pvc data-db-0 --ignore-not-found --wait=true --timeout=180s > /dev/null
RELEASED=$CURRENT
if [ -n "$CURRENT" ]; then
    echo "restore: deleted the StatefulSet db and the claim data-db-0; the claim's volume $CURRENT stays (Retain)"
else
    echo "restore: deleted what was left of the StatefulSet db and the claim data-db-0, which held no volume"
fi

# 4. The database on a new volume, or on VOLUME again.
if [ -n "$VOLUME" ]; then
    kubectl patch pv "$VOLUME" --type=merge -p '{"spec":{"claimRef":{"uid":null,"resourceVersion":null}}}' > /dev/null
fi
kubectl apply -l app.kubernetes.io/component=db -f "$WORK/rendered.yaml" > /dev/null
wait_ready pod/db-0 300
NEW=$(kubectl -n "$NS" get pvc data-db-0 -o jsonpath='{.spec.volumeName}')
sql() { kubectl -n "$NS" exec db-0 -c db -- psql -U witnyx_owner -d witnyx -At -F ' ' -v ON_ERROR_STOP=1 -c "$1" </dev/null; }
if [ -n "$VOLUME" ]; then
    [ "$NEW" = "$VOLUME" ] || fail "the claim data-db-0 is bound to the volume $NEW, not to $VOLUME"
    echo "restore: db-0 is ready on the volume $VOLUME"
else
    [ -n "$NEW" ] && [ "$NEW" != "$KEEP" ] || fail "the claim data-db-0 is not bound to a new volume"
    [ "$(sql "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")" = 0 ] \
        || fail "the database on the volume $NEW holds tables: it is not a new one"
    echo "restore: db-0 is ready on the new volume $NEW"
    kubectl -n "$NS" exec -i db-0 -c db -- pg_restore -U witnyx_owner -d witnyx --exit-on-error < "$DUMP" \
        || fail "pg_restore stopped at the error above"
    echo "restore: restored ${DUMP##*/}"
    NOW=$(sql "$COUNTS")
    if [ "$NOW" != "$(cat "$COUNTS_FILE")" ]; then
        DIFFER=$(printf '%s\n' "$NOW" | awk 'NR == FNR { want[$1] = $2; next }
            want[$1] != $2 { printf "%s%s", sep, $1; sep = " " }' "$COUNTS_FILE" -)
        fail "the row counts differ from ${COUNTS_FILE##*/} in: $DIFFER"
    fi
    echo "restore: the row counts of the $(printf '%s\n' "$TABLES" | wc -l | tr -d ' ') tables match ${COUNTS_FILE##*/}"
fi

# 5. The deploy of the tags that ran.
echo "restore: deploy/k8s/deploy.sh $OVERLAY $CLOUD_TAG $OPS_TAG"
LEFT="the deploy did not finish (its lines above say where), and $SUSPENDED"
DEPLOYING=1
"$K8S/deploy.sh" "$OVERLAY" "$CLOUD_TAG" "$OPS_TAG"
LEFT="the record of the restore stays on the namespace $NS, and $SUSPENDED"

# 6. The CronJobs that this restore, or one that stopped, suspended; then the record.
for cronjob in $(kubectl -n "$NS" get cronjobs -l witnyx-restore=suspended -o jsonpath='{.items[*].metadata.name}'); do
    kubectl -n "$NS" patch cronjob "$cronjob" --type=merge -p "$RESUME" > /dev/null
    echo "restore: resumed the CronJob $cronjob"
done
kubectl annotate namespace "$NS" witnyx-restore-volume- > /dev/null
LEFT=
if [ -n "$VOLUME" ]; then
    echo "restore: done: the database runs on the volume $VOLUME again, and app-0 is ready"
else
    echo "restore: done: the database runs on the volume $NEW with ${DUMP##*/} restored, and app-0 is ready"
fi
if [ "$KEEP" != "$NEW" ]; then
    echo "restore: the volume $KEEP stays: go back to it with deploy/k8s/restore.sh --delete-the-database-claim --volume $KEEP"
fi
released
