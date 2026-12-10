#!/bin/sh
# Deploys one version of the hosted service (plan K1, ruling R11). The website and the docs are on Cloudflare Pages
# (spec D10), not here.
#
#   deploy/k8s/deploy.sh OVERLAY CLOUD_TAG OPS_TAG
#
#   OVERLAY                local (a k3d cluster) or lean (witnyx/infra's one server)
#   CLOUD_TAG, OPS_TAG     the tags of witnyx-cloud and witnyx-ops, as deploy/build-image.sh and
#                          deploy/k8s/build-images.sh print them. The images are on every node already
#                          (deploy/k8s/load-images.sh).
#   WITNYX_NAMESPACE  the namespace (default witnyx), where deploy/k8s/secrets.sh has made the Secrets
#
# 1. Renders a temporary overlay in target/ that sets the namespace and the two tags: kubectl kustomize with the load
#    restrictor off, never kubectl apply -k.
# 2. Applies everything but the app pod's objects, which are labelled app.kubernetes.io/component=app.
# 3. Waits for db-0 to be ready, up to 5 minutes.
# 4. Deletes the last deploy's Job migrate, applies jobs/migrate.yaml for CLOUD_TAG and waits up to 15 minutes for it
#    to complete. If it fails or its pod cannot start, it prints the Job's log and stops: the app is not touched.
# 5. Applies the app pod's objects. The StatefulSet changes no pod by itself (OnDelete): if app-0 runs another revision,
#    the script deletes it, so the old pod has stopped before the new one starts. kubectl apply prints "configured" for
#    a StatefulSet even when nothing changed, so the script compares the pod's controller-revision-hash with the
#    StatefulSet's status.updateRevision instead (status.currentRevision never moves under OnDelete).
# 6. Waits for app-0 to be ready, up to 3 minutes.
#
# A rollback is the same command with the previous tags, as long as the migrations allow it. It removes its temporary
# overlay, also on failure, and stops at the first failure.
set -eu
. "$(dirname "$0")/lib.sh"
require_kubeconfig

[ "$#" -eq 3 ] || fail "usage: deploy/k8s/deploy.sh OVERLAY CLOUD_TAG OPS_TAG"
OVERLAY=$1
CLOUD_TAG=$2
OPS_TAG=$3
case "$OVERLAY" in
    local | lean) ;;
    hetzner) fail "the overlay hetzner is not deployed on its own: use lean" ;;
    *) fail "OVERLAY is local or lean, not $OVERLAY" ;;
esac
for tag in "$CLOUD_TAG" "$OPS_TAG"; do
    case "$tag" in
        "" | [!A-Za-z0-9_]* | *[!A-Za-z0-9_.-]*) fail "not an image tag: $tag" ;;
    esac
    [ "${#tag}" -le 128 ] || fail "not an image tag: $tag"
done
NS=$(namespace)
# The lean Ingress names its middleware witnyx-redirect-https@kubernetescrd, in the namespace witnyx.
[ "$OVERLAY" != lean ] || [ "$NS" = witnyx ] || fail "the overlay lean needs the namespace witnyx, not $NS"
for secret in db-owner db-app; do
    kubectl -n "$NS" get secret "$secret" -o name > /dev/null 2>&1 \
        || fail "no Secret $secret in the namespace $NS: run deploy/k8s/secrets.sh first"
done

# 1. The temporary overlay. kustomize refuses an overlay named by an absolute path, so it lives two folders below the
# repository's root and names the overlay relatively.
mkdir -p "$ROOT/target"
WORK=$(mktemp -d "$ROOT/target/k8s-deploy.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
trap 'rm -rf "$WORK"; exit 129' HUP
trap 'rm -rf "$WORK"; exit 130' INT
trap 'rm -rf "$WORK"; exit 143' TERM
cat > "$WORK/kustomization.yaml" <<EOF
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: $NS
resources:
  - ../../deploy/k8s/overlays/$OVERLAY
images:
  - name: witnyx-cloud
    newTag: "$CLOUD_TAG"
  - name: witnyx-ops
    newTag: "$OPS_TAG"
EOF
kubectl kustomize --load-restrictor LoadRestrictionsNone "$WORK" > "$WORK/rendered.yaml"
! grep -q 'image: witnyx-[a-z]*:unset$' "$WORK/rendered.yaml" || fail "the render still names an image without a tag"
echo "deploy: $OVERLAY into the namespace $NS: witnyx-cloud:$CLOUD_TAG witnyx-ops:$OPS_TAG"

# 2. Everything but the app pod's objects: the StatefulSet app, the Service app and the ConfigMap proxy-caddyfile.
kubectl apply -l 'app.kubernetes.io/component!=app' -f "$WORK/rendered.yaml"

# 3. The database.
wait_ready pod/db-0 300
echo "deploy: db-0 is ready"

# 4. The migrations, while the old app keeps running.
echo "deploy: the migrations of witnyx-cloud:$CLOUD_TAG"
kubectl -n "$NS" delete job migrate --ignore-not-found --cascade=foreground --wait=true --timeout=120s
sed "s|@CLOUD_IMAGE@|witnyx-cloud:$CLOUD_TAG|" "$K8S/jobs/migrate.yaml" | kubectl -n "$NS" apply -f -
migrations_failed() {
    echo "deploy: the log of the Job migrate:" >&2
    kubectl -n "$NS" logs job/migrate --tail=200 >&2 || true
    fail "$1; the app was not changed"
}
deadline=$(($(date +%s) + 900))
while :; do
    [ -z "$(kubectl -n "$NS" get job migrate -o jsonpath='{.status.succeeded}')" ] || break
    [ -z "$(kubectl -n "$NS" get job migrate -o jsonpath='{.status.failed}')" ] || migrations_failed "the migrations failed"
    reason=$(kubectl -n "$NS" get pods -l batch.kubernetes.io/job-name=migrate \
        -o jsonpath='{.items[*].status.containerStatuses[*].state.waiting.reason}')
    case " $reason " in
        *" ErrImageNeverPull "* | *" ErrImagePull "* | *" ImagePullBackOff "* | *" InvalidImageName "* \
            | *" CreateContainerConfigError "* | *" CreateContainerError "*)
            # The pod would wait for ever, holding its memory.
            kubectl -n "$NS" delete job migrate --cascade=foreground --wait=true --timeout=120s > /dev/null
            fail "the migrations' pod cannot start ($reason): is witnyx-cloud:$CLOUD_TAG on every node? The app was not changed" ;;
    esac
    [ "$(date +%s)" -lt "$deadline" ] || migrations_failed "the migrations did not complete in 15 minutes"
    sleep 2
done
echo "deploy: the migrations are done"

# 5. The app pod's objects, then the pod itself if it runs another revision.
kubectl apply -l 'app.kubernetes.io/component=app' -f "$WORK/rendered.yaml"
tries=0
until [ "$(kubectl -n "$NS" get statefulset app -o jsonpath='{.metadata.generation}')" \
    = "$(kubectl -n "$NS" get statefulset app -o jsonpath='{.status.observedGeneration}')" ]; do
    tries=$((tries + 1))
    [ "$tries" -lt 30 ] || fail "the StatefulSet app has not taken its template after 60 s"
    sleep 2
done
WANTED=$(kubectl -n "$NS" get statefulset app -o jsonpath='{.status.updateRevision}')
RUNNING=$(kubectl -n "$NS" get pod app-0 --ignore-not-found -o jsonpath='{.metadata.labels.controller-revision-hash}')
if [ -z "$RUNNING" ]; then
    echo "deploy: app-0 starts at revision $WANTED"
elif [ "$RUNNING" = "$WANTED" ]; then
    echo "deploy: app-0 is at revision $WANTED already: nothing to replace"
else
    echo "deploy: app-0 runs revision $RUNNING, the StatefulSet's is $WANTED: deleting app-0 before the new one starts"
    kubectl -n "$NS" delete pod app-0 --wait=true --timeout=180s
fi

# 6. The app.
echo "deploy: waiting up to 3 minutes for app-0; if it is not ready, deploy the previous tags again"
wait_ready pod/app-0 180
NOW=$(kubectl -n "$NS" get pod app-0 -o jsonpath='{.metadata.labels.controller-revision-hash}')
[ "$NOW" = "$WANTED" ] || fail "app-0 runs revision $NOW, not $WANTED"
echo "deploy: app-0 is ready: $(kubectl -n "$NS" get pod app-0 \
    -o jsonpath='{.spec.containers[?(@.name=="app")].image}'), revision $WANTED"
echo "deploy: done"
