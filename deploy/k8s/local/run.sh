#!/bin/sh
# The local run of plan K1 (ruling R17): the hosted service on a local k3s (k3d) on the
# owner's Mac, from nothing, and the checks of spec section 10 in order. It creates nothing outside the Mac.
#
#   deploy/k8s/local/run.sh WITNYX-CHECKOUT
#   deploy/k8s/local/run.sh down
#
#   WITNYX-CHECKOUT   witnyx/witnyx, everything committed: the CLI at its HEAD
#   down                   deletes the cluster, the SSH container and every folder of a run
#
# This checkout must be committed too: deploy/build-image.sh builds only a committed tree.
#
# 1. Makes the k3d cluster witnyx-local: one node, k3s v1.36.6+k3s1, the API on 127.0.0.1:28443 and Traefik on
#    127.0.0.1:28081. k3d runs only through k3d_ below, with KUBECONFIG set to the run's own file and HOME to the run's
#    own folder: "k3d cluster delete" rewrites the file KUBECONFIG names, and the default kubeconfig without it. The
#    cluster's kubeconfig goes into the run's temporary folder, never into the default one. CoreDNS logs every name
#    asked of it from here on, for check 11.
# 2. Starts the SSH container witnyx-local-store (deploy/k8s/local/sshd.Dockerfile) on the cluster's Docker
#    network, with a host key and a backup key made in the run's folder.
# 3. Builds the two images for linux/arm64, the app with deploy/build-image.sh and the ops image with
#    deploy/k8s/build-images.sh, and the CLI from a clone of WITNYX-CHECKOUT at its HEAD, offline.
# 4. Loads them, and the two pinned public images, onto the node (deploy/k8s/load-images.sh --k3d).
# 5. Makes throwaway Secrets (deploy/k8s/secrets.sh): passwords and the client secret from openssl rand, in a file of
#    the run's folder, never printed; the settings are deploy/k8s/local/application.yml.
# Then the checks of spec section 10, each ending with one line "local: ok: CHECK":
#  1. the first start (deploy/k8s/deploy.sh local): the roles, the migrations, app-0 ready;
#  2. the web app and the start of a sign-in through port-forward: the provider in application.yml does not exist,
#     so a sign-in cannot finish, and the app never asks the provider before a sign-in comes back from it;
#  3. an upload with the CLI through port-forward, on 127.0.0.1, with a tenant, a service and a key made with
#     deploy/k8s/admin.sh, and the upload recorded in the database;
#  4. the proxy's 404 for /actuator and 413 for a 2 MiB request through Traefik (deploy/k8s/local/ingress.yaml);
#  5. the network policies: a pod without labels reaches neither db:5432 nor app-0:8081, and a pod labelled as an
#     admin pod reaches the database and not the proxy;
#  6. the metadata service (plan K3, ruling R7): the SSH container also takes Hetzner's metadata address,
#     169.254.169.254, and the node sends that address to it, as a Hetzner server sends it to its gateway; a pod with
#     the app pod's labels does not reach it, while a pod of the namespace default, where no policy is, does, and the
#     app-labelled pod still reaches the SSH container's own address and the Kubernetes API;
#  7. an upgrade and a rollback: the same app image under a second tag, then the first tag again;
#  8. an admin command: evidence-check, and a dossier-export copied to the Mac;
#  9. a backup to the SSH container (the CronJob backup, run once now);
# 10. the restore drill (deploy/k8s/restore-drill.sh) on the dump and the artefacts copied back from it;
# 11. memory: the containers' working sets, and whether the requests fit one CX23 (ruling R18);
# 12. no outside host: the app's feed jobs are off, and no pod outside kube-system asked CoreDNS for a name outside
#     the cluster.
#
# The first failure prints "local: FAILED: CHECK: ...", the last lines of the run's log, and removes the cluster, the
# SSH container and the run's folder; so do HUP, INT and TERM, at once also during a long step. After the last check
# the cluster stays up for a look, and "run.sh down" removes it. The output of the scripts and builds goes to the log,
# run.log in the run's folder, which holds no secret value: the upload key goes only into a file of its own, which is
# removed after the upload.
set -eu
. "$(dirname "$0")/../lib.sh"
# lib.sh names the folders of a script in deploy/k8s; this one lives a folder deeper.
SCRIPT=local
HERE=$(cd "$(dirname "$0")" && pwd)
K8S=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$K8S/../.." && pwd)
# The service's own namespace and the drill's default, whatever the shell has set.
unset WITNYX_NAMESPACE WITNYX_DRILL_NAMESPACE
NS=$(namespace)

CLUSTER=witnyx-local
K3S_IMAGE=rancher/k3s:v1.36.6-k3s1
API_PORT=28443
HTTP_PORT=28081
# The port-forward to app-0. application.yml's base-url names it.
FORWARD_PORT=28080
APP=http://127.0.0.1:$FORWARD_PORT
STORE=witnyx-local-store
# Ruling R18: a CX23 has 4 GB, about 3.5 GiB of it allocatable once k3s runs.
CX23_MIB=3584
MARK=.witnyx-local
# The parent of the run's folders: macOS's TMPDIR ends with a slash.
TEMP=${TMPDIR:-/tmp}
TEMP=${TEMP%/}

# The script's own standard error, for the lines of a failure: sh runs a trap inside the redirections of the step it
# interrupts, so a TERM during a step whose output goes to the log would write them into the log, which goes too.
exec 9>&2

CHECK="the arguments"
FAILED=
SIGNAL=
MADE=
WORK=
LOG=
CHILD=
FORWARD=
SECOND_TAG=

fail() {
    echo "local: FAILED: $CHECK: $1" >&9
    FAILED=1
    exit 1
}

ok() {
    echo "local: ok: $CHECK${1:+: $1}"
}

# k3d with the run's own kubeconfig and home folder, and Docker's endpoint named, so that it can neither read nor
# write the default kubeconfig or the owner's k3d settings.
k3d_() {
    HOME="$WORK/home" DOCKER_HOST="$DOCKER_ENDPOINT" KUBECONFIG="$WORK/kubeconfig" k3d "$@"
}

# Sends TERM to a process and to all its descendants, the deepest first.
stop_tree() {
    for _child in $(pgrep -P "$1" 2> /dev/null); do
        stop_tree "$_child"
    done
    kill -TERM "$1" 2> /dev/null || :
}

# Runs a command in the background and waits for it. sh takes a trap only once a command in the foreground has
# ended, so every long step runs this way, and a signal stops it at once (stop).
in_background() {
    "$@" &
    CHILD=$!
    if wait "$CHILD"; then
        CHILD=
    else
        _status=$?
        CHILD=
        return "$_status"
    fi
}

stop_forward() {
    if [ -n "$FORWARD" ]; then
        kill "$FORWARD" 2> /dev/null || :
        wait "$FORWARD" 2> /dev/null || :
        FORWARD=
    fi
}

# Removes what a run made: the SSH container with its anonymous volume and its image, the cluster and its network,
# the second tag of check 6, and the folder $1. The pinned PostgreSQL image declares a volume, so Docker gave the SSH
# container an anonymous volume, which only "docker rm -v" removes with it. The SSH container goes first: while it is
# on the cluster's network, k3d cannot remove that network, and it would stay behind. k3d needs the folder for its
# kubeconfig and home, so the folder goes last.
teardown() {
    docker rm -f -v "$STORE" > /dev/null 2>&1 || :
    if [ -n "$(docker ps -a -q --filter "label=k3d.cluster=$CLUSTER")" ]; then
        k3d_ cluster delete "$CLUSTER" > /dev/null 2>&1 \
            || echo "local: FAILED: the cluster $CLUSTER is still there: run deploy/k8s/local/run.sh down" >&9
    fi
    docker network rm "k3d-$CLUSTER" > /dev/null 2>&1 || :
    docker image rm "$STORE" > /dev/null 2>&1 || :
    [ -z "$SECOND_TAG" ] || docker image rm "witnyx-cloud:$SECOND_TAG" > /dev/null 2>&1 || :
    rm -rf "$1"
}

stop() {
    SIGNAL=$1
    trap '' HUP INT TERM
    if [ -n "$CHILD" ]; then
        stop_tree "$CHILD"
        wait "$CHILD" 2> /dev/null || :
    fi
    exit "$2"
}

finish() {
    _status=$?
    trap '' HUP INT TERM
    stop_forward
    if [ "$_status" -ne 0 ]; then
        [ -n "$FAILED" ] || echo "local: FAILED: $CHECK${SIGNAL:+: stopped by $SIGNAL}" >&9
        if [ -n "$LOG" ] && [ -s "$LOG" ]; then
            echo "local: the last lines of the run's log:" >&9
            tail -n 25 "$LOG" >&9
        fi
        if [ -n "$MADE" ]; then
            teardown "$WORK"
            echo "local: removed the cluster $CLUSTER, the SSH container $STORE and the run's folder" >&9
        elif [ -n "$WORK" ]; then
            rm -rf "$WORK"
        fi
    fi
    exit "$_status"
}

trap finish EXIT
trap 'stop HUP 129' HUP
trap 'stop INT 130' INT
trap 'stop TERM 143' TERM

for tool in k3d kubectl docker git java mvn pnpm openssl ssh-keygen curl shasum nc pgrep; do
    command -v "$tool" > /dev/null || fail "$tool is missing"
done
DOCKER_ENDPOINT=${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}')}
[ -n "$DOCKER_ENDPOINT" ] || fail "Docker names no endpoint"

if [ "$#" -eq 1 ] && [ "$1" = down ]; then
    CHECK=down
    # A folder of its own for k3d's kubeconfig and home, and every folder a run left.
    WORK=$(mktemp -d "$TEMP/witnyx-local.XXXXXX")
    mkdir "$WORK/home"
    : > "$WORK/kubeconfig"
    for folder in "$TEMP"/witnyx-local.*; do
        [ ! -f "$folder/$MARK" ] || rm -rf "$folder"
    done
    teardown "$WORK"
    WORK=
    echo "local: down: no cluster $CLUSTER, no container $STORE and no folder of a run are left"
    exit 0
fi
[ "$#" -eq 1 ] || fail "usage: deploy/k8s/local/run.sh WITNYX-CHECKOUT | down"
WITNYX=$(cd "$1" && pwd) || fail "no witnyx checkout at $1"
[ -d "$WITNYX/witnyx-cli" ] \
    || fail "$WITNYX is not a checkout of witnyx/witnyx"
[ -z "$(docker ps -a -q --filter "label=k3d.cluster=$CLUSTER")" ] \
    || fail "the cluster $CLUSTER exists: run deploy/k8s/local/run.sh down first"
[ -z "$(docker ps -a -q --filter "name=^$STORE\$")" ] \
    || fail "the container $STORE exists: run deploy/k8s/local/run.sh down first"
for port in "$API_PORT" "$HTTP_PORT" "$FORWARD_PORT"; do
    ! nc -z 127.0.0.1 "$port" > /dev/null 2>&1 || fail "port $port on 127.0.0.1 is in use"
done
STARTED=$(date +%s)

# The run's folder: mktemp makes it readable by the owner alone.
WORK=$(mktemp -d "$TEMP/witnyx-local.XXXXXX")
: > "$WORK/$MARK"
mkdir "$WORK/home"
: > "$WORK/kubeconfig"
chmod 600 "$WORK/kubeconfig"
export KUBECONFIG="$WORK/kubeconfig"
LOG=$WORK/run.log
: > "$LOG"
echo "local: the run's folder is $WORK; its log is run.log there"

CHECK="the cluster"
MADE=1
in_background k3d_ cluster create "$CLUSTER" --image "$K3S_IMAGE" --kubeconfig-update-default=false \
    --kubeconfig-switch-context=false --api-port "127.0.0.1:$API_PORT" -p "127.0.0.1:$HTTP_PORT:80@loadbalancer" \
    --wait --timeout 300s >> "$LOG" 2>&1
k3d_ kubeconfig get "$CLUSTER" > "$WORK/kubeconfig"
require_kubeconfig
VERSION=$(kubectl get nodes -o jsonpath='{.items[*].status.nodeInfo.kubeletVersion}')
[ "$VERSION" = v1.36.6+k3s1 ] || fail "the node runs $VERSION, not v1.36.6+k3s1"
# CoreDNS logs every query from now on (k3s imports coredns-custom's *.override into its server block). The restart
# loads it at once; check 11 reads the log of this one pod.
kubectl -n kube-system apply -f - >> "$LOG" <<'EOF'
apiVersion: v1
kind: ConfigMap
metadata:
  name: coredns-custom
  namespace: kube-system
data:
  log.override: |
    log
EOF
kubectl -n kube-system rollout restart deployment/coredns >> "$LOG"
in_background kubectl -n kube-system rollout status deployment/coredns --timeout=120s >> "$LOG" 2>&1
tries=0
while :; do
    COREDNS=$(kubectl -n kube-system get pods -l k8s-app=kube-dns -o jsonpath='{.items[*].metadata.name}')
    case "$COREDNS" in
        "" | *" "*) ;;
        *) break ;;
    esac
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || fail "not one CoreDNS pod after 60 s: $COREDNS"
    sleep 1
done
ok "one node, k3s $VERSION, Traefik on 127.0.0.1:$HTTP_PORT; its kubeconfig is in the run's folder"

CHECK="the SSH container"
mkdir "$WORK/store" "$WORK/store/keys" "$WORK/store/context"
ssh-keygen -q -t ed25519 -N '' -C "$STORE" -f "$WORK/store/keys/ssh_host_ed25519_key"
mv "$WORK/store/keys/ssh_host_ed25519_key.pub" "$WORK/store/host.pub"
ssh-keygen -q -t ed25519 -N '' -C witnyx-local-backup -f "$WORK/store/id_ed25519"
cp "$WORK/store/id_ed25519.pub" "$WORK/store/keys/authorized_keys"
# The Dockerfile copies nothing, so its context is an empty folder. (A job in the background reads /dev/null, not
# a file given to the function, so "docker buildx build -" would get no Dockerfile.)
in_background docker buildx build -q -t "$STORE" -f "$HERE/sshd.Dockerfile" --load "$WORK/store/context" >> "$LOG" 2>&1
docker create --name "$STORE" --network "k3d-$CLUSTER" "$STORE" >> "$LOG"
docker cp "$WORK/store/keys/." "$STORE:/etc/ssh/local/" >> "$LOG"
docker start "$STORE" >> "$LOG"
STORE_IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"k3d-$CLUSTER\").IPAddress}}" "$STORE")
[ -n "$STORE_IP" ] || fail "the container has no address on the network k3d-$CLUSTER"
printf '[%s]:2222 %s\n' "$STORE_IP" "$(cut -d ' ' -f 1,2 "$WORK/store/host.pub")" > "$WORK/store/known_hosts"
ok "$STORE at $STORE_IP:2222 on the cluster's network, its host key and the backup's key made for this run"

CHECK="the images"
echo "local: building the two images for linux/arm64 and the CLI: a few minutes"
CLOUD_TAG=$(git -C "$ROOT" rev-parse HEAD | cut -c 1-12)
in_background env IMAGE_PLATFORM=linux/arm64 IMAGE_TAG="witnyx-cloud:$CLOUD_TAG" \
    "$ROOT/deploy/build-image.sh" >> "$LOG" 2>&1
in_background env IMAGE_PLATFORM=linux/arm64 "$K8S/build-images.sh" \
    > "$WORK/images" 2>> "$LOG"
OPS_TAG=$(sed -n 's/^witnyx-ops://p' "$WORK/images")
[ -n "$OPS_TAG" ] || fail "build-images.sh printed no tag"
PRIVATE="witnyx-cloud:$CLOUD_TAG witnyx-ops:$OPS_TAG"
for image in $PRIVATE; do
    platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")
    [ "$platform" = linux/arm64 ] || fail "$image is $platform"
done
WITNYX_COMMIT=$(git -C "$WITNYX" rev-parse HEAD)
git clone --quiet --no-checkout "$WITNYX" "$WORK/cli"
git -C "$WORK/cli" checkout --quiet --detach "$WITNYX_COMMIT"
in_background mvn -o -q -B -ntp -f "$WORK/cli/pom.xml" package -DskipTests >> "$LOG" 2>&1
set -- "$WORK"/cli/witnyx-cli/target/witnyx-cli-*.jar
[ "$#" -eq 1 ] && [ -f "$1" ] || fail "the CLI's build left no one jar"
CLI=$1
ok "$PRIVATE; the CLI ${CLI##*/} at witnyx $(echo "$WITNYX_COMMIT" | cut -c 1-12)"

CHECK="the images on the node"
# The two public images exactly as the manifests pin them.
PUBLIC=$(grep -h -o -E '(postgres|caddy):[^ "]+@sha256:[0-9a-f]{64}' "$K8S"/base/*.yaml | sort -u)
[ "$(echo "$PUBLIC" | wc -l | tr -d ' ')" -eq 2 ] || fail "the base does not pin exactly two public images"
in_background "$K8S/load-images.sh" --k3d "$CLUSTER" $PRIVATE $PUBLIC >> "$LOG" 2>&1
ok "two private and two public images, each checked by its ID"

CHECK="the throwaway secrets"
mkdir "$WORK/config"
cp "$HERE/application.yml" "$WORK/config/application.yml"
{
    printf 'DB_OWNER_PASSWORD=%s\n' "$(openssl rand -hex 32)"
    printf 'DB_APP_PASSWORD=%s\n' "$(openssl rand -hex 32)"
    printf 'WITNYX_OIDC_CLIENT_SECRET=%s\n' "$(openssl rand -hex 32)"
    printf 'BACKUP_DESTINATION=backup@%s\n' "$STORE_IP"
    printf 'BACKUP_PORT=2222\n'
} > "$WORK/secrets.env"
in_background "$K8S/secrets.sh" "$WORK/secrets.env" "$WORK/config" "$WORK/store/id_ed25519" \
    "$WORK/store/known_hosts" >> "$LOG" 2>&1
ok "db-owner, db-app, app-secrets and backup-target from openssl rand, and app-config from local/application.yml"

# A query as the database's owner on its local socket, as the restore drill runs them.
sql() {
    kubectl -n "$NS" exec db-0 -c db -- psql -U witnyx_owner -d witnyx -At -F ' ' -v ON_ERROR_STOP=1 \
        -c "$1" < /dev/null
}

start_forward() {
    kubectl -n "$NS" port-forward --address 127.0.0.1 pod/app-0 "$FORWARD_PORT:8080" >> "$LOG" 2>&1 &
    FORWARD=$!
    _tries=0
    until [ "$(curl -s -o /dev/null -w '%{http_code}' "$APP/actuator/health/readiness")" = 200 ]; do
        _tries=$((_tries + 1))
        [ "$_tries" -lt 30 ] || fail "the port-forward to app-0 does not answer"
        sleep 1
    done
}

# An administration command: its own output into the file $1, the script's lines into the log.
admin() {
    _out=$1
    shift
    in_background "$K8S/admin.sh" "$@" > "$_out" 2>> "$LOG"
}

# The revision and the app image of app-0.
revision() {
    kubectl -n "$NS" get pod app-0 -o jsonpath='{.metadata.labels.controller-revision-hash}'
}
app_image() {
    kubectl -n "$NS" get pod app-0 -o jsonpath='{.spec.containers[?(@.name=="app")].image}'
}

# A deploy of the two tags, its lines kept in $WORK/deploy.out and the log.
deploy() {
    in_background "$K8S/deploy.sh" local "$1" "$OPS_TAG" > "$WORK/deploy.out" 2>&1 \
        || { cat "$WORK/deploy.out" >> "$LOG"; fail "deploy.sh local $1 failed"; }
    cat "$WORK/deploy.out" >> "$LOG"
}

CHECK="first start"
deploy "$CLOUD_TAG"
ROLES=$(sql "SELECT string_agg(rolname, ' ' ORDER BY rolname) FROM pg_roles WHERE rolname LIKE 'witnyx%'")
[ "$ROLES" = "witnyx_app witnyx_definer witnyx_owner" ] || fail "the roles are $ROLES"
set -- "$ROOT"/src/main/resources/db/migration/V*__*.sql
MIGRATIONS=$(sql "SELECT count(*) FILTER (WHERE success AND version IS NOT NULL) || ' ' || count(*) FILTER (WHERE NOT success) FROM flyway_schema_history")
[ "$MIGRATIONS" = "$# 0" ] || fail "flyway_schema_history holds $MIGRATIONS (applied, failed), not $# 0"
[ "$(kubectl -n "$NS" get job migrate -o jsonpath='{.status.succeeded}')" = 1 ] || fail "the Job migrate did not succeed"
[ "$(kubectl -n "$NS" get pod app-0 -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')" = True ] \
    || fail "app-0 is not ready"
REVISION=$(revision)
ok "the roles witnyx_app, witnyx_definer and witnyx_owner, $# migrations, app-0 ready ($(app_image))"

CHECK="the web app and its sign-in through port-forward"
start_forward
CODE=$(curl -sS -o "$WORK/index.html" -w '%{http_code} %{content_type}' "$APP/")
[ "$CODE" = "200 text/html;charset=UTF-8" ] || fail "/ answers $CODE"
grep -q '<title>Witnyx</title>' "$WORK/index.html" || fail "/ is not the web app's page"
CODE=$(curl -sS -o /dev/null -D "$WORK/sign-in.headers" -w '%{http_code}' "$APP/oauth2/authorization/oidc")
[ "$CODE" = 302 ] || fail "/oauth2/authorization/oidc answers $CODE"
LOCATION=$(tr -d '\r' < "$WORK/sign-in.headers" | sed -n 's/^[Ll]ocation: //p')
case "$LOCATION" in
    "https://login.example.invalid/oauth2/authorize?"*) ;;
    *) fail "the sign-in goes to another address than the provider's authorization address" ;;
esac
case "&${LOCATION#*\?}&" in
    *"&client_id=witnyx-local&"*"&redirect_uri=http://localhost:$FORWARD_PORT/login/oauth2/code/oidc&"*) ;;
    *) fail "the sign-in names another client or another redirect address" ;;
esac
stop_forward
ok "/ answers 200 with the web app's page, and /oauth2/authorization/oidc answers 302 to the provider's authorization address for the client witnyx-local, back to http://localhost:$FORWARD_PORT/login/oauth2/code/oidc"

CHECK="an upload with the CLI through port-forward"
admin "$WORK/tenant.out" tenant-create "Witnyx local run"
TENANT=$(awk '$1 == "tenant" {print $2}' "$WORK/tenant.out")
admin "$WORK/service.out" service-create "$TENANT" local-run
SERVICE=$(awk '$1 == "service" {print $2}' "$WORK/service.out")
[ -n "$TENANT" ] && [ -n "$SERVICE" ] || fail "tenant-create or service-create printed no ID"
# The key goes from the command's output into the CLI's environment, never to the terminal or the log.
admin "$WORK/key.out" key-create "$TENANT" "$SERVICE"
cp "$ROOT/src/test/resources/sbom/cyclonedx-small.json" "$WORK/sbom.json"
start_forward
status=0
(
    WITNYX_API_KEY=$(awk '$1 == "key" {print $2}' "$WORK/key.out")
    export WITNYX_API_KEY
    cd "$WORK"
    exec java -jar "$CLI" upload --sbom sbom.json --env local-run --require-upload --no-agent \
        --cache-dir "$WORK/cli-cache" --api-url "$APP"
) > "$WORK/upload.out" 2>> "$LOG" || status=$?
rm -f "$WORK/key.out"
stop_forward
[ "$status" -eq 0 ] || fail "the CLI exited with $status"
cat "$WORK/upload.out" >> "$LOG"
grep -q "^Uploaded sbom.json (3 components) to 127.0.0.1:$FORWARD_PORT: deploy [0-9a-f-]*, evidence entry 1\.$" \
    "$WORK/upload.out" || fail "the CLI did not report the upload as recorded"
RECORDED=$(sql "SELECT d.environment, d.event, d.sbom_format, d.component_count, e.seq, e.type FROM deploys d JOIN evidence_entries e ON e.chain_id = d.evidence_chain_id AND e.seq = d.evidence_seq WHERE d.tenant_id = '$TENANT' AND d.service_id = '$SERVICE'")
[ "$RECORDED" = "local-run deploy cyclonedx 3 1 deploy" ] || fail "the database holds: $RECORDED"
ok "the CLI's upload on 127.0.0.1:$FORWARD_PORT is recorded: a deploy of local-run, cyclonedx, 3 components, the tenant's evidence entry 1"

CHECK="the proxy's 404 and 413 through Traefik"
kubectl -n "$NS" apply -f "$HERE/ingress.yaml" >> "$LOG"
# A request to app.localhost through Traefik on the Mac's port.
through_traefik() {
    _host=$1
    shift
    curl -s -o /dev/null -D "$WORK/traefik.headers" -w '%{http_code}' \
        --resolve "$_host:$HTTP_PORT:127.0.0.1" "$@" || :
}
# The proxy's header: Traefik's own answers lack it.
proxy_header() {
    tr -d '\r' < "$WORK/traefik.headers" | grep -q -x 'Strict-Transport-Security: max-age=31536000'
}
tries=0
until [ "$(through_traefik app.localhost "http://app.localhost:$HTTP_PORT/")" = 200 ]; do
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || fail "Traefik does not route app.localhost to the app after 60 s"
    sleep 1
done
for path in /actuator /actuator/health/readiness; do
    CODE=$(through_traefik app.localhost "http://app.localhost:$HTTP_PORT$path")
    [ "$CODE" = 404 ] && proxy_header || fail "$path answers $CODE, or not from the proxy"
done
CODE=$(through_traefik other.localhost "http://other.localhost:$HTTP_PORT/actuator")
[ "$CODE" = 404 ] && ! proxy_header || fail "a host Traefik does not route answers $CODE, or from the proxy"
head -c 2097152 /dev/zero > "$WORK/2mib"
CODE=$(through_traefik app.localhost -X POST -H 'Content-Type: application/octet-stream' \
    --data-binary "@$WORK/2mib" "http://app.localhost:$HTTP_PORT/")
[ "$CODE" = 413 ] && tr -d '\r' < "$WORK/traefik.headers" | grep -q -x 'Server: Caddy' \
    || fail "a 2 MiB request answers $CODE, or not from the proxy"
head -c 1024 /dev/zero > "$WORK/1kib"
CODE=$(through_traefik app.localhost -X POST -H 'Content-Type: application/octet-stream' \
    --data-binary "@$WORK/1kib" "http://app.localhost:$HTTP_PORT/")
[ "$CODE" != 413 ] && proxy_header || fail "a 1 KiB request answers $CODE, or not through the proxy"
rm -f "$WORK/2mib" "$WORK/1kib"
ok "404 for /actuator and /actuator/health/readiness from the proxy, Traefik's own 404 for another host, 413 from the proxy for 2 MiB and $CODE from the app for 1 KiB"

CHECK="the network policies"
# A pod in the namespace $1, named $2, that tries each address of $4 five times and prints curl's exit code each
# time: 7 for a refused connection, 28 for one that timed out, 52 for postgres closing an open one, 1 for sshd's
# answer, which is not HTTP. $3 is its labels, "KEY: VALUE" pairs separated by commas, or nothing. k3s's policy
# controller takes a new pod in some milliseconds after it starts (about 30 ms on k3d, plan K3's Task 4), and until
# then the pod's own connections pass every policy, so it waits two seconds before its first try.
probe() {
    {
        printf 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: %s\n' "$2"
        [ -z "$3" ] || printf '  labels: {%s}\n' "$3"
        cat <<EOF
spec:
  restartPolicy: Never
  activeDeadlineSeconds: 120
  automountServiceAccountToken: false
  enableServiceLinks: false
  securityContext:
    runAsUser: 70
    runAsGroup: 70
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: probe
      image: witnyx-ops:$OPS_TAG
      imagePullPolicy: Never
      command:
        - /bin/sh
        - -c
        - >-
          sleep 2;
          for target in $4; do
          for try in 1 2 3 4 5; do
          curl -s -o /dev/null --connect-timeout 3 "http://\$target/"; echo "\$target \$?"; sleep 1;
          done;
          done
      resources:
        requests:
          memory: 32Mi
        limits:
          memory: 32Mi
      securityContext:
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: [ALL]
      volumeMounts:
        - name: home
          mountPath: /var/lib/postgresql
          readOnly: true
  volumes:
    - name: home
      emptyDir: {}
EOF
    } | kubectl -n "$1" apply -f - >> "$LOG"
    in_background kubectl -n "$1" wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$2" --timeout=120s >> "$LOG"
    kubectl -n "$1" logs "$2" > "$WORK/$2.out"
    cat "$WORK/$2.out" >> "$LOG"
    kubectl -n "$1" delete pod "$2" --wait=true >> "$LOG"
}
# The codes of one address in a probe's output.
codes() {
    awk -v target="$2" '$1 == target {printf "%s%s", sep, $2; sep = " "}' "$WORK/$1.out"
}
probe "$NS" local-probe "" "db:5432 app-0.app:8081"
for target in db:5432 app-0.app:8081; do
    for code in $(codes local-probe "$target"); do
        case "$code" in
            7 | 28) ;;
            *) fail "a pod without labels reached $target (curl $code)" ;;
        esac
    done
done
probe "$NS" local-probe-admin "app.kubernetes.io/component: admin" "db:5432 app-0.app:8081"
# Under the policies a new pod's first connection to the database may be refused once (amendment W39).
case " $(codes local-probe-admin db:5432) " in
    *" 52 "*) ;;
    *) fail "a pod labelled admin cannot reach db:5432 ($(codes local-probe-admin db:5432))" ;;
esac
for code in $(codes local-probe-admin app-0.app:8081); do
    case "$code" in
        7 | 28) ;;
        *) fail "a pod labelled admin reached app-0.app:8081 (curl $code)" ;;
    esac
done
ok "a pod without labels reaches neither db:5432 (curl $(codes local-probe db:5432)) nor app-0:8081 (curl $(codes local-probe app-0.app:8081)); a pod labelled admin reaches db:5432 (curl $(codes local-probe-admin db:5432)) and not app-0:8081 (curl $(codes local-probe-admin app-0.app:8081))"

CHECK="the metadata service"
# Hetzner's metadata service answers at 169.254.169.254 to every process of a server, through the server's gateway,
# and serves its user data, where the cluster's module writes the k3s tokens (plan K3, ruling R7). Nothing answers
# there on k3d, so the SSH container takes that address too, and the node sends it there: a pod's connection then
# leaves through the node, masqueraded, as on Hetzner. A pod of the namespace default, where no policy is, shows that
# sshd answers there. The other probe carries app-0's labels as deploy/k8s/base/app.yaml writes them.
docker exec --privileged "$STORE" ip address add 169.254.169.254/32 dev eth0 >> "$LOG"
docker exec "k3d-$CLUSTER-server-0" ip route add 169.254.169.254/32 via "$STORE_IP" >> "$LOG"
API=$(kubectl -n default get service kubernetes -o jsonpath='{.spec.clusterIP}')
[ -n "$API" ] || fail "the Service kubernetes has no address"
probe default local-probe-open "" 169.254.169.254:2222
probe "$NS" local-probe-app "app.kubernetes.io/part-of: witnyx, app.kubernetes.io/component: app" \
    "169.254.169.254:2222 $STORE_IP:2222 $API:443"
# Whether each of the five tries of the probe $1 to the address $2 was refused (curl 7 or 28), or reached it, as $3
# says.
each_try() {
    _codes=$(codes "$1" "$2")
    [ "$(echo "$_codes" | wc -w | tr -d ' ')" -eq 5 ] || return 1
    for _code in $_codes; do
        case "$_code" in
            7 | 28) [ "$3" = refused ] || return 1 ;;
            *) [ "$3" = reached ] || return 1 ;;
        esac
    done
}
each_try local-probe-open 169.254.169.254:2222 reached \
    || fail "a pod of the namespace default does not reach 169.254.169.254:2222 (curl $(codes local-probe-open 169.254.169.254:2222)), so a refusal would show nothing"
each_try local-probe-app 169.254.169.254:2222 refused \
    || fail "a pod labelled app reached 169.254.169.254:2222 (curl $(codes local-probe-app 169.254.169.254:2222))"
for target in "$STORE_IP:2222" "$API:443"; do
    each_try local-probe-app "$target" reached \
        || fail "a pod labelled app does not reach $target (curl $(codes local-probe-app "$target"))"
done
ok "a pod labelled app does not reach 169.254.169.254:2222 (curl $(codes local-probe-app 169.254.169.254:2222)), which a pod of the namespace default reaches (curl $(codes local-probe-open 169.254.169.254:2222)); it reaches the SSH container at $STORE_IP:2222 (curl $(codes local-probe-app "$STORE_IP:2222")) and the Kubernetes API at $API:443 (curl $(codes local-probe-app "$API:443"))"

CHECK="an upgrade and a rollback"
# The same image under a second tag: deploys tell versions apart by their tags alone, so this moves app-0 to a new
# revision and back as a new version would.
SECOND_TAG=$CLOUD_TAG-again
docker tag "witnyx-cloud:$CLOUD_TAG" "witnyx-cloud:$SECOND_TAG"
in_background "$K8S/load-images.sh" --k3d "$CLUSTER" "witnyx-cloud:$SECOND_TAG" >> "$LOG" 2>&1
DEPLOYS=$(sql "SELECT count(*) FROM deploys")
for tag in "$SECOND_TAG" "$CLOUD_TAG"; do
    before=$(revision)
    deploy "$tag"
    grep -q '^deploy: the migrations are done$' "$WORK/deploy.out" || fail "the deploy of $tag ran no migrations"
    grep -q "^deploy: app-0 runs revision $before, the StatefulSet's is [a-z0-9-]*: deleting app-0 before the new one starts\$" \
        "$WORK/deploy.out" || fail "the deploy of $tag did not stop app-0 before starting the new one"
    [ "$(app_image)" = "witnyx-cloud:$tag" ] || fail "app-0 runs $(app_image), not witnyx-cloud:$tag"
    [ "$(revision)" != "$before" ] || fail "app-0 is still at revision $before"
done
[ "$(revision)" = "$REVISION" ] || fail "the rollback runs revision $(revision), not $REVISION"
[ "$(sql "SELECT count(*) FROM deploys")" = "$DEPLOYS" ] || fail "the deploys changed during the upgrade"
docker image rm "witnyx-cloud:$SECOND_TAG" >> "$LOG"
SECOND_TAG=
ok "to witnyx-cloud:$CLOUD_TAG-again and back to witnyx-cloud:$CLOUD_TAG, each with its migrations and the old app-0 stopped first; back at revision $REVISION, the upload still there"

CHECK="an admin command"
admin "$WORK/check.out" evidence-check
EVIDENCE=$(grep '^evidence ok: ' "$WORK/check.out") || fail "evidence-check printed no evidence ok line"
FROM=$(sql "SELECT to_char(date_trunc('day', min(received_at) AT TIME ZONE 'UTC'), 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM deploys WHERE service_id = '$SERVICE'")
TO=$(date -u +%Y-%m-%dT%H:%M:%SZ)
mkdir "$WORK/exports"
in_background env ADMIN_EXPORT_TO="$WORK/exports" "$K8S/admin.sh" dossier-export "$TENANT" service "$SERVICE" \
    "$FROM" "$TO" /exports/local-run.zip > "$WORK/export.out" 2>> "$LOG"
SUM=$(sed -n 's/^exported .* sha256=\([0-9a-f]*\) bytes=[0-9]*$/\1/p' "$WORK/export.out")
[ -n "$SUM" ] || fail "dossier-export printed no exported line"
[ "$(shasum -a 256 "$WORK/exports/local-run.zip" | cut -d ' ' -f 1)" = "$SUM" ] \
    || fail "the copied dossier does not have the SHA-256 the command printed"
ok "evidence-check ($EVIDENCE) and a dossier-export, copied to the Mac with the SHA-256 the command printed"

CHECK="a backup to the SSH container"
kubectl -n "$NS" create job backup-local --from=cronjob/backup >> "$LOG"
deadline=$(($(date +%s) + 300))
until [ -n "$(kubectl -n "$NS" get job backup-local -o jsonpath='{.status.succeeded}{.status.failed}')" ]; do
    [ "$(date +%s)" -lt "$deadline" ] || fail "the backup did not end in 5 minutes"
    sleep 2
done
kubectl -n "$NS" logs job/backup-local -c backup > "$WORK/backup.out" 2>&1 || :
cat "$WORK/backup.out" >> "$LOG"
[ "$(kubectl -n "$NS" get job backup-local -o jsonpath='{.status.succeeded}')" = 1 ] || fail "the backup failed"
NAME=$(sed -n 's/^backup: \(witnyx-[0-9TZ]*\) copied$/\1/p' "$WORK/backup.out")
[ -n "$NAME" ] || fail "the backup printed no copied line"
docker cp "$STORE:/home/backup/witnyx" "$WORK/restore" >> "$LOG"
[ -f "$WORK/restore/db/$NAME.dump" ] && [ -f "$WORK/restore/db/$NAME.counts" ] \
    || fail "the SSH container holds no $NAME.dump and $NAME.counts"
ARTEFACTS=$(find "$WORK/restore/artefacts/sha256" -type f | wc -l | tr -d ' ')
[ "$ARTEFACTS" -gt 0 ] || fail "the SSH container holds no artefact"
ok "$NAME.dump, $NAME.counts and $ARTEFACTS artefacts in the SSH container, copied back to the Mac"

CHECK="the restore drill"
in_background "$K8S/restore-drill.sh" "$WORK/restore/db/$NAME.dump" "$WORK/restore/db/$NAME.counts" \
    "$WORK/restore/artefacts" > "$WORK/drill.out" 2>&1 || { cat "$WORK/drill.out" >> "$LOG"; fail "restore-drill.sh failed"; }
cat "$WORK/drill.out" >> "$LOG"
for line in "counts match: " "chains check out" "row-level security is on" \
    "definer functions belong to witnyx_definer" "artefacts check out" \
    "restore-drill: deleted the namespace witnyx-drill and its 1 volume(s)"; do
    grep -q "^$line" "$WORK/drill.out" || fail "the drill printed no line $line"
done
ok "the five checks of the C2 runbook pass on the backup's dump and artefacts, and the drill's namespace and volume are gone"

CHECK="memory"
# Mebibytes from a Kubernetes quantity in Ki, Mi or Gi.
MIB='function mib(q) { if (q ~ /Gi$/) return q * 1024; if (q ~ /Mi$/) return q + 0; if (q ~ /Ki$/) return int(q / 1024); return 0 }'
tries=0
until kubectl -n "$NS" top pod --containers --no-headers > "$WORK/top" 2>> "$LOG"; do
    tries=$((tries + 1))
    [ "$tries" -lt 30 ] || fail "metrics-server gives no working sets"
    sleep 2
done
# One line per running container of the cluster: namespace, pod, container, request, limit (0Mi when none).
kubectl get pods -A --field-selector=status.phase=Running -o jsonpath='{range .items[*]}{.metadata.namespace} {.metadata.name}{range .spec.containers[*]} {.name}={.resources.requests.memory}/{.resources.limits.memory}{end}{"\n"}{end}' \
    | awk '{ for (i = 3; i <= NF; i++) { split($i, c, "="); split(c[2], q, "/")
        print $1, $2, c[1], (q[1] == "" ? "0Mi" : q[1]), (q[2] == "" ? "0Mi" : q[2]) } }' > "$WORK/requests"
WORKING=$(awk "$MIB"' NR == FNR { if ($1 == "'"$NS"'") limit[$2 " " $3] = mib($5); next }
    { m = mib($4); l = limit[$1 " " $2]; if (l > 0 && m >= l) over = over " " $1 "/" $2
      sub(/-[a-z0-9]+-[a-z0-9]+$/, "", $1); printf "%s%s/%s %s", sep, $1, $2, $4; sep = ", " }
    END { if (over != "") { print ""; print "over its limit:" over; exit 1 } }' "$WORK/requests" "$WORK/top") \
    || fail "a container's working set reached its limit: $WORKING"
SERVICE_MIB=$(awk "$MIB"' $1 == "'"$NS"'" { s += mib($4) } END { print s + 0 }' "$WORK/requests")
SYSTEM_MIB=$(awk "$MIB"' $1 == "kube-system" { s += mib($4) } END { print s + 0 }' "$WORK/requests")
# The one-off pods beside them. A pod's request is the larger of its init containers' and the sum of its containers':
# the migrations' one container; the backup's container (its wait-for-db asks for less); and the admin pod's command,
# which runs on app-0's node like the backup (its holder asks for less).
first_request() {
    awk "$MIB"' /^ *requests:$/ { seen = 1; next } seen && /^ *memory: / { print mib($2); exit }' "$1"
}
MIGRATE_MIB=$(first_request "$K8S/jobs/migrate.yaml")
ADMIN_MIB=$(first_request "$K8S/jobs/admin.yaml")
BACKUP_MIB=$(kubectl -n "$NS" get cronjob backup -o jsonpath='{.spec.jobTemplate.spec.template.spec.containers[0].resources.requests.memory}' \
    | awk "$MIB"' { print mib($1) }')
[ "$MIGRATE_MIB" -gt 0 ] && [ "$ADMIN_MIB" -gt 0 ] && [ "$BACKUP_MIB" -gt 0 ] || fail "a one-off pod names no memory request"
STEADY=$((SERVICE_MIB + SYSTEM_MIB))
echo "local: memory: working sets $WORKING"
echo "local: memory: requests $SERVICE_MIB MiB for the service and $SYSTEM_MIB MiB for k3s's own pods: $STEADY MiB;" \
    "$((STEADY + MIGRATE_MIB)) MiB with a deploy's migrations, $((STEADY + BACKUP_MIB)) MiB with the nightly backup," \
    "$((STEADY + ADMIN_MIB)) MiB with an admin command; one CX23 allocates about $CX23_MIB MiB"
if [ $((STEADY + MIGRATE_MIB)) -le "$CX23_MIB" ] && [ $((STEADY + BACKUP_MIB)) -le "$CX23_MIB" ] \
    && [ $((STEADY + ADMIN_MIB)) -le "$CX23_MIB" ]; then
    ok "every container is under its limit, and all requests fit one CX23"
else
    ok "every container is under its limit, and the requests do not all fit one CX23: a lost worker means downtime until it is replaced (ruling R18)"
fi

CHECK="no outside host"
kubectl -n "$NS" logs app-0 -c app > "$WORK/app.log"
for job in archiver ledger; do
    grep -q "$job: disabled by configuration" "$WORK/app.log" || fail "the app's $job is not off"
done
[ "$(kubectl -n kube-system get pod "$COREDNS" -o jsonpath='{.status.containerStatuses[0].restartCount}')" = 0 ] \
    || fail "CoreDNS restarted during the run, so its log is not whole"
kubectl -n kube-system logs "$COREDNS" > "$WORK/dns.log"
kubectl -n kube-system get pods --field-selector=status.phase=Running -o jsonpath='{range .items[*]}{.status.podIP}{"\n"}{end}' \
    > "$WORK/system-addresses"
# Each query line: [INFO] ADDRESS:PORT - ID "TYPE IN NAME PROTOCOL ...". A name is the service's when, without the
# trailing dot and the resolver's search suffixes, it is db or app-0.app: musl and glibc ask the bare name too. The
# queries of k3s's own pods go into a note instead, and CoreDNS's own (127.0.0.1) are left aside.
awk -v queries="$WORK/queries" -v others="$WORK/system-names" 'NR == FNR { kube[$1] = 1; next }
    $1 == "[INFO]" && $3 == "-" {
        address = $2; sub(/:[0-9]+$/, "", address)
        if (address == "127.0.0.1") next
        name = $7; sub(/\.$/, "", name)
        sub(/\.(witnyx\.svc\.cluster\.local|svc\.cluster\.local|cluster\.local)$/, "", name)
        if (address in kube) { if ($7 !~ /\.cluster\.local\.$/) print address " " $7 > others; next }
        asked++
        if (name == "db") db++
        else if (name != "app-0.app") print address " " $7
    }
    END { print asked + 0 > queries; if (db == 0) print "no lookup of db: the log is not on" }' \
    "$WORK/system-addresses" "$WORK/dns.log" > "$WORK/outside" || fail "awk could not read CoreDNS's log"
[ ! -s "$WORK/outside" ] || fail "$(sort -u "$WORK/outside" | tr '\n' ';')"
[ ! -s "$WORK/system-names" ] || echo "local: note: k3s's own pods asked for $(sort -u "$WORK/system-names" | tr '\n' ' ')"
ok "the archiver and the ledger are off, and the service's pods asked CoreDNS only for db and app-0.app ($(cat "$WORK/queries") queries)"

echo "local: done in $(($(date +%s) - STARTED)) s. The cluster stays up: KUBECONFIG=$WORK/kubeconfig kubectl -n $NS get pods;" \
    "deploy/k8s/local/run.sh down removes it"
