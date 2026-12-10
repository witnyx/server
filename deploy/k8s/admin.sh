#!/bin/sh
# Runs one administration command of the hosted service (plan C2, ruling 8) on the cluster (plan K1, ruling R14), as
# compose's "docker compose run --rm -T ... app <command> <arguments>" does on the server.
#
#   deploy/k8s/admin.sh COMMAND [ARGUMENTS...]
#
#   ADMIN_EXPORT_TO=DIR    for a command that writes a file under /exports, such as dossier-export: an existing folder
#                          on the Mac that gets the file. It must not hold a file of that name yet.
#   WITNYX_NAMESPACE  the namespace (default witnyx)
#
# 1. Reads the image of the StatefulSet app, so the command runs the version that the last deploy applied.
# 2. Makes a pod admin-<8 random hex characters> from jobs/admin.yaml, a name it sets before the pod exists, so a signal
#    during the create still deletes the pod. Its init container admin runs the command in the admin profile as
#    the application role, with the five secrets blank and alerts off, as compose's administration lines do, on
#    app-0's node with the artefacts read-only. With ADMIN_EXPORT_TO both containers also mount an empty folder at
#    /exports, and the container holder keeps it while this script copies it into DIR with kubectl cp. Without it there
#    is no /exports, so a command that writes there fails before it records anything.
# 3. Streams the command's log, its standard output and standard error together, to standard output. The script's own
#    lines go to standard error.
# 4. Deletes the pod, also on failure or a signal, and exits with the command's status: 0 done, 1 refused or not found,
#    2 usage. A failure of the script itself prints "admin: FAILED: ..." and exits 1.
#
# An argument may not hold a control character or a line break. The arguments are part of the pod's spec while it
# exists; every "$" in them is doubled, so Kubernetes never puts a variable's value in place of "$(NAME)".
set -eu
. "$(dirname "$0")/lib.sh"
require_kubeconfig

[ "$#" -ge 1 ] || fail "usage: deploy/k8s/admin.sh COMMAND [ARGUMENTS...]"
NS=$(namespace)
command -v openssl > /dev/null || fail "openssl is missing"
EXPORT_TO=${ADMIN_EXPORT_TO:-}
if [ -n "$EXPORT_TO" ]; then
    [ -d "$EXPORT_TO" ] || fail "ADMIN_EXPORT_TO is not a folder: $EXPORT_TO"
    EXPORT_TO=$(cd "$EXPORT_TO" && pwd)
fi

# The arguments as the items of a YAML flow sequence: each in double quotes, with backslashes and double quotes
# escaped, and "$" doubled for Kubernetes.
NEL=$(printf '\302\205')
LINE_SEPARATOR=$(printf '\342\200\250')
PARAGRAPH_SEPARATOR=$(printf '\342\200\251')
ARGUMENTS=
for argument do
    [ "$(printf '%s' "$argument" | LC_ALL=C tr -d '\001-\037\177')" = "$argument" ] \
        || fail "an argument holds a control character or a line break"
    case "$argument" in
        *"$NEL"* | *"$LINE_SEPARATOR"* | *"$PARAGRAPH_SEPARATOR"*) fail "an argument holds a line break" ;;
    esac
    case "$argument" in
        /exports/*)
            [ -n "$EXPORT_TO" ] || fail "an argument names a file in /exports: set ADMIN_EXPORT_TO=DIR to get it"
            [ ! -e "$EXPORT_TO/${argument#/exports/}" ] \
                || fail "ADMIN_EXPORT_TO already holds a file of the name the command would write: nothing was run"
            ;;
    esac
    quoted=$(printf '%s\n' "$argument" | LC_ALL=C sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\$/$$/g')
    ARGUMENTS="${ARGUMENTS:+$ARGUMENTS, }\"$quoted\""
done

# 1. The version the last deploy applied.
IMAGE=$(kubectl -n "$NS" get statefulset app --ignore-not-found \
    -o jsonpath='{.spec.template.spec.containers[?(@.name=="app")].image}')
case "$IMAGE" in
    witnyx-cloud: | witnyx-cloud:*[!A-Za-z0-9_.-]*) fail "the StatefulSet app names no usable image: $IMAGE" ;;
    witnyx-cloud:*) ;;
    *) fail "no StatefulSet app in the namespace $NS: deploy first (deploy/k8s/deploy.sh)" ;;
esac

# The pod's name: admin- and 8 random hex characters, chosen here, so the clean-up knows it before the pod exists.
SUFFIX=$(openssl rand -hex 4) || fail "openssl gave no name for the pod"
case "$SUFFIX" in
    [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
    *) fail "openssl gave no name of 8 hex characters for the pod" ;;
esac

POD=
WORK=
cleanup() {
    if [ -n "$POD" ]; then
        kubectl -n "$NS" delete pod "$POD" --ignore-not-found --wait=true --timeout=90s > /dev/null 2>&1 \
            || echo "admin: FAILED: the pod $POD is still there: kubectl -n $NS delete pod $POD" >&2
    fi
    [ -z "$WORK" ] || rm -rf "$WORK"
}
trap 'status=$?; cleanup; exit "$status"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# 2. The pod, from the template with its three tokens replaced.
render() {
    if [ -n "$EXPORT_TO" ]; then
        cat "$K8S/jobs/admin.yaml"
    else
        sed '/# with ADMIN_EXPORT_TO$/d' "$K8S/jobs/admin.yaml"
    fi | sed -e "s|@CLOUD_IMAGE@|$IMAGE|" -e "s|@SUFFIX@|$SUFFIX|" | ADMIN_ARGUMENTS=$ARGUMENTS LC_ALL=C awk '{
        token = "\"@ARGUMENTS@\""
        at = index($0, token)
        if (at > 0) $0 = substr($0, 1, at - 1) ENVIRON["ADMIN_ARGUMENTS"] substr($0, at + length(token))
        print
    }'
}
# Set before kubectl create: a signal while the pod is being made still deletes it.
POD=admin-$SUFFIX
render | kubectl -n "$NS" create -f - > /dev/null
echo "admin: $1 in the pod $POD ($IMAGE)" >&2

# A field of the pod's status, or nothing.
field() {
    kubectl -n "$NS" get pod "$POD" -o jsonpath="{$1}"
}

# 3. The command's log, once its container has started.
deadline=$(($(date +%s) + 300))
until [ -n "$(field '.status.initContainerStatuses[0].state.running.startedAt')" ] \
    || [ -n "$(field '.status.initContainerStatuses[0].state.terminated.exitCode')" ]; do
    reason=$(field '.status.initContainerStatuses[0].state.waiting.reason')
    case "$reason" in
        ErrImageNeverPull | ErrImagePull | ImagePullBackOff | InvalidImageName | CreateContainerConfigError \
            | CreateContainerError)
            fail "the command's container cannot start: $reason" ;;
    esac
    [ "$(date +%s)" -lt "$deadline" ] \
        || fail "the command has not started after 5 minutes: $(field '.status.conditions[?(@.type=="PodScheduled")].message')"
    sleep 1
done
kubectl -n "$NS" logs -f "$POD" -c admin || true
while :; do
    CODE=$(field '.status.initContainerStatuses[0].state.terminated.exitCode') || fail "the pod $POD is gone"
    [ -z "$CODE" ] || break
    sleep 1
done

# 4. The file, while the holder keeps /exports.
if [ -n "$EXPORT_TO" ] && [ "$CODE" -eq 0 ]; then
    deadline=$(($(date +%s) + 120))
    until [ -n "$(field '.status.containerStatuses[0].state.running.startedAt')" ]; do
        [ "$(date +%s)" -lt "$deadline" ] || fail "the holder has not started after 2 minutes: nothing was copied"
        sleep 1
    done
    # kubectl cp keeps no file's mode: a dossier holds a tenant's names and SBOMs, so only the owner may read it.
    umask 077
    WORK=$(mktemp -d "$EXPORT_TO/.admin-export.XXXXXX")
    kubectl -n "$NS" cp -c holder "$POD:/exports" "$WORK/exports" > /dev/null
    copied=0
    for file in "$WORK/exports"/*; do
        [ -f "$file" ] || continue
        if [ -e "$EXPORT_TO/${file##*/}" ]; then
            kept=$WORK
            WORK=
            fail "ADMIN_EXPORT_TO got a file of the same name meanwhile: the copy is in $kept"
        fi
        mv "$file" "$EXPORT_TO/${file##*/}"
        echo "admin: copied /exports/${file##*/} to $EXPORT_TO/${file##*/}" >&2
        copied=$((copied + 1))
    done
    [ "$copied" -gt 0 ] || echo "admin: the command wrote nothing to /exports" >&2
fi
exit "$CODE"
