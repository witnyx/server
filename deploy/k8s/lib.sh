# Sourced by the operating scripts in deploy/k8s, never run (plan K1, interface 7; plan K3). Each
# script starts with
#   set -eu
#   . "$(dirname "$0")/lib.sh"
#   require_kubeconfig
# and runs kubectl only after that. No script reads or writes the default kubeconfig (Global Constraints).
#
#   require_kubeconfig   stops unless KUBECONFIG names one file of its own: set, not a list, an existing file, and
#                        neither $HOME/.kube/config, nor a path that resolves to it (realpath), nor a hard link to it.
#   namespace            prints the service's namespace: WITNYX_NAMESPACE, default witnyx.
#   fail MESSAGE         prints "<script>: FAILED: MESSAGE" to standard error and exits 1.
#   wait_ready KIND/NAME SECONDS
#                        waits until the object exists in the namespace and its condition Ready is true, such as
#                        pod/db-0, and fails after SECONDS seconds.
#   is_ipv4 TEXT         succeeds when TEXT is a dotted IPv4 address: four numbers from 0 to 255, without leading zeros.
#   node_ssh ADDRESS COMMAND...
#                        runs COMMAND as root on the cluster's node ADDRESS, its public IPv4 address, over SSH (plan K3,
#                        ruling R6). Every SSH to a node goes through it. It logs in only with the cluster's own
#                        key, $HOME/.ssh/witnyx-cluster, and trusts only the host keys in
#                        $HOME/.ssh/witnyx-cluster.known_hosts, which witnyx/infra's terraform apply writes from the
#                        host key it made for each server (its docs/runbook.md, step 3): it
#                        never asks (BatchMode), never accepts a host key it does not hold (StrictHostKeyChecking=yes,
#                        no global known hosts file), never writes to that file (UpdateHostKeys=no), and reads no SSH
#                        configuration file (-F none), so the owner's own settings change nothing. The remote shell
#                        joins COMMAND's words with spaces, so pass plain words only.
#
# ROOT is the repository's root and K8S its deploy/k8s folder, for a script of deploy/k8s. kustomize
# takes an overlay only by a relative path, so the scripts render their temporary overlays in ROOT/target, which git
# ignores.

SCRIPT=$(basename "$0" .sh)
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
K8S=$ROOT/deploy/k8s

fail() {
    echo "$SCRIPT: FAILED: $1" >&2
    exit 1
}

require_kubeconfig() {
    [ -n "${KUBECONFIG:-}" ] \
        || fail "KUBECONFIG is not set: set it to the cluster's own kubeconfig file, never \$HOME/.kube/config"
    case "$KUBECONFIG" in
        *:*) fail "KUBECONFIG names more than one file: set it to the cluster's own file alone" ;;
    esac
    [ -f "$KUBECONFIG" ] || fail "KUBECONFIG names no file: $KUBECONFIG"
    [ "$KUBECONFIG" != "$HOME/.kube/config" ] || fail "KUBECONFIG is the default kubeconfig, which no script uses"
    command -v realpath > /dev/null || fail "realpath is missing (macOS 13 or later, or GNU coreutils)"
    if [ -e "$HOME/.kube/config" ] && [ "$(realpath "$KUBECONFIG")" = "$(realpath "$HOME/.kube/config")" ]; then
        fail "KUBECONFIG resolves to the default kubeconfig, which no script uses"
    fi
    # A hard link is its own real path, but the same file: the same device and inode.
    if [ "$KUBECONFIG" -ef "$HOME/.kube/config" ]; then
        fail "KUBECONFIG is a hard link to the default kubeconfig, which no script uses"
    fi
}

namespace() {
    _namespace=${WITNYX_NAMESPACE:-witnyx}
    case "$_namespace" in
        -* | *- | *[!a-z0-9-]*) fail "a namespace is lower-case letters, digits and inner hyphens: $_namespace" ;;
    esac
    [ "${#_namespace}" -le 63 ] || fail "a namespace has at most 63 characters: $_namespace"
    echo "$_namespace"
}

wait_ready() {
    _deadline=$(($(date +%s) + $2))
    until kubectl -n "$(namespace)" get "$1" > /dev/null 2>&1; do
        [ "$(date +%s)" -lt "$_deadline" ] || fail "$1 does not exist after $2 s"
        sleep 2
    done
    _left=$((_deadline - $(date +%s)))
    [ "$_left" -gt 0 ] || _left=1
    kubectl -n "$(namespace)" wait --for=condition=Ready "$1" --timeout="${_left}s" > /dev/null \
        || fail "$1 is not ready after $2 s"
}

is_ipv4() {
    case "$1" in
        *[!0-9.]* | .* | *. | *..*) return 1 ;;
    esac
    _rest=$1.
    _parts=0
    while [ -n "$_rest" ]; do
        _part=${_rest%%.*}
        _rest=${_rest#*.}
        _parts=$((_parts + 1))
        case "$_part" in
            [0-9] | [1-9][0-9] | 1[0-9][0-9] | 2[0-4][0-9] | 25[0-5]) ;;
            *) return 1 ;;
        esac
    done
    [ "$_parts" -eq 4 ]
}

node_ssh() {
    [ "$#" -ge 2 ] || fail "node_ssh takes a node's address and a command"
    is_ipv4 "$1" || fail "not a node's IPv4 address: $1"
    _key=$HOME/.ssh/witnyx-cluster
    [ -f "$_key" ] || fail "no cluster key $_key: the runbook says how to make it"
    [ -f "$_key.known_hosts" ] || fail "no known hosts file $_key.known_hosts: witnyx/infra's terraform apply writes it"
    _address=$1
    shift
    ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$HOME/.ssh/witnyx-cluster.known_hosts" -o GlobalKnownHostsFile=/dev/null \
        -o UpdateHostKeys=no -o IdentitiesOnly=yes -o ConnectTimeout=30 -i "$HOME/.ssh/witnyx-cluster" \
        "root@$_address" "$@"
}
