#!/bin/sh
# The read-only check of the cluster (plan K3, rulings R9 and R12): what plan K1 assumed of the module's cluster and
# what plan K3 settles, read through the Kubernetes API alone. It runs only "kubectl get" (and "kubectl get --raw" for
# /readyz and each node's kubelet configuration), so it creates, changes and deletes nothing, and it prints no Secret.
# Run it on the owner's Mac, with KUBECONFIG set to the cluster's own file:
#
#   deploy/k8s/cluster-check.sh --before-deploy   once witnyx/infra has made the cluster, before the first deploy
#   deploy/k8s/cluster-check.sh                   after the first deploy, and after any change to the cluster
#
# It prints one line per check, "cluster-check: <what>: ok", in this order, and stops at the first failure with
# "cluster-check: FAILED: <what>: <what it found>":
#
#  1. the API server is ready: /readyz answers ok (after a start without the secretbox setting that witnyx/infra
#     writes into /etc/rancher/k3s/config.yaml.d before k3s's first start, k3s reads no Secret and /readyz fails).
#  2. 1 node, the control plane, Ready: the node labelled node-role.kubernetes.io/control-plane, as k3s labels its
#     server, and no other (spec D12: one server, no workers; plan M5).
#  3. every kubelet is v1.36.6+k3s1 (ruling R2).
#  4. the control plane carries no NoSchedule taint: the one server runs the service.
#  5. the node's pod range is 10.42.0.0/24, k3s's first range: the lean overlay's proxy believes X-Forwarded-For
#     from that range without its gateway 10.42.0.1, the node's own address on cni0 (plan M5).
#  6. every kubelet keeps 5 log files of 10Mi per container (ruling R9): the legal pages' "last 50 MB of logs".
#  7. every kubelet collects images from 85 percent of its disk down to 80 (ruling R9): the kubelet's defaults.
#     6 and 7 read each node's kubelet configuration, /api/v1/nodes/NODE/proxy/configz, as the kubelet writes it
#     (compact JSON; on the server k3s's other components' configurations are beside it): the members
#     kubeletconfig.containerLogMaxSize "10Mi", containerLogMaxFiles 5, imageGCHighThresholdPercent 85 and
#     imageGCLowThresholdPercent 80, each found exactly once.
#  8. k3s runs with secrets-encryption and the secretbox provider, at the stage start or reencrypt_finished: in the
#     control plane's annotation k3s.io/node-args, which k3s writes at each start that goes through, as a JSON list
#     with "--flag","value" for each setting, the last "--secrets-encryption" is followed by "true" and the last
#     "--secrets-encryption-provider" by "secretbox", since a later one on k3s's command line wins over the drop-in's;
#     and its annotation k3s.io/encryption-config-hash, which k3s writes as STAGE-HASH, starts with start- or
#     reencrypt_finished- and has a hash after it. witnyx/infra writes both settings before k3s's first start, so k3s writes every Secret with
#     its secretbox key from the start: the stage is then start-... (measured on k3s v1.36.6 on k3d, plan M2), and
#     reencrypt_finished-... after a k3s secrets-encrypt rotate-keys; any other stage is a rotation in progress. That
#     is all the API shows: a "k3s secrets-encrypt disable" on the server later, which re-encrypts every Secret in
#     clear, leaves both annotations as they were, and a cluster that turned the encryption on only after its first
#     start shows start- too until it rotates. So the line says what is checked, not that Secrets are encrypted;
#     "k3s secrets-encrypt status" on the server (witnyx/infra's docs/runbook.md, step 4) shows the rest.
#  9. Traefik runs in kube-system, Ready, without hostNetwork: the pods labelled app.kubernetes.io/name=traefik,
#     which the network policies let reach the proxy; on the node's network a pod escapes every policy.
# 10. Traefik takes no PROXY protocol and no forwarded headers, and writes no access log: the arguments its pods run
#     with, which k3s's Traefik chart makes from witnyx/infra's HelmChartConfig traefik, hold no
#     --entryPoints.*.proxyProtocol.*, no --entryPoints.*.forwardedHeaders.* (Traefik then believes no visitor's own
#     X-Forwarded-For and sets it from the connection) and no --accesslog (spec section 3, item 8 of the k3s spec).
# 11. Traefik's Service is ClusterIP, and its pods take ports 80 and 443 on the node: with one server and no load
#     balancer, Traefik's container ports web and websecure have the hostPorts 80 and 443, and each visitor's own
#     address reaches it (witnyx/infra, ruling M2-R2).
# 12. the CSI driver csi.hetzner.cloud is installed: the module's hcloud-csi chart.
# 13. the class witnyx-retain provisions with csi.hetzner.cloud and Retain: the hetzner overlay's class, which the
#     first deploy makes. With --before-deploy, a class not there yet prints
#     "cluster-check: <what>: not there before the first deploy" in place of ok; a class that is there is checked.
#
# What it cannot show through the API is the runbook's: the memory and a day's log on the nodes, the volumes' price,
# the artefacts' group and mode on a Hetzner volume, the images pinned on each node (load-images.sh checks the label),
# the nodes' host keys (witnyx/infra pins them), the metadata service refused and a forged X-Forwarded-For from
# a pod on a node's network (the probes), where db-0 and app-0 run, and a lost node.
set -eu
. "$(dirname "$0")/lib.sh"
require_kubeconfig

usage="usage: deploy/k8s/cluster-check.sh [--before-deploy]"
BEFORE_DEPLOY=
case "$#:${1:-}" in
    0:) ;;
    1:--before-deploy) BEFORE_DEPLOY=1 ;;
    *) fail "$usage" ;;
esac
# The words split below are the API's: none is a pattern for file names.
set -f
NEWLINE='
'
K3S_VERSION=v1.36.6+k3s1
POD_RANGE=10.42.0.0/24

ok() {
    echo "cluster-check: $1: ok"
}

# Fails with the check $1 unless the kubelet configuration CONFIGZ of the node $2 holds the member $3, written as the
# kubelet writes it ("KEY":VALUE), exactly once.
kubelet_has() {
    _key=${3%%:*}
    _found=$(printf '%s\n' "$CONFIGZ" | grep -o -E "$_key:[^,}]*" || :)
    case "$_found" in
        "" | *"$NEWLINE"*) fail "$1: the kubelet configuration of $2 does not hold $_key once" ;;
    esac
    [ "$_found" = "$3" ] || fail "$1: the kubelet of $2 has $_found"
}

# Sets VALUE to the value k3s takes for its setting $1 from ARGUMENTS, the annotation k3s.io/node-args: a JSON list of
# strings, which k3s writes from its arguments, its configuration files' settings first, with each --flag=value as
# "--flag","value". The last one counts, as on k3s's command line; a flag last of all, without a value, gives none.
setting() {
    VALUE=$(printf '%s\n' "$ARGUMENTS" | awk -v flag="$1" '{
        sub(/^\["/, ""); sub(/"\]$/, ""); value = ""
        n = split($0, word, "\",\"")
        for (i = 1; i <= n; i++) if (word[i] == flag) value = (i < n ? word[i + 1] : "")
        print value
    }')
}

# 1. The API server.
what="the API server is ready"
ready=$(kubectl get --raw /readyz) || fail "$what: kubectl could not read /readyz"
[ "$ready" = ok ] || fail "$what: /readyz did not answer ok"
ok "$what"

# 2. The nodes: each one's name, Ready condition, kubelet and pod ranges; and the control plane's taint's effects and
#    k3s's encryption stage and arguments.
what="1 node, the control plane, Ready"
fields='{range .items[*]}{.metadata.name}{"|"}{.status.conditions[?(@.type=="Ready")].status}{"|"}'
fields=$fields'{.status.nodeInfo.kubeletVersion}{"|"}{.spec.podCIDRs[*]}{"\n"}{end}'
NODES=$(kubectl get nodes -o jsonpath="$fields") || fail "$what: kubectl could not read the nodes"
fields='{range .items[*]}{.metadata.name}{"|"}{.spec.taints[*].effect}'
fields=$fields'{"|"}{.metadata.annotations.k3s\.io/encryption-config-hash}{"|"}{.metadata.annotations.k3s\.io/node-args}'
fields=$fields'{"\n"}{end}'
CONTROL=$(kubectl get nodes -l node-role.kubernetes.io/control-plane -o jsonpath="$fields") \
    || fail "$what: kubectl could not read the control plane"
NAMES=
nodes=0
while IFS='|' read -r name ready version ranges; do
    [ -n "$name" ] || continue
    case "$name" in
        *[!a-z0-9.-]*) fail "$what: not a node's name: $name" ;;
    esac
    [ "$ready" = True ] || fail "$what: the node $name is not Ready"
    NAMES="$NAMES $name"
    nodes=$((nodes + 1))
done <<EOF
$NODES
EOF
planes=0
while IFS='|' read -r name effects hash arguments; do
    [ -n "$name" ] || continue
    case "$name" in
        *[!a-z0-9.-]*) fail "$what: not a node's name: $name" ;;
    esac
    PLANE=$name
    EFFECTS=$effects
    HASH=$hash
    ARGUMENTS=$arguments
    planes=$((planes + 1))
done <<EOF
$CONTROL
EOF
[ "$planes" -eq 1 ] && [ "$nodes" -eq 1 ] \
    || fail "$what: the cluster has $nodes node(s) and $planes control plane(s)"
ok "$what"

# 3. The kubelets.
what="every kubelet is $K3S_VERSION"
while IFS='|' read -r name ready version ranges; do
    [ -n "$name" ] || continue
    [ "$version" = "$K3S_VERSION" ] || fail "$what: the kubelet of $name is ${version:-unknown}"
done <<EOF
$NODES
EOF
ok "$what"

# 4. The control plane's taint.
what="the control plane carries no NoSchedule taint"
case " $EFFECTS " in
    *" NoSchedule "*) fail "$what: the node $PLANE carries a NoSchedule taint" ;;
esac
ok "$what"

# 5. The pod ranges.
what="the node's pod range is $POD_RANGE"
while IFS='|' read -r name ready version ranges; do
    [ -n "$name" ] || continue
    [ -n "$ranges" ] || fail "$what: the node $name has no pod range"
    [ "$ranges" = "$POD_RANGE" ] || fail "$what: the node $name has the pod range $ranges"
done <<EOF
$NODES
EOF
ok "$what"

# 6 and 7. The kubelets' log rotation and image collection, from each node's kubelet configuration.
what="every kubelet keeps 5 log files of 10Mi per container"
for name in $NAMES; do
    CONFIGZ=$(kubectl get --raw "/api/v1/nodes/$name/proxy/configz") \
        || fail "$what: kubectl could not read the kubelet configuration of $name"
    kubelet_has "$what" "$name" '"containerLogMaxSize":"10Mi"'
    kubelet_has "$what" "$name" '"containerLogMaxFiles":5'
done
ok "$what"
what="every kubelet collects images from 85 percent of its disk down to 80"
for name in $NAMES; do
    CONFIGZ=$(kubectl get --raw "/api/v1/nodes/$name/proxy/configz") \
        || fail "$what: kubectl could not read the kubelet configuration of $name"
    kubelet_has "$what" "$name" '"imageGCHighThresholdPercent":85'
    kubelet_has "$what" "$name" '"imageGCLowThresholdPercent":80'
done
ok "$what"

# 8. Secrets at rest: k3s's two settings, the last of each, and the stage of its last re-encryption.
what="k3s runs with secrets-encryption and the secretbox provider, at the stage start or reencrypt_finished"
setting --secrets-encryption
ENCRYPTION=$VALUE
setting --secrets-encryption-provider
[ "$ENCRYPTION|$VALUE" = "true|secretbox" ] \
    || fail "$what: k3s on the node $PLANE runs without secrets-encryption and the secretbox provider"
STAGE=${HASH%%-*}
case "$HASH" in
    *-) fail "$what: k3s on the node $PLANE reports the encryption stage $STAGE without its hash" ;;
esac
case "$STAGE" in
    "" | "$HASH" | *[!a-z_]*) fail "$what: k3s on the node $PLANE reports no encryption stage" ;;
    start | reencrypt_finished) ;;
    *) fail "$what: k3s on the node $PLANE is at the encryption stage $STAGE, not start or reencrypt_finished" ;;
esac
ok "$what"

# 9 and 10. Traefik's pods: each one's name, Ready condition, hostNetwork and the arguments of its container traefik.
what="Traefik runs in kube-system, Ready, without hostNetwork"
fields='{range .items[*]}{.metadata.name}{"|"}{.status.conditions[?(@.type=="Ready")].status}{"|"}{.spec.hostNetwork}'
fields=$fields'{"|"}{.spec.containers[?(@.name=="traefik")].args}{"|"}'
fields=$fields'{.spec.containers[?(@.name=="traefik")].ports[*].hostPort}{"\n"}{end}'
PODS=$(kubectl -n kube-system get pods -l app.kubernetes.io/name=traefik -o jsonpath="$fields") \
    || fail "$what: kubectl could not read Traefik's pods"
pods=0
while IFS='|' read -r name ready host arguments ports; do
    [ -n "$name" ] || continue
    [ "$host" != true ] || fail "$what: the pod $name runs with hostNetwork"
    [ "$ready" = True ] || fail "$what: the pod $name is not Ready"
    pods=$((pods + 1))
done <<EOF
$PODS
EOF
[ "$pods" -gt 0 ] || fail "$what: no pod labelled app.kubernetes.io/name=traefik in kube-system"
ok "$what"
what="Traefik takes no PROXY protocol and no forwarded headers, and writes no access log"
while IFS='|' read -r name ready host arguments ports; do
    [ -n "$name" ] || continue
    found=$(printf '%s\n' "$arguments" | grep -o -i -E \
        '"--(entryPoints\.[a-z0-9_-]+\.(proxyProtocol|forwardedHeaders)|accesslog)[^"]*"' | tr -d '"' \
        | LC_ALL=C sort | tr '\n' ' ') || :
    found=${found% }
    [ -z "$found" ] || fail "$what: the pod $name runs with $found"
done <<EOF
$PODS
EOF
ok "$what"

# 11. Traefik on the node's own ports, behind a Service inside the cluster.
what="Traefik's Service is ClusterIP, and its pods take ports 80 and 443 on the node"
type=$(kubectl -n kube-system get service traefik -o jsonpath='{.spec.type}') \
    || fail "$what: kubectl could not read the Service traefik in kube-system"
[ "$type" = ClusterIP ] || fail "$what: the Service traefik is of type ${type:-none}"
while IFS='|' read -r name ready host arguments ports; do
    [ -n "$name" ] || continue
    [ "$ports" = "80 443" ] || fail "$what: the pod $name takes the node's ports ${ports:-none}"
done <<EOF
$PODS
EOF
ok "$what"

# 12. The CSI driver.
what="the CSI driver csi.hetzner.cloud is installed"
driver=$(kubectl get csidriver csi.hetzner.cloud --ignore-not-found -o jsonpath='{.metadata.name}') \
    || fail "$what: kubectl could not read the CSI drivers"
[ "$driver" = csi.hetzner.cloud ] || fail "$what: there is no CSIDriver csi.hetzner.cloud"
ok "$what"

# 13. The class of every claim.
what="the class witnyx-retain provisions with csi.hetzner.cloud and Retain"
class=$(kubectl get storageclass witnyx-retain --ignore-not-found \
    -o jsonpath='{.provisioner}{"|"}{.reclaimPolicy}') || fail "$what: kubectl could not read the StorageClasses"
if [ -z "$class" ] && [ -n "$BEFORE_DEPLOY" ]; then
    echo "cluster-check: $what: not there before the first deploy"
    exit 0
fi
[ -n "$class" ] || fail "$what: there is no StorageClass witnyx-retain (the first deploy makes it)"
[ "$class" = "csi.hetzner.cloud|Retain" ] \
    || fail "$what: its provisioner is ${class%%|*} and its reclaimPolicy ${class#*|}"
ok "$what"
