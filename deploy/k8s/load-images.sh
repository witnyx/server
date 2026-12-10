#!/bin/sh
# Loads images from Docker on the owner's Mac into the containerd of every node (plan K1, ruling R15). The private
# images are never pushed to a registry: the pods name them with imagePullPolicy: Never.
#
#   deploy/k8s/load-images.sh --k3d CLUSTER IMAGE...
#   deploy/k8s/load-images.sh --ssh ADDRESS... -- IMAGE...
#
#   IMAGE    NAME:TAG, as the build scripts print it. With --k3d, also a public image pinned by its digest,
#            NAME:TAG@sha256:DIGEST, as the manifests name it.
#   --k3d    every server and agent of the local k3d cluster CLUSTER, found by Docker's labels k3d.cluster and k3d.role
#   --ssh    every ADDRESS, a node's public IPv4 address, as root over SSH through node_ssh of lib.sh (the cluster's
#            own key and known hosts file; it never asks), with k3s's own ctr. Private images only: Docker on the Mac
#            holds the public images' layers for the Mac's platform alone, so a linux/amd64 node pulls the two public
#            images itself, by the digest its pods name (IfNotPresent).
#
# For each node and image it checks that the image's platform is the node's, streams docker save into
# "ctr -n k8s.io images import --platform PLATFORM -" (k3d image import fails on a multi-platform index of which Docker
# holds one platform), gives a public image the name with its digest that its pods ask for, and pins the image with
# containerd's label io.cri-containerd.pinned=pinned, so the kubelet's image garbage collection never removes it (plan
# K3, ruling R8): with imagePullPolicy Never, a removed image would stop every pod that needs it. It then checks with
# "ctr -n k8s.io images ls" that the node holds the image under Docker's image ID, which for a public image is the
# pinned digest, and pinned. It prints one line per node and image, "load-images: NAME:TAG on NODE (PLATFORM):
# sha256:ID, pinned", and stops at the first failure. A pinned image stays until it is removed by hand.
set -eu
. "$(dirname "$0")/lib.sh"
require_kubeconfig

usage="usage: deploy/k8s/load-images.sh --k3d CLUSTER IMAGE... | --ssh ADDRESS... -- IMAGE..."
[ "$#" -ge 1 ] || fail "$usage"
MODE=$1
shift
case "$MODE" in
    --k3d)
        [ "$#" -ge 2 ] || fail "$usage"
        NODES=$(docker ps --filter "label=k3d.cluster=$1" --format '{{.Names}} {{.Label "k3d.role"}}' \
            | awk '$2 == "server" || $2 == "agent" {print $1}')
        [ -n "$NODES" ] || fail "no running node of the k3d cluster $1"
        shift
        ;;
    --ssh)
        NODES=
        while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do
            is_ipv4 "$1" || fail "not a node's IPv4 address: $1"
            NODES="$NODES $1"
            shift
        done
        [ -n "$NODES" ] && [ "$#" -ge 2 ] || fail "$usage"
        shift
        ;;
    *) fail "$usage" ;;
esac

# Runs ctr on a node, with the script's standard input.
ctr_on() {
    _node=$1
    shift
    case "$MODE" in
        --k3d) docker exec -i "$_node" ctr "$@" ;;
        --ssh) node_ssh "$_node" k3s ctr "$@" ;;
    esac
}

# The node's platform, as Docker names it.
platform_of() {
    case "$MODE" in
        --k3d) _machine=$(docker exec "$1" uname -m < /dev/null) ;;
        --ssh) _machine=$(node_ssh "$1" uname -m < /dev/null) ;;
    esac
    case "$_machine" in
        x86_64 | amd64) echo linux/amd64 ;;
        aarch64 | arm64) echo linux/arm64 ;;
        *) fail "$1 runs on a machine of type $_machine, which no image is built for" ;;
    esac
}

for image do
    case "$image" in
        *@sha256:*)
            [ "$MODE" = --k3d ] || fail "$image is a public image: each node pulls it itself, by its digest"
            name=${image%@*}
            ;;
        *) name=$image ;;
    esac
    case "$name" in
        */* | :* | *: | *[!A-Za-z0-9:._-]* | *:*:*) fail "not NAME:TAG or NAME:TAG@sha256:DIGEST: $image" ;;
        *:*) ;;
        *) fail "not NAME:TAG or NAME:TAG@sha256:DIGEST: $image" ;;
    esac
    docker image inspect "$name" > /dev/null 2>&1 || fail "Docker has no image $name"
done

for node in $NODES; do
    platform=$(platform_of "$node")
    for image do
        name=${image%@*}
        ref=docker.io/library/$name
        id=$(docker image inspect --format '{{.Id}}' "$name")
        built=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$name")
        [ "$built" = "$platform" ] || fail "$name is $built, and $node runs $platform"
        case "$image" in
            *@sha256:*) [ "$id" = "${image#*@}" ] || fail "Docker's $name is $id, not the pinned ${image#*@}" ;;
        esac
        docker save "$name" | ctr_on "$node" -n k8s.io images import --platform "$platform" - > /dev/null
        case "$image" in
            *@sha256:*) ctr_on "$node" -n k8s.io images tag --force "$ref" "docker.io/library/${name%%:*}@${image#*@}" \
                < /dev/null > /dev/null ;;
        esac
        ctr_on "$node" -n k8s.io images label "$ref" io.cri-containerd.pinned=pinned < /dev/null > /dev/null
        # The image's digest and its labels, the last column: "-", or LABEL=VALUE,LABEL=VALUE.
        held=$(ctr_on "$node" -n k8s.io images ls "name==$ref" < /dev/null \
            | awk -v ref="$ref" '$1 == ref {print $3, $NF}')
        digest=${held%% *}
        [ "$digest" = "$id" ] || fail "$node holds $ref as ${digest:-nothing}, not as $id"
        case ",${held#* }," in
            *,io.cri-containerd.pinned=pinned,*) ;;
            *) fail "$node holds $ref without the label io.cri-containerd.pinned=pinned: the kubelet may remove it" ;;
        esac
        echo "load-images: $name on $node ($platform): $id, pinned"
    done
done
