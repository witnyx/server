#!/bin/sh
# Builds the image of plan K1 that deploy/build-image.sh does not build (ruling R7): witnyx-ops, from this checkout.
# The website and the docs are not served from the cluster: they are static sites on Cloudflare Pages (spec D10).
# Run it from anywhere, on the owner's Mac. It never fetches, pushes or commits in any repository.
#
#   deploy/k8s/build-images.sh
#
#   IMAGE_PLATFORM   the image's platform (default linux/amd64; the local run passes linux/arm64)
#
# 1. Refuses this checkout with uncommitted changes or untracked files, as deploy/build-image.sh does: its commit tags
#    the ops image, and it holds the Dockerfile.
# 2. Copies only the committed files of deploy/k8s/ops into a temporary folder, at the commit read in step 1.
# 3. Builds the image for IMAGE_PLATFORM, labelled with the whole cloud commit (com.witnyx.cloud-commit) and tagged
#    with its first 12 characters.
# 4. Prints the name:tag line, and nothing else, on standard output; everything else goes to standard error.
# 5. Removes the temporary folder, also on failure. It stops at the first failure, and a signal (HUP, INT, TERM)
#    ends it with a non-zero status.
set -eu

fail() {
    echo "build-images: FAILED: $1" >&2
    exit 1
}

[ "$#" -eq 0 ] || fail "usage: deploy/k8s/build-images.sh"
CLOUD=$(cd "$(dirname "$0")/../.." && pwd)
PLATFORM=${IMAGE_PLATFORM:-linux/amd64}

# Ignored files do not count; everything else must be committed.
committed() {
    [ -e "$1/.git" ] || fail "$1 is not the top of a git checkout"
    [ -z "$(git -C "$1" status --porcelain)" ] \
        || fail "$1 has uncommitted changes or untracked files (git status); commit them first"
}
committed "$CLOUD"
CLOUD_COMMIT=$(git -C "$CLOUD" rev-parse HEAD)
CLOUD_TAG=$(printf '%s\n' "$CLOUD_COMMIT" | cut -c1-12)
OPS=witnyx-ops:$CLOUD_TAG

WORK=$(mktemp -d "${TMPDIR:-/tmp}/witnyx-images.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
trap 'rm -rf "$WORK"; exit 129' HUP
trap 'rm -rf "$WORK"; exit 130' INT
trap 'rm -rf "$WORK"; exit 143' TERM

# Standard output keeps the line of step 4.
exec 3>&1 1>&2

mkdir "$WORK/cloud"
git -C "$CLOUD" archive -o "$WORK/cloud.tar" "$CLOUD_COMMIT" deploy/k8s/ops
tar -x -f "$WORK/cloud.tar" -C "$WORK/cloud"

docker buildx build --platform "$PLATFORM" --label "com.witnyx.cloud-commit=$CLOUD_COMMIT" \
    -t "$OPS" --load "$WORK/cloud/deploy/k8s/ops"

printf '%s\n' "$OPS" >&3
