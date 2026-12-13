#!/bin/sh
# Builds the production image, with the core library the pom names: a release, from Maven Central or the Witnyx Maven
# repository (plan M9b, ruling M9b-6). Run it from anywhere, on the owner's Mac. It installs no core and never touches
# ~/.m2's own core builds.
#
# It builds only a committed tree (plan C5B1, amendment A28): a change that is not committed, or a file git does not
# know, stops it before the build and again before the image, so the image's labels name the code it holds.
#
#   IMAGE_TAG               the image tag (default: witnyx-server:local); its tag part is the image's version
#   IMAGE_PLATFORM          the image's platform (default: linux/amd64, the servers'; plan K1's local run on the
#                           owner's Mac passes linux/arm64)
#
# 1. Reads <witnyx-core.version> from pom.xml: it must look like N.N.N, else it refuses.
# 2. Builds the web app first (plan C5A, ruling 3): installs it offline from the committed lockfile, checks it,
#    tests it and builds web/dist. It needs Node 24.15 or later and pnpm 12.21.0, with pnpm's store filled once
#    by an online "pnpm --dir web install --frozen-lockfile".
# 3. Runs the tests and builds the jar here, from a clean target/, and refuses a jar without the web app
#    (BOOT-INF/classes/static/index.html). Writes target/NOTICE with scripts/notice.sh (NOTICE, then the web app's
#    bundled packages and their licences), which the image copies. Then it builds the image, labelled
#    com.witnyx.core-version=<version>, with the build arguments VERSION=<the tag part of IMAGE_TAG> and
#    REVISION=<this checkout's commit> for the Dockerfile's OCI labels.
#    The first build needs the core in the local Maven repository (mvn -q verify once, online, fetches it).
set -eu

CLOUD=$(cd "$(dirname "$0")/.." && pwd)
IMAGE_TAG=${IMAGE_TAG:-witnyx-server:local}
IMAGE_PLATFORM=${IMAGE_PLATFORM:-linux/amd64}

# The image's version: the tag part of IMAGE_TAG, after the last ":" of its last path segment, or "latest" when it
# has none, as Docker reads a tag.
NAME=${IMAGE_TAG##*/}
case "$NAME" in
    *:*) VERSION=${NAME##*:} ;;
    *) VERSION=latest ;;
esac

# Ignored files (target/, web/dist, deploy/.env) do not count; everything else must be committed.
committed() {
    [ -z "$(git -C "$CLOUD" status --porcelain)" ] \
        || { echo "build-image: FAILED: the checkout has uncommitted changes or untracked files (git status); commit them first" >&2; exit 1; }
}
committed
COMMIT=$(git -C "$CLOUD" rev-parse HEAD)

CORE_VERSION=$(sed -n 's:.*<witnyx-core.version>\(.*\)</witnyx-core.version>.*:\1:p' "$CLOUD/pom.xml")
# Exactly one line, and it is N.N.N.
{ [ "$(printf '%s\n' "$CORE_VERSION" | wc -l)" -eq 1 ] \
    && printf '%s\n' "$CORE_VERSION" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+'; } \
    || { echo "build-image: FAILED: pom.xml must name one released core version" >&2; exit 1; }

cd "$CLOUD"
pnpm --dir web install --frozen-lockfile --offline
pnpm --dir web run check
pnpm --dir web test
pnpm --dir web run build
mvn -o -q clean verify
# Maven copies web/dist only when it exists, so a jar without the web app would still start and serve the API.
JAR="$CLOUD/target/witnyx-cloud.jar"
unzip -Z1 "$JAR" | grep -qx 'BOOT-INF/classes/static/index.html' \
    || { echo "build-image: FAILED: the jar holds no BOOT-INF/classes/static/index.html (no web app)" >&2; exit 1; }
bash scripts/notice.sh build "$JAR" web/dist/.vite/license.md target/NOTICE
committed
[ "$(git -C "$CLOUD" rev-parse HEAD)" = "$COMMIT" ] \
    || { echo "build-image: FAILED: the checkout moved to another commit during the build" >&2; exit 1; }
docker buildx build --platform "$IMAGE_PLATFORM" --label "com.witnyx.core-version=$CORE_VERSION" \
    --build-arg "VERSION=$VERSION" --build-arg "REVISION=$COMMIT" -t "$IMAGE_TAG" --load .
echo "build-image: built $IMAGE_TAG with the core $CORE_VERSION, from the cloud commit $COMMIT"
