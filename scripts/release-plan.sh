#!/usr/bin/env bash
# Decides what a run of release.yml does (plan M9d, Decision 1; the rules of witnyx/witnyx's release-plan.sh without
# its release event and its Homebrew tap). It reads the run from the environment and prints three lines for
# $GITHUB_OUTPUT:
#   version=<the release version, without the leading v>
#   build=true|false     build, test and smoke-test the image on both architectures, and bundle every asset
#   publish=true|false   sign, attest, push the image and create the draft release
# The rules, exactly:
# - A pushed tag must be v followed by a SemVer version, or the run fails.
# - A push of a tag builds. It publishes only when the tag is a plain vX.Y.Z (no pre-release part).
# - A manual run builds. It publishes only when it runs on a plain vX.Y.Z tag with dry-run set to false.
# - Only the repository witnyx/server publishes (REPOSITORY, which release.yml sets to github.repository). A run
#   elsewhere (witnyx/cloud, a fork) that would have published says so on standard error and publishes nothing.
# So v0.1.0-rc.1, every manual run from a branch and every run outside witnyx/server are rehearsals: they build and
# test everything, publish nothing.
set -euo pipefail

: "${EVENT:?EVENT is not set}" "${REF_TYPE:?REF_TYPE is not set}" "${REF_NAME:?REF_NAME is not set}"
if [ -z "${REPOSITORY:-}" ]; then
  echo "release-plan: REPOSITORY is not set" >&2
  exit 1
fi
DRY_RUN=${DRY_RUN:-}
RUN_NUMBER=${RUN_NUMBER:-0}

semver='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z][0-9A-Za-z.-]*)?$'
plain='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

if [ "$REF_TYPE" = tag ]; then
  if ! [[ "$REF_NAME" =~ $semver ]]; then
    echo "release-plan: the tag $REF_NAME is not v followed by a SemVer version" >&2
    exit 1
  fi
  version=${REF_NAME#v}
else
  version="0.0.0-rehearsal.$RUN_NUMBER"
fi

build=false
publish=false
case "$EVENT" in
  push)
    if [ "$REF_TYPE" != tag ]; then
      echo "release-plan: release.yml runs on a push of a tag only" >&2
      exit 1
    fi
    build=true
    if [[ "$REF_NAME" =~ $plain ]]; then publish=true; fi
    ;;
  workflow_dispatch)
    build=true
    if [ "$REF_TYPE" = tag ] && [[ "$REF_NAME" =~ $plain ]] && [ "$DRY_RUN" = false ]; then publish=true; fi
    ;;
  *)
    echo "release-plan: unexpected event $EVENT" >&2
    exit 1
    ;;
esac

if [ "$publish" = true ] && [ "$REPOSITORY" != witnyx/server ]; then
  echo "release-plan: only witnyx/server publishes; this run builds and tests" >&2
  publish=false
fi

printf 'version=%s\nbuild=%s\npublish=%s\n' "$version" "$build" "$publish"
