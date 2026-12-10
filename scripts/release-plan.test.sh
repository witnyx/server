#!/usr/bin/env bash
# Tests scripts/release-plan.sh: bash scripts/release-plan.test.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
failures=0

# expect NAME EXPECTED [VAR=value ...]: runs release-plan.sh with only those variables and compares its output.
expect() {
  local name=$1 expected=$2 actual
  shift 2
  actual=$(env -i PATH="$PATH" "$@" bash "$here/release-plan.sh" 2>&1)
  if [ "$actual" = "$expected" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name"
    printf '  expected: %s\n  actual:   %s\n' "$expected" "$actual"
    failures=$((failures + 1))
  fi
}

plan() { printf 'version=%s\nbuild=%s\npublish=%s' "$1" "$2" "$3"; }
elsewhere='release-plan: only witnyx/server publishes; this run builds and tests'

expect 'a pushed vX.Y.Z tag builds and publishes' "$(plan 0.1.0 true true)" \
  EVENT=push REF_TYPE=tag REF_NAME=v0.1.0 REPOSITORY=witnyx/server
expect 'a pushed release candidate tag is a rehearsal' "$(plan 0.1.0-rc.1 true false)" \
  EVENT=push REF_TYPE=tag REF_NAME=v0.1.0-rc.1 REPOSITORY=witnyx/server
expect 'a manual run on a branch is a rehearsal' "$(plan 0.0.0-rehearsal.7 true false)" \
  EVENT=workflow_dispatch REF_TYPE=branch REF_NAME=main DRY_RUN=false RUN_NUMBER=7 REPOSITORY=witnyx/server
expect 'a manual dry run on a vX.Y.Z tag publishes nothing' "$(plan 1.2.3 true false)" \
  EVENT=workflow_dispatch REF_TYPE=tag REF_NAME=v1.2.3 DRY_RUN=true REPOSITORY=witnyx/server
expect 'a manual run on a vX.Y.Z tag without dry run publishes' "$(plan 1.2.3 true true)" \
  EVENT=workflow_dispatch REF_TYPE=tag REF_NAME=v1.2.3 DRY_RUN=false REPOSITORY=witnyx/server
expect 'a manual run on a release candidate never publishes' "$(plan 0.1.0-rc.2 true false)" \
  EVENT=workflow_dispatch REF_TYPE=tag REF_NAME=v0.1.0-rc.2 DRY_RUN=false REPOSITORY=witnyx/server
expect 'a plain tag outside witnyx/server publishes nothing' "$elsewhere
$(plan 0.1.0 true false)" \
  EVENT=push REF_TYPE=tag REF_NAME=v0.1.0 REPOSITORY=witnyx/cloud
expect 'a manual run outside witnyx/server publishes nothing' "$elsewhere
$(plan 1.2.3 true false)" \
  EVENT=workflow_dispatch REF_TYPE=tag REF_NAME=v1.2.3 DRY_RUN=false REPOSITORY=someone/server
expect 'a release candidate in witnyx/cloud is a rehearsal' "$(plan 0.1.0-rc.1 true false)" \
  EVENT=push REF_TYPE=tag REF_NAME=v0.1.0-rc.1 REPOSITORY=witnyx/cloud
expect 'a missing repository fails' 'release-plan: REPOSITORY is not set' \
  EVENT=push REF_TYPE=tag REF_NAME=v0.1.0
expect 'a release event fails' 'release-plan: unexpected event release' \
  EVENT=release REF_TYPE=tag REF_NAME=v0.1.0 REPOSITORY=witnyx/server
expect 'a tag that is not SemVer fails' 'release-plan: the tag v1.2 is not v followed by a SemVer version' \
  EVENT=push REF_TYPE=tag REF_NAME=v1.2 REPOSITORY=witnyx/server
expect 'a leading zero is not SemVer' 'release-plan: the tag v01.2.3 is not v followed by a SemVer version' \
  EVENT=push REF_TYPE=tag REF_NAME=v01.2.3 REPOSITORY=witnyx/server
expect 'another event fails' 'release-plan: unexpected event schedule' \
  EVENT=schedule REF_TYPE=branch REF_NAME=main REPOSITORY=witnyx/server

if [ "$failures" -gt 0 ]; then
  echo "release-plan.test: $failures failed"
  exit 1
fi
echo "release-plan.test: all passed"
