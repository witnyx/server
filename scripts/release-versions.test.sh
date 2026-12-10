#!/usr/bin/env bash
# Tests scripts/release-versions.sh against small repository trees made here: bash scripts/release-versions.test.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

# fixture NAME ENV_VERSION DEMO_VERSION NOTES: a tree in $work/NAME with the three files the release reads, written
# as the repository writes them: deploy/env.example names ENV_VERSION, compose.demo.yaml's x-demo-image anchor defaults
# to DEMO_VERSION, and docs/releases/0.1.0.md exists when NOTES is "notes".
fixture() {
  local dir="$work/$1"
  mkdir -p "$dir/deploy" "$dir/docs/releases"
  cat > "$dir/deploy/env.example" <<EOF
# The version of the server to run: Compose pulls ghcr.io/witnyx/server:<APP_VERSION>.
# set APP_VERSION=local and uncomment the WITNYX_IMAGE line.
APP_VERSION=$2
# WITNYX_IMAGE=witnyx-server
WITNYX_DB_VOLUME=witnyx-db-data
EOF
  cat > "$dir/compose.demo.yaml" <<EOF
name: witnyx-demo

# The released image of this version. Set WITNYX_IMAGE=witnyx-server and APP_VERSION=local for a local build.
x-demo-image: &demo-image
  image: \${WITNYX_IMAGE:-ghcr.io/witnyx/server}:\${APP_VERSION:-$3}

services:
  db:
    image: postgres:18-alpine@sha256:b6972e1115a4ff8eba5d7f7d19184926d1e16d7d1136ae1e1a7ebf286da0f015
  app:
    <<: *demo-image
EOF
  if [ "$4" = notes ]; then
    printf '# Witnyx server 0.1.0\n' > "$dir/docs/releases/0.1.0.md"
  fi
}

# expect NAME CODE EXPECTED ROOT VERSION: runs release-versions.sh VERSION with ROOT set and compares its exit code and
# its output.
expect() {
  local name=$1 code=$2 expected=$3 actual actual_code
  actual=$(env -i PATH="$PATH" ROOT="$4" bash "$here/release-versions.sh" "$5" 2>&1)
  actual_code=$?
  if [ "$actual_code" = "$code" ] && [ "$actual" = "$expected" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name"
    printf '  expected: exit %s, %s\n  actual:   exit %s, %s\n' "$code" "$expected" "$actual_code" "$actual"
    failures=$((failures + 1))
  fi
}

fixture agree 0.1.0 0.1.0 notes
expect 'the three files name the version' 0 \
  'release-versions: deploy/env.example, compose.demo.yaml and docs/releases/0.1.0.md name 0.1.0' \
  "$work/agree" 0.1.0

fixture env 0.0.9 0.1.0 notes
expect 'env.example names another version' 1 \
  'release-versions: deploy/env.example names APP_VERSION=0.0.9, not 0.1.0' \
  "$work/env" 0.1.0

fixture demo 0.1.0 0.0.9 notes
expect "the demo's default is another version" 1 \
  "release-versions: compose.demo.yaml's x-demo-image anchor defaults APP_VERSION to 0.0.9, not 0.1.0" \
  "$work/demo" 0.1.0

fixture notes 0.1.0 0.1.0 none
expect 'no notes file' 1 \
  'release-versions: docs/releases/0.1.0.md is missing or empty' \
  "$work/notes" 0.1.0

fixture all 0.0.9 0.0.8 none
expect 'each problem has a line of its own' 1 \
  "release-versions: deploy/env.example names APP_VERSION=0.0.9, not 0.1.0
release-versions: compose.demo.yaml's x-demo-image anchor defaults APP_VERSION to 0.0.8, not 0.1.0
release-versions: docs/releases/0.1.0.md is missing or empty" \
  "$work/all" 0.1.0

expect 'a version that is not X.Y.Z is refused' 2 \
  'usage: release-versions.sh X.Y.Z (a version without its v and without a pre-release part)' \
  "$work/agree" v0.1.0

# The repository's own files, as a tag of the version deploy/env.example names would find them.
version=$(sed -n 's/^APP_VERSION=//p' "$here/../deploy/env.example")
expect "the repository's own files name one version" 0 \
  "release-versions: deploy/env.example, compose.demo.yaml and docs/releases/$version.md name $version" \
  "$(cd "$here/.." && pwd)" "$version"

if [ "$failures" -gt 0 ]; then
  echo "release-versions.test: $failures failed"
  exit 1
fi
echo "release-versions.test: all passed"
