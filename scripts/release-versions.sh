#!/usr/bin/env bash
# Checks that the repository names the version a tag releases (plan M9d, Decisions 2 and 4), before release.yml builds:
#   scripts/release-versions.sh X.Y.Z
# deploy/env.example must have the line APP_VERSION=X.Y.Z, compose.demo.yaml's x-demo-image anchor must default
# APP_VERSION to X.Y.Z, and docs/releases/X.Y.Z.md must exist and hold something. It prints one line per problem and
# exits 1, or one line saying the three agree and exits 0. A rehearsal checks the version it rehearses: release.yml
# passes 0.1.0 for the tag v0.1.0-rc.1. ROOT names the repository to read (default: this script's own).
set -euo pipefail

root=${ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
version=${1:-}
if [ $# -ne 1 ] || ! [[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo "usage: release-versions.sh X.Y.Z (a version without its v and without a pre-release part)" >&2
  exit 2
fi

problems=0
problem() {
  echo "release-versions: $1" >&2
  problems=$((problems + 1))
}

# Every APP_VERSION line, joined with commas, so that a second one shows too.
if [ ! -f "$root/deploy/env.example" ]; then
  problem "deploy/env.example is missing"
else
  named=$(sed -n 's/^APP_VERSION=//p' "$root/deploy/env.example" | paste -s -d , -)
  if [ -z "$named" ]; then
    problem "deploy/env.example names no APP_VERSION, not $version"
  elif [ "$named" != "$version" ]; then
    problem "deploy/env.example names APP_VERSION=$named, not $version"
  fi
fi

# The anchor's image line: the first "image:" line after "x-demo-image:", before the next top-level key.
if [ ! -f "$root/compose.demo.yaml" ]; then
  problem "compose.demo.yaml is missing"
else
  # shellcheck disable=SC2016 # the ${...} is Compose's, matched as text
  default=$(awk '/^x-demo-image:/ { anchor = 1; next }
                 anchor && /^[^[:space:]#]/ { exit }
                 anchor && /^[[:space:]]+image:/ { print; exit }' "$root/compose.demo.yaml" \
    | sed -n 's/.*\${APP_VERSION:-\([^}]*\)}.*/\1/p')
  if [ -z "$default" ]; then
    problem "compose.demo.yaml's x-demo-image anchor gives APP_VERSION no default, not $version"
  elif [ "$default" != "$version" ]; then
    problem "compose.demo.yaml's x-demo-image anchor defaults APP_VERSION to $default, not $version"
  fi
fi

if [ ! -s "$root/docs/releases/$version.md" ]; then
  problem "docs/releases/$version.md is missing or empty"
fi

if [ "$problems" -gt 0 ]; then exit 1; fi
echo "release-versions: deploy/env.example, compose.demo.yaml and docs/releases/$version.md name $version"
