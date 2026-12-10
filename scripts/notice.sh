#!/usr/bin/env bash
# The licence notices that ship in the server's image and beside each release (plan M9d, Task 3).
#   scripts/notice.sh check JAR                    fails when NOTICE does not name a library of the jar's BOOT-INF/lib/
#   scripts/notice.sh build JAR WEB_LICENCES OUT   runs check, then writes OUT: NOTICE, a heading line, then
#                                                  WEB_LICENCES, the web app's bundled packages and their licences
#                                                  (web/dist/.vite/license.md, which Vite writes)
# A library is named by its jar's name without the version: BOOT-INF/lib/spring-core-7.0.10.jar is spring-core.
# NOTICE_FILE names the notice to read (default: the repository's NOTICE). It needs the JDK's jar tool
# ($JAVA_HOME/bin/jar, or jar on the PATH).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
notice=${NOTICE_FILE:-$root/NOTICE}
jar_tool=${JAVA_HOME:+$JAVA_HOME/bin/}jar
heading="The web app's bundled packages and their licences:"

usage() {
  echo "usage: notice.sh check JAR | notice.sh build JAR WEB_LICENCES OUT" >&2
  exit 2
}

# The libraries' names, once each: BOOT-INF/lib/<name>-<version>.jar, where the version starts at the first "-"
# followed by a digit (jcip-annotations-1.0-1.jar is jcip-annotations).
library_names() {
  "$jar_tool" tf "$1" | sed -n 's:^BOOT-INF/lib/\([^/]*\)\.jar$:\1:p' | sed 's/-[0-9].*$//' | sort -u
}

# A name as an extended regular expression that matches only itself.
literal() { printf '%s' "$1" | sed 's/[][\.*^$+?(){}|]/\\&/g'; }

check() {
  local jar=$1 names name missing=0
  if [ ! -s "$notice" ]; then
    echo "notice: $notice is missing or empty" >&2
    exit 1
  fi
  names=$(library_names "$jar")
  if [ -z "$names" ]; then
    echo "notice: $jar holds no library in BOOT-INF/lib/; is it the server's jar?" >&2
    exit 1
  fi
  for name in $names; do
    # The whole name: not part of a longer one (spring-core is not named by spring-core-x), and a sentence's
    # full stop may follow it.
    if ! grep -q -E "(^|[^A-Za-z0-9_.-])$(literal "$name")([^A-Za-z0-9_.-]|[.]([^A-Za-z0-9_-]|\$)|\$)" "$notice"; then
      echo "notice: $name is not named in NOTICE" >&2
      missing=$((missing + 1))
    fi
  done
  if [ "$missing" -gt 0 ]; then exit 1; fi
  echo "notice: NOTICE names every library in BOOT-INF/lib/ ($(printf '%s\n' "$names" | wc -l | tr -d ' ') names)"
}

build() {
  local jar=$1 web=$2 out=$3
  check "$jar"
  if [ ! -s "$web" ]; then
    echo "notice: $web is missing or empty; build the web app first (pnpm --dir web run build)" >&2
    exit 1
  fi
  { cat "$notice"; printf '\n%s\n\n' "$heading"; cat "$web"; } > "$out"
  echo "notice: wrote $out"
}

case "${1:-}" in
  check) [ $# -eq 2 ] || usage; check "$2" ;;
  build) [ $# -eq 4 ] || usage; build "$2" "$3" "$4" ;;
  *) usage ;;
esac
