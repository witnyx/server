#!/usr/bin/env bash
# Tests scripts/notice.sh against small jars made here with the JDK's jar tool, and a NOTICE of our own:
#   bash scripts/notice.test.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
jar_tool=${JAVA_HOME:+$JAVA_HOME/bin/}jar
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0
heading="The web app's bundled packages and their licences:"

# The fixture NOTICE. "left-padding" is there so that a longer name never counts as naming left-pad.
export NOTICE_FILE="$work/NOTICE"
cat > "$NOTICE_FILE" <<'EOF'
Witnyx server

Apache License, Version 2.0:
- Spring: spring-core and spring-web
- HikariCP, and jcip-annotations.

Eclipse Distribution License 1.0:
- jakarta.mail-api, and left-padding (a longer name)
EOF

# make_jar NAME FILE...: a jar whose entries are the named files (each holds its own name).
make_jar() {
  local name=$1 file
  shift
  rm -rf "$work/content"
  mkdir -p "$work/content"
  for file in "$@"; do
    mkdir -p "$work/content/$(dirname "$file")"
    printf '%s\n' "$file" > "$work/content/$file"
  done
  (cd "$work/content" && "$jar_tool" cf "$work/$name" .)
}

# expect NAME CODE PATTERN ARGS...: runs notice.sh and checks the exit code and that the output matches PATTERN.
out=
expect() {
  local name=$1 code=$2 pattern=$3 actual
  shift 3
  out=$(bash "$here/notice.sh" "$@" 2>&1)
  actual=$?
  if [ "$actual" = "$code" ] && grep -q -E "$pattern" <<< "$out"; then
    echo "ok   $name"
  else
    echo "FAIL $name"
    printf '  expected: %s /%s/\n  actual:   %s %s\n' "$code" "$pattern" "$actual" "$out"
    failures=$((failures + 1))
  fi
}

# fail NAME WHY: records a failed check that expect cannot make.
fail() {
  echo "FAIL $1"
  printf '  %s\n' "$2"
  failures=$((failures + 1))
}

NAMED="BOOT-INF/lib/spring-core-7.0.10.jar BOOT-INF/lib/spring-web-7.0.10.jar BOOT-INF/lib/HikariCP-7.0.2.jar
  BOOT-INF/lib/jcip-annotations-1.0-1.jar BOOT-INF/lib/jakarta.mail-api-2.1.5.jar BOOT-INF/classes/com/witnyx/A.class"
# shellcheck disable=SC2086 # the list is split on purpose
make_jar good.jar $NAMED
expect 'a jar whose libraries NOTICE names passes' 0 '^notice: NOTICE names every library' check "$work/good.jar"

# shellcheck disable=SC2086 # the list is split on purpose
make_jar extra.jar $NAMED BOOT-INF/lib/left-pad-1.3.0.jar
expect 'a jar with a library NOTICE does not name fails and names it' 1 \
  '^notice: left-pad is not named in NOTICE$' check "$work/extra.jar"
if [ "$(grep -c 'is not named' <<< "$out")" != 1 ]; then
  fail 'a jar with a library NOTICE does not name fails and names it' "one line expected, got: $out"
fi

make_jar ours.jar BOOT-INF/classes/com/witnyx/A.class META-INF/MANIFEST.MF
expect 'check refuses a jar without libraries' 1 'holds no library in BOOT-INF/lib/' check "$work/ours.jar"

printf '# Licenses\n\n## react - 19.3.1 (MIT)\n' > "$work/license.md"
expect 'build writes NOTICE, the heading, then the web licences' 0 'wrote' \
  build "$work/good.jar" "$work/license.md" "$work/OUT"
{ cat "$NOTICE_FILE"; printf '\n%s\n\n' "$heading"; cat "$work/license.md"; } > "$work/expected"
if ! cmp -s "$work/expected" "$work/OUT"; then
  fail 'build writes NOTICE, the heading, then the web licences' "$(diff "$work/expected" "$work/OUT" 2>&1)"
fi

: > "$work/empty.md"
expect 'build refuses an empty web licence file' 1 'empty\.md is missing or empty' \
  build "$work/good.jar" "$work/empty.md" "$work/OUT2"
[ ! -e "$work/OUT2" ] || fail 'build refuses an empty web licence file' "it wrote $work/OUT2"
expect 'build refuses a missing web licence file' 1 'nothing\.md is missing or empty' \
  build "$work/good.jar" "$work/nothing.md" "$work/OUT3"
expect 'build refuses a jar with a library NOTICE does not name' 1 'left-pad is not named in NOTICE' \
  build "$work/extra.jar" "$work/license.md" "$work/OUT4"
[ ! -e "$work/OUT4" ] || fail 'build refuses a jar with a library NOTICE does not name' "it wrote $work/OUT4"
expect 'a wrong call prints the usage' 2 '^usage:' build "$work/good.jar" "$work/license.md"

if [ "$failures" -gt 0 ]; then
  echo "notice.test: $failures failed"
  exit 1
fi
echo "notice.test: all passed"
