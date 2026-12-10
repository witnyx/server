#!/usr/bin/env bash
# Tests scripts/mvn-retry.sh with a stand-in mvn: bash scripts/mvn-retry.test.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"
failures=0

# The stand-in mvn reads one outcome per run from $work/plan (ok, download, metadata, import, test or warned-test),
# counts its runs in $work/runs and keeps the arguments of each run, one per line, in $work/args.N, and those of the
# last run in $work/args. import is CI's first failure on HTTP 429 (run 47354715146); warned-test is a failing test in
# a run where Maven retried a download itself and then got it.
cat > "$work/bin/mvn" <<'EOF'
#!/usr/bin/env bash
runs=$(( $(cat "$STUB/runs" 2>/dev/null || echo 0) + 1 ))
echo "$runs" > "$STUB/runs"
printf '%s\n' "$@" > "$STUB/args"
printf '%s\n' "$@" > "$STUB/args.$runs"
case "$(sed -n "${runs}p" "$STUB/plan")" in
  ok) echo "[INFO] BUILD SUCCESS"; exit 0 ;;
  download) echo "[ERROR] Could not transfer artifact org.example:x:jar:1 from/to central (https://repo.maven.apache.org/maven2): Read timed out"; exit 1 ;;
  metadata) echo "[ERROR] Could not transfer metadata org.example:x/maven-metadata.xml from/to central: status code: 429"; exit 1 ;;
  import) echo "[ERROR] Non-resolvable import POM: The following artifacts could not be resolved: org.example:bom:pom:1 (absent): Could not transfer artifact org.example:bom:pom:1 from/to central (https://repo.maven.apache.org/maven2): HTTP Status: 429 @ line 62, column 19"; exit 1 ;;
  test) echo "[ERROR] Tests run: 3, Failures: 1"; exit 1 ;;
  warned-test)
    echo "[WARNING] Could not transfer metadata /.meta/prefixes.txt from/to central (https://repo.maven.apache.org/maven2): HTTP Status: 429"
    echo "[ERROR] Tests run: 3, Failures: 1"
    exit 1 ;;
  *) echo "mvn stand-in: no outcome for run $runs"; exit 3 ;;
esac
EOF
chmod +x "$work/bin/mvn"

# expect NAME CODE RUNS PLAN...: runs the wrapper against PLAN and compares its exit code and how often mvn ran.
expect() {
  local name=$1 code=$2 runs=$3 actual actual_runs
  shift 3
  printf '%s\n' "$@" > "$work/plan"
  rm -f "$work/runs"
  STUB="$work" MVN_RETRY_WAIT=0 MVN_TRIES=3 PATH="$work/bin:$PATH" bash "$here/mvn-retry.sh" -B verify > "$work/out" 2>&1
  actual=$?
  actual_runs=$(cat "$work/runs")
  if [ "$actual" = "$code" ] && [ "$actual_runs" = "$runs" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name"
    printf '  expected: exit %s after %s runs\n  actual:   exit %s after %s runs\n' "$code" "$runs" "$actual" "$actual_runs"
    sed 's/^/  | /' "$work/out"
    failures=$((failures + 1))
  fi
}

expect 'a build that passes runs once' 0 1 ok
expect 'a failed download runs Maven again' 0 2 download ok
expect 'a failed metadata download runs Maven again' 0 3 metadata download ok
expect 'an import POM that failed to download runs Maven again' 0 2 import ok
expect 'a failing test is not run again' 1 1 test ok
expect 'a failing test is not run again after a warning about a download' 1 1 warned-test ok
expect 'a test that fails after a failed download is not run a third time' 1 2 download test ok
expect 'downloads that keep failing stop after MVN_TRIES runs' 1 3 download download download ok

printf '%s\n' ok > "$work/plan"
rm -f "$work/runs"
STUB="$work" PATH="$work/bin:$PATH" bash "$here/mvn-retry.sh" -B -q "-DnewVersion=1.2.3 rc" "-Dtest=A,B" > /dev/null 2>&1
if [ "$(cat "$work/args")" = "$(printf '%s\n' -B -q "-DnewVersion=1.2.3 rc" "-Dtest=A,B")" ]; then
  echo "ok   the arguments reach mvn unchanged"
else
  echo "FAIL the arguments reach mvn unchanged"
  sed 's/^/  | /' "$work/args"
  failures=$((failures + 1))
fi

# Maven Central first; once a download failed there, Google's mirror of it (scripts/maven-central-mirror.xml).
printf '%s\n' download download ok > "$work/plan"
rm -f "$work/runs" "$work"/args.*
STUB="$work" MVN_RETRY_WAIT=0 PATH="$work/bin:$PATH" bash "$here/mvn-retry.sh" -B verify > /dev/null 2>&1
mirror=$(printf '%s\n' -gs "$here/maven-central-mirror.xml" -B verify)
if [ "$(cat "$work/args.1")" = "$(printf '%s\n' -B verify)" ] &&
   [ "$(cat "$work/args.2")" = "$mirror" ] && [ "$(cat "$work/args.3")" = "$mirror" ]; then
  echo "ok   the first run uses Maven Central, and the runs after a failed download Google's mirror of it"
else
  echo "FAIL the first run uses Maven Central, and the runs after a failed download Google's mirror of it"
  for run in 1 2 3; do echo "  run $run:"; sed 's/^/  | /' "$work/args.$run" 2>/dev/null; done
  failures=$((failures + 1))
fi

if grep -q '<mirrorOf>central</mirrorOf>' "$here/maven-central-mirror.xml" &&
   grep -q '<url>https://maven-central.storage-download.googleapis.com/maven2/</url>' "$here/maven-central-mirror.xml"; then
  echo "ok   the mirror settings send Maven Central's requests to Google's mirror"
else
  echo "FAIL the mirror settings send Maven Central's requests to Google's mirror"
  failures=$((failures + 1))
fi

printf '%s\n' download ok > "$work/plan"
rm -f "$work/runs"
out=$(STUB="$work" MVN_RETRY_WAIT=0 PATH="$work/bin:$PATH" bash "$here/mvn-retry.sh" -B verify 2>&1)
if grep -q 'Could not transfer artifact' <<< "$out" &&
   grep -q '^mvn-retry: Maven failed on a download in run 1 of 3; running it again in 0 s through Google.s mirror of Maven Central$' <<< "$out" &&
   grep -q 'BUILD SUCCESS' <<< "$out"; then
  echo "ok   the log keeps Maven's output and says why Maven runs again"
else
  echo "FAIL the log keeps Maven's output and says why Maven runs again"
  printf '%s\n' "$out" | sed 's/^/  | /'
  failures=$((failures + 1))
fi

if [ "$failures" -gt 0 ]; then
  echo "mvn-retry.test: $failures failed"
  exit 1
fi
echo "mvn-retry.test: all passed"
