#!/usr/bin/env bash
# shellcheck disable=SC2015 # every `A && B || fail ...` is meant: fail runs when either check fails, and fail exits
# Smoke-tests a fresh install of the image WITNYX_IMAGE:APP_VERSION, which must already be on this machine (plan M9d):
#   deploy/smoke-test.sh required   compose.yaml with the five required settings and nothing else
#   deploy/smoke-test.sh example    the same, with deploy/config/application.yml.example copied unchanged
#   deploy/smoke-test.sh demo       compose.demo.yaml as it is
# Each run is a Compose project of its own, witnyx-smoke-<random>, which is taken down with the volumes it made
# however the run ends. It prints "smoke: MODE passed" when every check passed. Otherwise it prints one
# "smoke: FAILED: <what>" line, after the last log lines of migrate and the app once they have started, and exits 1.
# It never prints a password, the upload key or the demo's sign-in code. It needs docker with Compose, curl and
# openssl, and 127.0.0.1:8080 free: compose.yaml's edge network has a fixed subnet, so one such stack runs on a machine
# at a time. CI runs all three modes on every pull request, and the release on both architectures.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
readiness=http://127.0.0.1:8080/actuator/health/readiness
mode=${1:-}
project=
work=
started=
app=
demo_lines=

# The last log lines of migrate and the app, without the demo's sign-in code (never the database's: a failed
# statement there can hold a password), then the one failure line.
fail() {
  if [ -n "$started" ]; then
    echo "smoke: the last log lines of migrate and the app:" >&2
    compose logs --no-color --tail 40 migrate app 2>&1 | grep -v 'demo: sign in with code' >&2 || true
  fi
  echo "smoke: FAILED: $1" >&2
  exit 1
}

# Compose's own progress lines stay out of the output; its errors do not.
compose() {
  if [ "$mode" = demo ]; then
    docker compose --progress quiet -p "$project" -f "$root/compose.demo.yaml" "$@"
  else
    docker compose --progress quiet -p "$project" -f "$work/compose.yaml" --env-file "$work/deploy/.env" "$@"
  fi
}

cleanup() {
  if [ -n "$started" ]; then
    compose down --remove-orphans --volumes --timeout 10 > /dev/null 2>&1 || true
  fi
  if [ "$mode" != demo ] && [ -n "$project" ]; then
    for volume in "$project-db" "$project-artefacts"; do
      if docker volume inspect "$volume" > /dev/null 2>&1; then
        docker volume rm "$volume" > /dev/null 2>&1 \
          || echo "smoke: the volume $volume is left; remove it with docker volume rm $volume" >&2
      fi
    done
  fi
  if [ -n "$work" ]; then rm -rf "$work"; fi
}

case "$#:$mode" in
  1:required | 1:example | 1:demo) ;;
  *) fail "usage: deploy/smoke-test.sh required | example | demo" ;;
esac
[ -n "${WITNYX_IMAGE:-}" ] && [ -n "${APP_VERSION:-}" ] || fail "set WITNYX_IMAGE and APP_VERSION to the image to test"
docker image inspect "$WITNYX_IMAGE:$APP_VERSION" > /dev/null 2>&1 \
  || fail "the image $WITNYX_IMAGE:$APP_VERSION is not on this machine"

# Only this script's settings reach Compose. The caller's own, such as a server's deploy/.env exported in the shell,
# would change what runs, or put the real volumes under the test.
unset COMPOSE_FILE COMPOSE_PROFILES COMPOSE_PROJECT_NAME COMPOSE_ENV_FILES DB_OWNER_PASSWORD DB_APP_PASSWORD \
  WITNYX_DB_VOLUME WITNYX_ARTEFACTS_VOLUME WITNYX_PROXY_VOLUME WITNYX_PUBLIC_HOST WITNYX_ACME_EMAIL \
  WITNYX_GITHUB_TOKEN WITNYX_NVD_API_KEY WITNYX_SMTP_PASSWORD WITNYX_ACK_KEY WITNYX_OIDC_CLIENT_SECRET \
  WITNYX_DEMO_PORT

trap cleanup EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d "${TMPDIR:-/tmp}/witnyx-smoke.XXXXXX") || fail "no temporary folder"
project=witnyx-smoke-$(openssl rand -hex 4) || fail "openssl rand failed"

# Waits up to 300 s for the app's health check to say healthy; a restart fails at once.
wait_until_healthy() {
  local restarts health
  SECONDS=0
  while :; do
    restarts=$(docker inspect -f '{{.RestartCount}}' "$app") || fail "the app's container is gone"
    [ "$restarts" = 0 ] || fail "the app restarted"
    health=$(docker inspect -f '{{.State.Health.Status}}' "$app") || fail "the app's container is gone"
    if [ "$health" = healthy ]; then break; fi
    [ "$SECONDS" -lt 300 ] || fail "the app is not healthy after 300 s"
    sleep 5
  done
  echo "smoke: the app is healthy after $SECONDS s"
}

check_readiness() {
  local status
  status=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "$readiness") \
    || fail "the readiness check could not reach the app"
  [ "$status" = 200 ] || fail "the readiness check answered $status"
}

# Running, and never restarted.
check_running() {
  local service=$1 id state
  id=$(compose ps -aq "$service") && [ -n "$id" ] || fail "the $service has no container"
  state=$(docker inspect -f '{{.State.Status}} {{.RestartCount}}' "$id") || fail "the $service's container is gone"
  case "$state" in
    "running 0") ;;
    running\ *) fail "the $service restarted" ;;
    *) fail "the $service is not running" ;;
  esac
}

# compose.yaml with the five required settings: two throwaway passwords, two throwaway volumes and the image.
smoke_install() {
  local log line tenant service key answer status errors
  mkdir -p "$work/deploy"
  cp "$root/compose.yaml" "$work/"
  cp -R "$root/deploy/config" "$root/deploy/db-init" "$root/deploy/proxy" "$work/deploy/"
  # A checkout may hold the operator's own settings (.gitignore); a fresh install has none.
  rm -f "$work/deploy/config/application.yml" "$work/deploy/config/"*.pem
  if [ "$mode" = example ]; then
    cp "$work/deploy/config/application.yml.example" "$work/deploy/config/application.yml"
  fi
  # Mode 600; the passwords go from openssl straight into the file.
  (
    umask 077
    printf '%s=%s\n' APP_VERSION "$APP_VERSION" WITNYX_IMAGE "$WITNYX_IMAGE" \
      DB_OWNER_PASSWORD "$(openssl rand -hex 32)" DB_APP_PASSWORD "$(openssl rand -hex 32)" \
      WITNYX_DB_VOLUME "$project-db" WITNYX_ARTEFACTS_VOLUME "$project-artefacts" > "$work/deploy/.env"
  )
  { grep -Eqx 'DB_OWNER_PASSWORD=[0-9a-f]{64}' "$work/deploy/.env" \
    && grep -Eqx 'DB_APP_PASSWORD=[0-9a-f]{64}' "$work/deploy/.env"; } || fail "openssl made no passwords"
  { docker volume create "$project-db" > /dev/null && docker volume create "$project-artefacts" > /dev/null; } \
    || fail "the volumes could not be created"

  started=1
  compose up -d --quiet-pull || fail "docker compose up failed"
  app=$(compose ps -aq app) && [ -n "$app" ] || fail "the app has no container"
  wait_until_healthy
  check_readiness
  [ "$(compose ps -a --format '{{.State}} {{.ExitCode}}' migrate)" = "exited 0" ] \
    || fail "migrate did not exit with 0"

  # Plan M9d's Decision 5: what a fresh install leaves off, said once at start.
  log=$(docker logs "$app" 2>&1) || fail "the app's log cannot be read"
  for line in \
    "web: off (witnyx.web.enabled is false); every address but the upload, the acknowledge links and the health check answers 404" \
    "alerts: off (witnyx.alerts.enabled is false); no alert email goes out" \
    "anchor: no primary timestamp provider configured" \
    "ledger: no GitHub token (WITNYX_GITHUB_TOKEN); the history imports stay under GitHub's 60 requests an hour and take days"; do
    printf '%s\n' "$log" | grep -F -- "$line" > /dev/null || fail "the app did not log: $line"
  done
  printf '%s\n' "$log" | grep -E -- \
    '(^|: )ledger: no NVD API key \(WITNYX_NVD_API_KEY\); NVD is asked once every [0-9]+([.][0-9]+)? seconds$' \
    > /dev/null || fail "the app did not log: ledger: no NVD API key (WITNYX_NVD_API_KEY); NVD is asked once every <n> seconds"
  echo "smoke: migrate exited with 0, and the app logged the five lines of what is off"

  sleep 60
  check_running app
  check_running db
  echo "smoke: the app and the database ran 60 s more without a restart"

  # A tenant, a service and an upload key, as an operator makes them. The key goes into a variable only.
  tenant=$(compose run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app tenant-create smoke \
    | awk '$1 == "tenant" {print $2}') && [ -n "$tenant" ] || fail "tenant-create made no tenant"
  service=$(compose run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app service-create "$tenant" smoke \
    | awk '$1 == "service" {print $2}') && [ -n "$service" ] || fail "service-create made no service"
  key=$(compose run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app key-create "$tenant" "$service" \
    | awk '$1 == "key" {print $2}') && [ -n "$key" ] || fail "key-create made no key"
  # printf is the shell's own, so the key is in no process list; curl reads the header from standard input.
  answer=$(printf 'Authorization: Bearer %s\n' "$key" | curl -sS -w '\n%{http_code}' -H @- \
    --form-string 'metadata={"uploadVersion":1,"environment":"smoke","event":"deploy"}' \
    -F "sbom=@$root/src/test/resources/sbom/cyclonedx-small.json" http://127.0.0.1:8080/api/v1/deploys) \
    || fail "the upload could not reach the app"
  unset key
  status=${answer##*$'\n'}
  [ "$status" = 201 ] || fail "the upload was answered $status"
  case "$answer" in
    *'"components":3,'*|*'"components":3}'*) ;;
    *) fail "the upload's answer does not count 3 components" ;;
  esac
  echo "smoke: an upload with a new key was answered 201, with 3 components"

  # For information only: the app reaches live feeds, which can fail.
  errors=$(docker logs "$app" 2>&1 | grep -c ' ERROR ' || true)
  echo "smoke: the app's log holds $errors ERROR lines (information only: the app reaches live feeds, which can fail)"
}

# The number of the first line of $demo_lines that matches the extended regular expression $1, or nothing.
first_line() {
  printf '%s\n' "$demo_lines" | awk -v pattern="$1" 'n == 0 && $0 ~ pattern { n = NR } END { if (n) print n }'
}

# compose.demo.yaml as it is: it seeds its sample, says where it is and logs a sign-in code, which stays unread here.
smoke_demo() {
  local seeded ready code last numbers open exploited
  started=1
  compose up -d --quiet-pull || fail "docker compose up failed"
  app=$(compose ps -aq app) && [ -n "$app" ] || fail "the app has no container"
  SECONDS=0
  until docker logs "$app" 2>&1 | grep -E 'demo: sign in with code [2-9a-km-np-z]{24}$' > /dev/null; do
    [ "$(docker inspect -f '{{.State.Status}}' "$app")" = running ] || fail "the demo's app stopped"
    [ "$SECONDS" -lt 300 ] || fail "the demo logged no sign-in code within 300 s"
    sleep 5
  done
  echo "smoke: the demo logged its sign-in code after $SECONDS s"

  # Every demo: line, the code replaced with <code>, so that this script never holds it.
  demo_lines=$(docker logs "$app" 2>&1 | grep -o 'demo: .*' | sed -E 's/^(demo: sign in with code) .*$/\1 <code>/') \
    || fail "the app's log cannot be read"
  seeded=$(first_line '^demo: seeded 3 deploys of petclinic: [0-9]+ open findings, [0-9]+ of them known exploited$')
  ready=$(first_line '^demo: ready at http://127[.]0[.]0[.]1:8080$')
  code=$(first_line '^demo: sign in with code <code>$')
  last=$(printf '%s\n' "$demo_lines" | awk 'END { print NR }')
  [ -n "$seeded" ] || fail "the demo did not log that it seeded 3 deploys of petclinic"
  [ -n "$ready" ] && [ "$ready" -gt "$seeded" ] \
    || fail "the demo did not log that it is ready at http://127.0.0.1:8080 after seeding"
  [ "$code" = "$last" ] && [ "$code" -gt "$ready" ] || fail "the sign-in code is not the demo's last line"
  [ -z "$(first_line '^demo: no recorded answer')" ] || fail "the demo asked for an answer its recording does not hold"
  numbers=$(printf '%s\n' "$demo_lines" | sed -n -E \
    's/^demo: seeded 3 deploys of petclinic: ([0-9]+) open findings, ([0-9]+) of them known exploited$/\1 \2/p')
  open=${numbers% *}
  exploited=${numbers#* }
  [ "$exploited" -le "$open" ] || fail "the demo counts more known exploited findings than open ones"
  check_readiness
  echo "smoke: the demo seeded 3 deploys ($open open findings, $exploited known exploited) and is ready"
}

case "$mode" in
  demo) smoke_demo ;;
  *) smoke_install ;;
esac
echo "smoke: $mode passed"
