#!/bin/sh
# Makes or replaces the Secrets and the settings of the hosted service on the cluster (plan K1, ruling R10), from
# files on the owner's Mac. The owner runs it in their own terminal; an agent never reads or prints SECRETS_ENV.
#
#   deploy/k8s/secrets.sh SECRETS_ENV CONFIG_DIR [BACKUP_KEY BACKUP_KNOWN_HOSTS]
#
#   SECRETS_ENV            the values, as in deploy/k8s/secrets.env.example: one KEY=value per line, the value exactly as
#                          written. deploy/k8s/secrets.env, which git ignores, is the place for it.
#   CONFIG_DIR             the owner's settings folder, as deploy/config is under compose: application.yml and the trust
#                          files it names. Every file in it that does not start with a dot goes into app-config; an empty
#                          folder keeps the defaults.
#   BACKUP_KEY BACKUP_KNOWN_HOSTS
#                          the backup's SSH private key and the storage's host key, a known_hosts line. With them, and
#                          BACKUP_DESTINATION and BACKUP_PORT from SECRETS_ENV, it makes backup-target too; without them,
#                          it leaves backup-target as it is.
#   WITNYX_NAMESPACE  the namespace (default witnyx), which it makes if it does not exist
#
# Objects: the Secrets db-owner (DB_OWNER_PASSWORD), db-app (DB_APP_PASSWORD), app-secrets (the five optional keys)
# and backup-target (id_ed25519, known_hosts, BACKUP_DESTINATION, BACKUP_PORT), and the ConfigMap app-config.
#
# It refuses a line that is not KEY=value, a key it does not know, a key given twice, a value in quotes or with a
# carriage return, and a file without both database passwords; it names only the line's number. It never prints a
# value: each object goes from kubectl create --dry-run=client -o yaml through a pipe into kubectl apply, which prints
# only the object's name. The apply is server-side, so no copy of the values goes into the object's last-applied
# annotation. The values pass through files in a private temporary folder, which it removes, also on failure.
# A running pod reads a changed Secret or setting at its next start, and the database keeps the passwords it was
# started with first.
set -eu
. "$(dirname "$0")/lib.sh"
require_kubeconfig

OWNER_KEYS="DB_OWNER_PASSWORD"
APP_KEYS="DB_APP_PASSWORD"
APP_SECRET_KEYS="WITNYX_GITHUB_TOKEN WITNYX_NVD_API_KEY WITNYX_SMTP_PASSWORD WITNYX_ACK_KEY WITNYX_OIDC_CLIENT_SECRET"
BACKUP_KEYS="BACKUP_DESTINATION BACKUP_PORT"

[ "$#" -eq 2 ] || [ "$#" -eq 4 ] \
    || fail "usage: deploy/k8s/secrets.sh SECRETS_ENV CONFIG_DIR [BACKUP_KEY BACKUP_KNOWN_HOSTS]"
ENV_FILE=$1
CONFIG_DIR=$2
BACKUP_KEY=${3:-}
BACKUP_KNOWN_HOSTS=${4:-}
[ -f "$ENV_FILE" ] || fail "no file $ENV_FILE"
[ -d "$CONFIG_DIR" ] || fail "no folder $CONFIG_DIR"
if [ -n "$BACKUP_KEY" ]; then
    [ -f "$BACKUP_KEY" ] || fail "no file $BACKUP_KEY"
    [ -f "$BACKUP_KNOWN_HOSTS" ] || fail "no file $BACKUP_KNOWN_HOSTS"
    [ "$(head -n 1 "$BACKUP_KEY")" = "-----BEGIN OPENSSH PRIVATE KEY-----" ] \
        || fail "BACKUP_KEY is not an OpenSSH private key"
fi
NS=$(namespace)

umask 077
WORK=$(mktemp -d "${TMPDIR:-/tmp}/witnyx-secrets.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
trap 'rm -rf "$WORK"; exit 129' HUP
trap 'rm -rf "$WORK"; exit 130' INT
trap 'rm -rf "$WORK"; exit 143' TERM
: > "$WORK/db-owner.env"
: > "$WORK/db-app.env"
: > "$WORK/app-secrets.env"
: > "$WORK/backup-target.env"

# The object a key of SECRETS_ENV goes into, or nothing for a key this script does not know.
object_of() {
    case " $OWNER_KEYS " in *" $1 "*) echo db-owner; return ;; esac
    case " $APP_KEYS " in *" $1 "*) echo db-app; return ;; esac
    case " $APP_SECRET_KEYS " in *" $1 "*) echo app-secrets; return ;; esac
    case " $BACKUP_KEYS " in *" $1 "*) echo backup-target; return ;; esac
}

CR=$(printf '\r')
SEEN=" "
number=0
while IFS= read -r line || [ -n "$line" ]; do
    number=$((number + 1))
    case "$line" in
        "" | "#"*) continue ;;
    esac
    key=${line%%=*}
    [ "$key" != "$line" ] || fail "line $number of SECRETS_ENV is not KEY=value"
    object=$(object_of "$key")
    [ -n "$object" ] || fail "line $number of SECRETS_ENV has a key that secrets.sh does not know"
    case "$SEEN" in *" $key "*) fail "line $number of SECRETS_ENV gives a key a second time" ;; esac
    SEEN="$SEEN$key "
    case "$line" in *"$CR") fail "line $number of SECRETS_ENV ends with a carriage return: save it with Unix line ends" ;; esac
    case "${line#*=}" in \"* | \'*) fail "line $number of SECRETS_ENV has a value in quotes: write it without them" ;; esac
    printf '%s\n' "$line" >> "$WORK/$object.env"
done < "$ENV_FILE"
grep -q '^DB_OWNER_PASSWORD=.' "$WORK/db-owner.env" || fail "SECRETS_ENV must set DB_OWNER_PASSWORD"
grep -q '^DB_APP_PASSWORD=.' "$WORK/db-app.env" || fail "SECRETS_ENV must set DB_APP_PASSWORD"
if [ -n "$BACKUP_KEY" ]; then
    # The shapes backup.sh checks at each run, checked now.
    grep -Eq '^BACKUP_DESTINATION=[A-Za-z0-9].*@[A-Za-z0-9]' "$WORK/backup-target.env" \
        || fail "SECRETS_ENV must set BACKUP_DESTINATION to the storage's user@host"
    grep -Eq '^BACKUP_PORT=[0-9]+$' "$WORK/backup-target.env" \
        || fail "SECRETS_ENV must set BACKUP_PORT to the storage's SSH port"
fi

# Reads a manifest, labels it as part of the service and applies it on the server's side.
apply() {
    kubectl label --local -f - app.kubernetes.io/part-of=witnyx -o yaml \
        | kubectl -n "$NS" apply --server-side --field-manager=witnyx-secrets --force-conflicts -f -
}

kubectl apply -f - <<EOF
apiVersion: v1
kind: Namespace
metadata:
  name: $NS
  labels:
    app.kubernetes.io/part-of: witnyx
EOF
for object in db-owner db-app app-secrets; do
    kubectl create secret generic "$object" --from-env-file="$WORK/$object.env" --dry-run=client -o yaml | apply
done
if [ -n "$BACKUP_KEY" ]; then
    # kubectl takes no env file beside files, so each value goes into a file of its own, without a line end.
    for key in $BACKUP_KEYS; do
        sed -n "s/^$key=//p" "$WORK/backup-target.env" | tr -d '\n' > "$WORK/$key"
    done
    kubectl create secret generic backup-target --from-file=id_ed25519="$BACKUP_KEY" \
        --from-file=known_hosts="$BACKUP_KNOWN_HOSTS" --from-file=BACKUP_DESTINATION="$WORK/BACKUP_DESTINATION" \
        --from-file=BACKUP_PORT="$WORK/BACKUP_PORT" --dry-run=client -o yaml | apply
else
    echo "secrets: backup-target left as it is: no BACKUP_KEY and BACKUP_KNOWN_HOSTS given"
fi

# Every file of the settings folder, the hidden ones (such as the Finder's .DS_Store) aside.
set --
for file in "$CONFIG_DIR"/*; do
    [ -f "$file" ] || continue
    set -- "$@" "--from-file=$file"
done
kubectl create configmap app-config "$@" --dry-run=client -o yaml | apply
if [ "$#" -eq 0 ]; then
    echo "secrets: app-config holds no file: the defaults hold"
else
    echo "secrets: app-config holds$(for file in "$CONFIG_DIR"/*; do [ ! -f "$file" ] || printf ' %s' "${file##*/}"; done)"
fi
echo "secrets: done in the namespace $NS; a running pod reads them at its next start"
