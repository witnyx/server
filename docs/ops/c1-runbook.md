# Runbook: put the archiver and anchors into service (plan C1)

> History: this runbook is how the hosted service at witnyx.dev was planned to run (plan C1). It is not the guide for your own server: see [docs/self-host.md](../self-host.md). Its commands, names and counts are as of that plan; the code and its tests are the reference.

The owner does these steps; an agent may prepare commands but never creates accounts, pays, or enters credentials. Everything runs on one VM, with exactly one application instance (ruling 13).

`CLOUD-CHECKOUT` stands for your checkout of this repository on your Mac.

## 0. Decisions needed first

| Decision | Spec reference | Default if undecided |
|---|---|---|
| Hosting provider and region | k3s spec, D11 | Hetzner Cloud, Helsinki in Finland (`hel1`): the owner's choice of 2026-11-29 (the hosting study had recommended Germany) |
| Interim timestamp provider | ruling 9 | None: the archiver runs, anchors wait. Pick a free public RFC 3161 service after reading its terms, `qualified: false` |
| Fallback timestamp provider | ruling 8 | None; add one once a second service's terms are checked |

## 1. Create the server (owner, in the provider's console)

1. Create a server in Helsinki (`hel1`): Ubuntu 24.04, x86 (amd64), at least 2 vCPU and 4 GB RAM, 40 GB disk.
2. Turn on the provider's daily backups for the server.
3. Add your SSH public key. Do not set a root password.
4. Add a firewall: allow inbound TCP 22 from your own IP address only. Allow nothing else inbound. C1 serves no public traffic.

## 2. Install Docker on the server

```bash
ssh root@SERVER 'apt-get update && apt-get install -y ca-certificates curl && install -m 0755 -d /etc/apt/keyrings && curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc && chmod a+r /etc/apt/keyrings/docker.asc && echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable" > /etc/apt/sources.list.d/docker.list && apt-get update && apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin'
```

Check: `ssh root@SERVER docker version` prints a server version.

## 3. Build the image on your Mac and copy it over

The server is amd64 and your Mac is ARM, so build for amd64:

```bash
cd CLOUD-CHECKOUT
mvn -o -q verify
docker buildx build --platform linux/amd64 -t witnyx-cloud:c1 --load .
docker save witnyx-cloud:c1 | gzip | ssh root@SERVER 'gunzip | docker load'
```

Check: `ssh root@SERVER docker image ls witnyx-cloud` lists tag `c1`.

## 4. Copy the deployment files and set secrets

```bash
ssh root@SERVER 'mkdir -p /opt/witnyx/deploy/config'
scp compose.yaml root@SERVER:/opt/witnyx/
scp -r deploy/db-init root@SERVER:/opt/witnyx/deploy/
scp deploy/env.example root@SERVER:/opt/witnyx/deploy/
scp deploy/config/application.yml.example root@SERVER:/opt/witnyx/deploy/config/
ssh root@SERVER 'cd /opt/witnyx && cp deploy/env.example deploy/.env && chmod 600 deploy/.env'
```

These explicit copies mean no local `.env` or config file can travel to the server.

Create the two volumes that hold the evidence, once, before the first start. They are external to compose, so compose never deletes them, not even with `docker compose down -v`:

```bash
ssh root@SERVER 'docker volume create witnyx-db-data && docker volume create witnyx-artefacts'
```

The names must match `WITNYX_DB_VOLUME` and `WITNYX_ARTEFACTS_VOLUME` in `deploy/.env` (the example file has them).

Then edit `/opt/witnyx/deploy/.env` on the server. Set each password to the output of `openssl rand -hex 32` (a different one for each). Keep `APP_VERSION=c1`.

## 5. Configure the timestamp provider (when chosen)

```bash
ssh root@SERVER 'cd /opt/witnyx && cp deploy/config/application.yml.example deploy/config/application.yml'
```

Edit `deploy/config/application.yml` on the server:
1. Replace the placeholder name and URL with the provider you chose.
2. Keep `qualified: false` until a qualified provider is contracted.
3. Download the provider's CA certificate bundle (PEM) from its website into `deploy/config/<name>.pem`, and point `trust-pem` at `/etc/witnyx/<name>.pem`. Run `chmod 644` on the PEM file: the app runs as UID 10001 and the mount is read-only.
   - Tokens are then checked against that bundle.
   - A copy is stored with every anchor, so the anchor can still be verified after the file changes.
   - `trust-pem` is required. Without it, a token would be checked only against the certificate it carries, so anyone on the network path to a plain-http provider could forge one. When one is missing, the app does not start: its `APPLICATION FAILED TO START` report gives the reason `witnyx.anchor.providers: provider <name> needs trust-pem`.
4. Remove the placeholder fallback lines, unless you configure a real fallback the same way. Give every provider a `trust-pem`, the fallbacks included.

`trust-pem` files are read once, at start-up. After replacing one, restart the app: `docker compose --env-file deploy/.env restart app`. Anchors made earlier keep the bundle they were checked with.

Without this file the archiver still runs; anchors wait, and the log says `anchor: no primary timestamp provider configured`.

## 6. Start

Every `docker compose` command on the server names `--env-file deploy/.env`. Without it, `up` refuses to run (`required variable APP_VERSION is missing a value`), and the other commands warn about unset variables.

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env up -d && docker compose --env-file deploy/.env ps'
```

Expected: `db` is `healthy` and `app` is `running`. A one-shot `migrate` service runs first, with the owner's credentials, applies the database migrations and exits with code 0 (`docker compose --env-file deploy/.env ps -a` shows it as exited). The long-running `app` never holds the owner's password.

## 7. Check it works

The archiver runs once at start-up, then at 01:15, 07:15, 13:15 and 19:15 UTC. Anchors run at twenty past every hour, so a snapshot is anchored about five minutes after it is taken.

```bash
ssh root@SERVER 'curl -s http://127.0.0.1:8080/actuator/health'
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -c "SELECT seq, type, recorded_at FROM evidence_entries ORDER BY recorded_at DESC LIMIT 5"'
```

Expected: health `{"status":"UP",...}`; two `source_snapshot` rows (one per source) within a minute of start-up. If a row is `source_unavailable`, read its `canonical` column: the `failure` field names the cause.

Check that the newest snapshots passed validation:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx' <<'SQL'
SELECT seq, recorded_at,
       canonical::jsonb->'subject'->>'source'     AS source,
       canonical::jsonb->'subject'->>'validation' AS validation
FROM evidence_entries
WHERE type = 'source_snapshot'
ORDER BY recorded_at DESC
LIMIT 2;
SQL
```

Expected: `validation` is `ok` on both rows. `invalid: <reason>` means the feed was fetched but is not the expected shape (ruling 11); its bytes are still stored. Find out why before relying on that source.

Check that the server clock is synchronised, since every `recorded_at` comes from it (spec section 6.1):

```bash
ssh root@SERVER timedatectl show -p NTPSynchronized
```

Expected: `NTPSynchronized=yes`. If it says `no`, run `ssh root@SERVER timedatectl set-ntp true`, wait a minute and check again.

After the next twenty past the hour (with a provider configured):

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -c "SELECT id, created_at, provider, qualified, gen_time, tree_size FROM anchors ORDER BY id DESC LIMIT 3"'
```

Expected: one row per hour in which something changed.

### 7a. Check the first anchor's token with OpenSSL (once)

Once the first anchor exists, check its token outside the application, with OpenSSL. Every value comes from the anchor's row in `anchors`:
- `root` is the `-digest`: the token's message imprint is exactly the 32 bytes of the Merkle root.
- `token_sha256` names the token (DER) and `trust_sha256` names the trust bundle (PEM) the token was checked against. Both are files in the artefacts volume.
- `gen_time`, as Unix seconds, is the `-attime`.

An artefact named by the SHA-256 `h` is at `sha256/<first 2 characters of h>/<next 2 characters of h>/<h>` in the volume, which the app container mounts at `/var/lib/witnyx/artefacts`. For example, `9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08` is at `/var/lib/witnyx/artefacts/sha256/9f/86/9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08`.

`-attime` matters because certificates expire. Without it, OpenSSL checks the provider's certificates at the current time, so a correct token fails once they expire. With it, OpenSSL checks them at `gen_time`, the moment of signing.

```bash
ssh root@SERVER 'bash -s' <<'EOF'
set -eu
cd /opt/witnyx
read -r ID ROOT TOKEN TRUST GENTIME <<<"$(docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -At -F ' ' -c "SELECT id, root, token_sha256, coalesce(trust_sha256, 'none'), floor(extract(epoch FROM gen_time))::bigint FROM anchors ORDER BY id LIMIT 1" </dev/null)"
[ -n "$ID" ] || { echo "no anchor yet"; exit 1; }
[ "$TRUST" != none ] || { echo "anchor $ID has no trust bundle: give its provider a trust-pem (step 5)"; exit 1; }
echo "anchor $ID: root $ROOT, token $TOKEN, trust $TRUST, gen_time $GENTIME"
artefact() { echo "/var/lib/witnyx/artefacts/sha256/${1:0:2}/${1:2:2}/$1"; }
mkdir -p /root/anchor-check
docker compose --env-file deploy/.env cp "app:$(artefact "$TOKEN")" /root/anchor-check/token.der
docker compose --env-file deploy/.env cp "app:$(artefact "$TRUST")" /root/anchor-check/trust.pem
cd /root/anchor-check
echo "$TOKEN  token.der" | sha256sum -c -
echo "$TRUST  trust.pem" | sha256sum -c -
openssl ts -verify -digest "$ROOT" -token_in -in token.der -CAfile trust.pem -attime "$GENTIME"
EOF
```

Expected: `token.der: OK`, `trust.pem: OK`, then `Verification: OK`. Any other result means the anchor cannot be trusted as it stands: stop and find out why before going further.

## 8. Upgrade to a new build

Before the first real upgrade, rehearse one with a re-tagged copy of the image that is already running. Only the tag changes, so anything that goes wrong is in the procedure, not in the build:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker tag witnyx-cloud:c1 witnyx-cloud:c1-dryrun && sed -i "s/^APP_VERSION=.*/APP_VERSION=c1-dryrun/" deploy/.env && docker compose --env-file deploy/.env up -d app && docker compose --env-file deploy/.env ps -a'
```

Expected:
- `migrate` ran again, with image `witnyx-cloud:c1-dryrun`, and exited with code 0. `docker compose --env-file deploy/.env logs migrate` ends with `migrate: database migrations applied; exiting`, and Flyway says the schema is up to date.
- `app` is `running` with image `witnyx-cloud:c1-dryrun`, and health is `UP` (step 7).
- The start-up run of the archiver added two more snapshots. That is expected after every restart.

Then go back to the real tag and remove the copy:

```bash
ssh root@SERVER 'cd /opt/witnyx && sed -i "s/^APP_VERSION=.*/APP_VERSION=c1/" deploy/.env && docker compose --env-file deploy/.env up -d app && docker image rm witnyx-cloud:c1-dryrun'
```

For a real upgrade, repeat step 3 with a new tag (for example `c1-2`), set `APP_VERSION` in `deploy/.env` to it, then:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env up -d app'
```

Compose runs the one-shot `migrate` service first, which applies any new migrations; `app` starts only if it succeeded. The old `app` gets up to 120 seconds to stop, so a job that is running can finish.

## 9. Backups, freshness and a restore drill

The provider's daily server backups (step 1) live in the same account as the server. So every night the server also copies the evidence to EU storage held under a **different account**: for example a storage box opened under a second account at the same provider, or at another EU provider. Then one lost or compromised account cannot take both copies. The cron times below are UTC. Hetzner's Ubuntu images run in UTC; check with `ssh root@SERVER timedatectl show -p Timezone`, which should print `Timezone=Etc/UTC`.

### 9.1 Prepare the destination (owner, once)

Open the storage account. It must accept SSH and rsync. Then create a key for it on the server:

```bash
ssh root@SERVER 'ssh-keygen -t ed25519 -N "" -f /root/.ssh/witnyx-backup && cat /root/.ssh/witnyx-backup.pub'
```

Add the printed public key to the storage account, as its provider describes. Then create the folders, which also records the storage's host key on the server:

```bash
ssh root@SERVER 'ssh -p 23 -i /root/.ssh/witnyx-backup -o StrictHostKeyChecking=accept-new BACKUP-USER@BACKUP-HOST mkdir -p witnyx/db witnyx/artefacts/sha256'
```

`BACKUP-USER@BACKUP-HOST` and port `23` are placeholders. Replace them with the storage's values, here and in the scripts below.

### 9.2 Nightly backup

Plan C2 replaces this script, to count its new tables too: once C2 is deployed, use the one in `c2-runbook.md`, step 9.

The script dumps the database with `pg_dump -Fc`, writes the row counts at that moment beside the dump, and copies both. Then it copies the new artefact files. Artefacts are named by their SHA-256 and never change, so `rsync --ignore-existing` copies only the new ones.

```bash
ssh root@SERVER 'cat > /opt/witnyx/backup.sh && chmod 700 /opt/witnyx/backup.sh' <<'EOF'
#!/bin/sh
# Nightly backup of the evidence to EU storage under another account (runbook step 9).
set -eu
DEST=BACKUP-USER@BACKUP-HOST
DEST_SSH="ssh -p 23 -i /root/.ssh/witnyx-backup"
cd /opt/witnyx
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT=/var/backups/witnyx/witnyx-$STAMP
mkdir -p /var/backups/witnyx
docker compose --env-file deploy/.env exec -T db pg_dump -U witnyx_owner -d witnyx -Fc </dev/null > "$OUT.dump"
docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -At -F ' ' -c "SELECT (SELECT count(*) FROM evidence_chains), (SELECT count(*) FROM evidence_entries), (SELECT count(*) FROM anchors), (SELECT count(*) FROM anchor_leaves)" </dev/null > "$OUT.counts"
rsync -a -e "$DEST_SSH" "$OUT.dump" "$OUT.counts" "$DEST:witnyx/db/"
rsync -a --ignore-existing -e "$DEST_SSH" "$(docker volume inspect -f '{{ .Mountpoint }}' witnyx-artefacts)/sha256/" "$DEST:witnyx/artefacts/sha256/"
find /var/backups/witnyx -name 'witnyx-*' -mtime +7 -delete
echo "backup: witnyx-$STAMP copied"
EOF
```

Edit the `DEST` and `DEST_SSH` lines in `/opt/witnyx/backup.sh` on the server, then run it once by hand: `ssh root@SERVER /opt/witnyx/backup.sh`. It should end with `backup: witnyx-<time> copied`. The server keeps its own dumps for 7 days. Dumps on the storage are never deleted by the script; prune old ones there by hand if space runs short, but never the artefacts.

### 9.3 Daily freshness check

This exits non-zero, with one `FAILED` line per problem, unless both of these hold:

- **Every source is fresh.** Each source in `SOURCES` needs a `source_snapshot` whose `validation` is `ok` from the last 7 hours. Each source is checked on its own. ENISA's history cannot be recaptured later, so a broken ENISA feed must raise an alarm even while CISA keeps working.
- **Every chain is anchored** (once a timestamp provider is configured, step 5). In each chain, the oldest entry that no anchor covers yet must be less than 2 hours old. A chain with nothing new has nothing unanchored, so this holds at any hour. It fails once the primary provider has missed about two hourly runs, before the fallbacks are asked at 3 hours. That is deliberate: a fallback anchor is not qualified, so a failing primary needs attention even when a fallback covers for it.

It runs at 08:00 UTC, after the 07:15 run has taken ENISA's daily update.

```bash
ssh root@SERVER 'cat > /opt/witnyx/freshness.sh && chmod 700 /opt/witnyx/freshness.sh' <<'EOF'
#!/bin/sh
# Exits 0 when every source (and, once expected, every chain's anchoring) is fresh; 1 otherwise (runbook step 9).
set -eu
# The IDs under witnyx.archiver.sources.
SOURCES="enisa-kev cisa-kev"
ANCHORS_EXPECTED=no
cd /opt/witnyx
sql() {
    docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -At -c "$1" </dev/null
}
status=0
for source in $SOURCES; do
    fresh=$(sql "SELECT EXISTS (SELECT 1 FROM evidence_entries WHERE type = 'source_snapshot' AND canonical::jsonb->'subject'->>'source' = '$source' AND canonical::jsonb->'subject'->>'validation' = 'ok' AND recorded_at > now() - interval '7 hours')") || { echo "freshness: FAILED: cannot query the database"; exit 1; }
    if [ "$fresh" = t ]; then
        echo "freshness: $source has a valid snapshot less than 7 hours old"
    else
        echo "freshness: FAILED: $source has no source_snapshot with validation ok in the last 7 hours"
        status=1
    fi
done
if [ "$ANCHORS_EXPECTED" = yes ]; then
    # One line per chain whose oldest unanchored entry is 2 hours old or more: the chain ID and that entry's time.
    late=$(sql "SELECT c.id || ' ' || min(e.recorded_at) FROM evidence_chains c CROSS JOIN LATERAL (SELECT coalesce(max(l.seq), 0) AS seq FROM anchor_leaves l WHERE l.chain_id = c.id) a JOIN evidence_entries e ON e.chain_id = c.id AND e.seq > a.seq GROUP BY c.id HAVING min(e.recorded_at) <= now() - interval '2 hours' ORDER BY c.id") || { echo "freshness: FAILED: cannot query the database"; exit 1; }
    if [ -z "$late" ]; then
        echo "freshness: every chain's oldest unanchored entry is less than 2 hours old"
    else
        echo "$late" | while read -r chain since; do
            echo "freshness: FAILED: chain $chain has had an unanchored entry since $since"
        done
        status=1
    fi
fi
exit "$status"
EOF
```

Run it by hand once: `ssh root@SERVER /opt/witnyx/freshness.sh; echo "exit $?"`. Once a provider is configured and the first anchor exists, change `ANCHORS_EXPECTED=no` to `ANCHORS_EXPECTED=yes` in the script. If you add or rename a source in `witnyx.archiver.sources`, change `SOURCES` to match.

### 9.4 Schedule both

```bash
ssh root@SERVER 'cat > /etc/cron.d/witnyx' <<'EOF'
# Times are UTC. Output goes to the system journal: journalctl -t witnyx-backup -t witnyx-freshness
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
30 2 * * * root /opt/witnyx/backup.sh 2>&1 | logger -t witnyx-backup
0 8 * * * root /opt/witnyx/freshness.sh 2>&1 | logger -t witnyx-freshness
EOF
```

Read the results with `ssh root@SERVER 'journalctl -t witnyx-backup -t witnyx-freshness --since "2 days ago"'`. Until an alerting service is chosen, nothing else reports a failure, so read them every day.

### 9.5 Restore drill

Do this once after the first backup has reached the storage, then every three months. It restores the newest backup into a throwaway compose project with throwaway volumes on the same server, then checks it. It needs free disk about the size of the evidence. The volume names below are deliberately different from the ones in `deploy/.env`; never point a drill at the real volumes.

Fill in `DEST` and `DEST_SSH` as in `backup.sh`, then run:

```bash
ssh root@SERVER 'bash -s' <<'EOF'
set -euo pipefail
DEST=BACKUP-USER@BACKUP-HOST
DEST_SSH="ssh -p 23 -i /root/.ssh/witnyx-backup"
cd /opt/witnyx
mkdir -p /root/restore-drill
docker volume create witnyx-drill-db-data
docker volume create witnyx-drill-artefacts
cat > /root/restore-drill/drill.env <<ENV
APP_VERSION=c1
WITNYX_DB_VOLUME=witnyx-drill-db-data
WITNYX_ARTEFACTS_VOLUME=witnyx-drill-artefacts
DB_OWNER_PASSWORD=$(openssl rand -hex 32)
DB_APP_PASSWORD=$(openssl rand -hex 32)
ENV
chmod 600 /root/restore-drill/drill.env
DUMP=$(rsync --list-only -e "$DEST_SSH" "$DEST:witnyx/db/" | awk '{print $NF}' | grep '^witnyx-.*\.dump$' | sort | tail -n 1)
rsync -a -e "$DEST_SSH" "$DEST:witnyx/db/$DUMP" "$DEST:witnyx/db/${DUMP%.dump}.counts" /root/restore-drill/
ARTEFACTS=$(docker volume inspect -f '{{ .Mountpoint }}' witnyx-drill-artefacts)
rsync -a -e "$DEST_SSH" "$DEST:witnyx/artefacts/sha256/" "$ARTEFACTS/sha256/"
DRILL="docker compose -p witnyx-drill --env-file /root/restore-drill/drill.env"
$DRILL up -d --wait db
$DRILL exec -T db pg_restore -U witnyx_owner -d witnyx --exit-on-error < "/root/restore-drill/$DUMP"
echo "restored $DUMP"
EOF
```

Then check the restored copy. There is no verify command yet, so the checks are SQL and `sha256sum`. Once plan C2 is deployed, use the check in `c2-runbook.md`, step 9.1, instead of this one: it compares C2's row counts.

```bash
ssh root@SERVER 'bash -s' <<'EOF'
set -euo pipefail
DRILL="docker compose -p witnyx-drill --env-file /root/restore-drill/drill.env"
cd /opt/witnyx
sql() { $DRILL exec -T db psql -U witnyx_owner -d witnyx -At -F ' ' -v ON_ERROR_STOP=1 -c "$1" </dev/null; }
# 1. The row counts match those written beside the dump.
COUNTS=$(sql "SELECT (SELECT count(*) FROM evidence_chains), (SELECT count(*) FROM evidence_entries), (SELECT count(*) FROM anchors), (SELECT count(*) FROM anchor_leaves)")
[ "$COUNTS" = "$(cat /root/restore-drill/witnyx-*.counts)" ] && echo "counts match: $COUNTS" || { echo "FAILED: counts $COUNTS differ"; exit 1; }
# 2. The chains: each query lists problems, so it must print nothing.
PROBLEMS=$(sql "
SELECT 'hash mismatch', chain_id, seq FROM evidence_entries
 WHERE hash <> encode(sha256(convert_to(canonical, 'UTF8')), 'hex')
UNION ALL
SELECT 'field mismatch', chain_id, seq FROM evidence_entries
 WHERE (canonical::jsonb->>'chain')::bigint <> chain_id OR (canonical::jsonb->>'seq')::bigint <> seq
    OR canonical::jsonb->>'type' <> type OR canonical::jsonb->>'prev' <> prev_hash
UNION ALL
SELECT 'prev mismatch', e.chain_id, e.seq FROM evidence_entries e
  LEFT JOIN evidence_entries p ON p.chain_id = e.chain_id AND p.seq = e.seq - 1
 WHERE e.prev_hash <> coalesce(p.hash, repeat('0', 64))
UNION ALL
SELECT 'seq gap', chain_id, max(seq) FROM evidence_entries GROUP BY chain_id HAVING count(*) <> max(seq)
UNION ALL
SELECT 'head mismatch', c.id, c.head_seq FROM evidence_chains c
  LEFT JOIN evidence_entries e ON e.chain_id = c.id AND e.seq = c.head_seq
 WHERE c.head_seq <> coalesce((SELECT max(x.seq) FROM evidence_entries x WHERE x.chain_id = c.id), 0)
    OR (c.head_seq > 0 AND e.hash IS DISTINCT FROM c.head_hash)
UNION ALL
SELECT 'leaf mismatch', l.chain_id, l.seq FROM anchor_leaves l
  LEFT JOIN evidence_entries e ON e.chain_id = l.chain_id AND e.seq = l.seq
 WHERE e.hash IS DISTINCT FROM l.entry_hash
UNION ALL
SELECT 'leaf count', a.id, a.tree_size FROM anchors a
 WHERE a.tree_size <> (SELECT count(*) FROM anchor_leaves l WHERE l.anchor_id = a.id)
UNION ALL
SELECT 'root mismatch', a.id, a.tree_size FROM anchors a JOIN anchor_leaves l ON l.anchor_id = a.id
 WHERE a.tree_size = 1 AND a.root <> encode(sha256('\x00'::bytea || decode(l.entry_hash, 'hex')), 'hex')")
[ -z "$PROBLEMS" ] && echo "chains check out" || { echo "FAILED:"; echo "$PROBLEMS"; exit 1; }
# 3. Every artefact the evidence names is in the restored volume, with the right content.
ARTEFACTS=$(docker volume inspect -f '{{ .Mountpoint }}' witnyx-drill-artefacts)
sql "SELECT a->>'sha256' FROM evidence_entries, jsonb_array_elements(canonical::jsonb->'artefacts') a UNION SELECT token_sha256 FROM anchors UNION SELECT trust_sha256 FROM anchors WHERE trust_sha256 IS NOT NULL" \
  | while read -r H; do echo "$H  $ARTEFACTS/sha256/${H:0:2}/${H:2:2}/$H"; done \
  | sha256sum -c --quiet - && echo "artefacts check out"
EOF
```

Expected: `counts match: ...`, `chains check out` and `artefacts check out`. The root check covers anchors with one leaf, which is every anchor in C1 (only the system chain exists); larger trees wait for the verify command.

Then remove the drill, and only the drill:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose -p witnyx-drill --env-file /root/restore-drill/drill.env down && docker volume rm witnyx-drill-db-data witnyx-drill-artefacts && rm -r /root/restore-drill'
```

## Never

- Never run a second `app` container or a second server against the same database. (The restore drill starts only a `db` in its own project.)
- Never run `docker compose down -v` or delete the `db-data` or `artefacts` volumes: they hold the evidence. Compose never deletes them (they are external), so also never run `docker volume rm` on them.
- Never edit rows in `evidence_entries`, `anchors` or `anchor_leaves`. The triggers refuse it, and any change would break the chain.
- Never open port 5432 or 8080 to the internet.
