# Runbook: put tenants, uploads and the ledger into service (plan C2)

> History: this runbook is how the hosted service at witnyx.dev was planned to run (plan C2). It is not the guide for your own server: see [docs/self-host.md](../self-host.md). Its commands, names and counts are as of that plan; the code and its tests are the reference.

The owner does these steps; an agent may prepare commands but never creates accounts, pays, or enters credentials. They follow `c1-runbook.md` on the same server, with the same paths and names: one VM, exactly one application instance (C1 ruling 13).

`CLOUD-CHECKOUT` stands for your checkout of this repository on your Mac, and `WITNYX-CHECKOUT` for your checkout of `witnyx/witnyx`, from which the image build takes the core library (C2 step 3).

Every SQL statement and script below was run against a scratch PostgreSQL 18 (`postgres:18-alpine`, as in `compose.yaml`) that the C1 build had migrated and filled, then upgraded to V7 by the C2 build, when plan C2 was written.

## 0. Decisions needed first

| Decision | Reference | Default if undecided |
|---|---|---|
| GitHub token for the ledger | ruling 23 | None: GitHub allows 60 requests an hour, so the first GitHub advisory import takes days |
| NVD API key | ruling 22 | None: NVD requests are 6.5 s apart instead of 0.7 s |
| Environment names that count as production | ruling 19 | `production` only, as in the CLI's `--env production` |

## 1. What changes from C1

- **Database.** Migrations V4 to V7 add the tenant tables (`tenants`, `services`, `identities`, `api_keys`, `deploys`, `deploy_components`) and the ledger tables (`ledger_fetches`, `ledger_inputs`, `ledger_observations`). The one-shot `migrate` service applies them at the upgrade (step 3), with the owner's credentials, as in C1 step 8. `app` still holds only the application role.
- **Row-level security.** The application role sees a tenant table's rows only for the tenant it has set for the transaction, and none without one. The owner, as `psql -U witnyx_owner` in this runbook, sees every row. Two definer functions are the only reads across tenants: the API key lookup and the list of package URLs in production. (Plans C3 and C5A add two more, plan M7 a fifth for self-service sign-up, and plan M9b four for the anchoring and the integrity check, nine in all; since plan C5B1 they all belong to the role `witnyx_definer`, which cannot log in.)
- **Append-only ledger.** The ledger tables refuse UPDATE, DELETE and TRUNCATE, like the evidence tables. The one exception is the owner's step 8.4.
- **Ingest API.** `POST /api/v1/deploys` (the upload contract in plan C2's header) is served on the same loopback-only port 8080 as health (ruling 34). There is no public endpoint until the owner goes public (C5B1 runbook, step 4), so no customer can upload yet; step 6 checks an upload over an SSH tunnel.
- **Administration.** Tenants, services, API keys and identities are made with one-shot commands (step 4). There is no admin endpoint.
- **Ledger jobs.** A build every hour at :40 and the snapshots every day at 02:50 UTC (step 8). The app now also fetches over https from `api.osv.dev`, `services.nvd.nist.gov`, `api.github.com` and `raw.githubusercontent.com`, besides EUVD. The C1 firewall restricts only inbound traffic, so nothing needs opening.
- **Optional secrets.** `deploy/.env` gains `WITNYX_GITHUB_TOKEN` and `WITNYX_NVD_API_KEY` (step 2). `compose.yaml` passes them to `app` only.
- **Backups.** `pg_dump` dumps the whole database, so the new tables are already in the nightly dump. The row counts written beside it name C1's four tables only, so `backup.sh` and the restore drill's check change (step 9).

## 2. Optional: a GitHub token and an NVD API key (owner)

Both are optional. The owner creates the accounts and the keys; an agent never does.

- **GitHub token.** Signed in to GitHub: Settings, Developer settings, Personal access tokens, Fine-grained tokens, Generate new token. Name it `witnyx-ledger`. Under Repository access, choose "Public repositories (read-only)", and add no permissions. GitHub shows the token once.
  - Without it, GitHub allows 60 requests an hour. `witnyx.ledger.github.max-requests` (50 by default) is a budget for each importer, not for both: the GitHub advisory history and then the KEV history each make up to 50 API requests in the same daily run, so up to 100 in one hour. Past 60, GitHub answers `403` or `429`, which ends the KEV history's run before its commit list is complete, and no KEV version is fetched that day.
  - So without a token, lower `max-requests` to 25 (step 8.1), so the two importers together make at most 50 requests an hour. Better, set the token.
  - A `403` or `429` from GitHub ends an importer's run, and the next daily run resumes, so the first GitHub advisory import takes days.
  - With it, GitHub allows 5,000 an hour. Raise `max-requests` (step 8.1) so the first imports finish sooner.
  - Fine-grained tokens expire. Note the date and replace the token before it.
- **NVD API key.** Request one on NVD's page `https://nvd.nist.gov/developers/request-an-api-key`. NVD emails a link that shows the key.
  - Without it, NVD requests are 6.5 s apart: each new CVE needs two, so a run that meets 500 new CVEs (`max-cves`) takes about 1 hour 50 minutes. With it, 0.7 s apart: about 12 minutes.

Both are secrets. They go into `deploy/.env` on the server (mode 600 since C1 step 4) and nowhere else: never into a ticket, a chat, a commit or a shell command line. Edit the file on the server with an editor:

```bash
ssh root@SERVER
nano /opt/witnyx/deploy/.env
```

Set `WITNYX_GITHUB_TOKEN=` and `WITNYX_NVD_API_KEY=` to the values (step 3 adds the two lines). Then recreate the app, which reads `deploy/.env` again; `docker compose restart` would keep the old values:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env up -d app'
```

Check that the app has them, without printing them:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T app sh -s' <<'EOF'
echo "github token: ${#WITNYX_GITHUB_TOKEN} characters, NVD API key: ${#WITNYX_NVD_API_KEY} characters"
EOF
```

Expected: a length above 0 for each one you set; `0` means not set. The app never logs either value.

## 3. Upgrade to C2

Take a backup first, so the state before the migrations is on the backup storage:

```bash
ssh root@SERVER /opt/witnyx/backup.sh
```

Build the image and copy it over, as in C1 step 3, with the tag `c2`. The jar must hold the core library at the commit in `.github/core-ref`, so the image is built with `deploy/build-image.sh`, never with a bare `docker build`. The script refuses a `core-ref` that is not 40 hex characters, clones your local `witnyx` checkout into a temporary directory (the path is `WITNYX_CORE_REPO`, default `../witnyx` next to this checkout), checks that commit out, installs the core from it offline with the command CI uses, then runs `mvn -o -q verify` and builds the image with the label `com.witnyx.core-commit`. It removes the clone, stops at the first failure, and never fetches, pushes or commits in the core's repository.

```bash
cd CLOUD-CHECKOUT
WITNYX_CORE_REPO=WITNYX-CHECKOUT deploy/build-image.sh
docker image inspect --format '{{ index .Config.Labels "com.witnyx.core-commit" }}' witnyx-cloud:c2
docker save witnyx-cloud:c2 | gzip | ssh root@SERVER 'gunzip | docker load'
```

Expected: `build-image: built witnyx-cloud:c2 with the core at <commit>`, and the `inspect` line prints the same commit as `cat .github/core-ref`. If it does not, do not copy the image.

Copy the changed deployment files, one by one as in C1 step 4, then set the version and add the two optional keys, empty:

```bash
scp compose.yaml root@SERVER:/opt/witnyx/
scp deploy/env.example root@SERVER:/opt/witnyx/deploy/
scp deploy/config/application.yml.example root@SERVER:/opt/witnyx/deploy/config/
ssh root@SERVER 'cd /opt/witnyx && sed -i "s/^APP_VERSION=.*/APP_VERSION=c2/" deploy/.env && printf "WITNYX_GITHUB_TOKEN=\nWITNYX_NVD_API_KEY=\n" >> deploy/.env'
```

If you have the token or the API key, fill them in now (step 2). Then start the new build:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env up -d app && docker compose --env-file deploy/.env ps -a'
```

Expected: `migrate` exited with code 0, and `app` is `running` with image `witnyx-cloud:c2`. Check the migrations:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs migrate | grep -E "Migrating|Successfully applied|migrate:"'
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -At' <<'SQL'
SELECT string_agg(version, ',' ORDER BY installed_rank) FROM flyway_schema_history WHERE success;
SQL
```

Expected: the log shows `Migrating schema "public" to version "4 - tenants"`, then versions 5, 6 and 7 (`5 - api keys`, `6 - deploys`, `7 - ledger`), `Successfully applied 4 migrations to schema "public", now at version v7` and `migrate: database migrations applied; exiting`. The query prints `1,2,3,4,5,6,7`. Health is `UP` (C1 step 7).

At the next twenty to the hour, the first ledger build reads every snapshot the archiver has recorded since C1 went live. The log then says `ledger: built system entries 1 to <n>: <m> new observations`, with about one observation per CVE in each of the two exploited lists.

## 4. The first tenant, service and API key

The administration commands run in a one-shot container of the `app` service, with the application role and the `admin` profile (ruling 8). Compose first checks `db` and runs `migrate` again, which finds nothing to apply; its progress lines go to standard error. The command's own result lines go to standard output. Exit code 0 means done, 1 refused or not found (with a fixed reason on standard error), 2 a usage error (the usage text). The commands never print a name or an email address back. If the result lines cannot be written (for example the ssh connection drops while `key-create` prints), the command exits 1 with `the result could not be written` on standard error. A key made that way is lost: look up its prefix (below) and revoke it (step 5).

Every administration line blanks the GitHub token, the NVD API key, since plan C3 the SMTP password and the acknowledge key, and since plan C5A the sign-in's client secret (`-e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET=`): the one-shot container reads `deploy/.env` like `app` does, and it needs none of them. Since plan C3 it also sets `-e WITNYX_ALERTS_ENABLED=false`, because alerts turned on in `deploy/config/application.yml` would otherwise reach the container and make it refuse to start without the key. Keep all six on any administration line you write yourself. `--rm` removes the container afterwards, so the app's Docker log never keeps a printed key.

Standard output carries only the result lines, as long as nothing logs at WARN or above during the run. A script must therefore pick the result lines out, as step 6 does with `awk`, and never use the whole output as a value.

Create the tenant (the customer's company), then a service (one thing they deploy, named like `shop-api`: `^[a-z0-9][a-z0-9-]{0,62}$`), then its API key. Replace the placeholders with the IDs each command prints. The name goes inside double quotes, inside the single quotes of the `ssh` command, so it cannot hold a single quote.

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app tenant-create "Example GmbH"'
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app service-create TENANT-ID shop-api'
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app key-create TENANT-ID SERVICE-ID'
```

Expected, in order: `tenant <uuid>`; `service <uuid>`; then two lines, `key wxk_<43 characters>` and `prefix wxk_<8 characters>`.

The key is shown once, here, and never again: the database keeps only its SHA-256 and its prefix. Put it straight into the customer's CI secret store as `WITNYX_API_KEY` (spec section 9): never into a ticket, a chat, an email or a file. If it is lost, make a new key and revoke the old one (step 5). The tenant ID, the service ID and the prefix are not secret; keep them with the customer's record.

To look the IDs up later, as the owner:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx' <<'SQL'
SELECT t.id AS tenant, t.name, s.id AS service, s.name AS service_name
FROM tenants t LEFT JOIN services s ON s.tenant_id = t.id
ORDER BY t.created_at, s.name;
SQL
```

The arguments of `identity-create` (display name and email address) and of `tenant-create` (the customer's name) show up in two places: the shell history on your Mac, and the process lists, as the `ssh` command line on your Mac and as the command line on the server while the command runs. To keep them out of the history, start the line with a space and set `HISTCONTROL=ignorespace` in bash (zsh: `setopt HIST_IGNORE_SPACE`), or delete the history line afterwards (`history -d <n>` in bash; in zsh, remove the line from `~/.zsh_history`). The process lists cannot be avoided; they hold the arguments only while the command runs, on a server only you can log in to.

The identity commands map a person to `user:<uuid>` for later plans (spec section 6.4); nothing uses them in C2. On an erasure request, `identity-erase TENANT-ID user:<uuid>` deletes the name and email address, and the evidence keeps only `user:<uuid>`.

## 5. Revoke a key

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app key-revoke TENANT-ID wxk_XXXXXXXX'
```

Expected: `revoked wxk_XXXXXXXX`. A prefix that is unknown or already revoked gets `no active key with that prefix` and exit code 1. Every upload looks its key up, so the next upload with a revoked key gets `401`. The key's row stays, revoked, and its prefix is never given out again.

To replace a key, make the new one first, let the customer swap it into their CI, then revoke the old one. A tenant's keys, as the owner:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -v tenant=TENANT-ID' <<'SQL'
SELECT prefix, service_id, created_at, revoked_at FROM api_keys WHERE tenant_id = :'tenant' ORDER BY created_at;
SQL
```

## 6. Check an upload over an SSH tunnel

The check uses a tenant of its own, so no customer's chain gets a test entry. Evidence is append-only: that tenant and its deploy entries stay for good, which is expected. The environment `upload-check` is not a production environment, so the ledger never asks OSV about the test SBOM's packages.

Once, make the check tenant and its service:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app tenant-create "Witnyx upload check"'
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app service-create CHECK-TENANT-ID upload-check'
```

In a second terminal on your Mac, open the tunnel and leave it open until the end of this step:

```bash
ssh -N -L 18080:127.0.0.1:8080 root@SERVER
```

In the first terminal, from the repository, make a key for the check into shell variables (it is never printed), then upload the test SBOM with it. `-H @-` reads the header from standard input, so the key is never in the Mac's process list (`printf` is a shell builtin). `--form-string` sends the metadata exactly as written; `-F sbom=@...` sends the SBOM as a file part, as the contract asks.

```bash
cd CLOUD-CHECKOUT
OUT=$(ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app key-create CHECK-TENANT-ID CHECK-SERVICE-ID')
KEY=$(echo "$OUT" | awk '$1 == "key" {print $2}'); PREFIX=$(echo "$OUT" | awk '$1 == "prefix" {print $2}'); unset OUT
printf 'Authorization: Bearer %s\n' "$KEY" | curl -sS -w '\nHTTP %{http_code}\n' -H @- \
  --form-string 'metadata={"uploadVersion":1,"environment":"upload-check","event":"deploy"}' \
  -F sbom=@src/test/resources/sbom/cyclonedx-small.json \
  http://127.0.0.1:18080/api/v1/deploys
```

Expected: the contract's `201` body on one line, then `HTTP 201`. The IDs, the time and the evidence hash differ; the seq is 1 for the first check and one more each time after:

```json
{"uploadVersion":1,"deploy":"<uuid>","service":"<CHECK-SERVICE-ID>","receivedAt":"2026-11-16T03:00:18.348Z","evidence":{"seq":1,"hash":"<64 hex>"},"sbom":{"sha256":"25f0f653d9c9fb7a2e40b51c25915a17e4ce868168ed7137f0506555de042cce","format":"cyclonedx","components":3,"componentsWithPurl":2},"report":null,"gapsRecorded":0}
```

The same upload without the key, then with the key once it is revoked:

```bash
curl -sS -i --form-string 'metadata={"uploadVersion":1,"environment":"upload-check","event":"deploy"}' \
  -F sbom=@src/test/resources/sbom/cyclonedx-small.json http://127.0.0.1:18080/api/v1/deploys
ssh root@SERVER "cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app key-revoke CHECK-TENANT-ID $PREFIX"
printf 'Authorization: Bearer %s\n' "$KEY" | curl -sS -i -H @- \
  --form-string 'metadata={"uploadVersion":1,"environment":"upload-check","event":"deploy"}' \
  -F sbom=@src/test/resources/sbom/cyclonedx-small.json http://127.0.0.1:18080/api/v1/deploys
unset KEY PREFIX
```

Expected: both uploads get `HTTP/1.1 401`, the header `WWW-Authenticate: Bearer` and the body `{"error":{"code":"unauthorized","message":"a valid API key is required: Authorization: Bearer <key>","field":null}}`; between them, `revoked wxk_...`. Then close the tunnel with Ctrl-C in the second terminal.

The deploy is on the check tenant's chain, as the owner sees it:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -v tenant=CHECK-TENANT-ID' <<'SQL'
SELECT d.environment, d.event, d.received_at, d.sbom_format, d.component_count, e.seq, e.type
FROM deploys d JOIN evidence_entries e ON e.chain_id = d.evidence_chain_id AND e.seq = d.evidence_seq
WHERE d.tenant_id = :'tenant' ORDER BY e.seq;
SQL
```

Expected: one row per check, `upload-check | deploy | <time> | cyclonedx | 3 | <seq> | deploy`.

## 7. Check row-level security as the application role

Connect as the application role, as the app does, and read the tenant tables first without a tenant, then with the check tenant set for one transaction, as `TenantScope` sets it:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_app -d witnyx -v ON_ERROR_STOP=1 -v tenant=CHECK-TENANT-ID' <<'SQL'
-- 1. No tenant set: the application role sees no row.
SELECT 'tenants' AS tenant_table, count(*) AS visible FROM tenants
UNION ALL SELECT 'services', count(*) FROM services
UNION ALL SELECT 'identities', count(*) FROM identities
UNION ALL SELECT 'api_keys', count(*) FROM api_keys
UNION ALL SELECT 'deploys', count(*) FROM deploys
UNION ALL SELECT 'deploy_components', count(*) FROM deploy_components;
-- 2. The tenant set for one transaction, as TenantScope sets it: that tenant's rows, and no other tenant's.
BEGIN;
SELECT set_config('witnyx.tenant', :'tenant', true) AS tenant;
SELECT 'tenants' AS tenant_table, count(*) AS visible, count(*) FILTER (WHERE id <> :'tenant') AS other_tenants FROM tenants
UNION ALL SELECT 'services', count(*), count(*) FILTER (WHERE tenant_id <> :'tenant') FROM services
UNION ALL SELECT 'identities', count(*), count(*) FILTER (WHERE tenant_id <> :'tenant') FROM identities
UNION ALL SELECT 'api_keys', count(*), count(*) FILTER (WHERE tenant_id <> :'tenant') FROM api_keys
UNION ALL SELECT 'deploys', count(*), count(*) FILTER (WHERE tenant_id <> :'tenant') FROM deploys
UNION ALL SELECT 'deploy_components', count(*), count(*) FILTER (WHERE tenant_id <> :'tenant') FROM deploy_components;
COMMIT;
SQL
```

Expected:
- Without a tenant, `visible` is 0 for all six tables, though the owner sees rows in each.
- With the check tenant, `other_tenants` is 0 everywhere. After one check, `visible` is 1 for `tenants`, `services`, `api_keys` (the revoked key) and `deploys`, 3 for `deploy_components` and 0 for `identities`.

Any other result means the policies are not doing their job: stop uploads (revoke the keys) and find out why.

## 8. The ledger

### 8.1 When the jobs run

| Job | When (UTC) | What it does |
|---|---|---|
| Archiver (C1) | At start-up, then 01:15, 07:15, 13:15 and 19:15 | Snapshots ENISA's and CISA's exploited lists |
| Anchors (C1) | Every hour at :20 | Timestamps the chains' heads |
| Ledger build | Every hour at :40 | Derives observations from every system entry recorded since the last build |
| Ledger snapshots | Every day at 02:50 | OSV, then EUVD, NVD, GitHub advisory history and KEV history, then one build |

Timestamp providers: if you switch from an interim provider to a qualified primary one (C1 step 5), the next anchor run anchors every chain that has entries again, in one tree, with the new provider. The earlier anchors stay as they are.

The build and the snapshot run share one lock, so they never run at the same time. Neither runs at start-up.
- A build that finds the snapshot run still going is skipped at once with a WARN line. The next build, or the snapshot run's own build at its end, takes what it left.
- A snapshot run that finds a build still going (the 02:40 build, ten minutes earlier) waits up to 30 minutes for it, then runs. A snapshot run that is skipped cannot be taken later, which is why it waits. If the build has not ended after 30 minutes, the snapshot run is skipped with a WARN line, and that day has no snapshot.
- Either line is an ERROR instead once the running one started more than 23 hours ago (`stale-after`).

What each snapshot source asks for (rulings 18, 20 to 24). A run with nothing to ask records nothing:
- `osv`: every versioned package URL of each service's latest deploy in a production environment. Nothing until a service has one.
- `euvd`: the CVEs of the OSV records in the latest OSV answers that are due, at most `max-cves` a day. A CVE is due once `search-again-after` has passed since it was last searched (every day by default), and `order` says which go first (by default those searched longest ago; issue #18).
- `nvd`: each of those CVEs once.
- `ghsa-history`: each GitHub advisory of those OSV records, once per OSV `modified` value.
- `kev-history`: the commits of CISA's catalog file in `cisagov/kev-data`, every day, and each version of the file not fetched before.

The keys an operator may change (the production environment names, each source's switch and budgets) are commented in `deploy/config/application.yml.example`. Copy the lines you need into `deploy/config/application.yml` under `witnyx:`, then restart the app (`docker compose --env-file deploy/.env restart app`). If that file does not exist yet, because no timestamp provider is configured, create it with only those lines: copying the whole example would configure its placeholder provider.

What the ledger holds, per source, and how many package URLs the next OSV run will ask about:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx' <<'SQL'
SELECT source, grade, count(*) AS observations, count(*) FILTER (WHERE exploited) AS exploited
FROM ledger_observations GROUP BY source, grade ORDER BY source, grade;
SELECT count(*) AS production_purls FROM witnyx_production_purls(ARRAY['production']);
SQL
```

`production_purls` counts the environment `production` only; name others in the array if `production-environments` lists more.

### 8.2 Daily check

This exits non-zero, with one `FAILED` line per problem, unless all of these hold:
- **Every daily source stored something in the last 24 hours.** Each source in `DAILY_SOURCES` needs a `source_snapshot` from the last 24 hours with at least one stored item. It starts with `kev-history`, the one source that fetches every day from the start.
- **The builder keeps up.** No system entry has waited 2 hours or more for the build. The script prints where the build is (its cursor, the last system entry it processed) and the system chain's head.
- **No input was rejected in the last 24 hours.** A rejected input is a stored document the ledger could not use.
- **The ledger logged no ERROR line in the last 24 hours.**

It runs at 08:05 UTC, after the 07:40 build and well after the snapshot run.

```bash
ssh root@SERVER 'cat > /opt/witnyx/ledger-check.sh && chmod 700 /opt/witnyx/ledger-check.sh' <<'EOF'
#!/bin/sh
# Exits 0 when the ledger is up to date; 1 otherwise, with one FAILED line per problem (C2 runbook step 8).
set -eu
# The ledger sources that must record a snapshot every day (step 8.2 says when to add osv and euvd).
DAILY_SOURCES="kev-history"
cd /opt/witnyx
sql() {
    docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -At -F ' ' -v ON_ERROR_STOP=1 -c "$1" </dev/null
}
status=0
# 1. For the record: the newest snapshot of each ledger source.
sql "SELECT DISTINCT ON (source) 'ledger: ' || source || ' last recorded system entry ' || seq || ' at ' || recorded_at || ', ' || items || ' items, ' || stored || ' stored, ' || validation FROM (SELECT canonical::jsonb->'subject'->>'source' AS source, seq, recorded_at, canonical::jsonb->'subject'->>'items' AS items, canonical::jsonb->'subject'->>'stored' AS stored, canonical::jsonb->'subject'->>'validation' AS validation FROM evidence_entries WHERE type = 'source_snapshot') s WHERE source IN ('osv', 'euvd', 'nvd', 'ghsa-history', 'kev-history') ORDER BY source, seq DESC" || { echo "ledger: FAILED: cannot query the database"; exit 1; }
# 2. Every daily source stored something in the last 24 hours.
for source in $DAILY_SOURCES; do
    fresh=$(sql "SELECT EXISTS (SELECT 1 FROM evidence_entries WHERE type = 'source_snapshot' AND canonical::jsonb->'subject'->>'source' = '$source' AND (canonical::jsonb->'subject'->>'stored')::int > 0 AND recorded_at > now() - interval '24 hours')") || { echo "ledger: FAILED: cannot query the database"; exit 1; }
    if [ "$fresh" != t ]; then
        echo "ledger: FAILED: $source has no source_snapshot with a stored item in the last 24 hours"
        status=1
    fi
done
# 3. The builder's cursor is close to the system chain's head: no system entry waits more than 2 hours for it.
builder=$(sql "SELECT c.head_seq, b.cursor, EXISTS (SELECT 1 FROM evidence_entries e WHERE e.chain_id = c.id AND e.seq > b.cursor AND e.recorded_at <= now() - interval '2 hours') FROM evidence_chains c, (SELECT coalesce(max(system_seq), 0) AS cursor FROM ledger_inputs WHERE kind = 'entry') b WHERE c.kind = 'system'") || { echo "ledger: FAILED: cannot query the database"; exit 1; }
set -- $builder
head=$1 cursor=$2 late=$3
if [ "$late" = t ]; then
    echo "ledger: FAILED: the builder is at system entry $cursor of $head, and an entry after it is 2 hours old or more"
    status=1
else
    echo "ledger: the builder is at system entry $cursor of $head"
fi
# 4. No input was rejected in the last 24 hours.
rejected=$(sql "SELECT source || ': ' || count(*) || ' rejected (' || reason || '), system entries ' || min(system_seq) || ' to ' || max(system_seq) FROM ledger_inputs WHERE status = 'rejected' AND processed_at > now() - interval '24 hours' GROUP BY source, reason ORDER BY source, reason") || { echo "ledger: FAILED: cannot query the database"; exit 1; }
if [ -n "$rejected" ]; then
    echo "$rejected" | while IFS= read -r line; do echo "ledger: FAILED: $line"; done
    status=1
fi
# 5. The ledger logged no error in the last 24 hours.
errors=$(docker compose --env-file deploy/.env logs --since 24h --no-log-prefix app 2>&1 | grep -E '^[^ ]+ +ERROR .* ledger: ' || true)
if [ -n "$errors" ]; then
    echo "ledger: FAILED: $(echo "$errors" | grep -c "") ERROR lines from the ledger in the last 24 hours; the last ones:"
    echo "$errors" | tail -n 5
    status=1
fi
exit "$status"
EOF
```

Run it by hand once: `ssh root@SERVER /opt/witnyx/ledger-check.sh; echo "exit $?"`. It first prints, for the record, the newest snapshot of each ledger source.

Change `DAILY_SOURCES` in the script as the ledger fills: add `osv` once a service has a production deploy, and `euvd` once its first snapshot appears (the OSV answers then hold a CVE). `nvd` and `ghsa-history` fetch only what is new, so a quiet day records nothing for them; they are not daily sources.

Then schedule it beside C1's two jobs:

```bash
ssh root@SERVER 'cat > /etc/cron.d/witnyx' <<'EOF'
# Times are UTC. Output goes to the system journal: journalctl -t witnyx-backup -t witnyx-freshness -t witnyx-ledger
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
30 2 * * * root /opt/witnyx/backup.sh 2>&1 | logger -t witnyx-backup
0 8 * * * root /opt/witnyx/freshness.sh 2>&1 | logger -t witnyx-freshness
5 8 * * * root /opt/witnyx/ledger-check.sh 2>&1 | logger -t witnyx-ledger
EOF
```

Read the results every day with `ssh root@SERVER 'journalctl -t witnyx-backup -t witnyx-freshness -t witnyx-ledger --since "2 days ago"'`.

What a `FAILED` line means:
- **A daily source stored nothing.** Read its log lines: `ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs --since 30h app | grep "ledger: osv"'` (or the source's name). Each failed item says why, in a fixed word (`http_status`, `timeout`, `network`, `too_large`, ...). An upstream outage needs nothing: the next daily run asks again.
- **The builder is behind.** The log then has `ledger: system entry <n> could not be processed (<class>); the build stops here and retries it next time` every hour: the build is stuck at entry `<n>`. Either the database failed, or an artefact failed its hash check (`ArtefactCorruptedException`). Restore that artefact from the backup storage (artefacts are named by their SHA-256), and the next build continues.
- **Inputs were rejected.** `snapshot not ok` follows an archiver snapshot that failed validation, which C1's freshness check reports too. `not json`, `duplicate member` and `unexpected shape` mean the source served something the parser does not accept. The bytes stay stored, so nothing is lost: once a parser fix is released, derive the ledger again (step 8.4). `missing artefact` means an artefact is gone: restore it from the backup storage. The query below lists the newest rejections.
- **ERROR lines.** The script prints the last five. Each names its cause by a fixed word or a class name.

The newest rejected inputs, with their reasons:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx' <<'SQL'
SELECT input_key, source, reason, processed_at FROM ledger_inputs WHERE status = 'rejected' ORDER BY id DESC LIMIT 20;
SQL
```

### 8.3 Log lines worth knowing

- `ledger: built system entries <a> to <b>: <m> new observations`, then `ledger: the build run added <m> observations`: an hourly build.
- `ledger: <source> batch recorded as system entry <n> (<items> items, <stored> stored, <failed> failed, ok|partial)`: one snapshot run of a source. `partial` means some items failed; the stored ones are used.
- `ledger: system entry <n> (<source>): <k> of <m> documents rejected`: rejections, as in step 8.2.
- `ledger: osv has no package URL in production; nothing fetched`: no service has a production deploy yet.
- `ledger: disabled by configuration` at start-up: `witnyx.ledger.enabled` is false, and neither job runs.
- `ledger: a run is still in progress; the build run is skipped`: an hourly build met the snapshot run, which is expected while the snapshot run lasts.
- `ledger: the snapshot run waited 30 minutes for the run in progress to end; the snapshot run is skipped`: that day has no snapshot. A build held the lock for over 30 minutes, which happens only when a build has a lot to derive, such as the rebuild of step 8.4.

### 8.4 Derive the ledger again after a parser fix (owner only)

Observations are derived from stored documents, so a parser fix only changes the ledger once its documents are read again. This clears what was derived and lets the next build derive it all again from system entry 1, in order, so each observation gets its earliest `as_of` again (ruling 25).

- **Cleared:** `ledger_inputs` and `ledger_observations`, nothing else.
- **Kept:** `ledger_fetches` (what was fetched, which the snapshotters use to skip what they hold), and every artefact.
- **Never touched:** the evidence tables `evidence_chains`, `evidence_entries`, `anchors` and `anchor_leaves`. Every system entry stays as it is; the rebuild only reads them.

The two tables refuse TRUNCATE through their triggers, so the transaction turns each trigger off, clears the tables and turns the trigger back on. It is one transaction: if any statement fails, `psql` stops, the transaction rolls back, and both the rows and the triggers stay as they were.

The rebuild runs in the first hourly build after the app starts again, and it can hold the ledger lock for hours. So do the steps below right after the daily snapshot run has finished, and the rebuild ends well before the next one at 02:50: a snapshot run waits for a build only 30 minutes (step 8.1), and a skipped one cannot be taken later. The snapshot run has finished once the log has today's `ledger: the snapshot run added <m> observations`:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs --since 12h app | grep "ledger: the snapshot run added"'
```

First build the fixed image and copy it over as in step 3, with a new tag such as `c2-2`, and set `APP_VERSION` to it:

```bash
ssh root@SERVER 'cd /opt/witnyx && sed -i "s/^APP_VERSION=.*/APP_VERSION=c2-2/" deploy/.env'
```

Stop the app, so that no build runs while the tables are cleared. It gets up to 90 seconds to finish a running job:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env stop app'
```

Clear the derived tables:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -v ON_ERROR_STOP=1' <<'SQL'
SELECT (SELECT count(*) FROM evidence_entries) AS entries, (SELECT count(*) FROM ledger_fetches) AS fetches,
       (SELECT count(*) FROM ledger_inputs) AS inputs, (SELECT count(*) FROM ledger_observations) AS observations;
BEGIN;
ALTER TABLE ledger_observations DISABLE TRIGGER ledger_observations_append_only;
ALTER TABLE ledger_inputs DISABLE TRIGGER ledger_inputs_append_only;
TRUNCATE ledger_observations, ledger_inputs;
ALTER TABLE ledger_observations ENABLE TRIGGER ledger_observations_append_only;
ALTER TABLE ledger_inputs ENABLE TRIGGER ledger_inputs_append_only;
COMMIT;
SELECT (SELECT count(*) FROM evidence_entries) AS entries, (SELECT count(*) FROM ledger_fetches) AS fetches,
       (SELECT count(*) FROM ledger_inputs) AS inputs, (SELECT count(*) FROM ledger_observations) AS observations;
SELECT tgrelid::regclass AS ledger_table, tgname, tgenabled FROM pg_trigger
 WHERE tgname LIKE 'ledger%append_only' ORDER BY tgname;
SQL
```

Expected: the first row's counts; `BEGIN`, four `ALTER TABLE`, `TRUNCATE TABLE` and `COMMIT`; a second row with the same `entries` and `fetches` and 0 `inputs` and `observations`; and the three `ledger_*_append_only` triggers with `tgenabled` `O` (on).

Turn the radar off before the app starts again. The rebuild can hold the ledger lock for hours while the radar, which has its own lock, goes on running every hour at :55 against a ledger that is still being rebuilt. It would then record `fixed` for every open finding of any production deploy received in that window, which is false, and the evidence is append-only. Add this to `deploy/config/application.yml` (C3 runbook step 5.2 shows the file's layout; if the file has a `witnyx:` block, put the `radar:` lines in it):

```yaml
witnyx:
  radar:
    enabled: false
```

Then start the fixed build, which runs `migrate` first as usual:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env up -d app'
```

At the next twenty to the hour, the build logs `ledger: built system entries 1 to <n>: <m> new observations`. Check the counts per source with step 8.1's query.

Only when that line is in the log, or, if the rebuild stopped on an error, once `ledger-check.sh` prints `ledger: the builder is at system entry <n> of <n>` with the same number twice (the builder at the system chain's head), delete the `radar:` and `enabled: false` lines you added (do not write `enabled: true`: the default is on) and restart the app, so that the radar runs again from the next :55:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env restart app'
```

While the radar is off, C3's daily check prints `FAILED` lines (no radar summary line, and production deploys waiting for remediation). They are expected (C3 runbook step 7).

## 9. Backups: the new tables in the counts

The nightly `pg_dump` already holds every C2 table and the artefacts copy holds every new artefact, so nothing changes in what is backed up. What changes is the check: `backup.sh` writes the C1 tables' row counts beside the dump, and the restore drill compares them. From C2 on, the counts are one line per table, for every table: seventeen after plan C3, eighteen after plan C5A, twenty after plan C5B2.

Uploads can arrive at any hour, including during the 02:30 backup. So the new script counts the rows before and after the dump, and keeps the dump only when the two agree: then nothing was added while it was taken, and the counts are the dump's own. It tries three times.

First note the two destination lines of the script you have, which the new one must keep:

```bash
ssh root@SERVER 'grep -E "^DEST(_SSH)?=" /opt/witnyx/backup.sh'
```

Then replace the script:

```bash
ssh root@SERVER 'cat > /opt/witnyx/backup.sh && chmod 700 /opt/witnyx/backup.sh' <<'EOF'
#!/bin/sh
# Nightly backup of the evidence to EU storage under another account (C1 runbook step 9, C2 runbook step 9).
set -eu
DEST=BACKUP-USER@BACKUP-HOST
DEST_SSH="ssh -p 23 -i /root/.ssh/witnyx-backup"
# One line per table: its name and its row count. The restore drill compares them with the restored copy.
COUNTS="SELECT 'evidence_chains', count(*) FROM evidence_chains UNION ALL SELECT 'evidence_entries', count(*) FROM evidence_entries UNION ALL SELECT 'anchors', count(*) FROM anchors UNION ALL SELECT 'anchor_leaves', count(*) FROM anchor_leaves UNION ALL SELECT 'tenants', count(*) FROM tenants UNION ALL SELECT 'services', count(*) FROM services UNION ALL SELECT 'identities', count(*) FROM identities UNION ALL SELECT 'api_keys', count(*) FROM api_keys UNION ALL SELECT 'deploys', count(*) FROM deploys UNION ALL SELECT 'deploy_components', count(*) FROM deploy_components UNION ALL SELECT 'ledger_fetches', count(*) FROM ledger_fetches UNION ALL SELECT 'ledger_inputs', count(*) FROM ledger_inputs UNION ALL SELECT 'ledger_observations', count(*) FROM ledger_observations UNION ALL SELECT 'findings', count(*) FROM findings UNION ALL SELECT 'alert_recipients', count(*) FROM alert_recipients UNION ALL SELECT 'alert_deliveries', count(*) FROM alert_deliveries UNION ALL SELECT 'radar_progress', count(*) FROM radar_progress UNION ALL SELECT 'identity_logins', count(*) FROM identity_logins UNION ALL SELECT 'summary_recipients', count(*) FROM summary_recipients UNION ALL SELECT 'summary_deliveries', count(*) FROM summary_deliveries UNION ALL SELECT 'document_acceptances', count(*) FROM document_acceptances"
cd /opt/witnyx
counts() {
    docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -At -F ' ' -v ON_ERROR_STOP=1 -c "$COUNTS" </dev/null
}
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT=/var/backups/witnyx/witnyx-$STAMP
mkdir -p /var/backups/witnyx
# An upload can arrive at any time, so the counts are taken before and after the dump. The dump is kept only when
# they agree: then nothing changed while it was taken, and the counts are the dump's own.
tries=0
while :; do
    BEFORE=$(counts)
    docker compose --env-file deploy/.env exec -T db pg_dump -U witnyx_owner -d witnyx -Fc </dev/null > "$OUT.dump"
    AFTER=$(counts)
    [ "$BEFORE" = "$AFTER" ] && break
    tries=$((tries + 1))
    [ "$tries" -lt 3 ] || { echo "backup: FAILED: rows changed during each of 3 dumps"; exit 1; }
done
echo "$AFTER" > "$OUT.counts"
rsync -a -e "$DEST_SSH" "$OUT.dump" "$OUT.counts" "$DEST:witnyx/db/"
rsync -a --ignore-existing -e "$DEST_SSH" "$(docker volume inspect -f '{{ .Mountpoint }}' witnyx-artefacts)/sha256/" "$DEST:witnyx/artefacts/sha256/"
# 10020 minutes are 6 days 23 hours: the daily run deletes a dump on its seventh day, so the server keeps its dumps 7 days (-mtime counts whole days and would keep one up to 8).
find /var/backups/witnyx -name 'witnyx-*' -mmin +10020 -delete
echo "backup: witnyx-$STAMP copied"
EOF
```

Put your `DEST` and `DEST_SSH` lines back into `/opt/witnyx/backup.sh` on the server, then run it once by hand: `ssh root@SERVER /opt/witnyx/backup.sh`. It should end with `backup: witnyx-<time> copied`. The newest counts file then has twenty-one lines, from `evidence_chains <n>` to `document_acceptances <n>`:

```bash
ssh root@SERVER 'cat "$(ls -t /var/backups/witnyx/*.counts | head -n 1)"'
```

### 9.1 Restore drill

Restore the newest backup as in C1 step 9.5 (its first command, unchanged), then run this check instead of C1's. Besides C1's checks, it compares all twenty-one counts, checks that every deploy row has its `deploy` entry, that row-level security is on for the eighteen tables (the tenant tables, the anchors and the chains) and that the nine definer functions belong to `witnyx_definer`, and also checks the artefacts the ledger names.

**The definer role comes first (plan C5B1).** From plan C5B1 on, the dump names the role `witnyx_definer` as the owner of the nine `SECURITY DEFINER` functions, and grants it rights on eleven tables. A dump never holds a role: roles belong to the whole server. The drill's database volume is new, so `deploy/db-init` runs when C1's command starts it, and `02-definer-role.sql` there makes the role before `pg_restore` reads the dump. So C1's command needs no change, as long as `/opt/witnyx/deploy/db-init` on the server holds that file (the C5B1 upgrade copies it). If it does not, `pg_restore --exit-on-error` stops at `role "witnyx_definer" does not exist`. Then remove the drill as in C1 step 9.5, copy the file to the server, and start again:

```bash
scp deploy/db-init/02-definer-role.sql root@SERVER:/opt/witnyx/deploy/db-init/
```

A dump taken before the C5B1 upgrade still names the superuser as the functions' owner, so check 4 below fails for it. Run the drill on a dump taken after the upgrade.

```bash
ssh root@SERVER 'bash -s' <<'EOF'
set -euo pipefail
DRILL="docker compose -p witnyx-drill --env-file /root/restore-drill/drill.env"
cd /opt/witnyx
sql() { $DRILL exec -T db psql -U witnyx_owner -d witnyx -At -F ' ' -v ON_ERROR_STOP=1 -c "$1" </dev/null; }
# 1. The row counts match those written beside the dump (the same query as backup.sh).
COUNTS=$(sql "SELECT 'evidence_chains', count(*) FROM evidence_chains UNION ALL SELECT 'evidence_entries', count(*) FROM evidence_entries UNION ALL SELECT 'anchors', count(*) FROM anchors UNION ALL SELECT 'anchor_leaves', count(*) FROM anchor_leaves UNION ALL SELECT 'tenants', count(*) FROM tenants UNION ALL SELECT 'services', count(*) FROM services UNION ALL SELECT 'identities', count(*) FROM identities UNION ALL SELECT 'api_keys', count(*) FROM api_keys UNION ALL SELECT 'deploys', count(*) FROM deploys UNION ALL SELECT 'deploy_components', count(*) FROM deploy_components UNION ALL SELECT 'ledger_fetches', count(*) FROM ledger_fetches UNION ALL SELECT 'ledger_inputs', count(*) FROM ledger_inputs UNION ALL SELECT 'ledger_observations', count(*) FROM ledger_observations UNION ALL SELECT 'findings', count(*) FROM findings UNION ALL SELECT 'alert_recipients', count(*) FROM alert_recipients UNION ALL SELECT 'alert_deliveries', count(*) FROM alert_deliveries UNION ALL SELECT 'radar_progress', count(*) FROM radar_progress UNION ALL SELECT 'identity_logins', count(*) FROM identity_logins UNION ALL SELECT 'summary_recipients', count(*) FROM summary_recipients UNION ALL SELECT 'summary_deliveries', count(*) FROM summary_deliveries UNION ALL SELECT 'document_acceptances', count(*) FROM document_acceptances")
[ "$COUNTS" = "$(cat /root/restore-drill/witnyx-*.counts)" ] && echo "counts match: $(echo $COUNTS)" || { echo "FAILED: counts differ:"; echo "$COUNTS"; exit 1; }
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
 WHERE a.tree_size = 1 AND a.root <> encode(sha256('\x00'::bytea || decode(l.entry_hash, 'hex')), 'hex')
UNION ALL
SELECT 'deploy without its entry', d.evidence_chain_id, d.evidence_seq FROM deploys d
  LEFT JOIN evidence_entries e ON e.chain_id = d.evidence_chain_id AND e.seq = d.evidence_seq AND e.type = 'deploy'
 WHERE e.seq IS NULL")
[ -z "$PROBLEMS" ] && echo "chains check out" || { echo "FAILED:"; echo "$PROBLEMS"; exit 1; }
# 3. Row-level security is on for the eighteen tables.
[ "$(sql "SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relrowsecurity AND relname IN ('evidence_chains', 'evidence_entries', 'anchors', 'anchor_leaves', 'tenants', 'services', 'identities', 'api_keys', 'deploys', 'deploy_components', 'findings', 'alert_recipients', 'alert_deliveries', 'radar_progress', 'identity_logins', 'summary_recipients', 'summary_deliveries', 'document_acceptances')")" = 18 ] && echo "row-level security is on" || { echo "FAILED: row-level security is off for one of the eighteen tables"; exit 1; }
# 4. The definer functions are exactly the nine, and each belongs to witnyx_definer, which deploy/db-init made before the restore.
[ "$(sql "SELECT string_agg(proname || ' ' || pg_get_userbyid(proowner), ', ' ORDER BY proname) FROM pg_proc WHERE pronamespace = 'public'::regnamespace AND prosecdef")" = "witnyx_anchor_add witnyx_definer, witnyx_anchor_heads witnyx_definer, witnyx_anchor_tree witnyx_definer, witnyx_api_key witnyx_definer, witnyx_chain_tenants witnyx_definer, witnyx_login witnyx_definer, witnyx_production_purls witnyx_definer, witnyx_sign_up witnyx_definer, witnyx_tenant_ids witnyx_definer" ] && echo "definer functions belong to witnyx_definer" || { echo "FAILED: a definer function is missing or has another owner"; exit 1; }
# 5. Every artefact the evidence and the ledger name is in the restored volume, with the right content.
ARTEFACTS=$(docker volume inspect -f '{{ .Mountpoint }}' witnyx-drill-artefacts)
sql "SELECT a->>'sha256' FROM evidence_entries, jsonb_array_elements(canonical::jsonb->'artefacts') a UNION SELECT token_sha256 FROM anchors UNION SELECT trust_sha256 FROM anchors WHERE trust_sha256 IS NOT NULL UNION SELECT artefact_sha256 FROM ledger_fetches UNION SELECT artefact_sha256 FROM ledger_observations" \
  | while read -r H; do echo "$H  $ARTEFACTS/sha256/${H:0:2}/${H:2:2}/$H"; done \
  | sha256sum -c --quiet - && echo "artefacts check out"
EOF
```

Expected: `counts match: evidence_chains <n> ...` (all twenty-one on one line), `chains check out`, `row-level security is on`, `definer functions belong to witnyx_definer` and `artefacts check out`. The root check still covers only anchors with one leaf. With tenant chains, most anchors now have several leaves; those wait for plan C4's verify command.

Then remove the drill as in C1 step 9.5.

## Never

- Never show an API key, the GitHub token or the NVD API key anywhere but where it is used: the customer's CI secret store, and `deploy/.env`. Never paste the output of `docker compose config`: it shows every secret in `deploy/.env`.
- Never run an administration command as `migrate` or with the owner's credentials. They run in `app`, as the application role, under row-level security.
- Never change the ledger tables by hand, except as in step 8.4, and never touch an evidence table.
- Never give the app a public port (ruling 34): from plan C5B1, only the TLS proxy publishes ports, once the owner goes public (C5B1 runbook, step 4).
- Everything under "Never" in `c1-runbook.md` still holds.
