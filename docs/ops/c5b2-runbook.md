# Runbook: the monthly summary, the legal pages and the free private beta (plan C5B2)

> History: this runbook is how the hosted service at witnyx.dev was planned to run (plan C5B2). It is not the guide for your own server: see [docs/self-host.md](../self-host.md). Its commands, names and counts are as of that plan; the code and its tests are the reference.

The owner does these steps; an agent may prepare commands and drafts, but never creates accounts, signs or accepts an agreement, writes to a design partner or sends them an email, invites a person, pays, or enters credentials. They follow `c5b1-runbook.md` on the same server, with the same paths and names: one VM, exactly one application instance (C1 ruling 13).

`CLOUD-CHECKOUT` stands for your checkout of this repository on your Mac, and `WITNYX-CHECKOUT` for your checkout of `witnyx/witnyx`, from which the image build takes the core library (C2 step 3). `app.witnyx.dev` is the C5B1 runbook's example of the public host, and `https://witnyx.dev` is this runbook's example of the website's address, written `<website>` in the text: replace both everywhere with yours if they differ.

When plan C5B2 was written, no command of this runbook was run against a server or a compose project. The SQL of steps 2.2, 4.1 (condition 6), 5.5, 6.5 and 8 was run against a scratch PostgreSQL 18 (`postgres:18-alpine`) that migrations V1 to V11 had created, with test rows. The answers of the administration commands, the summary's text and the log lines were read from the code and its tests (`AdminCommandsTest`, `SummaryTextTest`, `SummaryJobTest`, `LegalPagesTest`), and `DeploymentFilesTest` checks against the code every log line of step 10 and every other `summary: ` line the runbook quotes. Not run at all: the upgrade and the rollback, the redirects through the proxy, and a summary sent through a real mail provider; each of those says that no test covers it.

## 0. Decisions needed first

| Decision | Reference | Default if undecided |
|---|---|---|
| Origin binding: how a reader can tell that a dossier was made by the service (C4 runbook step 0) | amendment A5 | No dossier goes to a partner during the beta, and web exports stay off |
| Which people of each partner get the monthly summary | ruling 4 | Nobody: no summary goes out |

## 1. What C5B2 changes

- **Database.** Migration V11 adds two tenant tables, both under row-level security (enabled, not forced, as since C2):
  - `summary_recipients`: who gets the monthly summary, one row per person, nobody by default. Erasing the person removes their row (the foreign key cascades), as for `alert_recipients`.
  - `summary_deliveries`: one row per attempt to send a month's summary to one person, with the email's message ID and what the mail server answered (`accepted`, `refused` or `failed`). It is append-only: a trigger refuses any change or deletion, as for `alert_deliveries`.

  No new definer function, no new secret, no new port and no new container.
- **The monthly summary** (step 6). A daily job sends each named person last month's summary by email during the first days of a month: deploys recorded, findings, the median time to fix, gaps and the sources' coverage, read from the tenant's evidence. It is off by default, and it goes out only while alerts are on too.
- **Who gets it is named, never assumed.** Three administration commands, `summary-recipient-add`, `summary-recipient-remove` and `summary-recipient-list`, and a switch for each person on the web app's home page, "Email me the monthly summary". `summary-preview` prints a month's summary without sending it.
- **Links to the legal pages.** `/legal/privacy`, `/legal/processing-agreement` and `/legal/sub-processors` answer `302` to the website's `service-privacy.html`, `processing-agreement.html` and `sub-processors.html`, signed out or in, and start no session and set no cookie. Without a website address (`witnyx.web.website-url`), or with the web off, they answer `404`. A footer on the signed-out page and on every signed-in page of the web app shows the three links.
- **The legal pages themselves** are drafts in the website repository (`witnyx/website`), not in this one: the service's privacy notice, the processing agreement (the EU's standard contractual clauses of Decision (EU) 2021/915 by reference, with Annexes I to IV) and the sub-processor list. They stay drafts until the lawyer's review, and this plan publishes nothing.
- **Support can see which bound refused an SBOM.** A refused SBOM writes one WARN line naming the bound it met, at most one a minute for each bound (C5B1 runbook, steps 7.4 and 8.1).
- **Backups.** The counts file beside each dump has 20 lines now, ending with `summary_deliveries <n>` (step 2.3).

## 2. Upgrade to C5B2 (nothing goes out)

### 2.1 Build the image and copy it

Take a backup first:

```bash
ssh root@SERVER /opt/witnyx/backup.sh
```

Build the image with the script, as in C5B1 step 2.1, and tag it `c5b2`:

```bash
cd CLOUD-CHECKOUT
git status --short
IMAGE_TAG=witnyx-cloud:c5b2 WITNYX_CORE_REPO=WITNYX-CHECKOUT deploy/build-image.sh
docker image inspect --format '{{ index .Config.Labels "com.witnyx.core-commit" }} {{ index .Config.Labels "com.witnyx.cloud-commit" }}' witnyx-cloud:c5b2
cat .github/core-ref && git rev-parse HEAD
docker save witnyx-cloud:c5b2 | gzip | ssh root@SERVER 'gunzip | docker load'
```

Expected, as in C5B1 step 2.1: `git status --short` prints nothing; the script ends with `build-image: built witnyx-cloud:c5b2 with the core at <commit>, from the cloud commit <commit>`; and the `inspect` line prints the same two commits as the `cat` and `git rev-parse` line. Keep the C5B1 image on the server (`witnyx-cloud:c5b1`): the rollback (step 11) needs it.

Of the deployment files, only the example settings changed: they gain a commented `summary` block and, in the `web` block, `website-url`. `compose.yaml`, the proxy's `Caddyfile`, `deploy/db-init` and `deploy/env.example` are as C5B1 left them. Copy the example, and set the version:

```bash
scp deploy/config/application.yml.example root@SERVER:/opt/witnyx/deploy/config/
ssh root@SERVER 'cd /opt/witnyx && sed -i "s/^APP_VERSION=.*/APP_VERSION=c5b2/" deploy/.env && grep "^APP_VERSION=" deploy/.env'
```

Expected: `APP_VERSION=c5b2`. Your `deploy/config/application.yml` does not change in the upgrade: both new switches are off by default, so nothing is sent and the footer's links answer `404` until step 4.

### 2.2 Start the new build, and check V11

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env up -d --wait app && docker compose --env-file deploy/.env ps -a'
```

Expected: the command ends with `Container witnyx-app-1 Healthy`, and `ps -a` shows `migrate` exited with code 0 and `app` `running` and `(healthy)` with image `witnyx-cloud:c5b2`, beside `db` (and `proxy`, once you are public: see C5B1 step 2.6 for what uploads see while the app restarts).

Check the migration:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs migrate | grep -E "Migrating|Successfully applied|migrate:"'
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -At' <<'SQL'
SELECT string_agg(version, ',' ORDER BY installed_rank) FROM flyway_schema_history WHERE success;
SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relname IN ('summary_recipients', 'summary_deliveries') ORDER BY relname;
SELECT tgname, tgenabled FROM pg_trigger WHERE tgname = 'summary_deliveries_append_only';
SELECT (SELECT count(*) FROM summary_recipients), (SELECT count(*) FROM summary_deliveries);
SQL
```

Expected: the log shows `Migrating schema "public" to version "11 - monthly summary"`, `Successfully applied 1 migration to schema "public", now at version v11` and `migrate: database migrations applied; exiting`. The queries print, in order:

```
1,2,3,4,5,6,7,8,9,10,11
summary_deliveries|t|f
summary_recipients|t|f
summary_deliveries_append_only|O
0|0
```

That is: every migration up to V11; row-level security enabled and not forced on both new tables; the trigger that keeps `summary_deliveries` append-only, enabled; and both tables empty.

Health is `UP`, and the legal pages' addresses answer `404`, since no website address is set yet:

```bash
ssh root@SERVER 'curl -s http://127.0.0.1:8080/actuator/health/readiness; echo; curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080/legal/privacy'
```

Expected: `{"status":"UP"}`, then `404`. Then check an upload over the tunnel with C2 step 6 (its key, then its revoked key): `HTTP 201`, then `HTTP/1.1 401`, as before.

Preview the check tenant's summary of the current month (the tenant of C2 step 6). It reads the tenant's chain and the ledger with the new code, and sends and writes nothing:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app summary-preview CHECK-TENANT-ID "$(date -u +%Y-%m)"'; echo "exit $?"
```

Expected: the subject of the current month, such as `Witnyx monthly summary: December 2026`, an empty line, then the body: the subject again, `Organisation: <the check tenant's name>`, the period from the first of the month at 00:00 UTC up to now, and the sections of step 6.2. It ends with the paragraph that begins `You receive this summary because`, with no `Web app:` line (a preview has no links), then `exit 0`.

### 2.3 Backups: reinstall `backup.sh` after V11, then the restore drill

Install the current `backup.sh` from the C2 runbook's step 9 now that V11 has run, and not before: its counts name the two new tables, so before V11 every backup would stop at `relation "summary_recipients" does not exist`. Note your two destination lines first, as that step says, install the script as that step gives it (its pruning line now reads `-mmin +10020`, so the server keeps its dumps 7 days, as the privacy notice says), put the lines back into the new script, and run it once by hand: `ssh root@SERVER /opt/witnyx/backup.sh`. It ends with `backup: witnyx-<time> copied`. The newest counts file:

```bash
ssh root@SERVER 'cat "$(ls -t /var/backups/witnyx/*.counts | head -n 1)"'
```

Expected: 20 lines, from `evidence_chains <n>` to `summary_deliveries <n>`, the last two `summary_recipients 0` and `summary_deliveries 0`. 18 lines means the old `backup.sh` is still installed.

Then run the restore drill (C2 step 9.1) on that dump, the first one taken after the upgrade: it compares all twenty counts and checks that row-level security is on for the thirteen tenant tables. A dump taken before the upgrade has neither table, and its drill fails at the counts.

After a restore, do the following before the app's first start; the administration commands need only the database. If the app must start first, set `enabled: false` in the `alerts:` block of `deploy/config/application.yml` before it starts, which also stops the summary, and once these are done set it back to `true` and run `docker compose --env-file deploy/.env restart app` (C3 runbook, step 5).
- **Erase again** every person erased since the backup was taken, from your register of erasures, kept outside the service: the restore brings their name, address and rows back, and an already-erased person could otherwise get an alert at once, or the summary on days 1 to `send-days`.
- **Summary recipients** added after the backup are gone, and removed ones are back: add or remove them again (step 6.4), and set the recipients right before the first start.
- **A person's own switch-off** made in the web app after the backup comes back on, and nothing records it, so you cannot see it: ask your partners' people to check their switch, or tell them to switch it off again.
- **Delivery rows** written after the backup are gone, and only a row stops a send, so a person whose row was lost gets that month's summary again at a run on days 1 to `send-days` (as with alerts, C3 step 11); to avoid that second copy, keep the summary, or alerts, off until after day `send-days`, and the people not yet reached then get nothing for that month.

### 2.4 What changed for you

- **The web app has a footer** with "Privacy notice", "Processing agreement" and "Sub-processors". The links answer `404` until you set the website address (step 4.2).
- **The home page has a "Monthly summary" section** with the switch "Email me the monthly summary". A person may switch it on now; nothing is sent while the summary is off.
- **Four new administration commands** (`summary-recipient-add`, `summary-recipient-remove`, `summary-recipient-list` and `summary-preview`); the usage text lists them.
- **A refused SBOM names its bound in the log** (C5B1 runbook, step 8.1). The answer to the CLI is the same `413` as before.
- **Nothing in `deploy/.env` changes.** The summary needs no secret: it sends through the mail settings and the sender address of the alerts (C3 step 5).

## 3. The settings

All of them go into `deploy/config/application.yml`, under `witnyx:`. Step 4.2 sets them.

| Setting | Default | What it does |
|---|---|---|
| `witnyx.summary.enabled` | `false` | The summary's switch. Summaries go out only while it and `witnyx.alerts.enabled` are both `true` (ruling 9): the alerts' switch is the one that checks the mail settings at start and gives the sender address, `witnyx.alerts.from`. With the summary on and alerts off, the start-up log has one WARN line, `summary: no summary goes out while witnyx.alerts.enabled is false`, and nothing is sent |
| `witnyx.summary.cron` | `0 5 6 * * *` | When the job runs, in UTC: daily at 06:05, after the radar's 05:55 run and the anchor's 05:20, away from the archiver's :15. `-` turns the schedule off |
| `witnyx.summary.send-days` | `7` | On which days of a month a run sends: days 1 to 7, from 1 to 28 so that the window fits every month |
| `witnyx.web.website-url` | empty, read as no website | The website that holds the legal pages: `https` (or `http` to a loopback host), a host, and an empty or `/` path; no user info, query or fragment. The `/legal/...` addresses redirect to it, and the summary links to the privacy notice only while it is set |
| `witnyx.web.enabled`, `witnyx.web.base-url` | as in the C5A runbook, step 5.3 | The summary links to the web app (`<base-url>/`) and to the privacy notice (`<base-url>/legal/privacy`) only while the web is on, its settings pass their check, and, for the privacy notice, the website address is set (amendment A12). A summary made with the web off, or with a web setting that failed its check, has no links, and the job writes no line about it |

A value of the summary that is not valid (a cron that is not a cron expression, `send-days` outside 1 to 28) stops the app at start; the log's `APPLICATION FAILED TO START` report names the reason, `witnyx.summary.cron must be a cron expression, or - to disable the schedule` or `witnyx.summary.send-days must be from 1 to 28`. A website address that fails its check turns the web off, as every web setting does since C5B1 (C5A step 6): the start-up log has `web: witnyx.web.website-url, when set, must be an https URL (or http to a loopback host) with no path, user info, query or fragment; the web stays off until the setting is corrected and the service restarted`.

## 4. Start the beta

### 4.1 The conditions, all of them first

Starting the beta is the owner's step (ruling 2). Nothing in this plan starts it. Every condition holds first:

1. **The host is public** (C5B1 runbook, step 4, with every condition of its step 4.1: the owner's legal checks, the provider, the host name, DNS and the firewall), and the checks of its step 5 passed.

Conditions 2 to 4: the hosted service's business plan; not part of this repository.

5. **Email, the web app and the summary are on**: `witnyx.alerts.enabled` (C3 runbook, step 5, with the daily check set to `ALERTS=on`), `witnyx.web.enabled` with `base-url` the public address (C5A step 6, C5B1 step 4.3), `witnyx.web.website-url` set, and `witnyx.summary.enabled` (step 4.2). Both statements of the privacy notice about the summary then come true: it reaches the people named, and it links to the notice.
6. **A primary timestamp provider is configured** (C1 runbook, step 5), the qualified one or the interim non-qualified one, and the record is anchored. Check the anchors themselves, as C1 step 7 does:

   ```bash
   ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -c "SELECT provider, qualified, max(created_at) AS newest FROM anchors GROUP BY provider, qualified ORDER BY newest DESC"'
   ```

   Anchors are made at twenty past each hour, and only for a record with something new, so make an upload over the tunnel first (C2 step 6), wait for the next twenty past, then run the query. Expected: a row for the provider you configured, with the `qualified` value you set, whose `newest` is within about the last hour. Without a recent upload, `newest` may be older, and that is no fault. As a second check, `ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs --since 24h app | grep -c "no primary timestamp provider"'` prints `0`; on its own it proves little, since it also prints `0` while the anchor job is off (`anchor: disabled by configuration`) or in the first hour after the app was recreated.
7. **No dossier goes to a partner until you have decided origin binding** (C4 runbook, step 0): web exports stay off (`witnyx.web.exports-enabled: false`, C5A step 10), and `dossier-export` is for your own checks only. Tell each partner so before they join.

### 4.2 Turn the summary on, and set the website address

Alerts and the web are on already (C3 step 5, C5A step 6); this step sets the rest of condition 5. On the server, with an editor, add the lines below to `deploy/config/application.yml`, inside the `witnyx:` block, merging `website-url` into the `web:` block that is already there and leaving its other lines as they are:

```bash
ssh root@SERVER
nano /opt/witnyx/deploy/config/application.yml
```

```yaml
witnyx:
  summary:
    enabled: true
  web:
    website-url: https://witnyx.dev
```

`cron` and `send-days` keep their defaults (step 3); add them under `summary:` only to change them. Then restart the app, wait until it is healthy, and read its start-up log (C5B1 step 2.5); the `up -d app` command alone would not read the file again:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env restart app && docker compose --env-file deploy/.env up -d --wait app && docker compose --env-file deploy/.env logs --tail 30 app'
```

Expected: no line `web: ... the web stays off`, and no line `summary: no summary goes out while witnyx.alerts.enabled is false`. A restart signs everyone out.

The legal pages' addresses now redirect, on the server and through the proxy:

```bash
ssh root@SERVER 'curl -s -o /dev/null -w "%{http_code} %{redirect_url}\n" http://127.0.0.1:8080/legal/privacy'
curl -sS -o /dev/null -D - https://app.witnyx.dev/legal/sub-processors | grep -i -E '^(HTTP/|location:|set-cookie:)'
```

Expected: `302 https://witnyx.dev/service-privacy.html`; then `HTTP/2 302` and `location: https://witnyx.dev/sub-processors.html`, with no `set-cookie` line. `LegalPagesTest` covers the answers; only this shows them on the real host. Open `https://app.witnyx.dev` in a browser too: the footer's three links open the website's pages, signed out and signed in.

To turn the summary off again, set `enabled: false` under `summary:` (or remove the block), then run the restart line above. Nobody's recipient row changes.

### 4.3 The first summary, to yourself

Before any partner's person, add yourself as a summary recipient in your own tenant (the one of C5A step 9), with step 5.7's `summary-recipient-add` line, or with the switch on the web app's home page. On day 1 of the next month, after 06:05 UTC, read the summary in your mail client:
- the email's source has `Authentication-Results` with `spf=pass`, `dkim=pass` and `dmarc=pass` for your sender domain (as C3 step 10 checks for alerts);
- it ends with `Web app: https://app.witnyx.dev/` and `Privacy notice: https://app.witnyx.dev/legal/privacy`, and the second link opens `<website>/service-privacy.html`;
- the log has the run's line, `summary: <n> tenants (0 stopped) for <yyyy-MM>: <n> emails (<n> accepted, 0 refused, 0 failed)` (step 6.5).

No test covers a summary through your real mail provider: `SummaryJobTest` sends to a loopback mail server.

## 5. Take a design partner on

In this order: steps 5.1 to 5.4 before their first upload, which step 5.5 checks, and steps 5.6 and 5.7 right after it.

### 5.1 The processing agreement and the beta terms

The hosted service's business plan; not part of this repository.

### 5.2 The tenant and its people

Create the tenant with C2 step 4's `tenant-create`, under the partner's company name. Then invite each person the partner named with `identity-create` (C5A step 7), with the address you confirmed with their contact. It prints `identity user:<uuid>`; write down who each one is in your own records, since the service never prints a name.

Then write to each person yourself; an agent never writes or sends it. The invitation says:
- where to sign in: `https://app.witnyx.dev`, then "Sign in", with the provider account whose verified address you invited;
- **where the privacy notice is**: `https://app.witnyx.dev/legal/privacy`, which opens `<website>/service-privacy.html`. The person's name and address come from their employer, not from them, so GDPR Art. 14(3)(b) may want the notice at your first communication with them, and the notice itself says that the invitation links to it. Alert emails do not carry the link yet (a follow-up); the monthly summary does.

### 5.3 Its services and keys

Create one service for each thing the partner deploys, and one API key for each service, with C2 step 4's `service-create` and `key-create`. The key is shown once, and it goes straight into the partner's CI secret store as `WITNYX_API_KEY`: never into a ticket, a chat, an email or a file (C2 step 4). Agree with the partner beforehand how it gets there without passing through any of those. Keep the tenant ID, the service IDs and each key's prefix with their record; none of them is secret. A lost key is replaced and revoked as C2 step 5 says.

### 5.4 The CLI in their CI

The partner installs the CLI's public release and adds, after each production deploy in their pipeline:

```bash
witnyx upload --sbom bom.json --env production
```

- `WITNYX_API_KEY` comes from their CI secret store (step 5.3). Without it the CLI refuses and sends nothing.
- **`--env` must be one of `witnyx.ledger.production-environments`** (`production` by default, C2 step 0). The radar watches only those environments, and only their deploys open findings and alerts; the summary lists each production environment of a service that had no deploy in the month. An upload with any other name is recorded and never watched. Agree the name with the partner, and if they deploy to several production environments, add each name to that setting first, and to the C3 daily check's `PRODUCTION` (C3 step 5.6).
- `--report report.json` sends the report of `witnyx check` with the SBOM; `--event release` records a release that is not a deploy, which the summary counts apart; `--commit` defaults from the CI's own variables (spec section 9).
- An upload that fails does not stop their deploy: the CLI warns, remembers the failure and reports it with the next upload that succeeds, as an upload gap, which the summary counts under "Failed uploads your CI reported". `--require-upload` makes a failed upload fail the step instead.

### 5.5 The first upload

Their CI log shows `Uploaded bom.json (<n> components) to app.witnyx.dev: deploy <uuid>, evidence entry <seq>, commit <sha> (from <variable>).`, where the variable is the CI's own, such as `GITHUB_SHA` or `CI_COMMIT_SHA`, or `--commit` when they pass one; with no commit at all the line ends at `evidence entry <seq>.` Check it as the owner too:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -v tenant=TENANT-ID' <<'SQL'
SELECT d.received_at, s.name AS service, d.environment, d.event FROM deploys d JOIN services s ON s.id = d.service_id WHERE d.tenant_id = :'tenant' ORDER BY d.received_at DESC LIMIT 5;
SQL
```

Expected: their deploy, with `environment` a name of `production-environments` and `event` `deploy`. Another environment name means the radar will not watch it: ask them to correct `--env` (step 5.4). An upload refused with `413` at a value bound has a line in the log naming the bound (C5B1 runbook, step 8.1): match it to the partner's upload by its time.

### 5.6 Alert recipients

Add the people the partner named for alerts with C3 step 6's `alert-recipient-add`, for all their services or for one. A signed-in person can also switch alerts on or off for themself, per service, on the service's page in the web app ("Email me about new findings in this service").

### 5.7 Summary recipients, and a preview

Add each person the partner named for the monthly summary, then list them:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app summary-recipient-add TENANT-ID user:PERSON-UUID'
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app summary-recipient-list TENANT-ID'
```

Expected: `summary-recipient user:<uuid>`; then one `summary-recipient user:<uuid>` line per recipient, sorted, with no names and no addresses. Adding the same person twice is not an error. An unknown tenant gets `unknown tenant`, and a person who is not the tenant's, or was erased, `unknown identity`, each with exit code 1.

Then preview their summary of the current month, and read it as they will:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app summary-preview TENANT-ID "$(date -u +%Y-%m)"'; echo "exit $?"
```

Expected: as in step 2.2, with `Organisation: <the partner's name>`, and their first upload counted under `Deploys recorded`, by service and environment. The first summary they receive covers the month in which they joined, from its first day.

## 6. The monthly summary

### 6.1 When it goes out

- **Daily at 06:05 UTC**, the job runs (`cron`). On days 1 to 7 of a month (`send-days`), a run sends the previous month's summary: from its first day at 00:00 UTC up to the first day of the next month at 00:00 UTC. On any other day it reads nothing, sends nothing and writes no line.
- **To each recipient still to get it**: a person with an `accepted` or `refused` row for that month gets nothing more for it. A `failed` attempt is tried again at the next run within the send days, and never twice on one UTC day, whatever `cron` says (R29); a person whose every attempt failed by day 7 gets nothing for that month.
- **A tenant's first summary covers the month it was created in**, from that month's first day, even if it joined late in the month. A tenant created at or after a month's end gets no summary for that month (R28).
- **A month the service missed entirely is not sent late** (amendment A8): if no run reached its end on days 1 to 7 (the app was down, the summary or alerts were off), that month's summary goes to nobody, and no line says so.
- **Only the app sends it.** An administration run never sends a summary, though it reads the same `deploy/config/application.yml`: every administration line sets `WITNYX_ALERTS_ENABLED=false`, and with alerts off no summary goes out (ruling 9, R30). Keep that option on any administration line you write yourself (C2 step 4).
- **The address is read at send time**: an erased person has no row and gets nothing; a person who is invited and has not signed in yet, or whose sign-in was unlinked, still gets it.
- **Plain text**, from `witnyx.alerts.from`, through the alerts' mail settings, one email per person, with the subject `Witnyx monthly summary: <Month> <year>`: fixed text and the month in English, nothing of the customer's.
- An email the mail server accepted just before the service stopped, before its row was written, goes out again at the next run (amendment A9), as an alert would.
- Sending writes no evidence entry: the summary is a view of the record, not an event in it, and the dossier format stays version 1.

### 6.2 What it says

Its numbers are read from the tenant's evidence (its chain), the ledger and the sources' coverage, never from the tables the radar and the web app keep (`deploys`, `findings`, `alert_deliveries`), and they are as the record stood when the summary was made, which the text says with that time. In order:
- **The heading**: the subject again and `Organisation: <tenant>`, then the period and when the summary was made.
- **Deploys recorded** and **Releases recorded**, each by service and environment.
- **Findings**: opened, closed as fixed, closed as removed, marked not affected, and open at the end of the period, with how many of those were known exploited (opened as exploited, or listed as exploited in the ledger before the end of the period).
- **Response**: alert emails accepted by the mail server, acknowledgements recorded, and the median time to fix with the number of findings it is taken over (from the first accepted alert email, or from the opening when none was accepted, to the deploy that closed the finding; findings marked not affected are left out). With no finding closed, the line reads `Median time to fix: no finding was closed in <Month> <year>`; when every finding closed had been marked not affected first, `Median time to fix: none, as each finding closed was marked not affected`.
- **Failed uploads your CI reported**, by service and environment.
- **A late close**: a finding whose closing deploy was recorded in one month, but whose closing entry the radar wrote only after that month's summary was made, counts as closed in neither month's summary (true to the log as it stood); recipients reached on different send days can see different numbers for the same month.
- **Production environments without a deploy**: for each service with a deploy recorded by the end of the period, each production environment with no deploy in the month. A release is not a deploy.
- **Source coverage**: for each vulnerability source, its snapshots in the period and its gaps.
- **The dossier's fixed statement**, word for word.
- **Why the person gets it and how to stop it**: the switch on the web app's home page, or asking whoever invited them. Then, when the web is on and the website address is set, `Web app: <base-url>/` and `Privacy notice: <base-url>/legal/privacy`.

The tenant, service and environment names show invisible and control characters as visible escapes, and are cut after 100 characters with ` (cut)`. A section lists at most 50 lines of services and environments, and counts the rest (`and 12 more`). The summary names no person and holds no email address.

### 6.3 A preview

`summary-preview <tenant-id> <yyyy-MM>` (step 5.7's line) prints the subject, an empty line and the body that month's summary has, for any month up to the current one, whose period then ends now, even a month before the tenant existed, which the job never sends (step 6.1). It has no links, sends nothing and writes nothing. It prints the tenant's and its services' names, which you know, and no person. Refusals, each with exit code 1: `bad month` (a month not written as `2026-11`), `the month must not be after the current one`, `unknown tenant`, `the history of this workspace has N entries, more than the limit of L (witnyx.limits.max-history-entries)` (the tenant's chain is longer than one read takes; nothing is printed of the summary; raise that setting), and `the summary could not be made` when the tenant's chain or the ledger does not read as written: run `evidence-check` (C4 step 3) and follow its steps.

A preview runs in a one-shot container with the app's memory limit, beside the app (C5B1 step 2.4): for a large tenant, run it at a quiet hour.

### 6.4 Switching it on and off

- **You**: `summary-recipient-add` and `summary-recipient-list` (step 5.7), and to remove someone:

  ```bash
  ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app summary-recipient-remove TENANT-ID user:PERSON-UUID'
  ```

  Expected: `removed summary-recipient user:<uuid>`. Someone who is not a recipient gets `no such summary recipient` and exit code 1.
- **The person**: on the web app's home page, the section "Monthly summary" has the switch "Email me the monthly summary", with "On" or "Off" beside it. It shows only whether the person is a recipient: with the summary or alerts off, it can say "On" while nothing goes out.
- A person removed, or switched off, while a run is sending may still get that run's email, as with alerts (R27); nothing goes to them after it.
- **Erasing a person** (`identity-erase`, C5A step 7) removes their recipient row. Their delivery rows stay, naming only `user:<uuid>`.

### 6.5 Failures, and checking the send days

On each send day, after 06:05 UTC, read the summary's lines:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs --since 24h app | grep -E "summary: |alerts: email "'
```

Expected: one INFO line, `summary: <n> tenants (0 stopped) for <yyyy-MM>: <n> emails (<n> accepted, 0 refused, 0 failed)`. A run counts only the emails still due, so after the first send day `0 emails` is normal. Step 10 says what each other line means.

- **A failed email** logs through the alerts' mail sender, as `alerts: email <uuid> failed (<class> < <class>)` (amendment A13), and is tried again at the next run within the send days. The C3 runbook's daily check counts it with the alerts' WARN lines (`radar: <n> WARN lines from the radar and the alerts in the last 24 hours`, its check 6).
- **A refused email** logs `alerts: email <uuid> refused (<class> < <class>)` and is not tried again for that month. The C3 daily check reads only `alert_deliveries` for refusals, so it does not show this one: check the address as C3 step 8 says for a refused alert.
- **A tenant whose run stopped** logs `summary: the run for tenant <uuid> stopped (<class>); the emails it sent before are counted, and its other recipients are tried at a later run`, an ERROR, and the run goes on with the next tenant. An email sent before the failure is counted in the run's line and recorded (R25), and whoever is still due is tried at the next run within the send days. With `java.lang.IllegalStateException`, the tenant's chain did not read as written, or the ledger cites an entry without its document; such a failure stops that tenant's summary before any email (R12): run `evidence-check` (C4 step 3).
- **A run interrupted** while the app stops, between two tenants or two emails, logs `summary: interrupted; the run stops after <n> of <n> tenants` (WARN), never a tenant's ERROR line (R26), and then the run's INFO line. On send days (1 to 7 by default), avoid restarting the app around 06:05 UTC, and after a restart on a send day read the summary's log line: a missed run is not made up, and on the last send day no later run follows.
- **The tenant list or the sources' coverage could not be read**: one ERROR line, and nothing is sent that day, to anyone. A summary never goes out without its coverage. The database failed: check that health is `UP` and read `docker compose --env-file deploy/.env logs --tail 50 db`.
- The C3 daily check looks for ERROR lines of `radar:`, `alerts:` and `ack:` only, so a `summary:` ERROR line does not fail it: read the lines above yourself on each send day.

What went out for last month, per tenant (the time is the database's, in UTC):

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -At' <<'SQL'
SELECT tenant_id, delivery, count(*), max(attempted_at) FROM summary_deliveries WHERE month = (date_trunc('month', now() AT TIME ZONE 'UTC') - interval '1 month')::date GROUP BY tenant_id, delivery ORDER BY tenant_id, delivery;
SQL
```

Expected: one line `<tenant>|accepted|<n>|<time>` for each tenant with recipients, and `refused` or `failed` lines only for the cases above. The last attempts for one tenant:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -v tenant=TENANT-ID' <<'SQL'
SELECT month, recipient, delivery, attempted_at FROM summary_deliveries WHERE tenant_id = :'tenant' ORDER BY id DESC LIMIT 20;
SQL
```

### 6.6 The memory it holds

For each tenant with someone still to get the month's summary, the build holds in memory the tenant's whole chain (read without people's names), the package lists of the deploys that opened its findings, and the ledger's answers for that build (one per package URL and identifiers); then it drops them and goes on with the next tenant. The sources' coverage is read once per run. This sits beside the memory budget of C5B1 step 2.4, which was measured with the app otherwise idle; a summary run beside an upload at the caps was not measured. At three to five partners in their first months a chain is small. The job runs at 06:05 UTC, after the radar's 05:55 run, which reads the same kind of data.

## 7. What the agreement commits you to

The hosted service's business plan; not part of this repository.

## 8. Let a partner go

In this order, on one day agreed with the partner, after their last deploy:

1. **A final export, only once origin binding is decided** (C4 runbook, steps 0 and 4; amendment A5). Until then, no dossier goes to them, final or not. The export comes first because erasing the people strips their names from the dossier (spec section 6.4: the record keeps only `user:<uuid>`).
2. **Revoke every key** of the tenant, so that nothing more is recorded for it. Its keys that still work:

   ```bash
   ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -v tenant=TENANT-ID' <<'SQL'
   SELECT prefix, service_id, created_at FROM api_keys WHERE tenant_id = :'tenant' AND revoked_at IS NULL ORDER BY created_at;
   SQL
   ```

   Revoke each prefix, as C2 step 5 does:

   ```bash
   ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app key-revoke TENANT-ID wxk_XXXXXXXX'
   ```

   Expected: `revoked wxk_XXXXXXXX` for each, and the query above then prints `(0 rows)`. Ask the partner to remove the upload step and the secret from their CI.
3. **Erase every person** of the tenant. List them:

   ```bash
   ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app identity-list TENANT-ID'
   ```

   Then erase each `user:<uuid>` it lists:

   ```bash
   ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app identity-erase TENANT-ID user:PERSON-UUID'
   ```

   Expected: `erased user:<uuid>` for each, and `identity-list` then prints nothing. It deletes the person's name, address and sign-in link, and their alert and summary recipient rows; their open sessions end at their next request; the evidence keeps only `user:<uuid>`. Write each one into your register of erasures, kept outside the service. From now on no alert and no summary goes to anyone of that tenant.

**What stays.** No command deletes a tenant yet: its row, services, revoked keys, deploys, findings, delivery rows, its evidence chain and its artefacts stay, in the database and in every backup. The erased people's names and addresses also stay in every backup taken before the erasure: the off-site copies are never pruned, and a restore brings them back (step 2.3). While the tenant exists, the radar goes on matching its last production deploys every hour and may open findings in its chain, and the ledger keeps asking the vulnerability sources about their package URLs; no email goes out, since nobody of the tenant is left. So the C3 daily check reports that tenant's new findings as open without an accepted alert (its check 4, `alerts: FAILED: tenant <uuid>: ...`) a day after each opens, every day: expected until tenant deletion exists, and a reason to read that line's tenant before you treat it as a failure. Deleting a tenant is a follow-up, binding before the first partner leaves (`docs/plans/c5b2-followups.md`); until it exists, letting a partner go ends at item 3. What stays after the end, and why, is the lawyer's `[TO FILL: …]` on the pages (Annex II's duration and the privacy notice's retention, amendment A5). Tell the partner only what the reviewed pages say.

## 9. Points

The hosted service's business plan; not part of this repository.

## 10. The log lines you may meet

`ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs --since 24h app | grep -E "summary: |alerts: email | (WARN|ERROR) "'` shows the lines below. No line names a person, an email address, a tenant's name or a service's name: a tenant appears only as its ID.

- `summary: <n> tenants (<n> stopped) for <yyyy-MM>: <n> emails (<n> accepted, <n> refused, <n> failed)` (INFO): one run on a send day reached its end, or was interrupted. The tenants are all those it reached, the stopped ones included; the emails are those sent in that run, each counted as soon as the mail server answered.
- `summary: the run for tenant <uuid> stopped (<class>); the emails it sent before are counted, and its other recipients are tried at a later run` (ERROR): step 6.5 says what to do.
- `summary: the tenant list could not be read (<class>); nothing is sent today` (ERROR): the database failed before any tenant; the next run within the send days tries again.
- `summary: the sources' coverage could not be read (<class>); nothing is sent today` (ERROR): as above. A summary never goes out without its coverage.
- `summary: interrupted; the run stops after <n> of <n> tenants` (WARN): the app was stopping, between two tenants or two emails. On send days (1 to 7 by default), avoid restarting the app around 06:05 UTC, and after a restart on a send day read the summary's log line.
- `summary: a run is still in progress; the run is skipped` (WARN): a run took longer than a day, which should not happen. Write down the time, and treat it as a defect if it repeats.
- `summary: no summary goes out while witnyx.alerts.enabled is false` (WARN, at start): the summary is on and alerts are off (step 3). Turn alerts on (C3 step 5), or the summary off.
- `alerts: email <uuid> failed (<class> < <class>)` (WARN): an email, an alert's or a summary's, failed on the way to the mail server, which will be tried again (step 6.5). The classes are the exception chain's, never the server's words.
- `alerts: email <uuid> refused (<class> < <class>)` (WARN): the mail server refused the address. It is not tried again for that month (step 6.5).
- `web: <reason>; the web stays off until the setting is corrected and the service restarted` (ERROR, at start): a web setting failed its check, `website-url` among them (step 3). Correct it and run step 4.2's restart line.
- `ingest: SBOMs refused 413 at the <bound> bound since the last such line: <count>` (WARN): a partner's SBOM met a value bound. The C5B1 runbook's step 8.1 names each bound and says how to match the line to an upload.
- `anchor: no primary timestamp provider configured` (WARN): no anchor is made, so the beta's condition 6 (step 4.1) does not hold. Configure the provider (C1 step 5).

## 11. Rollback to C5B1

If C5B2 must go, go back to the C5B1 image; `compose.yaml` did not change, so it stays. Not tried when the plan was written:

```bash
ssh root@SERVER 'cd /opt/witnyx && sed -i "s/^APP_VERSION=.*/APP_VERSION=c5b1/" deploy/.env && docker compose --env-file deploy/.env up -d --wait app && docker compose --env-file deploy/.env logs migrate | grep -E "Current version|newer|up to date|migrate:"'
```

Expected: `Container witnyx-app-1 Healthy`, then `Current version of schema "public": 11`, the WARN line `Schema "public" has a version (11) that is newer than the latest available migration (10) !`, `Schema "public" is up to date. No migration necessary.` and `migrate: database migrations applied; exiting`.

- **V11 stays, and C5B1 does not read its tables.** Flyway ignores a migration newer than its code (its default). The new `backup.sh` and the restore drill keep counting the two tables, which still exist. Never undo V11 by hand.
- **No summary goes out, and the legal pages' addresses answer `404`**: C5B1 has neither. The `summary` block and `website-url` in `deploy/config/application.yml` are keys C5B1 does not know, and it does not read them.
- **To go forward again**, set `APP_VERSION=c5b2` and run step 2.2's `up -d --wait app`; migrate finds nothing to apply. A month whose send days passed while C5B1 ran is not sent late (step 6.1).

## Never

- Never start the beta before every condition of step 4.1, and never before the host is public (C5B1 runbook, step 4).
- Never take a partner's first upload before they have accepted the processing agreement and the beta terms.
- Never hand a dossier to a partner before you have decided origin binding (C4 runbook, step 0), and never switch web exports on for the beta (C5A step 10).
- Never promise a partner a deletion the service cannot do: no command deletes a tenant yet (step 8). Say only what the reviewed pages say.
- Never let an agent create an account, a tenant or a person for a partner, sign or accept an agreement, or write to a partner or send them an email. Those are the owner's.
- Never make anyone a summary or alert recipient whom the partner did not name (ruling 4).
- Never change `summary_recipients` or `summary_deliveries` by hand: use the commands of steps 5.7 and 6.4. `summary_deliveries` is append-only, and its trigger refuses any change.
- Never set `website-url` to a website whose legal pages are not published and reviewed.
- Never describe the summary as more than what it says: counts read from what the service received and observed, as the record stood when it was made (spec section 4).
- Never run more than one `app` container: the summary job's lock is per JVM, like the radar's (ruling 16).
- Never undo V11 by hand, not even in a rollback (step 11).
- Everything under "Never" in `c1-runbook.md`, `c2-runbook.md`, `c3-runbook.md`, `c4-runbook.md`, `c5a-runbook.md` and `c5b1-runbook.md` still holds.
