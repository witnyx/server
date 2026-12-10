# Runbook: put the radar, alerts and remediation into service (plan C3)

> History: this runbook is how the hosted service at witnyx.dev was planned to run (plan C3). It is not the guide for your own server: see [docs/self-host.md](../self-host.md). Its commands, names and counts are as of that plan; the code and its tests are the reference.

The owner does these steps; an agent may prepare commands but never creates accounts, pays, or enters credentials. They follow `c2-runbook.md` on the same server, with the same paths and names: one VM, exactly one application instance (C1 ruling 13, C3 ruling 16).

`CLOUD-CHECKOUT` stands for your checkout of this repository on your Mac, and `WITNYX-CHECKOUT` for your checkout of `witnyx/witnyx`, from which the image build takes the core library (C2 step 3).

Every SQL statement and script below was run against a scratch PostgreSQL 18 (`postgres:18-alpine`, as in `compose.yaml`) that the C3 migrations had created, and filled with test findings, recipients and deliveries, when plan C3 was written.

## 0. Decisions needed first

| Decision | Reference | Default if undecided |
|---|---|---|
| An EU-hosted mail provider with SMTP over TLS. It is a sub-processor (spec section 8). You create the account and pay | rulings 13 and 17 | None: alerts stay off. The radar still opens findings and records them in the evidence |
| The sender address and its domain, with SPF, DKIM and DMARC set at the provider. The domain also ends the `Message-ID` of every email | ruling 11 | None: alerts stay off |
| Who receives alerts: which people of each tenant, for which services | ruling 9 | Nobody: no email goes out, whatever the findings |
| The public address of the acknowledge page (`ack-base-url`) | ruling 14 | None until the owner goes public (C5B1 runbook, step 4): the page listens on loopback only, so a link in an email opens only on the server, or over an SSH tunnel |

## 1. What changes from C2

- **Database.** Migration V8 adds four tables, all under row-level security: `findings`, `alert_recipients`, `alert_deliveries` and `radar_progress`. It adds a third `SECURITY DEFINER` function, `witnyx_tenant_ids`, which lists tenant ids and nothing else, and an index on the ledger inputs. The one-shot `migrate` service applies it at the upgrade (step 4).
- **The findings are a projection.** The evidence entries `finding_opened`, `not_affected_recorded`, `alert_sent`, `alert_acknowledged`, `fixed` and `removed` are the record. A `findings` row holds the state the radar and the acknowledge page need. If the two ever disagree, the evidence is right, and the dossier of plan C4 will read only the evidence.
- **The radar job.** Every hour at :55 it visits each tenant: first remediation, then matching, then alerts (step 7). Alerts are off until you enable them (step 5); the radar runs either way.
- **The acknowledge page.** `GET /ack/{token}` shows a finding and a button; `POST /ack/{token}` records who acknowledged it. It is served on the same loopback-only port 8080 as health and the ingest API, until the owner goes public behind plan C5B1's TLS proxy (step 10; C5B1 runbook, step 4).
- **Outbound mail.** The app opens SMTP connections to your provider's host on port 587 (or 465). The C1 firewall restricts only inbound traffic, so nothing needs opening.
- **Two new secrets.** `deploy/.env` gains `WITNYX_SMTP_PASSWORD` and `WITNYX_ACK_KEY`. `compose.yaml` passes them to `app` only, and every administration line below blanks them, with the two from C2.
- **Administration.** Three new commands: `alert-recipient-add`, `alert-recipient-remove` and `finding-list` (steps 6 and 9).
- **Backups.** The counts file written beside the dump has 17 lines now, ending with `radar_progress <n>` (step 11).

## 2. Prepare the mail provider and the sender domain (owner)

An agent never does any of this.

1. Choose an EU-hosted provider that offers SMTP with STARTTLS (usually port 587) or with TLS from the first byte (usually port 465). The app refuses to send over plain SMTP to any host but loopback (ruling 17). Read the provider's terms and its data processing terms, and add it to the list of sub-processors that the processing agreement names (spec section 8).
2. Create the account, pay, and add your sender domain, with the provider's own steps. The provider shows the DNS records for SPF and DKIM; you set them at your DNS host. Add a DMARC record for the domain too.
3. Choose the sender address on that domain, for example `alerts@your-domain`. The domain also ends the `Message-ID` of every alert (`<uuid@your-domain>`).
4. From the provider's page, note the SMTP host, the port, the SMTP user name and the SMTP password. The password is a secret: it goes into `deploy/.env` (step 5) and nowhere else.

The people who receive alerts are identities of the tenant (C2 step 4). Their email addresses are stored in `identities` and used only to send. The evidence holds only `user:<uuid>`.

## 3. The acknowledge key

Every acknowledge link in an email is signed with one key. Make it on your Mac, once. It is at least 32 random bytes, in base64:

```bash
openssl rand -base64 32
```

It prints one line of 44 characters. Put it straight into `deploy/.env` as `WITNYX_ACK_KEY` (step 5), and keep a copy in your password manager. Never put it into a ticket, a chat, a commit or a shell command line.

Changing the key makes every link already sent stop working: each one answers 404. The findings stay open. Because an alert goes out only once per finding and recipient (step 7), no new email follows, so nobody can acknowledge those findings until the web app can (plan C5A's web app cannot; a later plan), except through a later alert for a finding that has become exploited. So change the key only if it has leaked, and then tell the recipients.

## 4. Upgrade to C3 (alerts stay off)

If `backup.sh` was installed from the C2 runbook's step 9 before plan C3, install the current script from that step again (put your `DEST` lines back) and run it once. The old script writes 13 counts and the restore drill compares 17, so the drill would fail with "counts differ". The current script writes 17.

Take a backup first:

```bash
ssh root@SERVER /opt/witnyx/backup.sh
```

Build the image with the script, as in C2 step 3, and tag it `c3`:

```bash
cd CLOUD-CHECKOUT
IMAGE_TAG=witnyx-cloud:c3 WITNYX_CORE_REPO=WITNYX-CHECKOUT deploy/build-image.sh
docker image inspect --format '{{ index .Config.Labels "com.witnyx.core-commit" }}' witnyx-cloud:c3
docker save witnyx-cloud:c3 | gzip | ssh root@SERVER 'gunzip | docker load'
```

Expected: `build-image: built witnyx-cloud:c3 with the core at <commit>`, and the `inspect` line prints the same commit as `cat .github/core-ref`. If it does not, do not copy the image.

Copy the changed deployment files, one by one, set the version and add the two new keys, empty:

```bash
scp compose.yaml root@SERVER:/opt/witnyx/
scp deploy/env.example root@SERVER:/opt/witnyx/deploy/
scp deploy/config/application.yml.example root@SERVER:/opt/witnyx/deploy/config/
ssh root@SERVER 'cd /opt/witnyx && sed -i "s/^APP_VERSION=.*/APP_VERSION=c3/" deploy/.env && printf "WITNYX_SMTP_PASSWORD=\nWITNYX_ACK_KEY=\n" >> deploy/.env'
```

Start the new build:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env up -d app && docker compose --env-file deploy/.env ps -a'
```

Expected: `migrate` exited with code 0, and `app` is `running` with image `witnyx-cloud:c3`. Check the migration:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs migrate | grep -E "Migrating|Successfully applied|migrate:"'
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -At' <<'SQL'
SELECT string_agg(version, ',' ORDER BY installed_rank) FROM flyway_schema_history WHERE success;
SQL
```

Expected: the log shows `Migrating schema "public" to version "8 - radar"`, `Successfully applied 1 migration to schema "public", now at version v8` and `migrate: database migrations applied; exiting`. The query prints `1,2,3,4,5,6,7,8`. Health is `UP` (C1 step 7).

Alerts are off, so the app needs neither new key yet. At the next :55 the first radar run does its work:
- Remediation sets its cursor by walking every production deploy recorded so far, once. No finding is open yet, so it records nothing.
- Matching opens a finding, with a `finding_opened` entry, for each vulnerability that affects a version in a service's latest production deploy.
- Alerts do nothing.

So after the first run, the findings of every tenant exist in the evidence, and no email has been sent. List them with step 6 before you enable alerts.

## 5. Enable alerts (owner)

Do this once, with no recipient added yet, so that nothing is sent while you check the settings.

**5.1** Put the two secrets into `deploy/.env` on the server, with an editor (the file has mode 600). Set `WITNYX_SMTP_PASSWORD=` to the provider's SMTP password and `WITNYX_ACK_KEY=` to the key of step 3:

```bash
ssh root@SERVER
nano /opt/witnyx/deploy/.env
```

**5.2** Put the settings into `deploy/config/application.yml`, from the commented blocks in `deploy/config/application.yml.example`: the `alerts` block under `witnyx:` (`enabled: true`, `from`, `ack-base-url`) and the `spring.mail` block (`host`, `port`, `username`). Replace every placeholder; the example's `.invalid` names are not real. If the file does not exist yet, create it with only the lines below, and paste them as they are: copying the whole example would configure its placeholder timestamp provider. If the file exists, add the two top-level keys it lacks, or merge these lines into the ones it has. The file holds no secret.

```yaml
witnyx:
  alerts:
    enabled: true
    from: alerts@mail.example.invalid
    ack-base-url: https://app.example.invalid
spring:
  mail:
    host: smtp.example.invalid
    port: 587
    username: witnyx-alerts@mail.example.invalid
```

- TLS is required. The app's built-in default is STARTTLS required (`spring.mail.properties.mail.smtp.starttls.required: true`), which suits port 587. A provider on port 465 needs `spring.mail.port: 465` and `spring.mail.ssl.enabled: true` instead.
- Until the owner goes public (C5B1 runbook, step 4), `ack-base-url` cannot be a public address: the page is not served publicly (step 10). Use the address you will have then, if you know it, or `http://127.0.0.1:8080`, which is allowed because it is loopback. Links already sent keep the address they were sent with.

**5.3** Recreate the app, which reads `deploy/.env` again (`docker compose restart` would keep the old values):

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env up -d app'
```

**5.4** Check that the app has the secrets, without printing them:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T app sh -s' <<'EOF'
echo "smtp password: ${#WITNYX_SMTP_PASSWORD} characters, acknowledge key: ${#WITNYX_ACK_KEY} characters"
EOF
```

Expected: a length above 0 for the password, and 44 for the key.

**5.5** Check that the app started. With alerts on, it refuses to start on a bad setting, and compose then restarts it in a loop, so uploads fail meanwhile. Read the reason with `ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs --tail 30 app'`. The reasons are fixed sentences that never quote a value:
- `witnyx.alerts.<key> must ...`: that key is missing or wrong (`from` is one address, `ack-base-url` is `https`, or `http` to a loopback host, with no query, `ack-key` is base64 of at least 32 bytes).
- `spring.mail.host must be set when witnyx.alerts.enabled is true`.
- `alert emails need TLS: ...; plain SMTP is allowed to a loopback host only`.
- `alert emails need all three timeouts: set connectiontimeout, timeout and writetimeout under spring.mail.properties for the protocol in use`: the protocol in use is `smtp`, or `smtps` with `spring.mail.protocol: smtps`, and the three keys are `spring.mail.properties.mail.<protocol>.connectiontimeout`, `.timeout` and `.writetimeout` (milliseconds). The packaged defaults set them (30000) for both protocols, so this shows only when your `application.yml` blanks one or sets `spring.mail.protocol` to something else. Set them again.

Correct the setting and run the `up -d app` command again. Health must be `UP`.

**5.6** Tell the check script that alerts are on. It is not changed for you: while it says `ALERTS=off`, it does not look for findings nobody was alerted about, for findings whose alert attempts are used up, or for refused deliveries, and those are the lines that show a tenant with no recipient. Edit the installed script (step 8; if you have not installed it yet, do that first):

```bash
ssh root@SERVER
nano /opt/witnyx/c3-check.sh
```

Change `ALERTS=off` to `ALERTS=on`. Change `PRODUCTION` too if `witnyx.ledger.production-environments` names more than `production`. Then run it once: `ssh root@SERVER /opt/witnyx/c3-check.sh; echo "exit $?"`. Expected: the `radar:` lines, a line `alerts: 0 deliveries failed in the last 24 hours (they are tried again)`, no `FAILED` line, and `exit 0`. The `alerts:` line shows the script now has `ALERTS=on`. Until a recipient is added (step 6), a `FAILED` line about open findings without an alert is normal once they are a day old.

To turn alerts off again, set `enabled: false` in that block (or remove the block) and `docker compose --env-file deploy/.env restart app`. The radar goes on opening findings. While alerts are off, every acknowledge link already sent answers 404 ("Link not valid"), because the app refuses to check a link while alerts are off; the findings stay open, and the links work again once alerts are on.

## 6. Recipients and findings

The commands run in a one-shot container of `app`, as in C2 step 4: exit 0 done, 1 refused or not found (a fixed reason on standard error), 2 a usage error. Every line blanks the secrets (four in plan C3, five since plan C5A) and sets `-e WITNYX_ALERTS_ENABLED=false`: alerts turned on in `deploy/config/application.yml` would otherwise reach the one-shot container (Boot ranks that file above the packaged `admin` profile), which then refuses to start without the key, and every command would fail; an environment variable outranks the file. A recipient is an identity of the tenant, for one service or for all of them. An email goes to each person once per run, with every open finding of their services in it, so a person added for all services and for one service gets one email.

If the person has no identity yet, make one (C2 step 4; the name and the address go inside the quotes). The command prints `identity user:<uuid>`:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app identity-create TENANT-ID "Dana Example" dana@example.com'
```

Add the person as a recipient for all of a tenant's services, or for one service (give its ID):

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app alert-recipient-add TENANT-ID user:UUID'
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app alert-recipient-add TENANT-ID user:UUID SERVICE-ID'
```

Expected: `recipient user:<uuid> all`, or `recipient user:<uuid> <service-id>`. Adding the same recipient twice is not an error. An unknown tenant, identity or service is refused with a fixed reason.

Remove one. Give the same service as when you added it, or none for "all":

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app alert-recipient-remove TENANT-ID user:UUID'
```

Expected: `removed user:<uuid> all`. A recipient that does not exist gets `no such recipient` and exit code 1. Erasing an identity (`identity-erase`) removes its recipient rows too; the evidence keeps only the actor.

A tenant's recipients, as the owner (actors only, no names):

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -v tenant=TENANT-ID' <<'SQL'
SELECT 'user:' || identity_id AS actor, coalesce(service_id::text, 'all') AS service, created_at
FROM alert_recipients WHERE tenant_id = :'tenant' ORDER BY created_at;
SQL
```

List a tenant's findings, with the response clock (step 9 explains each field):

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app finding-list TENANT-ID'
```

When the first recipient is added after alerts are on, every open finding of their services that qualifies gets an email at the next :55 run, up to 50 findings in the first one, the rest in the runs after it. Count them first with `finding-list`. Add the first recipient from your own address, and check the first email (step 10), before you add a customer's people.

## 7. What the radar does, and when

The radar runs every hour at :55 UTC, after the ledger build at :40, the anchor at :20 and away from the daily snapshots at 02:50. It does not run at start-up. For each tenant, in this order, each step in transactions of its own, one tenant at a time:

1. **Remediation.** For each production deploy recorded since the tenant's cursor (`radar_progress`), in evidence order, it looks at each open finding of that service and environment that was opened from an earlier deploy. No component with the finding's package: `removed`. Components present, but no deployed version is affected under the current ledger: `fixed`. Otherwise nothing. The time of the fix is the deploy's `received_at`, not the radar's run time.
2. **Matching.** For each service and each production environment (`witnyx.ledger.production-environments`, C2 step 8.1), it takes the latest `deploy` event and asks the ledger about every versioned component. For each vulnerability that affects a deployed version and has no open finding yet, it opens one and records `finding_opened`. It marks an open finding exploited the first time the vulnerability has an exploited sighting. When that deploy's report says `not_affected` (approved by a person), it records `not_affected_recorded`, and no alert goes out for that deploy. A vulnerability that is on a version live for less than an hour, between two runs, never gets a finding.
3. **Alerts**, only while they are enabled. For each recipient, one plain-text email with every open finding of their services that is not acknowledged and not marked not affected for its latest deploy, and, in an email of its own without a link, every acknowledged finding of their services that is marked exploited, not marked not affected for its latest deploy, and has had no accepted `exploited` alert to that recipient:
   - a finding is sent once with the reason `new` (no accepted delivery to that recipient yet), and once more with the reason `exploited` when it becomes exploited; a finding already exploited when first sent gets one email, with that reason; an acknowledged finding that becomes exploited gets the reason `exploited` once, in an email of its own, without an acknowledge link, and never `new`;
   - at most 50 findings go in one email (`max-findings-per-message`); the rest wait for the next run, and the email says how many will follow;
   - each open finding has its own acknowledge link, valid for 30 days from sending;
   - the email carries no customer text but the package URL of each finding (made safe and cut to 200 characters) and says only what was recorded;
   - the provider's own answer is recorded in the `alert_sent` entry: `accepted`, `refused` (the server refused the recipient's address with a 5xx reply and an enhanced code 5.1.x, meaning the address does not exist, or the address cannot be written in a header: not tried again) or `failed` (every other refusal or error, such as a 4xx reply, a refused login or sender, a timeout or no connection: tried again in later runs, at most `max-attempts` = 24 times per finding, recipient and reason). A later bounce from the provider is not seen until plan C5; the finding stays unacknowledged either way.

The three steps run independently for each tenant: a step that fails is logged as an ERROR with its exception class, and the next step and the next tenant still run. A run that finds the previous one still going is skipped with a WARN line, or an ERROR line once that run is older than 50 minutes. The radar's lock is per process, like the ledger's, so the service runs as exactly one instance (ruling 16): never start a second `app`, on this server or another. The administration commands run under the `admin` profile, which switches the radar and the alerts off (with `WITNYX_ALERTS_ENABLED=false` on their command lines), so they are safe.

To stop the radar, set `witnyx.radar.enabled: false` in `deploy/config/application.yml` and restart the app. To start it again, delete that line rather than writing `true`: the default is on, and a `true` in that file would also turn the radar on inside the one-shot admin and migrate containers, which outrank their own profile settings.

C2 step 8.4 (deriving the ledger again) turns the radar off this way for the length of the rebuild. While the radar is off, the daily check (step 8) prints the `FAILED` lines "no radar summary line" and "production deploys wait for remediation". Both are expected. The remediation cursor does not move while the radar is off, so when it is back on, those deploys are judged then, in evidence order, under the rebuilt ledger.

Findings in an environment that is later removed from `witnyx.ledger.production-environments` stay open and alertable: neither remediation nor matching reads that environment again, so nothing closes them. Acknowledge them (step 10), or keep the environment listed until they are fixed.

## 8. Daily radar check

This exits non-zero, with one `FAILED` line per problem, unless all of these hold:
- **The radar ran in the last 2 hours.** A quiet hour writes nothing to the database, so this reads the app's log for the radar's summary line, `radar: <n> tenants (...)`. The script also prints, for the record, the newest move of any tenant's cursor and the newest C3 evidence entry.
- **Remediation keeps up.** No production deploy has waited 2 hours or more past its tenant's cursor.
- **When alerts are on** (`ALERTS=on` in the script): no open finding that is neither acknowledged nor marked not affected has waited a day without an accepted alert. A finding with a not-affected mark for any deploy is not counted, so the line can undercount. This is the line that shows a tenant with no recipient and a recipient whose address is refused.
- **When alerts are on:** no alert the service would still send has used up `max-attempts`. That is an open finding (unacknowledged, or acknowledged and marked exploited), not marked not affected for its latest production deploy, with a current recipient, whose next alert (`exploited` while it is marked exploited and no exploited alert was accepted for that recipient, otherwise `new` while it is not acknowledged) has been tried `max-attempts` times or more with no refusal. It is a provider or a mail setting that keeps failing, and one email lost for good until you raise `max-attempts`. A finding that no alert would be sent for any more (acknowledged and not exploited, closed, marked not affected, no recipient left, or already alerted) is not listed.
- **No delivery was refused in the last 24 hours.**
- **The radar, the alerts and the acknowledge page logged no ERROR line in the last 24 hours.**

It runs at 08:10 UTC, after the 07:55 radar run and C2's ledger check.

```bash
ssh root@SERVER 'cat > /opt/witnyx/c3-check.sh && chmod 700 /opt/witnyx/c3-check.sh' <<'EOF'
#!/bin/sh
# Exits 0 when the radar and the alerts are working; 1 otherwise, with one FAILED line per problem (C3 runbook step 8).
set -eu
# Set to on once alerts are enabled: findings that were never alerted then count as a problem. Step 5.6 of the runbook
# says to change this line by hand; if you forget, the unalerted-findings, exhausted-alerts and refused-delivery checks
# stay off.
ALERTS=off
# Must equal witnyx.alerts.max-attempts (24 unless deploy/config/application.yml sets another value).
MAX_ATTEMPTS=24
# The environments that count as production, as in witnyx.ledger.production-environments (an SQL list).
PRODUCTION="'production'"
cd /opt/witnyx
sql() {
    docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -At -F ' ' -v ON_ERROR_STOP=1 -c "$1" </dev/null
}
status=0
# 1. For the record: the findings, the newest move of any cursor, and the newest entry of each C3 type.
sql "SELECT 'radar: ' || count(*) FILTER (WHERE closed_as IS NULL) || ' open findings, ' || count(*) FILTER (WHERE closed_as IS NOT NULL) || ' closed' FROM findings" || { echo "radar: FAILED: cannot query the database"; exit 1; }
sql "SELECT 'radar: newest cursor move ' || coalesce((SELECT max(updated_at)::text FROM radar_progress), 'never')" || { echo "radar: FAILED: cannot query the database"; exit 1; }
sql "SELECT 'radar: newest ' || type || ' entry ' || max(recorded_at) || ', ' || count(*) || ' in all' FROM evidence_entries WHERE type IN ('finding_opened', 'not_affected_recorded', 'alert_sent', 'alert_acknowledged', 'fixed', 'removed') GROUP BY type ORDER BY type" || { echo "radar: FAILED: cannot query the database"; exit 1; }
# 2. The radar ran in the last 2 hours: its summary line is in the log.
ran=$(docker compose --env-file deploy/.env logs --since 2h --no-log-prefix app 2>&1 | grep -c -E '^[^ ]+ +INFO .* radar: [0-9]+ tenants ' || true)
if [ "$ran" = 0 ]; then
    echo "radar: FAILED: no radar summary line in the log of the last 2 hours"
    status=1
fi
# 3. Remediation keeps up: no production deploy waits 2 hours or more past its tenant's cursor.
late=$(sql "SELECT 'tenant ' || d.tenant_id || ': ' || count(*) || ' production deploys wait for remediation, the oldest since ' || min(d.received_at) FROM deploys d LEFT JOIN radar_progress p ON p.tenant_id = d.tenant_id WHERE d.event = 'deploy' AND d.environment IN ($PRODUCTION) AND d.evidence_seq > coalesce(p.deploy_seq, 0) AND d.received_at <= now() - interval '2 hours' GROUP BY d.tenant_id ORDER BY d.tenant_id") || { echo "radar: FAILED: cannot query the database"; exit 1; }
if [ -n "$late" ]; then
    echo "$late" | while IFS= read -r line; do echo "radar: FAILED: $line"; done
    status=1
fi
if [ "$ALERTS" = on ]; then
    # 4. Open findings that nobody was alerted about within a day.
    unalerted=$(sql "SELECT 'tenant ' || f.tenant_id || ': ' || count(*) || ' open findings without an accepted alert for more than a day, the oldest opened ' || min(f.opened_at) FROM findings f WHERE f.closed_as IS NULL AND f.acknowledged_seq IS NULL AND f.not_affected_deploy IS NULL AND f.opened_at <= now() - interval '1 day' AND NOT EXISTS (SELECT 1 FROM alert_deliveries d WHERE d.tenant_id = f.tenant_id AND d.finding_id = f.id AND d.delivery = 'accepted') GROUP BY f.tenant_id ORDER BY f.tenant_id") || { echo "alerts: FAILED: cannot query the database"; exit 1; }
    if [ -n "$unalerted" ]; then
        echo "$unalerted" | while IFS= read -r line; do echo "alerts: FAILED: $line"; done
        status=1
    fi
    # 4b. The (finding, recipient, reason) groups the alerts would still send but cannot, because the group has MAX_ATTEMPTS
    # rows or more: the finding is open (and, unless it is marked exploited, not acknowledged), not marked not affected for its latest production deploy, the
    # recipient still receives that service, and the reason is the one the alerts would pick now (exploited while the
    # finding is marked exploited and no exploited alert was accepted for that recipient, else new while it is not acknowledged and no alert of either
    # reason was accepted). A group with a refused row is not tried again either; check 5 shows that refusal for 24 hours, and after that only check 4 shows it, while the finding has no accepted alert.
    exhausted=$(sql "SELECT 'tenant ' || tenant_id || ': ' || count(*) || ' open findings used up the attempts of an alert (' || string_agg(finding_id::text, ', ' ORDER BY finding_id) || ')' FROM (SELECT DISTINCT f.tenant_id, f.id AS finding_id FROM findings f JOIN alert_deliveries d ON d.tenant_id = f.tenant_id AND d.finding_id = f.id WHERE f.closed_as IS NULL AND NOT coalesce(f.not_affected_deploy = (SELECT l.id FROM deploys l WHERE l.tenant_id = f.tenant_id AND l.service_id = f.service_id AND l.environment = f.environment AND l.event = 'deploy' AND l.environment IN ($PRODUCTION) ORDER BY l.evidence_seq DESC LIMIT 1), false) AND EXISTS (SELECT 1 FROM alert_recipients r WHERE r.tenant_id = f.tenant_id AND d.recipient = 'user:' || r.identity_id AND (r.service_id IS NULL OR r.service_id = f.service_id)) GROUP BY f.tenant_id, f.id, f.acknowledged_seq, f.exploited_as_of, d.recipient HAVING CASE WHEN f.exploited_as_of IS NOT NULL AND count(*) FILTER (WHERE d.reason = 'exploited' AND d.delivery = 'accepted') = 0 THEN count(*) FILTER (WHERE d.reason = 'exploited') >= $MAX_ATTEMPTS AND count(*) FILTER (WHERE d.reason = 'exploited' AND d.delivery = 'refused') = 0 WHEN f.acknowledged_seq IS NULL AND count(*) FILTER (WHERE d.delivery = 'accepted') = 0 THEN count(*) FILTER (WHERE d.reason = 'new') >= $MAX_ATTEMPTS AND count(*) FILTER (WHERE d.reason = 'new' AND d.delivery = 'refused') = 0 ELSE false END) x GROUP BY tenant_id ORDER BY tenant_id") || { echo "alerts: FAILED: cannot query the database"; exit 1; }
    if [ -n "$exhausted" ]; then
        echo "$exhausted" | while IFS= read -r line; do echo "alerts: FAILED: $line"; done
        status=1
    fi
    # 5. Deliveries refused in the last 24 hours (a refusal is not tried again), and, for the record, those that failed.
    refused=$(sql "SELECT 'tenant ' || tenant_id || ': ' || count(*) || ' deliveries refused, recipient ' || recipient || ', the newest at ' || max(attempted_at) FROM alert_deliveries WHERE delivery = 'refused' AND attempted_at > now() - interval '24 hours' GROUP BY tenant_id, recipient ORDER BY tenant_id, recipient") || { echo "alerts: FAILED: cannot query the database"; exit 1; }
    if [ -n "$refused" ]; then
        echo "$refused" | while IFS= read -r line; do echo "alerts: FAILED: $line"; done
        status=1
    fi
    sql "SELECT 'alerts: ' || count(*) || ' deliveries failed in the last 24 hours (they are tried again)' FROM alert_deliveries WHERE delivery = 'failed' AND attempted_at > now() - interval '24 hours'" || { echo "alerts: FAILED: cannot query the database"; exit 1; }
fi
# 6. No ERROR line in the last 24 hours; the WARN lines are counted for the record.
logs=$(docker compose --env-file deploy/.env logs --since 24h --no-log-prefix app 2>&1)
warnings=$(echo "$logs" | grep -c -E '^[^ ]+ +WARN .* (radar|alerts): ' || true)
echo "radar: $warnings WARN lines from the radar and the alerts in the last 24 hours"
errors=$(echo "$logs" | grep -E '^[^ ]+ +ERROR .* (radar|alerts|ack): ' || true)
if [ -n "$errors" ]; then
    echo "radar: FAILED: $(echo "$errors" | grep -c "") ERROR lines in the last 24 hours; the last ones:"
    echo "$errors" | tail -n 5
    status=1
fi
exit "$status"
EOF
```

Run it by hand once: `ssh root@SERVER /opt/witnyx/c3-check.sh; echo "exit $?"`. Once alerts are enabled, step 5.6 changes `ALERTS=off` to `ALERTS=on` in the script (and `PRODUCTION` if `production-environments` names more than `production`). If you enabled alerts before installing the script, do that now.

Then schedule it beside the other jobs:

```bash
ssh root@SERVER 'cat >> /etc/cron.d/witnyx' <<'EOF'
10 8 * * * root /opt/witnyx/c3-check.sh 2>&1 | logger -t witnyx-radar
EOF
```

Read the results with `ssh root@SERVER 'journalctl -t witnyx-backup -t witnyx-freshness -t witnyx-ledger -t witnyx-radar --since "2 days ago"'`.

What a `FAILED` line means:
- **No radar summary line.** The radar did not run, or did not get to its summary. Read `ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs --since 3h app | grep -E "radar|alerts"'`. A line saying the radar is disabled by configuration means `witnyx.radar.enabled` is false. A skipped run (one still going) is a WARN; an ERROR means one has run for over 50 minutes, and an ERROR that the tenant list could not be read means the database failed.
- **Deploys wait for remediation.** One of the tenant's steps in the radar fails every hour: look for its ERROR line (`the <remediation|matching|alerts> step for tenant <uuid> failed`), which names an exception class. The cursor does not move past a deploy until all that deploy's entries are written, so nothing is lost, and the next run tries again.
- **Open findings without an accepted alert.** Either the tenant has no recipient for that service (step 6), or the recipient's address is refused, or the provider has failed so far. A finding whose alert has failed `max-attempts` times or more, with no refusal and a recipient still in place, shows in the next bullet as well; one with a refusal or no recipient shows only here (a refusal also shows in the refused-deliveries line for the first 24 hours, and after that only here, while the finding has no accepted alert). List the deliveries:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -v tenant=TENANT-ID' <<'SQL'
SELECT finding_id, recipient, reason, delivery, attempted_at FROM alert_deliveries WHERE tenant_id = :'tenant' ORDER BY id DESC LIMIT 20;
SQL
```

- **Used up the attempts of an alert.** For one recipient, the alert the service would send next for an open finding that is unacknowledged or marked exploited (`exploited` while the finding is marked exploited and no exploited alert was accepted for that recipient, otherwise `new` while it is not acknowledged) has been tried 24 times (`max-attempts`) or more with no refusal, so no further email is tried for it. The line lists the finding IDs per tenant. Findings that are acknowledged and not exploited, closed, marked not affected for their latest deploy, whose recipient was removed or erased, or that were alerted already are not listed. The cause is the provider's status, the SMTP password or the sender domain's records. Fix the mail setting first, then raise `witnyx.alerts.max-attempts` in `deploy/config/application.yml` (then `restart app`) to let the alerts try again at the next run. The script's `MAX_ATTEMPTS` must equal that value, so change both. The same applies after a mail outage or a wrong mail setting that lasted longer than `max-attempts` runs: the findings open at the time have used up their attempts.
- **Deliveries refused.** The provider's server refused that recipient's address as not existing (a 5xx reply with an enhanced code 5.1.x), or the address cannot be written in an email header. Every other refusal (relay denied, sender not verified, a refused login, a refusal after the text was sent) counts as `failed` and is tried again. Check the address. If it is wrong, erase the identity and make it again with the right address (C2 step 4), then add it as a recipient: the new recipient gets every open finding of their services as `new`.
- **ERROR lines.** The script prints the last five. Each names its cause by a fixed word or a class name.

### 8.1 Log lines worth knowing

- `alerts: tenant <uuid>: <n> emails (<a> accepted, <r> refused, <f> failed), <w> findings waiting`: one run's alerts for a tenant. `waiting` findings did not fit in the emails of that run.
- `alerts: could not check an acknowledge link (<class>)`: a WARN, once per request. The page could not check a link because of an unexpected error, named by its class, and answered 404 ("Link not valid") as for any link that is not valid. A link that is merely wrong, expired or sent while alerts were off does not log this. If it repeats, report the class as a defect.
- `alerts: email <uuid> refused|failed (<class> < <class>)`: a WARN for each email the provider did not accept. The classes are the exception chain's, never the provider's words.
- `radar: the report of deploy <uuid> is not in the store; no not-affected decision is read` and `radar: the report of deploy <uuid> could not be read (<class>); no not-affected decision is read`: a WARN once per deploy and run. Matching goes on; that deploy's report cannot clear a finding. A missing artefact is restored from the backup storage (artefacts are named by their SHA-256).
- `radar: <n> tenants (<f> steps failed); remediation: <d> deploys, <x> fixed, <r> removed; matching: <d> deploys, <c> components, <s> skipped, <o> opened, <n> not affected, <e> newly exploited; alerts: <m> emails, <a> accepted, <r> refused, <f> failed, <w> findings waiting`: the INFO summary, once per run. `skipped` counts components whose package URL has no version or cannot be matched.
- `radar: the <remediation|matching|alerts> step for tenant <uuid> failed (<class>)`: an ERROR for each failed step; the other steps and tenants still run.
- `radar: the tenant list could not be read (<class>); the run is skipped`: an ERROR; the database failed.
- `radar: the run in progress started <minutes> minutes ago and has not finished; the run is skipped`: an ERROR; and `radar: a run is still in progress; the run is skipped`: the WARN of the same case while the run is younger than 50 minutes.
- `radar: interrupted; the run stops after <i> of <n> tenants`: a WARN at shutdown; the next run starts again.
- `radar: disabled by configuration` at start-up: a WARN; `witnyx.radar.enabled` is false.
- `ack: a request failed with <class>; answered the error page`: an ERROR from the acknowledge page.

## 9. The response clock

`finding-list` (step 6) prints one line per finding, in the order they were opened:

```
finding <id> <state> service=<id> env=<env> ids=<id,id> exploited=<date|-> opened=<time> alerted=<time|-> acknowledged=<time|-> closed=<time|-> time-to-fix=<duration|->
```

- `state` is `open`, `acknowledged`, `fixed` or `removed`.
- `ids` are the vulnerability's identifiers (a group that shares an alias; at most 50).
- `exploited` is the calendar date from which the ledger knows the vulnerability to be exploited (`-` if it is not). It is always a date, because an older exploited list gives only a day.
- `opened` is when the radar opened the finding, `alerted` when the first alert was accepted by the mail provider (`-` if none was), `acknowledged` when a person acknowledged it, and `closed` the `received_at` of the deploy that fixed the finding or removed its component, not the radar's run time.
- `time-to-fix` is an ISO 8601 duration. It is measured from the first accepted alert, or from opening when `alerted` is `-`.

Each of these times is also in the evidence: `finding_opened`, `alert_sent`, `alert_acknowledged`, and `fixed` or `removed`. The line is derived and can be recomputed. A person who acknowledged shows only as `user:<uuid>` in those entries; the `finding-list` line has no field for the person.

## 10. The acknowledge page

- **Loopback only until the owner goes public** (C5B1 runbook, step 4). The page is served on `127.0.0.1:8080`, like the ingest API (C2 ruling 34). A link in an email therefore opens only on the server, or over an SSH tunnel. Never give the app a public port: from plan C5B1, only the TLS proxy publishes ports (C5B1 runbook, step 4).
- **GET shows, POST records.** Mail security scanners follow links, so opening a link only shows the finding and a button. The button's POST records who acknowledged it. A second acknowledgement, or one for a closed finding, records nothing and says so.
- **A link is a capability.** Whoever holds it can acknowledge that finding as that person for 30 days. Never paste one into a ticket or a chat.
- **Never log the path.** Never turn on Tomcat's access log (`server.tomcat.accesslog.enabled`): it would write every acknowledge address. Never raise the log level of request logging (for example `logging.level.web` or `logging.level.org.apache.coyote` to `DEBUG`) either. Plan C5B1's TLS proxy writes no access log, and its log filter deletes every request's address from its other lines (C5B1 runbook, "Never").

Check the first alert with your own address as the only recipient. Open the email's source in your mail client and look at `Authentication-Results`: `spf=pass`, `dkim=pass` and `dmarc=pass` for your sender domain. Then open the tunnel in a second terminal:

```bash
ssh -N -L 18080:127.0.0.1:8080 root@SERVER
```

In a browser, open the email's link with its host changed to `127.0.0.1:18080` (only the host: keep `/ack/` and the token). The page names the service, the environment and the vulnerability identifiers, and has one button. Press it: the page says the acknowledgement is recorded. Then close the tunnel with Ctrl-C. `finding-list` now shows `acknowledged` with a time, and the evidence has an `alert_acknowledged` entry with your `user:<uuid>`. The finding stays open until a deploy fixes it.

## 11. Backups: the four new tables

The nightly `pg_dump` already holds the four new tables, and nothing new is stored in the artefacts. What changes is the counts file that `backup.sh` writes beside the dump: since the C2 runbook's step 9, it has 17 lines, one per table, ending with `findings`, `alert_recipients`, `alert_deliveries` and `radar_progress`. The newest one:

```bash
ssh root@SERVER 'cat "$(ls -t /var/backups/witnyx/*.counts | head -n 1)"'
```

Expected: 17 lines, the last being `radar_progress <n>`. 13 lines means the old `backup.sh` is still installed: install the current one as the first paragraph of step 4 says, and run it once. The restore drill compares all seventeen counts and checks that row-level security is on for ten tenant tables (C2 step 9.1).

After a restore:
- `radar_progress` is the cursor. If it is restored to an older value, the next run walks the deploys again. Closed findings are skipped, so no entry is written twice; a finding still open is judged again by each deploy walked, under the current ledger.
- The database does not know the emails sent after the backup was taken, so a recipient may get an alert again for a finding that was alerted in that time. To avoid it, turn alerts off (step 5) before the first start after a restore, and on again when the counts and chains check out. While they are off, every acknowledge link already sent answers 404 ("Link not valid"); the findings stay open.
- `findings` is a projection. If it ever disagrees with the evidence, the evidence is right, and the dossier of plan C4 will read only the evidence.

## Never

- Never show the SMTP password or the acknowledge key anywhere but `deploy/.env` (and the key in your password manager). Never paste the output of `docker compose config`: it shows every secret in `deploy/.env`.
- Never change the acknowledge key unless it has leaked (step 3).
- Never paste an acknowledge link or an alert email into a ticket or a chat.
- Never turn on Tomcat's access log, and never let a proxy log the path of `/ack/` requests (step 10).
- Never run more than one `app` container (C3 ruling 16), and never give the acknowledge page a public port: from plan C5B1, only the TLS proxy publishes ports, once the owner goes public.
- Never change `findings`, `alert_recipients`, `alert_deliveries` or `radar_progress` by hand. The evidence is the record, and the application and the triggers keep the projection in line with it. Add and remove recipients with the commands of step 6.
- Never describe an alert to a customer as more than what the email says: it records that a vulnerability affects a version the service ran in production, and when. It does not make anyone compliant, safe or protected from liability.
- Everything under "Never" in `c1-runbook.md` and `c2-runbook.md` still holds.
