# Runbook: make the service ready for a public host, and go public (plan C5B1)

> History: this runbook is how the hosted service at witnyx.dev was planned to run (plan C5B1). It is not the guide for your own server: see [docs/self-host.md](../self-host.md). Its commands, names and counts are as of that plan; the code and its tests are the reference.

The owner does these steps; an agent may prepare commands but never creates accounts, registers clients or DNS records, pays, or enters credentials. They follow `c5a-runbook.md` on the same server, with the same paths and names: one VM, exactly one application instance (C1 ruling 13).

`CLOUD-CHECKOUT` stands for your checkout of this repository on your Mac, and `WITNYX-CHECKOUT` for your checkout of `witnyx/witnyx`, from which the image build takes the core library (C2 step 3) and in which the CLI is built. `app.witnyx.dev` is this runbook's example of the public host, written `<host>` in the text: replace it everywhere with your host if it differs (step 0).

When plan C5B1 was written, the commands of steps 2, 3, 4.3, 4.4, 6 and 9 were run against a throwaway compose project with throwaway volumes on the writer's Mac: the upgrade from C5A, going public with Caddy's own local certificate authority instead of Let's Encrypt, the way back, and the rollback to C5A and forward again. The answers and log lines that the code review's fixes added (the body gate, the two upload gates, the proxy's new refusals, the value bounds, the sign-in's limits) were read from the code and its tests, not run against a server. Not run at all: `build-image.sh`'s full build, the server's `ss` form of the listener check, and every check of step 5 that needs the real host (DNS, the certificate, a sign-in through your provider, the CLI against the public address); each of those says that no test covers it.

## 0. Decisions needed first

| Decision | Reference | Default if undecided |
|---|---|---|
| The owner's legal checks | the owner | Nothing goes public. The upgrade (step 2) is safe without them: the proxy does not run, and the app stays on loopback behind the SSH tunnel |
| The public host name. `app.witnyx.dev` is the CLI's default address (plan U, ruling 4, as plan K2's ruling R2 moved it), and the CLI's other address option takes only loopback addresses, so another name needs a CLI release with that address first | ruling 2 | None: the proxy does not run |
| The identity provider, chosen and its client registered | C5A runbook step 4, ruling 2 | Nothing goes public: ruling 2 makes it a condition (step 4.1) |
| The address Let's Encrypt writes to about the certificate (`WITNYX_ACME_EMAIL`) | ruling 3, amendment A20 | None: the proxy does not start without it |
| HSTS for the whole domain (`includeSubDomains`) and the browsers' preload list (`preload`) | ruling 3 | Neither: `max-age=31536000` for the host only. Both are hard to take back, so they wait for the owner's decision |

## 1. What C5B1 changes

- **A TLS proxy, off until you go public.** Caddy 2.11.8, the official image pinned by digest, as the service `proxy` in `compose.yaml`, with `deploy/proxy/Caddyfile`. It runs only in the compose profile `public`, which step 4 switches on. Then it alone publishes ports, 80 and 443, on IPv4 only. It:
  - gets its certificate from Let's Encrypt and renews it, and redirects HTTP to HTTPS;
  - lets only a `POST` to exactly `/api/v1/deploys` send a body of up to 61 MiB, and every other request 1 MiB;
  - answers `404` itself to `/actuator`, `/actuator/*` and any path with a `;`, a backslash or a control character (`U+0000` to `U+001F`, written or encoded; a `%7F` passes, and the app refuses it with `400`);
  - keeps at most 256 connections to the app on each of its three routes (768 in all), and reuses them, so a burst of requests waits in the proxy instead of failing (step 7.6);
  - adds `Strict-Transport-Security` and `X-Content-Type-Options`;
  - writes no request address, host, method, header or full client address into any log line.
- **The app keeps its loopback port.** `127.0.0.1:8080` stays, so the SSH tunnel and every step of the earlier runbooks work as before. The app believes `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` only from the proxy's fixed address (`WITNYX_PROXY_ADDRESS`, `172.31.255.2/32` on the network `edge`), so behind the proxy it sees each client's own address and HTTPS. It never believes `X-Forwarded-Port`.
- **No body is read where it is not taken.** A `multipart` body is read only by the upload (`POST /api/v1/deploys`), and a form body only by the upload, the export form (`POST /api/v1/exports`, while exports are on) and the acknowledge button (`POST /ack/<token>`). Anything else with such a body is refused `415` before anything reads it, and a form on those last two must declare its length, at most 4 KiB, or it is refused `413` unread. The export form's CSRF field is read only for a signed-in person. Spring's filter that read form bodies of `PUT`, `PATCH` and `DELETE` is off, and Tomcat reads at most 72 KiB of a form.
- **Limits in the app** (step 7): sign-in requests per address; sign-ins started and not finished, in all and per address; uploads with a refused key per address; uploads received at once (4, 2 per tenant) and parsed at once (1); sessions in all. A refusal is `415`, `429` or `503`, never a stack trace, and the log says it at most once a minute.
- **The sign-in holds up** when the provider is slow or the database fails: every call to the provider times out (5 s to connect, 10 s to answer), and a failure ends as "The sign-in did not complete". Unlinking a person ends their sessions. A web setting that fails its check turns the web off instead of stopping the service (step 2.5).
- **Database.** Migration V10 gives the four `SECURITY DEFINER` functions to a new role, `witnyx_definer`, which cannot log in, instead of the superuser, and makes an upload key's revocation final: a trigger refuses to clear or change `api_keys.revoked_at` once it is set.
- **Containers with the least rights.** `app`, `migrate` and the proxy cannot write their file systems (`read_only`), every container drops all capabilities (the database adds back the four its start needs) and gains no new privileges, `app` and `db` have memory limits (2 GiB and 1 GiB), and `app` and the proxy have healthchecks. The administration commands run in the same `read_only` container.
- **Uploads too large to hold.** Before the core reads an SBOM, the app counts its values and measures each one, and refuses one with more than it can hold in memory (step 7.4).
- **The image** names the commit it was built from, and `deploy/build-image.sh` refuses a checkout with changes that are not committed. The jar is `target/witnyx-cloud.jar`, with no version in its name.

## 2. Upgrade to C5B1 (nothing goes public)

### 2.1 Build the image

Take a backup first:

```bash
ssh root@SERVER /opt/witnyx/backup.sh
```

Build the image with the script, as in C2 step 3, and tag it `c5b1`. It now refuses a checkout with any change that is not committed, or a file git does not know (`target/`, `web/dist` and `deploy/.env` are ignored, so they do not count), and labels the image with the cloud commit too:

```bash
cd CLOUD-CHECKOUT
git status --short
IMAGE_TAG=witnyx-cloud:c5b1 WITNYX_CORE_REPO=WITNYX-CHECKOUT deploy/build-image.sh
docker image inspect --format '{{ index .Config.Labels "com.witnyx.core-commit" }} {{ index .Config.Labels "com.witnyx.cloud-commit" }}' witnyx-cloud:c5b1
cat .github/core-ref && git rev-parse HEAD
docker save witnyx-cloud:c5b1 | gzip | ssh root@SERVER 'gunzip | docker load'
```

Expected: `git status --short` prints nothing; the script ends with `build-image: built witnyx-cloud:c5b1 with the core at <commit>, from the cloud commit <commit>`; and the `inspect` line prints the same two commits as the `cat` and `git rev-parse` line. If the script stops at once with `build-image: FAILED: the checkout has uncommitted changes or untracked files (git status); commit them first`, commit or remove what `git status --short` lists, and run it again. Do not copy an image whose labels differ. The script does not see a file that `.git/info/exclude` or your global git ignore file hides (a follow-up): keep nothing of your own in the checkout.

Keep the C5A image on the server (`witnyx-cloud:c5a`): the rollback (step 9) needs it.

### 2.2 Copy the files

First keep the compose file that runs now, for the rollback; the line never overwrites a copy it made before. Then copy the changed deployment files one by one, as in C1 step 4: the compose file, the proxy's configuration, the second database start-up script and the example settings:

```bash
ssh root@SERVER 'cd /opt/witnyx && { [ -e compose.yaml.c5a ] || cp compose.yaml compose.yaml.c5a; } && mkdir -p deploy/proxy'
scp compose.yaml root@SERVER:/opt/witnyx/
scp deploy/proxy/Caddyfile root@SERVER:/opt/witnyx/deploy/proxy/
scp deploy/db-init/02-definer-role.sql root@SERVER:/opt/witnyx/deploy/db-init/
scp deploy/env.example root@SERVER:/opt/witnyx/deploy/
```

- `deploy/proxy/Caddyfile` must exist before the proxy first starts: compose binds that path, and Docker makes an empty folder of that name when it is missing, which Caddy cannot read.
- `deploy/db-init/02-definer-role.sql` makes the role `witnyx_definer` when a database volume is created. The running database never reads it again, so it changes nothing today. The restore drill needs it (C2 step 9.1), and so would a new server.
- `deploy/config/application.yml.example` did not change.

Set the version, and add the four new lines of `deploy/env.example` to `deploy/.env`, as the example has them. The line first ends the file with a newline if its last line has none, so that no new line is joined to it; running it twice adds nothing twice:

```bash
ssh root@SERVER 'cd /opt/witnyx && sed -i "s/^APP_VERSION=.*/APP_VERSION=c5b1/" deploy/.env && { [ -z "$(tail -c 1 deploy/.env)" ] || echo >> deploy/.env; } && for line in WITNYX_PUBLIC_HOST= WITNYX_ACME_EMAIL= WITNYX_PROXY_VOLUME=witnyx-proxy-data COMPOSE_PROFILES=; do grep -q "^${line%%=*}=" deploy/.env || printf "%s\n" "$line" >> deploy/.env; done && grep -E "^(APP_VERSION|WITNYX_PUBLIC_HOST|WITNYX_ACME_EMAIL|WITNYX_PROXY_VOLUME|COMPOSE_PROFILES)=" deploy/.env'
```

Expected: `APP_VERSION=c5b1`, `WITNYX_PUBLIC_HOST=`, `WITNYX_ACME_EMAIL=`, `WITNYX_PROXY_VOLUME=witnyx-proxy-data` and `COMPOSE_PROFILES=`. While `COMPOSE_PROFILES` is empty, compose does not start the proxy and reads none of the proxy's settings.

### 2.3 Start the new build, and check V10

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env up -d --wait app && docker compose --env-file deploy/.env ps -a'
```

Expected: the command ends with `Container witnyx-app-1 Healthy`. `ps -a` shows `db` `running` and `(healthy)`, `migrate` exited with code 0, and `app` `running` and `(healthy)` with image `witnyx-cloud:c5b1`. No `proxy`. Compose recreates `db` too, because its settings changed (capabilities and memory limit): in the trial, health was away for 26 seconds, and the whole command took 30.

Check the migration:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs migrate | grep -E "Migrating|Successfully applied|migrate:"'
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -At' <<'SQL'
SELECT string_agg(version, ',' ORDER BY installed_rank) FROM flyway_schema_history WHERE success;
SELECT proname, pg_get_userbyid(proowner) FROM pg_proc WHERE prosecdef AND pronamespace = 'public'::regnamespace ORDER BY 1;
SELECT rolcanlogin, rolbypassrls FROM pg_roles WHERE rolname = 'witnyx_definer';
SELECT tgenabled FROM pg_trigger WHERE tgname = 'api_keys_revocation_final';
SQL
```

Expected: the log shows `Migrating schema "public" to version "10 - definer role"`, `Successfully applied 1 migration to schema "public", now at version v10` and `migrate: database migrations applied; exiting`. The queries print, in order:

```
1,2,3,4,5,6,7,8,9,10
witnyx_api_key|witnyx_definer
witnyx_login|witnyx_definer
witnyx_production_purls|witnyx_definer
witnyx_tenant_ids|witnyx_definer
f|t
A
```

That is: every migration up to V10; the four definer functions, each owned by `witnyx_definer`; the role cannot log in (`f`) and bypasses row-level security (`t`), which the functions need to read across tenants; and the trigger that makes a revocation final fires always (`A`), even for a replica.

Health is `UP`, and the web app answers as before:

```bash
ssh root@SERVER 'curl -s http://127.0.0.1:8080/actuator/health/readiness; echo; curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080/'
```

Expected: `{"status":"UP"}`, then `200` with the web app on, or `404` with it off. Then check an upload over the tunnel with C2 step 6 (its key, then its revoked key): `HTTP 201`, then `HTTP/1.1 401`, as before. Keys made before the upgrade keep working.

Run `evidence-check` (C4 step 3). Besides checking the store, it shows that an administration command runs in the new `read_only` container:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app evidence-check'; echo "exit $?"
```

Expected: one `chain <id> intact <entries>` line per chain, `evidence ok: <chains> chains, <anchors> anchors`, and `exit 0`.

Take a backup now too. The restore drill's check 4 (C2 step 9.1) needs a dump taken after V10: an older dump names the superuser as the functions' owner.

```bash
ssh root@SERVER /opt/witnyx/backup.sh
```

**Reports stored before the upgrade.** The radar reads a deploy's stored report again at every run, now under step 7.4's caps. A report over them (more than 2,000,000 tokens, or one string of more than 1,000,000 characters) now reads as no report: the radar takes none of its not-affected decisions, as for a deploy without one, and writes no line about it. No customer has uploaded yet, so no such report exists, and there is nothing to do.

**One compose project with `app` per server.** The network `edge` has a fixed subnet, `172.31.255.0/28`, and Docker refuses a second network that overlaps it. So a second compose project on this server cannot start `app`, nor run an administration command (which runs as `app`): compose stops with `failed to create network <project>_edge: Error response from daemon: invalid pool request: Pool overlaps with other one on this address space`. The restore drills (C1 step 9.5, C2 step 9.1) start only `db`, which is not on `edge`, so they work as before. A drill that would run the app against restored data needs another server.

### 2.4 The memory limits

`app` may use at most 2 GiB and `db` 1 GiB. The app's heap is 60% of its limit, about 1.2 GiB (`MaxRAMPercentage=60` in the `Dockerfile`); the JVM's own memory and the uploads spooled in `/tmp`, a 512 MiB tmpfs, count against the same 2 GiB. Check the limits:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T app cat /sys/fs/cgroup/memory.max && docker compose --env-file deploy/.env exec -T db cat /sys/fs/cgroup/memory.max'
```

Expected: `2147483648`, then `1073741824`.

The numbers behind them, measured when the plan was written (Docker Desktop on an ARM Mac, two processors, as the server has):
- One upload at the value caps (step 7.4), in its densest form, needed between 520 and 700 MiB of heap and took 21 to 29 seconds. The largest real SBOM the caps accept (about 125,000 components in JSON) needed 317 MiB.
- Two such uploads parsed at once do not fit in a 1.2 GiB heap. So `witnyx.limits.concurrent-uploads` is 1 (before C5B1 there was no such cap).
- While one upload is parsed, up to three more may be arriving (step 7.2), each body spooled in `/tmp` and counted in the app's memory. With three bodies of 61 MiB in `/tmp` beside each upload, the app's container peaked at:

  | the upload being parsed | answer | container peak, of 2,048 MiB |
  |---|---|---|
  | 124,999 real JSON components and the real report (the largest ordinary upload) | `201` in 2.3 s | 784 MiB |
  | 1,499,995 `<component/>` and a report of 1,999,983 strings (the densest XML at the caps) | `201` in 29.2 s | 1,578 MiB |
  | 1,499,989 JSON components of `0` and the same report (the densest JSON at the caps) | `201` in 25.9 s | 1,331 MiB |

  The smallest margin is 470 MiB.
- The idle app used about 244 MiB, the database about 327 MiB, and the proxy 21 MiB.
- The server of C1 step 1 (2 vCPU, 4 GB) holds the app's 2 GiB, the database's 1 GiB, the proxy and the system. Each further upload parsed at once needs about 1 GiB more for the app (step 7.3).
- An administration command runs in a container of its own with the same 2 GiB limit, beside the app. A large `dossier-export` while an upload at the caps is read could use most of the server's memory; run exports at a quiet hour.

An app that runs out of heap stops: its log ends with `Terminating due to java.lang.OutOfMemoryError: Java heap space`, compose starts it again, and every session and every count in memory is gone (step 8.3).

### 2.5 What changed for you

- **A web setting that fails its check no longer stops the service.** The C5A runbook's step 6 now says so: the service starts, the web answers `404` as if it were off, and the start-up log has one ERROR line, `web: <setting> must ...; the web stays off until the setting is corrected and the service restarted`. Uploads, acknowledgements, health and the jobs keep working, and health stays `UP`. So after any change to a web setting in `deploy/config/application.yml`, restart the app and read its start-up log; `up -d app` would not do, since compose sees no change in a file it only mounts:

  ```bash
  ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env restart app && docker compose --env-file deploy/.env up -d --wait app && docker compose --env-file deploy/.env logs --tail 30 app'
  ```

  `restart` returns as soon as the container starts, before the application has written its start-up lines; `up -d --wait app` waits until the app is healthy, so the log read after it holds the new start. Expected: no `web: ... the web stays off` line. A restart signs everyone out and clears every count in memory. A value that cannot be read at all (a malformed address, `enabled: ture`) still stops the service, as before.
- **Unlinking ends the person's sessions.** `identity-unlink` (C5A step 7) now also ends every open session of that person at its next request to the API, with `web session ended identity=<uuid>: the person no longer exists or has no sign-in link` in the log. Their next sign-in links again; a session from before a new link ends with `web session ended identity=<uuid>: the person's sign-in link was made again`.
- **A sign-in has 3 minutes at the provider** (it had 10), counted from its start however busy its browser is. At most 1,000 sign-ins may be in progress at once (`pending-sign-ins`), and at most 10 from one client address. A person who takes longer at the provider sees "The sign-in did not complete. Please try again." and the log has `web sign-in failed: ... (authorization_request_not_found)`, as with a blocked cookie (C5A step 8).
- **The sign-in's start stays quiet on a bad request.** A start whose query Tomcat cannot decode is answered `400` and writes no log line (only at Tomcat's DEBUG level). Any other failure of a start is answered `500` and writes one line, `web sign-in: the start failed with <class>` (ERROR), with no text from the request.
- **The calls to the provider time out.** The token request, the provider's keys and UserInfo each get 5 seconds to connect and 10 seconds to answer (`witnyx.web.oidc.connect-timeout` and `read-timeout`, each from 1 second to 2 minutes). A slower provider fails the sign-in. The keys and UserInfo calls follow no redirect any more (the token request never did): copy the endpoints exactly from the discovery document (C5A step 5.1), or the sign-in fails.
- **Uploads are received four at a time and parsed one at a time** (step 7.2). A busy server answers `429` with "the server is busy with other uploads; try again in a few seconds", which the CLI waits for and tries again.
- **A body is read only where it is taken.** A `multipart` or form body sent to any other address gets `415` at once (step 7.1). The web app sends none. While exports are off, the export form is one of those: it gets `415`, where the C5A runbook said `404`. A form on the export address (with exports on) or the acknowledge button must declare a length of at most 4 KiB, not chunked, or it gets `413` at once; the web app's form is under 500 bytes and the button's is empty. The form field `_csrf` now counts only in the export form, and only for a signed-in person: an anonymous export form is refused `403` unread. Everywhere else the web app's `X-XSRF-TOKEN` header carries the token, as it always did.
- **Web exports stay off until a follow-up is done.** A signed-in person's export form is still read before the export's own checks. So the step that turns exports on (C5A step 10) first needs a bound on the export forms read at once (`docs/plans/c5b1-followups.md`).
- **Tomcat reads at most 72 KiB of a form**, and counts in it every part of an upload sent without a file name. The CLI sends the SBOM and the report as files, so it is not affected; a client that sends them as plain fields (`curl -F 'sbom=<bom.json'` instead of `curl -F sbom=@bom.json`) gets `413 too_large` above 72 KiB, where 2 MB was the limit.
- **The containers cannot write their file systems.** The administration commands run as before (step 2.3 ran one). A command that writes a file, such as `dossier-export`, writes only to a folder bound into the container, as C4 step 4 does.
- **Fewer log lines.** Spring no longer logs a WARN line for a request with an unknown method or a content type an address does not take (`Resolved [org.springframework.web.HttpRequestMethodNotSupportedException: ...]` and the like), since those lines quoted the request. The answers are the same.

### 2.6 Later upgrades, once public

Once the proxy runs, an upgrade (`up -d app`) leaves it running. While the app restarts:
- an upload (a `POST` to exactly `/api/v1/deploys`) waits: the proxy keeps trying to reach the app for 30 seconds, and only a connection that failed is tried again, so nothing is sent twice;
- every other request gets the proxy's `502` at once.

In the trials, an upgrade that recreated the database too (because its settings changed, as in step 2.3 and step 9) had no healthy app for 16 to 26 seconds; one that changed only the image, for 5. An upload still unanswered after the 30 seconds gets `502`. The CLI does not send it again (the service may have recorded it), and remembers it as a gap, which it reports with the next upload that succeeds. A longer stop of the app (for example C2 step 8.4) turns the uploads of that time into gaps. That is the record saying what happened (spec section 7: "show gaps, never paper over them"). Upgrade at a quiet hour.

## 3. Before going public

Nothing is public after the upgrade. The proxy does not run, nothing listens on ports 80 and 443, and the app answers on `127.0.0.1:8080` only, for the SSH tunnel and the runbooks' checks, exactly as in C5A:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env ps -a --format "{{.Service}} {{.State}}" && ss -ltn | grep -E ":(80|443|8080) "'
```

Expected: `app running`, `db running` and `migrate exited`, with no `proxy`; then one listening line, for `127.0.0.1:8080`.

Signing in over the tunnel (C5A step 9), the upload check over the tunnel (C2 step 6) and the acknowledge page over the tunnel (C3 step 10) work as before. The server's firewall still allows only port 22 from your own address (C1 step 1). Stay here until every condition of step 4.1 holds.

## 4. Go public

### 4.1 The conditions, all of them first

1. **The owner's legal checks are done**, and none stands in the way. Keep their dates in your own records; this runbook has no place for them.
2. **A provider is chosen and the client registered** (C5A runbook step 4), and the web app has worked over the tunnel (C5A step 9).
3. **The host name is decided** (step 0): `app.witnyx.dev`, the CLI's default address, unless a CLI release with another address exists.
4. **DNS points at the server, with one A record and no AAAA record** (step 4.2, item 1).
5. **The firewall allows only TCP 22 from your own address, and TCP 80 and TCP 443 over IPv4** (step 4.2, item 2).
6. **You have the time to do step 5's checks at once**, and to take the way back (step 6) if one fails.

**A known limit, not a condition.** The proxy keeps at most 256 connections to the app on each route (step 7.6). One address can fill a route's 256 with requests the app holds (slow bodies, or long answers), and honest requests on that route then wait in the proxy behind them; uploads past the app's four at once are refused at once, and other requests are short, so the wait is bounded, and in the review's burst a fresh request was answered within 2 seconds. Through the proxy, an unfinished body costs a proxy connection and a place in that queue, not an app thread. Limits per client address at the proxy, through a Caddy module or the hosting provider's network filtering, are a follow-up recommended before the beta grows; going public does not wait for them.

### 4.2 DNS and the firewall (owner, at the providers)

1. At your DNS provider, add **one A record** for `<host>`, with the server's public IPv4 address. **No AAAA record:** the proxy listens on IPv4 only (amendment A1). Check from your Mac, once the record has spread:

   ```bash
   dig +short A app.witnyx.dev
   dig +short AAAA app.witnyx.dev
   ```

   Expected: the server's IPv4 address, then nothing.
2. At the hosting provider, change the server's firewall to allow inbound, and nothing else:
   - TCP 22 from your own address only (as in C1 step 1);
   - TCP 80 and TCP 443 from any IPv4 address. Port 80 is where Let's Encrypt checks that the host is yours, and where browsers are redirected to HTTPS. Allow no IPv6 source for them.

   The network `edge` that compose makes, `172.31.255.0/28`, must not overlap a private network of the hosting provider attached to the server, or a pool of Docker's own (`docker network inspect witnyx_edge` shows it once it exists).

### 4.3 The settings it changes

Going public changes these settings, and no other:

| Setting | Where | Before | After |
|---|---|---|---|
| `WITNYX_PUBLIC_HOST` | `deploy/.env` | empty | `app.witnyx.dev` |
| `WITNYX_ACME_EMAIL` | `deploy/.env` | empty | the address of step 0 |
| `COMPOSE_PROFILES` | `deploy/.env` | empty | `public` |
| `WITNYX_PROXY_VOLUME` | `deploy/.env` | `witnyx-proxy-data` | unchanged; the volume is created first |
| `witnyx.web.base-url` | `deploy/config/application.yml` | `http://localhost:8080` | `https://app.witnyx.dev` |
| `witnyx.alerts.ack-base-url` | `deploy/config/application.yml` | `http://127.0.0.1:8080`, or what you set in C3 step 5.2 | `https://app.witnyx.dev` |
| The client's redirect address | your identity provider | `http://localhost:8080/login/oauth2/code/oidc` | `https://app.witnyx.dev/login/oauth2/code/oidc` added; the tunnel's removed in step 5 |

`WITNYX_PROXY_ADDRESS` does not change: `compose.yaml` sets it, with the proxy's address.

**1. The volume for the certificates.** Create it once, like the other two volumes (C1 step 4). It is external, so compose never deletes it; it keeps the certificates and the ACME account:

```bash
ssh root@SERVER 'docker volume create witnyx-proxy-data'
```

The name must match `WITNYX_PROXY_VOLUME` in `deploy/.env`.

**2. `deploy/.env`.** On the server, with an editor (the file has mode 600), set `WITNYX_PUBLIC_HOST=app.witnyx.dev`, `WITNYX_ACME_EMAIL=` to the address of step 0, and `COMPOSE_PROFILES=public`:

```bash
ssh root@SERVER
nano /opt/witnyx/deploy/.env
```

Check, without printing the address:

```bash
ssh root@SERVER 'cd /opt/witnyx && grep -E "^(WITNYX_PUBLIC_HOST|WITNYX_PROXY_VOLUME|COMPOSE_PROFILES)=" deploy/.env && grep -c "^WITNYX_ACME_EMAIL=..*@" deploy/.env'
```

Expected: `WITNYX_PUBLIC_HOST=app.witnyx.dev`, `WITNYX_PROXY_VOLUME=witnyx-proxy-data`, `COMPOSE_PROFILES=public`, then `1`. Compose reads `COMPOSE_PROFILES` from that file, so from now on `docker compose --env-file deploy/.env up -d` starts the proxy with the others.

**3. `deploy/config/application.yml`.** On the server, with an editor, set `base-url` under `web:` and `ack-base-url` under `alerts:` to the public address. If the file has no `alerts:` block because alerts are off, add `ack-base-url` in one, so that links are right once you turn alerts on (the app reads it only while alerts are on):

```bash
ssh root@SERVER
nano /opt/witnyx/deploy/config/application.yml
```

The two lines then read, inside the blocks they belong to:

```yaml
witnyx:
  web:
    base-url: https://app.witnyx.dev
  alerts:
    ack-base-url: https://app.witnyx.dev
```

Check:

```bash
ssh root@SERVER 'grep -E "^ +(base-url|ack-base-url):" /opt/witnyx/deploy/config/application.yml'
```

Expected: `    base-url: https://app.witnyx.dev` and `    ack-base-url: https://app.witnyx.dev`. Links in alert emails already sent keep the address they were sent with.

**4. The provider.** In your provider's page for the client of C5A step 4, add the redirect address `https://app.witnyx.dev/login/oauth2/code/oidc`, exactly, with no wildcard. Keep the tunnel's address until the sign-in through the proxy works (step 5), then remove it.

### 4.4 Start the proxy

Restart the app, which reads `application.yml` again, then start everything in the profile, which is now the proxy. The restart signs everyone out and clears every count in memory:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env restart app && docker compose --env-file deploy/.env up -d --wait && docker compose --env-file deploy/.env ps -a'
```

Expected: the command ends with `Container witnyx-proxy-1 Healthy`, and `ps -a` shows `proxy` `running` and `(healthy)` beside `db` and `app`. The proxy's healthcheck asks its own HTTPS port, so it turns healthy only once the first certificate is issued; it may take a minute or two. If `up --wait` fails, the proxy is not healthy: read its log (step 8.2), which says why (most often DNS that does not point here yet, or port 80 closed), correct it, and run the line again. Caddy also tries again by itself.

Then read the app's start-up log for the web settings (step 2.5): no line `web: ... the web stays off`.

## 5. Checks after going public

Run them all, at once, from your Mac and the server. Each says what it shows, and whether a test covers it. If one fails, take the way back (step 6) first and look later.

**1. TLS and the headers.** A browser's request over HTTPS gets the service's answer, with exactly one HSTS line and one `nosniff` line, and no `Server`, `Via` or `Alt-Svc` header:

```bash
curl -sS -o /dev/null -D - https://app.witnyx.dev/ | grep -i -E '^(HTTP/|strict-transport-security:|x-content-type-options:|server:|via:|alt-svc:)'
```

Expected: `HTTP/2 200` (`HTTP/2 404` while the web app is off), `strict-transport-security: max-age=31536000` and `x-content-type-options: nosniff`, and no other line. `curl` checked the certificate against your Mac's trusted roots. `ProxyTest` covers the headers with Caddy's own local authority; only this check shows them on the real host, with a certificate a browser trusts.

**2. The redirect.** Plain HTTP is sent to HTTPS, with the path and query kept:

```bash
curl -sS -o /dev/null -D - 'http://app.witnyx.dev/x?a=1' | grep -i -E '^(HTTP/|location:)'
```

Expected: `HTTP/1.1 308 Permanent Redirect` and `Location: https://app.witnyx.dev/x?a=1`. `ProxyTest` covers the redirect; this shows that port 80 is open at the firewall.

**3. `/actuator` refused.** Health is checked from inside the server only, and a `;` cannot hide `/actuator` from the proxy:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://app.witnyx.dev/actuator/health
curl -sS -o /dev/null -w '%{http_code}\n' 'https://app.witnyx.dev/actuator;x/health'
```

Expected: `404` twice. `ProxyTest` covers both; this shows the server runs the repository's Caddyfile.

**4. The certificate's issuer.** No test covers it: only the real host gets a certificate from Let's Encrypt.

```bash
openssl s_client -connect app.witnyx.dev:443 -servername app.witnyx.dev </dev/null 2>/dev/null | openssl x509 -noout -issuer -dates
```

Expected: an `issuer` line naming `Let's Encrypt` (`O=Let's Encrypt`), and `notBefore` and `notAfter` dates around today and a few weeks or months on. Caddy renews the certificate itself, well before it expires.

**5. Nothing on IPv6.** `DeploymentFilesTest` pins the proxy's two ports to `0.0.0.0`; no test covers DNS or the hosting provider's firewall:

```bash
dig +short AAAA app.witnyx.dev
ssh root@SERVER 'ss -ltn | grep -E ":(80|443|8080) "'
```

Expected: nothing from `dig`; then three listening lines, for `0.0.0.0:80`, `0.0.0.0:443` and `127.0.0.1:8080`, and none for `[::]:80`, `[::]:443` or `*:443`.

**6. The forwarding warning is absent.** The app believes the proxy's forwarded headers, so it sees each client's own address. If `WITNYX_PROXY_ADDRESS` did not match the proxy, every client would count as the proxy, and this warning would appear (step 8.1). `DeploymentFilesTest` checks that the two literals in `compose.yaml` agree; only this check shows the running proxy has that address:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs app | grep -c "forwarded headers arrived"'
```

Expected: `0`.

**7. A sign-in through the proxy.** No test covers it: the end-to-end tests sign in over plain HTTP on `localhost`, with their own provider. In a current browser, open `https://app.witnyx.dev` and press "Sign in". You come back to the services page with your name at the top, and the log has `web sign-in identity=<uuid>` (C5A step 8). Then check the cookies as in C5A step 9.1, for `https://app.witnyx.dev`: `__Host-witnyx` `HttpOnly`, `Secure`, `SameSite` `Lax`; `__Host-XSRF-TOKEN` `Secure`, `SameSite` `Lax`; no other cookie, and nothing in the browser's storage. Once this works, remove the tunnel's redirect address, `http://localhost:8080/login/oauth2/code/oidc`, at the provider (C5A's "Never").

**8. An upload with the CLI against the public address.** No test covers it: plan U's tests reach their service on loopback. Build the CLI in `WITNYX-CHECKOUT` as its README says, from plan U's `upload` with plan K2's default address: `witnyx/witnyx` commit `0128fcc` (branch `feat/plan-k2-dev-addresses`), the commit that merges it, or later. A CLI built before plan K2 defaults to the old app host, and `--api-url` takes only loopback addresses. With the check tenant and service of C2 step 6, make a key into the environment (it is never printed), upload the test SBOM with the CLI, then revoke the key:

```bash
cd CLOUD-CHECKOUT
OUT=$(ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app key-create CHECK-TENANT-ID CHECK-SERVICE-ID')
KEY=$(echo "$OUT" | awk '$1 == "key" {print $2}'); PREFIX=$(echo "$OUT" | awk '$1 == "prefix" {print $2}'); unset OUT
WITNYX_API_KEY="$KEY" java -jar WITNYX-CHECKOUT/witnyx-cli/target/witnyx-cli-0.1.0-SNAPSHOT.jar upload --sbom "src/test/resources/sbom/cyclonedx-small.json" --env "upload-check" --require-upload --no-agent; echo "exit $?"
ssh root@SERVER "cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app key-revoke CHECK-TENANT-ID $PREFIX"
unset KEY PREFIX
```

Expected: `Uploaded src/test/resources/sbom/cyclonedx-small.json (3 components) to app.witnyx.dev: deploy <uuid>, evidence entry <seq>.`, then `exit 0`, then `revoked wxk_...`. (The trial reached the app on its loopback port, the one address the CLI's hidden option allows, and printed the same line with `127.0.0.1:8080`.) If your host is not `app.witnyx.dev`, the CLI cannot reach it until `witnyx/witnyx` changes its address; check the path with C2 step 6's `curl` lines against `https://<host>` instead, and expect `HTTP 201`.

**9. An administration command that writes a file, under `read_only`.** No test covers it: the tests run no container. Export the check tenant's dossier into the export folder (C4 step 4.1), then delete it. It appends an `export` entry to the check tenant's chain, which is what that tenant is for:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -v /opt/witnyx/exports:/exports -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app dossier-export CHECK-TENANT-ID service CHECK-SERVICE-ID 2026-11-01T00:00:00Z "$(date -u +%Y-%m-%dT%H:%M:%SZ)" /exports/upload-check.zip'
ssh root@SERVER 'ls -ln /opt/witnyx/exports/upload-check.zip && rm /opt/witnyx/exports/upload-check.zip'
```

Expected: `exported dossier-<service id>-2026-11-01-<today> seq=<seq> sha256=<64 hex> bytes=<n>`, then the file with owner `10001 10001` and mode `-rw-------`. The period ends now (the server's clock, in UTC), since a period may not end later (C4 step 4.2). In the trial the same command wrote a 30,796-byte dossier.

**10. The acknowledge page through the proxy.** `ack-base-url` now names the public address, so an acknowledge link must reach the app through the proxy. A made-up token gets the app's own page, not the proxy's:

```bash
curl -sS -w '%{http_code}\n' https://app.witnyx.dev/ack/x | grep -E '^<title>|^404$'
```

Expected: `<title>Link not valid - Witnyx</title>`, then `404`. `ProxyTest` covers the route with a stub; this shows the real app answers there.

**11. The proxy's log holds no request.** `ProxyTest` covers it with the repository's Caddyfile; this looks at the real one:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs proxy | grep -c -E "\"(uri|headers|host|method)\":"'
```

Expected: `0`.

**12. The proxy's port settings.** No test covers that the server's Docker applies them: `DeploymentFilesTest` pins them in `compose.yaml`, and Docker writes them into the proxy's own network when the container starts. Read them back:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T proxy cat /proc/sys/net/ipv4/tcp_tw_reuse /proc/sys/net/ipv4/ip_local_port_range'
```

Expected: `1`, then `1024` and `65535` (separated by a tab). Without them a burst can use up the proxy's ports to the app (step 7.6).

## 6. The way back from public

To stop being public, without changing the build: stop and remove the proxy, and empty the profile, so that a later `up` does not start it again. `up -d` alone leaves a running proxy running:

```bash
ssh root@SERVER 'cd /opt/witnyx && sed -i "s/^COMPOSE_PROFILES=.*/COMPOSE_PROFILES=/" deploy/.env && docker compose --env-file deploy/.env --profile public rm -sf proxy && docker compose --env-file deploy/.env ps -a'
```

Expected: `Container witnyx-proxy-1 Stopped` and `Container witnyx-proxy-1 Removed`, then `db`, `app` and `migrate` as before, and no `proxy`. The app keeps answering on `127.0.0.1:8080`.

Then:
1. At the hosting provider, close ports 80 and 443 again (C1 step 1). The A record may stay; nothing answers it.
2. Put the two addresses of step 4.3 back in `deploy/config/application.yml`: `base-url` to `http://localhost:8080`, for a sign-in over the tunnel, and `ack-base-url` to `http://127.0.0.1:8080` (or the address you had before), so that alert emails sent from now on hold a link that opens over the tunnel. Add the tunnel's redirect address at the provider again, and run `ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env restart app && docker compose --env-file deploy/.env up -d --wait app'`.
3. Keep `witnyx-proxy-data`. It holds the certificate and the ACME account, and Let's Encrypt issues at most five certificates a week for the same host, so a new volume each time can run out.

To go public again, set `COMPOSE_PROFILES=public`, open the firewall, put the settings of step 4.3 back, and run step 4.4 and step 5.

## 7. The limits and how to raise them

### 7.1 The settings, and what is fixed

Each setting is a key under `witnyx.limits` (or `witnyx.web.oidc`). A limit must be at least 1: a value below that stops the app at start (and the administration commands, which read the same file), with `witnyx.limits.<key> must be at least 1`. The two timeouts follow step 2.5's rule instead: while the web is on, a value outside 1 second to 2 minutes turns the web off. The counts live in the app's memory, so a restart clears them all.

| Key | Default | What it limits | Past it | Environment variable |
|---|---|---|---|---|
| `sign-ins-per-minute` | 20 | requests to the sign-in's start and callback from one address in a minute; a sign-in is at least two | `429` and the page "Too many sign-in requests from your address. Please try again in a minute.", with `Retry-After` | `WITNYX_LIMITS_SIGNINSPERMINUTE` |
| `failed-keys-per-hour` | 20 | uploads from one address whose key is well formed but unknown or revoked, in an hour, counting the lookups in progress. A missing or malformed key costs nothing and does not count | every upload from that address gets `429` `rate_limited`, "too many uploads from this address had an unknown or revoked API key in the last hour", with `Retry-After` the rest of its hour, unless its key was accepted in the last hour, from any address. While lookups in progress fill the count, `429` with the busy message instead, and `Retry-After` 5 to 15 | `WITNYX_LIMITS_FAILEDKEYSPERHOUR` |
| `concurrent-uploads` | 1 | uploads parsed at once: their parts read into memory and checked. An upload whose body has arrived waits up to 30 seconds for a place, in the order the bodies arrived | `429` `rate_limited`, "the server is busy with other uploads; try again in a few seconds", with `Retry-After` 5 to 15 | `WITNYX_LIMITS_CONCURRENTUPLOADS` |
| `max-sessions` | 5,000 | sessions at once, signed in or not | a request that needs a new session gets `503` and "The service is busy. Please try again in a few minutes." | `WITNYX_LIMITS_MAXSESSIONS` |
| `pending-sign-ins` | 1,000 | sign-ins started and not finished, each for at most 3 minutes from its start | a new sign-in start gets the same `503` page; signed-in people are not affected | `WITNYX_LIMITS_PENDINGSIGNINS` |
| `tracked-addresses` | 10,000 | client addresses the per-address counts remember | the address whose last request is the oldest is forgotten | `WITNYX_LIMITS_TRACKEDADDRESSES` |
| `witnyx.web.oidc.connect-timeout` | `5s` | connecting to the provider, from 1 second to 2 minutes | the sign-in fails | `WITNYX_WEB_OIDC_CONNECTTIMEOUT` |
| `witnyx.web.oidc.read-timeout` | `10s` | the provider's answer, from 1 second to 2 minutes | the sign-in fails | `WITNYX_WEB_OIDC_READTIMEOUT` |

These are fixed in the code, not settings:

| What | Limit | Past it |
|---|---|---|
| uploads received at once: from the first read of the body until its parts' files are deleted (`UploadGate.RECEIVING`, `PER_TENANT`) | 4 in all, 2 of one tenant | `429` with the busy message at once, `Retry-After` 5 to 15; it spends none of the key's hourly uploads |
| sign-ins in progress from one client address (`PendingSignIns.PER_ADDRESS`) | 10 | the `503` page |
| a `multipart` body: only a `POST` to `/api/v1/deploys`; a form body: only that, the export form (`POST /api/v1/exports`, while exports are on) and the acknowledge button (`POST /ack/<token>`) | any other address, or method | `415` at once, nothing read: under `/api/v1`, except `/api/v1/deploys` itself, `{"error":{"code":"bad_request","message":"this address does not take a body of this content type"}}`; elsewhere, `/api/v1/deploys` included, the plain page "This address does not take a body of this content type." |
| a form body on the export form and the acknowledge button (`BodyGateFilter.MAX_FORM_BYTES`) | a declared `Content-Length` of at most 4,096 bytes, and no `Transfer-Encoding` | `413` at once, nothing read: on the export form `{"error":{"code":"bad_request","message":"a form body here must declare a Content-Length of at most 4096 bytes"}}`; on the acknowledge button the plain page "A form body here must declare a Content-Length of at most 4096 bytes." |
| a request's body at the proxy: a `POST` to exactly `/api/v1/deploys` | 61 MiB; 1 MiB for every other method and path, `/api/v1/deploys/...` and `/assets/...` included | the proxy's `413`, empty, before the app sees it |
| the values of an upload's parts | step 7.4 | `413 too_large` |

A client's address is the one the proxy saw, so an office behind one address is one client. An upload's key has its own limit too, as before: 60 uploads an hour (plan C2).

To raise a setting, put it into `deploy/config/application.yml` under `witnyx:` (if the file has a `witnyx:` block, put the `limits:` lines into it), for example:

```yaml
witnyx:
  limits:
    sign-ins-per-minute: 40
```

then restart the app, wait for it to be healthy, and read its start-up log. The restart signs everyone out and clears every count:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env restart app && docker compose --env-file deploy/.env up -d --wait app && docker compose --env-file deploy/.env logs --tail 30 app'
```

The environment variables are the same keys in Spring Boot's form, for a one-off `docker compose run -e ...`; a line in `deploy/.env` does not reach the app, because compose passes it only the variables `compose.yaml` names.

**Two settings that go together.** Tomcat reads at most `server.tomcat.max-http-form-post-size` (72 KiB) of a form, and counts in it every part of an upload sent without a file name, as the CLI sends `metadata`. `witnyx.ingest.max-metadata-bytes` (64 KiB) is the metadata's cap. Raise them together, the first at least 10 bytes above the second; otherwise the CLI's uploads with a large `metadata` part get `413 too_large`, "the upload is over the server's limits on its size or on its number of parts".

### 7.2 The two upload gates

An upload passes two gates, one inside the other:
- **The receiving gate**, 4 uploads in all and 2 of one tenant, held from the first read of the body until its parts' temporary files are deleted. Its size is set by memory: each body, up to 61 MiB through the proxy, is spooled in `/tmp`, which counts against the app's 2 GiB. An upload that finds it full is refused at once.
- **The parse gate**, `concurrent-uploads` (1), held while the parts are read into memory and checked, until the answer. An upload whose body has arrived waits for a place for up to 30 seconds, in the order the bodies arrived, and is refused if none comes. That refusal has spent one of the key's hourly uploads.

The CLI waits for every busy `429` (its `Retry-After` is at most 15 seconds) and tries again, at most three attempts in all within its time budget (plan U). What is fair at the default of one parse place:
- a body that arrives slowly holds only a receiving place, so other tenants' uploads are received beside it and parsed in turn;
- uploads are parsed one at a time, in the order their bodies arrived, and at most two of those ahead of another tenant's are one tenant's;
- two tenants that each keep two slow bodies arriving can still fill the receiving gate;
- an upload whose parse is slow (up to about 30 seconds at the caps) holds the only parse place: the others wait up to 30 seconds each, then are refused and try again;
- the parse queue has no share per tenant (a follow-up). One tenant that keeps its two receiving places filled with valid uploads at the caps, from several keys, keeps the parse place busy, so other tenants' uploads wait past 30 seconds, are refused, and after the CLI's attempts become gaps. The sign is the parse line of step 8.1 every minute, with that tenant's deploys in the record. The remedy is to revoke that tenant's keys (C2 step 5) and talk to them.

### 7.3 Memory, per further upload

Raise `concurrent-uploads` only with the app's memory, by about 1 GiB of `mem_limit` for each further upload parsed at once: two uploads at once at the caps passed with a 1.5 GiB heap and a container peak of 2.0 GB, so `mem_limit: 3g`, which needs a server of 8 GB. `mem_limit` is in `compose.yaml`, where `DeploymentFilesTest` pins it, so raising it is a change to the repository, with its test and an image of its own (step 2), not an edit on the server. The receiving gate's 4 is sized to the 2 GiB limit too (step 2.4).

### 7.4 The value caps

Before the core reads an upload, the app reads each part once, building nothing, and refuses a part over a cap with the contract's `413 too_large`:

| Part | Refused when | The answer's body |
|---|---|---|
| A JSON SBOM | more than 1,500,000 tokens (names, values and brackets) in its first JSON value; one string of more than 1,000,000 characters; more than 10,000 `documentDescribes` entries and `DESCRIBES` relationships together (SPDX; a type padded with white space or a control character counts, as the core trims it), or their number times their identifiers' characters over 100 billion; a string that starts with `pkg:` followed by more than 16 slashes; dependency references that would cost the core more than a billion steps to put in its set and look up (references whose hash codes collide, or numbered references at some sizes, below); or more than 64 different package URLs with one hash code | `{"error":{"code":"too_large","message":"the SBOM holds more values than the service accepts","field":null}}` |
| An XML SBOM | more than 1,500,000 values (elements, attributes, text, and each namespace declaration counted twice); one attribute value or one element's text of more than 1,000,000 characters; an element's text that starts with `pkg:` followed by more than 16 slashes; dependency references or package URLs as for JSON | the same |
| The report | more than 2,000,000 tokens, or one string of more than 1,000,000 characters | `{"error":{"code":"too_large","message":"the report holds more values than the service accepts","field":null}}` |
| The metadata | the same as the report | `{"error":{"code":"too_large","message":"the metadata holds more values than the service accepts","field":null}}` |

- Why: a valid key could otherwise send a 50 MiB SBOM of millions of empty components, or one value of 50 MiB, or tens of thousands of SPDX `DESCRIBES` relationships, dependency references or package URLs made to collide, which the core reads in time that grows with their square; the app would stop, or hold its only parse place for minutes. The caps keep the densest accepted upload within the heap of step 2.4, and a shape at a time bound reads in up to about 5.5 seconds on the parse place: the bounds count characters, and a string with one character above `U+00FF` is compared as UTF-16, at twice the cost of the about 2.8 seconds its Latin-1 twin takes.
- What an honest SBOM may meet: the core keeps dependency references in a set that numbered references fill badly at some sizes. About 230,000 references named `ref-0000001` and on are refused; every size measured under 100,000 references passed. A customer refused this way can split the SBOM or rename its references until the core is fixed (a follow-up for `witnyx/witnyx`).
- What they cost: an ordinary SBOM of about 125,000 components in JSON (about 13 MB), or 166,000 in XML (about 22 MB), is the largest that passes. The largest real SBOM measured, 494,026 components in 50 MiB, is refused. A customer with a larger SBOM gets the `413` above; the CLI shows it, and the upload is not recorded.
- A refusal by the count takes less than half a second. A refused SBOM writes a WARN line that names the bound it met, at most one a minute for each bound, with the count since that bound's last line (step 8.1, from plan C5B2); a refused report or metadata writes none.
- They are constants, not settings (`SbomIntake.MAX_JSON_TOKENS`, `SbomIntake.MAX_XML_VALUES`, `StrictJson.MAX_TOKENS`, `StrictJson.MAX_STRING_LENGTH`, `SbomValueCount.MAX_DESCRIBED`, `MAX_DESCRIBED_WORK`, `MAX_PURL_SLASHES`, `MAX_REF_PROBES` and `MAX_SAME_HASH`). The answer does not say which bound refused; the line of step 8.1 does. It holds no value from the SBOM, no tenant and no key, so match it to a customer's upload by its time. A refusal within a minute of its bound's last line has no line of its own: look for that bound's line in the minute before the upload. It is counted in the bound's next line, which comes only with the next such refusal (nothing writes the line on a timer). Raising them is a change to the code, after measuring the densest shape again against the heap (a follow-up in `docs/plans/c5b1-followups.md`).

### 7.5 What a shared address can hit

- **An office or a CI service behind one address (NAT).** Every person and runner there counts as one client.
  - Ten people signing in within the same minute reach `sign-ins-per-minute`, and ten starting a sign-in within the same 3 minutes reach the 10 sign-ins in progress per address. A finished or failed sign-in gives its place back at once.
  - One pipeline there that keeps an unknown or revoked key reaches `failed-keys-per-hour` after 20 uploads. Then every upload from that address is refused for the rest of the hour, except those whose key was accepted in the last hour. The refusal's `Retry-After` is the rest of the hour, more than the CLI's 60 seconds, so the CLI gives up at once and remembers a gap.
  - More than 20 pipelines with valid keys that did not upload in the last hour, uploading in the same instant, can meet the busy `429` for the milliseconds their lookups take; the CLI tries again.
- **What to do.** Find the pipeline with the bad key (the customer's CI shows the `401`s before the `429`s), and give it a new key (C2 steps 4 and 5). If the address is shared by design, raise the setting (step 7.1). The restart that applies it also clears the counts.

### 7.6 A burst through the proxy

The proxy opens a connection to the app for each request in flight. Without a cap, one address with HTTP/2 (26 connections of 250 streams, about 1,000 requests a second) left the proxy's ports to the app waiting a minute each after closing (`TIME_WAIT`); within 30 seconds no new connection could be made, and everyone got `502`. So:
- **At most 256 connections to the app on each route** (the uploads, `/assets/*`, and the rest; 768 in all), and the proxy keeps up to 256 of them open for reuse (`max_conns_per_host` and `keepalive_idle_conns_per_host` in the Caddyfile's `(app)` block). A request beyond them waits in the proxy for a connection, with no limit but the client's own and the proxy's 10-minute `write` timeout; it does not fail. When this was written, the proxy with this Caddyfile in front of a stand-in that answered after 4 seconds: of 300 requests at once, 256 were answered after 4 seconds and the other 44 after 8, with no `504`.
- **Why 256.** The app runs on virtual threads: Tomcat has no thread cap, only 8,192 connections and an accept queue of 100. Each request it holds costs about 50 KiB of heap, so 768 are about 40 MiB, beside the about 500 MiB the heap keeps free next to the densest upload. What the app needs at once is small (the upload gates admit 4 bodies and parse 1, and the web's requests are short). A lower cap makes honest requests wait behind a burst sooner; a higher one lets a burst's working set grow towards the 340 to 400 MiB the review measured. Change it only after measuring a burst again.
- **The proxy's two port settings** (`sysctls` of `proxy` in `compose.yaml`): `net.ipv4.tcp_tw_reuse: 1` lets a new connection to the app reuse a port a second after it closed, and `net.ipv4.ip_local_port_range: "1024 65535"` gives 64,512 ports instead of 28,232. Step 5's check 12 reads them back.
- **What a burst looks like now.** In the trial that repeated the review's burst for twice as long: no `502`, every fresh request answered (the slowest in 1.8 seconds), an upload with a real key `201` in the middle of it, and the app's old generation under 100 MiB.
- **The residual** (step 4.1): one address can still fill a route's 256 with requests the app holds, and honest requests on that route then wait. Limits per client address at the proxy are a follow-up.

**How to see it.** Caddy writes no line when a route reaches its cap; requests just take longer, by seconds. The proxy's own connections to the app (port 8080, `1F90` in hexadecimal) show it, by state (`01` open, `06` in `TIME_WAIT`):

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T proxy sh -s' <<'EOF'
awk '$3 ~ /:1F90$/ {print $4}' /proc/net/tcp | sort | uniq -c
EOF
```

Expected: a count before each state, `01` at most 768 (256 on a busy route), and `06` from none to some thousands after a burst of early answers. A `502` in the proxy's log with `cannot assign requested address` would mean the ports ran out: check 12's settings did not take.

## 8. The log lines you may meet

`ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs --since 24h app | grep -E " (WARN|ERROR) |web session ended"'` shows the lines below. No line names an address, a key, a path, a header or a person: a person appears only as their identity id. A refusal's line is written at most once a minute for its kind, and counts the refusals since the line before.

### 8.1 From the app

- `web: forwarded headers arrived from an address that is not trusted; check WITNYX_PROXY_ADDRESS` (WARN, at most once an hour): a request reached the app with `X-Forwarded-For` from an address that is not the proxy's, and the header was ignored. If it appears while the proxy runs, compare the proxy's address with the setting: `ssh root@SERVER 'docker inspect -f "{{ (index .NetworkSettings.Networks \"witnyx_edge\").IPAddress }}" witnyx-proxy-1'` must print `172.31.255.2`, the address in `WITNYX_PROXY_ADDRESS`. If it does, the request came over the SSH tunnel or from the server itself, with a client that sends the header; that is harmless. If it does not, every client counts as the proxy: take the way back (step 6) and find out why.
- `web: requests refused 415 with a multipart or form body where none is taken since the last such line: <count>` (WARN): requests sent a `multipart` or form body to an address that takes none (step 7.1). The web app and the CLI never do; a few are someone probing. Nothing to do.
- `web: requests refused 413 with a form body over 4096 bytes or of no declared length since the last such line: <count>` (WARN): forms on the export address or the acknowledge button declared more than 4 KiB, or were chunked. The web app's forms and the acknowledge button never are; a few are someone probing. Nothing to do.
- `web: sign-in requests refused 429 from addresses over witnyx.limits.sign-ins-per-minute (<n>) since the last such line: <count>` (WARN): an address made more than `<n>` sign-in requests in a minute. A few now and then are someone retrying, or a script; nothing to do. If real people behind one address meet it, raise the setting (step 7.5).
- `web: the cap of <n> pending sign-ins (witnyx.limits.pending-sign-ins) is reached; sign-in starts answered 503 busy since the last such line: <count>`: more than `<n>` sign-ins were started and not finished within 3 minutes, which people rarely do; most likely many addresses are starting sign-ins on purpose. Signed-in people are not affected. A start that finds no place ends the sessions whose 3 minutes are up, so it passes within 3 minutes of the last start; if it keeps coming back with real people, raise the setting.
- `web: sign-in starts from an address that already holds 10 pending sign-ins answered 503 busy since the last such line: <count>` (WARN): one address had 10 sign-ins in progress. Behind an office NAT that is ten people within 3 minutes (step 7.5); otherwise a script. It passes within 3 minutes.
- `web: the session cap of <n> (witnyx.limits.max-sessions) is reached; requests that needed a new session answered 503 busy since the last such line: <count>`: the server holds `<n>` sessions. A session lasts until sign-out, 8 hours without a request, 7 days after its sign-in, or a restart. Raise the setting only after checking the app's memory (`docker stats --no-stream`).
- `web: the history of tenant <tenant> has <n> entries, more than witnyx.limits.max-history-entries (<limit>); requests answered 503 history_too_large since the last such line: <count>` (WARN): the workspace with that id has more evidence entries than one read takes, so its pages answer `503 history_too_large`, the monthly summary skips it and `dossier-export` refuses it with a line naming the same numbers. Its evidence stays stored and nothing else is touched. Raise the setting only with the app's heap (the guide's known limits say a read holds the history in memory, and reads that run at once add up); the line names the workspace by id only, the last one refused in that minute.
- `web: tenant <tenant> has <n> of the <limit> its limit allows (<setting>); requests answered 409 limit_reached since the last such line: <count>` (WARN): the workspace with that id asked for a service or a key past `witnyx.limits.services-per-tenant`, `witnyx.limits.active-keys-per-service` or `witnyx.limits.new-keys-per-day`, whichever `<setting>` names. Nothing was added. Revoke a key, wait for the 24 hours, or raise the setting for everyone if the workspace has a real need; One line a minute covers all three settings: `<tenant>`, `<n>`, `<limit>` and `<setting>` name the last refusal of that minute, and `<count>` counts the refusals of all three settings in it, so a line can name one setting while others were refused too.
- `ingest: uploads refused 429 from addresses over witnyx.limits.failed-keys-per-hour (<n>) since the last such line: <count>`: an address sent more than `<n>` uploads with an unknown or revoked key in an hour. Step 7.5 says what to do.
- `ingest: uploads refused 429 while key lookups in progress from their address filled witnyx.limits.failed-keys-per-hour (<n>) since the last such line: <count>` (WARN): many uploads from one address arrived at the same instant with keys that had not uploaded in the last hour. The CLI tries again; a few are normal.
- `ingest: uploads refused 429 at the receiving cap (4 at once, at most 2 for one tenant) since the last such line: <count>` (WARN): uploads arrived while four were being received, or while two of the same tenant were. The CLI waits and tries again, so a few are normal; many every day mean many services deploy at the same moment, or slow links (step 7.2).
- `ingest: uploads refused 429 after waiting 30 s at the parse cap (witnyx.limits.concurrent-uploads <n>) since the last such line: <count>` (WARN): uploads waited 30 seconds for the parse place and were refused. The CLI tries again. If it comes every day, raise `concurrent-uploads` with the memory it needs (step 7.3). If it comes every minute while one tenant uploads SBOMs at the caps, see step 7.2: revoke that tenant's keys.
- `ingest: SBOMs refused 413 at the values bound since the last such line: <count>` (WARN): an SBOM held more tokens (JSON) or values (XML) than step 7.4 allows, which in practice means more components than one upload takes.
- `ingest: SBOMs refused 413 at the long value bound since the last such line: <count>` (WARN): one string of a JSON SBOM, or one attribute value or element text of an XML one, was longer than step 7.4 allows.
- `ingest: SBOMs refused 413 at the describes bound since the last such line: <count>` (WARN): an SPDX SBOM described more elements, its `documentDescribes` entries and `DESCRIBES` relationships together, or more characters of them in all, than step 7.4 allows.
- `ingest: SBOMs refused 413 at the purl slashes bound since the last such line: <count>` (WARN): a value of an SBOM started with `pkg:` and more slashes after it than step 7.4 allows.
- `ingest: SBOMs refused 413 at the dependency references bound since the last such line: <count>` (WARN): an SBOM's dependency references would have cost the core more than a billion steps to put in its set, as references whose hash codes collide do, and numbered references at some sizes (step 7.4).
- `ingest: SBOMs refused 413 at the purl hashes bound since the last such line: <count>` (WARN): an SBOM held more different package URLs with one hash code than step 7.4 allows, which an honest SBOM almost never does.
- `ingest: a part's temporary file could not be deleted (<class>); Tomcat deletes it when the request is recycled` (WARN): an upload's spooled part stayed in `/tmp` a moment longer than it should. Tomcat removes it when the request ends. If it repeats, check `/tmp` (`docker compose --env-file deploy/.env exec -T app df -h /tmp`).
- `web: <setting> must ...; the web stays off until the setting is corrected and the service restarted` (ERROR, at start): a web setting failed its check (step 2.5, and the C5A runbook's step 6 lists the messages). Correct it, then restart the app (step 2.5).
- `web sign-in: the start failed with <class>` (ERROR): a sign-in's start failed in an unexpected way and was answered `500`. Write down the time and the class, and treat it as a defect if it repeats.
- `web sign-in: the link lookup failed with <class>` (ERROR): the database failed while the sign-in looked the person up. The browser shows "The sign-in did not complete", and the next line is `web sign-in failed: org.springframework.security.oauth2.core.OAuth2AuthenticationException (server_error)`. Check that health is `UP` and read `docker compose --env-file deploy/.env logs --tail 50 db`; the person tries again.
- `web sign-in failed: <class> (<code>)` (WARN): besides C5A step 8's causes, the code `invalid_token_response` can now mean that the token endpoint did not answer within the timeouts, `invalid_id_token` that the provider's keys did not, and `invalid_user_info_response` that UserInfo did not; or that the keys or UserInfo answered with a redirect, which is no longer followed (step 2.5). Check the provider's status page, and that the endpoints are copied exactly.
- `web session ended identity=<uuid>: <reason>` (INFO): besides `signed in 7 days ago or more`, the reason is now `the person no longer exists or has no sign-in link` (erased or unlinked) or `the person's sign-in link was made again` (they linked a provider account again since that session's sign-in). The person signs in again.

No longer written: Spring's WARN lines for a request with an unknown method or a content type an address does not take (`Resolved [org.springframework.web.HttpRequestMethodNotSupportedException: ...]` and the like), and a sign-in start's ERROR line with a stack trace for a query Tomcat cannot decode. Both quoted the request.

### 8.2 From the proxy

`ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs --since 24h proxy'`. Caddy writes one JSON object per line. The client's address shows only as its network (`"remote_ip":"203.0.113.0"`, the last part zeroed), and no line holds a request's address, host, method or headers.
- `"msg":"obtaining certificate"`, then `"msg":"certificate obtained successfully"` (INFO): the first certificate, and each renewal.
- `"msg":"could not get certificate from issuer"` (ERROR): Let's Encrypt refused or could not reach the host. Most often the A record does not point at this server yet, or port 80 is closed at the firewall (step 4.2). Caddy tries again by itself, waiting longer each time.
- `"level":"error"` lines from `"logger":"http.log.error"` with `"status":502` or `"status":504` while the app restarts or is slow (step 2.6). An upload that waited longer than 5 minutes for its answer gets `504`.
- `"msg":"aborting with incomplete response"`: a client gave up in the middle of an answer. Nothing to do.
- A `502` whose line says `cannot assign requested address`: the proxy's ports to the app ran out (step 7.6). It should no longer happen; read check 12's settings back.

### 8.3 From the JVM

- `Terminating due to java.lang.OutOfMemoryError: Java heap space`: the app ran out of heap and stopped; compose starts it again (`docker inspect -f "{{.RestartCount}}" witnyx-app-1` grows). Every session and count in memory is gone, and the upload being read was not recorded (the CLI remembers a gap). The value caps, the two gates and `concurrent-uploads` 1 are there to prevent it: if it happens, write down the time and what was being uploaded, and treat it as a defect.

## 9. Rollback to C5A

If C5B1 must go, go back to the C5A image and its compose file. Both were kept: the image `witnyx-cloud:c5a` on the server (step 2.1) and `compose.yaml.c5a` (step 2.2). Stop and remove the proxy first, because the C5A compose file does not know it, and the proxy would stay running with no app behind it:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env --profile public rm -sf proxy && cp compose.yaml.c5a compose.yaml && sed -i -e "s/^APP_VERSION=.*/APP_VERSION=c5a/" -e "s/^COMPOSE_PROFILES=.*/COMPOSE_PROFILES=/" deploy/.env && docker compose --env-file deploy/.env up -d app && docker compose --env-file deploy/.env ps -a'
```

Expected: `Container witnyx-proxy-1 Stopped` and `Container witnyx-proxy-1 Removed` if the proxy ran, or `No stopped containers` if it did not; `migrate` exited with code 0 and `app` `running` with image `witnyx-cloud:c5a`, without a health status (C5A's compose file has no healthcheck); `db` recreated too, since its settings change back. Then, within half a minute, health is `UP` (C1 step 7). The migration's log:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs migrate | grep -E "Current version|newer|up to date|migrate:"'
```

Expected: `Current version of schema "public": 10`, the WARN line `Schema "public" has a version (10) that is newer than the latest available migration (9) !`, `Schema "public" is up to date. No migration necessary.` and `migrate: database migrations applied; exiting`.

Why this is safe:
- **Flyway ignores a migration newer than its code.** That is its default (`*:future` in `ignoreMigrationPatterns`): the C5A code knows migrations 1 to 9, finds 10 applied, warns, and goes on.
- **V10 stays, and is harmless to C5A.** The four functions keep their names, signatures and grants; only their owner changed, and C5A calls them as before. C5A's `key-revoke` updates only a key that is not yet revoked, so the trigger never refuses it. Never undo V10 by hand: dropping the role would need the functions' owner changed back first, and gains nothing.
- **What else stays:** `deploy/proxy/Caddyfile`, `deploy/db-init/02-definer-role.sql` (the restore drill still needs it: the dumps now name the role), the four lines in `deploy/.env`, the volume `witnyx-proxy-data` and the network `witnyx_edge`. C5A's compose file names none of them.
- **The web app and the acknowledge links** are no longer public: put `base-url` and `ack-base-url` back as in step 6, item 2, sign in over the tunnel, and close ports 80 and 443 at the firewall.
- **C5A has none of C5B1's limits**: no body gate, no upload gates, no caps on values. Go back only for as long as it takes to find the cause, and not while the host is public.

**Tried once, when the plan was written**, in a throwaway compose project with throwaway volumes on the writer's Mac, with images of C5A's code (`68a90c7`) and of C5B1's: a C5A database at V9 with a tenant, a key and an upload; the upgrade to C5B1 (V10 applied by its `CREATE` branch, the checks of step 2.3, uploads with the old key and the CLI, a key revoked for good); going public with Caddy's local authority, the way back and public again; then this rollback from a running proxy. C5A's `migrate` exited 0 with the lines above, its app was healthy within 16 seconds, an upload with a key made on C5B1 got `HTTP 201`, `key-create`, `key-revoke` and `evidence-check` worked, and `evidence-check` found the check tenant's chain intact with all seven of its entries (six uploads and the export's). Then forward to C5B1 again: `Schema "public" is up to date. No migration necessary.`, the app healthy, an upload `HTTP 201`.

**To go forward again**, copy the C5B1 `compose.yaml` again (step 2.2), set `APP_VERSION=c5b1`, and run step 2.3's `up -d --wait app`; migrate finds nothing to apply.

## Never

- Never go public before the owner's legal checks are done, and never before every condition of step 4.1.
- Never set Caddy's `debug` option or raise its log level, and never add an access log (a `log` line in a site block) without the same filter as the Caddyfile's `log default`: Caddy writes the whole request address, which holds acknowledge tokens and sign-in codes, and the client's full address.
- Never add a second certificate authority (another `cert_issuer`, `acme_ca`, or an issuer in a `tls` line): it would receive the contact address too. Let's Encrypt only.
- Never make `docker compose down -v` a habit, and never `docker volume rm` the proxy's volume: a new certificate each time runs into Let's Encrypt's weekly limit. (The evidence volumes are external, so `down -v` cannot delete them; C1's "Never" still holds.)
- Never give `witnyx_definer` a login, a password, a member or `CREATE`, and never change the definer functions' owner by hand.
- Never point `WITNYX_PROXY_ADDRESS` at anything but the proxy's address, never write it without its `/32`, and never change it without the proxy's `ipv4_address` in `compose.yaml`.
- Never raise `concurrent-uploads` without raising the app's `mem_limit` (step 7.3), and never raise `server.tomcat.max-http-form-post-size` without a reason beyond the metadata's cap (step 7.1).
- Never give a route other than a `POST` to exactly `/api/v1/deploys` the proxy's 61 MiB, and never turn Spring's form content filter back on (`spring.mvc.formcontent.filter.enabled`): either lets one large body run the heap out.
- Never start `app`, or run an administration command, in a second compose project on this server (step 2.3); a restore drill starts only `db`, and `evidence-check` on a restored copy runs on another server (C4 step 3).
- Never turn web exports on before the follow-up that binds that step: a bound on the export forms read at once (step 2.5).
- Never lower the proxy's 256 connections per route without measuring a burst again, nor raise them without the app's heap (step 7.6), and never remove the proxy's two port settings.
- Never add an AAAA record, or open 80 or 443 to IPv6, while the proxy listens on IPv4 only.
- Never publish a port of `app` other than `127.0.0.1:8080`, or any port of `db` or `migrate`.
- Never route `/actuator` to the app through the proxy.
- Never add `includeSubDomains` or `preload` to the HSTS line without the owner's decision (step 0).
- Never keep the tunnel's redirect address at the provider once `base-url` is the public address (C5A's "Never").
- Never undo V10 by hand, not even in a rollback (step 9).
- Everything under "Never" in `c1-runbook.md`, `c2-runbook.md`, `c3-runbook.md`, `c4-runbook.md` and `c5a-runbook.md` still holds.
