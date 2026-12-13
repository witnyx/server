# Run your own Witnyx server

This guide runs the Witnyx server on a machine of yours with Docker Compose, from the first start to backups and upgrades. It is written for version 0.2.0. You run the server, and nothing is sent to Witnyx.

To look at the server first, without any of this, start the demo on your own computer: [The demo stays on your machine](#the-demo-stays-on-your-machine).

1. [What you need](#what-you-need)
2. [Get the files](#get-the-files)
3. [The settings](#the-settings)
4. [Start](#start)
5. [The first workspace and an upload key](#the-first-workspace-and-an-upload-key)
6. [Send each deploy](#send-each-deploy)
7. [Your own CA](#your-own-ca)
8. [Make it public (TLS)](#make-it-public-tls)
9. [Timestamps](#timestamps)
10. [Sign-in and the web app (optional)](#sign-in-and-the-web-app-optional)
11. [Alert emails (optional)](#alert-emails-optional)
12. [The first days](#the-first-days)
13. [The log lines you will see](#the-log-lines-you-will-see)
14. [Daily checks](#daily-checks)
15. [Backups and the restore drill](#backups-and-the-restore-drill)
16. [Upgrades](#upgrades)
17. [Derive the ledger again](#derive-the-ledger-again)
18. [Known limits in 0.2.0](#known-limits-in-020)
19. [The demo stays on your machine](#the-demo-stays-on-your-machine)

## What you need

- **A Linux server with 4 GB of memory.** Measured under load, with an upload at the server's largest SBOM: the app peaked at 1,642 MiB, the database at 1,024 MiB (its limit, mostly cache), an administration command at 308 MiB and the TLS proxy at 21 MiB. That is 2,995 MiB together, below the 3,584 MiB a 4 GB server makes available.
- **Docker Engine 25 or later, with a current Compose v2.** The health checks' `start_interval` needs Engine 25, and the guide's `up --wait` a current Compose. `docker version` and `docker compose version` print them.
- **Disk for the database and the artefacts.** Both grow with every upload, and nothing deletes evidence. Watch them with `docker system df -v`.
- **Outbound HTTPS to the sources.** The server fetches from these hosts, on port 443:
  - `euvdservices.enisa.europa.eu`: ENISA's EUVD and its list of exploited vulnerabilities;
  - `www.cisa.gov`: CISA's list of known exploited vulnerabilities;
  - `api.osv.dev`: OSV;
  - `services.nvd.nist.gov`: the NVD;
  - `api.github.com` and `raw.githubusercontent.com`: the histories of GitHub's advisory database and of CISA's list.

  Docker pulls the images from `ghcr.io` (the server) and Docker Hub (PostgreSQL, and Caddy for TLS). The mail, sign-in and timestamp providers you choose are the only other hosts.
- **To be public:** a DNS name for the server, and ports 80 and 443 open to the internet. Without them, the server answers on `127.0.0.1:8080` only: for CI on the same machine, or over an SSH tunnel.

Nothing is sent to Witnyx. The server asks only the sources above and the providers you set up.

## Get the files

```bash
git clone https://github.com/witnyx/server
cd server
git checkout v0.2.0
```

Use the newest release's tag; its notes are in `docs/releases/`. Every command in this guide runs from this folder, as a user who may run `docker`.

## The settings

Two files hold the settings, and git ignores both:
- `deploy/.env`: the secrets and Compose's settings. Keep it at mode 600.
- `deploy/config/application.yml`: everything else. It holds no secret.

Make `deploy/.env` from the example, with a new password for each of the two database roles. Nothing is printed. The database keeps the passwords of its first start, so the line does nothing when `deploy/.env` already exists:

```bash
[ -e deploy/.env ] || (umask 077 && DB_OWNER_PASSWORD=$(openssl rand -hex 32) DB_APP_PASSWORD=$(openssl rand -hex 32) awk -F= '$2 == "" && ($1 == "DB_OWNER_PASSWORD" || $1 == "DB_APP_PASSWORD") { $0 = $1 "=" ENVIRON[$1] } { print }' deploy/env.example > deploy/.env)
grep -cE '^DB_(OWNER|APP)_PASSWORD=[0-9a-f]{64}$' deploy/.env
```

Expected: `2`. Then create the two volumes, under the names `deploy/.env` gives them:

```bash
docker volume create witnyx-db-data
docker volume create witnyx-artefacts
```

They are external, so no Compose command can delete them, not even `docker compose down -v`.

Make `deploy/config/application.yml` from its example:

```bash
cp deploy/config/application.yml.example deploy/config/application.yml
```

Copied as it is, every block in it is comment, and the app starts with its built-in defaults. Never uncomment a block without filling it in: the `.invalid` names are placeholders, not real hosts. The app runs as user 10001 and reads the folder read-only, so keep the file readable (mode 644). After a change to it, restart the app: `docker compose --env-file deploy/.env restart app`. After a change to `deploy/.env`, recreate it: `docker compose --env-file deploy/.env up -d app` (a restart keeps the old values).

### Required

Compose refuses to start without these five.

| Setting | What it is | How to make it |
|---|---|---|
| `APP_VERSION` | The server's version. Compose runs `ghcr.io/witnyx/server:<APP_VERSION>`, and pulls it when it is not on the machine. | The example has the current release. Keep it equal to the tag you checked out. |
| `DB_OWNER_PASSWORD` | The password of the database's owner. Only the database and the one-shot `migrate` get it. | `openssl rand -hex 32`, as above. |
| `DB_APP_PASSWORD` | The password of the role the app uses. Row-level security keeps each workspace's data apart for that role. | `openssl rand -hex 32`, another one. |
| `WITNYX_DB_VOLUME` | The Docker volume of the database. | `docker volume create`, before the first start. |
| `WITNYX_ARTEFACTS_VOLUME` | The Docker volume of the artefacts: the SBOMs, reports, feed snapshots and timestamp tokens, each stored once under its SHA-256. | `docker volume create`, before the first start. |

The database takes both passwords at its first start and keeps them. Changing them in `deploy/.env` later does not change them in the database.

### Optional

The server starts without any of them. Each is empty or off, or keeps its default (the example's value in `deploy/.env`, the built-in one in `deploy/config/application.yml`), until you set it.

| Setting | Where | What it does | Section |
|---|---|---|---|
| `WITNYX_IMAGE` | `deploy/.env` (commented) | The image's name, without its tag. Unset, it is `ghcr.io/witnyx/server`. `witnyx-server` runs an image you built here. | [The demo](#the-demo-stays-on-your-machine) |
| `WITNYX_GITHUB_TOKEN` | `deploy/.env` | A GitHub token, so the history imports finish in hours, not days. | [The first days](#the-first-days) |
| `WITNYX_NVD_API_KEY` | `deploy/.env` | An NVD API key: NVD is asked every 0.7 s, not every 6.5 s. | [The first days](#the-first-days) |
| `WITNYX_SMTP_PASSWORD` | `deploy/.env` | The password of your SMTP account. | [Alert emails](#alert-emails-optional) |
| `WITNYX_ACK_KEY` | `deploy/.env` | The key that signs the acknowledge links in alert emails. | [Alert emails](#alert-emails-optional) |
| `WITNYX_OIDC_CLIENT_SECRET` | `deploy/.env` | The web app's client secret at your sign-in provider. | [Sign-in](#sign-in-and-the-web-app-optional) |
| `WITNYX_PUBLIC_HOST` | `deploy/.env` | The server's public host name, for the TLS proxy. | [Make it public](#make-it-public-tls) |
| `WITNYX_ACME_EMAIL` | `deploy/.env` | The address Let's Encrypt writes to about the certificate. | [Make it public](#make-it-public-tls) |
| `WITNYX_PROXY_VOLUME` | `deploy/.env` | The Docker volume that keeps the certificates. | [Make it public](#make-it-public-tls) |
| `COMPOSE_PROFILES` | `deploy/.env` | `public` starts the TLS proxy with the rest. | [Make it public](#make-it-public-tls) |
| `witnyx.anchor.providers` | `deploy/config/application.yml` | The timestamp provider. | [Timestamps](#timestamps) |
| `witnyx.web` | `deploy/config/application.yml` | The web app and its sign-in. | [Sign-in](#sign-in-and-the-web-app-optional) |
| `witnyx.web.operator-contact` | `deploy/config/application.yml` | Your address, shown to people who are not invited: one address of at most 254 characters, no default. Anyone can read it from the server, so use a public address. A value that fails its check turns the web app off. | [Sign-in](#sign-in-and-the-web-app-optional) |
| `witnyx.signup.notify-to` | `deploy/config/application.yml` | Only for self-service sign-up, which this guide leaves off. Leave it empty. | [Known limits](#known-limits-in-020) |
| `witnyx.alerts` and `spring.mail` | `deploy/config/application.yml` | Alert emails, and the mail provider they go through. | [Alert emails](#alert-emails-optional) |
| `witnyx.summary` | `deploy/config/application.yml` | A monthly summary by email, to people named with `summary-recipient-add`. It needs alert emails on. | [Alert emails](#alert-emails-optional) |
| `witnyx.ledger` | `deploy/config/application.yml` | Which deploy environments count as production (`production` by default), and each source's daily budget. | [The first days](#the-first-days) |
| `witnyx.limits.services-per-tenant` | `deploy/config/application.yml` | How many services one workspace may have. Default 100. At the limit, a new service is refused with `limit_reached` (409), in the web app and in `service-create`. Services cannot be deleted, so raise the number to give a workspace more. | [Known limits](#known-limits-in-020) |
| `witnyx.limits.active-keys-per-service` | `deploy/config/application.yml` | How many keys one service may have that are not revoked. Default 5. At the limit, a new key is refused with `limit_reached` until you revoke one. | [Known limits](#known-limits-in-020) |
| `witnyx.limits.new-keys-per-day` | `deploy/config/application.yml` | How many new keys one workspace may make in any 24 hours, revoked ones included. Default 50. At the limit, a new key is refused with `limit_reached` until the oldest of those keys is 24 hours old. | [Known limits](#known-limits-in-020) |
| `witnyx.limits.sessions-per-person` | `deploy/config/application.yml` | How many signed-in sessions one person may hold at once. Default 5. A sixth sign-in ends that person's oldest session. | [Sign-in](#sign-in-and-the-web-app-optional) |
| `witnyx.limits.max-history-entries` | `deploy/config/application.yml` | The most evidence entries one workspace may have for the web app and exports to read. Default 100000. Above it, that workspace's pages answer `503 history_too_large`, the monthly summary skips it and an export is refused. Other workspaces are not touched. Raise it only with the memory. | [Known limits](#known-limits-in-020) |

## Start

```bash
docker compose --env-file deploy/.env up -d --wait
docker compose --env-file deploy/.env ps -a
```

Every `docker compose` command names `--env-file deploy/.env`. Without it, `up` and `run` stop with `required variable APP_VERSION is missing a value`.

`--wait` returns once the app is healthy, within about two minutes. Expected from `ps -a`:
- `db` is `Up` and `(healthy)`;
- `migrate` has `Exited (0)`: it applied the database's migrations, with the owner's password, and stopped;
- `app` is `Up` and `(healthy)`.

The app's start-up log says, once, what is still off:

```bash
docker compose --env-file deploy/.env logs app | grep -E 'web: off|alerts: off|anchor: no primary|ledger: no '
```

On a fresh install, these five lines:
- `web: off (witnyx.web.enabled is false); every address but the upload, the acknowledge links and the health check answers 404`: the web app is off until you set up sign-in ([Sign-in](#sign-in-and-the-web-app-optional)). Uploads work without it.
- `alerts: off (witnyx.alerts.enabled is false); no alert email goes out`: findings are recorded, and nobody is emailed ([Alert emails](#alert-emails-optional)).
- `anchor: no primary timestamp provider configured` (WARN): nothing is timestamped yet. The entries wait for the first anchor ([Timestamps](#timestamps)).
- `ledger: no GitHub token (WITNYX_GITHUB_TOKEN); the history imports stay under GitHub's 60 requests an hour and take days`: see [The first days](#the-first-days).
- `ledger: no NVD API key (WITNYX_NVD_API_KEY); NVD is asked once every 6.5 seconds`: the same.

Check the health from the server:

```bash
curl -s http://127.0.0.1:8080/actuator/health
```

Expected: `{"groups":["liveness","readiness"],"status":"UP"}`.

## The first workspace and an upload key

The server has no administration page. You make workspaces, services and upload keys with one-shot commands, which run in a container of `app` with the `admin` profile. This is the administration line, as the comment in `compose.yaml` gives it:

```bash
docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app <command> <arguments>
```

It blanks the five secrets, which no command needs, and keeps alerts off, so that a mail setting cannot stop the command. `--rm` removes the container afterwards, so no log keeps what it printed. To type less, define the line as a shell function, in each new shell, in the repository's folder:

```bash
witnyx_admin() {
  docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app "$@"
}
```

Make a workspace (a tenant: one company or team), then a service (one thing it deploys), then the service's upload key. Replace `TENANT-ID` and `SERVICE-ID` with the IDs the commands before print:

```bash
witnyx_admin tenant-create "Example Ltd"
witnyx_admin service-create TENANT-ID shop-api
witnyx_admin key-create TENANT-ID SERVICE-ID
```

Expected, in order:

```text
tenant <uuid>
service <uuid>
key wxk_…
prefix wxk_…
```

- A service's name is 1 to 63 lower-case letters, digits and hyphens, and starts with a letter or a digit.
- Exit code 0 means done, 1 refused or not found (with the reason on standard error), 2 a usage error. Compose's own lines go to standard error; the result lines go to standard output.
- The commands never print a name back. The name you give stays in your shell's history.

The key is shown once, and never again: the server keeps only its SHA-256 and its prefix. Put it straight into your CI's secret store as `WITNYX_API_KEY`, never into a ticket, a chat or a file. If it is lost, make a new one. The tenant ID, the service ID and the prefix are not secret.

To revoke a key, give its prefix:

```bash
witnyx_admin key-revoke TENANT-ID wxk_XXXXXXXX
```

Expected: `revoked wxk_XXXXXXXX`. The next upload with that key gets `401`. To replace a key, make the new one, put it into your CI, then revoke the old one.

`witnyx_admin` with no command prints every command and its arguments.

## Send each deploy

The tool `witnyx` (0.5.0 or later) sends each deploy's SBOM, and the report `witnyx check` wrote for it (`witnyx check bom.json --output json=witnyx-report.json`), with `witnyx upload`. Get it from its releases, <https://github.com/witnyx/witnyx/releases>, as a native binary or a JAR, or run its image `ghcr.io/witnyx/witnyx`; <https://docs.witnyx.dev/install/> has the steps. It reads the key from `WITNYX_API_KEY` only, and the server's address from `--api-url`, or else from `WITNYX_API_URL`:

```bash
witnyx upload --api-url https://witnyx.example.com --sbom bom.json --report witnyx-report.json --env production
```

A recorded upload prints one line, such as `Uploaded bom.json (1 component) to witnyx.example.com: deploy <uuid>, evidence entry 1.` In CI, keep the key in the secret store, and the address in a plain variable: it is not secret. The tool's documentation has the steps for each CI: <https://docs.witnyx.dev/cloud/>.

The address:
- The server answers at the root of its address. Give the scheme, the host and the port, if any; `upload` adds `/api/v1/deploys` itself. A path prefix behind a proxy, such as `https://example.com/witnyx`, isn't supported.
- `https` for any host that isn't loopback; `http` only for `localhost`, `127.0.0.1` or `[::1]`. The server's certificate must be one that the uploading machine trusts: from a public authority, as the TLS proxy's is, or from your own CA ([Your own CA](#your-own-ca)).
- A port outside 1–65535 is refused, as are a user name, a password, a query and a fragment.
- On the server itself, the address is `http://127.0.0.1:8080`.

Only deploys to a production environment are matched against the sources: `--env production`, or a name you add to `witnyx.ledger.production-environments`. Other environments are recorded, and not checked.

A failed upload prints a warning and exits 0, so it never stops a deploy; with `--require-upload` it exits 2. The tool remembers the failure in its cache folder (`--cache-dir`) and reports it with the next upload that succeeds, so keep that folder between CI runs.

## Your own CA

If the server's certificate comes from a CA of your own, the uploading machine must trust that CA. Otherwise the tool says `Could not make a secure connection to <host>.` Make a trust store from the CA's certificate, `ca.pem`, with `keytool`, which comes with Java:

```bash
keytool -importcert -noprompt -alias witnyx-ca -file ca.pem -keystore witnyx-ca.p12 -storetype PKCS12 -storepass STORE-PASSWORD
```

Choose any `STORE-PASSWORD`, and give it with the store, as below. The store holds only the CA's public certificate.

With the JAR, give the store and its password to `java`:

```bash
java -Djavax.net.ssl.trustStore=witnyx-ca.p12 -Djavax.net.ssl.trustStorePassword=STORE-PASSWORD -jar witnyx-cli-0.5.0.jar upload --api-url https://witnyx.example.com --sbom bom.json --env production
```

The native binary takes the same two options as its first arguments. It ignores `JAVA_TOOL_OPTIONS`:

```bash
witnyx -Djavax.net.ssl.trustStore=witnyx-ca.p12 -Djavax.net.ssl.trustStorePassword=STORE-PASSWORD upload --api-url https://witnyx.example.com --sbom bom.json --env production
```

So does the image, after its name. Here the store is in the project folder, which the container sees as `/work`, and `--cache-dir` keeps the tool's cache folder there too, so that it outlives the container:

```bash
docker run --rm --user "$(id -u):$(id -g)" --volume "$PWD:/work" --env WITNYX_API_KEY ghcr.io/witnyx/witnyx:0.5.0 -Djavax.net.ssl.trustStore=witnyx-ca.p12 -Djavax.net.ssl.trustStorePassword=STORE-PASSWORD upload --api-url https://witnyx.example.com --sbom bom.json --env production --cache-dir .witnyx-cache
```

The store replaces Java's default list of authorities for that run: with it, the tool trusts only your CA. Use it only for uploads to your own server.

## Make it public (TLS)

The `public` profile starts a TLS proxy, Caddy, in front of the app. It gets a certificate from Let's Encrypt and renews it. It is the only service that publishes ports, 80 and 443, on IPv4.

1. **DNS.** At your DNS provider, add one A record for your host, such as `witnyx.example.com`, with the server's public IPv4 address. Add no AAAA record: the proxy listens on IPv4 only. Check, once the record has spread: `dig +short A witnyx.example.com` prints the address, and `dig +short AAAA witnyx.example.com` prints nothing.
2. **The firewall.** Allow inbound TCP 80 and 443 from any IPv4 address, SSH from your own address only, and nothing else. Let's Encrypt checks port 80, and the proxy sends browsers from there to HTTPS. The proxy's network has the fixed subnet `172.31.255.0/28`: it must not overlap a private network attached to the server.
3. **The volume** for the certificates and the ACME account. Its name is `WITNYX_PROXY_VOLUME`'s:

   ```bash
   docker volume create witnyx-proxy-data
   ```
4. **`deploy/.env`.** With an editor, set `WITNYX_PUBLIC_HOST=witnyx.example.com`, `WITNYX_ACME_EMAIL=` your address, and `COMPOSE_PROFILES=public`.
5. **The addresses in `deploy/config/application.yml`**, if the web app or alerts are on: `witnyx.web.base-url` and `witnyx.alerts.ack-base-url` become `https://witnyx.example.com`. Add the new redirect address at your sign-in provider ([Sign-in](#sign-in-and-the-web-app-optional)).
6. **Start the proxy.** If you changed `deploy/config/application.yml` in step 5, run `docker compose --env-file deploy/.env restart app` first. Then:

   ```bash
   docker compose --env-file deploy/.env up -d --wait
   ```

   The proxy turns healthy once it has its first certificate, in a minute or two. If it does not, read why: `docker compose --env-file deploy/.env logs proxy`. Most often the A record does not point here yet, or port 80 is closed.
7. **Check from another machine** with an upload ([Send each deploy](#send-each-deploy)) to `https://witnyx.example.com`.

The proxy's log masks each client's address to its network, and keeps no request's path, host, method or headers.

**Your own proxy instead.** Leave `COMPOSE_PROFILES` empty, and put your proxy in front of `127.0.0.1:8080`. Serve the server at the root of its host. Allow bodies of up to 61 MiB on `POST /api/v1/deploys`, which is the largest upload; the bundled `deploy/proxy/Caddyfile` shows the rest of what it does. The app then sees your proxy's address, not the client's, so its limits per client address (sign-ins, uploads with a refused key) count every client together.

**v0.2.0 has no per-address limits at the proxy.** A client can send as many requests as the server takes. If you expose the server, put your own limits in front: at your hosting provider, or in your own proxy.

## Timestamps

The hash chains show whether entries were changed, but only to someone who trusts this server's copy. An anchor is an RFC 3161 timestamp from an outside service, taken every hour at twenty past over the heads of every chain. It shows that the entries existed no later than its time. It does not show who wrote them.

No timestamp service is set up by default. Until you set one up, the entries wait. The first anchor then covers all of them, at its own time.

**Choose a service** that speaks RFC 3161, publishes its CA certificate bundle (PEM), and whose terms of use allow automated requests every hour. Read its terms first. Prefer an `https` URL if the service offers one. Keep `qualified: false`, unless the service is a qualified eIDAS provider and says so.

1. Put the service's CA bundle into `deploy/config/`, readable by the app: `chmod 644 deploy/config/my-tsa.pem`. Git ignores PEM files there.
2. In `deploy/config/application.yml`, put your `anchor` block in place of the commented one. The file has one `witnyx:` line, near its top: the block goes under it, indented by two spaces as below. Never add a second `witnyx:` line: the app then refuses the file and does not start.

   ```yaml
     anchor:
       providers:
         - name: my-tsa
           url: https://tsa.example.com/tsr
           qualified: false
           role: primary
           trust-pem: /etc/witnyx/my-tsa.pem
   ```

   `name` is 1 to 40 lower-case letters, digits and hyphens, and is recorded with each anchor. `trust-pem` is required: tokens are checked against it, and a copy is stored with each anchor. A second service with `role: fallback` is optional; it is asked only while the primary fails and an entry has waited 3 hours.
3. Restart the app: `docker compose --env-file deploy/.env restart app`. If it does not turn healthy, read its log: without the PEM file it stops with `witnyx.anchor.providers: provider <name> needs trust-pem`.

Until then, the app logs `anchor: no primary timestamp provider configured` at start and every hour. After the next twenty past the hour, the first anchor is in the database:

```bash
docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -c "SELECT id, created_at, provider, qualified, gen_time, tree_size FROM anchors ORDER BY id DESC LIMIT 3"
```

Then check the first anchor's token once with OpenSSL, outside the app. The token's message imprint must be the anchor's Merkle root, and the token must chain to the stored bundle at the time it was made (`-attime`, so that a later expiry does not matter):

```bash
bash -s <<'EOF'
set -eu
read -r ID ROOT TOKEN TRUST GENTIME <<<"$(docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -At -F ' ' -c "SELECT id, root, token_sha256, coalesce(trust_sha256, 'none'), floor(extract(epoch FROM gen_time))::bigint FROM anchors ORDER BY id LIMIT 1" </dev/null)"
[ -n "$ID" ] || { echo "no anchor yet"; exit 1; }
[ "$TRUST" != none ] || { echo "anchor $ID has no trust bundle"; exit 1; }
artefact() { echo "/var/lib/witnyx/artefacts/sha256/${1:0:2}/${1:2:2}/$1"; }
CHECK=$(mktemp -d)
docker compose --env-file deploy/.env cp "app:$(artefact "$TOKEN")" "$CHECK/token.der"
docker compose --env-file deploy/.env cp "app:$(artefact "$TRUST")" "$CHECK/trust.pem"
cd "$CHECK"
echo "$TOKEN  token.der" | sha256sum -c -
echo "$TRUST  trust.pem" | sha256sum -c -
openssl ts -verify -digest "$ROOT" -token_in -in token.der -CAfile trust.pem -attime "$GENTIME"
EOF
```

Expected: `token.der: OK`, `trust.pem: OK`, then `Verification: OK`. Any other result means the anchor cannot be trusted as it stands: find out why before you rely on it.

## Sign-in and the web app (optional)

The web app shows each service's deploys, findings and keys. It is off by default: until you turn it on, every address but the upload, the acknowledge links and the health check answers `404`. People sign in through an OpenID Connect provider of your choice. Nothing from the provider is kept but the account's link to the person you invited.

**Register one client** at your provider, a web application with a client secret (confidential):
- the redirect address, exactly `<base-url>/login/oauth2/code/oidc`, with no wildcard. `<base-url>` is the address your browser shows for the server: `https://witnyx.example.com` behind the TLS proxy, or `http://localhost:8080` over an SSH tunnel;
- the authorization code flow only, with response mode `query`;
- the scopes `openid email`;
- PKCE with `S256`;
- client authentication `client_secret_basic`;
- ID tokens signed with `RS256`.

The provider must mark email addresses as verified (`email_verified`): the app links an account only when it does.

**Copy the endpoints from the provider's discovery document.** The app never asks the provider at start. Replace `ISSUER` with the issuer, as the provider gives it, such as `https://gitlab.com`:

```bash
curl -sS ISSUER/.well-known/openid-configuration | python3 -c 'import json,sys; d=json.load(sys.stdin); [print(k, d.get(k)) for k in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint", "response_modes_supported", "code_challenge_methods_supported", "token_endpoint_auth_methods_supported", "id_token_signing_alg_values_supported")]'
```

`code_challenge_methods_supported` must hold `S256` and `id_token_signing_alg_values_supported` `RS256`; `response_modes_supported` must hold `query` and `token_endpoint_auth_methods_supported` `client_secret_basic`, or be `None`. Otherwise choose another provider.

**The settings.** In `deploy/config/application.yml`, put your `web` block in place of the commented one, under the file's one `witnyx:` line and indented by two spaces, as below. The issuer is copied character for character:

```yaml
  web:
    enabled: true
    base-url: https://witnyx.example.com
    oidc:
      issuer: https://login.example.com
      authorization-uri: https://login.example.com/oauth2/authorize
      token-uri: https://login.example.com/oauth2/token
      jwk-set-uri: https://login.example.com/oauth2/jwks
      client-id: witnyx-web
    operator-contact: witnyx@example.com
```

If the ID token carries no email address, add `user-info-uri:` under `oidc:`, with the `userinfo_endpoint`. You can tell at your first sign-in: it says the account is not invited, and the log says `web sign-in refused: not invited`.

The client secret goes into `deploy/.env` only, as `WITNYX_OIDC_CLIENT_SECRET`, with an editor. Then recreate the app, and read its start-up log:

```bash
docker compose --env-file deploy/.env up -d --wait app
docker compose --env-file deploy/.env logs --tail 30 app
```

A setting that fails its check leaves the web app off, and logs one line `web: <reason>; the web stays off until the setting is corrected and the service restarted`. Uploads and the jobs keep working meanwhile.

Two providers that meet these rules. GitLab's were checked in `gitlab.com`'s discovery document, Keycloak's in its source, in the code that writes its discovery document: check your own server's document with the command above.
- **Keycloak**, self-hosted. The issuer is `https://<keycloak-host>/realms/<realm>`. Create an OpenID Connect client with client authentication on and the standard flow only, set its valid redirect URI, and its PKCE method to `S256`. Keycloak puts `email` and `email_verified` into the ID token with the `email` scope; mark your users' addresses as verified.
- **GitLab**, `gitlab.com` or your own instance. The issuer is `https://gitlab.com`, or your own instance's address. Add an application in your user, group or instance settings: confidential, with the redirect URI and the scopes `openid` and `email`. GitLab's documentation says it includes the email address only with the `email` scope and the user's public email address: if the first sign-in says the account is not invited, set `user-info-uri:` to the document's `userinfo_endpoint` (`https://gitlab.com/oauth/userinfo` on `gitlab.com`).

**Invite people** in their workspace, with the address of their account at the provider. That address is the invitation: whoever controls a provider account with that address, verified, signs in as that person.

```bash
witnyx_admin identity-create TENANT-ID "Dana Example" dana@example.com
```

Expected: `identity user:<uuid>`. `identity-list TENANT-ID` shows who has signed in, and `identity-erase TENANT-ID user:<uuid>` deletes a person's name and address.

Over an SSH tunnel (`ssh -L 8080:127.0.0.1:8080 you@server`, then `http://localhost:8080`), sign in with Firefox, Chrome or another Chromium browser: over plain http, Safari keeps none of the app's `Secure` cookies, so its sign-in cannot complete.

**Exports.** Web exports stay off (`exports-enabled: false`) until how a dossier is bound to its origin is decided. `dossier-export` works from the command line. It needs a folder that the app's user, 10001, can write:

```bash
sudo install -d -o 10001 -g 10001 /srv/witnyx-exports
docker compose --env-file deploy/.env run --rm -T -v /srv/witnyx-exports:/exports -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app dossier-export TENANT-ID service SERVICE-ID 2026-11-01T00:00:00Z 2026-12-01T00:00:00Z /exports/shop-api-2026-11.zip
```

## Alert emails (optional)

The radar runs every hour and records findings whether alerts are on or not. With alerts on, each person you name gets an email about new findings, with a signed link to acknowledge them.

1. **A mail provider** with SMTP over STARTTLS (port 587) or TLS (port 465). The app refuses plain SMTP to any host but loopback. Choose the sender address on a domain whose SPF, DKIM and DMARC records you set up at the provider.
2. **The two secrets** in `deploy/.env`. Make the acknowledge key there, without printing it:

   ```bash
   (umask 077 && WITNYX_ACK_KEY=$(openssl rand -base64 32) awk -F= '$1 == "WITNYX_ACK_KEY" && $2 == "" { $0 = $1 "=" ENVIRON[$1] } { print }' deploy/.env > deploy/.env.new) && mv deploy/.env.new deploy/.env
   ```

   Then set `WITNYX_SMTP_PASSWORD=` to your SMTP password, with an editor. Changing the acknowledge key later makes every link already sent stop working.
3. **The settings** in `deploy/config/application.yml`. Put your `alerts` block in place of the commented one, under the file's one `witnyx:` line and indented by two spaces:

   ```yaml
     alerts:
       enabled: true
       from: alerts@example.com
       ack-base-url: https://witnyx.example.com
   ```

   Put your `spring` block in place of the commented `# spring:` block at the end of the file, at the start of the line:

   ```yaml
   spring:
     mail:
       host: smtp.example.com
       port: 587
       username: witnyx-alerts@example.com
   ```

   `ack-base-url` is the address the links in emails open. Until the server is public, `http://127.0.0.1:8080` is allowed, and the links then open on the server only. A provider on port 465 needs `port: 465` and `ssl.enabled: true` under `spring.mail` instead.
4. **Recreate the app**, and read its log: `docker compose --env-file deploy/.env up -d --wait app`, then `docker compose --env-file deploy/.env logs --tail 30 app`. With alerts on, a bad mail setting stops the app, and Compose starts it again and again. The log names the setting, never its value; correct it and recreate the app again.
5. **Name the recipients.** A recipient is a person of the workspace (`identity-create`, above), for all of its services or for one:

   ```bash
   witnyx_admin alert-recipient-add TENANT-ID user:UUID
   witnyx_admin alert-recipient-add TENANT-ID user:UUID SERVICE-ID
   ```

   Expected: `recipient user:<uuid> all`, or `recipient user:<uuid> <service-id>`. Add yourself first, and read the first email before you add anyone else. `witnyx_admin finding-list TENANT-ID` lists a workspace's findings.

The monthly summary uses the same mail settings: set `witnyx.summary.enabled: true`, and name its readers with `summary-recipient-add TENANT-ID user:UUID`.

## The first days

The record of the sources starts on install day. EUVD and ENISA's list of exploited vulnerabilities have no public history, so your server's record of them starts when it first runs. GitHub's advisories and CISA's list have git histories, which the server imports.

The ledger asks the sources once a day, at 02:50 UTC, about the components of each service's latest production deploy. So a new deploy's findings appear after the next daily run. Measured for an SBOM of 2,354 components, with no token and no key:
- The first run took 47 minutes. 26 of them were NVD's: without a key, NVD is asked every 6.5 seconds, about 26 minutes for each 100 CVEs.
- GitHub's advisory history takes 50 requests a run without a token, about one day for each 50 advisories the SBOMs lead to. That SBOM's 101 advisories took three daily runs.
- CISA's history was complete in the first run: 353 versions in 4 requests.

Two optional keys shorten this. Put each into `deploy/.env` with an editor, then recreate the app (`docker compose --env-file deploy/.env up -d app`):
- `WITNYX_GITHUB_TOKEN`: a fine-grained personal access token with read-only access to public repositories, and no permissions (GitHub: Settings, Developer settings, Personal access tokens, Fine-grained tokens). It raises GitHub's limit from 60 to 5,000 requests an hour. Raise `witnyx.ledger.github.max-requests` with it, for example to 2000. Fine-grained tokens expire: renew it before the date GitHub shows.
- `WITNYX_NVD_API_KEY`: an NVD API key, from NVD's page `https://nvd.nist.gov/developers/request-an-api-key`. NVD is then asked every 0.7 seconds.

EUVD is asked about at most 2,000 CVEs a day (`witnyx.ledger.euvd.max-cves`), 2 seconds apart: about 67 minutes. SBOMs with many operating system packages can lead to more. Each day then takes the CVEs asked about longest ago, those never asked about first, so every CVE is asked about at least once in as many days as it takes to ask about them all, 2,000 a day. Two settings change this. Set them before the first start if you can, or later with a restart; both are commented in `deploy/config/application.yml.example`:
- `witnyx.ledger.euvd.order`: `least-recently-searched` (the default, as above) or `newest-first`, the newest CVEs first every day. With `newest-first`, past `max-cves` the oldest CVEs wait.
- `witnyx.ledger.euvd.search-again-after`: how long before a CVE is asked about again, in whole days. `P1D`, the default, is every day. `P7D` makes about a seventh of the requests, but a change to EUVD's record can then be seen up to 7 days late.

## The log lines you will see

Read a day of the app's log with `docker compose --env-file deploy/.env logs --since 24h app`. Lines you will meet:

- `web: off (witnyx.web.enabled is false); every address but the upload, the acknowledge links and the health check answers 404` (INFO, at start): see [Start](#start).
- `alerts: off (witnyx.alerts.enabled is false); no alert email goes out` (INFO, at start).
- `anchor: no primary timestamp provider configured` (WARN): at start, and every hour at twenty past, until you set up [Timestamps](#timestamps).
- `ledger: no GitHub token (WITNYX_GITHUB_TOKEN); the history imports stay under GitHub's 60 requests an hour and take days` (INFO, at start).
- `ledger: no NVD API key (WITNYX_NVD_API_KEY); NVD is asked once every 6.5 seconds` (INFO, at start).
- `archiver: <source> snapshot recorded as system entry <n> (<bytes> bytes, <validation>, <n> attempt(s))` (INFO): a snapshot of ENISA's or CISA's list, at start and every six hours. `<validation>` is `ok`, or `invalid: <reason>` when the source sent something unexpected; its bytes are stored either way.
- `ledger: euvd reached max-cves (<n>); CVEs not searched in this run: <n>` (WARN): more CVEs were due than EUVD's daily `max-cves`, and the rest wait for a later day. See [The first days](#the-first-days).
- `ledger: <source> batch recorded as system entry <n> (<items> items, <stored> stored, <failed> failed, <ok or partial>)` (INFO): one source's daily run. `partial` means some items failed; the others are used.
- `ledger: built system entries <a> to <b>: <m> new observations` (INFO): the hourly build of what the sources said.
- `anchor: anchor <id> covers <n> chains; provider <name>, qualified <true or false>` (INFO): an hourly anchor.
- `ledger: ghsa-history item <item> attempt 1 of <n> failed (<reason>)` (WARN), with the reason `http_status 404`, and then:
- `ledger: ghsa-history item <item> failed after 1 attempt(s) (<reason>)` (WARN): a version of an advisory that GitHub's own history lacks. 28 versions at the advisory database's commit `06071dd8` of 2022-11-16 are missing upstream. A 404 is not kept, so the same versions are asked again in every run, by design: for a large SBOM, 56 such lines a day. Nothing to do.
- `ledger: ghsa-history stopped listing (<reason>); the next run resumes` (WARN): the advisory history used its requests for the day (`max-requests reached` without a token). It goes on in the next daily run.
- `ledger: <source> item <item> attempt <n> of <n> failed (<reason>)` (WARN) for another source: a request failed and is tried again. Only a `failed after` line means it did not pass.

Any `ERROR` line needs a look: see [Daily checks](#daily-checks).

## Daily checks

Count the `ERROR` lines of the last day. Expected: `0`.

```bash
docker compose --env-file deploy/.env logs --since 24h app | grep -c ' ERROR '
```

Check that the sources and the anchors are fresh, as the database's owner. The query prints one line per problem, and nothing when all is well:
- each of ENISA's and CISA's lists has a snapshot whose validation is `ok` from the last 7 hours;
- in each chain, the oldest entry that no anchor covers is less than 2 hours old. Until you set up [Timestamps](#timestamps), every chain with entries is listed here.

```bash
docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -At <<'SQL'
SELECT 'source ' || s.source || ': no valid snapshot in the last 7 hours' FROM (VALUES ('enisa-kev'), ('cisa-kev')) AS s(source)
 WHERE NOT EXISTS (SELECT 1 FROM evidence_entries WHERE type = 'source_snapshot' AND canonical::jsonb->'subject'->>'source' = s.source AND canonical::jsonb->'subject'->>'validation' = 'ok' AND recorded_at > now() - interval '7 hours')
UNION ALL
SELECT 'chain ' || c.id || ': unanchored since ' || min(e.recorded_at) FROM evidence_chains c
 CROSS JOIN LATERAL (SELECT coalesce(max(l.seq), 0) AS seq FROM anchor_leaves l WHERE l.chain_id = c.id) a
 JOIN evidence_entries e ON e.chain_id = c.id AND e.seq > a.seq
 GROUP BY c.id HAVING min(e.recorded_at) <= now() - interval '2 hours';
SQL
```

Once a week, and before you hand anyone a dossier, check the whole record. Expected: one `chain <id> intact <n>` line per chain, then `evidence ok: <n> chains, <n> anchors`:

```bash
witnyx_admin evidence-check
```

## Backups and the restore drill

Back up every night, keep a copy off the server, and restore it every three months to know that it works. Run these as root, from the repository's folder.

**The backup.** It dumps the database with `pg_dump -Fc`, as the owner, and writes each table's row count beside the dump. An upload can arrive at any time, so it counts before and after the dump, and keeps the dump only when the two counts are the same. Then it copies the dump, the counts and the new artefacts to `DEST`. Artefacts never change once stored, so `rsync --ignore-existing` copies only the new ones.

Save it as `/usr/local/sbin/witnyx-backup`, set `DEST` and the `cd` line, and run `chmod 700 /usr/local/sbin/witnyx-backup`:

```sh
#!/bin/sh
# Backs up the Witnyx server's database and artefacts to DEST (the self-host guide, "Backups and the restore drill").
set -eu
umask 077
# Off this server: a mounted disk, or user@host:path for rsync over SSH. The folders db/ and artefacts/sha256/ must exist.
DEST=/mnt/backup/witnyx
cd /root/server
ARTEFACTS_VOLUME=$(sed -n 's/^WITNYX_ARTEFACTS_VOLUME=//p' deploy/.env)
COUNTS="SELECT 'evidence_chains', count(*) FROM evidence_chains UNION ALL SELECT 'evidence_entries', count(*) FROM evidence_entries UNION ALL SELECT 'anchors', count(*) FROM anchors UNION ALL SELECT 'anchor_leaves', count(*) FROM anchor_leaves UNION ALL SELECT 'tenants', count(*) FROM tenants UNION ALL SELECT 'services', count(*) FROM services UNION ALL SELECT 'identities', count(*) FROM identities UNION ALL SELECT 'api_keys', count(*) FROM api_keys UNION ALL SELECT 'deploys', count(*) FROM deploys UNION ALL SELECT 'deploy_components', count(*) FROM deploy_components UNION ALL SELECT 'ledger_fetches', count(*) FROM ledger_fetches UNION ALL SELECT 'ledger_inputs', count(*) FROM ledger_inputs UNION ALL SELECT 'ledger_observations', count(*) FROM ledger_observations UNION ALL SELECT 'findings', count(*) FROM findings UNION ALL SELECT 'alert_recipients', count(*) FROM alert_recipients UNION ALL SELECT 'alert_deliveries', count(*) FROM alert_deliveries UNION ALL SELECT 'radar_progress', count(*) FROM radar_progress UNION ALL SELECT 'identity_logins', count(*) FROM identity_logins UNION ALL SELECT 'summary_recipients', count(*) FROM summary_recipients UNION ALL SELECT 'summary_deliveries', count(*) FROM summary_deliveries UNION ALL SELECT 'document_acceptances', count(*) FROM document_acceptances"
counts() {
    docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -At -F ' ' -v ON_ERROR_STOP=1 -c "$COUNTS" </dev/null
}
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT=/var/backups/witnyx/witnyx-$STAMP
mkdir -p /var/backups/witnyx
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
rsync -a "$OUT.dump" "$OUT.counts" "$DEST/db/"
rsync -a --ignore-existing "$(docker volume inspect -f '{{ .Mountpoint }}' "$ARTEFACTS_VOLUME")/sha256/" "$DEST/artefacts/sha256/"
find /var/backups/witnyx -name 'witnyx-*' -mtime +6 -delete
echo "backup: witnyx-$STAMP copied"
```

Run it once by hand. It ends with `backup: witnyx-<time> copied`. Then run it every night from cron, for example at 02:30, with `/etc/cron.d/witnyx-backup`. Cron reads the time in the server's own time zone, which is UTC on most cloud images (`timedatectl` shows it):

```text
30 2 * * * root /usr/local/sbin/witnyx-backup 2>&1 | logger -t witnyx-backup
```

If `DEST` is `user@host:path`, the copy goes over SSH, and the script must trust the right host. Before the first run, fetch the backup host's key, compare its fingerprint with the one your provider publishes, and only then keep it. Do not accept a key on first use without that check:

```bash
ssh-keyscan -t ed25519 backup.example.com > /tmp/backup-host.key
ssh-keygen -lf /tmp/backup-host.key
```

If the fingerprint matches, add the line to root's known hosts: `cat /tmp/backup-host.key >> /root/.ssh/known_hosts`. From then on, a changed key makes the copy fail instead of going on. To make that explicit, set `export RSYNC_RSH='ssh -o StrictHostKeyChecking=yes'` near the top of the script.

`journalctl -t witnyx-backup` shows its results. The server keeps its own dumps for a week. Never delete artefacts from the copy: the evidence names them.

**The restore drill.** Every three months, restore the newest backup into a throwaway Compose project, with throwaway volumes, compare the counts and check the evidence. Run it on another Linux machine with Docker, never on the live server: the TLS proxy's network has a fixed subnet, so a second project there cannot start `app`. Clone the repository on that machine and check out the server's tag, as in [Get the files](#get-the-files). Then, as root, in that folder, with `SRC` set to the folder of your backup copy on that machine:

```bash
bash -s <<'EOF'
set -euo pipefail
SRC=/mnt/backup/witnyx
docker volume create witnyx-drill-db-data
docker volume create witnyx-drill-artefacts
mkdir -p drill
(umask 077 && printf 'APP_VERSION=%s\nWITNYX_DB_VOLUME=witnyx-drill-db-data\nWITNYX_ARTEFACTS_VOLUME=witnyx-drill-artefacts\nDB_OWNER_PASSWORD=%s\nDB_APP_PASSWORD=%s\n' "$(sed -n 's/^APP_VERSION=//p' deploy/env.example)" "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > drill/drill.env)
DUMP=$(ls "$SRC/db/" | grep '^witnyx-.*\.dump$' | sort | tail -n 1)
rsync -a "$SRC/db/$DUMP" "$SRC/db/${DUMP%.dump}.counts" drill/
ARTEFACTS=$(docker volume inspect -f '{{ .Mountpoint }}' witnyx-drill-artefacts)
rsync -a "$SRC/artefacts/sha256/" "$ARTEFACTS/sha256/"
chown -R 10001:10001 "$ARTEFACTS"
DRILL="docker compose -p witnyx-drill --env-file drill/drill.env"
$DRILL up -d --wait db
$DRILL exec -T db pg_restore -U witnyx_owner -d witnyx --exit-on-error < "drill/$DUMP"
COUNTS="SELECT 'evidence_chains', count(*) FROM evidence_chains UNION ALL SELECT 'evidence_entries', count(*) FROM evidence_entries UNION ALL SELECT 'anchors', count(*) FROM anchors UNION ALL SELECT 'anchor_leaves', count(*) FROM anchor_leaves UNION ALL SELECT 'tenants', count(*) FROM tenants UNION ALL SELECT 'services', count(*) FROM services UNION ALL SELECT 'identities', count(*) FROM identities UNION ALL SELECT 'api_keys', count(*) FROM api_keys UNION ALL SELECT 'deploys', count(*) FROM deploys UNION ALL SELECT 'deploy_components', count(*) FROM deploy_components UNION ALL SELECT 'ledger_fetches', count(*) FROM ledger_fetches UNION ALL SELECT 'ledger_inputs', count(*) FROM ledger_inputs UNION ALL SELECT 'ledger_observations', count(*) FROM ledger_observations UNION ALL SELECT 'findings', count(*) FROM findings UNION ALL SELECT 'alert_recipients', count(*) FROM alert_recipients UNION ALL SELECT 'alert_deliveries', count(*) FROM alert_deliveries UNION ALL SELECT 'radar_progress', count(*) FROM radar_progress UNION ALL SELECT 'identity_logins', count(*) FROM identity_logins UNION ALL SELECT 'summary_recipients', count(*) FROM summary_recipients UNION ALL SELECT 'summary_deliveries', count(*) FROM summary_deliveries UNION ALL SELECT 'document_acceptances', count(*) FROM document_acceptances"
RESTORED=$($DRILL exec -T db psql -U witnyx_owner -d witnyx -At -F ' ' -v ON_ERROR_STOP=1 -c "$COUNTS" </dev/null)
[ "$RESTORED" = "$(cat "drill/${DUMP%.dump}.counts")" ] && echo "counts match" || { echo "FAILED: the counts differ"; exit 1; }
$DRILL run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false app evidence-check </dev/null
EOF
```

Expected: `counts match`, then one `chain <id> intact <n>` line per chain and `evidence ok: <n> chains, <n> anchors`. Then remove the drill, and only the drill:

```bash
docker compose -p witnyx-drill --env-file drill/drill.env down
docker volume rm witnyx-drill-db-data witnyx-drill-artefacts
rm -r drill
```

A restore brings back what the backup holds. A person erased with `identity-erase` after the backup comes back with their name and address: erase them again after a restore.

## Upgrades

1. Read the new release's notes, `docs/releases/<version>.md`, for what changed and anything to do. When they say to [derive the ledger again](#derive-the-ledger-again), upgrade with that section's steps instead of these.
2. Back up ([Backups](#backups-and-the-restore-drill)).
3. Get the new files, and set `APP_VERSION` in `deploy/.env` to the new version:

   ```bash
   git fetch --tags
   git checkout vX.Y.Z
   ```

   Compare `deploy/env.example` and `deploy/config/application.yml.example` with your own two files: a release may add a setting.
4. Pull the new image, and start it:

   ```bash
   docker compose --env-file deploy/.env pull
   docker compose --env-file deploy/.env up -d --wait
   docker compose --env-file deploy/.env ps -a
   ```

`migrate` applies the new release's migrations, from any earlier public release, before the new app starts. Expected: `migrate` has `Exited (0)`, and `app` is `(healthy)` with the new image. The restart signs everyone out of the web app.

There is no downgrade: migrations only go forward. To go back, restore the backup taken before the upgrade.

With a local build ([The demo](#the-demo-stays-on-your-machine)), build the new version's image instead of `pull`.

## Derive the ledger again

The ledger is derived from the documents the server stored, which stay archived and anchored. A release that reads more of them changes only what is derived from then on. Its notes then say to derive the rows stored before again: for example 0.2.0, which starts reading the CVEs that Debian, Ubuntu and Red Hat-family records name in `upstream`, and the distribution release each OSV entry is for, its `ecosystem`. Until then, rows stored before are read as before.

This clears what was derived, and the next build derives it all again from the first entry, in order, so each observation keeps its earliest date:
- **Cleared:** `ledger_inputs` and `ledger_observations`, nothing else.
- **Kept:** `ledger_fetches` (what was fetched, which the daily run uses to skip what it holds), and every stored document.
- **Never touched:** the evidence tables. Every entry stays as it is; the rebuild only reads them.

The rebuild runs in the first hourly build after the app starts, and can take hours. So start right after the daily run at 02:50 UTC has finished: the next daily run waits for a build for 30 minutes only, and a day it skips is not run later. The daily run has finished once the log has today's `ledger: the snapshot run added <m> observations`:

```bash
docker compose --env-file deploy/.env logs --since 12h app | grep "ledger: the snapshot run added"
```

1. Back up ([Backups](#backups-and-the-restore-drill)).
2. Stop the app, so that no build runs while the tables are cleared. It gets up to 90 seconds to finish a running job:

   ```bash
   docker compose --env-file deploy/.env stop app
   ```

3. Clear the derived tables, as the database's owner. The two tables refuse to be cleared through their triggers, so one transaction turns each trigger off, clears the tables and turns the triggers back on. If any statement fails, `psql` stops, and both the rows and the triggers stay as they were:

   ```bash
   docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -v ON_ERROR_STOP=1 <<'SQL'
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
4. Turn the radar off until the rebuild has ended. It runs every hour at :55, and against a ledger that is only partly derived again, it would record `fixed` for open findings that are not fixed. The evidence cannot be changed afterwards. Add this to `deploy/config/application.yml`; if the file already has a `witnyx:` line, put the `radar:` lines under it:

   ```yaml
   witnyx:
     radar:
       enabled: false
   ```

5. Start the app. For a new release, first set `APP_VERSION` and pull, as in [Upgrades](#upgrades):

   ```bash
   docker compose --env-file deploy/.env up -d --wait
   ```

6. Wait for the build. At the next twenty to the hour, it logs `ledger: built system entries 1 to <n>: <m> new observations`:

   ```bash
   docker compose --env-file deploy/.env logs --since 1h app | grep "ledger: built system entries"
   ```

7. Once that line is in the log, delete the `radar:` and `enabled: false` lines you added (do not write `enabled: true`: on is the default), and restart the app. The radar runs again from the next :55:

   ```bash
   docker compose --env-file deploy/.env restart app
   ```

The radar's next run matches every production deploy against the ledger derived again. When the rebuild reads more of what the sources said, expect alerts once. After reading `upstream`, for example, every open finding of a package affected by CVE-2023-4911 (glibc) or CVE-2021-4034 (polkit) is marked exploited, with an `exploited` alert for each.

When the rebuild reads fewer entries, such as only those for a package's own distribution release, a finding opened only from the others stays open until the service's next production deploy. If that deploy still runs the same version, it closes the finding as `not_applicable`: nothing was fixed, so it has no time to fix.

## Known limits in 0.2.0

- **No tenant deletion.** A tenant's data stays until the database is dropped. To take a person's data out, `identity-erase TENANT-ID user:<uuid>` removes their name and address; the evidence keeps only `user:<uuid>`. To stop a tenant's uploads, revoke its keys.
- **No per-address limits at the proxy.** If you expose the server, put your own limits in front ([Make it public](#make-it-public-tls)).
- **One app instance.** Sessions, limits and the jobs' locks live in the app's memory, so the server runs as exactly one app instance. A restart signs everyone out.
- **The parse queue is fair by arrival, not by tenant.** One tenant's uploads at the size limits can keep it busy, and other tenants' uploads then wait, and are tried again by the tool.
- **One workspace can slow work for the others.** The server shares its parse place, its source budgets and its radar between all workspaces, and on a server for one team that is all your own. Each of these is a known limit:
  - **Parse queue.** See above (the parse queue is fair by arrival, not by tenant).
  - **Slow uploads.** Two workspaces that send bodies very slowly can fill the four places that receive uploads. Other uploads are refused with `429` until a place is free, and the tool tries again.
  - **Vulnerability records.** OSV's daily budget of 20,000 records is spent in package order, so one workspace's packages that sort first can use it up before the others get a record that day.
  - **A failed batch.** A failed OSV batch is skipped whole, and five failures in a row stop the record fetching for that day. The next day tries again.
  - **Daily and hourly runs.** The radar's hourly run, the daily OSV run, the hourly alert plan and remediation each read one workspace's packages or findings at once. One workspace with very many of them makes a run slow, or fills the memory. Alerts are off unless you turn them on.
  - **Known-when dates.** The ledger is shared, so a "first observed" date can show that another workspace ran an affected package earlier.
- **Uploads can fill the disk; watch free space.** There is no limit on the bytes one workspace stores. Watch the free space with `docker system df -v` ([What you need](#what-you-need)), and revoke the keys of a workspace that sends too much.
- **Many addresses can keep others from signing in; put your own limits in front.** About 100 addresses can fill the 1,000 sign-ins that wait, and then every sign-in gets `503` until they end (3 minutes at most). Cross-site requests can also use up a shared address's limits. Twenty unknown keys from one address block that address's uploads for an hour. The proxy's own limits stay yours to set.
- **A very long history stops the web pages.** A workspace with more than 100,000 evidence entries (`witnyx.limits.max-history-entries`) cannot be shown in the web app or exported until a later version reads the history in parts. The monthly summary skips it. The evidence stays stored.
- **The history limit is per read, not for the whole memory.** The web app keeps at most 100,000 entries of finished reads in all, but reads that are still going are not counted. Several large workspaces read at once, or the kept histories plus the monthly summary plus an export, can still use up the memory, and an export holds the history and the whole chain, about twice what one read holds. Raise `witnyx.limits.max-history-entries` only with the memory, and run exports one at a time; `dossier-export` names the limit when it refuses.
- **Web exports stay off.** Use `dossier-export` from the command line ([Sign-in](#sign-in-and-the-web-app-optional)).
- **Self-service sign-up stays off.** This guide doesn't cover it: you invite each person.
- **The Kubernetes files are history.** `deploy/k8s/` and `docs/ops/` describe how the hosted service was planned to run. They are not supported for running your own server.

## The demo stays on your machine

```bash
docker compose -f compose.demo.yaml up
```

The demo runs the same image with recorded answers from the sources, a sample service and its own sign-in. It needs no settings. Open `http://127.0.0.1:8080`, and sign in with the code from the log line `demo: sign in with code <code>`.

Its three guards:
- its port listens on `127.0.0.1` only;
- a new sign-in code at each start, printed only in the log;
- its data lives in memory (tmpfs), so `docker compose -f compose.demo.yaml down`, or a restart of the database's container, drops it.

On any other address the code is the only guard, and the demo's database passwords and client secret are fixed, public values. Never publish its port, and never put a proxy in front of it. Any web page you visit while it runs can fill its sign-in queue with requests to `127.0.0.1` and hold the sign-in at `503` for 3 minutes; that opens nothing without the code.

- If port 8080 is taken: `WITNYX_DEMO_PORT=8081 docker compose -f compose.demo.yaml up`, and open that port.
- Browsers: use Firefox, Chrome or another Chromium browser. The sign-in worked in Firefox 160 and Chromium 141. It fails in Safari 27, which keeps none of the demo's `Secure` cookies over plain `http://127.0.0.1`.
- Uploads to the demo are matched only against the recording, so a component the recording doesn't cover shows no findings there.
- To try `witnyx upload` against it, make a key on the web app's Keys page: the demo revokes its own key once it has seeded its data. Then `witnyx upload --api-url http://127.0.0.1:8080 …`.
- The recording's sources and their terms are in `src/main/resources/demo/SOURCES.md`.

To run the demo, or the server, from an image you build yourself, build it with `deploy/build-image.sh` from a committed checkout, such as a fresh clone. It needs Java 25, Maven 3.10 and a running Docker (the README's [Build and test](../README.md#build-and-test)), and Node 24.15 or later with pnpm 12.21.0 ([The web app](../README.md#the-web-app)).

The script installs and builds offline, so run these two once, online, first. The first fills pnpm's store with the web app's packages; the second fetches Maven's plugins and the core library, `com.witnyx:witnyx-core`, and runs the tests:

```bash
pnpm --dir web install --frozen-lockfile
mvn -q verify
```

The script then runs the tests again, from a clean `target/`, so the first build runs them twice. On an arm64 machine, such as a Mac with Apple silicon:

```bash
IMAGE_TAG=witnyx-server:local IMAGE_PLATFORM=linux/arm64 deploy/build-image.sh
```

On Intel or AMD machines:

```bash
IMAGE_TAG=witnyx-server:local IMAGE_PLATFORM=linux/amd64 deploy/build-image.sh
```

Then run the demo with that image:

```bash
WITNYX_IMAGE=witnyx-server APP_VERSION=local docker compose -f compose.demo.yaml up
```

For the server, set `APP_VERSION=local` in `deploy/.env` and uncomment `WITNYX_IMAGE=witnyx-server`.
