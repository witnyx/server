# Runbook: put sign-in and the web app into service (plan C5A)

> History: this runbook is how the hosted service at witnyx.dev was planned to run (plan C5A). It is not the guide for your own server: see [docs/self-host.md](../self-host.md). Its commands, names and counts are as of that plan; the code and its tests are the reference.

The owner does these steps; an agent may prepare commands but never creates accounts, registers clients, pays, or enters credentials. They follow `c4-runbook.md` on the same server, with the same paths and names: one VM, exactly one application instance (C1 ruling 13).

`CLOUD-CHECKOUT` stands for your checkout of this repository on your Mac, and `WITNYX-CHECKOUT` for your checkout of `witnyx/witnyx`, from which the image build takes the core library (C2 step 3).

## 0. Decisions needed first

| Decision | Reference | Default if undecided |
|---|---|---|
| The identity provider: any standard OpenID Connect provider, chosen now. EU-hosted is preferred. It is a sub-processor: it learns each person's email address and when they sign in (spec section 8). You create the account and pay | owner decision of 2026-11-18; spec section 15, question 3 | None: the web app stays off (`witnyx.web.enabled: false`) and everything else works as before |
| Who may sign in: which people of each tenant, by email address | ruling 9 | Nobody: sign-in is by invitation only during the beta |
| How a dossier is bound to its origin (C4 runbook step 0) | amendment A17 | Web exports stay off: the export form says exports are not available yet. `dossier-export` works as before |
| The public address of the web app, behind a TLS proxy | plan C5B | None in C5A: the app listens on loopback only, and you sign in over an SSH tunnel (step 9) |

## 1. What C5A adds

- **Database.** Migration V9 adds the table `identity_logins`, under row-level security: one row per person who has signed in, linking them to their account at the provider (the provider's issuer and the account's subject, and when). It adds a fourth `SECURITY DEFINER` function, `witnyx_login`, which finds the person of a sign-in before any tenant is known. The one-shot `migrate` service applies it at the upgrade (step 3).
- **The web app.** A React app that the same application serves, on the same loopback-only port 8080 as health, uploads and the acknowledge page. A signed-in person sees their tenant's services, each service's deploys and upload gaps, the findings with their timelines and when each vulnerability was known, a service's upload keys, their own alert switch for a service, and dossier exports (off, step 10). It calls only `/api/v1` on its own origin, and loads nothing from anywhere else.
- **Sign-in, by invitation only.** A person you created with `identity-create` signs in through your provider with an account whose verified email address is the one you gave. Their first sign-in links that account to them; later sign-ins find the link. The browser holds two cookies and never a token. The application keeps nothing from the provider: no token, no claim, no profile.
- **Every person may do everything** the web app offers for their own tenant: add services, create and revoke upload keys, turn their own alert emails on or off, and export once exports are on. There are no roles in C5A.
- **Off by default.** `witnyx.web.enabled` is `false` until step 6. While it is off, every web address answers `404` and no sign-in address exists. Uploads (`POST /api/v1/deploys`), the acknowledge page and health answer exactly as before.
- **A new secret.** `deploy/.env` gains `WITNYX_OIDC_CLIENT_SECRET`. `compose.yaml` passes it to `app` only, and every administration line in these runbooks blanks it.
- **Two new administration commands.** `identity-list` and `identity-unlink` (step 7).
- **Building.** The image now holds the web app. `deploy/build-image.sh` builds it first, so your Mac needs Node and pnpm (step 2).
- **Backups.** The counts file has 18 lines, the last being `identity_logins <n>` (step 11).

## 2. Prepare your Mac (once)

The web app is built with Node and pnpm, outside Maven. Install Node 24.15 or later and pnpm 12.21.0, then check:

```bash
node --version
pnpm --version
```

Expected: `v24.15.0` or later, and `12.21.0`.

Fill pnpm's store once, online, from the committed lockfile. It downloads the web app's packages at the versions the lockfile pins, and runs no package's install script:

```bash
cd CLOUD-CHECKOUT
pnpm --dir web install --frozen-lockfile
```

After that, `deploy/build-image.sh` installs offline (`--offline`) and needs no network for the web app. Do this again only when `web/pnpm-lock.yaml` changes.

## 3. Upgrade to C5A (the web app stays off)

If `backup.sh` was installed from the C2 runbook's step 9 before plan C5A, install the current script from that step again (put your `DEST` lines back) and run it once. The old script writes 17 counts and the restore drill now compares 18, so the drill would fail with "counts differ".

Take a backup first:

```bash
ssh root@SERVER /opt/witnyx/backup.sh
```

Build the image with the script, as in C2 step 3, and tag it `c5a`. It installs, checks, tests and builds the web app, runs every Maven test from a clean `target/`, and refuses a jar without the web app:

```bash
cd CLOUD-CHECKOUT
IMAGE_TAG=witnyx-cloud:c5a WITNYX_CORE_REPO=WITNYX-CHECKOUT deploy/build-image.sh
docker image inspect --format '{{ index .Config.Labels "com.witnyx.core-commit" }}' witnyx-cloud:c5a
docker save witnyx-cloud:c5a | gzip | ssh root@SERVER 'gunzip | docker load'
```

Expected: `build-image: built witnyx-cloud:c5a with the core at <commit>`, and the `inspect` line prints the same commit as `cat .github/core-ref`. If the script stops with `build-image: FAILED: the jar holds no BOOT-INF/classes/static/index.html (no web app)`, the web build did not reach the jar: do not copy the image.

Copy the three changed deployment files, set the version and add the new key, empty. The configuration example gains a commented `web` block (step 5.3):

```bash
scp compose.yaml root@SERVER:/opt/witnyx/
scp deploy/env.example root@SERVER:/opt/witnyx/deploy/
scp deploy/config/application.yml.example root@SERVER:/opt/witnyx/deploy/config/
ssh root@SERVER 'cd /opt/witnyx && sed -i "s/^APP_VERSION=.*/APP_VERSION=c5a/" deploy/.env && (grep -q "^WITNYX_OIDC_CLIENT_SECRET=" deploy/.env || printf "WITNYX_OIDC_CLIENT_SECRET=\n" >> deploy/.env)'
```

Start the new build:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env up -d app && docker compose --env-file deploy/.env ps -a'
```

Expected: `migrate` exited with code 0, and `app` is `running` with image `witnyx-cloud:c5a`. Check the migration:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs migrate | grep -E "Migrating|Successfully applied|migrate:"'
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx -At' <<'SQL'
SELECT string_agg(version, ',' ORDER BY installed_rank) FROM flyway_schema_history WHERE success;
SQL
```

Expected: the log shows `Migrating schema "public" to version "9 - web sign in"`, `Successfully applied 1 migration to schema "public", now at version v9` and `migrate: database migrations applied; exiting`. The query prints `1,2,3,4,5,6,7,8,9`. Health is `UP` (C1 step 7).

Check that the web app is off:

```bash
ssh root@SERVER 'curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080/ && curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080/api/v1/me'
```

Expected: `404` twice.

## 4. Choose the provider and register the client (owner)

An agent never does any of this.

1. Choose a provider that implements OpenID Connect's authorization code flow and publishes a discovery document (`<issuer>/.well-known/openid-configuration`). EU-hosted is preferred. It is a sub-processor of personal data (email addresses, account subjects, sign-in times): read its terms and its data processing terms, and add it to the list of sub-processors that the processing agreement names (spec section 8; the privacy pages come with plan C5B).
2. Create the account, pay, and register one client for Witnyx, with the provider's own steps. Providers call it an "application", a "web application" or a "confidential client". Set:
   - **Client type:** a web application with a client secret (confidential).
   - **Redirect address:** exactly `<base-url>/login/oauth2/code/oidc`, one address, no wildcard. For the tunnel of step 9 that is `http://localhost:8080/login/oauth2/code/oidc`. When plan C5B gives the app its public host, add `https://<host>/login/oauth2/code/oidc` then.
   - **Grant:** authorization code only. No implicit or hybrid flow, no device flow. The app never asks for a refresh token and never calls the provider again after the sign-in.
   - **Response mode:** `query`, the default of the code flow. Not `form_post`: that sends the browser back with a cross-site POST, which leaves the `SameSite=Lax` session cookie behind, so every sign-in would fail.
   - **Scopes:** `openid email`. The name the web app shows comes from `identity-create`, not from the provider.
   - **PKCE:** allowed or required, with `S256`. The app always sends it.
   - **Client authentication at the token endpoint:** `client_secret_basic` (HTTP Basic with the client id and the secret).
   - **ID token signature:** `RS256`, which nearly every provider uses by default. The app checks RS256 only.
   - Nothing else: no logout address, no CORS origins, no "allowed web origins". The browser never talks to the provider except through redirects.
3. If the provider refuses an `http://localhost` redirect address, the web app has to wait for plan C5B's public host. Do not work around it.
4. Note the client id. The client secret is a secret: it goes into `deploy/.env` (step 5.4) and your password manager, nowhere else.
5. Check that the provider marks email addresses as verified (`email_verified`), for example by sending a confirmation email to new accounts. The app links an account only when the provider says its address is verified.

## 5. The settings

### 5.1 Copy the endpoints from the discovery document

The app never asks the provider anything at start: it must start, and keep archiving and anchoring, while the provider is down. So you copy the endpoints once, by hand. Replace `ISSUER` with the provider's issuer address, as its documentation gives it:

```bash
curl -sS https://ISSUER/.well-known/openid-configuration | python3 -c 'import json,sys; d=json.load(sys.stdin); [print(k, d.get(k)) for k in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint", "response_modes_supported", "code_challenge_methods_supported", "token_endpoint_auth_methods_supported", "id_token_signing_alg_values_supported", "claims_supported")]'
```

Take:
- `issuer` into `issuer`, character for character (with or without a final `/`, exactly as printed). The app compares every ID token's `iss` with it;
- `authorization_endpoint` into `authorization-uri`, `token_endpoint` into `token-uri`, and `jwks_uri` into `jwk-set-uri`;
- `userinfo_endpoint` into `user-info-uri`, only for set-up (b) of step 5.2.

Check the rest: `code_challenge_methods_supported` holds `S256`; `id_token_signing_alg_values_supported` holds `RS256`; `response_modes_supported` holds `query`, or is `None` (the code flow's default is query); `token_endpoint_auth_methods_supported` holds `client_secret_basic`, or is `None` (then that is the default). If one of them does not, choose another provider.

Every address must be `https`. (Plain `http` is allowed only for a loopback host, which a real provider never is.) If the provider ever changes an endpoint, copy it again and restart the app.

### 5.2 Where the email address comes from: two set-ups

- **(a) In the ID token.** Most providers put `email` and `email_verified` into the ID token when the client asks for the `email` scope. Leave `user-info-uri` out. This is the set-up to try first.
- **(b) Only from UserInfo.** Some providers put the email address only into their UserInfo answer. Set `user-info-uri` to the `userinfo_endpoint`. The app then asks UserInfo once during each sign-in, checks that its `sub` is the ID token's, and reads `email` and `email_verified` from it.

How to tell: with (a), your own first sign-in (step 9) says "This account is not invited" although you invited your address, and the log says `web sign-in refused: not invited`. Then the ID token carried no email address: switch to (b) and restart the app.

### 5.3 Put the settings into `deploy/config/application.yml`

The settings are the commented `web` block of `deploy/config/application.yml.example`, which explains each one; the lines below are the same block with one of its comments. The file holds no secret. If it does not exist yet, create it with only the lines below; copying the whole example would configure its placeholder timestamp provider. If it exists and has a `witnyx:` block, put the `web:` lines into that block. Replace every placeholder; the `.invalid` names are not real:

```yaml
witnyx:
  web:
    enabled: true
    base-url: http://localhost:8080
    oidc:
      issuer: https://login.example.invalid
      authorization-uri: https://login.example.invalid/oauth2/authorize
      token-uri: https://login.example.invalid/oauth2/token
      jwk-set-uri: https://login.example.invalid/oauth2/jwks
      client-id: witnyx-web
    # Leave this line out until the website with the legal pages is published (the C5B2 runbook): without it the
    # footer's links answer 404. www.example.invalid is a placeholder.
    website-url: https://www.example.invalid
```

- `base-url` is the address your browser shows for the web app: scheme, host and port, no path. The redirect address the app sends to the provider is built from it, never from the request, so it must match what you registered in step 4. Until plan C5B it is `http://localhost:8080`, the tunnel's address (step 9).
- For set-up (b), add `user-info-uri:` under `oidc:`, with the `userinfo_endpoint`.
- `website-url` is the website that holds the service's legal pages (plan C5B2): scheme and host, no path. The web app's footer links to `/legal/privacy`, `/legal/processing-agreement` and `/legal/sub-processors`, which redirect to the website's `service-privacy.html`, `processing-agreement.html` and `sub-processors.html`. Leave it out until the website with the legal pages is published, as the C5B2 runbook says; without it those links answer `404`. `www.example.invalid` is a placeholder, not a real website.
- Never add `client-secret` here: it comes from `WITNYX_OIDC_CLIENT_SECRET` only.
- The one-shot `admin` and `migrate` containers read this file too, but they run no web server, so these lines change nothing there; the administration lines need no new option.

### 5.4 Put the secret into `deploy/.env`

On the server, with an editor (the file has mode 600), set `WITNYX_OIDC_CLIENT_SECRET=` to the client secret of step 4:

```bash
ssh root@SERVER
nano /opt/witnyx/deploy/.env
```

## 6. Turn the web app on

Recreate the app, which reads `deploy/.env` again (`docker compose restart` would keep the old values):

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env up -d app'
```

Check that the app has the secret, without printing it:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T app sh -s' <<'EOF'
echo "client secret: ${#WITNYX_OIDC_CLIENT_SECRET} characters"
EOF
```

Expected: a length above 0.

Check that the web app came on. Since plan C5B1, a web setting that is missing or fails its check no longer stops the app (C5B1 ruling 12): the app starts, uploads, acknowledgements, health and the jobs keep working, and health stays `UP`, but the web stays off and answers `404` to every web address, as if `enabled` were `false`. The start-up log then has one ERROR line, `web: <reason>; the web stays off until the setting is corrected and the service restarted`. So read the start-up log after every change to a web setting: `ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs --tail 30 app'`. The reasons are fixed sentences that name the setting, never its value:
- `witnyx.web.base-url must be an https URL (or http to a loopback host) with no path, user info, query or fragment when witnyx.web.enabled is true`;
- `witnyx.web.oidc.issuer must be an https URL (or http to a loopback host) with no user info, query or fragment when witnyx.web.enabled is true`;
- `witnyx.web.oidc.token-uri must be an https URL (or http to a loopback host) with no user info or fragment when witnyx.web.enabled is true`, and the same for `authorization-uri` and `jwk-set-uri`;
- `witnyx.web.oidc.user-info-uri, when set, must be an https URL (or http to a loopback host) with no user info or fragment`;
- `witnyx.web.oidc.client-id must be set when witnyx.web.enabled is true`;
- `witnyx.web.oidc.client-secret must be set, from WITNYX_OIDC_CLIENT_SECRET, when witnyx.web.enabled is true`;
- `witnyx.web.oidc.connect-timeout must be from 1 second to 2 minutes when witnyx.web.enabled is true`, and the same for `read-timeout` (since plan C5B1; both are optional, with defaults of `5s` and `10s`).

A value that cannot be read at all, such as a malformed address or `enabled: ture`, still stops the app, and compose then restarts it in a loop, so uploads fail meanwhile; the log's `APPLICATION FAILED TO START` report names the setting.

Correct the setting, then make the app read it again, wait until it is healthy, and only then read the start-up log again:
- a setting in `deploy/config/application.yml`: `ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env restart app && docker compose --env-file deploy/.env up -d --wait app && docker compose --env-file deploy/.env logs --tail 30 app'`. Compose only mounts that file, so it sees no change there, and the `up -d app` command alone would leave the app running as it is. `restart` returns before the application has started; `up -d --wait app` waits until it is healthy, so the log read after it holds the new start;
- the client secret in `deploy/.env`: the `up -d app` command above, which recreates the app with the new value (`restart` would keep the old one), then `ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env up -d --wait app && docker compose --env-file deploy/.env logs --tail 30 app'`.

Health must be `UP`, and the log must have no `web: ... the web stays off` line. A restart signs everyone out. The app checks only the form of the settings: a wrong endpoint or secret shows at the first sign-in (step 8).

On the server, the web app now answers:

```bash
ssh root@SERVER 'curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080/ && curl -s http://127.0.0.1:8080/api/v1/me'
```

Expected: `200`, then `{"error":{"code":"unauthenticated","message":"sign in first: this address needs a signed-in session"}}`.

To turn the web app off again, set `enabled: false` in that block (or remove the block) and restart the app (`docker compose --env-file deploy/.env restart app`, then `up -d --wait app`). Sessions live in the app's memory, so every restart, upgrade or switch signs everyone out.

## 7. Invite, list, unlink and erase people

The commands run in a one-shot container of `app`, as in C2 step 4: exit 0 done, 1 refused or not found (a fixed reason on standard error), 2 a usage error. Every line blanks the five secrets and sets `-e WITNYX_ALERTS_ENABLED=false`. The same advice on shell history as in C2 step 4 applies to the name and the address.

**Invite a person.** Create them in their tenant with the email address of their account at the provider. That address is the invitation: whoever controls a provider account with that address, verified, signs in as this person. Confirm the address with the tenant's contact first.

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app identity-create TENANT-ID "Dana Example" dana@example.com'
```

Expected: `identity user:<uuid>`. Tell the person to open the web app and press "Sign in".
- Until plan C5B makes the host public, the web app is reachable only over the SSH tunnel, so only the owner signs in. Nobody else gets SSH or tunnel access for the web app. Invite other people only as the C5B2 runbook says (`c5b2-runbook.md`, step 5): once the host is public and every condition of the beta holds, with the privacy notice's link in your invitation.
- Addresses are compared without regard to the case of ASCII letters. An address with any other character (outside printable ASCII) never links: invite such a person under the plain ASCII address their provider account has.
- One person belongs to one tenant. An address invited in two tenants, or twice in one, links nobody: the sign-in is refused and the log says `web sign-in refused: invited more than once`. Erase the extra identity.
- An account already linked keeps its person, whatever its address becomes later.

**See who has signed in.** One line per person of the tenant, oldest first, with no names and no addresses:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app identity-list TENANT-ID'
```

Expected: lines `identity user:<uuid> invited <created>` (has not signed in yet) or `identity user:<uuid> linked <created>` (has signed in at least once). An unknown tenant gets `unknown tenant` and exit code 1. You know who each `user:<uuid>` is from what `identity-create` printed.

**Unlink a person** when they change their account at the provider (a new account, or a new provider). It deletes their link; since plan C5B1 their open sessions then end at their next request to the API (`web session ended identity=<uuid>: the person no longer exists or has no sign-in link`). Their next sign-in links the account whose verified address is the one they were invited with:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app identity-unlink TENANT-ID user:PERSON-UUID'
```

Expected: `unlinked user:<uuid>`. A person with no link gets `no sign-in link for that actor` and exit code 1. Unlinking does not take anyone's access away: the person signs in again.

**Take a person's access away, or erase them on request.** `identity-erase` deletes their name, their address, their alert recipient rows and their link; the evidence keeps only `user:<uuid>`. Their open session, if any, ends at its next request to the API (`web session ended identity=<uuid>: the person no longer exists or has no sign-in link`):

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app identity-erase TENANT-ID user:PERSON-UUID'
```

Expected: `erased user:<uuid>`.

## 8. What the log says about sign-ins

`ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs --since 24h app | grep -E "web (sign-in|session|export)"'`. No line names a person, an address, an account's subject or a token: a person appears only as their identity id.

- `web sign-in identity=<uuid>`: a person signed in.
- `web sign-in refused: not invited`: no person of any tenant has that verified address (or, in set-up (a), the ID token had no address: step 5.2). The browser shows "This account is not invited".
- `web sign-in refused: invited more than once`: step 7.
- `web sign-in refused: email not verified`: the provider says the account's address is not verified. The person confirms it at the provider and tries again.
- `web sign-in failed: <exception class> (<code>)`: the sign-in did not complete, and the browser shows "The sign-in did not complete. Please try again." The code says why:
  - `invalid_id_token`: the ID token did not pass the checks. Its issuer is not exactly the `issuer` setting, it is for another client id, it has expired (check the server's clock with `timedatectl`, C1 step 7), or its signature does not verify against `jwk-set-uri` (a wrong address, or a provider that does not sign with RS256);
  - `invalid_client`, `invalid_grant` or `invalid_token_response`: the token endpoint refused the code. Check the client id, the secret (step 6), the client authentication method (`client_secret_basic`), and that the registered redirect address is exactly the one of step 4;
  - `authorization_request_not_found`: the browser came back without the cookie that held the sign-in's state. It was Safari, the address in the browser was not `base-url` (`127.0.0.1` instead of `localhost`, or another port), cookies are blocked, or the person spent more than 3 minutes at the provider (10 before plan C5B1);
  - `access_denied`: the person cancelled at the provider;
  - `invalid_user_info_response`: set-up (b), and UserInfo answered for another account, or `user-info-uri` is wrong;
  - `server_error` (since plan C5B1): the database failed while the sign-in looked the person up; the line before it is `web sign-in: the link lookup failed with <class>`.
  A code from outside the known list is not logged; the line then names only the class. Since plan C5B1, every call to the provider also has a timeout, and follows no redirect: `invalid_token_response`, `invalid_id_token` and `invalid_user_info_response` can also mean that the token endpoint, the keys or UserInfo did not answer in time (C5B1 runbook, step 8.1).
- `web session ended identity=<uuid>: signed in 7 days ago or more`, `: the person no longer exists or has no sign-in link` (erased or unlinked), or `: the person's sign-in link was made again` (since plan C5B1): the session ended and the person signs in again. A session also ends after 8 hours without a request, and at every restart, without a log line.

## 9. Sign in over the SSH tunnel

Until plan C5B, the web app is reached only through a tunnel. The browser must show exactly the address of `base-url`, `http://localhost:8080`: the session cookie, the sign-in's state and the redirect address are all bound to it.

1. Invite yourself in a tenant of your own (step 7), with your own provider account's address.
2. In a second terminal on your Mac, open the tunnel and leave it open while you use the web app:

   ```bash
   ssh -N -L 8080:127.0.0.1:8080 root@SERVER
   ```

   If port 8080 on your Mac is taken, choose another local port `P` for all three: the tunnel (`-L P:127.0.0.1:8080`), `base-url` (`http://localhost:P`) and the registered redirect address (`http://localhost:P/login/oauth2/code/oidc`).
3. Open `http://localhost:8080` in Chrome or Firefox (a current version), not Safari: Safari refuses `Secure` cookies on `http://localhost`, so its sign-in never completes. Use `localhost`, not `127.0.0.1`.
4. Press "Sign in". The provider asks you to sign in and may ask you to allow Witnyx to see your email address, then sends you back to the services page, with your tenant's name and your name at the top. `identity-list` now shows you as `linked`, and the log has `web sign-in identity=<uuid>`.
5. Press "Sign out" when you are done. It ends the session here only: no sign-out is sent to the provider, so your provider session stays and a later sign-in may not ask for your password. On a shared computer, sign out at the provider too. Then close the tunnel with Ctrl-C.

### 9.1 Check the cookies by hand (once, and after any change to the sign-in)

The end-to-end tests run their provider on another port of `localhost`, which browsers count as the same site, so a change of the cookies' `SameSite` would not fail them. Check once with your real provider, which is another site. After signing in, in Chrome's developer tools (Application, Storage, Cookies, `http://localhost:8080`):
- `__Host-witnyx`: `HttpOnly` and `Secure` ticked, `SameSite` `Lax`, path `/`, no domain;
- `__Host-XSRF-TOKEN`: `HttpOnly` not ticked, `Secure` ticked, `SameSite` `Lax`, path `/`;
- no other cookie; and Local storage, Session storage and IndexedDB for `http://localhost:8080` are empty.

If the sign-in works and these hold, the cookies are right. `Strict` would have failed the sign-in (the provider's redirect back is a cross-site navigation); `None` would send the session cookie with requests from other sites.

## 10. Web exports: off until the origin-binding decision

While `witnyx.web.exports-enabled` is `false` (the default), the service page and the finding page say "Exports are not available yet", and `POST /api/v1/exports` answers `404`; since plan C5B1 a form posted there gets `415` from the body gate first. `dossier-export` (C4 runbook step 4) works as before.

**The condition for switching them on** is the owner's decision on origin binding (C4 runbook step 0, and "Binding on later work" in `docs/plans/c4-followups.md`): how a reader can tell that a dossier was made by the service. Until then, every handover goes with the owner's confirmation of the zip's SHA-256 and its `export` entry, and a web export reaches the person without the owner seeing it. Write the decision and its date into the C4 runbook's table first.

**First, a follow-up of plan C5B1** (`docs/plans/c5b1-followups.md`, binding on this step): while exports are on, a signed-in person's export form is read before the export's own checks, up to 4 KiB each, so the forms read at once need a bound. Do not switch exports on before it is built.

**What switching them on means.** Add `exports-enabled: true` under `web:` in `deploy/config/application.yml` (the example's block shows the line, set to `false`), and restart the app (`docker compose --env-file deploy/.env restart app`, then `up -d --wait app`; the `up -d app` command alone would not read the file again). From then on, every signed-in person of a tenant may export that tenant's dossiers, for a service and a period or for a vulnerability. Each export:
- checks the tenant's chain first. A broken chain refuses the export (`503`) and logs `web export: tenant <id>: refused, its chain <chain> is broken at seq <seq>: <problem>`: stop, run `evidence-check` and follow its failure steps (C4 runbook step 3);
- appends the `export` entry, with the person (`user:<uuid>`) as its actor;
- streams the zip to the person's browser, which saves it as it arrives, in a new tab. The file is named after the dossier's folder: for a period, the days from the first day to the day after the last day (C4's rule), or to today when the period ends today;
- logs one line: `dossier export: tenant <id>: export entry <seq>, <n> files, <n> bytes, zip sha256 <hex>`.

That last line is how you confirm a handover you did not make: when someone shows you a dossier and asks whether the service made it, compare `sha256sum` of their file with the logged SHA-256, and the seq with the `export` entry. Docker keeps only the last 50 MB of the app's log, so copy these lines into each tenant's record regularly, for example weekly with `evidence-check`:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env logs --no-log-prefix app | grep "dossier export: tenant "'
```

- One export runs per tenant at a time, and two in all; another gets `503` ("busy") at once.
- An export that fails after the zip began logs `web export: tenant <id>: failed after the answer began, with <class>; the connection is ended` (the class of its cause may follow `<class>`, in parentheses). The browser marks the download as failed, and the `export` entry stays in the chain, as with a failed `dossier-export`. A new export adds a second entry, which is true. Run `evidence-check` before the next one.
- The weekly `evidence-check` stays: the export checks the tenant's chain, not the anchors or the artefacts.

## 11. Backups

The nightly `pg_dump` already holds `identity_logins`, and nothing new is stored in the artefacts. The counts file beside the dump has 18 lines, the last being `identity_logins <n>`:

```bash
ssh root@SERVER 'cat "$(ls -t /var/backups/witnyx/*.counts | head -n 1)"'
```

17 lines means the old `backup.sh` is still installed: install the current one (step 3) and run it once. The restore drill compares all eighteen counts and checks that row-level security is on for eleven tenant tables (C2 step 9.1).

After a restore:
- Sessions are in memory, never in the backup: everyone signs in again.
- A link made after the backup is gone: that person links again at their next sign-in, by their verified address. A link deleted after the backup (`identity-unlink`, `identity-erase`) is back: run the command again.

## 12. One instance

Sessions, the cache of each tenant's history and the export limits live in the app's memory, like the radar's lock. Run exactly one `app` container (C1 ruling 13, C3 ruling 16). A second instance would not know the first one's sessions, and the export limits would not hold across the two.

## Never

- Never turn on Tomcat's access log, and never let a proxy log the query of `/login/oauth2/code/` requests or the path of `/ack/` requests: they hold authorization codes and acknowledge tokens.
- Never log, paste or show the client secret anywhere but `deploy/.env`, the provider's own page and your password manager. Never put it into `deploy/config/application.yml`, a ticket, a chat, a commit or a command line, and never paste the output of `docker compose config`: it shows every secret in `deploy/.env`.
- Never switch on web exports before the owner's origin-binding decision (step 10).
- Never register a redirect address other than `<base-url>/login/oauth2/code/oidc`, never a wildcard, and never turn on `form_post`, the implicit flow or the hybrid flow for the client.
- Never invite an address you have not confirmed with the tenant: the address is the invitation (step 7).
- Never change `identity_logins` by hand: use `identity-unlink` or `identity-erase`.
- Never give the app a public port before plan C5B's TLS proxy, and never run more than one `app` container.
- Never add the npm package `cn` back to the web app. Its components use `web/src/lib/utils.ts`; a later `shadcn add` writes an import of `cn`, which must be changed to `@/lib/utils` (see `AGENTS.md`).
- Never describe what the web app shows as more than what the service received, observed and recorded, and when (spec section 4).
- Everything under "Never" in `c1-runbook.md`, `c2-runbook.md`, `c3-runbook.md` and `c4-runbook.md` still holds.
