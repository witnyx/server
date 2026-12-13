# Witnyx server

## What it does

The Witnyx server keeps a record of what you deployed and what was known about it. Your CI sends each deploy's SBOM with `witnyx upload`. The server adds it to an append-only, hash-chained record, with what the public sources (OSV, the NVD, ENISA's EUVD, and CISA's and ENISA's lists of exploited vulnerabilities) said about its components, and when. Every hour it timestamps the record with an RFC 3161 service of your choice. It emails alerts about new findings, and exports a dossier of a service's record. It is open source under Apache-2.0, and you run it yourself: nothing goes to Witnyx.

## Try it

A demo of the Witnyx server: sample data and a recording of the sources, on your own machine, with Docker. Its memory limits allow 3 GB; it uses about 0.6 GB at its peak. The demo itself makes no request off your machine; Docker fetches the server's and PostgreSQL's images on the first start.

```bash
git clone https://github.com/witnyx/server
cd server
docker compose -f compose.demo.yaml up
```

Open `http://127.0.0.1:8080` and sign in with the code from the log line `demo: sign in with code <code>`.

- Each start has a new code and new data. Stopping the demo deletes the data.
- It listens on `127.0.0.1` only. Do not publish it anywhere else: the code is then its only guard.
- If port 8080 is taken, start it with `WITNYX_DEMO_PORT=8081 docker compose -f compose.demo.yaml up`, and open that port.
- Browsers: use Firefox, Chrome or another Chromium browser. The sign-in worked in Firefox 160 and Chromium 141. It fails in Safari 27, which keeps none of the demo's `Secure` cookies over plain `http://127.0.0.1`.
- The vulnerability data is a recording made on 2026-12-05 of OSV, the NVD and CISA's list of known exploited vulnerabilities, not live data. `src/main/resources/demo/SOURCES.md` names its sources and terms.
- To run the demo from an image you build yourself, see the guide's [demo section](docs/self-host.md#the-demo-stays-on-your-machine).

## Run it

To run the server for your own deploys, follow the self-host guide, [docs/self-host.md](docs/self-host.md): the settings, the first workspace and upload key, TLS, timestamps, backups and upgrades.

## Build and test

Needs Java 25, Maven 3.10 and a running Docker (the tests start PostgreSQL 18 with Testcontainers).

```bash
mvn -q verify
```

The first run fetches the core library `com.witnyx:witnyx-core`; after that, `-o` works. Every release of the core is on the Witnyx Maven repository, `https://maven.witnyx.dev`, and Maven Central gets only `x.y.0` releases. The pom asks Central first, then the Witnyx repository, which holds only `com.witnyx`.

To check the core online (the server uses 0.6.1):

```bash
curl -fsS https://maven.witnyx.dev/com/witnyx/witnyx-core/maven-metadata.xml | grep -o '<release>[^<]*'
```

It prints the newest release, `<release>0.6.1` or a later one. The local jar must be the released one: its SHA-1 equals the one the repository publishes, and it verifies with the Witnyx release key, `C0B2C589CE7A32BABE881CF19A1C37F0AF9464A4` (`Witnyx releases <hello@witnyx.dev>`):

```bash
shasum -a 1 ~/.m2/repository/com/witnyx/witnyx-core/0.6.1/witnyx-core-0.6.1.jar
curl -fsS https://maven.witnyx.dev/com/witnyx/witnyx-core/0.6.1/witnyx-core-0.6.1.jar.sha1
curl -fsSLO https://maven.witnyx.dev/com/witnyx/witnyx-core/0.6.1/witnyx-core-0.6.1.jar.asc
gpg --keyserver keyserver.ubuntu.com --recv-keys C0B2C589CE7A32BABE881CF19A1C37F0AF9464A4
gpg --verify witnyx-core-0.6.1.jar.asc ~/.m2/repository/com/witnyx/witnyx-core/0.6.1/witnyx-core-0.6.1.jar
```

## The web app

The web app (plan C5A) is a React and TypeScript app in `web/`, built with pnpm, outside Maven. It needs Node 24.15 or later and pnpm 12.21.0. From the repository root:

```bash
pnpm --dir web install --frozen-lockfile            # online, once, to fill pnpm's store
pnpm --dir web install --frozen-lockfile --offline  # from then on
pnpm --dir web run check                            # the types, and the generated files up to date
pnpm --dir web test
pnpm --dir web run build                            # writes web/dist
```

Maven copies `web/dist` into the jar's `static/` when it exists, so `mvn -q verify` works without Node, but a jar built without `web/dist` has no web app. `deploy/build-image.sh` installs, checks, tests and builds the web app first, then runs Maven from a clean `target/`, and refuses a jar without the web app: it is the only supported way to build an image (`docs/ops/c5a-runbook.md`, step 3).

`web/openapi.json` and `web/src/api/schema.d.ts` are generated, never edited by hand. After a change to an endpoint, rewrite the first with `mvn -o -q verify -Dtest=ApiDocumentTest -Dsurefire.failIfNoSpecifiedTests=false -Dwitnyx.openapi.write=true`, then the second with `pnpm --dir web run generate`.

The end-to-end tests drive the built web app in headless Chromium, with Playwright for Java 1.56.0, against the application, the test database and an in-process OIDC provider. They need that version's Chromium build (1194) in Playwright's browser folder (`~/Library/Caches/ms-playwright` on macOS); Surefire never lets Playwright download a browser. Playwright for Java's own command line, from the pinned dependency, installs that build (with its headless shell and `ffmpeg`), online, once:

```bash
mvn -q org.codehaus.mojo:exec-maven-plugin:3.6.4:java -Dexec.mainClass=com.microsoft.playwright.CLI -Dexec.classpathScope=test -Dexec.args="install chromium"
```

With `-Dexec.args="install --dry-run chromium"` it only prints what it would install and where (`chromium-1194` among them), and downloads nothing; with the build already there, `install chromium` downloads nothing either. Then:

```bash
pnpm --dir web run build
mvn -o -q verify -Dwitnyx.e2e=true -Dtest='*E2eTest' -Dsurefire.failIfNoSpecifiedTests=false
```

Without `-Dwitnyx.e2e=true`, or without a web build, `mvn verify` skips them.

`pnpm --dir web run dev` serves the web app with Vite on `http://localhost:5173` and passes `/api`, `/oauth2`, `/login` and `/logout` to the application on port 8080. For a sign-in through it, start the application with `witnyx.web.base-url=http://localhost:5173`.

## Layout

One Spring Boot application, package `com.witnyx.cloud`, one subpackage per unit of the spec (section 5).

| Package | Holds |
|---|---|
| `evidence`, `artefact` | The hash-chained, append-only evidence log, and the content-addressed artefact store |
| `archiver`, `anchor` | Snapshots of the two exploited lists, and the hourly RFC 3161 anchors |
| `feeds` | The feed fetcher, its failure words, and URLs built only from configured bases (`FeedUrls`) |
| `json`, `crypto`, `time` | Canonical JSON, SHA-256 and hex, and the `Sleeper` |
| `tenant` | Tenants, services and identities under row-level security, and `TenantScope` |
| `apikey` | Per-service API keys: made, revoked, and checked on upload |
| `admin` | The one-shot administration commands |
| `ingest` | `POST /api/v1/deploys`: the upload contract, the SBOM and report checks, and the deploy records |
| `ledger` | The known-when ledger: batch snapshots, the builder and its store, observations, version matching, the jobs, and known-when |
| `ledger.osv`, `ledger.euvd`, `ledger.nvd` | The snapshotter and parser of each of these sources |
| `ledger.history` | Reconstructed history, read through GitHub's API: CISA's KEV list and GitHub's advisories |
| `radar` | The hourly radar: findings from the latest production deploys, remediation on later deploys, and the response clock |
| `alert` | Alert emails over SMTP, signed acknowledge links, and the acknowledge page |
| `dossier` | The dossier export: the model, `dossier.json` and `dossier.pdf`, the layout and `verify.sh`, and the exporter |
| `web` | The web app's server side: the four security filter chains, the OIDC sign-in, the JSON endpoints under `/api/v1`, and serving the web app from `web/` |

Tenants, services, API keys and identities are made with one-shot commands under the `admin` profile (`admin.AdminCommands`), run with `docker compose run`: see the guide's [first workspace and upload key](docs/self-host.md#the-first-workspace-and-an-upload-key). There is no administration endpoint.

The runbooks in `docs/ops/` are the history of how the hosted service at witnyx.dev was planned to run, not a guide for your own server: [docs/ops/README.md](docs/ops/README.md).

## Licence

Apache License 2.0: see [LICENSE](LICENSE). [NOTICE](NOTICE) names the work of others that the server and its image include, and the terms of the sources' data.

## Security

To report a vulnerability, follow [SECURITY.md](SECURITY.md): privately, never in a public issue.
