# Design: Witnyx on a k3s cluster, at witnyx.dev

> **Superseded in part on 2026-12-01** by the clean-slate spec, one of the project's internal plans. These parts of this design no longer hold:
>
> - D1, "not a fork": the module is copied into the private repository `witnyx/infra` (clean-slate D11).
> - The topology of D7, D11 and D12 (one control plane, two workers and an LB11 load balancer): one server and no load balancer (clean-slate D12). Helsinki, Ubuntu 24.04 and the k3s version still hold.
> - D9, the mail addresses: `hello@witnyx.dev` and `security@witnyx.dev` (clean-slate D7).
> - Section 9.1 item 3, the DNS zones at Hetzner: DNS stays on Cloudflare (clean-slate D13).
> - The website and docs pods: both are static sites on Cloudflare Pages (clean-slate D10).
>
> Everything else here still holds. Its text was renamed with the product: where it names a host, read the clean-slate spec's section 3.5.

Date: 2026-11-28. Status: design approved by the owner, section by section, on 2026-11-28. The plans that build it (section 4) are written one at a time, each when the previous one is done.

## 1. Goal

Run the hosted service, the website and the developer docs on one k3s (Kubernetes) cluster at Hetzner Cloud in Helsinki, Finland. Build the cluster with the owner's Terraform module [`deyaeddin/terraform-hcloud-k3s-ext`](https://github.com/deyaeddin/terraform-hcloud-k3s-ext) once its 2026 upgrade is finished, and move the product's public addresses from `witnyx.com` to `witnyx.dev`. Deploy privately first; go public only when the conditions of section 9 hold.

Today the service is built for one VM running `compose.yaml` (C1 runbook). That layout stays in the repository for local use. This design adds the cluster's files beside it, without replacing it.

## 2. The owner's decisions (2026-11-28; D11 on 2026-11-29; D12 on 2026-12-01)

| # | Question | Decision |
|---|---|---|
| D1 | Where it runs | A full k3s cluster from the upgraded module: a control plane, worker servers and a Hetzner load balancer. Not a fork: the module is used from GitHub, pinned to a commit |
| D2 | The role of `witnyx.dev` | Production |
| D3 | What moves to `.dev` | Everything: the website at `witnyx.dev`, the docs at `docs.witnyx.dev`, the hosted service at `app.witnyx.dev`. The `witnyx.com` hosts redirect |
| D4 | Where the website and docs are served | On the cluster. This replaces the hosting study's Bunny CDN recommendation |
| D5 | How images reach the cluster | Built on the owner's Mac and loaded into every node over SSH. No registry |
| D6 | The reviewed Caddy proxy | Kept, as a container in the app's pod, behind the cluster's Traefik |
| D7 | Cluster size | 1 control-plane CX23 that runs no apps, 2 worker CX23 and 1 LB11 load balancer, in Helsinki (D11) |
| D8 | Testing | A full run on a local k3s (k3d) on the owner's Mac before anything is bought |
| D9 | Email | Addresses stay `@witnyx.com` for now |
| D10 | Order | Section 4. The cluster is created only when the go-public conditions are in sight |
| D11 | Location | Helsinki, Finland (`hel1`, the module's default), not Germany. Legally the same: the data stays in the EU, and the contract is with Hetzner Online GmbH, whose subsidiary Hetzner Finland Oy runs the data centre |
| D12 | The nodes' system and the module's release | Ubuntu 24.04 (`ubuntu-24.04`) with k3s `v1.36.6+k3s1`: the module's 0.1.x line, starting at `v0.1.2`, whose defaults these are. It is the k3s version plan K1's local run proved. Not the module's `v0.2.0-rc.1`, with Ubuntu 26.04 and k3s `v1.37.2+k3s1`: there AppArmor refuses signals between processes in one container (k3s-io/k3s#13625, the module's README), which PostgreSQL depends on, and the workaround turns AppArmor off for those pods. Changing the module's `image` later recreates every server, so a move to 26.04 waits for a k3s release with containerd's fix and is planned as a rebuild or an in-place upgrade. The cluster uses the release `v0.1.4` (commit `2bb487b5476d8364ce6cd35a2d84c654b9a2bf28`), the 0.1.x line's release with the PROXY protocol option (section 5), with `lb_hcloud_proxy_protocol = true`: the owner's word of 2026-12-01 |

## 3. What stays true

These hold on the cluster exactly as in the compose deployment. The tests of section 10 check them.

1. **Exactly one application instance** (C1 ruling 13, C3 ruling 16, C5A runbook step 12). Sessions, the radar's lock, the export limits and the cache of each tenant's history live in the app's memory.
2. **The owner's database password reaches only what needs it**: the database itself, the migrations and the nightly backup. Never the app or the admin commands.
3. **Least rights** (C5B1 ruling 14, amendments A11 and A26). Every container has a read-only file system, drops all capabilities and gains no new privileges. The database adds back only `CHOWN`, `DAC_READ_SEARCH`, `SETGID` and `SETUID`. Memory limits stay: 2 GiB for the app, 1 GiB for the database.
4. **The reviewed proxy rules** (C5B1 ruling 3): the body sizes per route, the `404` answers for `/actuator` and odd path characters, the 256 connections per route, the security headers, and the log filter.
5. **Forwarded headers come from one address only** (amendment A2). That address is now `127.0.0.1/32`, the Caddy container in the same pod.
6. **IPv4 only, no AAAA records** (amendment A1). The load balancer has IPv6 off.
7. **The evidence can't be deleted by tearing the deployment down.** In compose that was the external volumes; here it's storage that keeps its volumes (section 6.1).
8. **No log line names a client's full address or a request's text.** Traefik's access log stays off.
9. **The agent boundary of every runbook.** The owner creates accounts, tokens and DNS records, pays, enters credentials, and approves each `terraform apply` after reading its plan output and the price. An agent prepares commands and runs only what the owner has approved.

## 4. Parts, order and plans

| Step | Part | What | Waits for | Cost from here |
|---|---|---|---|---|
| 1 | B, sites | The Kubernetes files, the two site images, the tests and the runbook; a full run on k3d on the Mac | Nothing | None |
| 2 | C | The move to `.dev` prepared locally: the CLI's default address, every link, the legal pages, the redirects. Committed, not pushed or released | Nothing | None |
| 3 | A | The cluster, then the private deploy: images, secrets, migrations, app and sites; checks over port-forward; backups; one restore drill | A release of the module's 0.1.x line with the PROXY protocol option (section 5, D12), met by `v0.1.4` on 2026-12-01; the owner's Hetzner token; the owner's yes on the plan output and the price | The cluster's monthly cost |
| 4 | D | Going public: Ingresses, DNS records, certificates, the `.com` redirects, the CLI release, the checks against the real hosts | The conditions of section 9.1 | No more |

Plans, written in this order, each when the previous one is done:

- **K1, Kubernetes files and the local run** (step 1). In this repository.
- **K2, Moving to witnyx.dev** (step 2). Spans this repository, `witnyx/witnyx` (the CLI and the docs), `website` and `brand`.
- **K3, The cluster and the private deploy** (step 3). In this repository, with the cluster's Terraform under `deploy/cluster/`.
- **K4, Going public on the cluster** (step 4). In this repository: the runbook steps and the Ingress files.

## 5. Part A: the cluster

**Where it lives.** `deploy/cluster/` holds a small Terraform root configuration that calls the module from GitHub, pinned to the commit of a tag of its 0.1.x line, `v0.1.4` (D12), with the tag named in a comment: a tag can be moved, a commit cannot (plan K3, ruling R1). Updating the module means moving the pin and reading `terraform plan`. The Terraform state stays in that folder on the owner's Mac and is git-ignored: it holds the Hetzner token and the k3s tokens. The owner keeps a copy in their password manager.

**The module's settings for Witnyx:**

| Setting | Value | Why |
|---|---|---|
| Location | `hel1` (Helsinki), for every server, volume and the load balancer | D11. The legal pages name Finland. Hetzner volumes attach only to servers in their own location |
| Control plane | 1 × CX23, tainted, no apps | D7 |
| Workers | 2 × CX23. If CX23 is out of stock, CX33 | D7 |
| Load balancer | LB11, IPv6 off, reaching the nodes over the private network | Amendment A1 |
| Node system | `ubuntu-24.04`, the default of the module's `v0.1.2` | D12. Not 26.04 yet: k3s-io/k3s#13625 |
| k3s | `v1.36.6+k3s1`, the default of the module's `v0.1.2` | D12. The version plan K1's local run proved |
| SSH and Kubernetes API firewall | The owner's own IPv4 address only (`firewall_ssh_source_ips`, `firewall_kube_api_source_ips`) | As C1 step 1 |
| Ingress | k3s's bundled Traefik, behind the load balancer, with the PROXY protocol on | Client addresses reach the app's per-address limits |
| Certificates | cert-manager with Let's Encrypt **production** | Every `.dev` name is on the browsers' HSTS preload list, so a staging certificate fails in every browser |
| ACME check | DNS-01 through Hetzner DNS once the zone has moved (the upgrade branch's `docs/dns-migration-cloudflare-to-hetzner.md`); HTTP-01 until then | |
| DNS records | external-dns, writing records only for hosts that have an Ingress | Nothing is published during the private phase |

**The one gap in the module, closed by `v0.1.4`.** In its releases `v0.1.2` and `v0.2.0-rc.1` (checked 2026-12-01), as on the upgrade branch before them, Traefik runs behind the load balancer but without the PROXY protocol. The load balancer runs in TCP mode, so Traefik would see the balancer's address for every visitor, and every client would count as one address against the sign-in limit. The module needed one option that sets the balancer's `load-balancer.hetzner.cloud/uses-proxyprotocol: "true"` and has Traefik's `web` and `websecure` entry points accept PROXY headers only from the private network's range. It went into the module's 0.1.x line (D12) on its branch `release/0.1.x` before plan K3 was written: `v0.1.3` added the option `lb_hcloud_proxy_protocol`, which writes that annotation and has Traefik trust the header only from the private network and the pod range (`10.0.0.0/8` and `10.42.0.0/16`), and `v0.1.4` writes the annotation also when the option is off (`"false"`), so that turning it off on a running cluster also turns it off at the balancer. The cluster uses `v0.1.4` with the option on. The module's README keeps a warning: Traefik trusts the pod range and still takes connections without the header, so a workload in the cluster can connect to Traefik directly and send a forged address. The per-address limits rest on the cluster running no such workload.

**The owner's steps:** open the Hetzner project and create its API token; set `TF_VAR_hcloud_token` in their own terminal (an agent never sees or types it); move the DNS zones; approve each `apply`.

## 6. Part B: the hosted service on Kubernetes

The files live in `deploy/k8s/`: plain manifests with a `kustomization.yaml`, no Helm chart. Namespace `witnyx`.

### 6.1 Objects

| Object | Kind | Replicas | Notes |
|---|---|---|---|
| `db` | StatefulSet | 1 | The same pinned `postgres:18-alpine` digest and the same `deploy/db-init` scripts, as a ConfigMap. Data on a 10 GB volume. Same four capabilities, 1 GiB limit, the same `pg_isready` check |
| `migrate` | Job | runs once per deploy | The app image with `SPRING_PROFILES_ACTIVE=migrate` and the owner's credentials. The deploy script runs it and waits for it to complete before the app changes |
| `app` | StatefulSet | exactly 1 | Two containers: `app` and `proxy` (Caddy). A StatefulSet, not a Deployment: it never starts a second pod while the first might still be running on a node that has dropped off the network, so it keeps section 3 item 1. `RollingUpdate` with one replica stops the old pod before starting the new one. `terminationGracePeriodSeconds: 120`, as `stop_grace_period` |
| `website`, `docs` | Deployment | 1 each | Section 7 |
| Storage class `hcloud-volumes-retain` | StorageClass | | Hetzner's CSI driver with `reclaimPolicy: Retain`, so deleting a claim, the namespace or the whole setup never deletes the volume behind it (section 3 item 7). The database and the artefacts each get a 10 GB volume (Hetzner's minimum), which can grow later |

**The app container.** It listens on `127.0.0.1:8080` only (`SERVER_ADDRESS=127.0.0.1`), so nothing outside its own pod can reach it, whatever the network policies do. Its probes are the compose healthcheck, unchanged: bash asks `/actuator/health/readiness` over `/dev/tcp`. `WITNYX_PROXY_ADDRESS=127.0.0.1/32`. It has a read-only root, `/tmp` as a 512 MiB memory volume, the artefacts volume at `/var/lib/witnyx/artefacts`, the settings file at `/etc/witnyx/` from a ConfigMap, and the image's own user (10001).

**The proxy container.** The pinned `caddy:2.11.8` image with the reviewed `deploy/proxy/Caddyfile`. It serves plain HTTP on port 8081, because Traefik terminates TLS: `SITE_ADDRESS=http://:8081`, `UPSTREAM=127.0.0.1:8080`, no ACME. The Caddyfile gains two things, both behind environment variables, so the compose deployment keeps its exact behaviour:

- `trusted_proxies` set to the cluster's pod range, so Caddy reads the client's address from Traefik's `X-Forwarded-For`;
- the client address it worked out, passed to the app in a fresh `X-Forwarded-For` (`header_up X-Forwarded-For {client_ip}`). The app trusts only `127.0.0.1`, so it must receive a single address, not Traefik's chain.

It keeps the HSTS header, `nosniff`, the 404 rules, the body gates, the connection caps and the log filter. It runs as user 1000 with a read-only root, and its data and config folders are memory volumes, since it stores no certificates here.

### 6.2 The request path

```
visitor --TLS--> Hetzner LB11 --PROXY protocol--> Traefik (TLS ends, cert-manager certificate)
        --HTTP, X-Forwarded-For--> proxy :8081 in the app pod (the reviewed rules)
        --HTTP 127.0.0.1--> app :8080
```

### 6.3 Network policies

k3s enforces NetworkPolicy. The namespace denies all ingress by default, then allows:

- the app pod's port 8081 from Traefik's pods only;
- the database's port 5432 from the app pod, the `migrate` Job and the backup job only;
- the sites' ports from Traefik's pods only.

Outgoing traffic stays open for the app, which needs the public feeds, the OIDC provider, SMTP and the timestamp authorities, except to Hetzner's metadata service (`169.254.0.0/16`), which serves each server's user data with the k3s tokens: every pod of the namespace but `db` is refused it (plan K3, ruling R7, with the limits in `docs/plans/k3-followups.md`). The database gets no outgoing traffic except DNS.

### 6.4 Secrets and settings

`deploy/k8s/secrets.sh` builds three Secrets from a local env file the owner fills in, with the same names as `deploy/.env` (`deploy/k8s/secrets.env.example` is committed; the real file is git-ignored):

| Secret | Keys | Mounted by |
|---|---|---|
| `db-owner` | `DB_OWNER_PASSWORD` | `db`, `migrate`, the backup job |
| `db-app` | `DB_APP_PASSWORD` | `db` (its first start makes the app role), `app` |
| `app` | `WITNYX_GITHUB_TOKEN`, `WITNYX_NVD_API_KEY`, `WITNYX_SMTP_PASSWORD`, `WITNYX_ACK_KEY`, `WITNYX_OIDC_CLIENT_SECRET` | `app` |

The owner's `application.yml` becomes a ConfigMap built the same way from a local, git-ignored file. The owner runs the script in their own terminal. Agents never read or print the env file.

### 6.5 Images

`deploy/k8s/load-images.sh <version>`:

1. builds the app image with `deploy/build-image.sh`, which builds `linux/amd64` and refuses a checkout with uncommitted changes;
2. builds the two site images (section 7);
3. pipes each image into every node: `docker save … | ssh root@<node> k3s ctr images import -`. The node list comes from `terraform output`.

Pods name the exact tag and use `imagePullPolicy: Never`. A new or replaced node gets the images before the deploy script moves a pod there, and the runbook says so.

### 6.6 Private access

During the private phase no Ingress exists for any host. The owner reaches the app with `kubectl port-forward -n witnyx pod/app-0 8080:8080`, which takes the place of the SSH tunnel in every runbook check (signing in, the CLI upload, the acknowledge page). Port-forward connects from inside the pod, on `127.0.0.1`. The app treats it like the proxy, but such a request has no forwarded headers, so it behaves as the SSH tunnel does today. Only someone with the cluster's admin credentials can open one.

### 6.7 Admin commands

`deploy/k8s/admin.sh <command> <arguments>` runs the one-off admin profile (C2 ruling 8) as a short-lived pod from the app image. It uses the `db-app` Secret, the same blanked secrets as the compose recipe, the same read-only root, `/tmp` and memory limit, and waits for the command to end. `dossier-export` writes to a scratch volume in that pod, and the script copies the file to the owner's Mac before the pod is removed.

### 6.8 Backups, freshness and the restore drill

- **Nightly backup:** a CronJob that does what C2's `backup.sh` does: `pg_dump -Fc` as the owner, the row counts beside the dump, then `rsync --ignore-existing` of new artefact files. It sends to the same EU storage under a different account (C1 step 9.1). The artefacts volume attaches to one server at a time, so the job runs on the app's node (pod affinity) and mounts it read-only. Its SSH key and the storage's host key are a Secret the owner creates.
- **Daily freshness check:** a CronJob running C1's freshness query. A failure is a failed Job, which the runbook shows how to see.
- **Restore drill:** rewritten for the cluster in the runbook: restore into a throwaway namespace on fresh volumes, then run the three checks of C1 step 9.5.
- **Server backups:** Hetzner's own server backups stay off. The workers hold nothing the volumes and the nightly backup don't.

### 6.9 Deploys, upgrades and rollback

`deploy/k8s/deploy.sh <version>` loads the images (if asked), applies the manifests, runs `migrate` for the new version and waits, then moves the app StatefulSet to the new tag and waits for it to be ready. Rollback is the same command with the previous tag, as long as the migrations allow it. The runbook carries each plan's rollback notes over.

### 6.10 A node that fails

If the app's node fails, the pod and its volumes stay attached to it until the node is gone. When the server is deleted, Hetzner's cloud controller removes the node and the pod starts on the other worker. If the server is only unreachable, the owner first confirms in the Hetzner console that it's off, then force-deletes the pod. The runbook spells this out. On the other worker the app and the database may not both fit (2 GiB + 1 GiB on a 4 GB server); plan K1 measures this on k3d, and if they don't fit, a lost worker means downtime until it's replaced.

## 7. Website and docs

- **Images:** each site is the pinned `caddy:2.11.8` image plus its built files and a small Caddyfile. Read-only root, user 1000, about 64 MiB of memory, port 8080, one replica. The website image is the `website` repository's files as they are, with no build step. The docs image is the `pnpm build` output of `witnyx/docs/site`, with `site` set to `https://docs.witnyx.dev`.
- **Headers:** HSTS, `nosniff`, and a content security policy that allows only the site's own files. The website already makes no third-party requests.
- **Hosts** (Ingresses, created in step 4): `witnyx.dev` for the website, `docs.witnyx.dev` for the docs. The website's pod also answers every redirecting host: `www.witnyx.dev` and the `.com` hosts of section 8 item 4. The redirects then live in one reviewed Caddyfile, not in Traefik's configuration.
- Their images reach the nodes with the app's (section 6.5).

## 8. Part C: the move to witnyx.dev

1. **CLI.** `UploadClient.DEFAULT_BASE` becomes `https://app.witnyx.dev`, with its tests and the docs pages that name it. Then a new CLI release. Pushing to GitHub and publishing the release each need the owner's yes at the time.
2. **Links.** Every `witnyx.com` link in the website, the docs, the brand kit (deck, one-pager, posts), the READMEs and this repository's runbooks becomes `witnyx.dev`. Email addresses stay `@witnyx.com` (D9).
3. **Legal pages.** The location was already filled in on 2026-11-29 (D11): Helsinki, Finland. K2 changes "one server in the EU" to servers at Hetzner Cloud in Helsinki, and removes the hosting row's "keeps daily backups of the server", since the cluster leaves Hetzner's server backups off (section 6.8). The pages stay drafts until the lawyer's review (C5B2).
4. **Redirects** (answered by the website's pod, section 7; their Ingresses are created in step 4): `witnyx.com`, `www.witnyx.com` and `docs.witnyx.com` send `301` to the same path on `.dev`, so the docs' permanent URLs (`permanent-urls.txt`) keep working. For browsers, `app.witnyx.com` sends `301` to `app.witnyx.dev`. The upload API is never redirected: any request under `app.witnyx.com/api/` gets `410` with one plain line naming the new address, because an upload key should never follow a redirect to another host. The `.com` names point at the cluster and get their own certificates.
5. **Web app settings.** `witnyx.web.website-url` and the `/legal/...` redirects point at `https://witnyx.dev`.

## 9. Part D: going public

### 9.1 The conditions, all of them first

1. The owner's legal checks are done.
2. The identity provider is chosen, its client registered, and the web app has worked through port-forward (C5A step 9).
3. The DNS zones for `witnyx.dev` and `witnyx.com` are at Hetzner, keeping the mail records.
4. The lawyer has reviewed the legal pages (C5B2 runbook).
5. The CLI release with the `.dev` address is ready to publish.
6. The owner has time to run section 9.2's checks at once, and to take the way back if one fails.

### 9.2 The steps

Apply the Ingresses, including those of the redirecting hosts. external-dns writes one A record per host and no AAAA, and cert-manager gets the certificates. Then publish the CLI release, and run C5B1 step 5's checks against the real hosts: the certificate, the 404s, the body gates, a sign-in, a CLI upload, the limits per address (which also proves the PROXY protocol works), and no client addresses in any log.

### 9.3 The way back

Delete the Ingresses. external-dns removes the records, and the service is private again, reachable through port-forward. Nothing else changes.

## 10. Testing

- **`KubernetesFilesTest`**, beside `DeploymentFilesTest`, reads the manifests and checks section 3. One replica for `app` and `db`. Every image pinned by digest or exact tag. Read-only roots, all capabilities dropped (and only the four added back for `db`), no privilege escalation, memory limits. `WITNYX_PROXY_ADDRESS` agrees with the app's loopback binding. `db-owner` mounted only by `db`, `migrate` and the backup. The retaining storage class used by both volumes. No Ingress in the base files.
- **kubeconform** checks every file against the Kubernetes schemas of the cluster's version.
- **A full run on k3d** on the owner's Mac (k3d and kubeconform installed with Homebrew, with the owner's yes when K1 is built). The app image is built for `linux/arm64` from the same commit, since the Mac is ARM and every base image is multi-architecture. The run covers:
  - the first start (roles, migrations), the app ready, a sign-in page through port-forward;
  - an upload with the CLI;
  - the proxy's `404` and `413` answers through a local Traefik;
  - the network policies (a pod outside the allowed set can't reach the database or the proxy);
  - an upgrade and a rollback;
  - an admin command;
  - a backup to a local SSH container, and a restore drill.
- **On the cluster** (step 3), the same checks run again on the `linux/amd64` image, through port-forward.

## 11. Costs

The hosted service's business plan; not part of this repository.

## 12. Risks and open items

| Risk | What this design does |
|---|---|
| The upgrade isn't finished, and lacks the PROXY protocol option | Closed on 2026-12-01: the module's `v0.1.4`, a release of its 0.1.x line, has the option, and the cluster uses it (section 5, D12) |
| A Let's Encrypt staging certificate fails on `.dev` | Production issuance only. The local run tests Traefik with a self-signed certificate |
| Terraform state holds the Hetzner and k3s tokens | Git-ignored, on the owner's Mac, with a copy in their password manager |
| Port-forward requests come from `127.0.0.1`, which the app trusts | Only cluster admins can open one, and such a request carries no forwarded headers (section 6.6) |
| One worker left after a failure may not fit both the app and the database | Measured in K1 (section 6.10) |
| Images missing on a new node | `load-images.sh` loads every node, and the runbook does it before a pod can move there |
| Hetzner's old DNS API is gone (May 2026); the module's DNS options must use the Cloud API | Part of the module's upgrade. HTTP-01 works until then |

## 13. Not in this design

- Billing (C5C, on hold).
- Moving email to `.dev` (D9).
- More than one app instance, or a replicated or managed database.
- A CDN in front of the sites.
- Limits per client address at Traefik (still the C5B1 follow-up).
