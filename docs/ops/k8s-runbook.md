# Runbook: run the hosted service on a k3s cluster (plan K1)

> History: this runbook is how the hosted service at witnyx.dev was planned to run (plan K1). It is not the guide for your own server: see [docs/self-host.md](../self-host.md). Its commands, names and counts are as of that plan; the code and its tests are the reference.

The owner does these steps; an agent may prepare commands but never creates accounts, tokens or DNS records, pays, enters credentials, reads or prints `deploy/k8s/secrets.env` or a Secret, or uses the Kubernetes MCP tools. Every command below runs on your Mac. The cluster runs exactly one application instance (C1 ruling 13).

`CLOUD-CHECKOUT` stands for your checkout of this repository on your Mac, and `WITNYX-CHECKOUT` for your checkout of `witnyx/witnyx`, from which the local run takes the CLI.

When plan K1 was written, the scripts of `deploy/k8s/` were run on a local k3s (k3d 5.9.0, k3s `v1.36.6+k3s1`, one arm64 node) on the writer's Mac, with the `local` overlay and throwaway values, and the local run of step 2 passed from nothing to the restore drill. Every line quoted below from a script is one that its text prints. Not run at all: the `lean` overlay on a real cluster, `load-images.sh --ssh` against a real node (it was run against two containers playing nodes), Hetzner's volumes, and a node that fails (step 10). The commands around the scripts that were not run (the storage's key, copying a backup to the Mac, changing a password) each say so. The website and the docs are not in the cluster: they are static sites on Cloudflare Pages (the clean-slate spec, D10). Step 12 says where the cluster itself comes from.

## 0. What this is, and the decisions first

This is the owner's guide to the cluster files of plan K1, in `deploy/k8s/`. They run the hosted service on a k3s cluster, through one of two overlays: `local`, for k3d on your Mac (step 2), and `lean`, for `witnyx/infra`'s one server with Hetzner's CSI driver. The cluster itself comes from the private repository `witnyx/infra` (step 12), and going public (the Ingress, TLS and DNS of `app.witnyx.dev`) is plan M5's. Until then the base has no Ingress, and you reach the service only through `kubectl port-forward` (step 5.3).

The compose layout of the C1 to C5B2 runbooks stays as it is, for one VM. Everything in those runbooks holds on the cluster too, with the commands of step 11 in place of compose's.

What runs, in the namespace `witnyx`:

| Object | What it is |
|---|---|
| StatefulSet `db`, pod `db-0` | PostgreSQL, the pinned `postgres:18-alpine`, set up by `deploy/db-init` as under compose. Its data is on the claim `data-db-0` (10 GiB) |
| StatefulSet `app`, pod `app-0` | Exactly one replica, `updateStrategy: OnDelete`. Two containers: `app`, on `127.0.0.1:8080` only, and `proxy`, the reviewed `deploy/proxy/Caddyfile` in its Kubernetes mode on port 8081, the pod's only port. The artefacts are on the claim `artefacts-app-0` (10 GiB) |
| Job `migrate` | The migrations, once per deploy, before the app changes (step 5) |
| CronJobs `backup`, `freshness`, `ledger-check` and `radar-check` | The host's cron jobs of C1 step 9, C2 steps 8 and 9, and C3 step 8 (step 8). The dumps are on the claim `backups` (10 GiB) |
| Pods `admin-...` | One per administration command, started from your Mac (step 7) |
| Five NetworkPolicies | Only Traefik reaches the proxy. Only the database's clients reach the database, which sends nothing but DNS questions. Every pod but the database is kept from Hetzner's metadata service (plan K3) |

Every claim is of the storage class `witnyx-retain`, which keeps a volume when its claim, the namespace or the whole setup is deleted.

| Decision | Reference | Default if undecided |
|---|---|---|
| The cluster, and its own kubeconfig file | the clean-slate spec, section 5; step 12 | Only the local run (step 2): nothing outside your Mac |
| The nodes' platform | ruling R7 | `linux/amd64`, Hetzner's CX servers |
| The cluster's pod range, if it is not k3s's default `10.42.0.0/16` | ruling R5 | `10.42.0.0/16`, the default of k3d and of the Terraform module. Another range is changed in `deploy/k8s/base/app.yaml` and `ProxyTest.POD_RANGE` together, or the proxy takes Traefik's address for every client |
| The backup's storage account, and a key for the cluster's backup | C1 step 9.1; step 8.1 | None: no Secret `backup-target`, and every nightly run fails after 4 hours (step 8.3) |
| `ANCHORS_EXPECTED` for the freshness check | C1 step 9.3 | `no`, until the first anchor exists (step 8.5) |
| `ALERTS` for the radar check | C3 step 5.6 | `off`, until alerts are on (step 8.5) |

## 1. Tools, and the KUBECONFIG rule

On your Mac:

- Docker Desktop, with its containerd image store (Settings, General). `load-images.sh` compares an image's ID with what each node holds, and only that store's ID is the one the nodes list.
- `kubectl` 1.36, whose own kustomize renders the files. No separate `kustomize` is needed.
- For the local run only: k3d 5.9.0 (Homebrew).
- For the builds, as since plan C5A: `git`, Maven, Node 24.15 or later and pnpm 12.21.0. The builds install offline, so fill pnpm's store once, online: `pnpm --dir web install --frozen-lockfile` in `CLOUD-CHECKOUT`.
- `openssl`, `shasum`, `rsync`, `ssh` and `realpath`, which macOS 13 and later have.

**The KUBECONFIG rule.** Every script of `deploy/k8s/` talks only to the cluster whose kubeconfig file `KUBECONFIG` names. It refuses to start unless `KUBECONFIG` names exactly one existing file that is not `$HOME/.kube/config`, by its path, by where a link leads or as a hard link to the same file. Your default kubeconfig may point at another cluster, so nothing here reads or writes it. In every terminal you use for this runbook, first:

```bash
export KUBECONFIG=CLUSTER-KUBECONFIG
kubectl get nodes
```

`CLUSTER-KUBECONFIG` stands for the cluster's own kubeconfig file, outside the checkouts, with mode 600; the Hetzner cluster's is `$HOME/.kubeconfig/witnyx.config` (step 12). Expected: the cluster's nodes, each `Ready`. A `kubectl` you type reads `KUBECONFIG` too, so the variable sends every `kubectl` line below to the same cluster. In a terminal without it, `kubectl` reads the default file: never run a line of this runbook there. A script started without it stops at once:

```text
deploy: FAILED: KUBECONFIG is not set: set it to the cluster's own kubeconfig file, never $HOME/.kube/config
```

**k3d rewrites the kubeconfig it sees.** `k3d cluster delete` takes no flag to leave it alone: it rewrites the file `KUBECONFIG` names, or `$HOME/.kube/config` when `KUBECONFIG` is unset (measured when plan K1 was written). So k3d always runs with `KUBECONFIG` set to the cluster's own file and `HOME` set to a throwaway folder, with `DOCKER_HOST` naming Docker's endpoint, which Docker otherwise finds under `HOME`; and `k3d cluster create` also takes `--kubeconfig-update-default=false --kubeconfig-switch-context=false`, which no other k3d command accepts. The local run does all of this itself.

Every script takes `WITNYX_NAMESPACE` (default `witnyx`), and `restore-drill.sh` also `WITNYX_DRILL_NAMESPACE` (default `witnyx-drill`). The commands below use the defaults.

## 2. The local run

Before anything is bought, prove the files on a local k3s on your Mac (spec section 10). It needs no account and makes nothing outside the Mac. Both checkouts must be committed, because the image builds refuse uncommitted changes and untracked files (step 3.1), and the ports 28080, 28081 and 28443 on `127.0.0.1` must be free.

```bash
cd CLOUD-CHECKOUT
deploy/k8s/local/run.sh WITNYX-CHECKOUT
```

`WITNYX-CHECKOUT` gives the CLI at its `HEAD`. The run:

- makes the k3d cluster `witnyx-local`, one node, with the Kubernetes API on `127.0.0.1:28443` and Traefik on `127.0.0.1:28081`. It runs k3d only with `KUBECONFIG` set to its own file and `HOME` to its own folder (step 1). Its folder is `$TMPDIR/witnyx-local.XXXXXX`, readable by you alone; it holds the cluster's kubeconfig, the keys, the throwaway secrets and the run's log, `run.log`;
- starts the SSH store `witnyx-local-store`, a plain Docker container on the cluster's network, outside the cluster like the real storage. It makes the store's host key itself and writes `known_hosts` from it, so nothing is trusted on first use;
- builds the two images for `linux/arm64` and the CLI, loads them onto the node with the two public images (`load-images.sh --k3d`), makes the Secrets from `openssl rand` and `deploy/k8s/local/application.yml` (`secrets.sh`), and deploys the `local` overlay;
- then runs spec section 10's checks, in order.

Each of its seventeen steps ends with one line, `local: ok: <step>: <what it found>`. The steps, by the names it prints:

| Step | What it proves |
|---|---|
| `the cluster`, `the SSH container`, `the images`, `the images on the node`, `the throwaway secrets` | The setup above |
| `first start` | `deploy.sh local`: the roles, the migrations, `app-0` ready |
| `the web app and its sign-in through port-forward` | Through `kubectl port-forward` on `127.0.0.1:28080`, the settings' `base-url`: the web app's page, and a sign-in that starts with a redirect to the provider `login.example.invalid`, a name that can never resolve. A sign-in cannot finish there; plan K3 signs in with your provider |
| `an upload with the CLI through port-forward` | A tenant, a service and a key made with `admin.sh`, and the CLI's upload recorded |
| `the proxy's 404 and 413 through Traefik` | The proxy's `404` for `/actuator` and `413` for 2 MiB, through a local-only Ingress for `app.localhost` |
| `the network policies` | A pod without labels reaches neither the database nor the proxy; a pod labelled `admin` reaches the database, not the proxy |
| `the metadata service` | The SSH store also takes Hetzner's metadata address, `169.254.169.254`, and the node sends that address to it, as a Hetzner server sends it to its gateway. A pod with `app-0`'s labels does not reach it, while a pod of the namespace `default`, where no policy is, does; the app-labelled pod still reaches the store's own address and the Kubernetes API (plan K3, ruling R7) |
| `an upgrade and a rollback` | The same app image under a second tag, then the first again, each with its migrations and the old `app-0` stopped first |
| `an admin command` | `evidence-check`, and a `dossier-export` copied to the Mac |
| `a backup to the SSH container` | The CronJob `backup`, run once |
| `the restore drill` | `restore-drill.sh` on the backup's dump and artefacts |
| `memory` | The containers' working sets, and whether the requests fit one CX23 (step 10) |
| `no outside host` | The app's archiver and ledger are off in the local settings, and CoreDNS's query log shows that the service's pods asked only for `db` and `app-0.app` |

The node pulls k3s's own images from Docker Hub when the cluster is made, as every new k3d cluster does; the service itself asks no outside host. A full run takes about 5.5 minutes, 3.5 of them the images, since `build-image.sh` runs the whole test suite. Run one Maven at a time: start no other Maven run on the Mac while the run builds, because two of the tests (`ProxyTest` and `WebAppRoutesTest`) have failed now and then beside a second one (`docs/plans/k1-followups.md`). It ends with `local: done in <n> s. The cluster stays up: KUBECONFIG=<folder>/kubeconfig kubectl -n witnyx get pods; deploy/k8s/local/run.sh down removes it`: set `KUBECONFIG` as that line says to look around.

At the first failure it prints `local: FAILED: <step>: <reason>` and the last 25 lines of its log, then removes, in this order, the SSH store, the cluster, the cluster's Docker network `k3d-witnyx-local` if k3d left it, and its folder: `local: removed the cluster witnyx-local, the SSH container witnyx-local-store and the run's folder`. Ctrl-C does the same. After a passing run, remove everything, in the same order, with:

```bash
deploy/k8s/local/run.sh down
```

Expected: `local: down: no cluster witnyx-local, no container witnyx-local-store and no folder of a run are left`. A new run refuses to start while the cluster is there: `local: FAILED: the arguments: the cluster witnyx-local exists: run deploy/k8s/local/run.sh down first`.

## 3. Building the images

Two private images, built on your Mac and never pushed to a registry:

| Image | Built by | Its tag |
|---|---|---|
| `witnyx-cloud` | `deploy/build-image.sh` | the first 12 characters of the cloud commit, which you give it as `IMAGE_TAG` |
| `witnyx-ops` | `deploy/k8s/build-images.sh` | the first 12 characters of the cloud commit |

Both scripts build for `IMAGE_PLATFORM`, default `linux/amd64`. Pass `IMAGE_PLATFORM=linux/arm64` to both only for a cluster of ARM nodes; the local run passes it itself.

### 3.1 Build

```bash
cd CLOUD-CHECKOUT
git status --short
CLOUD_TAG=$(git rev-parse HEAD | cut -c1-12)
IMAGE_TAG=witnyx-cloud:$CLOUD_TAG deploy/build-image.sh
IMAGES=$(deploy/k8s/build-images.sh) && printf '%s\n' "$IMAGES"
OPS_TAG=$(printf '%s\n' "$IMAGES" | sed -n 's/^witnyx-ops://p')
```

Expected: `git status --short` prints nothing. `build-image.sh` ends with `build-image: built witnyx-cloud:<tag> with the core <version>, from the cloud commit <commit>`. `build-images.sh` prints exactly one line, `witnyx-ops:<tag>`; its build's progress goes to standard error. The two variables now hold the tags that steps 3.2, 5 and 6 take, in this terminal.

A checkout with an untracked file stops the build: `build-images: FAILED: <checkout> has uncommitted changes or untracked files (git status); commit them first`.

Read the labels back:

```bash
docker image inspect --format '{{ index .Config.Labels "com.witnyx.cloud-commit" }}' "witnyx-cloud:$CLOUD_TAG" "witnyx-ops:$OPS_TAG"
git rev-parse HEAD
```

Expected: the same cloud commit twice, and once more from `git rev-parse`.

### 3.2 Onto the nodes

The pods name the private images with `imagePullPolicy: Never`, so each must be in the containerd of every node that may run them before a deploy. Load both onto every worker, over SSH as root:

```bash
deploy/k8s/load-images.sh --ssh "$WORKER_1" "$WORKER_2" -- "witnyx-cloud:$CLOUD_TAG" "witnyx-ops:$OPS_TAG"
```

`$WORKER_1` and `$WORKER_2` are the workers' public IPv4 addresses, from the cluster's own setup (step 12; on the one server of plan M5, its one address). Every SSH to a node goes through `node_ssh` of `deploy/k8s/lib.sh`: as root, with the cluster's own key, `~/.ssh/witnyx-cluster`, trusting only the host keys in `~/.ssh/witnyx-cluster.known_hosts`, which `witnyx/infra`'s `terraform apply` writes. It reads no SSH configuration file, never asks for a password and never accepts a host key it does not hold. Expected: one line per node and image, such as `load-images: witnyx-cloud:<tag> on <node> (linux/amd64): sha256:<id>, pinned`, four in all. Before it loads an image, the script checks that its platform is the node's; afterwards it pins the image (containerd's label `io.cri-containerd.pinned=pinned`), so the kubelet's image garbage collection never removes it, and checks that the node holds it under Docker's ID, pinned. A pinned image stays on the node until it is removed by hand. It stops at the first failure, such as `load-images: FAILED: witnyx-cloud:<tag> is linux/arm64, and <node> runs linux/amd64`.

The two public images, `postgres:18-alpine` and `caddy:2.11.8`, are not loaded over SSH: Docker on your Mac holds their layers for the Mac's platform only. Each node pulls them itself, by the digest its pods name, the first time a pod asks; a digest names one content only. The local run loads its k3d node with `--k3d CLUSTER` instead, the two public images too.

Load the images onto a new or replaced node before any pod can move there, with the tags that run (step 6.1 shows how to read them). A pod that gets there first waits with `ErrImageNeverPull`.

## 4. Secrets and settings

| Object | Keys | Read by |
|---|---|---|
| Secret `db-owner` | `DB_OWNER_PASSWORD` | `db`, the Job `migrate`, and the CronJobs `backup`, `freshness`, `ledger-check` and `radar-check` |
| Secret `db-app` | `DB_APP_PASSWORD` | `db` (its first start makes the application role), `app` and the admin pods |
| Secret `app-secrets` | `WITNYX_GITHUB_TOKEN`, `WITNYX_NVD_API_KEY`, `WITNYX_SMTP_PASSWORD`, `WITNYX_ACK_KEY`, `WITNYX_OIDC_CLIENT_SECRET` | `app` only. The admin pods run with all five blank, as compose's administration lines do |
| Secret `backup-target` | `id_ed25519`, `known_hosts`, `BACKUP_DESTINATION` (`user@host`), `BACKUP_PORT` | `backup` only |
| ConfigMap `app-config` | every file of your settings folder: `application.yml` and the trust files it names, such as `interim-primary.pem` | `app` and the admin pods, at `/etc/witnyx`, where compose mounts `deploy/config` |

The names, and what each value means, are those of `deploy/.env` and `deploy/config/` under compose.

### 4.1 The values and the settings folder

```bash
cd CLOUD-CHECKOUT
(
    umask 077; set -C
    {
        printf 'DB_OWNER_PASSWORD=%s\n' "$(openssl rand -hex 32)"
        printf 'DB_APP_PASSWORD=%s\n' "$(openssl rand -hex 32)"
        grep -v -e '^DB_OWNER_PASSWORD=$' -e '^DB_APP_PASSWORD=$' deploy/k8s/secrets.env.example
    } > deploy/k8s/secrets.env
)
```

The lines in parentheses write `deploy/k8s/secrets.env` with mode 600: the two database passwords, then the rest of the example. The passwords go from `openssl` to the shell, and from the shell's own `printf` into the file, so they are in no command's arguments, where `ps` would show them, and never on the terminal. `set -C` keeps the shell from writing over a file that exists: run again, it says the file exists and changes nothing. Then fill in the optional values with an editor, those you use under compose, and `BACKUP_DESTINATION` and `BACKUP_PORT` once step 8.1 is done. `deploy/k8s/secrets.env` is git-ignored. Its format is one `KEY=value` per line, the value exactly as written: no quotes, no spaces around `=`. `secrets.sh` refuses a line that is not, naming only the line's number, such as `secrets: FAILED: line 12 of SECRETS_ENV has a value in quotes: write it without them`.

`SETTINGS-DIR` stands for a private folder on your Mac (`mkdir -m 700`), outside the three checkouts. It holds `application.yml`, begun from `deploy/config/application.yml.example` as the C1 to C5B2 runbooks set it up, and the trust files it names: under compose, the files of the server's `/opt/witnyx/deploy/config/`. The web app's `base-url` stays `http://localhost:8080`, the port-forward's address (step 5.3). Every file of the folder whose name does not start with a dot goes into the ConfigMap `app-config`, which is not a Secret: never put a password, a key or `secrets.env` there. A ConfigMap holds at most 1 MiB.

### 4.2 Make them

```bash
cd CLOUD-CHECKOUT
deploy/k8s/secrets.sh deploy/k8s/secrets.env SETTINGS-DIR "$HOME/.ssh/witnyx-backup" "$HOME/.ssh/witnyx-backup.known_hosts"
```

Before step 8.1 has made the backup's key, leave out the last two arguments: `backup-target` then stays as it is, and the script says `secrets: backup-target left as it is: no BACKUP_KEY and BACKUP_KNOWN_HOSTS given`. Expected: kubectl's line for the namespace, one line per object such as `secret/db-owner serverside-applied`, then `secrets: app-config holds application.yml interim-primary.pem` (your files' names, or `secrets: app-config holds no file: the defaults hold` for an empty folder), and last `secrets: done in the namespace witnyx; a running pod reads them at its next start`.

No value reaches the terminal. Each object goes from `kubectl create --dry-run=client -o yaml` through a pipe into a server-side `kubectl apply`, which keeps no second copy of the values in the object's annotations. Never read a Secret back with `kubectl get secret -o yaml` or `-o jsonpath`: both print the values, in base64, which hides nothing. `kubectl describe secret` shows only each key's size.

### 4.3 Changing a value later

**A changed value or settings file reaches a running pod only at its next start.** Run `secrets.sh` again, then restart the pods that read it (the table above). For `app-secrets`, `app-config` or `db-app`, that is `app-0`:

```bash
kubectl -n witnyx delete pod app-0
```

The StatefulSet starts `app-0` again at the revision of the last deploy. As a restart under compose, this stops the app for up to 2 minutes (step 6.1) and signs everyone out. The Jobs and the admin pods read their values at each start, and need nothing.

**A database password is changed in the database first.** The database keeps the passwords of its first start, so a new `DB_OWNER_PASSWORD` or `DB_APP_PASSWORD` in `secrets.env` alone locks the service out. In this order: put the new value in `secrets.env` with an editor; set it in the database, where `psql` asks for it twice and sends it hashed, so it is in no command line and no log; run `secrets.sh`; and, for the application role, restart `app-0`:

```bash
kubectl -n witnyx exec -it db-0 -c db -- psql -U witnyx_owner -d witnyx -c '\password witnyx_app'
deploy/k8s/secrets.sh deploy/k8s/secrets.env SETTINGS-DIR
kubectl -n witnyx delete pod app-0
```

Until `app-0` restarts, the running app keeps the connections it has and cannot open new ones. For the owner's password it is `\password witnyx_owner`, and no restart: the migrations and the ops jobs read it at their next start. Not run when plan K1 was written.

## 5. The first deploy

On a new cluster, in this order: the images onto the nodes (step 3.2), the Secrets and settings (step 4), then:

```bash
cd CLOUD-CHECKOUT
deploy/k8s/deploy.sh lean "$CLOUD_TAG" "$OPS_TAG"
```

The first argument is the overlay: `lean` for `witnyx/infra`'s one server (`deploy.sh` refuses `hetzner`, the base with Hetzner's storage class that `lean` builds on, and `restore.sh` deploys with `lean` on a cluster with Hetzner's driver), or `local` for a k3d cluster. The script refuses to start until `secrets.sh` has made `db-owner` and `db-app`: `deploy: FAILED: no Secret db-owner in the namespace witnyx: run deploy/k8s/secrets.sh first`.

### 5.1 What it does

1. It renders a temporary overlay in `target/` that sets the namespace and the two tags, with `kubectl kustomize --load-restrictor LoadRestrictionsNone`, and prints `deploy: lean into the namespace witnyx: witnyx-cloud:<tag> witnyx-ops:<tag>`. Keep that line: it names the tags a rollback takes (step 6.2). No committed file holds a version, and nothing applies a folder with `kubectl apply -k`.
2. It applies everything but the app pod's three objects, which are labelled `app.kubernetes.io/component=app`: the storage class, the database, the network policies, and the ops jobs with their volume. On a new namespace the policies go in the same apply as the empty database.
3. It waits up to 5 minutes for `db-0`: `deploy: db-0 is ready`. At its first start, `deploy/db-init` makes the application role and `witnyx_definer`, as under compose.
4. It deletes the last deploy's Job `migrate`, starts one for `CLOUD_TAG` (`deploy: the migrations of witnyx-cloud:<tag>`), and waits up to 15 minutes for it: `deploy: the migrations are done`. Until then the app is not touched (step 6.3).
5. It applies the app pod's objects. The StatefulSet changes no pod by itself (`OnDelete`): if `app-0` runs another revision, the script deletes it, so the old pod has stopped before the new one starts. On a first deploy it prints `deploy: app-0 is at revision <revision> already: nothing to replace`: the StatefulSet makes `app-0` as soon as it is applied, before the script looks, so nothing is wrong. Only when no `app-0` exists as it looks does it print `deploy: app-0 starts at revision <revision>`.
6. It waits up to 3 minutes for `app-0` (`deploy: waiting up to 3 minutes for app-0; if it is not ready, deploy the previous tags again`), checks that it runs the StatefulSet's revision (`deploy: app-0 is ready: witnyx-cloud:<tag>, revision <revision>`), and ends with `deploy: done`.

kubectl's own lines come in between. `kubectl apply` prints `configured` for the StatefulSet even when nothing changed, so the script compares the pod's `controller-revision-hash` with the StatefulSet's `status.updateRevision` instead: never read `configured` as a change. A first deploy took 22 seconds on the local k3s.

### 5.2 Look at it

```bash
kubectl -n witnyx get pods
```

Expected: `db-0` with `1/1` `Running`, `app-0` with `2/2` `Running`, and the Job's `migrate-...` pod `Completed`. The logs: `kubectl -n witnyx logs app-0 -c app` for the app, `kubectl -n witnyx logs app-0 -c proxy` for the proxy, and `kubectl -n witnyx logs job/migrate` for the migrations.

### 5.3 Private access: port-forward

During the private phase no Ingress exists, and `kubectl port-forward` takes the place of the SSH tunnel in every runbook check: signing in (C5A step 9), an upload with the CLI (C2 step 6, C5B2 step 5.5) and the acknowledge page. In a second terminal, with `KUBECONFIG` set (step 1), open it and leave it open:

```bash
kubectl -n witnyx port-forward pod/app-0 8080:8080
```

It connects inside the pod to the app's own `127.0.0.1:8080`, as the tunnel did on the server. So `http://localhost:8080` is again the address of `base-url` and of the registered redirect address (C5A step 9), with Chrome or Firefox as there. Such a request carries no forwarded headers, and only someone with the cluster's admin credentials can open one. In the first terminal:

```bash
curl -s http://127.0.0.1:8080/actuator/health
kubectl -n witnyx exec -i db-0 -c db -- psql -U witnyx_owner -d witnyx -c "SELECT seq, type, recorded_at FROM evidence_entries ORDER BY recorded_at DESC LIMIT 5"
```

Expected, as in C1 step 7: health `{"status":"UP",...}`, and two `source_snapshot` rows within a minute of the app's start.

To reach the proxy instead, with its `404` answers and body limits, forward its port, `kubectl -n witnyx port-forward pod/app-0 8081:8081`; then `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8081/actuator` prints `404`.

## 6. Upgrades and rollback

### 6.1 An upgrade

1. Take a backup first (step 8.4).
2. Build the new images (step 3.1), and load them onto every node (step 3.2).
3. Deploy the new tags:

```bash
deploy/k8s/deploy.sh lean "$CLOUD_TAG" "$OPS_TAG"
```

The migrations run while the old app keeps serving. Then the script deletes the old pod: `deploy: app-0 runs revision <old>, the StatefulSet's is <new>: deleting app-0 before the new one starts`. The old pod gets 120 seconds to stop, as compose's `stop_grace_period`, because the scheduler waits up to 90 seconds for a running job; with the jobs on and no internet it took 91 seconds when plan K1 measured it. Only then does the new pod start, so two instances never run at once. Its start may take up to 2 minutes, as compose's `start_period`. Deployed again with the same tags, the script says `deploy: app-0 is at revision <revision> already: nothing to replace` and replaces no pod.

**`OnDelete`: only the deploy replaces `app-0`.** A pod deleted for any other reason (a restart as in step 4.3, a node drained or lost) starts again at the template the last deploy applied. So never apply a file of `deploy/k8s/` by hand: the next time `app-0` started, it would run that template, without its migrations.

To read the tags that run:

```bash
kubectl -n witnyx get statefulset/app -o custom-columns='NAME:.metadata.name,IMAGES:.spec.template.spec.containers[*].image'
kubectl -n witnyx get cronjob/backup -o custom-columns='NAME:.metadata.name,IMAGE:.spec.jobTemplate.spec.template.spec.containers[*].image'
```

### 6.2 Rollback

A rollback is the same command with the previous tags, from the first line of the previous deploy, as long as the migrations allow it:

```bash
deploy/k8s/deploy.sh lean PREVIOUS_CLOUD_TAG PREVIOUS_OPS_TAG
```

- **The previous images must still be on every node.** The kubelet may remove images that no pod uses when a node's disk fills up, and a replaced node never had them. Load them again first (step 3.2, with the previous tags), and keep them in Docker on your Mac until the next upgrade has run for a while.
- **The older migrations find newer ones applied, warn, and go on**: Flyway ignores a migration newer than its code, as the C5B1 and C5B2 rollbacks say. The log, `kubectl -n witnyx logs job/migrate`, ends with `migrate: database migrations applied; exiting`.
- **Each plan's rollback notes still hold**: the C5B1 runbook's step 9 and the C5B2 runbook's step 11. Never undo a migration by hand, not even in a rollback.

### 6.3 When the migrations fail

The script stops before it touches the app, and the old version keeps running:

```text
deploy: the log of the Job migrate:
<the last 200 lines of the migrations' log>
deploy: FAILED: the migrations failed; the app was not changed
```

Read the log; `kubectl -n witnyx logs job/migrate` shows it again until the next deploy deletes the Job. Fix the cause, then build and deploy again. Never change the schema or `flyway_schema_history` by hand. It stops the same way, with the app untouched, in two other cases:

- `deploy: FAILED: the migrations' pod cannot start (ErrImageNeverPull): is witnyx-cloud:<tag> on every node? The app was not changed`: load the image (step 3.2) and deploy again. The script has deleted that Job, whose pod would otherwise wait for ever, holding its 512 MiB.
- `deploy: FAILED: the migrations did not complete in 15 minutes; the app was not changed`, after the Job's log.

If `app-0` is not ready within 3 minutes, the script stops with `deploy: FAILED: pod/app-0 is not ready after 180 s`: the new version is the one that does not start. Read `kubectl -n witnyx logs app-0 -c app`, with `--previous` after a restart (step 11), then deploy the previous tags again (step 6.2).

## 7. Administration commands and exports

Every administration line of the C2 to C5B2 runbooks, `ssh root@SERVER 'cd /opt/witnyx && docker compose ... run --rm -T ... app <command> <arguments>'`, becomes one line on your Mac:

```bash
deploy/k8s/admin.sh COMMAND ARGUMENTS
```

Such as `deploy/k8s/admin.sh tenant-create "Example GmbH"` or `deploy/k8s/admin.sh evidence-check`. The arguments go from your shell straight to the command, so quote them as for any command on your Mac: no `ssh '...'` surrounds them.

1. The script reads the image of the StatefulSet `app`, so the command runs the version the last deploy applied. Before the first deploy it stops: `admin: FAILED: no StatefulSet app in the namespace witnyx: deploy first (deploy/k8s/deploy.sh)`.
2. It makes a pod `admin-<random>` from `deploy/k8s/jobs/admin.yaml`, whose container runs the command in the admin profile as the application role, with the five secrets blank and alerts off, as compose's administration lines do. The pod has the app's read-only root, `/tmp`, memory limit (2 GiB) and settings. It runs on `app-0`'s node, with the artefacts read-only, because their volume attaches to one node at a time.
3. The command's output, its standard output and standard error together, goes to standard output, so `awk '$1 == "key" ...'` picks a value out as in the C2 runbook. The script's own lines go to standard error, first `admin: <command> in the pod admin-<random> (witnyx-cloud:<tag>)`.
4. It deletes the pod, also on failure or Ctrl-C, and exits with the command's status: 0 done, 1 refused or not found, 2 usage.

A command takes about 5 seconds, most of it the JVM's start.

**Exports.** A command that writes a file under `/exports`, such as `dossier-export`, needs `ADMIN_EXPORT_TO`: an existing private folder on your Mac that does not hold a file of that name yet. `EXPORTS-DIR` stands for it, in place of the C4 runbook's `/opt/witnyx/exports`; make it once, outside the checkouts, with `mkdir -m 700 EXPORTS-DIR`. Then, for C4 step 4's export:

```bash
ADMIN_EXPORT_TO=EXPORTS-DIR deploy/k8s/admin.sh dossier-export TENANT-ID service SERVICE-ID 2026-11-01T00:00:00Z 2026-12-01T00:00:00Z /exports/shop-api-2026-11.zip
```

Expected, after the command's own lines: `admin: copied /exports/shop-api-2026-11.zip to <folder>/shop-api-2026-11.zip`. The copy has mode 0600, as the command writes it: a dossier holds a tenant's names and SBOMs. Without `ADMIN_EXPORT_TO` the pod has no `/exports`, and the script refuses before anything runs: `admin: FAILED: an argument names a file in /exports: set ADMIN_EXPORT_TO=DIR to get it`. For a name that is there already: `admin: FAILED: ADMIN_EXPORT_TO already holds a file of the name the command would write: nothing was run`. The rest of the C4 runbook, the handover included, holds as written.

**The arguments are in the pod's spec** while the pod exists, and so in the cluster's datastore: for `identity-create`, a person's name and email address. After the pod is deleted, they stay in the datastore's old rows until k3s compacts it, once a thousand newer changes exist: about half an hour on k3d. With its one server, the Hetzner cluster keeps its datastore in SQLite on that server and takes no snapshots of it (plan K3, ruling R5). The script deletes the pod at the end. If it could not, it says `admin: FAILED: the pod <pod> is still there: kubectl -n witnyx delete pod <pod>`: run that line. Such a pod also ends by itself after 6 hours. An argument may not hold a control character or a line break, and every `$` in it is doubled, so Kubernetes never puts a variable's value in place of `$(NAME)`.

**Memory on `app-0`'s node.** The admin pod requests 512 MiB, beside `app-0`'s 2,304 MiB on the same node, and may use up to its 2 GiB limit; so it fits beside `app-0` on a CX23 worker (step 10). If the node runs short of memory, the admin pod goes first, never `app-0`: the kubelet evicts first the pod furthest above its request, and `app-0` requests all it may use; the kernel also rates the admin command's out-of-memory score above the app's (936 against 742, measured when plan K1 was written). A command stopped that way ends with a failure: read its output before you run it again. A node without 512 MiB free stops the script after 5 minutes: `admin: FAILED: the command has not started after 5 minutes: <the scheduler's reason>`.

## 8. The backup and the three daily checks

Four CronJobs take the place of the host's cron jobs of C1 step 9.4, C2 step 8.2 and C3 step 8. Each runs in UTC, never twice at once, and a failed run is not tried again: it stays a failed Job until you look at it.

| CronJob | When (UTC) | What | Stopped after |
|---|---|---|---|
| `backup` | 02:30 | C2 step 9's `backup.sh`: the dump with its row counts, then the new artefacts, to the storage under another account (C1 step 9) | 4 hours |
| `freshness` | 08:00 | C1 step 9.3's check: every source has a valid snapshot less than 7 hours old and, once expected, every chain is anchored | 10 minutes |
| `ledger-check` | 08:05 | C2 step 8.2's check: the ledger's sources, its builder and its log | 10 minutes |
| `radar-check` | 08:10 | C3 step 8's `c3-check.sh`: the radar ran in the last 2 hours, remediation keeps up, and the radar, the alerts and the acknowledge page logged no `ERROR` line in the last 24 hours; with alerts on, also the findings nobody was alerted about, the alerts that used up their attempts, and the refused deliveries | 10 minutes |

Each runs the script of its name in the image `witnyx-ops`: the database's own pinned image, with `rsync`, the SSH client and `curl`. Each connects to the database as its owner with `db-owner`, where the checks used the database's local socket under compose. `ledger-check` and `radar-check` read the app's log through the Kubernetes API, each with an account of its own that may read the log of `app-0` and nothing else; a check that cannot read the log stops with one `FAILED` line. They print the lines of the C1, C2 and C3 runbooks, such as `backup: witnyx-<time> copied`, `freshness: <source> has a valid snapshot less than 7 hours old`, `ledger: the builder is at system entry <n> of <n>` and `radar: <n> WARN lines from the radar and the alerts in the last 24 hours`, and a `FAILED` line for each problem.

### 8.1 The storage's key for the cluster (owner, once)

The backup sends to the storage of C1 step 9.1, held under another account than the cluster. The cluster's backup gets a key of its own, made on your Mac:

```bash
ssh-keygen -t ed25519 -N "" -C witnyx-cluster-backup -f "$HOME/.ssh/witnyx-backup"
cat "$HOME/.ssh/witnyx-backup.pub"
```

Add the printed public key to the storage account, as its provider describes. Then record the storage's host key in a file of its own, and make the folders:

```bash
ssh -p 23 -i "$HOME/.ssh/witnyx-backup" -o UserKnownHostsFile="$HOME/.ssh/witnyx-backup.known_hosts" -o StrictHostKeyChecking=accept-new BACKUP-USER@BACKUP-HOST mkdir -p witnyx/db witnyx/artefacts/sha256
```

`BACKUP-USER@BACKUP-HOST` and port `23` are placeholders, as in C1 step 9.1: put in the storage's values, here, in step 9, and in `secrets.env` as `BACKUP_DESTINATION` and `BACKUP_PORT`. Then make `backup-target` with the two files (step 4.2). The host key file holds the storage's key alone, in the `[host]:port` form that `ssh` writes for a port other than 22. Both files stay in `$HOME/.ssh`, never in `SETTINGS-DIR`. Not run when plan K1 was written; the local run does the same against its own SSH server.

### 8.2 The backup and its volume

The backup runs on `app-0`'s node, because the artefacts volume attaches to one server at a time; it mounts `artefacts-app-0` read-only. While `app-0` does not run, the backup's pod waits, and the run fails at its 4 hours. Without `backup-target` the pod cannot start, and the run fails the same way. The dumps stay 7 days on the volume `backups`, which is kept like the others, so the legal pages' "the server keeps its dumps for 7 days" holds on the cluster too. The storage keeps every dump: prune old ones there by hand if space runs short, never the artefacts (C1 step 9.2).

### 8.3 Read the runs every day

Until an alerting service is chosen, nothing else reports a failure, so read the runs every day:

```bash
kubectl -n witnyx get cronjobs -o custom-columns='NAME:.metadata.name,SCHEDULE:.spec.schedule,LAST-RUN:.status.lastScheduleTime,LAST-SUCCESS:.status.lastSuccessfulTime'
kubectl -n witnyx get jobs -o custom-columns='NAME:.metadata.name,STARTED:.status.startTime,SUCCEEDED:.status.succeeded,FAILED:.status.failed'
```

Expected, once each one's time of day has passed: its `LAST-SUCCESS` a little after its `LAST-RUN`, both less than a day old, and each run's Job with `1` under `SUCCEEDED`; the list also holds the deploy's `migrate`. A failed run shows `1` under `FAILED`. The last 3 succeeded and the last 5 failed runs of each CronJob are kept. Read a run's lines, naming the container after its CronJob (`backup`, `freshness`, `ledger-check` or `radar-check`):

```bash
kubectl -n witnyx logs job/JOB-NAME -c backup
```

A run whose pod never started has no log: `kubectl -n witnyx describe job JOB-NAME` gives the reason, such as its deadline, and the events of `kubectl -n witnyx get events` say what held the pod (no `backup-target`, no `app-0`, no room on the node).

### 8.4 A backup by hand

Before an upgrade (step 6.1), and once after step 8.1 to try the storage:

```bash
kubectl -n witnyx create job --from=cronjob/backup backup-by-hand
until kubectl -n witnyx get job backup-by-hand -o jsonpath='{.status.succeeded}{.status.failed}' | grep -q 1; do sleep 10; done
kubectl -n witnyx logs job/backup-by-hand -c backup
kubectl -n witnyx delete job backup-by-hand
```

Expected: `job.batch/backup-by-hand created`; the second line returns once the run has ended, at most 4 hours later; the log ends with `backup: witnyx-<time> copied`. Do not start one near 02:30 UTC, beside the night's run.

### 8.5 The checks' settings

The checks take their settings from the environment, with the defaults of their runbooks:

| CronJob | Setting | Default | When to change it |
|---|---|---|---|
| `freshness` | `SOURCES` | `enisa-kev cisa-kev` | When `witnyx.archiver.sources` gains or renames a source (C1 step 9.3) |
| `freshness` | `ANCHORS_EXPECTED` | `no` | `yes` once a timestamp provider is configured and the first anchor exists (C1 step 9.3) |
| `ledger-check` | `DAILY_SOURCES` | `kev-history` | When C2 step 8.2 says to add `osv` and `euvd` |
| `radar-check` | `ALERTS` | `off` | `on` once alerts are enabled (C3 step 5.6) |
| `radar-check` | `MAX_ATTEMPTS` | `24` | Always equal to `witnyx.alerts.max-attempts` |
| `radar-check` | `PRODUCTION` | `'production'` | When `witnyx.ledger.production-environments` names more, as an SQL list such as `'production', 'production-eu'` |

Under compose you edited the line in the script on the server. Here you add the variable, as a literal, to the `env` of that CronJob's container in `deploy/k8s/base/ops.yaml`: C3 step 5.6's "change `ALERTS=off` to `ALERTS=on`" becomes `- name: ALERTS` with `value: "on"` in the container `radar-check`, and C1 step 9.3's `ANCHORS_EXPECTED=yes` becomes `- name: ANCHORS_EXPECTED` with `value: "yes"` in the container `freshness`. Then run `mvn -o -q verify`, commit, and deploy again with the tags that run (step 6.1); the next run reads it. To try it at once, run the check by hand as step 8.4 runs the backup, with `cronjob/radar-check` (or the check's own name), a Job named after it, and its container in `-c`.

## 9. The restore drill

Do it once after the first backup has reached the storage, then every three months (C1 step 9.5). It runs on your Mac against the cluster. It restores a dump from the storage into a namespace of its own, `witnyx-drill`, on a new volume with throwaway passwords. It runs the five checks of C2 step 9.1, then deletes the namespace and its volume. It needs the storage class, so a deploy first, and free disk on your Mac about the size of the artefacts, which it checks on the Mac.

Fill in `BACKUP-USER@BACKUP-HOST` and the port as in step 8.1. Then copy the newest dump, its counts and the artefacts into a private temporary folder, and run the drill:

```bash
cd CLOUD-CHECKOUT
DEST=BACKUP-USER@BACKUP-HOST
DEST_SSH="ssh -p 23 -i $HOME/.ssh/witnyx-backup -o UserKnownHostsFile=$HOME/.ssh/witnyx-backup.known_hosts -o StrictHostKeyChecking=yes"
DRILL=$(mktemp -d "${TMPDIR:-/tmp}/witnyx-drill.XXXXXX")
DUMP=$(rsync --list-only -e "$DEST_SSH" "$DEST:witnyx/db/" | awk '{print $NF}' | grep '^witnyx-.*\.dump$' | sort | tail -n 1)
rsync -a -e "$DEST_SSH" "$DEST:witnyx/db/$DUMP" "$DRILL/"
rsync -a -e "$DEST_SSH" "$DEST:witnyx/db/${DUMP%.dump}.counts" "$DRILL/"
mkdir "$DRILL/artefacts"
rsync -a -e "$DEST_SSH" "$DEST:witnyx/artefacts/sha256/" "$DRILL/artefacts/sha256/"
deploy/k8s/restore-drill.sh "$DRILL/$DUMP" "$DRILL/${DUMP%.dump}.counts" "$DRILL/artefacts"
rm -rf "$DRILL"
```

`mktemp -d` makes a folder only you can read. The dump holds the tenants' data and people's names and addresses, so the last line deletes the copy, whatever the result. The copying was not run when plan K1 was written; the local run fetches from its own SSH server.

Expected, in order: `restore-drill: made the namespace witnyx-drill`, kubectl's lines for the six policies and the database's three objects, `restore-drill: restored witnyx-<time>.dump`, then the five checks:

```text
counts match: evidence_chains <n> evidence_entries <n> anchors <n> anchor_leaves <n> tenants <n> ...
chains check out
row-level security is on
definer functions belong to witnyx_definer
artefacts check out
```

and last, after a failed check too, `restore-drill: deleted the namespace witnyx-drill and its 1 volume(s)`. The drill exits 0 only when all five checks pass and its clean-up leaves nothing behind. It stops at the first that fails, with its `FAILED` line, such as `restore-drill: FAILED: counts differ: <the restored copy's counts>`.

What it keeps to:

- Before the database starts, it puts every network policy of the base into its namespace, and stops unless the three that close the database are there. No pod of the cluster can then reach the restored copy; the drill reaches it only through `kubectl exec`.
- It refuses a namespace that exists, `restore-drill: FAILED: the namespace witnyx-drill exists: the drill makes its own and deletes only that one`, and the service's own. It deletes only the namespace it made. If a step of its clean-up fails, a read or a change, it prints one `FAILED` line for each thing it leaves, naming it and the `kubectl` command that finishes it, in place of the `deleted` line, and exits 1 even after five passing checks.
- Its volume is a new one of the class `witnyx-retain`: on Hetzner, a 10 GB cloud volume for as long as the drill runs. The drill sets it to be deleted with its claim before it deletes the namespace. A volume still set to keep its data keeps it after `kubectl delete pv` too, so the line for such a volume names the `kubectl patch` that sets it to `Delete`.

**A real restore**, into the service's own namespace, is `deploy/k8s/restore.sh` (its steps on a server come with plan M5), after the drill has passed on the same dump. It works only where `deploy.sh` has run, because on a new namespace the deploy puts the policies in the same apply as the empty database, and the restored data must never sit in a database without them. It stops the app and restores into a new, empty database, on a new volume, and keeps the old one.

## 10. A node that fails

If the app's node fails, `app-0` and its volume stay bound to it until the node is gone: the StatefulSet never starts a second `app-0` while the first may still run, and a volume attaches to one server at a time. The same holds for `db-0` and its node.

- **The server is gone.** When the server is deleted, Hetzner's cloud controller removes its node, and the pods start on the other worker, where their volumes attach. Load the images onto a replacement node before a pod can move there (step 3.2).
- **The server is only unreachable.** First confirm in the Hetzner console that it is off, and power it off there if it is not. Only then force-delete its pods, so they start on the other worker:

```bash
kubectl -n witnyx delete pod app-0 --grace-period=0 --force
```

Do the same for `db-0` if it ran there. Never force-delete a pod whose server may still run: two application instances could then write at once.

**After a node is replaced**, look where the pods run. `db-0` prefers a node without `app-0`, so that `app-0`'s node keeps room for the backup and the admin pods (the table below), but the scheduler places a pod only when it starts, and with one worker left both started there:

```bash
kubectl -n witnyx get pods -o wide
```

If `db-0` shows the same `NODE` as `app-0`, delete it once, `kubectl -n witnyx delete pod db-0`, and it starts on the new node. That costs a short restart of the database, whose volume moves to the other server with it: until `db-0` is ready again, the app's requests and jobs that need the database fail. Not run when plan K1 was written.

**Does one worker hold everything?** No. Plan K1 measured it on the local k3s (ruling R18). The scheduler counts the requests; the working sets add up to about 420 MiB.

| Pod | Memory requested / limit | Working set measured | Where it runs |
|---|---|---|---|
| `app-0`: `app` and `proxy` | 2,048 + 256 MiB, each its limit | 340 to 381 MiB, and 11 to 17 MiB | its node |
| `db-0` | 1,024 MiB, its limit | 33 to 78 MiB | any node |
| k3s's CoreDNS and metrics-server | 70 MiB each | not measured | any node |
| the Job `migrate`, during a deploy | 512 MiB, its limit | 189 MiB at its peak | any node |
| the CronJob `backup`, at 02:30 UTC | 256 MiB, its limit | not measured | `app-0`'s node |
| an admin pod | 512 MiB, limit 2 GiB | not measured | `app-0`'s node |
| each of the three checks, 08:00 to 08:10 UTC | 256 MiB, its limit | not measured | any node |

The local run printed these sums in its `memory` step while the website and docs pods still ran (64 MiB each); plan M5 measures again for one server:

```text
local: memory: requests 3456 MiB for the service and 140 MiB for k3s's own pods: 3596 MiB; 4108 MiB with a deploy's migrations, 3852 MiB with the nightly backup, 4108 MiB with an admin command; one CX23 allocates about 3584 MiB
local: ok: memory: every container is under its limit, and the requests do not all fit one CX23: a lost worker means downtime until it is replaced (ruling R18)
```

So the steady 3,596 MiB is already more than the about 3,584 MiB a CX23 leaves for pods, and a deploy's migrations, the backup and an admin command, the last two bound to `app-0`'s node, would wait unscheduled. On two workers it fits: `app-0` with an admin pod, the backup and k3s's two pods ask for 3,340 MiB on one node, and `db-0` with the migrations and a daily check for 1,792 MiB on the other. So with two CX23 workers, a lost worker means downtime until it is replaced. Not run when plan K1 was written.

## 11. What differs from compose

The commands of the C1 to C5B2 runbooks, in their cluster form:

| Under compose, on the server | On the cluster, from your Mac |
|---|---|
| `docker compose ... run --rm -T ... app COMMAND ARGUMENTS` | `deploy/k8s/admin.sh COMMAND ARGUMENTS` (step 7) |
| `docker compose ... exec -T db psql -U witnyx_owner -d witnyx ...` | `kubectl -n witnyx exec -i db-0 -c db -- psql -U witnyx_owner -d witnyx ...` |
| `docker compose ... logs app`, `logs proxy`, `logs migrate` | `kubectl -n witnyx logs app-0 -c app`, `kubectl -n witnyx logs app-0 -c proxy`, `kubectl -n witnyx logs job/migrate` |
| `docker compose ... ps -a` | `kubectl -n witnyx get pods` |
| `up -d app` after a change of `deploy/.env` or `deploy/config/` | `deploy/k8s/secrets.sh` again, then `kubectl -n witnyx delete pod app-0` (step 4.3) |
| The SSH tunnel, `ssh -N -L 8080:127.0.0.1:8080 root@SERVER` | `kubectl -n witnyx port-forward pod/app-0 8080:8080` (step 5.3) |
| `docker save` into `docker load` over SSH, and `APP_VERSION` in `deploy/.env` | `deploy/k8s/load-images.sh` (step 3.2), and the two tags of `deploy/k8s/deploy.sh` (step 5) |
| `backup.sh`, `freshness.sh`, `ledger-check.sh` and `c3-check.sh` in the host's cron, read with `journalctl` | the four CronJobs, read as in step 8.3 |
| The restore drill in a second compose project on the server | `deploy/k8s/restore-drill.sh` from your Mac (step 9) |

And what behaves otherwise:

- **A start that fails restarts the container.** The startup probe allows 2 minutes, as compose's `start_period`, and then the kubelet restarts the `app` container, where compose only marked it unhealthy. There is no liveness probe: a running app is never restarted for a failed check, which would kill a running job.
- **The app's defaults fetch the public feeds at its start**, on the cluster as under compose. The local run turns the scheduled jobs off in its own `application.yml`.
- **A tightened network policy does not cut a connection already open.** Traefik kept idle connections for about 90 seconds. After changing a policy, restart the pods it should cut off.
- **The policies let Traefik in by its pods' label** `app.kubernetes.io/name: traefik`, in the namespace `kube-system`, where k3s and the Terraform module run it. A cluster that runs Traefik elsewhere changes `deploy/k8s/base/network-policies.yaml`.
- **The proxy runs the reviewed Caddyfile with its two Kubernetes hooks set.** It believes `X-Forwarded-For` only from the pod range, where Traefik's pods are (step 0), and sends the app one address, the client's. The app believes forwarded headers from `127.0.0.1/32` alone, the proxy in its pod, where under compose it is `172.31.255.2/32`. Under compose both hooks stay empty. Traefik's `X-Forwarded-Host` and `X-Forwarded-Proto` reach the app too, so Traefik must keep its default of not believing a visitor's own forwarded headers, and plan K4's Ingress for the app matches `app.witnyx.dev` exactly.
- **Of the proxy's two port settings, only `net.ipv4.ip_local_port_range` is set.** The kubelet refuses `net.ipv4.tcp_tw_reuse`, and it is not needed: the proxy reaches the app on loopback, where the kernel's default already reuses ports.
- **The proxy's contact address is `unused@example.invalid`.** Caddy refuses an empty one, and a site address that starts with `http://` never asks for a certificate.
- **The database's root file system is read-only**, which compose's is not. Each start after the first logs a harmless `chmod` warning (`Operation not permitted`) from its entrypoint.
- **The three daily checks connect over the network** as the owner, with `db-owner`, instead of the local socket, and `ledger-check` and `radar-check` read the app's log through the Kubernetes API instead of `docker compose logs`. A check that cannot read the log stops with one `FAILED` line, where the C3 runbook's script counted a failed read as no radar summary line. Through `pods/log` they read only the newest log file of the running `app` container, at most 10 MiB, where `docker compose logs` read the rotated files too, so on a busy day a check of the last 24 hours can miss the lines already rotated out.
- **The kubelet rotates each container's log.** Its defaults, 5 files of 10 MiB, keep the same 50 MB as compose's `max-size` and `max-file`; `deploy/k8s/cluster-check.sh` checks that every node keeps them (step 12.1). No access log runs anywhere, Traefik's included.
- **Every Service is IPv4 only, and none opens a node's port.** The app's port 8080 is on no Service. Until plan M5's Ingress, only port-forward reaches it.
- **Hetzner's server backups stay off** (spec section 6.8): the volumes and the nightly backup hold everything.

## 12. The cluster at Hetzner

The cluster is made from a private repository, not from this one. The clean-slate spec (sections 5 and 6.2) puts the service on one server, made from `witnyx/infra`:

- plan M2 builds `witnyx/infra`: the module, the root configuration and its runbook (create, check, rotate, scale out, destroy). You alone apply it.
- plan M5 writes the steps that put this service onto that server, with the `lean` overlay, in place of this step.

The old layout's step 12 (three servers, a load balancer, `deploy/cluster/`, `known-hosts.sh` and `encrypt-secrets.sh`) stays in the archived source that `docs/HISTORY.md` names. Run none of it.

### 12.1 The read-only check

`deploy/k8s/cluster-check.sh` reads a cluster through `kubectl get` alone. Its values are the one server's (plan M5): one node, no `NoSchedule` taint, the pod range 10.42.0.0/24, no PROXY protocol or forwarded headers on Traefik. On a cluster that passes, it prints these lines, in this order:

```text
cluster-check: the API server is ready: ok
cluster-check: 1 node, the control plane, Ready: ok
cluster-check: every kubelet is v1.36.6+k3s1: ok
cluster-check: the control plane carries no NoSchedule taint: ok
cluster-check: the node's pod range is 10.42.0.0/24: ok
cluster-check: every kubelet keeps 5 log files of 10Mi per container: ok
cluster-check: every kubelet collects images from 85 percent of its disk down to 80: ok
cluster-check: k3s runs with secrets-encryption and the secretbox provider, at the stage start or reencrypt_finished: ok
cluster-check: Traefik runs in kube-system, Ready, without hostNetwork: ok
cluster-check: Traefik takes no PROXY protocol and no forwarded headers, and writes no access log: ok
cluster-check: Traefik's Service is ClusterIP, and its pods take ports 80 and 443 on the node: ok
cluster-check: the CSI driver csi.hetzner.cloud is installed: ok
cluster-check: the class witnyx-retain provisions with csi.hetzner.cloud and Retain: ok
```

### 12.2 What an agent may run on the cluster

An agent works on the real cluster only within the first two of these three lists. Everything else on the cluster or its nodes is yours alone, `node_ssh` among it.

- **Reads an agent may run on the real cluster:** `deploy/k8s/cluster-check.sh`, and `kubectl get`, `kubectl describe`, `kubectl top` and `kubectl logs` of anything but a Secret.
- **Changes an agent may run only when you approved that very command:** `deploy/k8s/load-images.sh`, `deploy/k8s/deploy.sh` and `deploy/k8s/admin.sh`. Approve each command as it will run, with its arguments: an approval is for that one command, never for the next one or a step.
- **Never by an agent:** `terraform plan`, `apply`, `destroy` and `import`, and `hcloud`; `deploy/k8s/secrets.sh`, `deploy/k8s/restore.sh` and `deploy/k8s/restore-drill.sh`; `kubectl delete`, `kubectl patch`, `kubectl exec`, `kubectl edit` and `kubectl apply`; `crictl` and `ctr`; and anything that reads the Hetzner token, `deploy/k8s/secrets.env`, a Secret, the Terraform state or the k3s tokens.

So an agent never sees, types or prints the Hetzner token, `secrets.env`, a Secret's data, the Terraform state or the k3s tokens, never deletes a volume or a claim, and never uses the Kubernetes MCP tools.

## Never

- Never point `KUBECONFIG` at `$HOME/.kube/config`, and never run a `kubectl` line of this runbook in a terminal without `KUBECONFIG` set (step 1). Never let an agent use the Kubernetes MCP tools on this cluster.
- Never run k3d without `KUBECONFIG` set to the cluster's own file and `HOME` set to a throwaway folder: `k3d cluster delete` rewrites the file `KUBECONFIG` names, or `$HOME/.kube/config` when it is unset (step 1).
- Never `kubectl apply -k`, and never apply a file of `deploy/k8s/` by hand: `deploy.sh` renders with `--load-restrictor LoadRestrictionsNone` and applies the app only after the migrations (steps 5 and 6.1).
- Never give `app` a second replica, another update strategy, a liveness probe or a Deployment, and never run the application image beside `app-0` except as the Job `migrate` or an admin pod: the one instance holds the sessions, the locks and the caches in memory.
- Never delete a volume claim or a volume of the service, never set their reclaim policy to `Delete`, and never delete the namespace `witnyx`: the evidence lives on them. Only the restore drill deletes volumes, and only those bound to the claims it made; and you, a volume a restore kept, once you have checked the restored data. `restore.sh` deletes the claim `data-db-0` and keeps its volume.
- Never print a Secret (`kubectl get secret -o yaml` or `-o jsonpath`), never apply one client-side, never put a password, a key or `secrets.env` in `SETTINGS-DIR`, and never let an agent read or print `deploy/k8s/secrets.env`.
- Never change `DB_OWNER_PASSWORD` or `DB_APP_PASSWORD` in `secrets.env` without changing it in the database first (step 4.3).
- Never give `db-owner` to a pod other than `db`, `migrate` and the four ops jobs, nor `app-secrets` to one other than `app`.
- Never remove or loosen a network policy, and never let the proxy believe forwarded headers from anything but the cluster's pod range.
- Never add an Ingress, a `NodePort` or a `LoadBalancer` Service for the service before plan M5 and its conditions, and never put the app's port 8080 on a Service.
- Never let Traefik believe a visitor's forwarded headers, and never turn its access log on.
- Never push the private images to a registry.
- Never run the restore drill in the service's namespace, and never leave its copy of the data on your Mac (step 9).
- Never force-delete `app-0` or `db-0` while their server may still run (step 10).
- Everything under "Never" in `c1-runbook.md`, `c2-runbook.md`, `c3-runbook.md`, `c4-runbook.md`, `c5a-runbook.md`, `c5b1-runbook.md` and `c5b2-runbook.md` still holds, except where it names compose's own commands, files or volumes.
