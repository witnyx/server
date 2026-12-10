# The hosted service's runbooks (history)

These runbooks are how the hosted service at witnyx.dev was planned to run, one plan at a time, before this repository became public. They are not supported for self-hosting: to run your own server, follow [docs/self-host.md](../self-host.md). They stay here as history, at these paths, because comments in the code cite them and tests such as `DeploymentFilesTest` read them.

The plans, in their order:

1. [C1](c1-runbook.md): the archiver and the anchors.
2. [C2](c2-runbook.md): tenants, uploads and the ledger.
3. [C3](c3-runbook.md): the radar, alerts and remediation.
4. [C4](c4-runbook.md): checking the evidence, and exporting a dossier.
5. [C5A](c5a-runbook.md): sign-in and the web app.
6. [C5B1](c5b1-runbook.md): the public host.
7. [C5B2](c5b2-runbook.md): the monthly summary, the legal pages and the private beta.
8. [K1](k8s-runbook.md): the same service on a k3s cluster (plans K1 to K3).
9. [M7](sign-up-runbook.md): self-service sign-up.

What to keep in mind when reading one:

- `ssh root@SERVER` and `/opt/witnyx` are the hosted service's server and folder, not yours.
- Image names, image labels (for example `com.witnyx.cloud-commit`), build commands and Compose steps are as of each plan. `compose.yaml` now pulls `ghcr.io/witnyx/server`, so a runbook's `APP_VERSION=c4`, with the local image `witnyx-cloud:c4` that runbook built, no longer works as written.
- `witnyx upload` now needs your server's address, with `--api-url` or `WITNYX_API_URL` (plan M9a). The runbooks' upload lines were written when the tool had a default address, and give none.
