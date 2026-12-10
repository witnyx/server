# Runbook: check the evidence, export a dossier and hand it over (plan C4)

> History: this runbook is how the hosted service at witnyx.dev was planned to run (plan C4). It is not the guide for your own server: see [docs/self-host.md](../self-host.md). Its commands, names and counts are as of that plan; the code and its tests are the reference.

The owner does these steps; an agent may prepare commands but never creates accounts, pays, enters credentials, or hands a dossier to anyone. They follow `c3-runbook.md` on the same server, with the same paths and names: one VM, exactly one application instance (C1 ruling 13).

`CLOUD-CHECKOUT` stands for your checkout of this repository on your Mac, and `WITNYX-CHECKOUT` for your checkout of `witnyx/witnyx`, from which the image build takes the core library (C2 step 3).

The dossier format is described in `docs/formats/dossier-v1.md`. It is not yet published (ruling 18); this runbook is the owner's guide.

## 0. Decisions needed first

| Decision | Reference | Default if undecided |
|---|---|---|
| Which timestamp providers the service uses, and where each publishes its root certificates (step 6). This list, never the dossier's `anchor.txt` files, is what a reader checks a dossier against | C1 step 5, ruling 13 | A dossier can be checked only against certificates it ships itself: `verify.sh` exits 3, and nobody can tell who signed. Choose the providers and fill in step 6 before the first dossier leaves the house |
| How a reader can tell that a dossier was made by the service (origin binding): either a published, append-only list of the anchor roots (id, gen-time, root, provider, qualified: hashes only), against which a reader can refuse an anchor the service did not make, or a service signature over `SHA256SUMS` and the `export` entry. Today nothing in a dossier shows who made it: whoever holds one can rewrite entries and have them timestamped again | step 5, step 6 | Needed before the first dossier is handed to anyone. Until it exists, every handover goes with the owner's confirmation of the zip's SHA-256 and its `export` entry (step 5) |
| Who at a tenant may receive that tenant's dossier, and over which channel | step 5 | Nobody: no dossier is handed over |
| The date by which the owner re-checks the providers' certificates (ruling 16) | step 10 | The reminder date in step 10 |

## 1. What C4 adds

- **No migration.** The database does not change. The image holds new code only.
- **A new evidence entry type, `export`.** Each dossier export appends one `export` entry to the tenant's chain. It names the scope, the chain head the dossier describes and the hash of the dossier's `SHA256SUMS`. It is the only thing C4 writes.
- **`evidence-check`.** An administration command that re-checks every chain, every anchor and every timestamp token in the store (step 3).
- **`dossier-export`.** An administration command that writes one tenant's dossier as a zip file (step 4).
- **`verify.sh`.** A script inside every dossier that anyone can run with a POSIX shell and OpenSSL 3 (step 6).
- **Nothing public.** No new port, no new secret, no new setting. `compose.yaml` gains only three comment lines that document the export command.

## 2. Upgrade to C4

Take a backup first:

```bash
ssh root@SERVER /opt/witnyx/backup.sh
```

Build the image with the script, as in C2 step 3, and tag it `c4`:

```bash
cd CLOUD-CHECKOUT
IMAGE_TAG=witnyx-cloud:c4 WITNYX_CORE_REPO=WITNYX-CHECKOUT deploy/build-image.sh
docker image inspect --format '{{ index .Config.Labels "com.witnyx.core-commit" }}' witnyx-cloud:c4
docker save witnyx-cloud:c4 | gzip | ssh root@SERVER 'gunzip | docker load'
```

Expected: `build-image: built witnyx-cloud:c4 with the core at <commit>`, and the `inspect` line prints the same commit as `cat .github/core-ref`. If it does not, do not copy the image.

Copy `compose.yaml` (only comments changed), set the version and restart the app. Nothing else restarts:

```bash
scp compose.yaml root@SERVER:/opt/witnyx/
ssh root@SERVER 'cd /opt/witnyx && sed -i "s/^APP_VERSION=.*/APP_VERSION=c4/" deploy/.env && docker compose --env-file deploy/.env up -d app && docker compose --env-file deploy/.env ps -a'
```

Expected: `migrate` exited with code 0 (it found nothing to apply), `app` is `running` with image `witnyx-cloud:c4`, and health is `UP` (C1 step 7). The first start also runs the archiver once, as after every restart.

Then run `evidence-check` once (step 3). It is the check that the upgrade changed nothing in the store.

## 3. `evidence-check`

The check reads the whole evidence store: every chain, every anchor (its leaves against the entries, its root, its token). It writes nothing. Run it:
- right after the upgrade,
- once a week (put a repeating entry in your calendar),
- and before every export (step 4).

Like every administration command (C2 step 4), it runs in a one-shot container of `app`. The line blanks the secrets (four in plan C4, five since plan C5A) and sets `-e WITNYX_ALERTS_ENABLED=false`:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app evidence-check'; echo "exit $?"
```

What each output line means:
- `chain <id> intact <entries>`: that chain's entries link, each to the one before, from the first to the last. One line per chain: the system chain and one per tenant.
- `chain <id> BROKEN at <seq>: <problem>`: the chain does not link at that seq. The entry there, or one before it, was changed, removed or inserted.
- `anchor <id> FAILED: <problem>`: that anchor does not hold. The problem is one of: `leaves do not give the root`, `leaf entry missing`, `leaf hash mismatch`, `token missing`, `token unreadable`, `imprint mismatch`, `gen time mismatch`, `signature invalid`, `certificate chain missing`, `certificate not trusted`.
- `evidence ok: <chains> chains, <anchors> anchors`, exit 0: everything held.
- `evidence FAILED: <n> problems`, exit 1: at least one chain or anchor failed. `<n>` counts broken chains plus failed anchors.

Any other non-zero exit, with a stack trace, means the check could not read something (the database, or a file of the artefact store). That is a failure to investigate too: check disk space, and that the `artefacts` volume is mounted (C1 step 7).

**If the check fails:**
1. Stop exporting. A dossier made from a store that does not check would carry the damage, or fail `verify.sh` at the reader.
2. Keep the database as it is. Do not restart anything on purpose, and never "fix" a row: the triggers refuse changes, and an edit through the owner role would only add a second break.
3. Take a copy now, before anything else changes: `ssh root@SERVER /opt/witnyx/backup.sh`. Keep that copy apart from the nightly ones (do not let it be overwritten).
4. Compare with the last backup: restore it, and run `evidence-check` on the restored copy, the same way. Since plan C5B1 a second compose project on this server cannot run `app`, so it cannot run `evidence-check` either (C5B1 runbook, step 2.3): restore the backup with the drill of C1 step 9 on another server and run `evidence-check` there. On this server, the drill's checks of C2 step 9.1, which need only `db`, still compare the restored chains and counts. If the backup checks and the live store does not, the damage came after the backup. The first `BROKEN at <seq>` or `FAILED` line is where to look.
5. Write down the output, the time and what you did. Do not hand over any dossier until the cause is known.

The weekly check cannot see damage in the hour it happens. It finds it at the next run.

## 4. Export a dossier

A dossier is one tenant's record for one service and period, or for one vulnerability. One tenant per dossier, always. The service writes the zip with an administration command and appends the `export` entry to the tenant's chain.

**Before you export:**
1. Run `evidence-check` (step 3). It must print `evidence ok`.
2. Wait. The newest events are timestamped only at the next anchor, which runs hourly at :20. If the dossier's last event is younger than that, `verify.sh` will say some entries are "not yet timestamped" (exit 4). Check the latest anchor after the event (the `gen_time` must be later than the event):

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx' <<'SQL'
SELECT id, gen_time, provider, qualified FROM anchors ORDER BY id DESC LIMIT 3;
SQL
```

### 4.1 The folder for the files

Make it once, on the server. The image runs as user and group 10001 (`USER 10001:10001` in the `Dockerfile`), and the one-shot container writes the zip there as that user, so the folder must belong to it. Only that user and root may read it, because a dossier holds people's names and a tenant's SBOMs:

```bash
ssh root@SERVER 'mkdir -p /opt/witnyx/exports && chown 10001:10001 /opt/witnyx/exports && chmod 700 /opt/witnyx/exports && ls -ldn /opt/witnyx/exports'
```

Expected: `drwx------ 2 10001 10001 ... /opt/witnyx/exports`. The nightly backup does not copy this folder, and nothing should stay in it (step 5).

### 4.2 The two command forms

Both lines bind the folder into the one-shot container with `-v /opt/witnyx/exports:/exports`. The file must be a new file at an absolute path ending `.zip`: the command never overwrites. Times are UTC, as `2026-11-01T00:00:00Z` (milliseconds may follow the seconds). The service's id and the tenant's id come from the lookup of C2 step 4. The examples use made-up ids.

One service and a period: `from` must be before `to`, and `to` not after now:

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -v /opt/witnyx/exports:/exports -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app dossier-export 5b0f3c1e-7a42-4d9b-8e16-2c9a40d7f3b5 service 9d2e6a74-1c58-4f03-b7a9-e03d5c812f46 2026-11-01T00:00:00Z 2026-12-01T00:00:00Z /exports/shop-api-2026-11.zip'
```

One vulnerability, in any of the tenant's services (a CVE, a GitHub advisory or another identifier; compared without regard to case):

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env run --rm -T -v /opt/witnyx/exports:/exports -e SPRING_PROFILES_ACTIVE=admin -e WITNYX_ALERTS_ENABLED=false -e WITNYX_GITHUB_TOKEN= -e WITNYX_NVD_API_KEY= -e WITNYX_SMTP_PASSWORD= -e WITNYX_ACK_KEY= -e WITNYX_OIDC_CLIENT_SECRET= app dossier-export 5b0f3c1e-7a42-4d9b-8e16-2c9a40d7f3b5 vulnerability CVE-2026-12345 /exports/cve-2026-12345.zip'
```

The scope of each form is in `docs/formats/dossier-v1.md`, section 7.

### 4.3 The output line

On success the command prints one line and exits 0:

```
exported dossier-9d2e6a74-1c58-4f03-b7a9-e03d5c812f46-2026-11-01-2026-12-01 seq=412 sha256=<64 hex> bytes=183204
```

- `dossier-...` is the folder inside the zip. For a service it names the service id and the days of the period; for a vulnerability, the identifier in lowercase and the day of the export. Every character outside `a-z`, `0-9`, `.` and `-` is written as `-` (an identifier such as `RHSA-2023:1234` holds a colon, which some systems cannot unzip).
- `seq=` is the seq of the `export` entry, now the last entry of the tenant's chain.
- `sha256=` is the SHA-256 of the zip file, and `bytes=` its size. Copy the whole line into your records for that tenant. It lets you tell later whether a file somebody shows you is the one you made.

Every refusal or failure prints one fixed line on standard error and exits 1; a wrong command line prints the usage text and exits 2. The lines:

- `bad time`: a time that is not `uuuu-MM-ddTHH:mm:ssZ` (milliseconds may follow the seconds) or is not a real date.
- `from must be before to`, and `to must not be after now`.
- `vulnerability must be an identifier`.
- `unknown tenant`, `unknown service`.
- `the history of this workspace has N entries, more than the limit of L (witnyx.limits.max-history-entries)`: the tenant's chain is longer than one read takes (N entries, the limit L). Nothing was appended or written; raise that setting (`docs/self-host.md` names it) and run the command again.
- `file exists`: the out-file is already there. The command never overwrites; use a new name.
- `the result could not be written`: the out-file could not be created or written (the folder is missing or not owned by user 10001, or the disk is full).
- `export failed`: anything else, for example an artefact the store could not read. Nothing is half-left: the file is removed. An `export` entry may have been appended: check the head as described below.

A refusal (every line above except the last two) writes nothing and appends no `export` entry; a missing artefact or system entry appends nothing either. The last two remove the file. `export failed` means the store or the record could not be read: run `evidence-check` (step 3) before you try again. A relative out-file path, one not ending `.zip`, or a missing argument gives the usage text, exit 2.

An export that fails after its `export` entry was appended (a full disk, a chain that reads short, an artefact whose bytes no longer match its name, an artefact that exists but cannot be read) leaves that entry in the chain without a delivered dossier. The half-written file is removed. Make a new one; the record then shows both exports, which is true.

Any other exit, with no line printed, is a crash: for example the JVM out of memory (exit 3, from `-XX:+ExitOnOutOfMemoryError`) or stopped by the kernel (exit 137). Since plan C5A the export streams each uploaded artefact (metadata, SBOM, report) from the store into the zip, and holds in memory only the files it writes itself, such as `dossier.json`, `dossier.pdf` and the tenant's chain. A crash may still leave a partial file behind. Then:
1. Delete the file: `ssh root@SERVER 'rm /opt/witnyx/exports/shop-api-2026-11.zip'`.
2. Check whether an `export` entry was appended: run `evidence-check` (step 3), and look at the head of the tenant's chain (an `export` entry recorded at the time of the run means it was):

```bash
ssh root@SERVER 'cd /opt/witnyx && docker compose --env-file deploy/.env exec -T db psql -U witnyx_owner -d witnyx' <<'SQL'
SELECT e.seq, e.type, e.recorded_at FROM evidence_chains c JOIN evidence_entries e ON e.chain_id = c.id AND e.seq = c.head_seq WHERE c.tenant_id = '5b0f3c1e-7a42-4d9b-8e16-2c9a40d7f3b5';
SQL
```

3. Run the export again with a memory limit for the one-shot container that leaves room for the app: add `-e JAVA_TOOL_OPTIONS=-Xmx1g` (or more, as the VM allows) after `run --rm -T`. The JVM then first prints `Picked up JAVA_TOOL_OPTIONS: -Xmx1g` on stderr: that line is expected and is not the export's output. A second `export` entry is then in the chain too, which is true.

### 4.4 Where the file lands

On the server, in `/opt/witnyx/exports/`, owned by user 10001 and readable only by that user and root. Check it:

```bash
ssh root@SERVER 'ls -l /opt/witnyx/exports/ && sha256sum /opt/witnyx/exports/shop-api-2026-11.zip'
```

The `sha256sum` line must match the `sha256=` of the command's line.

## 5. Hand it to the tenant

The zip holds people's names (recipients and acknowledgers, while their identity exists) and the tenant's SBOMs, with their package lists. Treat it like a customer's contract.

- **Only to that tenant's own contact**, a person the tenant named to you as authorised to receive it. Never to anyone else, and never because someone asks by email from an address you did not set up.
- **Over a channel you trust:** a link to a file share you control with a short expiry and a password sent separately, or an encrypted file, or a handover in person. Not a public link, not an unencrypted attachment to an address you did not check.
- **Copy it off the server, hand it over, then delete the server copy.** The server holds the evidence; it does not need to hold the dossier too:

```bash
scp root@SERVER:/opt/witnyx/exports/shop-api-2026-11.zip .
ssh root@SERVER 'rm /opt/witnyx/exports/shop-api-2026-11.zip && ls -l /opt/witnyx/exports/'
```

Delete your own downloaded copy as soon as the tenant has it, unless a legal duty makes you keep it; keep the output line of step 4.3. The dossier can be made again from the evidence, but a new export is a new zip with a new `export` entry.

- Tell the tenant how to check it: unzip, then step 6. Send step 6's text, not your own server's address or paths, and the list of the service's timestamp providers with their root certificates (step 6's table).
- **Until origin binding exists (step 0), tell the tenant how origin is confirmed:** nothing in a dossier shows that the service made it, so whoever relies on it can ask you to confirm the zip's SHA-256 and its `export` entry (chain, seq and `checksums`). Keep step 4.3's output line for that (it holds the seq and the zip's SHA-256; the chain and `checksums` are in the `export` entry), and answer only from it and the record.
- Say only what the dossier says. See "Never" below.

## 6. Verify a dossier as a reader would

Do this yourself before handing a dossier over, on a machine that is not the server, and tell the tenant to do it too.

1. Unzip into a fresh folder. Do not open the folder in a file manager first: a file added to it (`.DS_Store` on macOS) fails the first check, and the failure line names the file.
2. Install OpenSSL 3 if `openssl version` does not print `OpenSSL 3` or higher. The `openssl` that macOS ships is LibreSSL: install OpenSSL 3 from a package manager and put it first on the `PATH`.
3. Take the list of the service's timestamp providers from the table below (a tenant gets it from the owner; once the format document is published, from that document), never from the dossier's `anchor.txt` files: their `provider` lines are text that whoever holds the dossier can change. Get the root certificates of every provider on the list yourself, all into one PEM file outside the dossier's folder: a token whose provider's roots are missing fails. An anchor that names a provider not on the list, or whose signer is not the provider's published certificate, is a reason to reject the dossier. Never use the `trust.pem` inside the dossier as the trust file: anyone can make a certificate chain, so the file proves nothing about who signed.
4. Run, from any folder:

```bash
sh verify.sh -t /path/to/provider-roots.pem
echo "exit $?"
```

(The script is in the dossier's folder. To check another folder, give its path last.) It prints one line per check, then a last line. The exit code, the first row that applies:

| Exit | Last line | What to do |
|---|---|---|
| 0 | `entries timestamped: every entry before the export entry is covered by an anchor whose token verified against your trust file, ...` | Every check passed, and every entry before the `export` entry is covered by an anchor whose token verified against your trust file. That shows when the entries existed, not who wrote them. The rest of the line names what only the `export` entry binds, which is not yet timestamped (step 8) |
| 1 | `dossier NOT verified` | A `FAILED:` line says which check failed. Do not hand the dossier over. Keep the file, run `evidence-check` (step 3), and look at what the failed line names |
| 2 | `cannot verify: ...` or `usage: ...` | A tool is missing, OpenSSL is older than 3, the arguments are wrong (a `-t` file that is missing or holds no certificate), or the folder is not a dossier. Nothing was checked |
| 3 | `dossier consistent; the timestamp signers were checked only against certificates shipped in the dossier ...` | You ran without `-t`. The dossier is consistent with itself; who signed is not established. Run it again with `-t` |
| 4 | `dossier consistent; ... not yet timestamped ...` | Every check passed, but the line names entries (by seq) that no verified anchor covers yet, or the dossier holds no anchor. Export again after the next anchor (hourly, at :20), then verify the new file. The old file is still true, only not fully timestamped |

If a dossier made more than two hours after the entries it names still exits 4, the anchor job is not anchoring. Follow the anchor checks of `c1-runbook.md` (step 7: the latest anchors, the timestamp provider's settings and the log; and the freshness check of step 9) before you export again.

**Compare the fingerprints.** The script prints a `note:` line per certificate with its SHA-256 fingerprint and subject: the signer of each token, and every certificate of each `trust.pem`. Compare the signer's and the root's with the ones the provider publishes. For your own file, print a fingerprint with `openssl x509 -in provider-roots.pem -noout -fingerprint -sha256 -subject` (the first certificate; split the file first if it holds several).

**Where the providers publish their root certificates.** On the provider's own site, in its repository of certificates; and, for a qualified provider, in the EU trusted list (the European Commission's Trusted List Browser). Record the actual addresses here once you have chosen the providers (C1 step 5), and compare the two sources with each other:

| Provider (`provider` name in `anchor.txt`) | Root certificates, at the provider's own site | EU trusted list entry (qualified only) | SHA-256 fingerprint of the root | Checked on |
|---|---|---|---|---|
| (fill in) | (fill in the URL) | (fill in) | (fill in) | (fill in) |

Until the owner has filled in this table, a dossier is checked only against certificates the owner got from the provider by hand.

**What exit 0 does not show.** It does not show who wrote the entries. A timestamp token names the provider that signed it, not who asked for it, so anyone with an account at the same provider can have a chain of their own timestamped. An anchor shows that the entries it covers existed no later than its `gen-time`; the dossier does not prove who wrote them. Exit 0 also leaves the `export` entry's own fields, and the files bound only through it, without a timestamp (step 8). Certificates are checked at the token's own time, so a token still verifies after its certificate expired. Revocation is not checked (step 10). The `provider` and `qualified` lines of `anchor.txt` are what the dossier says, not what was checked: no anchor binds them, so whoever holds the dossier could have changed them. Compare the signer's fingerprint with the provider's published certificate, and check a qualified provider on the EU trusted list yourself.

**Compare the recorded and timestamped times, entry by entry.** Whoever holds a dossier can rewrite entries and have them timestamped again later; the anchors then carry the later `gen-time`, and the dossier still exits 0. The service timestamps each entry within about an hour of its `recordedAt` (outages aside), and a dossier ships that first anchor for every entry it cites. For each chain the script prints which anchor first timestamps which entries: `note: tenant chain: entries <a> to <b>, recorded between <earliest> and <latest>, first timestamped in this dossier by anchor <N> at <gen-time>` (`entry <a>, recorded <t>, ...` for one entry). Check the entries the dossier cites (the PDF shows each with its anchors; `dossier.json` lists them under `anchoring`): for each, take the note whose range holds its seq, and compare that anchor's `gen-time` with the entry's own `recordedAt` in `evidence/entries.jsonl` (or `evidence/system.jsonl`). For those entries a long gap is a reason to ask. A range's earliest time can be long before its anchor in a genuine dossier: entries the dossier does not cite may have been first timestamped by an anchor it does not ship. The script also prints `note: <chain> chain: entry <s> was recorded at <t>, before entry <s-1> (<t'>)` for each entry recorded before the entry before it (in `evidence/system.jsonl`, within its run). A host clock stepped back can do that in a genuine record, but it is also a reason to ask. Until origin binding exists (step 0), only the owner's confirmation of the zip's SHA-256 and its `export` entry shows that the service made a dossier (step 5).

## 7. "Available on request"

The dossier leaves out three things, and says so in its limitations: the fetched source documents, the batch manifests and the query bodies. They mix every tenant's data: package URLs and identifiers of many tenants. Their SHA-256 values are in the evidence, are anchored, and are named in `ledger/citations.txt`. For a sighting from a batch source, the offline check stops at the manifest's anchored hash. Showing that the manifest lists the document needs the manifest.

- The owner may **show** a source document or a manifest to a court-appointed expert, under a confidentiality undertaking, on the owner's own screen or in a session the owner controls, and let the expert recompute its SHA-256 against the entry's hash.
- **Never hand a manifest or a query body to a tenant**, and never put one in a dossier or in an email. A manifest holds other tenants' package URLs.
- Never take one out of the store by editing anything. If an expert is to see one, the developer reads it from the artefact store once, for that purpose; write down who saw what, and when.

## 8. What the `export` entry proves, and when

The `export` entry carries the SHA-256 of the dossier's `SHA256SUMS`, which lists the SHA-256 of every other file. So once the entry is anchored, a changed byte in any file of the dossier can be seen.

But the entry is anchored only at the next hourly anchor (at :20). Until then, its own fields (the scope and period, `throughSeq`, the actor and `recordedAt`) and what is bound only through it (`dossier.json`, `dossier.pdf`, `ledger/citations.txt`, `README-verify.md`, `verify.sh`, and the `provider` and `qualified` lines of `anchor.txt`) are tied to the timestamped record by a hash that whoever holds the dossier could recompute. The cited entries are timestamped (that is what exit 0 checks, and its line names the rest); the newest piece is not. The reader's script says so: `README-verify.md` describes it. The cost of waiting is one hour. If you need the dossier to be bound to a timestamp sooner, export again after the anchor: the second dossier contains the first export's entry with its anchor. That binds the first dossier, and only when both dossiers are handed over; the second dossier's own `export` entry is again not yet timestamped in it.

Every later dossier of the same tenant contains the earlier `export` entries with their anchors. That is how a tenant can show, later, that an earlier dossier's files existed no later than the anchor of its `export` entry. It does not show who made them: an anchor shows when entries existed, not who wrote them (step 6).

**How to check that a later dossier binds an earlier one** (`README-verify.md` has the same steps):
1. Compute the SHA-256 of the earlier dossier's `SHA256SUMS`: `openssl dgst -sha256 SHA256SUMS`.
2. In the later dossier, find the `export` line of `evidence/entries.jsonl` whose `checksums` is that hash: `grep -n '"checksums":"<hash>"' evidence/entries.jsonl`. The line number is its seq; check that the line's `type` is `export`.
3. Run `verify.sh` on the later dossier and check that an anchor timestamps that seq: one of its `note: tenant chain: ... first timestamped in this dossier by anchor ...` lines covers it, and an exit 4 does not name it.

## 9. Never

- Never edit a dossier by hand, not even a typo in `dossier.pdf`: any change breaks the checksums and `verify.sh`. If something is wrong, find out why, and export a new dossier.
- Never export for one tenant to another, and never put two tenants' records into one dossier.
- Never leave a dossier on the server, in a chat, in a ticket, or in a public share.
- Never hand a manifest, a query body or a source document to a tenant (step 7).
- Never promise a tenant what the dossier does not say. It records what was received and observed, and when. It does not show that anyone met a legal duty, that a product was free of defects, or what a court will decide, and it is not a statement of what the law requires. Say only: "this is what the service recorded, and here is how you can check it". The fixed statement in every dossier is the limit.
- Never delete evidence, an `export` entry, an anchor, or the artefact files, even to "clean up" a failed export. The triggers refuse deletes in the database. Do not work around that, and never delete from the `artefacts` volume.
- Never run an export while `evidence-check` fails (step 3).
- Everything under "Never" in `c1-runbook.md`, `c2-runbook.md` and `c3-runbook.md` still holds.

## 10. Long-term validity: a reminder for the owner

C4 checks a token at the token's own time, so a dossier stays checkable after the provider's certificate expires. It does not check revocation, and nothing yet re-timestamps old anchors before a certificate's end of life. The provider's raw reply is not stored beside the token. A dossier checked after a provider's certificate was revoked would still pass. These are follow-ups for a later plan (ruling 16), and they must be done before the first provider certificate nears its end.

**Set a reminder in your calendar now:**
- **By 17 November 2027** (one year after this plan): check the end date of every provider certificate in use, and decide whether to start the follow-up. At the latest, twelve months before the earliest end date.
- To read an end date: `openssl x509 -in provider-roots.pem -noout -enddate`, and for the certificate in a stored chain, the same command on a `trust.pem` from a dossier (the first certificate of the file).
- Write the end dates next to the providers in the table of step 6, so the reminder has its data.

## 11. Backups

C4 adds nothing to back up: the `export` entries are in `evidence_entries`, which the nightly dump holds, and the counts file keeps its 17 lines. After a restore, run `evidence-check` (step 3) on the restored copy before you export anything from it.
