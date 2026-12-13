# Liability evidence for software and SaaS vendors: design

| | |
|---|---|
| Date | 2026-11-15 |
| Status | Design approved in brainstorming (Parts 1–4); spec awaiting owner review |
| Repository | `witnyx/server` (Apache-2.0) |
| Working name | "Liability evidence" (a placeholder) |
| Related | `witnyx/docs/specs/2026-11-14-release-security-check-design.md` (the CLI) |

## 0. Summary

A hosted service that keeps a signed, timestamped record of **what a software vendor had in production, what was publicly known about its components on each day, when the vendor was told, and how fast it shipped a fix**. On request, it exports that record as a dossier that anyone can verify with standard tools.

Underneath sits a **known-when ledger**: an archive of what each vulnerability source said, and when. For the EU sources (EUVD and ENISA's exploited list), no public history exists, so every day the archiver runs is evidence nobody else can produce later.

## 1. Why this, why now

The hosted service's business plan; not part of this repository.

## 2. Customer and success criteria

The hosted service's business plan; not part of this repository.

## 3. Scope

### In the beta

1. **Deploy record.** Every production deploy, with its SBOM, commit, environment and time. It answers "what was running on day X".
2. **Known-when view.** For each component in production, when each source first listed a vulnerability affecting that exact version, and when it was marked exploited. Sources: CISA KEV, ENISA's exploited list, EUVD, OSV (including GitHub advisories), and NVD for dates only.
3. **Response clock.** Alert sent → acknowledged by a named person → fixed deploy, giving time-to-fix per vulnerability.
4. **Dossier export.** One file per vulnerability or per service and period:
   - a PDF for people;
   - a JSON file for machines;
   - the hash-chain segment, Merkle proofs and timestamp tokens, with a verification guide and script.
5. **Monthly diligence summary** by email: deploys recorded, findings, median time-to-fix, gaps, source coverage.

### Not in the beta

VEX authoring, Slack/Teams alerts, a GitHub App, a container registry watcher, SSO, consultant workspaces, Cyber Resilience Act reporting clocks, end-of-life data in the known-when view (see §15).

## 4. Claim rules

These extend `brand/messaging/messaging.md`:

- **Allowed:** "evidence record", "shows what you had in production, what was known and when you acted", "verifiable without us".
- **Never:** "protects you from liability", "court-proof", "compliant", "guarantee", "legal advice".
- Every dossier carries a fixed statement. The record shows events as received and observed by the service. It is not legal advice, and it does not show that a product was free of defects.
- An EU product-liability lawyer reviews the dossier wording and the claim rules once, before the paid beta.

## 5. Architecture

One Spring Boot 4.1 application, a modular monolith with scheduled jobs. It runs on PostgreSQL plus S3-compatible object storage. The web app is the React + TypeScript SPA from ADR-001, served same-origin and calling only `/api/v1`. The application depends on `witnyx-core` for:
- SBOM parsing (the hardened CycloneDX/SPDX parsers);
- purl normalisation and version comparison;
- the feed clients.

The cloud and the CLI therefore run the same matching engine.

```
deploy job ─► witnyx check (local) ─► witnyx upload ─► Ingest API ─┐
                                                                             ▼
feeds ─► Archiver ─► Ledger ─► Radar ─► alert email ─► ack link ──────► Evidence log ─► hourly anchor (qualified TSA)
                                                                             ▲
next deploy ─► Remediation tracker ─► "fixed" event ─────────────────────────┘
user ─► Dossier builder ─► zip (PDF + JSON + proofs + TSA tokens + verify guide)
```

| Unit | Purpose | Depends on |
|---|---|---|
| **Ingest API** | `POST /api/v1/deploys` accepts an SBOM, an optional CLI report (report v1) and deploy details. It authenticates with a per-service API key, parses with the core, stores artefacts content-addressed by SHA-256, and writes a `deploy` evidence entry | core parsers, Evidence log, object storage |
| **Evidence log** | An append-only, hash-chained log with one chain per tenant plus one system chain for the archiver | PostgreSQL |
| **Anchor job** | Hourly. A Merkle tree over all chain heads that changed in the hour, and one RFC 3161 timestamp on its root | Evidence log, timestamp provider |
| **Archiver** | Snapshots the sources on a schedule (§6.3). Each snapshot becomes an artefact plus a system-chain entry | feed clients, Evidence log |
| **Ledger** | Normalised "observations" derived from snapshots and from backfilled history | Archiver output |
| **Radar** | Hourly. Matches each service's current production SBOM against the latest ledger state and opens findings | Ledger, core matching |
| **Alerts** | Sends the alert email and handles the signed acknowledge link. Both are evidence entries | Radar, email provider |
| **Remediation tracker** | On each deploy, compares components with the open findings and records `fixed`, `removed` or `not_applicable` | Ingest API, Radar |
| **Dossier builder** | Assembles the zip and writes an `export` evidence entry | everything above |
| **Web app** | Services, deploy timeline, findings with their timelines, exports, API keys, billing | `/api/v1` only |

## 6. Data and evidence model

### 6.1 Evidence entries

Each entry has these fields:
- `tenant`;
- `seq`, a gap-free counter per chain;
- `type`;
- `recorded_at`, the server time from an NTP-synced host;
- `subject`, the IDs it refers to;
- `artefacts`, a list of `{name, sha256}`;
- `actor`, a pseudonymous user ID or `system`;
- `prev`, the hash of the previous entry in the same chain.

`hash = SHA-256(RFC 8785 canonical JSON of the entry without "hash")`.

Entry types for the beta: `deploy`, `finding_opened`, `alert_sent`, `alert_acknowledged`, `not_affected_recorded`, `fixed`, `removed`, `upload_gap_reported`, `export`. The system chain adds `source_snapshot` and `source_unavailable`. Issue #16 adds `not_applicable`: a later deploy still runs the version a finding was opened on, and the ledger no longer reads that version as affected, for instance since the entry that matched it is for another distribution release. The deploy fixed nothing, so it is not a fix and has no time to fix.

`not_affected_recorded` reuses the CLI report's not-affected entries, which already require a human `approvedBy`.

### 6.2 Anchors

- **When:** every hour.
- **Leaves:** the current head hash of each chain that changed since the last anchor.
- **Tree:** an RFC 9162-style Merkle tree (leaf prefix `0x00`, node prefix `0x01`), which prevents second-preimage tricks.
- **Timestamp:** the root is sent in an RFC 3161 `TimeStampReq` (SHA-256) to a qualified eIDAS timestamp provider.
- **Stored with each anchor:** the root, the token, the provider's certificate chain, and each leaf's proof.

An entry is proven to exist no later than the first anchor whose leaf is that entry's chain head or a later one; the chain between the two links them. A proof reveals only hashes, never another tenant's data.

### 6.3 Ledger

- **Snapshots (observed):**

  | Source | Schedule |
  |---|---|
  | ENISA exploited list (`/api/kev/dump`, as the CLI already uses) | every 6 hours |
  | CISA KEV | every 6 hours |
  | EUVD records for every CVE alias seen in a customer finding | daily; the list is kept small because the EUVD API is slow for bulk use |
  | OSV query results for every package in any customer's current production SBOMs | daily |

- **Backfill (reconstructed):**
  - KEV from `cisagov/kev-data` git history from January 2025, and from the catalog's `dateAdded` field before that;
  - GitHub advisories from the `github/advisory-database` git history;
  - NVD publication and change dates from the CVE Change History API (dates only; matching does not use CPE, consistent with the CLI).
- **Observation row:** `source`, `source_record_id`, `aliases`, `ecosystem`, `package`, `affected ranges` (OSV-style), `exploited`, `grade` (`observed` | `reconstructed`), `as_of`, `snapshot sha256` or `history ref`, and `upstream`: the CVE and GHSA IDs an OSV record names there, as distribution records name their CVE (issue #17). Which of them are identifiers is witnyx-core's rule, applied when rows are read: those of one flaw are; the CVEs of an advisory for several flaws are looked up only on the exploited lists, and mark that advisory exploited without dating it.
- **Known-when for `purl@version`** is the earliest observation per source whose ranges include the version, plus the earliest observation marking it exploited. The grade is always shown. For an rpm, deb or apk package whose distribution witnyx-core knows, from its `distro` qualifier or its namespace, only the entries for its own distribution and release are read, by the `ecosystem` of each (issue #16): the package key leaves out the distribution, so every distribution's records meet under one key. Of one record, the entries for the release itself are read when there are any, else those for its variants (Ubuntu Pro, a Red Hat channel), else the rest that are not for another release. The rule is witnyx-core's, applied when rows are read; a row stored before the column has no ecosystem and is read as before.
- Exploited means listed in CISA KEV **or** ENISA's exploited list. For liability evidence, an ENISA-only listing counts as public knowledge, whatever the CLI's default ends up being (owner question 1 from Plan 2B).

### 6.4 Personal data

Hashed content never holds names or email addresses. A separate `identity` table maps pseudonymous user IDs to people. Erasing a person deletes that mapping and leaves the chain intact. The dossier resolves names only while the mapping exists.

## 7. Integrity and error handling

The principle: **show gaps, never paper over them.**

| Situation | Behaviour |
|---|---|
| Deploy time reported by the CI differs from receive time | Both are stored. The dossier treats `recorded_at` as authoritative and labels the CI's time "reported by customer" |
| A deploy wasn't uploaded | Nothing pretends otherwise. The dossier lists periods with no recorded deploy. The CLI can send `upload_gap_reported` when a previous upload failed (§9) |
| A source is down or errors | The archiver writes `source_unavailable`. Each dossier lists the coverage windows per source |
| Timestamp provider down | The job retries with backoff for up to 3 hours. After that it uses a second RFC 3161 provider and marks the anchor `qualified: false`. The next qualified anchor covers the backlog |
| Alert email bounces | It's recorded on `alert_sent` and shown in the web app. The finding stays unacknowledged |
| Tamper attempt in the database | The `evidence` table grants INSERT only to the app role, and a trigger raises an error on UPDATE, DELETE and TRUNCATE. Any later edit breaks the chain against anchored heads, and the verify script reports it |
| Customer leaves | A full export is available at any time |

## 8. Security and privacy

- The Ingest API uses the core's hardened parsers (StAX with DTDs and entities refused; size limits). SBOMs are capped at 50 MB per upload, with rate limits per API key.
- API keys have 32 random bytes, are scoped to one service and upload only, and are stored as SHA-256 hashes. The key prefix is shown in the web app.
- PostgreSQL row-level security on `tenant_id`, set per transaction. The app role has no `BYPASSRLS`.
- The web app uses OIDC through a backend-for-frontend with HttpOnly cookies and no tokens in the browser (ADR-001). The identity provider is chosen at deploy time (§15, question 3).
- SBOM and feed text is never rendered as HTML. Dossier PDF and JSON writers use the core's safe-text rules, the equivalent of `TerminalText.safe`.
- EU hosting only. Sub-processors: the hosting provider, the email provider, the timestamp providers, the identity provider.

## 9. Changes to the open-source CLI (`witnyx/witnyx`)

The reserved `upload` command:

```bash
witnyx upload --sbom bom.json [--report report.json] --env production [--event deploy|release] [--commit <sha>]
```

- **API key** from `WITNYX_API_KEY`. With no key the command refuses, so nothing leaves without one, and there is still no telemetry.
- **Report:** if `--report` is given, it must be a report v1 produced by `check` (it is the CI's own record of what it saw). If it's missing, only the SBOM is sent, and the server analyses it.
- **Commit** defaults from CI variables (`GITHUB_SHA`, `CI_COMMIT_SHA`, and others).
- **Does not block deploys by default.** An upload failure prints a warning (agent mode: a JSON note) and exits 0, and the CLI remembers the failure in its cache directory. The next successful upload sends an `upload_gap_reported` entry. `--require-upload` turns failure into exit 2.
- The upload payload contract (`/api/v1/deploys`) is documented in the public repository, so the open-source side stays honest about what is sent.

This is a separate plan and PR in the public repository, following its conventions: `TerminalText.safe` for output, agent mode, and `--help --format json`.

## 10. Dossier format

```
dossier-<service>-<period or vuln>-<date>.zip
├── README-verify.md        how to verify, step by step
├── verify.sh               POSIX shell + openssl only
├── dossier.pdf             for people
├── dossier.json            for machines (schema: dossier v1, published with the report schemas)
├── evidence/entries.jsonl  the tenant chain from genesis to the end of the period
├── evidence/system.jsonl   the system-chain entries for every snapshot cited
├── artefacts/              every SBOM and report the cited entries reference
├── anchors/                roots, Merkle proofs, .tsr tokens, provider certificate chains
└── ledger/                 cited observations with their grades and snapshot hashes
```

Full snapshots are too large to include and are available on request. Their hashes are anchored, so they can be checked when supplied.

## 11. Testing

TDD, as in the core repository.

- **Unit tests:**
  - chain hashing and tamper detection;
  - RFC 8785 official test vectors;
  - Merkle tree and proofs against fixed vectors;
  - known-when computation on recorded feed fixtures, covering observed versus reconstructed grades;
  - remediation diffs (`fixed`, `removed`, `not_applicable`, still affected);
  - ack-token signing and expiry.
- **Integration tests:** PostgreSQL in Testcontainers, covering:
  - row-level security isolation between two tenants;
  - UPDATE, DELETE and TRUNCATE on `evidence` refused;
  - anchor job against a **local OpenSSL timestamp authority**, so CI never calls a real provider.
- **Golden file** for `dossier.json`.
- **Acceptance test (end to end):** CLI `upload` → radar opens a finding → alert email (captured) → acknowledge → a deploy with the fixed version → export → run `verify.sh` in a clean container with only POSIX tools and openssl. It must pass. Flipping one byte in any artefact must make it fail.
- Playwright for the web app's main paths.

## 12. Launch prerequisites

The hosted service's business plan; not part of this repository.

## 13. Pricing

The hosted service's business plan; not part of this repository.

## 14. Schedule

The hosted service's business plan; not part of this repository.

## 15. Risks and open questions

**Risks**

| Risk | Mitigation |
|---|---|
| Evidential weight of the dossier is untested in court | Qualified timestamps, independent verification, honest gap reporting, lawyer review; claim rules never promise an outcome |
| Feed terms of use for archiving and redistributing excerpts | Check the CISA, ENISA/EUVD, OSV and NVD terms before the first paid export; cite excerpts only |

**Open questions** (decided in the implementation plan unless noted)

3. Identity provider for the web app's OIDC login (EU-hosted). **Answered** (owner decision, 2026-11-18): any standard OIDC provider, chosen at deploy time; EU-hosted is preferred. Plan C5A.
4. Whether end-of-life data from endoflife.date joins the known-when view. A lack of updates is a defect ground, so it is likely in v1.1.
