# Dossier format, version 1

This document describes the dossier that the Witnyx hosted service exports (plan C4): the files of one zip, the text formats inside them, the members of `dossier.json`, the `export` evidence entry, and the checks of `verify.sh`. It is written for someone who wants to read a dossier or check one with their own tools.

A draft: version 1 may change before the server's 1.0.

Every dossier carries this statement, verbatim, in `dossier.json` (member `statement`), in `dossier.pdf` and in `README-verify.md`:

> This record shows events as received and observed by the service. It is not legal advice, and it does not show that a product was free of defects.

## 1. The zip

A dossier is one zip holding one folder. The folder is named like the zip without `.zip`:
- for one service and a period: `dossier-<service id>-<from day>-<to day>`, days as `uuuu-MM-dd` (UTC);
- for one vulnerability: `dossier-<identifier in lowercase>-<export day>`.

Every character of the name outside `[a-z0-9.-]` is replaced by `-`, so an identifier such as `RHSA-2023:1234` gives `dossier-rhsa-2023-1234-<day>`, which every system can unzip. The `export` entry keeps the identifier as given.

The zip's entries are the folder, then each file in path order. Each entry's modification time is the dossier's time (`generatedAt`).

## 2. Layout v1

Inside the folder there are exactly these files. Every text file is UTF-8 with `\n` line ends and a final `\n`.

| Path | Content |
|---|---|
| `README-verify.md` | How to verify, step by step |
| `verify.sh` | The verify script (section 8) |
| `dossier.pdf` | The dossier for people: A4, text only, written by hand (PDF 1.7, 9-point Courier). Customer text outside printable ASCII shows as `?`; `dossier.json` keeps it. Customer values are quoted, and a wrapped line continues on lines marked `\| `; only the fixed text (the statement, the explanations, how to verify and the limitations) wraps without the mark |
| `dossier.json` | The dossier for machines (section 6): one line of canonical JSON, then `\n` |
| `SHA256SUMS` | One line per file, `<sha256>  <path>` (64 lowercase hex, two spaces, the path inside the folder), sorted by path in byte order. It lists every file except `SHA256SUMS` itself and `evidence/entries.jsonl` |
| `evidence/entries.jsonl` | The tenant's whole evidence chain, from seq 1 to the `export` entry, one entry per line |
| `evidence/system.jsonl` | The cited entries of the service's own (system) chain, and the entries that link them to an anchor, in seq order |
| `artefacts/<sha256>` | Each artefact that a cited deploy entry names (`metadata`, `sbom`, `report`), once, named by its SHA-256 |
| `anchors/<anchor id>/anchor.txt` | The anchor (section 3) |
| `anchors/<anchor id>/token.tsr` | The DER-encoded RFC 3161 timestamp token, as stored |
| `anchors/<anchor id>/trust.pem` | The provider's certificate chain, as stored. Absent when the anchor has none |
| `ledger/citations.txt` | One line per cited public-source sighting (section 4). Present even when empty |

What a dossier never holds: a ledger manifest, an OSV query body or any stored source document. They mix every tenant's package URLs and identifiers (spec section 6.2). Their SHA-256 values are in the evidence and are anchored; the owner can show the document to a court-appointed expert under confidentiality ("available on request").

## 3. `anchor.txt`

One field per line, space-separated, in this order. `<...>` marks a value. Each `leaf` line is followed by its `proof` lines, in order; leaves are in index order.

```text
anchor <id>
root <64 hex>
tree-size <n>
gen-time <epoch seconds> <uuuu-MM-ddTHH:mm:ss.SSSZ>
provider <name>
qualified <true|false>
token <64 hex>
trust <64 hex|->
leaf <chain id> <seq> <64 hex entry hash> <index>
proof <64 hex>
```

- `tree-size`, and a leaf's chain id, seq and index, have at most 15 digits; `tree-size` and `index` have no leading zero. `verify.sh` refuses any other `anchor.txt` as not in the anchor format.
- `gen-time` is the time inside the token. The epoch seconds are that time rounded down to the second; `openssl ts -verify -attime` takes them.
- `token` and `trust` are the SHA-256 of `token.tsr` and `trust.pem`; `trust` is `-` when the anchor has no certificate chain.
- `provider` and `qualified` are the service's configuration for that provider when the anchor was made. No anchor binds these two lines (only `SHA256SUMS` and the `export` entry do, section 9), so they are what the dossier says, not what `verify.sh` checks: compare the token's signer with the provider's published certificate, and check a qualified provider on the EU trusted list yourself.
- A leaf's hash is SHA-256(0x00 followed by the 32 bytes of the entry hash). An inner node's is SHA-256(0x01, left, right). The proof is the audit path of RFC 9162 section 2.1.3: `tree-size` leaves, the leaf at `index`, the proof hashes in order, ending at `root`. A proof reveals only hashes: the other leaves are other chains' head hashes.

## 4. `citations.txt`

One line per cited sighting, space-separated, sorted, without repeats:

```text
<ledger source> <record id> <grade> <as of> <system seq> <document sha256> <body|manifest> <sha256 of that artefact>
```

- `<as of>` is a calendar date `uuuu-MM-dd` for a sighting with day precision (an older exploited list gives only a day), else an instant with milliseconds. A day is never ordered against an instant inside that day.
- `<system seq>` is the seq of the system entry that recorded the document.
- `body`: that entry holds the document itself (an archiver snapshot), and the last field equals the document's hash. `manifest`: that entry holds a manifest of a batch run that lists the document. The manifest is not in the dossier.

## 5. Evidence lines

Each line of the two `.jsonl` files is one evidence entry in RFC 8785 canonical JSON. Its hash is the SHA-256 of the line's bytes without the newline. The first `prev` of a chain is 64 zeros; each later `prev` is the hash of the line before.

The top-level keys always come in this order (RFC 8785 sorts them): `actor`, `artefacts`, `chain`, `prev`, `recordedAt`, `seq`, `subject`, `tenant`, `type`, `v`. The objects in `artefacts` hold only `name` and `sha256`. A line therefore starts `{"actor":"...","artefacts":[...],"chain":<n>,"prev":"<64 hex>","recordedAt":"...","seq":<n>,"subject":` and ends `,"tenant":<null or "uuid">,"type":"<type>","v":1}`. `verify.sh` reads these fields by position and never searches the subject. `chain` and `seq` have at most 15 digits, which every awk holds exactly; `verify.sh` refuses a longer one as not a canonical entry, and the exporter refuses to write one.

Times in evidence are UTC with milliseconds, `uuuu-MM-dd'T'HH:mm:ss.SSS'Z'`. `recordedAt` is the service's own time and is authoritative; a time reported by the customer's CI is labelled so. `recordedAt` always has exactly that form (24 characters), so two of them compare as text in time order: `verify.sh` refuses a line whose `recordedAt` has any other form as not a canonical entry, and the exporter refuses to put one in a dossier.

Subjects hold ids, identifiers and times only. They never hold component names, versions, package URLs, names or email addresses. People are `user:<uuid>`.

### The `export` entry

Every export appends one `export` entry to the tenant's chain, and it is the last line of `evidence/entries.jsonl`. Its subject members:

| Member | Value |
|---|---|
| `export` | A new UUID |
| `scope` | `service` or `vulnerability` |
| `service` | The service's UUID, or `null` for a vulnerability |
| `vulnerability` | The identifier, or `null` for a service |
| `from`, `to` | The period's times, or `null` for a vulnerability |
| `throughSeq` | The chain head the dossier describes |
| `checksums` | The SHA-256 of this dossier's `SHA256SUMS` (64 hex) |
| `format` | `dossier-v1` |

The actor is `system` for the owner's admin command (the web app of plan C5 will use the person's `user:<uuid>`). The entry has no artefacts. Because it names the hash of `SHA256SUMS`, and `SHA256SUMS` names the hash of every other file, one changed byte in any file breaks the match through the `export` entry, which is not timestamped in this dossier (section 9).

## 6. `dossier.json`, version 1

Canonical JSON (RFC 8785), one line plus `\n`.

- An object per record, with the record's field names as keys; lists as arrays in a fixed order; a missing value as `null`, never omitted.
- UUIDs in lowercase; instants as `uuuu-MM-dd'T'HH:mm:ss.SSS'Z'`; durations in ISO 8601 (`PT26H3M`). A sighting with `dayPrecision` true writes `asOf` as `uuuu-MM-dd`.
- Every customer string (tenant and service names, environments, events, commits, package URLs, upload-gap reasons, people's names) passes the core's `TerminalText.safe` first. People appear by display name only while their identity exists; an erased person shows as the actor `user:<uuid>` with no name. Email addresses never appear.
- A golden file pins the bytes for a fixed dossier.

Top-level members:

| Member | Content |
|---|---|
| `dossier` | The format version, `1` |
| `statement` | The fixed statement above |
| `limitations` | Six fixed sentences: recorded times are the service's own; a period with no recorded deploy shows no upload, not what ran; known-when is today's ledger answer and proves nothing before a source's coverage begins; withdrawals are not recorded; source documents, manifests and query bodies are not included; an entry with no anchor was not yet timestamped |
| `generatedAt` | The dossier's time |
| `tenant` | `id`, `name`, `chain` (the chain id) |
| `scope` | `kind` (`service` or `vulnerability`), `service`, `vulnerability`, `from`, `to`; the members that do not apply are `null` |
| `serviceName` | The service's current name for a service scope, else `null` |
| `chain` | `chain`, `headSeq`, `headHash`: the tenant chain's head that the dossier describes, before the `export` entry |
| `deploys` | Each recorded deploy or release the dossier cites: `entry` (`chain`, `seq`, `hash`, `recordedAt`), `deploy`, `service`, `serviceName`, `environment`, `event`, `commit`, `reportedAt` (reported by customer), `metadata`, `sbom`, `report` (artefact hashes), `components`, `componentsWithPurl` |
| `currentAtStart` | Ids of the deploys in production at the period's start, one per production environment |
| `quietPeriods` | `environment`, `from`, `to`: neighbouring recorded deploys, or the period's ends, at least 24 hours apart |
| `uploadGaps` | Uploads that failed and were reported: `entry`, `service`, `environment`, `event`, `commit`, `failedAt`, `reason` |
| `findings` | One per finding, with its whole history (below) |
| `coverage` | One per public source: `source`, `firstSnapshot`, `firstSnapshotSeq`, `snapshots`, and `gaps` (`kind` `missed`, `unavailable`, `partial` or `invalid`; `from`, `to`, `seq`, `failed`, `notAsked`). `firstSnapshotSeq` and a gap's `seq` are system entries: they are in `evidence/system.jsonl` only when `systemSeqs` lists them, and otherwise available on request |
| `anchoring` | For every cited entry: `chain`, `seq`, `anchor` (the first anchor covering it) and `qualifiedAnchor` (the first qualified one), either `null` when none covers it yet |
| `anchors` | Each named anchor once: `id`, `root`, `treeSize`, `provider`, `qualified`, `genTime`, `token`, `trust`, and `leaves` (`chain`, `seq`, `entryHash`, `index`, `proof`) |
| `systemSeqs` | The seqs of the system entries the dossier holds, sorted: each cited system seq, and the entries that link it to its anchors |

A finding holds: `finding`, `service`, `serviceName`, `environment`, `ids` (at most 50) and `idsCut`, `component` (`deploy`, `position`, `purl`), `opened` (an entry reference), `exploitedAtOpen`, `basis` (`source`, `record`, `systemSeq`), `notAffected`, `alerts` (`entry`, `message`, `recipient`, `recipientName`, `reason`, `delivery`), `acknowledged` (`entry`, `message`, `actor`, `name`), `closed` (`entry`, `as` `fixed`, `removed` or `not_applicable`, `deploy`, `at`), `clock` and `knownWhen` (`ids`, `listed`, `exploited`; each sighting has `source`, `record`, `grade`, `asOf`, `dayPrecision`, `historyRef`, `document`, `systemSeq`, `via`, `viaSha256`).

`clock`: `opened` is the `finding_opened` entry's time; `firstAcceptedAlert` is the earliest `alert_sent` entry with delivery `accepted` that lists the finding; `acknowledged` and `closed` are the entries' times (`closed` is the closing deploy's recorded time). `timeToAcknowledge` runs from the first accepted alert. `timeToFix` runs from the first accepted alert, or from `opened` when none was accepted (`fixMeasuredFrom` `alert` or `opened`). A finding closed as `not_applicable` was never fixed: a later deploy still ran the version it was opened on, and the ledger no longer read that version as affected (issue #16). Its `timeToFix` and `fixMeasuredFrom` are `null`; `closed` keeps its time. A duration is never negative; the raw times stay.

Known-when is the ledger's answer on the day of the export, for the package of the finding's opening component. A finding with no vulnerability of today's answer sharing an identifier has `knownWhen` `null`.

## 7. Scope

- **Service and period** (`from` before `to`, `to` not after the export): the service's `deploy` and `release` events recorded in the period; for each production environment the last `deploy` before `from`; the service's upload gaps in the period; every finding of the service opened before `to` and not closed before `from`, with its whole history.
- **Vulnerability** (one identifier, compared case-insensitively): every finding of the tenant, in any service, whose identifiers include it, with its whole history. No period.

The tenant chain goes in whole in both, because the chain links only as a whole.

## 8. What `verify.sh` checks

`sh verify.sh [-t TRUSTFILE] [FOLDER]` needs a POSIX shell, OpenSSL 3.0 or later, and `awk`, `cat`, `cut`, `find`, `grep`, `mkdir`, `rm`, `sed`, `sort`, `tr`, `xargs`. It uses no network, reads the folder only, and writes only to a private temporary folder it removes. It prints `ok:`, `FAILED:` or `note:` lines.

1. **Checksums.** The files of layout v1 that are always present are there (`SHA256SUMS`, `evidence/entries.jsonl` and `dossier.json`, without which the folder is not a dossier, exit 2; and `README-verify.md`, `verify.sh`, `dossier.pdf`, `evidence/system.jsonl` and `ledger/citations.txt`, each a failure when missing), and `find` reads the whole folder (a folder it cannot read is a failure; its own messages are not shown). `SHA256SUMS` lists every file but itself and `evidence/entries.jsonl`, each with its SHA-256, safe paths, no repeats, and the folder holds no other file.
2. **The tenant chain.** No control character (a byte below 0x20 other than the line feed, which RFC 8785 never writes; the checks read a copy with each such byte written as `?`, since some awks end a line at a NUL byte). Seq 1, 2, 3 in order, one chain and one tenant, each `prev` the hash of the line before, the last entry of type `export` naming this `SHA256SUMS` and no artefacts.
3. **System entries.** No control character, as in check 2. Seqs only go up, on one chain without a tenant; within each run of consecutive seqs, each `prev` is the hash of the line before.
4. **Anchors.** Per anchor: `token.tsr` and `trust.pem` are the files `anchor.txt` names; each leaf is of the tenant chain or of one other chain across all the anchors, the system chain of `system.jsonl` when it holds entries; each leaf is the hash of its entry and its proof leads to the root; `gen-time` equals the token's time; the token signs the root, checked with `openssl ts -verify -digest <root> -token_in -in token.tsr -CAfile <trust file> -untrusted trust.pem -attime <gen-time seconds>`. The script prints the SHA-256 fingerprint and subject of each `trust.pem` certificate and of each token's signer, to compare with the provider's published ones. The line of a token that verified ends with what `anchor.txt` names, `anchor.txt names provider <name>, qualified <true|false> (not checked: ...)`: nothing checks those two lines.
5. **Coverage.** Counting only anchors whose token verified: tenant entries up to the highest tenant leaf, and every entry of a system run up to its highest leaf, are timestamped. Later entries are "not yet timestamped". The `export` entry never counts. Then, as notes that change no exit code, the verified anchors in `gen-time` order (ties by anchor id), per chain and per system run: each anchor whose leaf is above those of the anchors before it prints `note: <tenant|system> chain: entries <a> to <b>, recorded between <earliest> and <latest>, first timestamped in this dossier by anchor <id> at <gen-time>` (`entry <a>, recorded <t>` for one entry), where `<earliest>` and `<latest>` are the earliest and the latest `recordedAt` of all the entries `<a>` to `<b>`, read by position (`?` when none of them has one). For the tenant chain `<b>` never passes the last entry before the `export` entry. Then, in seq order, each entry whose `recordedAt` is earlier than that of the entry before it (in the tenant chain seq - 1; in the system chain the seq before it in its run) prints `note: <tenant|system> chain: entry <s> was recorded at <t>, before entry <s-1> (<t'>)`. A host clock stepped back can do that in a genuine record.
6. **Artefacts.** Each file in `artefacts/` hashes to its name, and some tenant entry before the `export` entry names that hash. A folder inside `artefacts/` that `find` cannot read is a failure.
7. **Ledger citations.** Each line names a system entry of the dossier that holds the cited artefact; a `body` is the document itself.

**The trust anchor comes from the verifier.** With `-t`, the trust file is the verifier's own PEM file of the root certificates of the service's timestamp providers, obtained independently of the dossier (for a qualified provider, from the EU trusted list); the dossier's `trust.pem` is used only as untrusted intermediates. The list of the service's providers and their root certificates comes from the service's operator (once this document is published, from this document), never from the dossier's `anchor.txt` files, whose `provider` lines whoever holds the dossier can change. An anchor that names a provider not on that list, or whose signer differs from the provider's published certificate, is a reason to reject the dossier. Without `-t`, the command uses `-CAfile trust.pem`, which shows only that the token matches the certificates the service stored: anyone can make a certificate chain. An anchor stored without a certificate chain is still checked with `-t`; without `-t` it counts as a failure.

**Nothing counts that is not timestamped.** A hash chain alone proves nothing, because anyone can compute one. An anchor shows that the entries it covers existed no later than its `gen-time`. It does not show who wrote them: a token names the provider that signed it, not who asked for it, so the dossier does not prove who wrote its entries.

**A record rewritten and timestamped again.** Whoever holds a dossier can rewrite entries and have them timestamped again later; the anchors then carry the later `gen-time`, and the dossier still exits 0. The service timestamps each entry within about an hour of its `recordedAt` (outages aside), and a dossier ships that first anchor for every entry it cites (`anchoring` in `dossier.json`, section 6; the PDF shows each cited entry with its anchors). So the check is per entry: for each cited entry, take the note of check 5 whose range holds its seq, and compare that anchor's `gen-time` with the entry's own `recordedAt` in `evidence/entries.jsonl` (or `evidence/system.jsonl`). For those entries a long gap is a reason to ask the service's operator. A range's earliest time can be long before its anchor in a genuine dossier, because entries the dossier does not cite may have been first timestamped by an anchor it does not ship. A note that an entry was recorded before the entry before it is also a reason to ask.

**The script in the dossier.** A `verify.sh` shipped in a dossier is only as trustworthy as whoever handed the dossier over: read it before running it. Once this document is published, use the script published with it, or compare the SHA-256 of the dossier's copy with it.

### Exit codes

The first that applies:

| Code | Last line | Meaning |
|---|---|---|
| 1 | `dossier NOT verified` | A check failed |
| 2 | `cannot verify: ...` or `usage: ...` | A tool is missing, OpenSSL is older than 3.0, the arguments are wrong, or the folder is not a dossier. Checked before anything else |
| 3 | `dossier consistent; the timestamp signers were checked only against certificates shipped in the dossier: ...` | Every check passed, but without `-t` |
| 4 | `dossier consistent; ... not yet timestamped: ...` | Every check passed with `-t`, but some entries (named by seq) are not yet timestamped, or the dossier holds no anchor |
| 0 | `entries timestamped: every entry before the export entry is covered by an anchor whose token verified against your trust file, which shows when they existed, not who wrote them; dossier.json, dossier.pdf, ledger/citations.txt, README-verify.md, verify.sh, the provider and qualified lines of anchor.txt and the export entry itself are bound only by the export entry, which is not yet timestamped` | Every check passed with `-t`, and every entry before the `export` entry is covered by a verified anchor |

## 9. What a dossier does not show

- The `export` entry is anchored only at the next hourly anchor. Until then its own fields (the scope and period, `throughSeq`, the actor and `recordedAt`) and what is bound only through it (`dossier.json`, `dossier.pdf`, `ledger/citations.txt`, `README-verify.md`, `verify.sh`, and the `provider` and `qualified` lines of `anchor.txt`) are bound to the anchored record by a hash that a forger could recompute. Every later dossier of the tenant contains this `export` entry with its anchor. To check that a later dossier binds an earlier one: hash the earlier dossier's `SHA256SUMS`; find the `export` line of the later dossier's `evidence/entries.jsonl` whose `checksums` is that hash (its line number is its seq); and check that the later dossier timestamps that seq (its notes of check 5, and exit 0, or an exit 4 that does not name it). This binds the earlier dossier only when both are handed over.
- Who wrote the entries. An anchor shows that they existed no later than its `gen-time`, not who wrote them. Whoever holds a dossier can rewrite entries and have them timestamped again later (section 8).
- Who made the dossier. Nothing in it shows that the service made it. Until the service offers a way to check that, whoever relies on a dossier can ask the service's operator to confirm the zip's SHA-256 and its `export` entry (chain, seq and `checksums`).
- What the `provider` and `qualified` lines of `anchor.txt` say: they are not checked (section 3).
- `verify.sh` does not read `dossier.pdf` or `dossier.json`; they are the service's reading of the entries, and each statement cites an entry by chain and seq.
- Certificates are checked at the token's own time, so a token still verifies after its certificate expired. Revocation is not checked, and old anchors are not re-timestamped yet. The provider's raw reply is not stored beside the token.
- The ledger records no withdrawals: a sighting may refer to a record its source later withdrew.
- Only what was uploaded or observed is recorded. A period with no recorded deploy shows that no upload reached the service, not what ran.
