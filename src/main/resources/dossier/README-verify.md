# Verifying this dossier

This folder is an export of one customer's evidence record, kept by the Witnyx service. You can check it
yourself, without the service and without a network connection, with the script `verify.sh` in this folder.

This record shows events as received and observed by the service. It is not legal advice, and it does not show that a product was free of defects.

## What the folder holds

- `dossier.pdf` and `dossier.json`: the dossier for people and for machines. Every statement in them cites an
  evidence entry by its chain and seq.
- `evidence/entries.jsonl`: the customer's whole evidence chain, one entry per line, from the first entry to the
  `export` entry that was added when this dossier was made.
- `evidence/system.jsonl`: the entries of the service's own chain (what it fetched from public sources) that the
  dossier cites, with the entries that link them to an anchor.
- `artefacts/`: the files that the cited entries name (SBOMs, upload metadata, reports), each named by its SHA-256.
- `anchors/<id>/`: one folder per anchor. `anchor.txt` holds the Merkle root, the leaves and their proofs;
  `token.tsr` is the RFC 3161 timestamp token on the root; `trust.pem` is the provider's certificate chain as the
  service stored it (it may be absent).
- `ledger/citations.txt`: the public sources the dossier cites, by document hash and system entry.
- `SHA256SUMS`: the SHA-256 of every file except itself and `evidence/entries.jsonl`.

## What you need

- A POSIX shell (`sh`) and the usual tools (`awk`, `sed`, `grep`, `sort`, `find`, `xargs`, `cut`, `tr`, `cat`,
  `mkdir`, `rm`), as on any Linux or macOS system.
- OpenSSL 3.0 or later. Run `openssl version`: it must print `OpenSSL 3` or higher. The `openssl` that macOS
  ships is LibreSSL, which cannot check a token at the token's own time: install OpenSSL 3 from a package manager
  and put it first on your `PATH`. The script stops with exit code 2 if the version is wrong.
- The list of the service's timestamp providers and their root certificates, from the service's operator (once the
  format document is published, from that document), never from the dossier's `anchor.txt` files; and those root
  certificates in one PEM file that you obtained yourself (next section).

## Why the trust file must come from you

Each anchor's token is signed by a timestamp provider. Anyone can make a certificate chain that looks like a
provider's, so the `trust.pem` inside this dossier proves nothing about who signed a token: someone who rewrote the
dossier could have shipped their own. Only certificates that you obtain independently of the dossier can show who
signed.

Where to get them: ask the service's operator for the list of the service's timestamp providers and their root
certificates (once the format document is published, it holds that list). Do not take the list from the dossier:
the `provider` line of each `anchor.txt` is text that whoever holds the dossier can change. A dossier can hold
anchors of more than one provider, so your trust file must hold the root certificates of every provider on the list;
a token whose provider's roots are missing from it fails. An anchor that names a provider not on the list, or whose
signer is not the provider's published certificate, is a reason to reject the dossier. The script prints the subject
of each certificate. For a qualified provider under the eIDAS regulation, take its root certificates from the
European Commission's EU Trusted List Browser, or from the provider's own website, and compare them with each other.
Save them all, as PEM, in one file outside this folder.

How to compare fingerprints: the script prints a `note:` line with the SHA-256 fingerprint and subject of each
token's signer certificate and of every certificate in each `trust.pem`. Print the fingerprints of your own file
with

```
openssl x509 -in your-roots.pem -noout -fingerprint -sha256 -subject
```

(this shows the first certificate of the file; with several, split them first) and compare them with the
fingerprints the provider publishes.

## Running it

The `verify.sh` in this folder is only as trustworthy as whoever handed you the dossier: someone who changed the
dossier could also have changed the script so that it always passes. Read it before you run it; it is short POSIX
`sh`. Once the format document is published, use the script published with it, or check that this copy's SHA-256
matches the published one.

```
sh verify.sh -t /path/to/your-roots.pem
```

Run it from any folder. It checks the folder that holds the script; to check another one, give its path last:
`sh verify.sh -t your-roots.pem path/to/dossier`. It only reads the dossier, and writes only to a temporary folder
under `$TMPDIR` (or `/tmp`) that it removes. Check a fresh copy of the folder, as unzipped, and do not browse it
with a file manager first: check 1 fails when any file was added, including one that a file manager adds on its
own, such as `.DS_Store` on macOS, and the failure line names that file.

Without `-t`, the script still runs every check, but checks the tokens only against the `trust.pem` files in the
dossier. That shows the dossier is consistent, not who signed it.

## Reading the output

One line per check:

- `ok: ...` the check passed;
- `FAILED: ...` the check failed;
- `note: ...` a fact that is not a failure: a certificate fingerprint, entries that were not yet timestamped,
  which anchor is the first to timestamp which entries, with the times the entries were recorded, or an entry
  recorded before the entry before it.

The last line and the exit code (`echo $?` right after the run) give the result. The first row that applies is
the answer:

| Exit code | Last line | Meaning |
|---|---|---|
| 1 | `dossier NOT verified` | At least one check failed; the `FAILED:` lines say which. |
| 2 | `cannot verify: ...` or `usage: ...` | A tool is missing, OpenSSL is older than 3.0, the arguments are wrong (an unknown option, a `-t` file that is missing or holds no certificate), or the folder is not a dossier. Nothing was checked. |
| 3 | `dossier consistent; the timestamp signers were checked only ...` | Every check passed, but without `-t`: the tokens were checked only against certificates the dossier ships. |
| 4 | `dossier consistent; ... not yet timestamped ...` | Every check passed with `-t`, but some entries are not yet timestamped (the line names them), or the dossier holds no anchor. |
| 0 | `entries timestamped: every entry before the export entry is covered by an anchor whose token verified against your trust file, ...` | Every check passed with `-t`, and every entry before the `export` entry is covered by an anchor whose token verified against your trust file. That shows when the entries existed, not who wrote them. The rest of the line names what only the `export` entry binds, which is not yet timestamped (see "What the checks do not show"). |

### Why an entry that is not timestamped is not "verified"

A hash chain shows only that its entries fit together. Anyone can write new entries and compute a new chain that
fits just as well, so a chain alone does not show when an entry was written. An anchor does: its token is signed by
an outside timestamp provider, at a stated time, over a hash that commits to the chain's latest entry and so to
every entry before it. The anchored entries existed no later than that time (`gen-time`). So the script says
`entries timestamped` only when every entry it shows, except the `export` entry, is covered by an anchor whose
token verified against your trust file. Entries that no anchor covers yet (anchors are made every hour) are not a
failure, but they give exit code 4; a dossier exported a little later includes their anchor.

## What each check shows

1. **Checksums.** The files that every dossier holds are present (`dossier.pdf`, `README-verify.md`, `verify.sh`,
   `evidence/system.jsonl` and `ledger/citations.txt` too, even when empty), and the whole folder can be read. Every
   file of the folder, except `SHA256SUMS` and `evidence/entries.jsonl`, is listed in `SHA256SUMS` with its
   SHA-256, and no other file is present. On its own this shows little, since anyone who changes a file can also
   change `SHA256SUMS`; check 2 ties it to the record.
2. **The customer's chain.** No line of `evidence/entries.jsonl` holds a control character (a byte below 0x20
   other than the line end), which canonical JSON never writes. The lines have seq 1, 2, 3 and so on; each line's
   `prev` is the SHA-256 of the line before it (its bytes, without the newline), and the first `prev` is 64 zeros.
   So no entry can be changed, removed or inserted without breaking every later link. The last line is the
   `export` entry: it names the SHA-256 of `SHA256SUMS`, and no artefacts.
3. **The service's own entries.** No line of `evidence/system.jsonl` holds a control character, the seqs only go
   up, and within each run of consecutive seqs each line links to the line before.
4. **Anchors.** For each anchor: `token.tsr` and `trust.pem` are the files `anchor.txt` names; each leaf is of the
   customer's chain or of one other chain across all the anchors, the chain of `evidence/system.jsonl` when that
   file holds entries (when it holds none, the script does not identify the other chain as the service's); each
   leaf is the hash of the entry at its seq, and its Merkle proof (RFC 9162) leads from that leaf to the root;
   `gen-time` is the time inside the token; and `openssl ts -verify` accepts the token as a signature on the root,
   at `gen-time`, from a signer that chains to your trust file. The anchored entry, and every earlier entry of its
   chain through the links of check 2, existed no later than `gen-time`. The line for the token also shows the
   `provider` and `qualified` lines of `anchor.txt`, as what `anchor.txt` names: they are not checked.
5. **What the anchors cover.** Only anchors whose token verified count. Entries up to the highest such leaf of
   their chain are timestamped; each run of `evidence/system.jsonl` must reach a leaf on its own. Later entries are
   reported as not yet timestamped, which is not a failure but gives exit code 4. The `export` entry, the last line
   of `evidence/entries.jsonl`, is never timestamped in its own dossier and does not count. Then, for each chain
   (and each run of `evidence/system.jsonl`), a `note:` line per anchor, in `gen-time` order, names the entries it
   is the first to timestamp, with the earliest and the latest time any of them was recorded (`recordedAt`) and the
   anchor's `gen-time`: `note: tenant chain: entries <a> to <b>, recorded between <earliest> and <latest>, first
   timestamped in this dossier by anchor <N> at <gen-time>` (`entry <a>, recorded <t>, ...` for one entry). Then a
   `note:` line names each entry recorded before the entry before it (in `evidence/system.jsonl`, within its run):
   `note: <chain> chain: entry <s> was recorded at <t>, before entry <s-1> (<t'>)`. These notes change no exit
   code.
6. **Artefacts.** Each file in `artefacts/` hashes to its own name, and some entry of the customer's chain before
   the `export` entry names that hash.
7. **Ledger citations.** Each line of `ledger/citations.txt` names a system entry of this dossier, and that entry
   holds the cited artefact: for `body`, the document itself; for `manifest`, a list of documents.

## What the checks do not show

- **The `export` entry, and the files only it binds, are not timestamped in this dossier.** The `export` entry
  binds `SHA256SUMS` and so every file of the dossier, but it was added when the dossier was made and is anchored
  only at the next hourly anchor. So its own fields (the scope and period, `throughSeq`, the actor and
  `recordedAt`), and `dossier.json`, `dossier.pdf`, `ledger/citations.txt`, `README-verify.md` and `verify.sh`,
  which are bound only through it, are not bound to any timestamp here: whoever holds the dossier could have
  changed them and computed `SHA256SUMS` and the `export` entry again. The entries they cite are timestamped, and
  you can read them in the `.jsonl` files. A later dossier of the same customer carries this `export` entry with
  its anchor (see "An earlier dossier in a later one" below).
- **Who wrote the entries.** A timestamp token names the provider that signed it, not who asked for it: anyone with
  an account at the same provider can have a chain of their own timestamped. An anchor shows that the entries it
  covers existed no later than its `gen-time`; this dossier does not prove who wrote them.
- **A record rewritten and timestamped again later.** Whoever holds a dossier can rewrite entries and have them
  timestamped again later; the anchors then carry the later `gen-time`. The service timestamps each entry within
  about an hour of its `recordedAt` (outages aside), and a dossier ships that first anchor for every entry it
  cites. So check the entries you rely on, the ones the dossier cites (`dossier.pdf` shows each with its anchors,
  and `dossier.json` lists them under `anchoring`): for each, find the script's `note: ... first timestamped in this
  dossier by anchor ...` line whose range holds its seq, and compare that anchor's `gen-time` with the entry's own
  `recordedAt` in `evidence/entries.jsonl` (or `evidence/system.jsonl`). For those entries, a long gap is a reason
  to ask the service's operator. A range's earliest time can be long before its anchor in a genuine dossier:
  entries the dossier does not cite may have been first timestamped by an anchor it does not ship. A note that an
  entry was recorded before the entry before it is also a reason to ask.
- **Who made the dossier.** Nothing in the dossier shows that the service made it. Until the service offers a way
  to check that, whoever relies on a dossier can ask the service's operator to confirm the zip's SHA-256 and its
  `export` entry (chain, seq and `checksums`); the operator keeps a record of each export for that.
- **The `provider` and `qualified` lines of `anchor.txt` are what the dossier says, not what was checked.** No
  anchor binds them, so whoever holds the dossier could have changed them and computed `SHA256SUMS` and the
  `export` entry again. Compare the signer's fingerprint that the script prints with the provider's published
  certificate, and check a qualified provider on the EU Trusted List yourself.
- **The script does not read `dossier.pdf` or `dossier.json`.** They are the service's reading of the entries;
  every statement cites an entry, which you can look up by chain and seq.
- **Source documents are not included.** Fetched documents, batch manifests and query bodies mix many customers'
  data, so only their SHA-256 values are here; their hashes are anchored, and they are available on request.
  Checking that a manifest lists a document needs the manifest.
- **Certificates are checked at the token's time** (`-attime`), so a token still verifies after its certificate
  expired. Revocation is not checked.

## An earlier dossier in a later one

A later dossier of the same customer holds the earlier dossier's `export` entry in its `evidence/entries.jsonl`,
and once an anchor covers that entry, it ties the earlier dossier's files to a time. To check it:

1. Compute the SHA-256 of the earlier dossier's `SHA256SUMS`: `openssl dgst -sha256 SHA256SUMS`.
2. In the later dossier, find the line of `evidence/entries.jsonl` whose `type` is `export` and whose `checksums`
   is that hash: `grep -n '"checksums":"<hash>"' evidence/entries.jsonl`. The line number is the entry's seq.
3. Run `verify.sh` on the later dossier and check that an anchor timestamps that seq: one of its
   `note: tenant chain: ... first timestamped in this dossier by anchor ...` lines covers it, and an exit code 4
   does not name it.

This binds the earlier dossier only when both dossiers are handed over: the later one's own `export` entry is again
not yet timestamped in it.

## Doing it with your own tools

You may read `verify.sh`, change it, or replace it with your own tools: every format is plain text or a standard
one.

- Each line of the `.jsonl` files is one evidence entry in RFC 8785 canonical JSON. Its hash is the SHA-256 of the
  line's bytes without the newline. The top-level keys come in this order: `actor`, `artefacts`, `chain`, `prev`,
  `recordedAt`, `seq`, `subject`, `tenant`, `type`, `v`. `recordedAt` is always UTC with milliseconds,
  `uuuu-MM-ddTHH:mm:ss.SSSZ`, so two of them compare as text in time order; the script refuses a line with any
  other form. `chain` and `seq` have at most 15 digits.
- `anchor.txt` holds one field per line: `anchor`, `root`, `tree-size`, `gen-time` (seconds since 1970, then the
  time), `provider`, `qualified`, `token` and `trust` (the SHA-256 of `token.tsr` and `trust.pem`, or `-`), then
  each `leaf <chain> <seq> <entry hash> <index>` followed by its `proof` hashes. A leaf's hash is
  SHA-256(0x00 || the 32 bytes of the entry hash); an inner node's is SHA-256(0x01 || left || right).
- `ledger/citations.txt` lines are `<source> <record> <grade> <as of> <system seq> <document sha256>
  <body|manifest> <sha256 of that artefact>`.

Two commands do the heart of check 4 by hand (`<root>` and `<seconds>` from `anchor.txt`):

```
openssl ts -reply -in anchors/<id>/token.tsr -token_in -text
openssl ts -verify -digest <root> -token_in -in anchors/<id>/token.tsr -CAfile your-roots.pem -untrusted anchors/<id>/trust.pem -attime <seconds>
```

The first prints the token's time and the hash it signs; the second prints `Verification: OK` when the token is a
valid signature on the root. Leave out `-untrusted ...` when the anchor has no `trust.pem`.
