# Follow-ups

Accepted minor points: small things to fix when the code around them is next touched. Real work is in GitHub issues, not here.

Each line ends with the id of its source plan. Remove a line in the commit that fixes it, and name the id in the commit message.

## Evidence and anchors

- Self-heal a corrupted artefact. Today it fails loudly, which is safe. (C1-82)
- Test breadth: head mismatch, depth, unmodifiable proof, fallback age, nonce paths. Test gap. (C1-87)
- Small robustness: `parse(null)`, `.tmp` sweep, mutable token array, orphan artefacts. Small points. (C1-93)
- Task 3 minors: the interim lookup, the trust guard's place, a weak assertion, the closing line. Small points. (C2-59)
- `TimestampConfig` reads PEM certificates itself. Small refactor. (C4-57)

## Ledger and feeds

- The ledger parsers and duplicate JSON members. Ingest refuses them (`ingest/StrictJson.java`); the feeds are trusted sources. (C1-62)
- `FetchExceptionTest` lists constants by hand. Test tidy-up. (C2-58)
- Task 8 minors: header tests, status comment, refused headers, untested branches, ids, manifest order, batch inserts. Small points. (C2-139)
- Task 9 minors: a skipped "built" line, mixed KEV items. Small points. (C2-148)
- Task 10 minors: a partly failed OSV run, `ofOsv` keys, test assumptions. Small points. (C2-149)
- Task 11 minors: NVD history, paging, test checks, EUVD ids. Small points. (C2-154)
- Task 12 minors: GHSA listings, stored pages, 404s, 401s, KEV pages, duplicates. Small points. (C2-160)
- Task 13: two unbounded reads outside one transaction. Harmless on an append-only ledger. (C2-169)
- `ArchiverJob`'s schedule while the context closes. The next cron run covers it. (C5B1-127)
- The start-up run's thread name. Cosmetic. (C5B1-128)
- The start-up lines about a missing GitHub token and NVD API key (`OptionalFeatureNotices`) check only `witnyx.ledger.enabled`, not NVD's own switch or the two GitHub history imports' switches, so with those off a line can still advise a key that is not used. Advice only; nothing behaves differently. (M9d-F1)
- EUVD always searches the same 2,000 lowest CVE ids (`EuvdSnapshotter.java:116`): rotate the start. (M9d-S21)
- Known-when "observed" dates show that another tenant ran an affected package earlier (`KnownWhenService.java:231`), because the ledger is shared: a known limit; show only the tenant's own date, or none. (M9d-S26)

## Tenants, keys and uploads

- Task 4 minors: non-ASCII spaces, joiners in names, rollback test, helpers, direct grants. Small points. (C2-64)
- Task 5 minors: admin messages, the admin branch's test. Small points; revocation is C2-48. (C2-72)
- Task 6 minors: hour 24, metadata cases, index pin, weaker ties, duplicates. Small points. (C2-74)
- Task 7 minors: parts read before metadata, test keys, echo test, Tomcat names. Small points. (C2-81)
- A bound on components, so the value caps can rise. Today's caps are safe. (C5B1-94)
- A parse gate weighted by size. Throughput only. (C5B1-95)
- A body trickled after an early answer. Bounded by the proxy's limits. (C5B1-98)
- The SBOM bounds count characters, so UTF-16 strings read slower. Still bounded. (C5B1-116)
- The bearer key is parsed twice. Safe. (C5B1-133)
- The place-and-file release test covers only 413. Test gap. (C5B1-134)
- V10's trigger covers `UPDATE` only. The app role cannot delete keys. (C5B1-139)
- `02-definer-role.sql` is a plain `CREATE ROLE`. Runs once per empty volume. (C5B1-140)
- Jackson's limit failures are matched by message. Boundary tests catch a rewording. (C5B1-143)
- `SbomValueCount` is long, with literal depths. Kept for parity with the core. (C5B1-144)
- Code left unused by C5B2 Task 1. Two test classes change for nothing. (C5B2-63)
- The one parse place is queued by arrival, not by tenant (`UploadGate.java:210`): a share per tenant. Issue #27. (M9d-S2)
- Two tenants sending bodies slowly fill the 4 receiving places (`UploadGate.java:118`): a per-tenant share, or a read deadline. (M9d-S7)
- No byte quota per tenant (`DeployController.java:148`): a quota in bytes, checked at upload. (M9d-S8)
- 20 unknown keys from a shared address block that address's uploads for an hour (`DeployController.java:135`): count by key prefix too, or lower the weight of an unknown key. (M9d-S20)
- The per-key upload counters are never pruned (`UploadRateLimiter.java:44`): prune keys not seen for an hour. (M9d-S25)

## Radar and alerts

- The radar's end-to-end test through the upload endpoint. `RadarEndToEndTest` still calls `DeployRecorder`. (C3-38)
- `finding-list` shows who acknowledged. The dossier names the actor (`dossier/TenantHistoryReader.java:227`); the admin list shows the time only. (C3-39)
- Turn alerts off automatically after a restore. The C5B2 runbook's step 2.3 covers it. (C3-46a)
- A liveness trace for the radar. `radar-check` already fails without the radar's summary line. (C3-46e)
- A deadlock between remediation and an acknowledgement. One side rolls back whole. (C3-54)
- Matching holds the chain lock through ledger lookups. A cost of ruling 3. (C3-55)
- One failed deploy stops the tenant's matching for the run. No trigger found. (C3-56)
- The trigger lets later events land on a closed finding. The application prevents it. (C3-57)
- An unreadable stored report reads as no decisions. Its doc promises a gap nothing counts. (C3-58)
- `MailSettingsCheck` accepts a timeout of 0. Presence is checked, not the value. (C3-59)
- Untested radar and acknowledgement paths. Test gap. (C3-60)
- `alert-recipient-remove`'s answer for an unknown tenant. Message detail. (C3-67)
- Radar code and test duplication. Small refactor. (C3-68)
- Radar tests and runbook nits. Small points. (C3-74)
- One tenant's early-sorting purls can use up OSV's 20,000-record budget for the day (`OsvSnapshotter.java:216`): a fair budget per tenant. (M9d-S3)
- One tenant can make every hourly radar run take hours (`Radar.java:118`): a cache per purl and a budget per tenant. (M9d-S6)
- The daily OSV run loads every production purl at once (`OsvSnapshotter.java:129`): stream the purls. (M9d-S10)
- The hourly alert plan loads all of a tenant's open findings at once (`AlertDispatcher.java:195`): read them in pages. (M9d-S11)
- Remediation does ledger lookups with no limit, under the radar's lock (`Remediation.java:156`): bound the lookups. (M9d-S12)
- A failed OSV batch is skipped whole, and five failures in a row stop the day's record fetching (`OsvSnapshotter.java:220`): split and retry the batch, filter the types. (M9d-S15)

## Dossier

- The "no document" refusal names no system seq. A runbook query finds it. (C4-56)
- An anchor shows how many tenants were active that hour. For the owner's awareness. (C4-60)
- `verify.sh` minors. Small points. (C4-66)
- A misread tenant chain is found after the `export` entry. The append must come first. (C4-67)
- Dossier reader minors. Small points. (C4-68)
- Dossier PDF minors. Small points. (C4-69)
- Untested dossier paths. Test gap. (C4-70)
- Dossier test hygiene. Test tidy-up. (C4-71)
- Small dossier nits. Cosmetic. (C4-72)
- `SourceCoverageReader.coverage` reads the whole system chain into memory for each export or summary (`SourceCoverageReader.java:132`): it grows with time only, not with any tenant's actions; read it in parts or keep a running summary. (M9d-S1c)

## Monthly summary

- The recipients' foreign-key race. A 500 instead of a 401. (C5B2-62)
- An index on `summary_deliveries (tenant_id, month)`. A few thousand rows a year. (C5B2-67)
- A9 is not tested end to end. Needs a crash between send and row. (C5B2-68)

## Web app and sign-in

- A `SameSite` test against a provider on another site. The runbook's manual check stands. (C5A-47)
- `HistoryCache` extends from the old head, and a history above `max-history-entries` is read in parts, not refused (`TenantHistoryReader.java`). (C5A-51, M9d-S1)
- Times in a person's own time zone. UTC is correct. (C5A-78)
- A sign-in through Vite's dev server is untried. Developer setup only. (C5A-79)
- A change without a CSRF token answers 403 before routing. Accepted. (C5A-82)
- The export form's date accepts an offset. The web app never sends one. (C5A-83)
- The API document's status lists. Docs detail. (C5A-84)
- `Cache-Control` directive order. Cosmetic. (C5A-85)
- A failed streamed export leaves its `Deflater` to the cleaner. No API to close it. (C5A-86)
- The end-to-end tests only check that a web build exists. The command builds first; CI must too (C5A-46). (C5A-87)
- `WebTest`'s property order note. Test detail. (C5A-88)
- Server base minors: resource filtering, 5xx log line, test folders. Small points. (C5A-94)
- Sign-in minors: the never-logged code test, pending session end, `MeController` check. Small points; line 102 is C5A-49. (C5A-99)
- "Made safe" tests for more fields. Test gap. (C5A-107)
- Export stream minors. Small points. (C5A-112)
- API document generator minors. Small points. (C5A-114)
- Web base minors: query hooks, `build-image.sh` messages. Small points. (C5A-121)
- Services and timeline: untested failure branches. Test gap. (C5A-126)
- Keys and alerts page minors. Small points. (C5A-128)
- End-to-end test and runbook minors. Small points. (C5A-133)
- No loopback test of the provider's connect timeout. Needs a dropping address. (C5B1-105)
- `ApiErrors` and Tomcat's session cap. No controller makes a session. (C5B1-108)
- Cache the provider's keys briefly. One request per sign-in. (C5B1-110)
- Spring's resolver WARN lines are gone. Same answers, fewer lines. (C5B1-118)
- An export form with the web off gets 404 unread. Harmless. (C5B1-121)
- `TomcatTuning` has no Tomcat condition. The service ships only on Tomcat. (C5B1-130)
- The sign-in's ERROR lines are not paced. Bounded per address. (C5B1-136)
- A concurrency test for `PendingSignIns`. Test gap. (C5B1-137)
- `getAttribute` during session expiry. Tomcat's order prevents it. (C5B1-138)
- A sign-up that waits 30 seconds on `witnyx_sign_up`'s `lock_timeout` answers 500: map SQLSTATE 55P03 to a clean busy answer. Small point. (M7-F1)
- The sign-up page's visually hidden "(opens in a new tab)" may be read once as stray text in a screen reader's browse mode. Small point. (M7-F2)
- Cross-site requests can use up an address's 20 sign-ins a minute (`ClientLimitFilter.java:94`): count only top-level navigations (`Sec-Fetch-Dest: document`). (M9d-S17)
- About 100 IPv4 addresses can fill the 1,000 pending sign-ins, and then everyone gets 503 (`PendingSignIns.java:187`): keep the sign-in request in a cookie. Issue #26. (M9d-S4)
- The sign-up caps are shared by everyone (`SignUpController.java:121`): a cap per address. Sign-up is off by default. (M9d-S19)
- Stale sessions stay in Tomcat's cap and can be kept alive without a call to `/api/v1` (`SignIn.java:645`): end them by age, not by a call. The limit of 5 per person makes it smaller. (M9d-S22)
- The history limit is per read, not per heap: several large workspaces read at once, or the cache, the monthly summary and an export together, can still use up the memory, and an export holds about twice one read (`HistoryCache.java`, `DossierExporter.java`): add a global read permit, or read the history in parts. (M9d-S1b)

## Proxy and limits

- Before IPv6 is turned on: eviction and counting by `/48`. IPv6 stays off (§5.2 item 6). (C5B1-99)
- One shared `LogPacer`. Small refactor. (C5B1-104)
- The proxy's healthcheck uses `curl -k`. The runbook checks the certificate from outside. (C5B1-113)
- Caddy's `tls internal` writes an ERROR line in tests. Tests only. (C5B1-114)
- Caddy's `path` matcher ignores case. The body is never read there. (C5B1-117)
- `SessionCapFilter.refused()` logs under its lock. Once a minute at most. (C5B1-129)
- `BodyGateFilter` answers 415 to a bodiless non-`POST`. Stricter than needed. (C5B1-131)
- Duplicated filter helpers and refusal methods. Polish. (C5B1-132)
- A reservation given back after eviction. Needs 10,000 addresses between. (C5B1-135)
- The proxy passes DEL and C1 controls. The app's firewall refuses them. (C5B1-141)

## Kubernetes and operations

- The shutdown bean order is unverified. Runbook detail. (C1-55)
- Task 14 minors: placeholders, the counts glob, linked worktrees, test names. Small points. (C2-170)
- `migrate` has no memory limit. Short-lived. (C5B1-142)
- `deploy.sh`'s words on a first deploy. Right behaviour, odd words. (K1-93)
- The proofs' habits. A note for later proofs. (K1-96)
- The encryption check reads settings, not stored values. A later disable on the server passes it. (K3-175)
- `pg_restore`'s own error lines may quote a value. Only on a broken dump. (K3-176)
- `restore-drill.sh` restores an unchecked dump as the superuser: check the dump's list first, or restore as a lesser role. (M9d-S24)
- `verify.sh` does not check its temp-file writes, so a full TMPDIR can hide failures (`verify.sh:985`): fail closed. (M9d-S27)
- The C1 runbook accepts the backup host's key on first use (`c1-runbook.md:212`). History, not for self-hosting; the guide now says to check the fingerprint. (M9d-S28)

## Docs and runbooks

- `AGENTS.md`: "before every filter that does work". Wording. (C5B1-122)
- The runbook's unmeasured "less than half a second". Wording. (C5B1-123)
- The runbook folder ban checks two prefixes. Polish. (C5B1-147)

## Tests and build

- Test wiring: a duplicated test password, a substring `.gitignore` check. Test tidy-up. (C1-98)
- Task 1 minors: the YAML test's proxy, the README clone's credentials. Small points. (C2-57)
- `DefinerRoleTest` changes a server-wide role. Safe while tests run one by one. (C5B1-109)
- `ProxyTest` binds fixed ports. No parallel Surefire. (C5B1-145)
- Two tests take a free port before binding it. Run one Maven at a time. (K1-94)
- `WebTest` (and so `LegalPagesTest`) picks its server port with `ServerSocket(0)`, closes it and binds it later (`WebTest.java:91`, `freePort` at `:162-167`): another process can take the port meanwhile, and with `SO_REUSEADDR` a wildcard bind can even sit beside another process's loopback listener, so the test then talks to a foreign answer. Seen mostly on macOS; rerun the class. Fix: bind port 0 and read the port back once the server listens. (M9d-F2)
- `scripts/notice.sh check` counts a library as named when its name appears only inside a URL (`logback` in `https://github.com/qos-ch/logback`), since the left boundary accepts `/`. Today every library is named in NOTICE's text too. Add `/` and `:` to the excluded characters before the boundary, with a test. (M9d-F3)
- Test helpers copied across tests (tamper and array helpers in `AnchorSchemaTest`; chain-tenant-then-scope in `AnchorServiceTest`, `AnchorCitationsTest`, `EvidenceLogTest`, `EvidenceVerifyTest`, `AnchorSchemaTest`; client and pem in `EvidenceIsolationTest` and `EvidenceIntegrityTest`) belong in `DatabaseTest` or a test-support class. (M9b-F5)
- Not affected, `max-attempts` and refusal are not tested for an acknowledged finding that becomes exploited; they share the code paths pinned for open findings. (M9b-F6)
- `UploadLimitsTest.withTwoUploadsOfItsTenantBeingReceivedAnUploadIs429WithItsOwnMessage` can hang the whole suite, since its `HttpClient` request has no timeout; give it one. (M9c-F5)
- Each `DemoTest` context leaves its temporary artefacts folder, about 5 MB after the seeding, as `WebTest` leaves its own; delete it when the context closes. (M9c-F6)
- `DemoComposeFileTest` does not refuse a `networks` entry, so an edit could put the demo on the proxy's external `edge` network unnoticed; assert it has none, and that `migrate` has no health check. (M9c-F8)
- Only `DemoSnapshotTest` sees the demo's outbound requests, and only through `FeedFetcher`: a later client with its own `HttpClient`, as `ProviderClients` and `TimestampConfig` build, would call out in the demo unnoticed, since CI has network access. A default `ProxySelector` in `DemoTest` that records any non-loopback address would catch it. (M9c-F9)

## Before a later change

- Per-address limits are open. The owner decides before `WITNYX_SIGNUP_ENABLED` goes on. (M7-F3)
- The server reads OSV records itself and does not follow core 0.4's upstream CVE IDs or distro release rules (`OsvVulnerability.ids`, `appliesTo`); the radar may show findings the CLI rules out. (M9b-F2)
- `DossierExporter` holds the chain row's `FOR UPDATE` lock from the append while it reads the whole tenant chain, so that tenant's appends wait during an export (bounded by the 120 s statement_timeout). If the append and the read are ever split, decide on purpose whether an undelivered export stays in the record; `DossierExporterTest` pins today's rollback. (M9b-F3)
- `witnyx_anchor_add` does not check the root, `p_qualified` or the token, so the application role can still record an anchor with a made-up root over real heads; that is less than its old raw INSERT, and `evidence-check` and the verifier report a root or token that does not match. (M9b-F4)
- `ResponseClock.java:47-49` (and the dossier's `EvidenceClock.java:46`, same rule) take the first accepted alert; a finding acknowledged with no accepted delivery (an email recorded failed that arrived anyway) and then exploited gets its first alert after the acknowledgement, so time to acknowledge reads zero. Rare. (M9b-F7)
- The operator contact's `mailto:` href takes `?cc=`, a `,` second address or a `mailto:` prefix, since `isOneAddress` allows them; only the operator sets it. Tighten the check for the contact or percent-encode the href. (M9b-F8)
- `openapi.json` lists `401` for the anonymous `GET /api/v1/instance`, because `ApiDocument.errors` adds it to every operation. (M9b-F9)
- A public-address check with DNS pinning for any URL taken from data. No code fetches such a host yet (C2 ruling 14). (C1-63)
- Before a second app instance: database locks and shared stores. One instance is the design (D12); `AGENTS.md` says so. (C2-131)
- The demo's recording leaves out EUVD and ENISA's KEV dump until their data terms are confirmed; add them to the recording then. (M9c-F1)
- Safari cannot sign in to the demo over http, since the session cookies are `Secure` (M9c decision 9); M9c's check confirmed it in Safari 27.2 and WebKit 26, while Firefox 160 and Chromium 141 signed in. (M9c-F2)
- Web exports stay off in the demo until amendment A17 is decided. (M9c-F3)
- In the demo, the hourly radar (at :55) or anchor run (at :20) can overlap the seeder's own call and make it skip its run (about 1 start in 500 to 1,000), so the first screen may miss deploy B's fixed finding; the seeder should wait for the job's lock, or the demo should turn those two crons off. (M9c-F4)
- Any web page the demo's user has open can fill the demo's 1,000 waiting sign-ins with cross-site requests to `127.0.0.1` and hold its sign-in at `503` for 3 minutes after it stops; it is not a way in without the code. Count only requests a browser sends as a top-level page (`Sec-Fetch-Dest: document`), or say so in the guide's demo section. The same cross-site GETs can fill a shared address's 10 pending sign-ins (`SignIn.java:649`). (M9c-F7, M9d-S18)

## The owner's Mac

- Dangling Docker volumes on the owner's Mac. The owner's choice. (K3-190)
- Old local Docker images from proof runs. The owner's choice. (W-82)
