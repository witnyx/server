# Runbook: self-service sign-up for the beta (plan M7)

> History: this runbook is how the hosted service at witnyx.dev was planned to run (plan M7). It is not the guide for your own server: see [docs/self-host.md](../self-host.md). Its commands, names and counts are as of that plan; the code and its tests are the reference.

The owner does these steps; an agent may prepare commands and drafts, but never switches sign-up on, changes a cap on the server, accepts an agreement, writes to a person who signed up, or reads a person's address. Sign-up is the clean-slate spec's section 8.4 (decision D27): a person whose sign-in carries a verified email address that no sign-in link and no invitation knows may create a workspace, within two caps. Everything else about the web app is in `c5a-runbook.md`, `c5b1-runbook.md` and `c5b2-runbook.md`; the cluster's steps are plan M5's.

When plan M7 was written, no command of this runbook was run against a server. The code, the migration and the page were proven on a scratch copy of the repository with its test database (PostgreSQL 18), its test sign-in provider and a headless browser. The SQL of steps 2, 7 and 8 was not run; each answer below is read from the migration and its tests.

## 0. Decisions needed first

| Decision | Who | Until it is made |
|---|---|---|
| An SMTP provider for the app's mail (launch gate 8), and alerts on | you | sign-up works, but you get no email about it (step 5) |
| The caps, if not 25 workspaces and 5 sign-ups a day | you | the defaults hold |
| Launch gate 7: row-level security on the evidence tables, and per-address limits; plan M7 builds neither | you | your answer becomes an issue or a FOLLOWUPS line; decide before sign-up goes on |

## 1. What M7 adds

- **Migration V12** (`V12__self_service_sign_up.sql`):
  - the table `document_acceptances`: one row per document a person accepted (`beta-terms` or `processing-agreement`), with its version, the person as `user:<uuid>` and the time. It is append-only, under row-level security, and it stays when the person is erased (step 8);
  - the function `witnyx_sign_up`, the fifth `SECURITY DEFINER` function, owned by `witnyx_definer`. In one transaction, under a lock every sign-up takes, it checks the caps and makes the evidence chain, the tenant, the person, their sign-in link and both acceptances.
- **The sign-in.** With sign-up on, a verified account that no one knows is sent to `/signup` instead of `/?signin=not-invited`. The session then holds the pending sign-up and its place among the pending sign-ins, for 30 minutes at most (15 without a request) and 5 submissions.
- **The pages.** `/signup` ("Create your workspace") and `/welcome` (the first steps: a service, then its upload key).
- **The API.** `GET /api/v1/signup` gives the two documents' addresses and versions; `POST /api/v1/signup` makes the workspace and signs the person in.
- **Your email.** One message to the address in `witnyx.signup.notify-to` for each sign-up, none while it is empty (step 5).
- **With sign-up off, nothing changes**: the sign-in, the pages and the API answer exactly as before V12.

## 2. The migration and the backups

V12 runs with the others on the first start. Check it as the database owner, the way your deployment runs the owner's SQL (plan M5's steps on the cluster):

```sql
SELECT string_agg(version, ',' ORDER BY installed_rank) FROM flyway_schema_history WHERE success;
SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relname = 'document_acceptances';
SELECT tgname, tgenabled FROM pg_trigger WHERE tgname = 'document_acceptances_append_only';
SELECT proname, pg_get_userbyid(proowner) FROM pg_proc WHERE proname = 'witnyx_sign_up';
```

Expected, in order:

```
1,2,3,4,5,6,7,8,9,10,11,12
document_acceptances|t|f
document_acceptances_append_only|O
witnyx_sign_up|witnyx_definer
```

- **Backups.** The counts file beside each dump has 21 lines now, ending with `document_acceptances <n>`.
- **The restore drill** (C2 step 9.1, and `deploy/k8s/restore-drill.sh`) compares all 21 counts, checks row-level security on the eighteen tables, and checks that the nine definer functions belong to `witnyx_definer`.

## 3. The settings

| Setting | Environment | Default | Meaning |
|---|---|---|---|
| `witnyx.signup.enabled` | `WITNYX_SIGNUP_ENABLED` | `false` | Offers a workspace to a verified sign-in that no one knows |
| `witnyx.signup.max-workspaces` | `WITNYX_SIGNUP_MAX_WORKSPACES` | `25` | The most workspaces that may exist; every tenant counts, yours included |
| `witnyx.signup.max-per-day` | `WITNYX_SIGNUP_MAX_PER_DAY` | `5` | The most sign-ups in the 24 hours up to each new one |
| `witnyx.signup.terms-version` | `WITNYX_SIGNUP_TERMS_VERSION` | empty | The beta terms' version the page shows: exactly the `Version:` line of `beta-terms.html` |
| `witnyx.signup.dpa-version` | `WITNYX_SIGNUP_DPA_VERSION` | empty | The processing agreement's version: exactly the `Version:` line of `processing-agreement.html` |
| `witnyx.signup.notify-to` | `WITNYX_SIGNUP_NOTIFY_TO` | empty | Where the email about each sign-up goes: one address of at most 254 characters. Empty: no email and no log line |

- **Where.** Set them in the app's environment. On the cluster that is plan M5's `lean` overlay; nothing else sets them. Do not also set `witnyx.signup.*` in the settings file.
- **A version** is 1 to 40 letters, digits, dots, hyphens or underscores, starting with a letter or digit, such as `2027-01-15`.
- **The website's address** (`witnyx.web.website-url`, C5B2 step 3) must be set: the page links `<website>/beta-terms.html` and `<website>/processing-agreement.html`.
- **A setting that fails its check turns sign-up off, not the web.** The start-up log then has one `sign-up: ...; sign-up stays off ...` line (step 9), and a verified account that no one knows is refused as before.
- **A cap below 0 stops the app at start-up.** A cap of 0 lets no one sign up, and the page says the beta is full.

## 4. Switch sign-up on, or off

**On (launch day, spec section 8.2, step 6).** Only once every decision of step 0 is made and the website shows both pages with their `Version:` lines:

1. Set `WITNYX_SIGNUP_ENABLED=true`, `WITNYX_SIGNUP_TERMS_VERSION` and `WITNYX_SIGNUP_DPA_VERSION` in the app's environment.
2. Redeploy the app (plan M5's steps).
3. Check the log has no `sign-up:` ERROR line since the start.
4. In a private browser window, sign in with an account that has no workspace: you land on "Create your workspace", and its two links open the two pages, each showing the version beside its box. Close the window without creating anything, or create a workspace and keep it as your test one (it counts against the caps).

**Off.** Set `WITNYX_SIGNUP_ENABLED=false` (or remove it) and redeploy. People already signed up keep their workspaces and sign in as before. A sign-up page that is open at that moment ends: its next request answers that the sign-up has ended.

**A new version of a document.** Publish the page with its new `Version:` line first, then change the setting and redeploy. A redeploy signs everyone out: sessions are kept in memory, so the restart ends every open sign-up form (its person signs in again) and every signed-in session.

## 5. Each sign-up, and the caps

**Your email.** Each sign-up sends one message to the address in `witnyx.signup.notify-to`, none while it is empty, subject `Witnyx: a new workspace signed up`, with the workspace's name, the tenant's ID, the person as `user:<uuid>` and the time. It never holds the person's name or address. It goes out only while alerts are on (C3 step 5), after the workspace exists; a failure is logged (step 9) and never undoes the sign-up.

**Who signed up.** With the owner's SQL, by the IDs in the email (`<uuid>` is the person's, from `user:<uuid>`):

```sql
SELECT t.name, t.created_at, i.display_name, i.email FROM identities i JOIN tenants t ON t.id = i.tenant_id WHERE i.id = '<uuid>';
SELECT document, version, accepted_by, accepted_at FROM document_acceptances WHERE tenant_id = '<tenant>' ORDER BY id;
```

Expected: one row with the workspace, when it was made, the person's name and address; then two rows, `beta-terms` and `processing-agreement`, with the versions they accepted, `user:<uuid>` and the same time. The address is the customer's contact for sub-processor changes and breach notices (the processing agreement's "Notices"). Keep the list of sub-processor versions you publish: the acceptance's time tells which one applied (R23).

**How full the beta is:**

```sql
SELECT (SELECT count(*) FROM tenants) AS workspaces, (SELECT count(DISTINCT tenant_id) FROM document_acceptances WHERE document = 'beta-terms' AND accepted_at > now() - interval '24 hours') AS last_24_hours;
```

**Raise a cap.** Change `WITNYX_SIGNUP_MAX_WORKSPACES` or `WITNYX_SIGNUP_MAX_PER_DAY` and redeploy; no release is needed, and a redeploy signs everyone out: every open sign-up form ends and every signed-in person signs in again. The caps are read at each sign-up, under a lock, so two people can never both take the last place.

**At a cap** the page says: "The beta is full for now. Write to <contact> to hear when there is room." (`<contact>` is `WITNYX_WEB_OPERATOR_CONTACT`; with none set: "The beta is full for now. Ask the person who runs this server when there will be room.") You can still add a workspace yourself with `tenant-create` and invite the person with `identity-create` (C5B2 step 5.2): the caps never refuse you, though your workspace counts towards `max-workspaces`. That way records no acceptance, so take the person's acceptance outside the service.

**More people in one workspace.** Not in the beta's self-service: invite them with `identity-create`, as C5B2 step 5.2 says.

## 6. The wording on the page

The lawyer reviews these strings together with `beta-terms.html`, `processing-agreement.html`, `service-privacy.html` and `sub-processors.html`. Change none of them without the lawyer: the code, its tests and this section change together.

**"Create your workspace" (`/signup`)**

- Heading: `Create your workspace`
- Text: `Your sign-in worked, and this account has no workspace yet. Name your workspace, and accept the beta terms and the processing agreement to create it.`
- Fields: `Workspace name`, `Your name`
- First box, unticked: `I accept the beta terms, version <terms-version>.` (the words `beta terms` link to `<website>/beta-terms.html`, in a new tab)
- Second box, unticked: `I accept the processing agreement, version <dpa-version>, for the personal data my workspace holds.` (the words `processing agreement` link to `<website>/processing-agreement.html`, in a new tab)
- Both links also have the hidden description `(opens in a new tab)`
- Button: `Create your workspace`
- Before sending: `Enter a name for your workspace.`, `Enter your name.`, `Use at most 200 characters.`, `Accept the beta terms to continue.`, `Accept the processing agreement to continue.`
- Answers: `The beta is full for now. Write to <contact> to hear when there is room.` (with no contact set: `The beta is full for now. Ask the person who runs this server when there will be room.`); `Sign in again to continue.`; `The documents changed while this page was open. Read them again, then accept them.`; `This sign-up has ended. Sign in again to start over.`; `Check both names: 1 to 200 characters each, without control characters.`; `The workspace could not be created. Please try again.`; `The sign-up could not be read. Please try again.`

**The first steps (`/welcome`)**

- Heading: `Your workspace is ready`
- Text: `Two steps start your record: add the service you deploy, then make an upload key for your pipeline.`
- Then the existing `Add a service` form, and `Make an upload key` with a link `Upload keys for <service>` per service, or `Add a service first. Its upload keys are on its own page.`

**What is recorded.** For each box: the document (`beta-terms` or `processing-agreement`), the version shown, the person as `user:<uuid>` and the time, to the millisecond, in UTC. Nothing else from the form is recorded but the two names.

**Points:**

The hosted service's business plan; not part of this repository.

## 7. Erasing a person who signed up

`identity-erase` works as for any person (C5B2 step 8): it deletes the person's name, address and sign-in link; their sessions end at their next request. Their `document_acceptances` rows stay, naming only `user:<uuid>`, as the evidence does (spec section 6.4). Write the erasure into your register of erasures (R16). The workspace stays: no command deletes a tenant yet.

## 8. If someone abuses sign-up

- Switch sign-up off (step 4), or lower `WITNYX_SIGNUP_MAX_PER_DAY`.
- A workspace you do not want: revoke its keys (`key-revoke`) and erase its person (step 7). Its tenant stays and keeps counting against `max-workspaces`, and the account can sign up again. Switching sign-up off, or lowering `WITNYX_SIGNUP_MAX_PER_DAY`, is the real stop (each redeploy signs everyone out).
- An open sign-up form holds one of its address's 10 pending-sign-in places (1,000 in all by default: the setting `witnyx.limits.pending-sign-ins`) for up to 30 minutes.
- Each sign-up needs a sign-in whose address the provider verified, and one sign-in's form takes at most 5 submissions.
- N verified provider accounts can make N workspaces, and none is ever freed: erasing the person does not free the place, and nothing deletes a tenant.
- Signing in again renews a form's 30 minutes and its place, so "for up to 30 minutes" holds for each offer, not for each person.

## 9. The log lines you may meet

No line names a person, an email address, a provider's subject or a workspace's name: a person and a tenant appear only as their IDs.

- `web sign-up offered` (INFO): a verified account that no one knows was sent to `/signup`.
- `web sign-up identity=<uuid> tenant=<uuid>` (INFO): a workspace was made.
- `web sign-up refused: the beta is full (<n> workspaces)` (INFO): at `max-workspaces`; raise it (step 5) if you want more.
- `web sign-up refused: the daily limit is reached (<n> in 24 hours)` (INFO): at `max-per-day`.
- `web sign-up refused: the account is linked already` (INFO): the account signed up a moment before, in another tab.
- `web sign-up refused: the address is invited` (INFO): you invited the address since the person signed in; their next sign-in links them to your invitation.
- `web sign-up ended: <n> attempts` (INFO): a sixth submission of one sign-up's form was refused (`<n>` is 5, the number allowed); the session ended.
- `web sign-up ended: offered 30 minutes ago or more` (INFO): the person waited too long; signing in again starts over.
- `sign-up: the owner's notice <uuid> was accepted` (INFO): your email went out.
- `sign-up: the owner's notice <uuid> was not accepted (<delivery>)` (WARN): the mail server did not take your email (`<delivery>` is `refused` or `failed`); the workspace exists anyway. Look the sign-up up in the database (step 5).
- `sign-up: no notice was sent to the owner: alerts are off, and only they send mail` (WARN, only while `witnyx.signup.notify-to` is set): switch alerts on (C3 step 5) to get the emails.
- `alerts: email <uuid> refused (...)` or `alerts: email <uuid> failed (...)` (WARN): your email did not go out; the workspace exists anyway. Look the sign-up up in the database (step 5).
- `sign-up: the owner's notice <uuid> failed with <class>` (ERROR): the same, for an unexpected failure.
- `sign-up: the owner's notice could not be started: <class>` (ERROR): the same, when the app could not even start the thread that sends it.
- `sign-up: witnyx.signup.notify-to must be one email address of at most 254 characters; sign-up stays off until the setting is corrected and the service restarted` (ERROR, at start): correct the address, or leave it empty.
- `web sign-in failed: the session of the sign-up is gone` (WARN): the person's session ended between the provider's callback and the offer of the form; they sign in again.
- `sign-up: witnyx.signup.enabled is true while the web is off; sign-up stays off` (ERROR, at start): switch the web on (C5A step 6), or sign-up off.
- `sign-up: witnyx.web.website-url must be set when witnyx.signup.enabled is true; sign-up stays off until the setting is corrected and the service restarted` (ERROR, at start): set the website's address (C5B2 step 3).
- `sign-up: witnyx.signup.terms-version must be 1 to 40 letters, digits, dots, hyphens or underscores, starting with a letter or digit, when witnyx.signup.enabled is true; sign-up stays off until the setting is corrected and the service restarted` (ERROR, at start), or the same for `dpa-version`: correct the version (step 3).

## Never

- Never switch sign-up on before every decision of step 0, and never with versions that differ from the website's `Version:` lines.
- Never change the page's wording or the owner's email without the lawyer (step 6).
- Never change or delete a row of `document_acceptances`: it is the record of what each customer accepted, and its trigger refuses any change.
- Never give out a person's address from step 5's query to anyone but that person.
