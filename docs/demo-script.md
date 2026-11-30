# Demo script v3: KNOTS in ten minutes, plus add-ons

**v3 (LV-022): the demo runs like production.** The open and recent work items are no longer written into the database. KNOTS ingests the incidents from the simulated products (the live reset, LV-020), and the people of the bank work them: Playwright **operators** sign in as A. Vogel, R. Keller, P. Frei, B. Frei, L. Hofer, the employees and the approvers and work every story to its stage through the web app (`e2e/operators/`). Every comment, assignment, state change, action, approval, reporting decision and shift handover in the activity feeds and the audit trail is a real action of that person at a real time, on the day of the demo. Add-on D shows the key point: **a change to a notebook in PROD, tested end to end** before and after it is promoted.

A KNOTS walkthrough for the security team of a bank: SOC lead, network security, IAM, the CISO office, compliance and internal audit. The main story follows one case from the Defender alert to the closed audit trail and shows the bank's controls along the way: MFA, four-eyes, provenance, just-in-time privileged access, the reporting clocks and the hash-chained audit trail. Add-ons follow, each on its own: the **staff portal**, **capabilities and notebooks** (what data Detection needs, and where Defender is fetched), the **inventory**, **changing a notebook in PROD**, the **access rules**, **a change to the fetch and to an action**, **where an incident came from**, **narrowing rule #88 from the case**, **suppressing a noisy rule within its guardrails**, **the owner team of a capability**, **a personal-data breach**, **an insider risk case** and **threat intelligence over STIX and TAXII**.

Terms follow [the glossary](glossary.md): anything KNOTS tracks is a **work item**; an incident, threat hunt or problem is a **case**; an access or firewall request is a **request**; the people who work a queue together are a **team**.

Everything shown is fictional: Example Privatbank AG in Zurich with an EU subsidiary, `.example` domains and documentation IP ranges only. The Playwright suite in `e2e/` follows this script (VS-042, KN-032).

## Readiness on `main`

Every step below runs on `main`, with the reworked UI (UX-0 and WP1 to WP4: summary strip, one button per state, actions behind "Next steps", one Approvals inbox, SLA quick views, keyboard shortcuts, the auditor's audit trail, portal presets). The suite runs against the container stack and a fresh demo seed (`make demo-reset`, which also runs the inventory sync, the signal history and the capabilities step, `make demo-capabilities`): 55 of 55 passed on 2026-10-31 (fresh database `vibesoar_e2e_14`, codes on).

| Step | Covered by |
|---|---|
| 1 Login with TOTP | `01-demo` 0:00, both the login and the refused login without the code |
| 2 Queue | `01-demo` 1:00; `05-lists` "SLA breached" quick view and the sort by SLA deadline |
| 3 Work item tabs | `01-demo` 2:00, header, all seven context sections and the Network tab; the summary strip above the fold; the severity control (a downgrade asks for a reason); the keyboard shortcuts |
| 4 Rule #88 to FW-REQ-31402 | `01-demo` 3:30, from the drawer into the side peek and from the activity feed |
| 5 Actions, dry run, four-eyes | `01-demo` 4:30, purge mail from the suggested action with dry run, confirmation, the requester's own request without a decision button and the approver's inline decision (note required for high risk); the block-indicator variant from "All actions…"; `02-negative` self-approval refused |
| 6 Markdown comment | `01-demo` 6:00; `02-negative` XSS payloads stay inert |
| 7 JIT connect with step-up | `01-demo` 6:30 |
| 8 Reporting assessment, draft, submitted | `01-demo` 8:00 and 9:00 |
| 9 Resolve, automatic revocation | `01-demo` 9:15 |
| 10 Audit verify, auditor read only | `09-audit`, the CLI verify and the auditor's audit trail on the work item and on `/audit` (chain "Intact"), none for an analyst; `01-demo` 9:30; `02-negative` CID masked for `avogel` and `auditor1` |
| A1 Report a phishing mail | `04-portal` "jmeier reports a phishing mail step by step", from the "Report a phishing mail" tile |
| A2 Triage into an incident | `04-portal` "avogel (SOC L1) converts the report into an incident" |
| A3 The outcome for the requester | `04-portal` "jmeier sees the outcome in My requests, never the internal notes" |
| A4 Access request with SoD | `04-portal` "jmeier asks for payments-release and sees the SoD conflict", with the approval progress by role |
| A5 Routed approvals | `04-portal` "the line manager droth approves step 1 …" (inbox card with steps, rule and SoD conflict; progress without names) and "approved by the line manager droth, then the service owner R. Huber" |
| B1 What data Detection needs, and where Defender is fetched | `14-capabilities` (NB-071, being written): Platform › Capabilities › Detection, the contract, the three columns, Defender XDR's card, `bronze-defender-xdr` with its declared `alerts_v2` |
| B2 The same life cycle for every notebook | `14-capabilities` (NB-071, being written) |
| C1 Affected hosts | `07-menu-inventory` "affected hosts: LAPTOP-ZH-0412 with Client Workplace and its service owner" |
| C2 Vulnerability SLA by environment | `07-menu-inventory` "inventory: the vulnerability SLA follows the environment" |
| Menu per role | `07-menu-inventory` "menu: <user> …", one test per login of the realm (one "Approvals" entry for approvers, "Audit trail" for auditors only) |
| Lists: sort, filter, closed, URL | `05-lists` |
| The live world (v3) | `e2e/operators/`: the operator turns inside `make demo-reset` and `make demo-play` (`var/demo-play-report.json`) |
| D1 to D6 Change a notebook in PROD | `make demo-showcase` (`e2e/operators/showcase.op.ts`, `var/demo-showcase-report.json`) |
| H Narrow rule #88 from the case | `19-firewall-propose` (FT-010): the preview, the proposal, four-eyes with the rule owner first, the push with MFA and the verification |
| I Suppress a noisy rule within the guardrails | `21-suppressions` (FT-030, FT-092): Suppress similar with the 30-day preview, the peer step in the inbox, "Suppressed by SUP-n", the tier-0 refusal, the high alert that cannot be suppressed, the review trigger and the end after review, the SOC lead step of a 30-day request, renew, withdraw, the downgrade with its flag, Suspend all… with its dry run |
| J The owner team of a capability | no e2e step: `apps/web/src/capabilities/owner.test.tsx` and `apps/api/tests/capabilities/test_owner.py`, `test_owner_runs.py` (FT-011) |
| K A personal-data breach | `22-breach` (AN-014, AN-015, AN-046): the breach from the incident, the assessment, the sign-off by a second DPO, the FADP report and the letter four-eyes, the register and its export, the subsidiary's `cid` breach, the group-bound guard |
| L An insider risk case | `23-insider` (AN-025, AN-026, AN-047): the case from the DLP incident as `cid`, the stub for the SOC, the reveal by HR and Legal, the legal hold, the UEBA trigger refused, the whistleblowing start |
| M Threat intelligence and a sighting | `24-cti` (AN-036): the indicator in the entity drawer, the sighting's preview, approval and read-back, the advisory's CTI source, the CTI sources page |

AN-090 proof (isolated stack slot 2, 2026-11-22, codes on, with contract changes 9 to 14): three live resets in 27 to 29 min (demo-play inside each 0 failed, 2 blocked by product rules, both CTI definitions in PROD); the suite in name order (170 of 194 passed on the second run) and in reverse order (190 of 194), every failure triaged and fixed or passed alone, see `ANALYST_SUMMARY.md`; `make demo-play` 0 failed, `make demo-showcase` passed, `vs-audit verify` OK (5,331 records). Specs 22, 23 and 24 play add-ons K, L and M; the add-ons' texts follow those specs, they were not walked by hand.

FT-090 proof (isolated stack slot 3, 2026-11-16, codes on, main 4fd0587f with the eight FT-090 contract changes): `make demo-reset CONFIRM=yes` in 24 min twice (demo-play 0 failed, 2 blocked by product rules, `vs-audit verify` OK); `make e2e` 161 of 161 in name order after the first reset, 159 of 161 in reverse order after the second (`07-menu-inventory`'s due-date check across midnight, a keyboard chord under load; both outside FT-090, see `docs/history/features/FEATURES_SUMMARY.md`); `make demo-play` again 0 failed; `make demo-showcase` passed (on its second run: a 35-minute shadow wait let admin1's session idle out on the first); add-ons H, I and J walked live and their texts taken from the pages.

LV-030 proof (isolated stack, 2026-11-01, codes on, after the security fixes and KNOTS Simple): `make demo-reset CONFIRM=yes` took 13 min 1 s, every one of the 41 plan items verified, demo-play 124 s (123 steps done, 0 failed, 2 blocked by product rules: the emergency firewall change without a data owner and A. Vogel's high-risk purge), one UEBA run at the end ("Scored by KNOTS Simple UEBA, flow simple-ueba v1"), `vs-audit verify` OK; `make e2e` on it 60 of 68 in 4 min 19 s (the 8 open failures are product gaps of the live world, listed in the LV-030 report: rule #88 not linked to the live SEC-INC-48213, so SOC L2 cannot open FW-REQ-31402; the list's back link; sign-out; SEC-VUL-48260/48261 without a due date); `make demo-play` again afterwards: 0 failed, SEC-INC-48213 left alone as resolved.

v3 proof (LV-022, isolated stack, 2026-10-31, codes on): `make demo-reset CONFIRM=yes` with the operators took 9 min 16 s, of which demo-play 119 s (123 steps done, 115 of them in the UI; 2 blocked by product rules, see `e2e/operators/README.md`); a second `make demo-play` changed nothing but one acknowledgement; `vs-audit verify` OK; every story and extra at its plan target except FW-CHG-48245 (its approval needs a data owner). `make demo-showcase` passed in one run (15 min, 854 s of it the shadow run waiting for 3 Saturday PROD batches of Defender XDR: `changed: title`, 4 records).

Rehearse on a fresh seed: `make demo-reset` deletes the demo database and seeds it again. The suite and every rehearsal resolve the incident, convert a report, decide requests and promote a flow, so a used database no longer tells the story; a resolved incident is also no longer enriched by the worker sweep.

## Before the audience arrives (15 minutes)

1. Install and start as in the [runbook](runbook.md), sections 2 and 4.1. The one-time codes must be on (`make dev-mfa-on`, then restart the API) unless you deliberately demo without them:

   ```sh
   make setup && make db-up && make demo-reset CONFIRM=yes
   VITE_API_MOCKS=false VIBESOAR_DETECTION_SIMULATOR=sec-inc-48213 make dev
   ```

   `make demo-reset` migrates, seeds the history, syncs the inventory from the CMDB mock, writes the 30-day signal history of the sources, runs the capabilities step (`capabilities/` committed and every notebook the stories run on in PROD; at its end every Silver and Gold notebook in PROD and five capabilities on Gold, runbook section 18), plants every story into the mock world and lets the worker ingest it (runbook, section 2.1). **v3:** the operators then do the people's part (see "The live world" below): inside the reset they create the work items people create, so each gets its planned number, and at the end `demo-play` works every story and extra to its stage. Allow about 25 minutes for the whole reset; `PLAY=no` skips the operators (the operator items are then missing). With the container stack (`make docker-up`), the API and the worker read the content repository from its own volume (`content-repo`), which the reset fills from `var/flows-repo`.

   The operators sign in with or without one-time codes, whatever the realm asks. They need Chromium for Playwright (`make demo-reset` installs it once). `make demo-play` alone repeats only the missing steps: a second run changes nothing.

2. Configure the audit checkpoint file once, so step 10 can show it (runbook, section 8.1):

   ```sh
   umask 077; mkdir -p secrets
   python3 -c 'import json,os,secrets; p="secrets/dev-secrets.json"; d=json.load(open(p)) if os.path.exists(p) else {}; d["audit/checkpoint-hmac-key"]=secrets.token_hex(32); json.dump(d,open(p,"w"),indent=2)'   # keeps the mock tokens
   export VIBESOAR_AUDIT_CHECKPOINT_FILE="$PWD/secrets/audit-checkpoints.jsonl"
   uv run vs-audit checkpoint
   ```

3. Open one browser profile or private window per person, all on `127.0.0.1`:

   | Window | User | Role | Plays |
   |---|---|---|---|
   | A | `rkeller` | `analyst_l2`, SOC L2 | R. Keller, works the case |
   | B | `msteiner` | `approver`, Network Security | M. Steiner, second pair of eyes |
   | C | `auditor1` | `auditor`, Internal Audit | read only, for the closing and add-on C |
   | D | `jmeier` | `employee`, Finance | Jana Meier, add-on A |
   | E | `avogel` | `analyst_l1`, SOC L1 | A. Vogel, triage in add-on A |
   | F | `droth`, then `rhuber` | `employee` (line manager), `approver` (service owner) | add-on A |
   | G | `admin1`, then `admin2` | `platform_admin` | add-ons B, D and F |

   Only windows A to C are needed for the ten minutes. Passwords and TOTP seeds are in `infra/keycloak/README.md`.

   A role that needs step-up never opens at sign-in (AN-045): `msteiner`, `rhuber`, `auditor1`, `admin1`, `admin2`, `kzimmermann`, `sbrunner`, the DPOs, HR and Legal start with no role and the top bar says **Activate a role to work**. In each of their windows, activate the role first: **Activate a role to work** → **Activate <role>** → a justification → **Activate** → **Confirm sign-in** (the step-up with the TOTP code).

4. Keep a terminal open for TOTP codes (runbook, section 4.4) and for step 10:

   ```sh
   totp() { python3 -c 'import base64,hmac,hashlib,struct,sys,time;s=sys.argv[1];k=base64.b32decode(s+"="*(-len(s)%8));h=hmac.new(k,struct.pack(">Q",int(time.time())//30),hashlib.sha1).digest();o=h[-1]&15;print("%06d"%((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000))' "$1"; }
   totp NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNOJVWK3DMMVZA     # rkeller
   totp NRXWGYLMFVSGK5RNN5XGY6JNORXXI4BNNVZXIZLJNZSXE    # msteiner
   ```

5. Sign in every window but A now, and leave window A signed out.

Tip: the TOTP step is 30 seconds. Generate the code only when the form is on screen.

Tip: the keyboard saves clicks while you present. `?` shows every shortcut (also **Keyboard shortcuts** in the user menu). Ctrl K, ⌘K or `/` opens the **command palette**: type to find a work item, a device or a person, start with `#` for firewall rules, `@` for people or `>` for the pages of your sidebar; Enter opens, Shift+Enter opens a work item in the side peek. `g` then `a` opens "Assigned to me", `g` then `q` the team queue, `g` then `p` the Approvals inbox; on a work item `1` to `8` open the context tabs, `c` jumps to the comment box, and `[` and `]` go to the previous and next work item of the list. Approving, running an action and changing a state always need a button, never a single key, and the palette never approves anything.

## The live world (v3)

After the reset, every open or recent work item came about the way it would in the bank:

| How | Work items |
|---|---|
| **Ingested** by the PROD notebooks from the simulated products, routed and enriched by KNOTS | SEC-INC-48213 (Defender for Endpoint), SEC-INC-48235, 48240, 48243, 48262, 48263, 48267 |
| **Opened by a person** in the web app: the create form, the staff portal, a conversion, an advisory's "Create hunts and vulnerabilities" | SEC-INC-48219, 48226, 48252; the hunts SEC-HUN-48222 to 48256; the problems SEC-PRB-48241 and 48247; the vulnerabilities SEC-VUL-48236 to 48261; Jana Meier's portal report SEC-RPT-48248 converted into SEC-INC-48249 by A. Vogel; the advisory SEC-ADV-48251 and the other reports, requests, changes, exceptions and advisories numbered 48213 and up |
| **Migrated history** (tag `migrated-history`) | Everything numbered below 48213, including FW-REQ-31402 from 2022 |

Then the operators worked each story to its stage in one compressed timeline: SOC L1 takes and renames the Defender case and hands it to SOC L2, R. Keller contains it, P. Frei isolates PAY-ZH-T-APP01 and blocks its C2 with a second person approving in the Approvals inbox, the reporting decisions and submissions are recorded, B. Frei takes the vulnerabilities, the line manager U. Lehmann approves Tim Meyer's access request, the shift handovers are written and acknowledged. Open any work item's activity feed: each entry names its person and the time it really happened. `var/demo-play-report.json` lists every step, done or skipped, and whether it went through the UI or, where the web app has no control yet, the same API call with the person's session (`e2e/operators/README.md`).

> "Nothing you see was typed into the database. The incidents came from the products, the people worked them in this UI, and the audit trail holds exactly that, with the real times."

## The story in one sentence

On the morning of the demo, a phishing mail with `Rechnung_2026-10.zip` reached Jana Meier (`jmeier`, Finance, Zurich). She opened it with a vulnerable 7-Zip (CVE-2025-0411). A credential stealer read her browser's credential store and called its C2 server `203.0.113.47` through the proxy. Rule `#88` let the laptop reach the finance file server `FS-ZH01` over SMB. Defender raised an alert and isolated `LAPTOP-ZH-0412`.

## Walkthrough (ten minutes)

Times are cumulative. Lines in quotes are what you say. Lines starting with "Show" are what you do.

### 0:00 Login with TOTP (1 minute)

Show (window A): open `http://127.0.0.1:8000/api/v1/auth/login?returnTo=/queues/mine`. The KNOTS login page appears, in the same window style as the app (the realm ID `vibesoar` in its URL is an internal identifier). Sign in as `rkeller` with `local-dev-only-rkeller`, then the TOTP code.

> "Single sign-on through the bank's identity provider, here Keycloak. KNOTS refuses a session without MFA: the token must carry `otp` in `amr`, otherwise the answer is `mfa_required`. Sessions end after 15 minutes idle or 8 hours. No password and no token is ever stored by KNOTS. The session is a server-side record behind an HTTP-only, SameSite=Strict cookie."

Optional for a sceptical audience: show that a login without the code is not possible. The realm's browser flow has no way around the OTP form.

### 1:00 Queue (1 minute)

Show: the home page answers "what needs me now": approvals waiting, my next work items by SLA deadline, my team's breached and at-risk counts. The topic sidebar shows what this role may use, grouped by topic: My work (with Approvals and its count), Compliance, Detection and response with his teams SOC L2 and Malware Analysis, and the Portal last and folded, because he is also staff. Groups fold, and the sidebar remembers it. **New ▾** in the top bar creates a work item. Open Detection and response › **SOC L2** (`/queues/soc-l2`, or `g` then `q`) and press the quick view **SLA breached**: one click filters to the breached work items and sorts them by the SLA deadline. Press it again to clear it, then open "Assigned to me" (`g` then `a`).

> "Every capability owns teams, and every work item sits in exactly one team's queue. The Defender alert was routed by a routing table, which is data and not code, into SOC L1. A. Vogel triaged it, and the case is now assigned to me. Each row shows type, priority, state and the SLA clock: for a high incident, containment within one hour."

Point out: the counts come from the server under the same rules as the list. A count never reveals a work item the user may not open. The list sorts by any column the server can sort by, the SLA deadline included, and filters by type, SLA, state, priority and team; the quick views ("High+ incidents by SLA", "SLA breached", "SLA at risk") are just saved filters you can still edit. Open, Closed and All switch between open and closed work items, and the whole view is in the URL, so it can be bookmarked and survives a reload.

Show: open `SEC-INC-48213` with Enter on the row. The keyboard works everywhere. The breadcrumb above the title reads "Detection and response › SOC L2 › SEC-INC-48213", and Previous and Next step through the list it came from.

### 2:00 The case and its context tabs (1.5 minutes)

Show: the header (ID, title, state, severity, SLA, team, source "Microsoft Defender for Endpoint", affected user, reporting chip) and, right below it without scrolling, the **summary strip**: the device (isolated, PROD, its service with tier and owner Nadia Ammann), the user and her risk, the C2 address `203.0.113.47` and the rule that allowed it, the mail campaign (2 mails, still in mailboxes), the sandbox verdict (malicious) and whether a vulnerability is exploitable. Each term opens its tab. Then the tabs in order (`1` to `8` on the keyboard).

The severity control starts on the current severity: nothing lowers it by accident. Choosing a lower one asks for a reason, which is saved as an internal comment, because a lower severity changes the SLA clocks and may change the reporting duty.

> "KNOTS asked every integrated product about this laptop, user and mail the moment the case was created. That takes a few seconds. We do not replace Defender, FortiGate or Entra ID. We bring their answers into one place."

| Tab | Point out |
|---|---|
| Overview | The description, timeline from mail delivery to isolation, and the right rail: "Next steps" with the suggested actions, assignment, reporting, privileged access and child tasks |
| Endpoint | Defender: isolated, risk score, the alert and the machine actions, the process timeline |
| Network | NAC zone and VLAN; the flows to the proxy and to `203.0.113.47`; the SMB flow to `FS-ZH01` and the rule that allowed it: `#88` |
| Email | The phishing mail and the campaign: the same sender also reached `msteiner` |
| Sandbox | ANY.RUN verdict malicious for the ZIP |
| Identity and risk | Entra ID risk, and the failed risky sign-in from `203.0.113.88` |
| Vulnerabilities | Tenable: 7-Zip 24.07 on the laptop |
| Access | Jana Meier's groups and shares, each with the request that granted it |

Below the tabs, the **affected hosts** panel names the laptop's service and its service owner (add-on C).

> "If a product is down, only its section says 'Partly unavailable' with the product's name. The rest of the work item keeps working."

If the audience asks about insider risk: the UEBA score for `jmeier` is 14 of 100, low, "likely victim". The only factor is malware on her own device. HR signals exist as a factor, but only people with HR need-to-know see them.

### 3:30 Rule #88 and its provenance (1 minute)

Show: on the Network tab, select rule `#88` (the summary strip's C2 fact names the proxy rule the stealer used; `#88` is the SMB rule to the file server). The entity drawer opens over the case. Show the provenance block, then follow the request link to `FW-REQ-31402`: it opens in the **side peek** beside the case, read only, with its header and details. "Open the page" shows the whole request, "Back to Rule #88" returns to the rule, and Escape closes the peek and returns to the case, on the same tab.

> "Rule 88 lets Office-Clients reach Srv-Finance over SMB. Why does it exist? KNOTS knows, because every firewall rule links to the request that created it: FW-REQ-31402 from 2022, business owner R. Huber from Finance, technical owner Network Security, next recertification date. And here are the approvals. M. Steiner wrote: 'Finance staff only, until FSSO is live.' FSSO never went live, and the rule still allows all clients. That is how a laptop in Finance could reach the payroll share."

> "A rule without a request is flagged as orphaned and gets a recertification review automatically."

Mention, or show it as add-on H at the end of the talk (it narrows #88 for good): from this case, R. Keller proposes to narrow rule 88 in the **Propose a firewall change** card. The preview shows what the change would do before anything is created; the proposal becomes a `FW-CHG-n` linked to the case and to `FW-REQ-31402`, with a risk check (shadowing, overlap, usage over 90 days). The requester can never approve their own change.

### 4:30 Actions with dry run and four-eyes (1.5 minutes)

Show: "Next steps" at the top of the rail. Each suggested action is one button with its risk class, the four-eyes badge and why it is suggested ("Mails of this campaign are still in mailboxes."). Every other action is under **All actions…**, grouped by capability.

1. Choose **Purge mail from mailboxes** (`mail.purge`, high risk, at most 50 mailboxes per run). The runner opens with the campaign's two mails filled in and "Soft delete (recoverable)" preselected.
2. Run the **dry run**. It lists every mail with the mailbox it sits in: Jana Meier's and M. Steiner's.
3. Tick "I reviewed the 2 targets". The final button reads **Request approval**, because a high-risk action needs a second person. Three clicks from the work item to the request.

> "Nothing destructive runs with one click. A high-risk action first shows a dry run of exactly these parameters. Change one parameter and the preview is invalid again. The analyst confirms the targets, and the request then waits for a second person. The blast-radius limit adds another approval when a run would touch more targets than allowed, for example more than five isolated devices."

Show (window B, `msteiner`): **Approvals** under My work in the sidebar (or `g` then `p`). One inbox for every decision: the card says what is requested and on which work item, by whom, the risk, the four-eyes rule and every approval step. A high-risk approval needs a note; Approve right on the card.

> "M. Steiner approves. He could not approve a request of his own: in window A, R. Keller's inbox lists the purge under 'Your requests' without any button, and the API and the database would reject it. Requester and approver must differ. That is the bank's segregation of duties."

Show (window A): the "Recent runs" card in the rail moves from waiting to queued to succeeded. The worker executed it once, with an idempotency key, so a retry after a crash never purges twice.

Variant if time is short: **All actions…** → **Block indicator** (`endpoint.block_ioc`, medium), indicator type "IP address", `203.0.113.47`; the expiry is prefilled with 30 days. It needs one approval, but no confirmation step.

### 6:00 Markdown comment (0.5 minutes)

Show: in the activity feed (`c` jumps there), write a comment with the toolbar, switch to Preview, send with Ctrl+Enter:

```markdown
Containment done. Next steps:

- [x] Mail purged (approved by @msteiner)
- [ ] Narrow #88 to Finance, see FW-REQ-31402
- [ ] Patch 7-Zip fleet-wide
```

> "The activity works like GitLab. Every action leaves a system note: who did what with which tool, for example 'R. Keller ran Purge mail via Defender for Office 365'. Comments are markdown. Work item IDs, rule numbers and mentions become links, but only links the reader is allowed to see. The preview is rendered by the server, byte for byte what will be stored, and sanitized again in the browser. Raw HTML, images and script links render inert. Comments are internal notes: a requester never sees them. Comments can be edited for 15 minutes, and every earlier version is kept."

### 6:30 JIT connect with step-up MFA (1.5 minutes)

Show: the "Privileged access" card. Connect on `LAPTOP-ZH-0412`.

> "I need a live response session on the isolated laptop to collect evidence. I do not type a justification: the case is the justification. But I have to prove it is still me."

1. The prompt "Confirm with MFA" appears **before anything happens at the PAM**. Follow "Verify with MFA", enter a fresh TOTP code, come back and press Connect again.
2. The step list fills: justification (the case), step-up, approval if needed, role activation, session open and recorded.
3. The session shows the account, the role, a countdown and the recording reference (`mde-lr:...`). It can be extended within 4 hours from the start, and ended.

> "Auto-approval needs all of this: I am the assignee of an open incident with priority high or critical, the target is linked to this case, I did not set the priority or the assignment myself, and the role is on the allowlist. The PIM activation is scoped to this one device. Anything else needs an approver, and a tier-0 target like the file server's domain account needs two different approvers. Every session is recorded: no recording, no session. KNOTS never sees a password. The vault delivers the credential to the recording proxy only."

If the PIM connector cannot scope to one device (the stock Entra PIM mock), the session waits for approval instead. Approve it in window B as `msteiner` (who also needs a fresh step-up). Say so, because it is the safer default: a tenant-wide role is never auto-approved.

### 8:00 Reporting assessment and draft (1 minute)

Show: the reporting chip in the header jumps to the reporting card. It lists FINMA, Swiss ISG (BACS) and DORA, each compact with its state and the next deadline; "Show details" opens one. The card says "Decision support, not legal advice".

> "The clocks started at discovery, not when somebody remembered them. FINMA wants an initial report within 24 hours and the full report within 72. BACS within 24 hours. DORA applies only if the EU subsidiary is affected, 4 hours after classification as major and at most 24 hours after awareness. These deadlines are data, which compliance owns. Change a deadline in the regime file and the clock changes without a release."

1. FINMA, **Show details**: the suggestion "applies" with its criteria (successful attack: malware executed, C2 communication, credential theft) and evidence links. **Record decision**: applies, both criteria as they fit, a short rationale.
2. **Report draft** for the initial report: indicators, affected systems, root cause, measures taken and planned, open points. The CID notice states that client identifying data was removed. People appear as a count with their department. Edit a sentence, then **Copy**.

> "KNOTS suggests and drafts. A person decides and submits through FINMA's own platform. KNOTS never submits anything automatically."

### 9:00 Mark submitted (0.25 minutes)

Show: in the FINMA details, **Mark as submitted**, report "Initial report", submission time, authority reference (fictional, for example `FINMA-DEMO-0001`). The live world ingests the incident on the day of the reset, so FINMA's 24 hours have passed when you demo on a later day (a homelab reset the day before): the form then asks for the **Reasons for the delay** and does not record the submission without them (AN-051, every regime's statutory deadline). Give a short reason, for example "Recorded in the demo after the 24 hours: the criticality assessment came first." Within the 24 hours the form records it without, as on time. The deadline shows as met, with the time; the reason is stored with the submission and the audit record carries only its hash.

> "A late legal deadline is never silent: whoever records the report states why it was late, for FINMA, BACS, DORA and the data-protection authorities alike."

### 9:15 Resolve and automatic revocation (0.5 minutes)

Show: one button per allowed next state. **Move to Eradication** is one click; then **Resolve…** confirms the remaining steps (Recovery, Resolved) in one dialog with an optional resolution note. From `in_progress`, the workflow also allows `resolved` directly. Closing always asks first.

> "Watch the access card."

Within one minute, without a reload, the session turns to "Ended, Work item resolved", and Connect disappears.

> "A resolved case no longer justifies privileged access, so KNOTS revokes every session of the case within a minute: role deactivated, PSM sessions terminated, account checked in. Then it reads the PAM back. Only a confirmed cleanup ends the session. Otherwise it stays 'revocation pending', raises an alert and keeps trying. In the same way, the identity reconciler restores group memberships that were removed temporarily during the incident, and both changes appear in the activity."

### 9:30 Audit trail verify (0.5 minutes)

Show (terminal):

```sh
uv run vs-audit checkpoint
uv run vs-audit verify
```

The output reads `OK: <n> records, head seq <n> hash <...>, <k> checkpoints and anchors match`.

> "Everything you saw, every login, read of client data, approval, action, session step, assessment and submission, is one record in an append-only, hash-chained audit log. The database rejects updates and deletes on it even from the owner. Signed checkpoints are stored outside the database and in the SIEM, so even someone with database administrator rights cannot remove the newest records or rewrite the chain unnoticed. Internal audit can export the chain as JSON lines or syslog and verify it independently."

Show (window C, `auditor1`): the same case read only: no state buttons, no severity control, no comment box, client data masked. At the bottom, the work item's own **Audit trail**, newest first; "Open SEC-INC-48213 in the audit trail" goes to `/audit` filtered to it, with the hash chain status **Intact** and "Check again". The auditor's searches are recorded too. An analyst has neither; a platform admin sees no business data at all (add-on B).

## Add-on A: the staff portal (5 minutes)

Every employee signs in through the same Keycloak with MFA and gets the role `employee`. The sidebar then shows the **Portal** first and nothing of the SOC: an employee sees only the work items they raised or are named in (ADR 0012).

### A1 Report a phishing mail (1 minute)

Show (window D, `jmeier`): the portal's first tile, **Report a phishing mail**. Category and today's date are preset, so the form starts at step 2 of 4, what was affected ("My mailbox", "My laptop"); Back changes the preset (for example the date and time). Then a description, then **Review and send**. "Report a security issue" in the menu starts at step 1 for everything else.

> "Every field but the description is chosen from a list. The description is the only free text, at most 2000 characters, and KNOTS refuses it if it looks like an account, card or AHV number. Nothing is sent before the review step."

Send it. The confirmation names the new security report `SEC-RPT-…`. My requests shows it as "Received".

### A2 Triage into an incident (1.5 minutes)

Show (window E, `avogel`): the SOC L1 queue lists the new security report. Open it and write an internal comment ("same sender as the SEC-INC-48213 campaign"). In the **Triage** panel choose **Convert to incident** right away: KNOTS assigns the report to her and moves it to Triage on the way. A new incident with priority High, an internal note for the team, and the **reply to the requester** in plain language.

> "Triage turns a security report into a case or closes it with a fixed reason. The internal note and the comments stay with the team. The requester gets only the reply."

The panel names the new incident `SEC-INC-…`; the report is now "Converted" and links its case. If the same campaign is already a case, "Join an existing incident" moves the report and its signals there instead.

### A3 The outcome for the requester (0.5 minutes)

Show (window D): My requests. The report reads "Taken up as a security case", with "The Security team confirmed the issue and is handling it as a case." and the reply. Open it: replies and updates only.

> "Jana sees the outcome in her words, never the internal note, never the team, the analyst or the case behind it. The API gives her exactly the same requester view."

### A4 Access request with an SoD conflict (1 minute)

Show (window D): **Request access**. Jana manages nobody, so the form skips "For whom" and has four steps. Search the catalog for `payments`, choose **Payments Hub: release payments**. The SoD box says it "must not be held together with: Payments Hub: enter payments". The entitlement is high risk, so an end date is required. Write the justification and send.

> "Jana already asked for payment entry. With release she could enter and release the same payment. KNOTS does not hide that: the confirmation says the request creates an SoD conflict, and the approvers see it before they decide."

The suite asks for payment entry first through the API; on a fresh seed in a live demo, request **Payments Hub: enter payments** the same way before release.

### A5 Routed approvals: line manager, then service owner (1 minute)

Show (window F, `droth`): Daniel Roth, Jana's line manager, is an employee too. His sidebar has **Approvals** under My work while a step waits for him. The card shows the request for Jana Meier, "Step 1 of 2: Line manager, your decision", "Step 2 of 2: Service or group owner, waiting", the four-eyes rule and the **segregation of duties conflict** with the pending entry request. **Approve** right on the card (a rejection needs a note). Step 2 now waits for the service owner of Payments Hub (S. Brunner, who has no login in the demo realm): Daniel cannot fill both steps, and an approver who is not the owner (R. Huber) does not even see it.

> "Step 1 is the line manager of the person the access is for, step 2 the owner of the entitlement, from the CMDB. Neither the requester nor the person it is for may approve, one person never fills both steps, and the steps go in order."

Show (window D): My requests says where it stands in role terms only: "Step 1 of 2 done, waiting for the service owner." No approver is named to the requester, neither the line manager nor the owner.

To show both steps to the end, request **Finance file service: archive read** as `jmeier`: Daniel Roth approves step 1, then R. Huber (window F, `rhuber`), the service owner of Finance File Services, approves step 2 in his inbox. My requests shows "Approved, being implemented" and "Approved: all 2 steps done."

## Add-on B: capabilities and notebooks (6 minutes)

A capability is a data product: the Gold datasets KNOTS needs for it, and the Bronze, Silver and Gold notebooks that make them from the products ([ADR 0021](adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md)). Every step is a Jupyter notebook in `capabilities/<capability>/`, written by a platform admin, versioned in git and promoted from TEST to PROD by another platform admin. Window G (`admin1`).

### B1 What data Detection needs, and where Defender is fetched (3 minutes)

The question of a bank's engineer: "what data does your detection need, and where is the code that fetches it from Defender?"

Show (window G, `admin1`): the sidebar has only the **Platform** group, and no queue at all. Platform › **Capabilities**: one row per capability, with its Gold datasets, the products feeding it, its health in words, its freshness against the target, and its notebooks in PROD and newer in TEST. Point at Detection: three Gold datasets and nine products, and "Entra ID (its Silver, from its home capability)".

> "A capability is a data product. This page says what data KNOTS needs for each one, and which product delivers it."

Open **Detection**.

1. **Data contract:** the Gold datasets `alerts`, `detection_events` and `indicators`, each with its freshness target (5 minutes, 5 minutes, 1 hour). Open the fields of `alerts`: every field with its type and its classification (the title and the entities are `confidential`). The note says "a new field is a release".
   > "This is the data your detection runs on, declared in code and reviewed like code. Every Gold notebook must emit exactly these records with these classifications. KNOTS refuses anything else."
2. **Pipeline,** three columns headed **Bronze**, **Silver** and **Gold**. In Bronze, the card **Microsoft Defender XDR**: its health, the last item and the lag, and its items per day for 7 days as a small grid; below it `bronze-defender-xdr.ipynb`, "scheduled". The Entra ID card says "Fetched once, in its home capability: … runs in Identity, never here." In Silver, `silver-defender-xdr.ipynb` with its counts in, out and rejected. In Gold, `gold.ipynb` with what it emitted in the last 24 hours and "Consumers read Gold".
   > "Each product is fetched once, by one Bronze notebook in its home capability. Another capability reads its Silver and never asks the product again. You see the whole path from the product to the data your detection reads, as counts. Platform admins never see a case."
3. **Where Defender is fetched:** click `bronze-defender-xdr.ipynb`. The notebook page is headed "Bronze · scheduled intake", above the statement "Every item the broker receives is sealed in Bronze before the notebook sees it." **Declared requests**: `alerts_v2`, `GET`, path template `/alerts_v2`, effect read, next-link paging, envelope `value`, next to `health` and `inventory`. The cells are read only and import `knots` only. **Tests** passed at 100 % coverage. **Kernel**: its state, the ticks every 5 seconds, "Cursor: kept by the intake, not in the kernel", and its sandbox: Landlock, seccomp, no network, empty environment, memory limit. **Sealed in Bronze**: the items of the last 7 days, counts only.
   > "This notebook is the code that fetches Defender. It decides what to ask for, never what is kept. It can send only the requests it declares, and every item it receives is sealed before it sees it, so it cannot drop or rewrite an alert."
4. **The connection,** back on the Detection page, window **Connection** (platform admins only): Microsoft Defender XDR's instance base URL, its egress allowlist entry and the secret slot `api-token` "→ mapped". Never a secret value.
   > "The host and the credential are configuration, not content. The broker attaches the credential and checks the egress allowlist, and no notebook kernel has network access."

### B2 The same life cycle for every notebook (1.5 minutes)

Show: in the Silver column, `silver-defender-xdr.ipynb`. It continues the flow `defender-xdr` with its whole history: its versions, the test report ("Passed", 100 % line coverage), its scenarios and its runs, TEST next to PROD. Back on `bronze-defender-xdr.ipynb`, **Versions**: version 1 is the "shipped baseline (release)", activated by KNOTS, and every later version names who wrote, deployed and promoted it. When add-on D's commit is staged, its version waits in TEST, and **Promote to PROD** is disabled for `admin1`: "You wrote this commit. Another platform admin must promote it (four-eyes)."

> "Every notebook has a test that covers all of its code, runs in the sandbox (no network, no secrets, no actions), and reaches PROD only through a second platform admin. A Bronze notebook, a Silver notebook, a Gold notebook and an action follow the same rules."

The promotion by a second admin is add-on D, step D5.

## Add-on C: the inventory (5 minutes)

KNOTS does not own the inventory: a ServiceNow-style CMDB (mock connector `servicenow-cmdb`) is synced into the entity graph. A **service** (`AA-…`) has a service owner and a criticality; a **service instance** (`AT-…`) is one environment of it, DEV, TEST or PROD; a **host** belongs to one service instance.

### C1 Affected hosts (2 minutes)

Show (window A or C): `SEC-INC-48213`, the **Affected hosts** panel below the tabs. `LAPTOP-ZH-0412`: environment PROD, service instance `AT-1043 Client Workplace PROD`, service `AA-1042 Client Workplace` with criticality tier 2, service owner **Nadia Ammann**. `FS-ZH01`: `AA-1107 Finance File Services`, tier 1, service owner R. Huber. Open the service in the drawer: owner, criticality, data classification and its instances.

> "Every host on a work item comes with the person responsible for it. When we isolate a server, we know whom to call, and how critical the service is."

If the CMDB is stale or down, only this panel says "Inventory partly unavailable" with the age of the last sync; the rest of the work item keeps working.

### C2 The vulnerability SLA by environment (3 minutes)

Show (window C, `auditor1`): Exposure › **Vulnerability Management** (the group is folded for an auditor: open it), search `CVE-2026-27481`, sort by Due. The same known-exploited CVE twice: `SEC-VUL-48260` on the internet-facing E-Banking Portal PROD (tier 0) is due 7 days after it was raised (2026-11-05), `SEC-VUL-48261` on the DEV instance 90 days after (2027-01-27). Open both: the affected hosts carry the PROD and DEV badges, the same service, tier 0, and its owner C. Baumann.

> "The remediation deadline comes from the inventory: the environment and the criticality of the service decide it, not the analyst. A legacy host that cannot be patched becomes a time-limited exception, at most 12 months, with its own approval."

## Add-on D: change a notebook in PROD, tested end to end (6 minutes)

Notebooks change while PROD runs: a vendor changes a field, an admin improves a mapping. The notebook here is Detection's `silver-defender-xdr.ipynb`, which continues the flow `defender-xdr` (add-on B2). Each change is tested for its **effects**, not only by its author's unit test: scenario tests on TEST, a shadow run on real PROD traffic, four-eyes, and a canary in PROD after the promotion (ADR 0015). Two prepared commits by admin1 to `capabilities/detection/silver-defender-xdr.ipynb` in the demo content repository (`e2e/operators/showcase.ts`), each fetched into the stack's content repository, make it repeatable. Rehearse it with `make demo-showcase`, which plays exactly these steps in the UI (`var/demo-showcase-report.json`); for the audience, play them by hand in windows G (`admin1`) and H (`admin2`). To stage the commits for playing by hand, `make demo-showcase STEP=broken` (before D1) and `make demo-showcase STEP=fix` (before D3) only create that commit by admin1 in the content repository and print the next steps; they never sync, deploy or promote (`e2e/operators/stage.op.ts`). Start the shadow run of D4 as `admin2` (since LR-2 the author and the deployer may not start one of their own version) as early as you can.

### D1 A change that breaks the effect (1.5 minutes)

Show (terminal): the broken commit, "defender-xdr: drop the IP evidence (it duplicates the device's address)". Its author adapted the flow test too, so the unit test still passes at 100% coverage.

Show (window G, `admin1`): Platform › Capabilities → **Sync from repository**. Open Detection, then `silver-defender-xdr.ipynb` in the Silver column: the new version appears; its test passes. Open it, **Deploy to TEST** with a note, then **Run all scenarios on TEST** in "Scenario tests".

> "The author's own test is green. That is the weak spot of most SOAR content: the test checks what the author thought, not what the notebook does to the next step."

### D2 The scenario fails, and promotion is refused (1 minute)

Show: the scenario "Credential stealer on a managed laptop becomes an incident" **failed**; its signal expectation is marked and names the field, never a value ("Different values in: entityRefs": the C2 address is missing, so correlation and the network section would lose it). Switch to window H (`admin2`): the version's **Promotion checklist** says "Not yet: promotion is refused until every check passes", the scenarios check names the failed scenario, and **Promote to PROD** is disabled with that reason.

### D3 The fix, with a real improvement (1 minute)

Show (terminal): the second commit, "defender-xdr: keep the IP evidence; the MITRE tactic in the title": device alerts now read "… (CredentialAccess) on LAPTOP-ZH-0412". In window G: sync, deploy to TEST, run the scenarios: both pass.

### D4 Shadow run: only the intended change (1.5 minutes)

Show (window H, `admin2`): **Start a shadow run** under "Shadow runs against PROD" (start it before the talk if you can: it waits for real PROD traffic, a few minutes on a working day and up to half an hour on a quiet weekend). The new version runs on the next 3 PROD batches of Defender XDR next to the PROD version, without any effect; the records are compared one by one and dropped. The result: same, changed, new and missing counts, and "Changed fields (records): **title**" and nothing else.

> "This is the change as it would hit production, measured on production traffic, before it is promoted. Field names and counts only: the diff never shows a record's values."

### D5 Four-eyes promotion (0.5 minutes)

Show (window H, `admin2`): the checklist is all green: flow test, clean TEST run, scenarios for this commit, shadow runs of 3 batches, four-eyes. **Promote to PROD**, the review note, the tick "I reviewed the diff, the flow test, the test report, the scenario results and the shadow diff of exactly this commit". admin1 could not have done it: he wrote the commit and deployed it.

### D6 The promotion canary (0.5 minutes)

Show (window H): Home → the **PROD canaries** window: right after the promotion KNOTS injected a synthetic Defender XDR alert in the canary namespace (`canary-*.example`, `198.51.100.250`-`254`) into PROD and checked the whole path: signal stored, work item tagged `testing` in the system team `knots-canary`, context sections, the automation as a dry run only, closed. defender-xdr is **Passing**, "after a promotion", on the new PROD version. Canary items never reach an analyst queue, an SLA or a reporting duty, and "Show test items" in any list brings them back for the curious.

> "If that canary had failed, the version would be marked degraded and any platform admin could roll back to the previous PROD version in one click: going back to what was approved before needs no new four-eyes, and it is audited."

**Not shown live: a canary catching a broken PROD version and the rollback.** A version only reaches PROD through the gate above, so breaking PROD on purpose needs a version that passes its scenarios and shadow run and still fails the canary; staging that reliably takes longer than a minute. The rollback is covered by LV-013's tests and LV-030's end-to-end test.

## Add-on E: the access rules are content, and the first change goes through four-eyes (5 minutes)

The CISO's question after the four-eyes step: "who decides who may read what, and can I see it?" The access rules are **versioned content** with the life cycle of flows, plus the CISO office for every gain ([ADR 0017](adr/0017-configuration-as-versioned-content-rbac-first.md)). The reset prepares it (`scripts/demo_config.py`, step `config`): version 1 in PROD (the shipped rules), version 2 in TEST, deployed by `admin1` with its justification: `needToKnow.hr.grantedToTeams: [insider-risk]` (decision C14). The gate needs a completed shadow evaluation of 24 h and 1000 decisions (`VIBESOAR_CONFIG_SHADOW_MIN_*`), so reset the day before (on a homelab VM: reset, `make homelab-snapshot`, and `make homelab-demo-ready` before the demo). An idle demo host makes too few access decisions to reach the 1000: run `make homelab-traffic ROUNDS=5` in the window (about 250 rbac decisions a round, reads only; AN-053, `docs/homelab.md` section 12). Only the rbac window needs it; the detection window is filled by the worker's suppression sweep. Windows: D (`admin1`), E (`admin2`), I (`sbrunner`, CISO office), C (`pfrei`).

1. **The user's own rule is one line** (1 minute), window D: Platform → **Access configuration** → version 2 → **Documents** → `config/rbac/roles.yaml`: `firewall_request: global # GP-009, decision of the user 2026-11-01`, next to the SOC L1 role it widens. Then **Diff against PROD**: the change of version 2 as a role × action matrix, one cell, "Wider".
   > "This is the rule the user decided on 2026-11-01, with its reason next to it. Not a constant in our code: a line your CISO office can read, and a change your admins can propose. What is fixed is fixed in code and listed: platform admins never see business data, auditors never change anything, four-eyes, masking and auditing are never configurable."
2. **Here is who it affects** (1 minute), window D: **Impact report** (**Compute again** once the people have signed in): Insider Risk's people gain `need-to-know: hr`: `pfrei`, and `esutter` (the `cid`-cleared investigator, AN-047) once she has signed in; nobody loses. **What would this person see and do** for `pfrei`: PROD and version 2 side by side. **Promote to PROD** is disabled for `admin1`: "You wrote this version. Another platform admin promotes it."
   > "Before a rule changes, you see every person it changes something for, and how many work items each of them reads before and after. Counts and user ids, never the work items themselves."
3. **The change goes through four-eyes** (2 minutes), window I (`sbrunner`, an approver of the owner team `ciso-office`): Compliance › Owner review › **Access configuration** → version 2 → **Approve as owner**: the gainers, the compiled and impact hashes the approval binds to, "I reviewed …", a note. Window E (`admin2`): the promotion gate is green (shadow evaluation completed against PROD, owner approval, four-eyes, the promoter gains nothing, both justifications) → **Promote to PROD** with the confirmations, "May the version this one replaces come back in one click? Allowed", his own justification. Platform → Access configuration: "Loaded by 3 of 3 processes".
   > "Three people for a gain: the author, the CISO office, a second admin. None of them can be the one who gains. Every API and worker process proves the new rules against the guardrails and the bank's access cases before it uses them."
4. **The result, and the way back** (1 minute): `pfrei` (Insider Risk) now receives the HR context of `jmeier` (`uebaHr`) unmasked from the API, an auditor and SOC L1 still get it masked, and window B (internal audit) → Compliance › **Audit trail** shows her read as one sensitive-read record (`entity.read`, attribute `uebaHr`, need-to-know `hr`, never the values). The web app's UEBA view shows the public score only (the HR factors stay "Restricted (HR need-to-know)" in the page; showing them to their readers is a follow-up). If a change hurts: a SOC lead **marks it degraded** with a reason, and any platform admin **rolls back** to the version before in one click; an urgent narrowing skips the shadow wait. Window B (internal audit): version 2 → **Evidence bundle**: commit, diff, impact, shadow, both suites, the approvals with their times, the justifications, the activation and the processes that loaded it.
   > "Every audit record names the rules version that decided it, so internal audit can answer 'who could read this, on that day, and who decided that'."

Covered by `e2e/tests/13-config.spec.ts`: the impact report naming `pfrei`, `admin1` refused for his own version (UI and API), the shadow evaluation, `sbrunner`'s owner approval, `admin2`'s promotion loaded by every process, `pfrei` reading `uebaHr` unmasked (auditor and SOC L1 still masked); a version without GP-009 deployed by `admin1`, approved by the owner team for its changed cases, promoted by `admin2` as an emergency narrowing, marked degraded by `pfrei`, rolled back by `admin1`, A. Vogel reading the firewall requests again; the evidence bundle as `auditor1`; `policyVersion` on every config record and `vs-audit verify`. The e2e stack runs the shortest shadow evaluation the settings allow (1 h and 1 decision).

## Add-on F: a change to the fetch and to an action (6 minutes)

The engineer's next question after B1: "and when Defender changes its API, how does a change to that notebook reach PROD?" The code that talks to the products has the controls of every notebook, plus the owner team for every change to what an action does ([ADR 0021](adr/0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md) section 6, [ADR 0018](adr/0018-connectors-and-actions-as-versioned-content.md) K5).

**Prepare** after the reset, at least 30 minutes before the talk: sign in once as `sbrunner` (KNOTS takes his team, the CISO office, from his last sign-in), then run `make demo-capabilities CHANGES=yes` (runbook section 18). It switches the mock world's Defender XDR to the Graph API's own shape and commits two version 2 notebooks by admin1: `detection/bronze-defender-xdr` (alerts read in Graph's own shape) and `detection/act-defender-endpoint-endpoint-isolate` (look the machine up by name, then isolate it). It takes both through their real gates: deploy to TEST by admin1 with his justification, the read shadow on PROD polls, the owner approval by `sbrunner` for the action, and the promotion by admin2. Nothing is skipped: the script waits for each gate as the API states it. The demo shows the record of that life cycle; there is no mode that stages these two versions for promoting by hand. Windows G (`admin1`), H (`admin2`), I (`sbrunner`, CISO office), C (`auditor1`), and one for `pfrei` (P. Frei, SOC L2) for step 3.

1. **The change to the fetch** (2 minutes), window G: Platform › Capabilities → Detection → `bronze-defender-xdr.ipynb`, version 2. The diff against version 1: the declared request `alerts_v2` now filters and orders in Graph's own terms (`$filter`, `$orderby`, `$top`, next links with `$skiptoken`), and its record maps Graph's own `id` and `createdDateTime`; the code cells are unchanged. Its justification, its test at 100 %, and the promotion gate as it passed: the **read shadow** (every 4th PROD poll was read again by version 2 in its own kernel and compared by id: only "same"), four-eyes (deployed by admin1, promoted by admin2).
   > "The change was measured on production polls before it went live, by counts and ids only, and a second admin promoted it. The request is still declared: the review shows exactly what the new version may send."
2. **An action change needs the business** (1.5 minutes), window I (`sbrunner`): `act-defender-endpoint-endpoint-isolate.ipynb`, version 2. Two declared requests (`machines_by_name`, `machine_isolate`), so its code cells are the action's script; it refuses a name that matches two machines. The owner approval by sbrunner, then admin2's promotion. On the Detection page, window **Act**: `endpoint.isolate` with its risk class, dry run and blast radius, which stay code: "approvals bind to the action kind and its params, never to the notebook". A real isolation on SEC-INC-48213 still needs its four-eyes approval in the Approvals inbox.
   > "A change to what an action does to your devices needs the business owner and a second admin, and it never changes who must approve an isolation."
3. **The brakes** (1.5 minutes, at the end of the talk: it stops the source), the `pfrei` window, with **Working as** → **Activate SOC lead** first: Detection → the Defender for Endpoint card → `bronze-defender-endpoint.ipynb` → window **Source** → **Stop at once…** with a reason. The page says "… is stopped: KNOTS sends nothing to it", and its context sections show unavailable. **Resume…** is not hers: "You stopped it, so another person resumes it." Window G (`admin1`) resumes it with a reason. Then talk through the rollback: a SOC lead marks a bad PROD version degraded, and any platform admin rolls back to the version before in one click, if that version still passes today's checks.
   > "Any SOC lead can stop a product at once, and nobody can undo their own stop. A bad version goes back in one click, and going back needs no new four-eyes."
4. **The evidence** (1 minute), window C (`auditor1`): the same notebook page, version 2 → **Evidence**: commit, diff, tests, shadow, approvals with their times, the justifications and the promotion, read only. The read itself is in the audit trail.
   > "Every control of a flow holds for the code that talks to your products: tests of the effects, shadow, four-eyes, the owner team for actions, a bounded rollback and an evidence bundle per version for internal audit."

## Add-on G: where this incident came from (5 minutes)

The question of a bank's internal audit or a regulator after demo A: "what exactly did Defender send you, and can you prove it is unchanged?" Every item a connector fetched is kept as it arrived, for 14 days, sealed every hour in the audit chain (**Bronze**); every signal (**Silver**) and every work item (**Gold**) links down to it ([ADR 0019](adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md)). Without client data: the item shown is the Defender for Office 365 alert of the phishing mail (`confidential`), never a CID source. Windows A (`rkeller`, SOC L2), E (`admin2`), C (`auditor1`).

**Prepare** (optional, for step 4, at least 2 hours before the talk so the hourly reconciliation has run): activate the mock world's lakehouse as an external backend, as runbook section 16 describes (a conformance report from a worker on the `-lakehouse` image, the CISO office's owner approval, a second admin's activation). On an isolated stack the e2e step does exactly that: `pnpm --filter @vibesoar/e2e exec playwright test tests/08-layers.spec.ts -g "lakehouse activated"`. Without it, skip step 4 and say it.

1. **The three layers** (1 minute), window E: Platform › Capabilities → **Detection** → **Pipeline**. Three columns: **Bronze** (each source with its items per day as the broker sealed them), **Silver** (each Silver notebook with its counts in, out and rejected), **Gold** (what the Gold notebook emitted in the last 24 hours, what the contract rejected, the work items opened or joined). Counts only.
   > "The people who build the pipeline see its shape, never a case."
2. **The lineage** (1.5 minutes), window A, `SEC-INC-48213`, **Lineage** → **Show lineage**: each signal with its source, the version and request that fetched it (column **Connector**, the request `subscriptions_content`), the Silver version that read it (column **Silver flow**), the Bronze state **Sealed** (or **Recorded** within the last two hours) and "until" the date its copy is kept; the decisions with the inputs they used; the context sections with the product and connector version asked.
3. **The raw Defender alert** (1 minute), same window: **Raw item** on the `defender-office` row. The alert exactly as the connector produced it, its SHA-256 "(checked)" against the row and the hour's seal, need-to-know fields masked, and "This view is recorded in the audit trail". Window C (`auditor1`): the audit trail has `bronze.raw_viewed` by rkeller, with ids only, and the hour's `bronze.sealed` with its root hash. An L1 analyst or a platform admin gets no raw item at all.
   > "If anyone changed this item in our database, the hash or the hour's seal in the audit chain would disagree, and KNOTS would refuse to show it."
4. **The same alert on the lakehouse** (1.5 minutes, if prepared), window E: Platform → **Pipeline** (the page is headed "Layers"): the backend in use `databricks` (the mock world's model), its cap `confidential`, the activation history (uploaded by admin1, approved for the owner by sbrunner, activated by admin2, each with the justification), and **Shipping to databricks per source**: `defender-office` with **Last shipped**, **Lag**, **Last reconciled** and **Hours that differ** 0; no row for `dlp-gateway` or `report-phishing`: CID never leaves. Reconciled means the lakehouse's count and root hash of the hour equal KNOTS' seal, so the copy holds the same alert with the same SHA-256 (the e2e step reads it back and compares the hash). Then **Deactivate databricks** with a reason: detection goes on unchanged, nothing operational ever depended on the lakehouse.
   > "Your lakehouse gets a copy for hunting and long retention, with your keys, in Switzerland, and never client data. KNOTS proves the copy is complete and unchanged, and works the same without it."

`e2e/tests/08-layers.spec.ts` plays these steps and more (a recorded shadow run, reprocessing with four-eyes, `vs-layers verify`).

## Add-on H: close the hole, narrow rule #88 from the case (5 minutes)

The CISO's question after step 3:30: "and who fixes rule 88, and how?" The analyst who found it proposes the fix from the case, sees what it would do before anything exists, and the change goes the request's way: the rule owner and Network Security approve, someone who approved nothing pushes it, with MFA, and KNOTS checks the firewall afterwards (FT-010). **It narrows #88 in the mock world for good**: show it at the end, or on a reset you do not need for step 3:30 again. Windows A (`rkeller`), B (`msteiner`, Approver), one for `rhuber` (Approver, the rule owner) and one for `bfrei` (Network Security).

1. **The proposal and its preview** (2 minutes), window A, `SEC-INC-48213`: the card **Propose a firewall change** ("You see what the change would do before anything is created.") → **Change a rule** → Rule `#88` (Office-Clients to Srv-Finance SMB). **From work item** is the case. Keep **Narrow**; **Sources** is prefilled with the rule's `Office-Clients-Net 192.0.2.0/24`: replace the line with `Finance-Clients-Net 192.0.2.128/28` and give a reason. A narrowed network always gets a new name: keep the old name with the new network and the preview says "An address object of this rule keeps its name with another network. Give the new network a new name, for example Finance-Clients-Net." (FT-090). **Submit the proposal** stays disabled until **Preview**: the region **What the change would do** ("A preview: nothing is created until you submit.") shows the change of the sources (`Office-Clients-Net (192.0.2.0/24) → Finance-Clients-Net (192.0.2.128/28)`), the risk (Medium: "1 flows from 1 sources in the last 90 days would be denied."), **Paths before and after** (an office client `192.0.2.1` to `198.51.100.20` port 445: "Allowed by rule #88", then "Denied: no rule matches"; a Finance client `192.0.2.129` keeps "Allowed by rule #88"), and **Rules it touches**: #88, created by `FW-REQ-31402`, business owner `rhuber`, technical owner team `network-security`, next review, and its reason "… until FSSO is live". Nothing is created yet.
   > "Before anyone approves, the analyst sees who loses access and who keeps it, measured on the rule base, and why the rule exists."
2. **Submit** (0.5 minutes): **Submit the proposal**. "FW-CHG-n created." with its link. The change is a child of the case and names `FW-REQ-31402` as the request it changes.
3. **Four eyes, the rule owner first** (1 minute): window `bfrei` opens FW-CHG-n and submits it for approval with the state control (**Waiting for approval**). In window A the panel **Approval, push and verification** says "The requester (rkeller) can never approve." Window `rhuber` approves in **Approvals** (the rule owner), then window B (`msteiner`) for Network Security.
   > "The person who found the problem cannot approve the fix, and the owner of the rule is asked first."
4. **Push and verify** (1.5 minutes), window `bfrei`: **Preview the push (dry run)** names the steps (`firewall.push_object`, `firewall.update_policy`); tick the confirmation, **Push to the firewall**; **Verify with MFA** asks for a fresh one-time code first. "Pushed by bfrei." Then **Verify on the firewall**: "Verified by bfrei: the firewall matches the proposal." and the change is closed. Rule #88 now allows `Finance-Clients-Net` only.
   > "Nobody changes a firewall with one click, nobody who approved it pushes it, and KNOTS reads the rule back to prove the firewall does what was approved."

## Add-on I: the SOC suppresses a noisy rule within its guardrails (6 minutes)

The SOC lead's question: "the print server's discovery sweep raises a port scan every hour: can we hide it without hiding an attack?" A suppression is one decision of the SOC, approved by a second person, with an expiry, inside guardrails the SOC leads own as versioned content, and every match stays countable ([ADR 0025](adr/0025-soc-suppressions-and-guardrails.md)). The reset seeds the noise: PRT-ZH-01 (`198.51.100.110`) sweeps every hour and FortiAnalyzer reports `tcp_port_scan`; Sentinel reports on the domain controller DC-ZH-01 (`SEC-INC-48050`). Windows E (`avogel`, SOC L1), A (`rkeller`, SOC L2), and one for `kzimmermann` (SOC lead, team SOC Leads, the owner team of `detection`).

1. **From the signal** (1 minute), window E: My work → **Signals** (filter **Source** FortiAnalyzer), open a "tcp_port_scan from 198.51.100.110 (anomaly)" signal. **Suppress similar**: the dialog **Suppress similar signals** ("Nothing is hidden before a second person approves; every match is counted and stays searchable.") is prefilled from the signal: source `fortianalyzer`, kind Alert, severity Medium, **Title starts with** `tcp_port_scan`, the entity `ip:198.51.100.110` ticked (the scanned address `ip:192.0.2.29` is offered, not ticked). **A new problem ticket** is chosen as the creating work item; write a reason, keep 7 days and **Close as suppressed**.
2. **The preview** (1 minute): **Preview the last 30 days**: the region **What it would have matched**: "720 signals in the last 30 days · At most 24 a day", the matches per day and what they became, **Approvals it needs**: "An L2 analyst or a SOC lead", and "Within the limits." **Request the suppression**: "SUP-n requested. It hides nothing until it is approved.", with its new problem ticket SEC-PRB-n.
   > "The analyst sees exactly what it would have hidden over the last month before anyone approves it."
3. **The second person** (1 minute), window A: **Approvals** → **Waiting for a decision**: the card of SUP-n with its scope in counts and how many signals it would have hidden; **Approve**. The next hourly sweep is stored as suppressed: on the signal, "Suppressed by SUP-n until …"; the problem ticket's **Suppressions** panel lists it as Active, and its activity feed gets one note a day with the count.
4. **What can never be hidden** (1 minute), window E: `SEC-INC-48050` → its **Suppressions** panel → **Suppress similar** on the Sentinel signal "Privileged account used outside the change window" (`device:dc-zh-01` ticked): the preview's **Refused** list says, in words, "A tier-0 system is in the scope (for example a domain controller of Identity and Directory Services). Noise there is tuned at the source product, or proposed as a standing rule in config/detection/, which the owners approve." (for A. Vogel it also notes that the creating work item must be one she may update); **Request the suppression** stays disabled. The address of a tier-0 host counts as the host (FT-090). Then window A (`rkeller`), `SEC-INC-48213`: the credential stealer alert offers no suppression: "Cannot be suppressed: High and critical signals are never suppressed: a severe detection always reaches a person."
   > "The floors are code: never high or critical, never a reported mail, client data or a crown jewel, never longer than 90 days."
5. **A longer one needs the SOC lead** (1 minute, optional): window A (`rkeller`) requests a 30-day suppression the same way; the preview names two steps. A peer (P. Frei, SOC L2) approves step 1 in **Approvals**; window `kzimmermann`: **Approvals** shows "Step 2 of 2", **Approve**. A SOC lead outside the owner team is refused that step (FT-092).
6. **The brakes** (1 minute, optional): window `kzimmermann` → My work → **Suppressions** → the region **Suspend all suppressions**, a reason, **Suspend all…**: the dialog "Suspend every active suppression?" names them first ("This suspends 2 active suppressions: SUP-…", or "No suppression is active: nothing would change.") before **Suspend them**. Each is noted on its creating work item; a SOC lead of the owner team resumes them one by one after a review (a resume, or a renewal decided while suspended, needs that SOC lead, FT-090), or ends them.
   > "One click stops every suppression at the start of a major incident, and nothing starts hiding again without a SOC lead looking at it."

Optional, if you have a minute more: a high FortiAnalyzer alert from `198.51.100.110` opens an incident; SUP-n is suspended at once, the incident shows how many signals on that address were suppressed and by which suppression, and K. Zimmermann reviews SUP-n on `/suppressions/SUP-n` with a note and ends it (`21-suppressions` injects that alert into its stack's mock world with the mock world's admin token; live, talk this step through rather than injecting by hand).

## Add-on J: the owner team of a capability (2 minutes)

The CISO's question: "who approves a change to what an action does to our devices?" Each capability has an owner team, read from the version in force, never from the change being approved ([ADR 0024](adr/0024-capability-owner-teams.md)). In the demo every capability is still owned by the CISO office. Window G (`admin1`), or C (`auditor1`, read only).

1. Platform › **Capabilities** → **Detection**: the section **Owner team** "approves owner-approved changes". "In force: ciso-office (the configured owner group)", and how it came into force: after a reset "Since the release baseline v1, <time>: bronze-threat-intel.ipynb" (the newest gated activation of a request notebook of Detection; after a promotion "Since v<n> was promoted by admin2 …" with the owner approval). Below, **Changes of the owner team in force**, and the rule in one line: "Read from capability.yaml at the newest promoted request notebook, never from a change under review. A rollback or a break glass never moves the owner."
2. If the content repository declares another team for the capability (`ownerGroupId: soc-l2` in `capabilities/detection/capability.yaml`), the section shows **Pending owner change**: "Ownership moves to … when the next request notebook of detection is promoted from a commit that declares it", approved by the CISO office as the outgoing owner and promoted by a second admin.
   > "Ownership works like a CODEOWNERS file: the current owners approve, a change never names its own approver, and a rollback never hands a capability back."

## Add-on K: a personal-data breach, from the incident to the register (6 minutes)

> **Decision support, not legal advice.** The regimes, the risk method and the notice templates are demo data (`validated: false`).

**Prepare it a day ahead (it waits for two shadow windows).** The breach rules are rbac demo version 3 ([ADR 0028](adr/0028-personal-data-breach-handling.md) PD7): the DPO teams `dpo-ch` and `dpo-eu` work their breaches, decide only their own group steps, and internal audit reads the register. Only one rbac version is in TEST at a time and the demo change C14 waits there first (add-on E), so after a reset: C14's shadow window, its owner approval and promotion, then the breach rules' own window, sbrunner's owner approval and admin2's promotion. That is **48 hours** on a host with the default 24-hour windows, with `make homelab-traffic ROUNDS=5` in each window for its 1000 decisions, at least **2 hours** on the e2e stacks (1 hour each, with their own low thresholds). The operator does all of it with the real people and waits where it must:

```sh
pnpm --filter @vibesoar/e2e exec playwright test -c operators/playwright.config.ts config.op.ts    # C14, after its window
make demo-breaches     # the breach rules after their window, then the live breach stories
```

The stories (`vibesoar_db.seed.demo.breaches`): the breach of SEC-INC-48213 (Jana Meier's mailbox, about 350 persons, risk high, the FDPIC report recorded, 350 letters recorded as sent, closed) and the breach of SEC-INC-48226 (the processor's report as awareness, client correspondence of about 140 clients of the subsidiary). Client-identifying data makes the second `cid`: L. Schmit (dpo-eu, `cid` clearance, AN-046) assesses it and reads it unmasked, P. Wagner signs it off and approves the GDPR Art. 33 notification and the Art. 34 letter, and it is closed. Internal audit reads it masked; the Swiss DPOs do not see it. The seed adds six earlier breaches (SEC-PDB-48207 to 48212) in every state of the workflow, among them the misdirected account statement: documented, not reported, in the register.

Every DPO, HR and Legal person below holds only roles that need step-up, so each window starts with **Activate a role to work**: activate `approver` (the DPOs), `hr_case_officer` or `legal_counsel` with the step-up first (AN-045). A DPO never works in a role that opened by itself.

1. Window A (`rkeller`, SOC L2): SEC-INC-48213 › **Possible personal-data breach** for Example Privatbank AG, the moment of awareness and a rationale. The breach (SEC-PDB-…) goes to the DPO team `dpo-ch`; nobody else is offered a form or an "Approve" there.
   > "The SOC flags it; the privacy office decides. The analyst never rates a breach."
2. Window `nmarti` (DPO, Approver activated): she takes the breach and fills the assessment: the categories of the privacy version in force, about 350 persons as an estimate, the risk evaluation and the rationale. KNOTS shows the suggested rating with its inputs. **Ask for the sign-off**: she is offered no **Sign off** herself. Window `abrunold` (the deputy): **Sign off**.
3. The FADP report is a **bank target**, the GDPR Art. 33 notification a **legal deadline** (the clocks say which). N. Marti writes the authority draft (client data removed, its SHA-256 shown), A. Brunold approves it, N. Marti records the submission with a fictional FDPIC reference. A submission is never dated before its draft's approval or before the awareness (AN-090), and a late legal deadline asks for the reasons of the delay. Then the letter to the persons concerned (four sections), four-eyes, recorded as sent with the count of letters and a mailing reference, never the recipients.
   > "Everything that leaves the bank was approved by a second DPO first, and KNOTS records it; it never sends or submits anything itself."
4. Window C (`auditor1`, Auditor activated): **Breach register**: every breach, reported or not, among them the misdirected account statement of the history (documented, not reported), and the export with its SHA-256. The client-identifying breach of the subsidiary (SEC-INC-48226's) is there with its free text masked. Window G (`admin1`) gets the explanation only (NFR-04).
5. Optional, window `lschmit` (dpo-eu): the subsidiary's `cid` breach in full after a reveal (one audit record per reveal); window `nmarti` does not find it. Her `cid` counts on her team's breaches only, never on other `cid` work of the bank (AN-046).
   > "The DPO holds `approver`, but only for her own team's steps: she is never offered an action run or a JIT session, and she does not read the bank's other waiting requests."

## Add-on L: an insider risk case, need-to-know from the first minute (6 minutes)

> **Decision support, not legal advice.** The insider guardrails are demo data (`validated: false`). Before production: [runbook](runbook.md), "Before production: KNOTS Simple UEBA and insider cases abroad".

**Prepare it as add-on K**: the insider rules are part of the same rbac demo version 3, promoted after C14 (`make demo-breaches` waits for both windows). The stories (`vibesoar_db.seed.demo.insider`): the DLP incident SEC-INC-48198 (a departing relationship manager copied a client list to USB; `cid`, team Insider Risk), the seeded cases SEC-ITP-48153, 48199, 48201 and 48203, and the UEBA-only incident SEC-INC-48202. Windows: `esutter` (E. Sutter, Insider Risk, `analyst_l2` with `cid` clearance), `pfrei` (P. Frei, Insider Risk at `confidential`), A (`rkeller`, SOC L2), `hbaer` (H. Baer, HR), `ylang` and `mkessler` (Legal). Activate HR's and Legal's roles with the step-up first.

1. **A case only from a specific trigger** (1.5 minutes), window `esutter`: SEC-INC-48198 › **Open insider case**. The reference is prefilled and the only classification offered is `cid`: a case is never below its trigger (ADR 0029 IR1). The new case SEC-ITP-… names its subject only as **Subject <letter>** (random per case), with the trigger and the review date. Window `pfrei`: the same case masked, no work offered (her clearance is `confidential`).
   > "A case opens from a concrete, recorded reason: a DLP hit, an HR referral, a whistleblowing report, a request from Legal. Never from a score."
2. **The SOC sees that a case exists, not who it is about** (1 minute), window A: the case is a stub row in the queue, "Insider risk case", with its team, state and dates. Opening it shows the stub only: no trigger, no subject, no alias. Search, the graph, the risk page and the trigger's links lead to no case.
3. **HR and Legal reveal the subject, four-eyes** (1.5 minutes), window `esutter`: **Start investigation**, then ask HR and Legal to reveal the subject to her for 14 days with a reason. Window `hbaer` decides the HR step without seeing the identity; window `ylang` the Legal step. Window `esutter`: the banner "Revealed to you until … by … and …" with the identity, on this case only. The DPO is told that a reveal happened, never of whom.
   > "Two people from two functions, neither of them the investigator, and the identity is shown to the named readers only, for a limited time, and every read is in the audit trail."
4. **The legal hold freezes the evidence** (1 minute), window `ylang`: **Legal holds** › order LH-… with Legal's reference LH-2026-019 over the case and its trigger, then the external hold "mailbox" as a task, confirmed with the product's reference. P. Frei sees the hold banner on SEC-INC-48198. Under the hold nothing of it is deleted, and the incident's title and description are not overwritten (AN-090). Y. Lang asks for a release and is offered no decision; M. Kessler, the second counsel, keeps the hold.
5. **A score never opens a case** (1 minute): SEC-INC-48202, the UEBA-only incident, offers no subject to open a case about, and the API refuses it (`trigger_ueba_not_allowed`, IRG1); the UEBA risk page offers no insider case at all, only a "possible account compromise" incident for SOC L2.
   > "The Swiss rules on employee monitoring are why a score cannot be the reason. Whether the UEBA score itself is lawful in production is for your Legal, your DPO and your employee representatives."

`23-insider` plays these steps and more (the whistleblowing start: P. Frei asks Legal on SEC-ITP-48201, Y. Lang approves with a note, P. Frei starts; E. Sutter refers the case to HR).

## Add-on M: threat intelligence over STIX and TAXII, and a sighting back (5 minutes)

The CTI source of the demo is the mock world's TAXII 2.1 server (`cti-mock`, a fictional national CERT): any TAXII 2.1 platform of the bank's (OpenCTI, a CERT feed) is the same connector, `taxii-cti` (ADR 0030). **Prepare it:** the reset brings the definitions `taxii-cti` and `taxii-cti-publish` to PROD (AN-090): admin1 commits, syncs and deploys both, admin2 promotes the reader in the reset's `finish`, and demo-play's last step has S. Brunner (CISO office) approve the writer as the owner team before admin2 promotes it. Detection demo version 2 (the CTI rule) waits in TEST for its shadow window of 24 hours, so the rule matches only a day after a reset; the indicator, the advisory and the sighting do not need it. Windows A (`rkeller`), B (`msteiner`, Approver), and one for `kzimmermann` (SOC lead).

1. **The C2 indicator** (1 minute), window A, SEC-INC-48213: open `203.0.113.47` in the entity drawer: **Threat intelligence** names "CTI source cti-mock", "Matches an active indicator", its TLP and the confidence. TLP decides the classification; TLP:RED is refused at Silver, also when only one property carries it (AN-090).
2. **The 7-Zip advisory** (1 minute): search `7-Zip`: the advisory SEC-ADV-… that KNOTS created from the CERT's report on CVE-2025-0411 shows its **CTI source** (cti-mock, its collection and the producer).
3. **A sighting back, after one approval** (2 minutes), window A: the incident's **CTI sightings** › **Report sighting of indicator--…**: the preview is the exact JSON that will leave the bank, two objects only (the bank's identity and one sighting), no observed data, no internal name. A justification, the box "it may leave the bank once approved", **Request sighting**: "waits for one approver who is not you". Window B: **Approvals** › approve with a note. The worker sends it with the writer identity of the push collection and reads it back: the sighting turns **Published**.
   > "What leaves the bank is shown byte for byte before a second person approves it, and it counts as published only once the platform shows it back."
4. **The sources** (1 minute), window `kzimmermann`: **CTI sources** › instance cti-mock with its read collection ("Reports become advisories") and its publish collection, the last read's counts (AN-050). Window A is refused the page.

`24-cti` plays these steps.

## Questions that usually come up

| Question | Short answer |
|---|---|
| Does any data leave the bank? | No. KNOTS runs offline and air-gapped, with no SaaS, CDN or telemetry. Data only reaches a product through a connector the bank configured (NFR-01, NFR-02) |
| What if KNOTS is down during an incident? | The products keep working, and their consoles are the break-glass path (runbook, section 9). Sessions opened by KNOTS expire in the PAM on their own |
| Can an admin approve their own change? | No. Platform changes need a different `platform_admin` (a notebook's author cannot promote it), and `platform_admin` sees no business data by default |
| Who sees client identifying data? | Only users with clearance and need-to-know for that work item. Everyone else sees "Client data masked", in the UI, in notifications and in report drafts |
| What does an employee see? | Only the portal and the work items they raised or are named in, in the requester view: the replies meant for them and the state changes, never internal notes |
| Is the regime data legally binding? | No. It is a demo set written from the public texts. Compliance must validate it before production use |
| Can KNOTS replace our SOAR or IAM tool? | It does not have to. Each step (detect, investigate, act) is built in or done by an integrated product, and tracking always stays in KNOTS |

## Resetting between runs

```sh
# stop make dev with Ctrl+C (the containers are stopped and started again for you), then:
make demo-reset CONFIRM=yes        # history, live ingest, operator turns, demo-play (~15 min)
make demo-play                     # again at any time: only the missing steps
make demo-showcase                 # add-on D, rehearsed
```

`PLAY=no` builds the world without the operators (the operator items are then missing and their numbers skipped). The operators sign in on the stack of `E2E_WEB_URL` and `E2E_API_URL` (default `:4173` and `:8000`).

With `VIBESOAR_AUDIT_CHECKPOINT_FILE` set, `make demo-reset` moves the old checkpoint file aside, because its checkpoints describe the old chain; run `uv run vs-audit checkpoint` again before step 10.

Sign out in each window: it ends the Keycloak session too (GP-003). Or close the private windows.
