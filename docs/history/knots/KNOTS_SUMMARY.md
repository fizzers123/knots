# KNOTS: summary of the overnight run

KNOTS ("Knits all Operations Together in Security") is the VibeSOAR demo turned into a unified security management platform for a bank. Every issue in `KNOTS_BACKLOG.md` is merged on `main` and none is blocked. Nothing was pushed. The run state and every decision are in [KNOTS_PROGRESS.md](KNOTS_PROGRESS.md).

The final run on 2026-10-31 passed:

| Check | Result |
|---|---|
| `make check` (mypy strict, ruff, tsc, ESLint, Prettier, pytest, Vitest, flow tests) | Passes: 5242 Python tests (1 skipped), 1229 web tests, all 9 flow tests at 100% coverage |
| `make docker-build`, `make demo-reset` | Your `vibesoar` database holds the new demo: 117 work items (59 closed), 17 services, 48 instances, 121 hosts, about 44,500 signals over 30 days. All 9 flows are in PROD, and one newer version waits in TEST |
| Playwright on a fresh database, codes on | **48 of 48 passed**: the 22 original tests and 26 new ones |
| `vs-audit verify` | OK on both databases (545 and 456 records). It warns that no checkpoint file is configured, as before |
| Your stack afterwards | Back on `vibesoar`, codes off, API `/readyz` ok, web 200 |

## What was built

| Area | What you get |
|---|---|
| Brand and naming | KNOTS logo, colours (teal on dark green, light theme too) and login page. The glossary is in [docs/glossary.md](../../glossary.md): **work item** is the umbrella term (cases, requests, tasks, reviews, security reports). Then **signal**, **source**, **flow**, **playbook**, **automation**, **team** and **service (AA) / service instance (AT) / host**. Internal identifiers stay `vibesoar` (ADR 0010) |
| Lists | Sortable and filterable work item tables: type, state, priority, team, assignee, classification and text, with Open / Closed / All. The view lives in the URL. Closed incidents show |
| Menu for every role | My work, Involved (requested by me, watching, involved), Create (manual cases where the role may), Teams, Compliance, Automations, Admin and Portal. Each user sees only what they can use. Every user also gets a home page |
| More bank data | About 110 work items over 90 days, in every queue and state. Examples: e-banking phishing, a DDoS that is DORA-reportable, CEO fraud, a lost laptop, a departing relationship manager exporting client data, a leaked API token, a print-provider breach, a domain admin logon outside JIT, and a beacon on Payments Hub TEST. Eight cases sit at different reporting deadlines, so SEC-INC-48213 is no longer the only one |
| New work item types | Security reports from staff (triage turns them into a case or closes them), threat advisories with an applicability check against the inventory, audit, regulator and pentest findings, time-limited security exceptions with four-eyes and automatic expiry, and SOC shift handovers |
| Inventory (ServiceNow-style mock) | Each service (AA) has a responsible person and DEV, TEST and PROD instances (AT); each host belongs to one instance. "Affected hosts" on every work item shows host, environment, service, criticality and owner. The vulnerability SLA follows environment and criticality (PROD tier 0: 7 days, DEV: 90) |
| Sources and signals | Eight mock sources (Microsoft Sentinel, Defender XDR, Defender for Office 365, Entra ID Protection, FortiAnalyzer, DLP gateway, the report-phishing mailbox, the staff portal) with a bank's daily rhythm and a 30-day history. The admin **sources dashboard** shows incoming items per source by hour and by day, with health, lag and errors. It shows counts only, no business data |
| Staff portal | Any employee can report a security issue, request access, or request a firewall rule. Every field is picked from a catalog; the justification or description is the only free text, and client data in it is refused. Access requests get an SoD check and are approved by the line manager, then the service owner. "My requests" shows plain-language states and the replies meant for the requester, never internal notes |
| Notebook flows (data flow) | Jupyter notebooks for ingest, normalise and enrich, written by admins only. Each needs a test covering 100% of its code, which CI runs on every merge to `main`. Flows are versioned in git (simulated by a local repository) and deployed to TEST, then promoted to PROD by **another** admin who wrote none of the commits and did not deploy it. They run sandboxed: no network, no secrets, no actions, only the KNOTS SDK. `make notebooks` gives you a local JupyterLab |
| Automations | "When this happens, run that response playbook", with an on/off switch. A second SOC lead must approve enabling a risky rule. The rule stops when its enabler loses the role |

## How to run it

```sh
make setup                           # once
make docker-build && make docker-up  # the whole stack (web on http://127.0.0.1:4173)
make demo-reset CONFIRM=yes          # fresh demo: seed, inventory, 30-day signals, flows
```

Sign in at `http://127.0.0.1:8000/api/v1/auth/login?returnTo=/` with password `local-dev-only-<user>`. Codes are off on your laptop (`make dev-mfa-on` turns them back on).

| Try as | To see |
|---|---|
| `rkeller` (SOC L2) | Lists, SEC-INC-48213 with affected hosts and owners, the new cases |
| `avogel` (SOC L1) | Triage of staff security reports |
| `jmeier` (employee) | The portal: report a phishing mail, request `payments-release` (SoD warning), My requests |
| `droth` (line manager, employee), then `sbrunner` or `rhuber` (service owners) | Routed approvals |
| `pfrei` / `kzimmermann` (SOC leads) | Shift handovers, automations with four-eyes |
| `admin1` / `admin2` (platform admins) | Sources dashboard; flows, where defender-xdr v2 waits in TEST and only `admin2` can promote it |
| `auditor1` | Everything read-only, CID masked |

The walkthrough is in [docs/demo-script.md](../../demo-script.md): the ten-minute SEC-INC-48213 story plus three five-minute add-ons (staff portal; flows and sources; inventory).

## Blocked issues

None. Every issue merged on its first attempt.
- **KN-011, KN-013, KN-014 and KN-015** needed a round of fixes from their independent security reviews.
- **KN-033** found two Highs and fixed them on its branch.

## Security findings

There is no open High. These are fixed on their branches:
- **The portal:** colleague-entitlement probing, and a description leak.
- **Lists:** watches and mentions granted read access.
- **Signals:** silent loss after an outage, an attacker-chosen dedupe key, classification joins, an incident flood, and cross-domain usernames.
- **Flows:**
  - four-eyes only checked the last commit;
  - TEST code could read live data and leak it;
  - seccomp gaps;
  - output floods;
  - TEST-before-PROD was not enforced;
  - automations kept running after the enabler lost the role.
- **Search and the entity graph** were open to employees and admins (KT-F1, KT-F2).

Accepted for the demo, with reasons in [docs/threat-model.md](../../threat-model.md) section 10:

| ID | Severity | What |
|---|---|---|
| KT-G5 | Medium | A flood of high alerts from one source uses up the hourly escalation budget (10), so a real alert waits in triage. Nothing is lost, and there is an overflow metric |
| KT-X2 | Medium | Facts about third parties (a flow contributor's admin role, the automation enabler, routed approvers) come from the directory cache, which a login does not refresh |
| KT-X1 | Low | Sessions and rate limits live in memory per API process. An API restart signs everyone out |
| KT-X3 | Low | The flow sandbox's system-call filter is a deny list and needs Landlock ABI 6. It fails closed on older kernels |
| KT-N6, KT-N7 | Low | A flow test could forge its own report (the promoter's review, the TEST run and CI mitigate this). The local git mock trusts commit authors; a real GitLab with verified pushers fixes it |
| KT-C3, KT-G10 | Low | Team member lists are visible to any signed-in user, and source stats show when a single masked report arrived |

Still open from the first run:
- explicit ticket grants have no store yet;
- there is no vault-backed secrets provider;
- the ZAP scan has never run;
- the container stack has no audit checkpoint file.

## Contract changes

22 orchestrator commits, listed in the "Contract changes" table in `KNOTS_PROGRESS.md` and in `git log --grep '\[CONTRACT\]'`. The main ones:
- **KN-002 and KN-002b:** the whole KNOTS contract.
- **Policy:**
  - watches and mentions never grant read access;
  - unlinked signals go only to detection and UEBA teams;
  - flow promotion is four-eyes over every contributor;
  - inventory read access;
  - search and the entity graph need a business role.
- **Migrations:**
  - 0011: the KNOTS schema;
  - 0012: durable signal cursors;
  - 0013: flow promotion checks and automation bindings.
- **Smaller ones:**
  - per-kind views in the entity drawer;
  - the requester view without team and priority;
  - signals wiring;
  - per-item validation in the connector SDK;
  - the demo flow repository for compose and `make dev`;
  - a Keycloak login for `sbrunner`.

Two bug fixes came out of the end-to-end runs: line managers had no Approve button, and the flows screens ignored the API's refusal reasons.

## Decisions for you

These are all defaults I chose; change any of them.

1. **Auditors don't see the flows and automations screens.** The policy would let them read these as audit evidence; currently only admins and SOC leads see them.
2. **Notebook images show as text.** Showing charts needs `img-src 'self' blob:` in the CSP.
3. **Demo dates are fixed around 2026-10-30.** Overdue clocks grow every day. Making them relative to the reset day is a larger change: about 500 seeded timestamps plus the mock world would have to shift together.
4. **Phishing triage doesn't fire on signals that come from flows.** Flow-origin signals may only start low-risk playbooks listed in `VIBESOAR_AUTOMATIONS_FLOW_ORIGIN_PLAYBOOKS`.
5. **A platform admin can still read one ticket through an explicit, audited reveal grant.** Employees get nothing from grants.

## UX pass (after the run)

As you asked, I walked through the demo as every role, counted the clicks per task, and fixed the biggest wins. All of it is merged, and end to end passes **55 of 55** (48 updated tests and 7 new ones).

- **Incident page:**
  - All key facts sit above the fold in one summary strip: device and owner, user and risk, C2 and the rule that allowed it, mail campaign, sandbox verdict, exploitable vulnerability. Before, it took 7 tabs and several scrolls.
  - There is one button per state change, and "Resolve…" runs the remaining steps. A severity downgrade needs a confirmation and a reason; before, it took one click and preselected "Low".
  - The right column is compact and sticky. Requests and reports get their own sections instead of incident tabs and red errors.
- **Actions:** suggested next steps are buttons, and the full catalogue sits behind "All actions…". The runner opens in a side sheet with readable parameters and targets ("Mailbox of Jana Meier"). Dry run, the target review and four-eyes are unchanged.
- **Approvals:**
  - There is one inbox. Each card shows title, requester, the person concerned, risk, step x of y with earlier decisions, and SoD conflicts. Approve and Reject are inline, and a note is required for rejections and high-risk approvals.
  - Deciding with full context takes 2 clicks; before, it took 4 clicks and 2 page loads.
- **Lists and navigation:**
  - The table is readable at 1440 px, sortable by SLA, with quick views ("High+ incidents by SLA", "SLA breached").
  - Each role gets its own home page.
  - Keyboard shortcuts (`?` shows them) never trigger approve, run or a state change.
- **Auditors:** an audit trail on every work item, and `/audit` with filters and the hash-chain status.
- **Portal, admin and flows:**
  - A "Report a phishing mail" preset.
  - Approval progress by role, never names.
  - The admin home names the source that needs attention and links the flow waiting for promotion.

Still open:
- An "Unassigned" quick view (needs an API filter).
- A hint for related cases on staff reports.
- The severity-downgrade reason is saved as a separate comment.
- Escape does not close the action runner after a dry run (Cancel works).

## Next

The four open UX items above, and the decisions listed under "Decisions for you".
