# KNOTS customer demos: CISO, SOC, Engineering

Three short scripts to follow live: **what to show** (→) and **what to say** (quotes). The full walkthrough with every detail is `docs/demo-script.md`.

| Demo | Audience | Length | The one message |
|---|---|---|---|
| A | CISO and management | 15 min (23 with the optional steps 9 and 10) | Every security process in one place, provably under control: four-eyes, audit, regulators |
| B | SOC analysts and leads | 25 min (38 with the optional steps 7 to 9) | Fewer tools and fewer clicks: the context is already there when the case opens |
| C | Engineering and platform | 25 min | Integrations and automations are tested like code, even while they run in PROD |

---

## Before every demo (30 minutes before)

1. Reset the world: `make demo-reset CONFIRM=yes` (about 15 min: history, live ingest from the mock products, the operators working the stories).
   On a homelab host (the test host knots-test or the production host knots-prod, `docs/homelab.md` section 15), reset the day before and keep it: `make homelab-snapshot`; then 15 minutes before the demo `make homelab-demo-ready CONFIRM=yes` brings that state back in a few minutes and prints "ready" (`docs/homelab.md`, section 12 "Before a demo").
2. For demo C, stage the notebook change:
   - `make demo-showcase STEP=broken`: admin1's broken commit to Detection's `silver-defender-xdr.ipynb` in the content repository, nothing else. Then in window D Platform › Capabilities → **Sync from repository**, open Detection → `silver-defender-xdr.ipynb` → the new version, **Deploy to TEST** and **Run all scenarios on TEST** (C4);
   - `make demo-showcase STEP=fix`: the fix commit. Again sync, deploy and run its scenarios, then in window E (`admin2`: the author may not start it) **start its shadow run now**. It waits for real PROD traffic, about 15 min.
   - Both print the next steps and are repeatable (an existing commit is reused). `make demo-showcase` without `STEP` plays the whole of add-on D automatically, for a rehearsal.
   - For step 9: sign in once as `sbrunner`, then `make demo-capabilities CHANGES=yes` at least 30 minutes before (`docs/demo-script.md` add-on F).
3. Open one browser profile per person, each already signed in (password `local-dev-only-<user>`). **Four windows** do the whole show, because a person switches roles in the top bar (**Working as: SOC L2 · 8 h left ▾**, LV-040/041); a fifth is only needed for the promotion in demo C, which must be another person:

| Window | Login | Starts as (B, D, E: after activating it, AN-045) | Switches to (top bar, **Working as**) |
|---|---|---|---|
| A | `rkeller` | SOC analyst L2 (also Employee: he has the staff portal) | Incident responder |
| B | `msteiner` | Approver (Network Security) | Auditor (internal audit, read only; works alone, so **Deactivate Approver** first) |
| C | `pfrei` | SOC analyst L2 | SOC lead |
| D | `admin1` | Platform admin, the notebook author | |
| E | `admin2` | Platform admin, the promoter (demo C only) | |

   A role that needs step-up never opens at sign-in (AN-045): windows B, D and E (and `sbrunner`, `kzimmermann`) start with no role and read **Activate a role to work**; activate the role in the "Starts as" column first, with the step-up, as below.

   To switch: **Working as** → **Activate <role>** → a one-line justification ("Demo for the CISO", no client data) → **Activate**. Incident responder, Approver, SOC lead and Auditor ask for a fresh sign-in with the one-time code (**Confirm sign-in**); KNOTS then activates the role by itself, and the sidebar changes without a reload. The top bar counts the time box down; at its end the role drops and the sidebar follows. Every switch is in the audit trail with its justification. If you switch before the audience arrives, do it within the time box (8 h by default).

   Conflicts count across a person's sessions: M. Steiner's Auditor waits until no other session of M. Steiner is Approver. The reset's operator sessions time out after 15 idle minutes; a session you opened yourself elsewhere, sign out there. Need-to-know stays by team: a role switch never adds a team, so SOC L1's queue (for example `SEC-INC-48267`) stays with the L1 analysts (`avogel`, an extra window if you want to show L1 triage).

   The top bar says **DEMO** on every stack of this repository, and **Demo: no MFA** when the stack lets people sign in with a password alone (`make homelab-mfa-off`).

4. Have a fallback ready: a screen recording of each demo.

---

## Demo A: CISO (15 minutes)

**Goal:** control, risk and regulators, not clicks. Stay high level. Each step answers "can I prove it?"

1. **One platform** (2 min), window A, home page.
   → The home page: what needs me now, SLA state of my teams, and the topic sidebar: My work, Compliance, then one group per topic (Detection and response, Network and firewall, Identity, Exposure) with the person's team queues.
   > "This is the bank's whole security operation: incidents, hunts, vulnerabilities, firewall and access requests, findings, exceptions. All of it is one kind of work item, with one queue, one SLA model and one audit trail."

2. **An incident, as it happened this morning** (4 min), window A, `SEC-INC-48213`.
   → The summary strip at the top: the laptop (isolated, its service and owner), the user, the C2 address, the phishing campaign, the sandbox verdict, the vulnerable 7-Zip.
   > "Nobody typed this in. Defender raised the alert and KNOTS created the case. It asked the EDR, the firewall, the NAC, Entra ID, the mail gateway and the vulnerability scanner within seconds. We integrate your products, we don't replace them."

   → The activity feed: who did what, when, through which tool.

3. **Why could this happen?** (3 min) Network tab, then rule `#88`.
   → The provenance: the rule was created by FW-REQ-31402 in 2022, for Finance only, "until FSSO is live", with its owner and approvals. FW-REQ-31402 opens in the side peek beside the case; Escape returns to the case.
   > "Every firewall rule and every permission knows the request that created it. Your auditors ask this every year, and here it is one click."

4. **Four-eyes and least privilege** (2 min). Window B (`msteiner`, Approver), Approvals.
   → One approval card with full context. Say it plainly: "the requester can never approve; a high-risk action always needs a second person; privileged access is just-in-time, tied to the case and recorded."
   → The top bar: **Working as: Approver · 7 h left**. Open it: M. Steiner is also eligible as Auditor, but that role works alone.
   > "Nobody carries all their rights all day. People switch into a role for a time box, with a reason and a fresh MFA, and it ends by itself. Switching role never lets anyone approve their own request: four-eyes compares people, not roles."

5. **Regulators** (2 min). Window A, the rail's **Reporting duty** card.
   → FINMA, BACS and DORA with their clocks, the decision record, and the generated draft.
   > "The clocks start at discovery, not when someone remembers. KNOTS suggests and drafts; a person decides and submits. The regimes are data that Compliance owns."

6. **Audit** (2 min). Window B switches to internal audit: **Working as** → **Deactivate Approver** → **Activate Auditor** (justification "Audit demo for the CISO", **Confirm sign-in** with the one-time code). The sidebar changes at once: Approvals goes, **Audit trail** appears under Compliance. The same case: read only, client data masked, its **Audit trail**, then `/audit` → hash chain **Intact**. The switch itself is in it (`role.activated`, with the reason). Before demo B, switch window B back to Approver (**Deactivate Auditor**, **Activate Approver**).
   > "Every action and every read of client data is one record in an append-only, hash-chained log. Not even a database admin can change it unnoticed."

7. **Who decides the rules** (3 min, optional; reset the day before so the shadow evaluation of 24 h is complete; `docs/demo-script.md` add-on E). Window D (`admin1`), Platform → **Access configuration**.
   → The user's own rule, GP-009, is one line with its reason in `config/rbac/roles.yaml`: `firewall_request: global # GP-009, decision of the user 2026-11-01`.
   > "The access rules are not hidden in our code. Your CISO office reads them, your admins propose a change, and what can never change (four-eyes, masking, auditing, no business data for admins) is listed and fixed in code."
   → Version 2 in TEST, `needToKnow.hr.grantedToTeams: [insider-risk]`: the **Impact report** says who it affects: `pfrei` gains HR need-to-know, nobody loses. **Promote to PROD** is disabled for its author.
   → The change going through four-eyes: window I (`sbrunner`, CISO office), Compliance › Owner review › **Access configuration** → **Approve as owner**; window E (`admin2`) **Promote to PROD** with his own justification; "Loaded by 3 of 3 processes". Window B (Auditor): the version's **Evidence bundle**.
   > "Three people for every gain, none of them the one who gains, and an evidence bundle per version that internal audit can read on any date."

8. **Who owns what** (1 min, optional; `docs/demo-script.md` add-on J). Window D (`admin1`), Platform › **Capabilities** → **Detection** → the section **Owner team**.
   → "In force: ciso-office (the configured owner group)", and how it came into force (after a reset: since the release baseline v1). Every capability shows its own; in the demo every one is still the CISO office's.
   > "A change to what KNOTS does to your devices is approved by the team that owns the capability, today your CISO office. Ownership moves like a CODEOWNERS file: the current owner approves the hand-over, and a change never names its own approver."

9. **A personal-data breach, from the incident to the register** (4 min, optional; prepared a day ahead with `make demo-breaches`, `docs/demo-script.md` add-on K). Window A (`rkeller`), `SEC-INC-48213` › **Possible personal-data breach**; an extra window for `nmarti` and one for `abrunold` (DPO Switzerland, each activates Approver with the step-up first); window B as Auditor.
   → The breach goes to the DPO team. N. Marti assesses it (about 350 persons, the suggested rating with its inputs) and asks for the sign-off: no **Sign off** for herself; A. Brunold signs off. The FADP report shows as a **bank target**, the GDPR notification as a **legal deadline**; draft and letter each approved by the second DPO, the submission recorded with a fictional FDPIC reference.
   → Window B (Auditor): **Breach register**: every breach, reported or not, among them a misdirected account statement documented and not reported, and the export with its SHA-256.
   > "The privacy office decides, never the SOC; every text that leaves the bank was approved by a second DPO; and the register answers the authority's question 'show me every breach', reported or not."
   > "The DPO holds Approver only for her own team's steps: no action runs, no privileged sessions, and none of the bank's other requests."

10. **An insider risk case** (4 min, optional; `docs/demo-script.md` add-on L). Windows `esutter` (Insider Risk), A (`rkeller`), `hbaer` (HR) and `ylang` (Legal).
   → E. Sutter opens a case from the DLP incident `SEC-INC-48198`: `cid` only, the subject a pseudonym ("Subject <letter>"). R. Keller sees a stub, "Insider risk case", nothing more. H. Baer and Y. Lang reveal the subject to E. Sutter, each without seeing it; Y. Lang orders the legal hold LH-… over the case and its trigger.
   > "Strict need-to-know: the SOC knows a case exists, not who it is about. The name is revealed only by HR and Legal together, for a time, to named people, and every read is audited."
   > "A case opens only from a specific reason, never from a score. Whether your UEBA score is lawful in production is for your Legal, your DPO and your employee representatives: KNOTS ships that warning in its runbook."

**Close:** "One platform, every process connected, and every step provable to internal audit and FINMA. Self-hosted, offline, nothing leaves the bank."

**Likely questions:** data residency (fully self-hosted, no SaaS), what if KNOTS is down (the products keep working; break-glass in the runbook), do admins see client data (no, by default).

---

## Demo B: SOC (25 minutes)

**Goal:** the analyst's day. Show speed, context and safety. Let them see the clicks.

1. **My work** (3 min), window A (`rkeller`, SOC L2), home page.
   → Next items by SLA deadline, the team's breached and at-risk counts. Open Detection and response › **SOC L2**: sort by SLA, the quick view **High+ incidents by SLA**, a filter by tag.
   > "The list answers 'what's next' and keeps its view in the URL."

2. **Triage a live case** (6 min), window A, `SEC-INC-48240`, "Beacon to cdn-telemetry.example from PAY-ZH-T-APP01".
   - → It arrived by itself from Defender XDR. Show the summary strip and the tabs: endpoint, network, vulnerabilities.
   - → **Affected hosts**: Payments Hub TEST, its service and service owner.
   - → **Assign to me** (`a`), then **Next** (`]`) to the next work item and **Previous** (`[`) back. The breadcrumb names where the case sits: Detection and response › SOC L2.
   - → **Ctrl K** (⌘K, or `/`): the command palette. Type `#` for firewall rules, `@` for people, `>` for the pages of the sidebar; Shift+Enter opens a work item in the side peek. It only finds what the analyst may open, and it never approves or runs anything.
   > "Three clicks to understand the case. No console hopping."
   - → Point out what R. Keller does **not** see: `SEC-INC-48267` (domain admin logon) waits in SOC L1's queue, and need-to-know is by team.
   > "Roles say what you may do; teams say which cases you see. Switching a role never adds a team."

3. **Act safely** (6 min), same case, window A.
   → **Next steps**, or **All actions…** → **Isolate device** on PAY-ZH-T-APP01. Run the **dry run**: the target, its service, the blast radius. Then **Request approval**.
   → Window B (`msteiner`, Approver): Approvals, approve with a note. Back in window A: **Recent runs** shows queued, then succeeded.
   > "Nothing destructive runs with one click, and nobody approves their own request."
   → Optional: **Working as** → **Activate Incident responder** (with **Confirm sign-in**) and show that the sidebar stays the same: the role raises what he may run (critical actions) and lets him approve his colleagues' high-risk actions, never his own.

4. **Collaborate** (3 min).
   → A markdown comment with a mention, then **Add tag** (for example *third-party*). Show the activity feed with its system notes.

5. **Staff reports and the portal** (4 min).
   - → Window A: R. Keller is also staff, so the **Portal** group sits folded at the end of his sidebar. Portal → **Start** → **Report a phishing mail**. Every field is picked from a list; only the description is free text.
   - → **My requests**: the report is there with its number; it went to SOC L1's triage queue, where the L1 analysts convert it into an incident or close it with a reason.
   > "Anyone in the bank can report, formally. The SOC gets a structured item, not an email."

6. **The lead's view** (3 min), window C (`pfrei`). She starts as SOC L2: **Working as** → **Activate SOC lead** (justification "Lead the late shift", **Confirm sign-in**). The **Platform** group appears in the sidebar without a reload, folded; the countdown shows the time box.
   → My work → **Shift handovers** with open items, then Platform → **Automation rules**: "when this happens, run that playbook", with on/off and four-eyes for risky rules.
   → Any list → **All** (canary items are closed by KNOTS as soon as their run ends) → **Show test items**: the canary items of team *KNOTS canary* appear, striped and tagged *testing*. Open one: the striped "Test item: not a real incident" banner, no SLA, no workflow controls; KNOTS refuses every change to it. In window A (`rkeller`, SOC L2) the same switch shows none: canary items are for the people who watch canaries (SOC lead, auditor), never in a queue or a count.
   > "Test traffic is always visible as test, and never lands in your queues."

7. **Close the hole: narrow rule #88 from the case** (4 min, optional, at the end: it narrows #88 for good; `docs/demo-script.md` add-on H). Window A (`rkeller`), `SEC-INC-48213`.
   → The card **Propose a firewall change** → **Change a rule** → `#88`. In **Sources** replace the prefilled `Office-Clients-Net 192.0.2.0/24` with `Finance-Clients-Net 192.0.2.128/28` (a narrowed network always gets a new name), a reason, then **Preview**: risk Medium, "1 flows from 1 sources in the last 90 days would be denied", an office client goes from "Allowed by rule #88" to "Denied: no rule matches", a Finance client keeps it, and #88's provenance (`FW-REQ-31402`, `rhuber`, `network-security`). **Submit the proposal**: FW-CHG-n, linked to the case and to FW-REQ-31402.
   > "The analyst who found the hole proposes the fix and sees who loses access before anyone approves."
   → Say, or show with the extra windows: B. Frei (Network Security) submits it; the rule owner R. Huber, then M. Steiner (window B) approve, never R. Keller; B. Frei previews the push, pushes it with a fresh MFA and **Verify on the firewall** reads the rule back: "the firewall matches the proposal".

8. **Suppress the noise, not the attack** (5 min, optional; `docs/demo-script.md` add-on I). An extra window for `avogel` (SOC L1), window A (`rkeller`), and one for `kzimmermann` (SOC lead) for the last part.
   → `avogel`: My work → **Signals** → "tcp_port_scan from 198.51.100.110 (anomaly)" (FortiAnalyzer, the print server) → **Suppress similar**: scope prefilled from the signal, a new problem ticket as its home, 7 days, a reason → **Preview the last 30 days**: "720 signals in the last 30 days · At most 24 a day", "An L2 analyst or a SOC lead", "Within the limits." → **Request the suppression**.
   > "Easy for the analyst: one dialog, live in minutes once a second person approves."
   → Window A: **Approvals** → approve SUP-n. The next sweep shows "Suppressed by SUP-n until …"; the problem ticket's **Suppressions** panel lists it, with a daily count in its activity feed.
   → `avogel` on `SEC-INC-48050` (Sentinel, the domain controller): the preview refuses it, "A tier-0 system is in the scope"; window A on `SEC-INC-48213`, the high alert: "Cannot be suppressed: High and critical signals are never suppressed".
   > "Compliant for the auditor: a second person, an expiry, limits the SOC leads own as versioned content, floors in code, and every hidden signal counted."
   → `kzimmermann`: My work → **Suppressions** → **Suspend all…**: the dry run names them, then **Suspend them**. Nothing hides again until a SOC lead of the owner team resumes it after a review.

9. **Threat intelligence in, a sighting out** (4 min, optional; `docs/demo-script.md` add-on M). Window A (`rkeller`), `SEC-INC-48213`, window B (`msteiner`, Approver).
   → The C2 `203.0.113.47` in the entity drawer: **Threat intelligence** "CTI source cti-mock", "Matches an active indicator", its TLP. The 7-Zip advisory SEC-ADV-… names its CTI source.
   → **CTI sightings** › **Report sighting of indicator--…**: the exact JSON that will leave the bank (the bank's identity and one sighting, nothing internal), a justification, **Request sighting**; window B approves it in **Approvals**; it turns **Published** once the platform shows it back.
   > "One standard, STIX and TAXII, for any CTI platform. TLP decides who sees it, TLP:RED never enters, and nothing leaves without a second person seeing exactly what goes."

**Close:** "The context is there when the case opens, the safe path is the short path, and the audit is automatic."

---

## Demo C: Engineering and platform (25 minutes)

**Goal:** the data flow and the change process. This is the differentiator: **user-written content is tested for its effects, automatically, in PROD.**

1. **The star, live** (2 min), window D (`admin1`), Platform → **Topology** (GP-011).
   → KNOTS in the centre, one node per connected product grouped by capability, each edge with its direction (reads, acts) and its live state; the headline does the pitch's sum: "19 products. Without a core: 171 point-to-point integrations. With KNOTS: one core and 19 connectors." Click **fortigate**: what KNOTS reads and does through it, calls in the last 24 h, last contact, its flows and canaries. The totals below count the entity graph, the work items, the runs and the audit chain head; the strip **It is real** moves every 5 seconds while the worker runs. The amber notice says the products are the simulated mock world, from the connector configuration.
   > "Every number on this page is counted in the running system, not drawn for the slide. Stop a product and its node turns amber within a minute."

2. **What data Detection needs, and where Defender is fetched** (4 min), window D (`admin1`), Platform › **Capabilities** → **Detection** (`docs/demo-script.md` B1).
   → **Data contract**: the Gold datasets `alerts`, `detection_events` and `indicators`, each field with its type and classification, each dataset with its freshness target.
   → **Pipeline**, three columns Bronze, Silver, Gold: the card **Microsoft Defender XDR** with its health, lag and items per day; Entra ID "fetched once, in its home capability". Click `bronze-defender-xdr.ipynb`: "Every item the broker receives is sealed in Bronze before the notebook sees it", the declared request `alerts_v2` (`GET /alerts_v2`, next-link paging), its kernel in the sandbox (no network). Back on the page, **Connection**: the base URL and the slot `api-token` "→ mapped", never a secret.
   > "A capability is a data product: here is the data your detection needs, and here is the code that fetches it from Defender. It can send only what it declares, and it cannot drop what it receives. Platform admins see counts only, no business data."

3. **Every step is a notebook in git** (2 min), in the Silver column `silver-defender-xdr.ipynb` (it continues the flow `defender-xdr`).
   → TEST and PROD side by side: commit, author, test report (100% coverage), the diff cell by cell. The notebook read only.
   > "Fetch, normalise, curate, decide, act: each is a Jupyter notebook. No low-code. It's versioned in git, sandboxed (no network, no secrets), and every notebook has a test covering all its code."

4. **A change that breaks the effect** (4 min). Prepared: the version from `STEP=broken`.
   → Its unit test passes at 100%. Its **scenario** "Credential stealer…" failed and names the field (`entityRefs`), never a value.
   → Window E (`admin2`): the **Promotion checklist** is red, and Promote is disabled with the reason.
   > "The author's own test was green. Most SOAR platforms would ship this. KNOTS tests what the change does to the next step: the signal, the correlated incident, the context, the automation."

5. **The fix, measured on PROD traffic** (5 min). Prepared: the version from `STEP=fix`, with its shadow run complete.
   → Scenarios passed. **Shadow runs against PROD**: 3 real PROD batches compared record by record. Changed fields: **title**, nothing else.
   > "This is the change as it would hit production, before it's promoted. Counts and field names only, never data."

6. **Four-eyes promotion and the canary** (4 min), window E (`admin2`).
   → The checklist is all green; **Promote to PROD** with a review note. Then the **PROD canaries** window on the admin's Home: a synthetic alert went through PROD end to end and is **Passing**, after a promotion.
   > "If the canary fails, the version is marked degraded, and any admin can roll back in one click, audited."

7. **Why it's safe to test in PROD** (4 min), talk with the architecture page or the ADRs on screen:
   - A test signal counts as test only if a canary run registered it beforehand. Look-alikes become real alerts flagged as tampering.
   - A shadow run gets no lookups, never more than PROD's classification, and needs a second admin.
   - Scenario runs use their own scratch database server and a confined process.
   - A failed PROD run holds its batch instead of losing alerts.
   - An independent security review found 15 issues; they are fixed or documented (`docs/threat-model.md` section 11).

8. **KNOTS Simple: the built-in logic is a notebook too** (5 min, optional; take it from step 7 when time is short).
   - → Window D (`admin1`), Platform › **Capabilities** → **UEBA**: its steps ("Steps: … · track in KNOTS"), and the window **Decide**: the decision point `ueba_user_risk` with its notebook `decide-ueba-user-risk.ipynb` (it continues the flow `simple-ueba`), its canary, its counts of the last 24 hours and "Without it, the KNOTS default decides." Every capability has its own: SoD and joiner/mover/leaver under Identity, firewall risk and recertification under Firewall policy, the detection rules and phishing triage under Detection, the vulnerability priority under Ticketing.
   > "What decides is not hidden in our code. The bank's own rules are notebooks in the same repository, behind the same gate."
   - → A customer change through the same gate: in `decide-ueba-user-risk.ipynb`, the cell tagged `parameters` holds `review_from = 30` (a user is flagged for review from 30 points). A bank that wants to look earlier sets 25, or adds a toxic pair to the SoD matrix of `identity/decide-identity-sod.ipynb`. It goes exactly the way of steps 3 to 5: commit, **Sync from repository**, **Deploy to TEST**, **Run all scenarios on TEST**, **Start a shadow run** (it names what would change: verdicts and score buckets), **Promote to PROD** by `admin2`, the canary. Nothing is staged for this; show the parameters cell and the **Promotion checklist** of any version, and say the steps.
   > "If you disagree with our defaults, you change a parameter, not a vendor ticket. Your change is tested against your PROD traffic before it decides anything."
   - → The result with its provenance, window A (`rkeller`): `SEC-INC-48198` (the departing relationship manager), tab **Identity and risk**, open the user: **UEBA score** with its factors and "Scored by KNOTS Simple UEBA, flow simple-ueba" with the version that decided. The reset scores every user once at its end (otherwise at minute 17 of every hour). Without the flow in PROD the same panel says "Scored by the KNOTS default (KNOTS Simple UEBA)".
   > "Every score says which version of which logic decided it, down to the commit. That is the evidence internal audit asks for."

9. **A change to the fetch and to an action** (5 min, optional; prepared with `make demo-capabilities CHANGES=yes`, `docs/demo-script.md` add-on F).
   - → Window D (`admin1`), Detection → `bronze-defender-xdr.ipynb`, version 2 (Graph's own shape): the diff of the declared request against version 1, its tests, and the gate as it passed: the **read shadow** against PROD polls ("same" only) and four-eyes (deployed by admin1, promoted by admin2).
   > "The fetch code is a reviewed notebook, not a vendor release. Credentials and hosts stay configuration; a notebook can only send its declared requests, through a broker."
   - → `act-defender-endpoint-endpoint-isolate.ipynb`, version 2 (look the machine up by name, then isolate it): the CISO office's **owner approval** (`sbrunner`) before admin2's promotion; the **Act** window keeps the action kind's risk class, dry run and blast radius in code.
   > "A change to what an action does needs the business owner, a second admin and a canary in PROD; a bad version is rolled back in one click, and a SOC lead can stop any product at once (**Stop at once…** on its notebook page)."

10. **Where this incident came from** (5 min, optional; for the lakehouse part activate the mock world's backend at least 2 hours before, `docs/demo-script.md` add-on G).
   - → Window A (`rkeller`), `SEC-INC-48213`, **Lineage**: every signal down to the item Defender sent (Bronze, **Sealed**), with the connector and flow versions; **Raw item** on the Defender for Office 365 alert: the alert as fetched, its SHA-256 checked against the hour's seal, the view in the audit trail. No client data: a CID source is never shown here.
   > "Every case can show what the product said, when, and which version of which logic read it, and prove it was not changed since."
   - → Window E (`admin2`), Platform → **Pipeline** (the page is headed "Layers"): the lakehouse copy (mock world), shipping per source with the hours reconciled against the seals, no CID source shipped; **Deactivate**: detection is unaffected.
   > "A lakehouse is an option for your history and hunting, never a dependency of the SOC."

**Close:** "Your integration team can ship changes every day, and every change is proven before and after it goes live. That is what usually slows a SOAR rollout down."

**Likely questions:** real GitLab instead of the local git (the repository interface is ready for it), how scenarios are written (YAML next to the notebook, `make notebooks-test` in CI on every merge), who may promote (another platform admin who neither wrote nor deployed the change).

---

## If something goes wrong live

- **A context section says "Partly unavailable":** say "that's the resilience: one product down, the rest keeps working", and move on.
- **The shadow run is still waiting:** show the prepared fallback, or say how it works and show the recording.
- **A sign-in shows the Keycloak form:** that's the session timeout (15 min idle). Sign in again; the page comes back.
