# KNOTS LIVE: summary of the run (2026-10-31 to 2026-11-01)

The third run after VibeSOAR and KNOTS. The plans are in [LIVE_BACKLOG.md](LIVE_BACKLOG.md) and [SIMPLE_BACKLOG.md](../simple/SIMPLE_BACKLOG.md); the run state is in [LIVE_PROGRESS.md](LIVE_PROGRESS.md). Everything is merged on `main`; nothing was pushed.

## For the homelab

Deploy from the tag **`homelab-demo-2026-11-01`**, a stable state before role activation and KNOTS Simple, or from `main` for everything. The steps are in [docs/homelab.md](../../homelab.md):

```sh
make setup && make homelab-init && make homelab-build && make homelab-up
make homelab-status && make homelab-reset CONFIRM=yes && make homelab-smoke && make homelab-ca
```

On `main`, `make homelab-reset` signs the operators in with the generated passwords (no swap to the published ones any more). `make homelab-mfa-off` uses the API's guarded demo switch, which shows "Demo: no MFA" in the top bar.

## What was built

| Area | What you get |
|---|---|
| Small UI fixes | Sign out in the top bar; Previous / Next / back to the list on a work item (`[` `]`); the reporting duty shown only when it is urgent (header chip) and otherwise as one collapsed rail card |
| Mock world over HTTP | A `mock-world` service with 13 products and 8 signal sources in their vendors' API shapes, from the existing mocks (not a second implementation). Isolated TEST tenants with their own tokens; a separate admin token |
| Story catalog | 26 stories, one per current case, each planted into every product that would see it. Every incident now has its context; SEC-INC-48240 shows the beacon path, the NAC sessions of both hosts, the blocked SMB attempt and the Windows 2012 R2 findings |
| Live demo reset | History below 48213 is seeded and tagged `migrated-history`. Everything from SEC-INC-48213 on is created live: the flows ingest the stories and KNOTS correlates and enriches them, with the same numbers as before. No faked timestamps |
| Playwright operators | They sign in as the demo people and work every story to its stage through the UI, activating roles where needed. They also create the items people raise (portal reports, requests, hunts). `make demo-play` and `make demo-showcase` |
| Content testing (the core) | Every flow and automation is tested for its **effects**: (1) the unit test at 100 %; (2) **scenario tests**: events in, then the expected signals, work item, context sections and automation runs out, in a scratch database per run; (3) **shadow runs** of a candidate version on real PROD batches, compared record by record with PROD, counts and field names only; (4) **PROD canaries** every 15 minutes and after each promotion, with **degraded** and **rollback**. Promotion needs all of these plus four-eyes |
| Tags | A team tag catalog kept by SOC leads; the system tags `testing` and `migrated-history` are set by KNOTS only. `testing` is hidden by default everywhere ("Show test items"), shows a striped "Test item" banner, and is never in SLA, reporting or notifications |
| Role activation | Keycloak roles are *eligible*; a session starts with the default role. Activation is time-boxed (8 h, 4 h for platform admin), with a justification and step-up for privileged roles, and the conflicts are data. Four-eyes stays per person: switching roles never lets anyone approve their own work. Each change writes one audit record, and every audit record carries the actor's active roles. The UI is "Working as: SOC L2 · 6 h left ▾". Demos need 4 windows instead of 8 |
| KNOTS Simple | Every capability ships a simple version whose decision logic is a **decision flow** (new stages `detect`, `score`, `assess`, `triage`). It goes through the same life cycle (scenarios, shadow, four-eyes, canary) and falls back to the KNOTS default or fails closed. The flows are Simple UEBA, Firewall Rule Management (change risk and recertification), Identity Governance (SoD, JML), Detection, Phishing Triage and Vulnerability Prioritisation. Each result names its source ("Scored by KNOTS Simple UEBA, flow simple-ueba v1"). **Admin → Capabilities** shows, per capability, who does each step, the PROD version, the canary health and "How to change it" |
| Homelab kit | Caddy with TLS from an internal CA as the only published service, generated secrets, homelab reset, backup and restore, image export and import, smoke tests |
| Demo scripts | [docs/customer-demos.md](../../customer-demos.md): CISO (15 min), SOC (25 min), Engineering (25 min), with what to click and what to say |

## Security

Two independent reviews. Every High and Medium is fixed; the residual risks are documented in [docs/threat-model.md](../../threat-model.md) sections 11 and 12.

| Review | Findings | Notable |
|---|---|---|
| LIVE surfaces (LR-1 to LR-15) | 1 High, 7 Medium, 7 Low | **LR-1:** a real EDR alert on a host renamed `canary-*` became a hidden test item. Now a signal counts as test only when a canary run registered it, and a look-alike becomes a real alert flagged as tampering. Also fixed: shadow runs at PROD's cap with four-eyes, one flow per source, failed PROD runs hold their batch instead of losing it, a separate scratch server, per-tenant mock-world tokens, local-only guards on effective connection parameters |
| Role activation (RR-1 to RR-9) | 0 High, 3 Medium, 6 Low | An IdP outage no longer stalls the API; the demo no-MFA switch needs an acknowledgement and demo host names; roles are synced from Keycloak, and a role unconfirmed for 30 days stops counting for background authority |
| Found during the run | | **The flow runner leaked 13 file descriptors per run** (the cause of the worker crash on 2026-10-31). Fixed, with a descriptor budget guard and metrics. **The activity consumer exited on a deadlock**: fixed with a consistent lock order, retries, `restart: unless-stopped`, and tickets locked `FOR NO KEY UPDATE`. **The SoD assessment** briefly showed "no conflict" while pending; the catalog check is now the floor, and approvals wait for a pending assessment |

Accepted residual risks (Low): the API and the worker share one database login (LT-C5, RA-10); someone who never signs in again keeps their roles for up to 30 days (RA-15); the public Keycloak client's refresh token (RA-16); about 70 bits per completed, second-admin, audited shadow run.

## Open follow-ups

Collected from the agents' reports; most are contract changes for a next run.
- **Firewall:** a "Propose a change" UI (today the assessment panel only shows on changes proposed through the API); `FirewallChange.assessment` and `FirewallRule.recertification` in the contract.
- **Identity:** `sodAssessment` on `MyRequest` and `ApprovalInboxItem` (so pending and fail-closed states show in the UI); a structured JML proposal; a UI for planning a joiner, mover or leaver.
- **Phishing:** a triage-view route, so the verdict shows in the panel; an automation trigger on a verdict, with a low-risk purge playbook.
- **Detection:** `SignalKind.detection`; rule files carried with the flow version.
- **Capabilities page:** a `listStepProviders` route.
- **Platform:**
  - the API has no `/metrics` endpoint, so the new gauges are registered but not exposed;
  - "created by flow X vY" on work items;
  - `Signal.integrityReason` in the contract.
- **Demo:** rkeller in the SOC L1 team, for a 4-window Demo B on SEC-INC-48267.

## Final run

**Developer stack, reset on 2026-11-01 at 12:20 from `main` (d33afeb), codes off:**
- images rebuilt; database marked `knots-demo`; Keycloak recreated so it imports the current realm (see below);
- `make demo-reset CONFIRM=yes`: all 41 plan items verified, then demo-play: 123 steps done, 0 failed, 2 blocked;
- `vs-audit verify`: OK, 920 records;
- `/readyz` 200, web 200.

The 2 blocked steps are product rules, not errors:
- the emergency firewall change FW-CHG-48272 has no data owner with a login, so it is in nobody's Approvals inbox;
- A. Vogel (L1) may not request the high-risk mail purge on SEC-INC-48249.

**The first reset attempt failed** at item 8 ("rkeller is not eligible for incident_responder"). Keycloak imports the realm file only when its container is created, and the old container predated the eligible roles of LV-040/041. Recreating it fixed this. The same trap applies to a homelab upgrade from the tag to `main`; [docs/homelab.md](../../homelab.md) section 7 now says to remove the Keycloak container first.

**End to end (LV-030, isolated stack): 60 of 68 pass.** The suite now runs on the full reset (operators and play), then demo-play once more, which must end with 0 failed. Never run `make e2e` on a stack you demo from: it resolves SEC-INC-48213 and promotes defender-xdr v2.

The 8 failures are product gaps:
1. **Rule #88 has no provenance in the live world** (4 tests). The live SEC-INC-48213 has no activity entry that references `firewall_rule:fw-zh-01-88`, so SOC L2 cannot read FW-REQ-31402: no approvals in the provenance, the request link says "not found", and FS-ZH01 is missing from the affected hosts. **This breaks step 3 of demo A ("Why could this happen?").** Fix: the network enrichment writes a system note that references the rule, as the old seed did.
2. **The "back to the list" link points at the ticket.** In `apps/web/src/queues/WorkItemTable.tsx`, `rememberList` runs again with the ticket page's location.
3. **Sign out asks "Do you want to log out?"** in Keycloak, because the logout request carries no `id_token_hint`.
4. **SEC-VUL-48260/61** (created from an advisory) have no due date and no decision.
5. **FINMA-DEMO-0001 doesn't appear under Submissions** after "mark submitted"; not analysed yet.

**Also found:**
- the canary's test items (team knots-canary) are readable by nobody, so **Show test items** shows nothing. Step 6 of demo B promises more than the product does;
- UEBA reports Entra ID as a degraded source after the reset (10 users scored).

**Not run:**
- the whole `make demo-showcase`, which needs about 25 minutes for the shadow run;
- the `make homelab-reset` proof on an isolated homelab project.
