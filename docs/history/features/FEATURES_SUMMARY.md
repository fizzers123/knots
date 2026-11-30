# KNOTS features: summary of the run (2026-11-16)

This was the tenth run, after the VibeSOAR, KNOTS, LIVE, GAPS, CONFIG, CONNECTORS, LAYERS, REDESIGN and NOTEBOOKS runs. Its goal: the SOC's daily work, owner teams, configuration and secrets, as the user chose on 2026-11-12 (items 1, 4, 6, 7, 8, 9, 10 and 12).

- **Plan:** [FEATURES_BACKLOG.md](FEATURES_BACKLOG.md).
- **Run state:** [FEATURES_PROGRESS.md](FEATURES_PROGRESS.md).
- **Design:** [ADR 0024](../../adr/0024-capability-owner-teams.md) (owner teams, `CODEOWNERS` semantics), [ADR 0025](../../adr/0025-soc-suppressions-and-guardrails.md) (suppressions and guardrails, Q1 to Q4 decided by the user), [ADR 0026](../../adr/0026-licences-of-third-party-container-images.md) (third-party image licences, option 1), and the ADR 0017 amendment of FT-093 (a broken domain fails closed for its own routes).
- **Security review and threat model:** [threat model section 19](../../threat-model.md) (FT-T1 to FT-T23, FT-R1 to FT-R39), checked by `apps/api/tests/security/test_features_threat_model.py` (contract change 8).

In short: an analyst proposes a firewall change from the case and sees what it would do before anyone approves; the SOC suppresses noise inside guardrails the SOC leads own as versioned content, always with a second person and an expiry; UEBA explains its score and can take Exabeam's as a second source; SLA policies, reporting regimes, playbook settings and connector instances are versioned configuration with ADR 0017's life cycle; connector secrets come from Vault, Azure Key Vault or OpenBao; the outbox refuses forged events and the worker has its own database login. The security review found one High and six Mediums; all seven are fixed by FT-090 contract changes, each with a test that fails without it.

## What you get

| Issues | What you get |
|---|---|
| FT-001, FT-002 | The editor page says when the editor is off. Every life-cycle route commits before it answers; draft submit and discard keep git and the database in step |
| FT-003 | The e2e specs run in any order (normal and reverse order on a slot) |
| FT-010 | **Propose a firewall change from the case**: narrow, modify or disable a rule, a preview of the paths it would cut or keep and of the provenance of the rules it touches, then the FW-CHG through four-eyes (the rule owner first), the push with MFA and the verification on the firewall. e2e spec 19 |
| FT-011 | **The owner team** of each capability on Platform › Capabilities: the owner in force, how it came into force, a pending owner change, the history (ADR 0024 O8) |
| FT-020, FT-022, FT-091 | **The UEBA risk explained**: the score, its factors with evidence, the history, the linked work items, the HR factor only for need-to-know (one audit record per unmasked read), a case opened from the page; the score source switch (`builtin`, `builtin+exabeam`, `exabeam`); the users the enrichment finds become graph nodes. e2e spec 20 |
| FT-021 | **A feed from Exabeam** (public OpenAPI; Gurucul's API is not public): mock, Bronze and Silver notebooks, migration 0037 |
| FT-030, FT-092 | **Suppressions inside guardrails** (ADR 0025): the `detection` domain (guardrails and the former standing rules as content), Suppress similar with the 30-day preview, a second person always (an L2 analyst or a SOC lead; a SOC lead of the owner team for wide or long ones), expiry and renewal, the daily match digest in the audit chain, the review trigger that suspends at once, the kill switch with its dry run, the incident's "suppressed on these entities" section, Signals and Suppressions in My work, the stalled-job recovery that keeps intake running after a worker restart. e2e spec 21 |
| FT-031 | **Playbooks with a required configuration** (the `response` domain, ADR 0025 S6): bounds never above the action catalog, a run refused before any step when its configuration is missing or out of bounds |
| FT-040, FT-050, FT-093 | **SLA policies and reporting regimes as configuration**: version 1 equal to today's values, in-flight deadlines (the earlier of the starting and the current version), the SLA never slower than a reporting clock, a broken domain answers 503 on its own routes only, `vs-config adopt` for an installation's own values, migration 0045 |
| FT-060, FT-061, FT-062 | **Secrets from an external provider**: Vault KV v2, Azure Key Vault, OpenBao 2.7.2 opt-in in the demo stack (`KNOTS_OPENBAO=full`); connector instances as configuration with secret references only; the API's connector runtime on the `connectors` domain. All third-party images pinned by digest and listed (ADR 0026) |
| FT-080, FT-081 | **The outbox refuses forged events** (migration 0040) and **the worker's own database login** (`vibesoar_worker`), the only one registered for the system event kinds |
| FT-094 | One sign-in after a session timeout (a login binding per open flow, at most 5); Recent runs refreshes; e2e order fixes |
| FT-090 | The security review, threat model section 19, KT-N7's production answer, the ADR 0026 I5 entry, demo add-ons H (narrow #88), I (suppressions) and J (owner team) in `docs/demo-script.md` and steps in `docs/customer-demos.md`, eight contract changes, this summary |

## Proof

| Where | Result |
|---|---|
| Wave proofs | Slot 2 for FT-060 (the worker read its 19 connector secrets through OpenBao, rotation, outage), FT-081 (the refusal on a live stack), FT-091, FT-092, FT-093 and FT-094 (full suite 161/161 on main e34b5f96, demo-play 0 failed twice, `vs-audit verify` OK); slot 1 for FT-003. See FEATURES_PROGRESS.md |
| `make check` (FT-090 step A, the eight contract changes applied) | Typecheck and lint of both stacks passed; pytest 16,593 passed with 6 failures that fail the same on main without the changes (they need a database password the worktree has no access to); the serial tests 102 passed; Vitest 437 and 2,971 passed |
| Slot 3, the images | `knots-ft-3`, `E2E_IMAGE_TAG=ft-3`, the GAPS ports + 6300, the backend, web and lakehouse-worker images built from `main` 4fd0587f with the eight FT-090 contract changes applied |
| Slot 3, the contract changes' database tests (on the slot's own PostgreSQL) | The changed test files: 118 passed, 1 skipped (the live-stack login test, which needs `KNOTS_LOGIN_STACK_ENV`). The new tests of diffs 1, 2, 4, 5 and 6: 18 passed. **Without the fixes** (the code taken out, the tests kept): every fix's test fails (10), the five controls pass, so each test fails without its fix; this also proves FT-R6 for real: a temporary `outbox_system_logins` did let the API's login append a system kind |
| Slot 3, live reset 1 | `make demo-reset` in 24.5 min: every capability on Gold (each Gold equivalence that differed on its first run, while the data was still filling, passed on its retry, as on main), demo-play inside it 0 failed and 2 blocked (product rules: A. Vogel may not request the high-risk purge; FW-CHG-48245's approval needs a data owner with a login), audit chain OK (3,208 records before the operators, 3,359 after) |
| Slot 3, the full suite in name order (after reset 1) | **161 of 161 passed** (41.5 min), the same as FT-094's last run on main |
| Slot 3, live reset 2 | 24 min, demo-play 0 failed and the same 2 blocked, audit chain OK (3,129, then 3,280) |
| Slot 3, the full suite in reverse order (after reset 2) | **159 of 161 passed** (1.1 h). Two failures, neither from FT-090: `07-menu-inventory` "the vulnerability SLA follows the environment" expects the due date 7 days from the moment the test runs, but the reset raised SEC-VUL-48260 at 23:31 Zurich time and the test ran after midnight: the product shows the right date (raised + 7 days), the spec is a day off whenever it runs on a later Zurich day than the reset (it fails the same alone; it passed in the name-order run, before midnight). `01-demo` "keyboard: … g a goes to my queue" did not navigate within 10 s under the suite's load; alone it passes in 0.7 s |
| Slot 3, `make demo-play` on top of the suite | First run: 1 failed, SEC-INC-48262 step 1 (A. Vogel's sign-in waited past 30 s at Keycloak; the update itself had gone through); second run **0 failed**, 2 blocked (the same product rules), the step "skipped, already done" |
| Slot 3, `make demo-showcase` | First run: every step up to the shadow run (35 min of waiting for PROD batches; "changed: title; same 0, changed 1"), then admin1's next call answered 401: his session had idled past 15 minutes during the wait (on main the wait took 14 min). Second run: **passed**, all nine steps: the broken version refused at the gate, the fix, the shadow run, admin2's promotion (v5 in PROD), the promotion canary green |
| Slot 3, `vs-audit verify` at the end | **OK, 4,629 records** |
| Slot 3, demo add-ons H, I and J live | Read only (previews and dry runs) after reset 1, before the suite: every step of the three add-ons in the UI, the texts the docs quote corrected to what the pages show. H: the card, the prefilled `Office-Clients-Net 192.0.2.0/24`, the FT-R5 refusal in words, the preview (risk Medium, an office client denied, a Finance client kept, #88's provenance). I: Signals and Suppressions in the sidebar, the prefilled dialog, "720 signals in the last 30 days · At most 24 a day", "An L2 analyst or a SOC lead", "Within the limits.", the tier-0 refusal on SEC-INC-48050, the high alert of SEC-INC-48213 (R. Keller's window: A. Vogel does not work that case), the kill switch's dry run. J: "In force: ciso-office (the configured owner group)", since the release baseline v1. The submitting, approving and pushing steps of H and I are proven by specs 19 and 21 in both suite runs |
| Slot 3, FT-R15 live | With OpenBao on, the worker starts 0.3 s after the bootstrap completes; with a forced bootstrap failure Compose 5.7.0 warns about the optional dependency and starts the worker anyway (`/healthz` 200): disproved, now Info |
| Slot 3, teardown | `down -v` (containers, volumes, networks), the ft-3 images removed, the env file and the mock world token shredded. Reports in `.worktrees/vs-ft090-proof-docs/var/` (`ft3-report-normal.tgz`, `ft3-report-reverse.tgz`, `ft3-junit-*.xml`, the logs) |
| knots-test, knots-prod | Not touched (the orchestrator's step after the merge) |

## Security review (FT-090)

One High and six Mediums, each fixed by a contract change of FT-090 with a test that fails without it ([threat model section 19](../../threat-model.md)):

- **FT-R1 (High):** a renewal requested while a suppression was active, and approved after the kill switch or a review trigger suspended it, made it active again with the peer's approval alone. The steps are now computed on the state at the decision.
- **FT-R2:** SG7 (never a tier-0 host) checked `device:` entities only; the domain controller named by its address passed. An address of a tier-0 host now counts as the host, at the request and per signal.
- **FT-R3:** resuming after a review needed the SOC lead role only. It now needs a SOC lead of the `detection` owner team who is not named in the scope.
- **FT-R4:** a connector instance could map its secret slot to another connector's reference (the PAM token) or one of KNOTS' own. CON1 now refuses any reference that does not name its own connector.
- **FT-R5:** a narrowing could keep an address object's name with another network; the push sent the name only and the firewall kept the old network. Refused in the proposal, the preview and the push.
- **FT-R6:** the outbox's system-login check could be shadowed by a temporary table of the API's login. Migration 0046 fixes its `search_path`.
- **FT-R7:** a compliance version that dropped a regime removed its running obligations. They keep their clock now.

FT-R8 (Low, the title prefix measured before whitespace was collapsed) is fixed as well. The other thirty-one Lows and Infos are accepted with their reasons (FT-R9 to FT-R39); FT-R15, the worker waiting on the OpenBao bootstrap, was disproved on slot 3 and is Info. Among them:

- **The step-up gap (FT-R9, `ft090-notes.md`):** rated Low against NFR-03. The step-up is at the activation of `platform_admin` (5 minutes, at most 4 hours, 15 minutes idle), a promotion is never one person's, and break-glass is a host CLI with the owner login and the signed checkpoint key. The per-action step-up comes with ADR 0027 D5 (draft), which redesigns promotion.
- **UEBA scores for every business role (FT-R10):** not widened by the run; who may see insider-risk scores is a decision for the user.

## Threat model

- Section 19, new: 23 threats with the tests of their mitigations, the 39 findings of the review.
- **KT-N7, the production answer:** the bank's GitLab with a protected `main` (merge requests only, no force push), and KNOTS takes the author of a change from the authenticated merge request, never from the commit. The demo's local repository stays as it is. ADR 0027 (promotion by a protected Git tag, with step-up at the promotion intent) is drafted as the next run, not accepted.
- **ADR 0026 I5 (distribution):** the demo and a bank's own deployment pull the images from the vendor or the bank's mirror, so KNOTS distributes nothing; an offline bundle that carries the images is distribution and must carry or offer the source of the copyleft packages and of each main program (runbook section 3, FT-T11).
- KT-G6 and CF-T9, CN-T18 point to section 19 and to KT-N7's answer.

## Open items

- **Never ran:** `make images-sbom` and the CI job `sbom:images` (no syft on this PC, no CI run; pipelines run only when started by hand, KT-N6).
- **Secrets:** the API's connector secrets through OpenBao (only the worker reads them there today; the API reads the dev secrets file, FT-R19); OpenBao in the homelab kit (needs TLS; until then FT-R12); the worker's secret-id rotation is proven by unit tests only, not on a slot.
- **The user's decisions:** the owner group per configuration domain (the `compliance-office` proposal, FT-050; FT-R36); who may read insider-risk scores (FT-R10).
- **Unproven:** the cause of FT-003's Keycloak probe hang (spec 11 passed in both orders on slot 3; the cause is not known); `make images-sbom` and the secret-id rotation on a slot (above).
- **Found on slot 3 (FT-090), test and operator follow-ups, none a product failure:**
  - `07-menu-inventory` "the vulnerability SLA follows the environment" computes the expected due date from the moment it runs, not from the work item's creation: it fails when it runs on a later Zurich day than the reset;
  - `01-demo` "keyboard … g a" missed its chord once under load (passes alone);
  - the showcase operator lets admin1's session idle through the shadow wait; when the wait passes 15 minutes his next call answers 401 (a rerun completes);
  - demo-play's sign-in of A. Vogel once waited past 30 s at Keycloak after the suite (a rerun completes).
- **Still open from the progress notes:**
  - the response impact report shows a 30-day replay of stored runs (FT-093), not the per-case comparison of the suite previews ADR 0025 S6 describes (its docstring says more than it does);
  - no e2e step for S9's daily "SUP-n suppressed N signals" note (worker test only);
  - the promotion gate page does not show the SLA-against-reporting check yet (runbook);
  - the worker still refuses every job while any configuration domain is unavailable (FT-R37);
  - FT-010: a new-rule FW-REQ has no parent link and no `firewall.create_policy` action, so no push or verification; a closed FW-CHG no longer shows on the rule's open changes;
  - FT-020: a case opened from the risk page has no `entityRef`, so it is not under the user's linked work items;
  - FT-022 is not proven live (Exabeam's alert risk needs the Gold runtime);
  - FT-062: under the break-glass baseline a new connector instance needs an API restart (documented).
- **Follow-ups of the review (Lows):** FT-R11 (`adopt` with the owner login and a checkpoint), FT-R13 to FT-R17, FT-R21 to FT-R23, FT-R25 to FT-R28, FT-R30 to FT-R32, FT-R34, FT-R35, FT-R39; ADR 0027 D5 for FT-R9.
- **Merge the eight FT-090 contract changes** (`var/orchestration/handoffs/ft090-contract-1.diff` to `-8.diff`, approved by the orchestrator; migration 0046 after 0045). Their database tests passed on slot 3; the merge queue runs them again.
