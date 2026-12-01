# @vibesoar/e2e

Playwright end-to-end tests (VS-042, KN-032). They follow `docs/demo-script.md` against the
full stack: real Keycloak login with password and TOTP, the web app, the API, the worker
with the mock connectors and the audit writer. Nothing is mocked, except in one XSS test
that deliberately tampers with API responses to exercise the browser-side sanitizer.

## Running

```sh
make docker-build && make docker-up     # the whole stack in containers (web on :4173)
make demo-reset CONFIRM=yes             # the live world: history, flows, stories, operators
make e2e                                 # installs Chromium once, then runs the suite
```

Against `make dev` instead: `E2E_WEB_URL=http://127.0.0.1:5173 make e2e`.

The suite needs a **fresh demo seed**: it resolves `SEC-INC-48213`, records the FINMA
decision and a submission. To rerun locally without touching the `vibesoar` database,
point the app containers at a new database with the overlay `stack/docker-compose.e2e.yml`:

```sh
docker compose -f infra/docker-compose.yml --env-file .env exec postgres createdb -U vibesoar vibesoar_e2e_1
E2E_DB=vibesoar_e2e_1 docker compose -f infra/docker-compose.yml -f e2e/stack/docker-compose.e2e.yml \
  --env-file .env --profile full up -d --wait --force-recreate \
  migrate db-roles api worker activity-consumer identity-reconciler audit-writer web
export VIBESOAR_DATABASE_URL=postgresql://vibesoar:local-dev-only@127.0.0.1:5432/vibesoar_e2e_1
uv run vs-db migrate && uv run vs-db seed demo && uv run vs-sim dev-secrets
VIBESOAR_DEMO_CONNECTORS=mock uv run vs-inventory sync    # the CMDB into the inventory
uv run vs-signals backfill --days 30                      # the sources dashboard's history
uv run python scripts/demo_flows.py                       # var/flows-repo, flows in TEST and PROD
make e2e                                 # vs-audit in the audit test reads the same URL
```

The whole demo setup is needed, not only the seed: the inventory sync fills the affected
hosts, the backfill the sources dashboard, and `demo_flows.py` builds `var/flows-repo` in
the checkout that compose mounts at `/flows-repo` (run compose from the same checkout) and
leaves `defender-xdr` v2 in TEST for the promotion test.

**The realm must be current.** Keycloak imports the realm only when it does not exist yet.
A Keycloak container from before KN-003 lacks the KNOTS users (`jmeier`, `droth`, `admin2`,
...), and their logins fail with "Invalid username or password": recreate it once
(`... up -d --force-recreate keycloak`), which imports `infra/keycloak/import` again.

| Variable | Default | Meaning |
|---|---|---|
| `E2E_WEB_URL` | `http://127.0.0.1:4173` | Web app (container); `:5173` for `make dev` |
| `E2E_API_URL` | `http://127.0.0.1:8000` | API, also the OIDC login and callback |
| `E2E_KEYCLOAK_URL` | `http://127.0.0.1:8080` | Readiness check of the realm |
| `E2E_KEYCLOAK_CONTAINER` | unset | Isolated stack only: the Keycloak container that `11-sign-out` stops and starts for the "Keycloak down" test (skipped when unset; the developer's `knots-keycloak-<n>`, and any container of its project before the move, refused) |
| `E2E_WORKER_CONTAINER` | `${COMPOSE_PROJECT_NAME}-worker-1` (`knots-worker-1` in CI) | The worker container in which `08-layers` runs `vs-layers conformance`, the probe alerts and the lakehouse read (`docker exec`); the worker must run the `-lakehouse` image variant (`KNOTS_WORKER_VARIANT=-lakehouse`). `vibesoar-*` is refused outside CI |
| `VIBESOAR_DATABASE_URL` | from `.env` | Used by `uv run vs-audit` in `09-audit.spec.ts` |
| `VIBESOAR_FLOWS_REPOSITORY` | `var/flows-repo` | The demo content repository on the host, where the specs and operators commit as admin1 (`src/content.ts`) |
| `DEMO_CONTENT_PUSH` | the reset's compose command | After every such commit, the command that fetches its `main` into the stack's own content repository (NB-076, NB-060: the API and the worker never read the host's checkout): the one-shot service `content-repo` with `KNOTS_CONTENT_FETCH=fast-forward`, built from `COMPOSE_PROJECT_NAME`, `DEMO_COMPOSE_OVERLAY` and `DEMO_ENV_FILE` as `scripts/demo_reset.sh` builds it. Empty: no push (`make dev`, whose processes read the host's repository). Without the push a sync registers nothing and the API answers `repository_unavailable` |

**One-time codes must be on.** The suite signs in with real TOTP codes. The overlay forces
`VIBESOAR_AUTH_LOCAL_DEV_SKIP_MFA=false` for the API, but the running realm keeps what
`make dev-mfa-off` set: run `scripts/dev_mfa.sh on` before the suite and, if you had it
off, `scripts/dev_mfa.sh off` afterwards (it rewrites the git-ignored `.env.local-dev`).

**Mock tokens.** The containers read the mocks' local-only tokens from the volume the
`dev-secrets` service fills (started automatically as a dependency of `api` and
`worker`); `make dev` uses `secrets/dev-secrets.json` from `make setup`.

Reports go to `reports/e2e/` (git-ignored): `junit.xml`, `html/`, and traces and
screenshots of failed tests in `test-results/`.

## Layout

| File | What it covers |
|---|---|
| `tests/01-demo.spec.ts` | The ten-minute story in order: login with TOTP (and none without), queue, header and context tabs, network tab with rule `#88`, the summary strip above the fold, the severity control (starts on the current severity, a downgrade asks for a reason), the keyboard shortcuts (`?`, `1`-`8`, `g a`), the rule drawer with provenance and `FW-REQ-31402` in the side peek ("Open the page", "Back to Rule #88"), mail purge from the suggested action with dry run, confirmation and the four-eyes decision in the Approvals inbox (context on the card, a note for high risk, no button on the requester's own request), the block-indicator variant from "All actions…", markdown comment, JIT connect with step-up, FINMA decision and draft, mark submitted, "Move to Eradication" and "Resolve…" with automatic revocation, auditor read only (no state buttons, no severity control, no comment box) |
| `tests/02-negative.spec.ts` | Self-approval refused (UI and API), CID masked for `avogel` and `auditor1` on `SEC-INC-47702`, XSS payloads from `apps/web/src/activity/test/payloads.ts` stored as comments and injected as hostile server HTML |
| `tests/03-live.spec.ts` | The live world (LV-030): sign out and sign in as someone else (Keycloak asks for a username again), Previous / Next and `[` / `]` through the SOC L2 queue and back to the list, the reporting duty (the collapsed card opens; the header chip only when the card is urgent), a team tag added, filtered by and removed, test items (hidden by default, "Show test items", the "Test item" banner, no remove button on `testing`), and SEC-INC-48240 from Defender XDR with its network, endpoint and vulnerability sections |
| `tests/04-portal.spec.ts` | Add-on A: `jmeier` reports a phishing mail from the "Report a phishing mail" tile (preset category and date), `avogel` (SOC L1) converts it into an incident without a separate move to Triage, `jmeier` reads the outcome without internal notes (UI and API); an access request for `payments-release` with an SoD conflict (no "For whom" step: she manages nobody), step 1 by the line manager `droth` in the Approvals inbox (steps, rule and SoD conflict on the card), step 2 only for the service owner, the requester's progress by role and never by name; an access request approved by `droth` and then the service owner `rhuber` |
| `tests/05-lists.spec.ts` | SOC L2 list: sort by priority, filter by type, Open / Closed / All with seeded closed incidents, the view in the URL surviving a reload; the "SLA breached" quick view and the sort by SLA deadline |
| `tests/06-admin.spec.ts` | Add-on B: the home page naming the sources that need attention, the sources as Bronze cards of Platform › Capabilities › Detection (NB-070: a card per source with items per UTC day, counts only, no business data in the page, its requests or the API), the Silver notebook `detection/silver-defender-xdr` (the Defender XDR flow since NB-060) with TEST next to PROD, promote disabled for its author `admin1` (nothing waiting on his home), the PROD canaries card on the admin home and Platform › Capabilities, the promotion checklist of the version card (every scenario of the commit passed, at least 2; the shadow against PROD; Promote disabled while the gate refuses, then enabled once the shadow run has its batches), promoted by `admin2` from the home page's "waiting for your promotion" link. Its setup stages the candidate itself through the real gates (`src/silver.ts`: admin1's commit, the push, admin1's sync and deploy, the worker's scenarios, admin2's shadow run); it brings its own PROD traffic for the shadow run (synthetic Defender XDR alerts the flow rejects, FT-003), so it needs `VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE` and `VIBESOAR_MOCK_WORLD_URL` |
| `tests/07-menu-inventory.spec.ts` | A menu check for every login of the realm (non-empty, Portal first for employees, no queues for platform admins, one "Approvals" entry for approvers, "Audit trail" for auditors only, Signals and Suppressions in My work for the roles that read them (FT-092), ...); add-on C: the affected hosts of `SEC-INC-48213` and the vulnerability SLA by environment (PROD 7 days, DEV 90 days) |
| `tests/08-connectors.spec.ts` | Connectors as content (CN-040, demo script add-on F) on notebooks (NB-051, NB-060): the flow page links to its connector and `GET …/alerts_v2`; `detection/bronze-defender-xdr` v2 (committed, pushed, synced and deployed by admin1 in the setup, `src/changes.ts`) refused to its author (page and API), the read shadow `same` only (probe alerts through the mock world's admin route), promoted by admin2 on the notebook page, its canary round passed; the Act notebook of `endpoint.isolate` v2 approved by `sbrunner` (owner team) on the owner review page, promoted, its canary a dry run, a real isolation on SEC-INC-48213 approved in the inbox and recording v2 and `script`; a v3 that breaks the flow canary degraded and rolled back by admin1; the emergency stop of `tenable` by `pfrei` (SOC lead, no resume for her); the evidence as `auditor1`; every `connector.*` and `notebook.*` step in the audit trail. Needs `VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE` (the mock world's admin token) and `VIBESOAR_MOCK_WORLD_URL` |
| `tests/08-layers.spec.ts` | Bronze, Silver and Gold (LY-040, demo script add-on G): Platform › Capabilities › Detection in three columns and `defender-xdr`'s counts per layer; the lineage of SEC-INC-48213 down to its Bronze items and the raw Defender alert for `rkeller` (audited `bronze.raw_viewed`), none for `avogel` or `admin1`; the mock world's lakehouse activated (the conformance report from the worker uploaded by admin1, the owner approval by `sbrunner`, the activation by admin2), the incident's alert on the lakehouse with the same SHA-256 and no CID source shipped; a candidate of the Silver notebook `silver-defender-xdr` shadow-tested on recorded batches and promoted by admin2 on the notebook page, its promotion canary with `bronze_shipped`; a reprocess requested by admin1 and approved by `pfrei` (SOC lead); the deactivation by admin2; `vs-layers verify` and every `bronze.*` and `layers.*` step in the audit trail. Needs the `-lakehouse` worker and `E2E_WORKER_CONTAINER` |
| `tests/09-audit.spec.ts` | `uv run vs-audit verify` after the run, the run's events in the chain, the auditor's audit trail on `SEC-INC-48213` and on `/audit` with the chain "Intact", none for an analyst. In any order (FT-003): when no earlier file made them, its setup makes the two events only `01-demo` makes (a request of R. Keller's, rejected by M. Steiner, and a JIT session ended at once) |
| `tests/10-roles.spec.ts` | Role activation in the top bar (LV-041): each role sees exactly its sidebar groups and queues without a reload, and every switch is one audit record; AN-045: M. Steiner signs in with no role ("Activate a role to work") and activates approver with the step-up |
| `tests/11-sign-out.spec.ts` | Sign out from the user menu (GP-003, RD-003): straight to the signed-out page, no token in a URL, the password asked again; after both sessions end, two tabs start their logins and one sign-in in the first works (FT-094, the user's re-login report); a refused callback lands on "Sign-in not completed" with one "Sign in again", no raw JSON, no loop; with Keycloak stopped (`E2E_KEYCLOAK_CONTAINER`) the KNOTS session still ends (the container stopped for Docker, the realm not answering a probe bounded to 3 s, FT-094) |
| `tests/12-soc-firewall-read.spec.ts` | GP-009: R. Keller finds an unrelated firewall request through the command palette and reads it, read only in the UI and the API |
| `tests/13-config.spec.ts` | Access rules as content (CF-040, demo script add-on E): GP-009 as one line in `roles.yaml`; the demo change C14 in TEST (deployed by admin1 in the reset), its impact report naming `pfrei`, refused to its author (UI and API); its shadow evaluation completed against PROD; `sbrunner` approves as the owner team, `admin2` promotes, every process loads it, `pfrei` reads `uebaHr` unmasked (one sensitive-read record; auditor and SOC L1 still masked); a version without GP-009 committed, synced and deployed by admin1, its changed cases approved by `sbrunner`, promoted by admin2 as an emergency narrowing, A. Vogel losing `FW-REQ-47950` and `FW-REQ-31402`, marked degraded by `pfrei` (SOC lead), rolled back by admin1, read again; the evidence bundles as `auditor1`; `policyVersion` on every config record; `vs-audit verify`. Needs `VIBESOAR_CONFIG_SHADOW_MIN_HOURS=1` and `..._DECISIONS=1` on the stack (`stack/isolated.env.example`, the CI job) and waits up to 75 minutes for the shadow evaluation the reset started |
| `tests/14-sidebar.spec.ts` | The topic sidebar per demo user (RD-030, docs/history/redesign/REDESIGN_BACKLOG.md section 2): groups in order, entries and sub-headings, folded by default, "read only", the entry counts; P. Frei as SOC lead; a folded group's total, the group of the current page opens, folding remembered (group ids only) |
| `tests/15-palette.spec.ts` | The command palette (RD-010): its pages are exactly the sidebar plus New ▾ (rkeller, auditor1, admin1), a page by name, work items with Enter and Shift+Enter (side peek), `#` rules and `@` people from `GET /search`, recently opened; nothing in it approves, runs or changes anything (one button, only GET requests while open) |
| `tests/16-windows.spec.ts` | The window controls (ADR 0020 U2): collapse and expand (remembered by window id), open over the page and Escape (never remembered), no hide control on a work item, a queue, Approvals or compliance, and only Home's side windows hide, with "Show hidden windows" |
| `tests/17-attachments.spec.ts` | Screenshots and files in comments (ADR 0023, AT-006): R. Keller pastes a generated console screenshot carrying EXIF (camera, GPS) and a text chunk into a comment on `SEC-INC-48213` and attaches a PDF and the EICAR file (built from pieces at run time, `src/files.ts`); the chips, the reference at the cursor, "Comment added with 3 files."; the screenshot inline; the PDF downloadable after the worker's mock scan (exact bytes, sandbox CSP, nosniff, `attachment`); EICAR blocked with its signature and the system note, 409 on download; the stored image without `eXIf`/`tEXt` and with the shown SHA-256; `auditor1` sees the files without a composer (403 on a comment); on Jana Meier's report `SEC-RPT-48248` an internal comment's file stays invisible to her (UI, API, 404) while the requester replies' files (hers and A. Vogel's) show. Needs `VIBESOAR_ATTACHMENT_SCANNER=mock` on the API and the worker (the compose default). Screenshots of the composer and the comment are attached to the report |
| `tests/18-capabilities.spec.ts` | Capabilities as data products (NB-071, ADR 0021): Platform › Capabilities › Detection with its data contract, the pipeline headed Bronze, Silver and Gold, Defender XDR's Bronze card and `bronze-defender-xdr.ipynb` with its declared `alerts_v2` request; NB-051's two versions 2 (admin1's deploy with a justification, the read shadow only `same`, admin2's promotion, the canary round; `sbrunner`'s owner approval of the Act v2, admin2's promotion; read from what `08-connectors` left when it ran first); admin1 refused his own promotion (page and API, also on sandbox's Gold v1, which stays in TEST); `pfrei` (SOC lead) stops `defender-endpoint` on its notebook page and cannot resume it, admin1 does; the evidence of both versions as `auditor1`, no control to change anything; admin1 opens a draft on the edit page and discards it; every old Sources, Flows and Connectors URL redirects; every `notebook.*`, `source.*` and `capability.*` step of the live reset and this spec in the audit trail and `vs-audit verify` (`notebook.degraded` and `notebook.rolled_back` are checked by `08-connectors`, which makes them), so it passes alone on a fresh reset. Needs what `08-connectors` needs |
| `tests/19-firewall-propose.spec.ts` | Propose a firewall change from the UI (FT-010): `rkeller` narrows rule #88 to Finance clients from SEC-INC-48213 (the preview of what it would do, #88's provenance), `bfrei` submits it, `rkeller` may not approve it, `rhuber` and `msteiner` approve, `bfrei` previews the push, confirms it with MFA and verifies it. Declares `changesWorld("rule #88 narrowed")`; `01-demo`'s #88 steps run the same checks on the seeded and the narrowed rule (FT-094) |
| `tests/20-ueba-risk.spec.ts` | The UEBA risk page (FT-020) of the demo user with the highest score, `u10227` (SEC-INC-48198): `avogel` (SOC L1) follows "Open the risk page" from the entity page and reads the score of KNOTS Simple UEBA, the factors with their evidence against the peer group, the score over time and the links, the HR factor masked on the page and in the API; `pfrei` sees the HR factor exactly when the API unmasks it for him (after C14 of `13-config`); `pfrei` reports a possible account compromise, an incident for SOC L2 with the public factors only, never an insider case (ADR 0029 Q6, AN-023). Needs the live reset; puts C14 in PROD first when no earlier file did (`ensureC14InProd` in a `beforeAll`, up to 80 minutes on a fresh reset, FT-094), and SEC-INC-48198, whose creation note now names `user:u10227` (FT-094), stays masked for `pfrei` (clearance `confidential`): no entity reference in its activity, not on the risk page (FT-020: work items up to the reader's clearance) |
| `tests/21-suppressions.spec.ts` | SOC suppressions inside the guardrails (FT-030, ADR 0025 S9): `avogel` opens an hourly `tcp_port_scan` of the print server PRT-ZH-01 (198.51.100.110) on the signal page, "Suppress similar" prefills the scope, the 30-day preview shows the sweeps and the peer step, she requests it with a new problem ticket as its home and may not approve it herself (403 `approver_is_creator`); `rkeller` approves it in the Approvals inbox; an injected sweep is stored `suppressed` with "Suppressed by SUP-n until …"; `SEC-INC-48050` (Sentinel on DC-ZH-01) is refused with `tier0_scope` in words; the credential stealer alert of `SEC-INC-48213` cannot be suppressed (`severity_not_suppressible`); an injected high alert on the printer opens an incident, suspends the suppression at once and shows "N signals on ip:198.51.100.110 were suppressed by SUP-n" on it; `kzimmermann` (SOC lead) ends it after the review. FT-092, each with suppressions of its own: S9 step 4 (`rkeller`'s 30-day request, peer `pfrei`, `kzimmermann` of the detection owner team `soc-leads` decides the SOC lead step in the inbox); `avogel` renews hers and `rkeller` approves the renewal (revision 2); `avogel` withdraws a request; `rkeller`'s "Lower the priority" suppression records the next detection as "Priority lowered" and keeps it visible, and her flag suspends it; `kzimmermann`'s "Suspend all…" names the active suppressions in its dry run, changes nothing, then suspends them. A suppression of an earlier run (`avogel`'s or `rkeller`'s) is ended or withdrawn first; every one of this run is ended. Needs `VIBESOAR_MOCK_WORLD_URL` and `VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE` |
| `tests/22-breach.spec.ts` | Personal-data breaches (AN-014, AN-015, ADR 0028): `rkeller` opens a possible breach of SEC-INC-48213 for Example Privatbank AG; `nmarti` (dpo-ch) assesses it and asks for the sign-off (no "Sign off" for herself); `abrunold` signs it off; the FADP report is a bank target, its draft four-eyes and the submission recorded; the letter four-eyes and recorded as sent (350); closed; `auditor1` reads the register and exports it with its SHA-256; `admin1` gets the explanation only. Against the stories: the six history breaches in every state, the closed SEC-INC-48213 story, the closed SEC-INC-48226 story (AN-046: `lschmit` and `pwagner` of dpo-eu hold `cid` and their team `cid.reveal` on its breaches; `lschmit` reads it unmasked with `pwagner`'s sign-off, `auditor1` masked, `nmarti` not at all), and `nmarti` offered no action run or access session. Puts the breach rules (rbac demo version 3) in PROD first (`ensureBreachRulesInProd` in a `beforeAll`, after C14): up to 160 minutes on a fresh reset, two shadow windows; then `scripts/demo_config.py --breach-stories`. Needs `VIBESOAR_DATABASE_URL` of the stack |
| `tests/23-insider.spec.ts` | Insider risk cases (AN-025, AN-026, AN-044, AN-047, ADR 0029): `esutter` (Insider Risk, clearance `cid`, her `cid` counting on the cases only) opens the case of the `cid` DLP incident SEC-INC-48198 as `cid` (the form offers `cid` only; a `confidential` case is refused with `classification_below_trigger`, `pfrei` at `confidential` opens none), starts it and asks for a reveal; `pfrei` reads it masked; `rkeller` sees the stub only; `hbaer` and `ylang` decide the reveal without the identity; `esutter` reads the reveal banner; `ylang` orders a legal hold, `mkessler` keeps it; a UEBA-only incident is never a trigger (IRG1); the whistleblowing start of SEC-ITP-48201 (`pfrei` asks Legal, `ylang` approves with a note, `pfrei` starts it; a rerun opens a new whistleblowing case); `esutter` refers the case to HR. Puts the analyst rules (rbac demo version 3) in PROD first (`ensureBreachRulesInProd` in a `beforeAll`) |
| `src/` | TOTP (RFC 6238), the realm's demo users, Keycloak login, one browser context per person (`cast()` per file), the work item table and the Approvals inbox, Zurich calendar days, CLI runner, readiness check, generated attachment files (`files.ts`); FT-003: the sign-in role state of cached sessions (`people.ts`, `roles.ts`; AN-045: the work role of a person who signs in with none, `WORK_ROLES`, switched on with the step-up right after the sign-in), what a file changes for good (`world.ts`), the access configuration and the C14 fixture `ensureC14InProd` (`config.ts`: C14 by content, `holdsC14` over PROD's compiled value, AN-042; its Vitest `config.test.ts` runs in `make ts-test`), the suite in reverse order (`order.config.ts`) |

## Conventions

- **One world, one worker.** The files run in name order in one worker; inside a file the
  steps are separate tests, so a failing step is reported and the next one still runs.
  A step that needs an earlier one (resolve needs the JIT session, triage needs the new
  security report) says so in its message.
- **Any order (FT-003).** A file never needs another file: it sets up what it needs itself
  (its own steps or a `src/` fixture), and leaves the shared state as it found it or
  declares with `changesWorld(...)` (`src/world.ts`) what it changes for good; the
  declarations show on its tests in the HTML report. Every cached session is handed out,
  and put back at the end of the file, with the roles it signed in with (no SOC lead left
  on for P. Frei). Two files that make the same change take turns: the first one makes
  it, the other checks what it left (`08-connectors` and `18-capabilities` with the
  versions 2; `13-config` and any spec that calls `ensureC14InProd`). Prove it after a
  fresh reset each: `make e2e`, the reverse order
  `pnpm --filter @vibesoar/e2e exec playwright test -c src/order.config.ts`
  (`E2E_ORDER=reverse`, the default, or `normal`), and a file alone
  (`... playwright test tests/09-audit.spec.ts`).
- **Fresh seed only.** The run changes the world for good: the incident is resolved, a report
  converted, requests decided (a second request for the same entitlement is refused as
  `already_requested`) and `defender-xdr` v2 promoted. Rerun on a new database.
- **TOTP codes** are computed from the realm's local-dev seeds. Keycloak refuses a code
  twice, so a second sign-in of the same user waits for the next 30 s window; the last
  used window is kept in `reports/e2e/totp-steps.json` across worker restarts.
- **Sessions** are cached per user in `reports/e2e/state/` during a run (cleared at the
  start), so a worker restart after a failure does not sign everybody in again.
- **No skips.** A product gap fails its test. Soft assertions list every gap of a step.
- The demo users, passwords and seeds are fictional and published in
  `infra/keycloak/README.md`; they protect nothing.

## CI

`e2e:demo` in `.gitlab-ci.yml` builds the images, starts the stack, runs the live reset
with the operators (`make demo-reset CONFIRM=yes`), `make e2e`, then `make demo-play` once
more (0 failed steps). The compose file binds every port to `127.0.0.1` and the realm's redirect URI
is `http://127.0.0.1:8000`, so the job needs a shell runner on a Docker host (tag
`docker-host`) with uv, pnpm and Chromium's system libraries
(`pnpm --filter @vibesoar/e2e exec playwright install-deps chromium` once, as root). Runs
are serialized per host (`resource_group`). The JUnit report is attached to the pipeline.
