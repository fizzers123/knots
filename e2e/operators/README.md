# Playwright operators (LV-022)

The demo people, played by Playwright: they sign in as `rkeller`, `avogel`, `pfrei`, `bfrei`, ... and work the live demo (LV-020) through the real web app, so the activity feeds and the audit trail hold their actions with their real times. They are not tests of the product (those are `e2e/tests/`); they use the same helpers and the same rules: roles and accessible names, one window per person, wait for the UI's own confirmation, never retry a mutating step blindly, never the database.

| Command                       | What runs                                                                                                                                                   |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `make demo-reset CONFIRM=yes` | The reset calls `turn.op.ts` once per operator item of `var/live-plan.json` (`OPERATOR_COMMAND`), then `play.op.ts` (step `play`). `PLAY=no` turns both off |
| `make demo-play`              | `play.op.ts`: every remaining step of every story and extra, then the shift handovers; `var/demo-play-report.json`                                          |
| `make demo-showcase`          | `showcase.op.ts`: "Change a flow in PROD, tested end to end" (docs/demo-script.md, chapter D)                                                               |
| `make demo-showcase STEP=broken\|fix` | `stage.op.ts`: only the prepared commit by admin1 in the flow repository, and the next steps printed; no sync, deploy or promotion (playing chapter D by hand) |
| `pnpm --filter @vibesoar/e2e exec playwright test -c operators/playwright.config.ts connectors.op.ts` | `connectors.op.ts` (CN-031, NB-051): the first real connector changes (ADR 0018 K16) as the notebook versions `detection/bronze-defender-xdr` v2 and `detection/act-defender-endpoint-endpoint-isolate` v2, staged first when `scripts/demo_capabilities.py --changes` (or the e2e setup) did not; below |
| `pnpm --filter @vibesoar/e2e exec playwright test -c operators/playwright.config.ts config.op.ts` | `config.op.ts` (CF-040): the demo change C14 of the access rules, owner approval and promotion, below |
| `make demo-breaches` | `breaches.op.ts` (AN-015): the breach rules, rbac demo version 3, after C14 and their own shadow window (sbrunner approves, admin2 promotes), then the live breach stories (`scripts/demo_config.py --breach-stories`); not part of `demo-play`, which would wait 48 h on a host with 24-hour windows |
| `make homelab-traffic ROUNDS=<n>` (or `TRAFFIC_ROUNDS=<n> … traffic.op.ts`) | `traffic.op.ts` (AN-053): read traffic for the shadow windows; every demo person reads their pages, nothing is changed; below |

## Roles (LV-040, LV-041)

A KNOTS session starts with the person's default role only. Where a story needs a role the person does not start with, the operator switches it on in the web app before the person's first step, as the person would: the top bar's **Working as**, **Activate <role>**, a justification naming the story ("Demo story sec-inc-48252: works it as SOC lead (operator rehearsal)"), **Activate**; for a privileged role the dialog asks for the step-up (**Confirm sign-in**, the identity provider's sign-in again with the one-time code) and retries by itself. The session is saved again afterwards, because the step-up rotates the cookie. `world.ts` `STORY_ROLES`:

| Person    | Starts as           | Switches on                  | Why                                                                                               |
| --------- | ------------------- | ---------------------------- | ------------------------------------------------------------------------------------------------- |
| `pfrei`   | SOC L2              | Incident responder, SOC lead | She leads the SOC (automations, handovers, tags) and is in the approver list of high-risk actions |
| `rkeller` | SOC L2 (+ Employee) | Incident responder           | Approves high-risk actions of his colleagues                                                      |

AN-045: a role that needs step-up never opens by default, so the people whose roles all need it sign in with none. `session.ts` `signIn` (and so the `Cast`) switches their work role on right after the sign-in, the same way, with the step-up, and saves the session: `e2e/src/roles.ts` `WORK_ROLES` (approver for `msteiner`, `rhuber`, `sbrunner` and the four DPOs; auditor for `auditor1`; platform admin for `admin1` and `admin2`; SOC lead for `kzimmermann`; the case role for `hbaer`, `ylang`, `mkessler` once the analyst version configures it). The e2e suite's `people.ts` does the same.

`msteiner` stays approver for the operators: the auditor works alone (R3), and the operators read with `auditor1`. The activation is in the audit trail (`role.activated`, with the justification in `role_activations`) and the step-up too (`auth.step_up_succeeded`). `e2e/src/roles.ts` does the clicks; the e2e suite uses the same helper.

## Passwords

`session.ts` signs in with `local-dev-only-<login>`, or with the stack's own password from `KNOTS_DEMO_PASSWORDS_FILE` when that is set (lines `<login> <password>`, `#` comments; a missing login fails the sign-in and names only the login). `make homelab-reset` sets it to `infra/homelab/secrets/demo-users.txt`, so the homelab's Keycloak keeps its generated passwords. Likewise `KNOTS_DEMO_TOTP_FILE` (lines `<login> <base32 seed>`): the one-time code seeds instead of `local-dev-only-totp-<login>`; `make homelab-reset` sets it to `infra/homelab/secrets/demo-totp.txt` (GP-008).

The stack comes from `E2E_WEB_URL` and `E2E_API_URL` (defaults: the compose stack on `:4173` and `:8000`; the reset sets `E2E_API_URL` from `DEMO_API_URL`). For the isolated stack (`e2e/stack/README.md`): `E2E_WEB_URL=http://127.0.0.1:14173 E2E_API_URL=http://127.0.0.1:18000`.

## Files

| File                            | Contents                                                                                                                                                                                                                                                                                          |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `playwright.config.ts`          | One worker, no retries, long timeouts; `*.op.ts` only                                                                                                                                                                                                                                             |
| `session.ts`                    | Every realm login; Keycloak sign-in with the one-time code **only when the realm asks** (codes on or off); sessions cached per stack and person in `var/operators/state/`, used TOTP windows in `var/operators/totp-steps.json` (Keycloak refuses a code twice, and each turn is its own process) |
| `plan.ts`                       | `var/live-plan.json` read and checked field by field; an extra's `definition.history` becomes steps                                                                                                                                                                                               |
| `world.ts`                      | `Cast`: one signed-in window per person; reads with the person's own session (the calls the web app makes); `apiWrite` for the few controls the web app lacks                                                                                                                                     |
| `ui.ts`                         | The controls: create form, "Move to …", "Assign to me", severity (with the downgrade reason), comment, reporting decision and submission, the Approvals inbox                                                                                                                                     |
| `steps.ts`                      | The engine: per step "is it done?" from what the UI shows, then the person does it; portal forms, conversion, advisory children, actions with dry run and four-eyes                                                                                                                               |
| `handovers.ts`                  | The shift handovers of the plan, written and acknowledged on `/shift-handovers`                                                                                                                                                                                                                   |
| `turn.op.ts`                    | One operator turn inside the reset                                                                                                                                                                                                                                                                |
| `play.op.ts`                    | demo-play                                                                                                                                                                                                                                                                                         |
| `showcase.op.ts`, `showcase.ts` | The showcase on the Silver notebook `detection/silver-defender-xdr` (the Defender XDR flow since NB-060) and its content repository helper, each commit pushed into the stack (`../src/content.ts`) |
| `stage.op.ts`                   | `make demo-showcase STEP=broken\|fix`: one prepared commit, nothing else |
| `connectors.op.ts`              | The connector changes of K16 (CN-031) as NB-051's notebook versions: `var/demo-connectors-report.json` |
| `config.op.ts`                  | The demo change C14 of the access rules (CF-040): `var/demo-config-report.json` |
| `breaches.op.ts`                | The breach rules and the live breach stories (AN-015, `e2e/src/breachRules.ts`) |
| `insiderReviews.ts`, `insiderUi.ts` | AN-103: the review dates of the seeded insider cases a story works, extended as far as needed (below); the unit test `insiderReviews.test.ts` |
| `traffic.op.ts`, `../src/readGuard.ts` | Read traffic for the shadow windows (AN-053): `var/demo-traffic-report.json`; the read-only guard |
| `../src/sod.ts`                 | The SoD assessment wait (SM-012): an approval of an access request answered 409 `sod_assessment_pending` is decided again after 3 s, then up to 40 s (about 2.5 min in all); no other refusal is retried. Used by the inbox decisions here and by `04-portal` |

## Inside the reset: one turn per operator item

The reset sets the number sequence and waits for the item's `creates`. The turn creates them as their creator, so they get their planned numbers:

- **Create form** (`/create/<type>`) when the creator's role is offered the type and the work item needs nothing the form lacks.
- **Portal** for security reports (`/portal/report`) and access requests (`/portal/access`, "A person I manage" for a line manager).
- **Conversion** of SEC-RPT-48248: A. Vogel opens SEC-INC-48249 on the create form with her write-up, then joins the report to it on its Triage panel ("Join an existing incident"). The dialog's "Open a new incident" gives the incident no description, and enrichment runs at once on what the title and description name, so the case would stay without its email, identity and access sections.
- **Advisory children** (SEC-VUL-48254, SEC-HUN-48256) are created as children of SEC-ADV-48251 with the analyst's description; "Create hunts and vulnerabilities" writes only "From advisory …", and enrichment would find no host.
- **Parents first.** A hunt of SEC-INC-48213 can only be opened once SOC L1 has handed the incident to SOC L2: the turn first runs the parent story's steps until the creator can read it (an advisory: until it is Applicable), as the real day would have.

## demo-play: one timeline

Every step that is not a creation, ordered by `afterSeconds` (compressed: no waiting), then by plan position; an item's own steps never change order. Per step:

1. **Done already?** From the work item (state, team, assignee, title, priority), its activity feed (how often the plan's steps up to this one changed to that state or assigned that person, compared with the feed), its action runs, its reporting duty, the Approvals inbox. Reads use the auditor's global read (`auditor1`, CID masked), so they see what the work item shows. A second `demo-play` skips everything.
2. Otherwise the person does it in the UI and waits for the UI's confirmation.
3. A failure marks the step `failed`, skips the rest of that item, and fails `demo-play` at the end with the story and step named. A failed mutating step is never repeated automatically (an action request that still waits for its approval is decided, not requested again).
4. **Who acts.** The step's person, if the policy lets them work the item now; the seed sometimes had people act outside their team, so then the person the step assigns takes it ("Assign to me"), or the item's current team hands it over (SOC L1 assigns a case to SOC L2), or its assignee does it; the report notes "X for Y". A comment by someone not involved is left out (`skipped`, with the reason).
5. **`blocked`**: the product does not allow the step for anyone with a login, so it is reported, not failed: an L1 analyst requesting a high-risk action (`risk_too_high`), and a firewall change whose approval steps need a data owner that a new change does not have yet. A blocked decision skips the rest of its item. `var/demo-play-report.json` lists them under `blocked` with the reason.

Then the shift handovers (`plan.handovers`): the author writes each one for the shift that just ended (the form's default; the planted world is the last hours, not 10-27), with the notes, watch items and decisions (KNOTS picks the open cases), and the named person acknowledges it.

`var/demo-play-report.json`: per item the steps with `status` (`done`, `skipped`, `failed`, `blocked`), `via` (`ui`, `api`, `none`), the actor, when and how long, and a note; the handovers; `targets`: every item against the plan's `stage` and `target` (state, team, assignee, priority, title; the names of the fields that differ); `blocked` and `failed` name every such story and step. IDs, actions, people and field names only, never record contents. A failed step leaves a screenshot of the person's window in `var/operators/failures/` (git-ignored, local only).

## Where the web app has no control yet (`via: "api"`)

These steps go through the API call the web app would make, with the person's own session, so they are audited and noted as that person; the report names each with its reason. They are the "Contract change needed" list of LV-022:

| Step                                                                                                                                                                                 | Missing in `apps/web`                                                                                                  |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| Assign to another person or team (SOC L1 hands over to SOC L2)                                                                                                                       | The ticket page offers only "Assign to me"                                                                             |
| Rename (`update` with a title)                                                                                                                                                       | No title control on the ticket page                                                                                    |
| Create with a parent (hunts and problems of an incident)                                                                                                                             | The create form has no "Part of" field                                                                                 |
| Create a type the form does not offer to the role (an approver's incident, a leaver, an emergency change by an analyst, a service request by a SOC lead, an exception by an analyst) | `creatable.ts`                                                                                                         |
| Advisory children with a description                                                                                                                                                 | "Create hunts and vulnerabilities" has no description field (enrichment needs the hosts)                               |
| FW-REQ-48265                                                                                                                                                                         | The employees' object catalog of the firewall form does not list AT-1441                                               |
| A portal item's title                                                                                                                                                                | The portal names reports and requests itself; since LV-030 the driver finds an extra by its type (its requester's first), so the rename is no longer needed for the reset |

Stand-ins, noted per step: `vibesoar` (the threat intel feed of an advisory) and employees opening a type only the SOC opens are played by K. Zimmermann (SOC lead). LV-020 writes every approval as `reject` (`live.py` compares the decision with `"approved"`, the enum value is `"approve"`); the operators approve unless the item's stage is `rejected`.

## The insider cases stay workable (AN-103)

The seed fixes every time, so the review dates of the seeded insider cases pass as the real clock moves on, and a case past its review date takes no new evidence (`review_overdue`, ADR 0029 IR6). Before any story step, demo-play keeps the cases a story works workable, SEC-ITP-48203 (Legal's request) and SEC-ITP-48201 (the whistleblowing start of `23-insider`), through the web app, as the bank would do it:

- while a case's review date is less than 7 days ahead, P. Frei (Insider Risk) clicks **Request an extension** with the days version 1 allows per request (`review.maxExtensionDays`, 30) and a reason naming the ongoing investigation, and M. Kessler (Legal, never the requester) **Approves** it with a one-line note. Each is a four-eyes approval with its audit record and the case's activity notes. A request still waiting from an earlier run is approved, never asked again;
- no request while the case is workable; never past the 365-day ceiling of the case: a case that would need it is reported `blocked` with "case at its 365-day cap, re-seed the demo", never given a date;
- SEC-ITP-48153 (closed) and SEC-ITP-48199 (overdue on purpose) are left alone (`vibesoar_db.seed.demo.insider`).

Right after a reset the insider rules are not in PROD yet (rbac demo version 3, `make demo-breaches`): the step is reported skipped, and `breaches.op.ts` plays it once it has promoted them. `var/demo-play-report.json` lists it under `insiderReviews` (case, status, extensions, review date), a blocked case under `blocked`; a failed one fails the run.

## After someone else worked an item (LV-030)

demo-play leaves an item alone once its work item is closed (resolved, closed, rejected, not applicable, converted) while its stage is an open one: someone worked it further, for example the e2e suite, which resolves SEC-INC-48213 before the second `make demo-play` of the CI job. Its remaining steps are reported as skipped with that reason, never replayed on a closed case.

## The first real connector changes (CN-031, NB-051)

Since NB-060 the changes of ADR 0018's K16 are notebook versions (ADR 0021): `detection/bronze-defender-xdr` v2 (the Bronze intake of Defender XDR in Graph's own shape) and `detection/act-defender-endpoint-endpoint-isolate` v2 (the Act notebook of `endpoint.isolate`). `connectors.op.ts` plays them after `scripts/demo_capabilities.py --changes` or the e2e setup; when neither ran, it stages them the same way first (`../src/changes.ts`: the mock world's PROD switched to the native Defender XDR, admin1's commit of `scripts/demo_capabilities/detection/`, the push into the stack's content repository, admin1's sync and deploy with his justification):

1. the notebook's test, the generated checks and the scenarios of both versions passed in a TEST tenant;
2. the read shadow of `bronze-defender-xdr` v2 against PROD shows only `same` in at least 3 polls (`CONNECTORS_SHADOW_WAIT_MINUTES`, 45 by default); **admin2** finds every gate check passed and promotes v2 with a justification of their own;
3. the promotion's canary round passes (auditor1 reads `notebook.canaries_run` in the audit trail) and so do the Defender XDR flow canaries it started;
4. **sbrunner** (CISO office) approves the Act v2 as the owner team, bound to its notebook, requests and code hashes; **admin2** promotes it; its canary round passes, every canary a dry run; both versions stay in PROD.

Every step is the API call the notebook page makes, with the person's own session (`via: api` in the report). A second run skips what is done. A version `scripts/demo_capabilities.py --changes` promoted already is reported skipped.

## The demo change of the access rules (CF-040)

`config.op.ts` plays ADR 0017's C14 after the reset (step `config`: admin1 committed `needToKnow.hr.grantedToTeams: [insider-risk]` and deployed it to TEST with his justification), once its shadow evaluation against PROD has completed (24 h and 1000 decisions; the e2e stacks run 1 h and 1, `e2e/stack/README.md`):

1. **admin1** computes the impact report again on its page ("Compute again"): the directory facts arrive with sign-ins, so the report of the reset knows nobody's groups yet;
2. **sbrunner** (CISO office, the owner team) approves the version on its page, bound to its compiled and impact hashes;
3. **admin2** promotes it with every confirmation, "Allowed" for the version it replaces and a justification of his own, and waits until every API and worker process loads it.

Everything is the web app (`via: ui`). A version already in PROD is reported done; a shadow evaluation that is not complete fails the run with the hours it still needs, before anything is approved. `e2e/tests/13-config.spec.ts` covers the same steps and more (docs/demo-script.md, add-on E).

## Read traffic for the shadow windows (AN-053)

A version in TEST is promoted only after a completed shadow window: 24 h **and** 1000 access decisions outside the e2e stacks (`VIBESOAR_CONFIG_SHADOW_MIN_*`; ADR 0017 C6). Every access decision of the API counts once, but an idle demo host makes few: on knots-test the window of C14 had counted 193 decisions after 27 h. `traffic.op.ts` makes the decisions a working day would, without changing anything:

1. **auditor1** prints, per version in TEST, every shadow evaluation (id, status, decisions, hours) and the promotion gate's shadow check (passed, or its refusal);
2. **every person of `DEMO_USERS`** signs in with `session.ts`'s `signIn` (cached sessions, one-time codes only when Keycloak asks, the homelab's password and seed files), with the work role the sign-in helpers switch on where none is active, and reads: the start page, every page of their sidebar (their queues, the feed, their reports, their menu pages; every group opened, sign-out and API links left out), and up to `TRAFFIC_TICKETS` (3) work items of each queue. Pages are opened as links are followed; nothing else is clicked, no form is filled. `TRAFFIC_ROUNDS` (1 to 50) rounds;
3. after the last round it waits until the access rules' counts have arrived (only `rbac` counts request decisions; the detection window is filled by the worker's suppressions sweep and is printed, not waited for) (the API adds them every `VIBESOAR_CONFIG_SHADOW_FLUSH_SECONDS`, 60 by default; `TRAFFIC_FLUSH_WAIT_SECONDS`, 360) and prints the same lines again, with the decisions each candidate gained;
4. **the audit check:** auditor1 reads every audit record the round's people wrote since step 1. Only sign-ins (`auth.login_succeeded`, `auth.step_up_succeeded`, and `auth.session_expired` for a cached session that idled out and is found at the next sign-in), role activations (`role.activated`) and reads of sensitive data (`….read`, `…_read`, `audit_log.searched` and `audit_log.verified`) may be there; anything else (a work item, a comment, an approval, a role ended) fails the run, named by action and count.

**The guard** (`../src/readGuard.ts`) is part of the operator, not a test detail. Every window is opened through a wrapped browser that attaches `context.on("request")` before the window's first request and blocks service workers, so the browser's own request log holds every request: page loads, the web app's API calls, the identity provider. The operator's own reads through a window's API context are logged too. Allowed are GET and HEAD, and while `signIn` runs also the identity provider's forms (`POST /realms/vibesoar/login-actions/…`) and the role activation (`POST /api/v1/me/roles`, on the API's or the web app's origin, which proxies the API on the e2e stacks). Anything else fails the run after that person, named by method, origin and path (no query). A request the web app sends by itself on a read-only page is never added to the allowed list: it is a finding. The first test of the file checks the guard itself on a page served inside the browser, whose button sends a `POST` (`e2e/src/readGuard.test.ts` covers the rules in `make check`).

**Roles, on an older and a newer stack.** The operator never switches a role itself: it uses `session.ts`'s `signIn`, which since AN-045 switches on the person's work role (`WORK_ROLES` in `../src/roles.ts`, `ensureWorkRole`) when the sign-in left it off. So it works from a newer checkout against both kinds of stack:

- a stack where every person starts with a role (before AN-045, knots-test at 1e041bbb): the work role is the old default and already on, nothing is activated (proven on an e2e stack of 89910130: 13 people, no `role.activated`);
- a stack where step-up roles start off (AN-045): the approver-only people, the auditor, the admins and the SOC lead activate theirs with the step-up during the sign-in, which the guard allows only there (`POST /api/v1/me/roles`, the identity provider's forms).

A person whose work role stays off (an active role conflicts with it, R3) reads with the role they have; the run says so (`reads with …; work role … not active`) and the report keeps it under `workRoleInactive`. The operator logins are `session.ts`'s `LOGINS`: a person of `DEMO_USERS` without one is skipped and named (`skipped`).

**A person who reads no page (AN-055).** Every person must read at least one page of their sidebar each round, with one exception: a person who has **no business role under the active rbac version**. That is decided from `GET /me` alone (`noBusinessRole` in `../src/roles.ts`): nothing is active but the base role `employee`, and no other role they are eligible for is configured by the active version, so neither the work role nor any other role could be switched on. On a stack that runs rbac version 1 (knots-test until C14 is promoted), that is hbaer, ylang and mkessler: their only realm roles, `hr_case_officer` and `legal_counsel`, arrive with the analyst rbac version. jmeier, tmeyer, droth and nammann also have the base role only, but they read the staff portal. Such a person who reads no page is named in the log (`traffic: hbaer: nothing to read under the active version`) and in the report (`nothingToRead`, and `nothingToRead` on their person entry), and the round goes on. Everything else stays as it was:

- a person with an active business role, or with a configured role they are eligible for that is off, who reads no page fails the run (`<login> read no page of the sidebar`);
- a round in which nobody reads a page fails the run (`round <n>: nobody read a page in this round`), even when everyone in it had nothing to read;
- the guard and the audit check apply to these people as to everyone (they signed in).

The report `var/demo-traffic-report.json`: per person the active roles, the pages and work items read and the pages that did not load; the evaluations and gate checks before and after; the audit check; the number of requests and any refused one. Logins, ids, counts and action names only.
