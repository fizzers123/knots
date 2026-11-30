# The risk of a user, explained (`vibesoar_api.ueba_risk`, FT-020)

The API of the web's risk page (`apps/web/src/ueba/`). It reads what the UEBA worker
(`vibesoar_worker.ueba`) computed and stored; it never scores (no change of score).

## Routes

| Operation | Path | Notes |
|---|---|---|
| `getUserRisk` | `GET /ueba/users/{userId}/risk` | `UserRisk` (`vibesoar_contracts.ueba`): each source's score with its history, the factors with their weights and evidence, the linked work items and entities |
| `openUserRiskCase` | `POST /ueba/users/{userId}/cases` | `UserRiskCaseCreate` (`reason`, optional `priority`): a confidential incident of a **possible account compromise** for the first detection team (`soc-l2`) with the public factors as its context, never an insider risk case (ADR 0029 IR9); answers the ticket (201). 10 per person and minute (NFR-11) |

`userId` is the directory login (`u10227`); the user entity is `user:<login>` or any of its
aliases. A caller without a business role (`employee` only, `platform_admin`) gets 404,
like an unknown, hidden or non-user entity (the graph is staff data, KN-033 KT-F2).

## Where the numbers come from

- **The score now:** the stored `attributes.ueba` (public) and `attributes.uebaHr` (the HR
  envelope), parsed at the boundary (`stored.py`; a value that does not parse is no score).
- **The score over time:** the newest 100 finished decisions of the point `ueba_user_risk`
  for the user (`decisions`, `decided` or `fallback`, not `testing`), oldest first. Each
  record's public score is the worker's rule: the sum of the points of the factors that are
  not restricted (`hr_signals`, or any factor with `needToKnow`), capped at 100; the band
  uses the worker's thresholds. `test_scores.py` runs the worker's own `to_scored` over the
  shipped flow's scenario contexts and requires the page's score, factors and history
  points to equal what the worker stores.
- **Evidence:** each factor's `observed` text and `evidence` counts as the worker wrote
  them (for example `offHoursDays` against the peer group's `peerMedian`), its kind
  (`sign_ins`, `data_access`, `endpoint`, `hr`; `privilege_use` and `other` for sources
  that have them), and its points per decision in the history (`factorPoints`).
- **Sources:** every score names its `provider`: `builtin` (KNOTS Simple UEBA) or, in
  overlay mode, the product's connector id. A second source is a second entry of `scores`,
  never a blended number.
- **Which sources (FT-022, `providers.py`):** the UEBA `detect` step provider, resolved as
  the worker resolves it (the loaded `connectors` version, else the `step_providers` row,
  else `builtin`). `builtin` (the default) and an overlay product show the stored `ueba`
  score only and never read `uebaExternal`; `builtin+exabeam` shows it and Exabeam's alert
  risk after it; `exabeam` shows only the alert risk (KNOTS Simple UEBA does not run, so
  its last stored score and history are not shown).
- **An alert-risk product's score** (`scores.alert_risk_score`, from the worker's
  `uebaExternal.<product>`, parsed in `stored.py`, fail closed): `mode: alert_risk`,
  `scoredBy` the product, the score the highest risk score of the product's alerts about
  the user in the window (capped at 100 on the page; each alert keeps the product's own
  number in `evidence.riskScore`), the band from the product's priority (`CRITICAL` and
  `HIGH` high, `MEDIUM` medium, `LOW` and `INFO` low; without one KNOTS' bands), no
  verdict, no history, one factor per alert (`alert_1`, ...: the alert's name, its score,
  its time, priority and first rules, the counts of rules and techniques). The case opened
  from the page uses the first score shown; for an alert risk its title and text say so.

## Masking and audit (NFR-07, NFR-06)

The HR envelope goes through `vibesoar_api.entities.restricted.redact_entities`, the masking
`getEntity` uses (`vibesoar_policy.need_to_know`: a working role, the topic `hr` through the
grant `need-to-know:hr` or a team of the active version's `needToKnow.hr.grantedToTeams`,
and clearance). Without the topic a restricted factor keeps its id, label and weight and
shows `status: restricted` with no points, text or evidence; `restricted.masked` is true,
the scores including it are `null`, and the history leaves its points out. A holder of the
topic gets the values, and the read is **one** `entity.read` audit record (attribute
`uebaHr`, topic `hr`, never a value), committed before the response leaves. Every `cid`
work item returned gets its `ticket.read` record (`tickets.service.audit_reads`).

## Links

- **Work items:** tickets with a signal whose `entityRefs` name the user (any alias), or
  an activity entry whose `entityRef` does; at most 50, newest first, each shown only when
  `tickets.service.readable` holds, under row level security, with the title as `getTicket`
  serializes it (CID masked). Each names its masked fields (`maskedFields`: `title`,
  `priority`, AN-083) from that serialization; a masked priority is withheld (`null`),
  never the stored one. Work items tagged `testing` are left out (`tests/ueba_risk/test_masked.py`).
- **Entities:** one edge away (`entities.service.get_neighbourhood`, depth 1, the graph's
  visibility rule), with the edge's kind and direction; ids and names only, no attributes.

## The case

`openUserRiskCase` creates an `incident` through `tickets.mutations.create`, so its one
`ticket.created` event is the action's audit record and activity entry. Since ADR 0029 Q6
(decided A, AN-023) it is a **possible account compromise**: an account that looks used by
someone else ("likely victim"), the security use of UEBA. It is:

- an `incident`, never an `insider_case` (IRG1: an insider case never opens from a UEBA
  score; the risk page offers no way to open one);
- for the first detection team, `soc-l2` (`DETECTION_TEAM`; 409 `no_detection_team` when
  that team does not exist or does not own the detection capability), never `insider-risk`;
- titled `UEBA risk: possible account compromise of <name>, scores <n> of <max> (<band>)`
  (or `UEBA alert risk (<product>): possible account compromise of <name>, highest alert
  ...`). The prefixes stay those that `insider_cases.service.names_ueba_title` recognises,
  so the incident can never become the trigger of an insider case either;
- `confidential` (it names an employee's account), with the priority given or from the
  band (high, medium, low).

The description holds the analyst's reason and the **public** score
only: a restricted factor is named with its weight and "restricted", never its value,
whoever opens the case, because a work item's readers are decided by its class and team,
not by the need-to-know topic. Values are escaped as plain markdown text. 409 when the user
has no score.

**Linked work items never list an insider case** (ADR 0029 IR4, AN-023), for any reader,
the owning team, `auditor` and a reveal holder included: the SQL leaves `insider_case` out
and `tickets.service.readable` refuses one.

Known limit: the activity entry of `ticket.created` carries no entity reference, so a case
opened here is not listed under the user's linked work items until something on it names
the user (a signal or an action).

## Tests

`apps/api/tests/ueba_risk/`: `test_sources.py` (FT-022: the sources per provider, with
`builtin` no alert risk read, with both each score and its source, the alert risk alone
and its case, a broken entry, the worker's and the API's provider rule kept equal),
`test_scores.py` (no database: the worker's numbers, masking
per role and topic including C14's team, the case text), `test_routes.py` (a throwaway
database: masking per role, the one audit record, the history, the links under the read
policy, the case and its single event, 404, 409, 422, 429).
