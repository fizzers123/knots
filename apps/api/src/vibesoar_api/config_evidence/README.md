# Evidence and point in time (`vibesoar_api.config_evidence`, CF-024)

What internal audit needs about the access rules ([ADR 0017](../../../../../docs/adr/0017-configuration-as-versioned-content-rbac-first.md), section 2 step 8, C13): one bundle per version, and "which rules were in force at a time, and could this person do this on that work item then". Everything is read from the configuration tables of CF-020 and CF-021 and from the hash-chained audit trail; nothing here writes anything but the audit record of the read.

## Routes

All under `/api/v1/config`, from the contract (tag `config`).

| Route | Who (code, G17) | What |
| --- | --- | --- |
| `GET /{domain}/versions/{v}/evidence` (`getConfigEvidence`) | `auditor`, `platform_admin` | the bundle (`ConfigEvidence`) |
| `GET /{domain}/versions/{v}/evidence/export?format=` (`exportConfigEvidence`) | `auditor`, `platform_admin` | the bundle as a file: `json`, `markdown` (default) or `html` |
| `GET /{domain}/as-of?at=` (`getConfigAsOf`) | `auditor`, `platform_admin` | the version in force at `at` |
| `GET /{domain}/as-of?at=&userId=&ticketId=[&action=]` | `auditor` only | the same, plus whether that person could act on that work item then |

Everyone else, and a platform admin asking about a person, gets 403 `no_rule` (deny by default; a platform admin gets no business data, NFR-04, C5). An unknown version is 404; a work item the caller does not read under PROD today is 404 too, as for the simulation (never an oracle). `action` other than a work item action is 422 `not_a_ticket_action`.

## The bundle

`bundle.evidence` assembles, for one version:

- **the version**: commit, author, contributors, who deployed it to TEST and when, the justification, who promoted it, restored it, when it was degraded, its hashes and flags (`wider`, `narrower`, `emergency`, `restorePrevious`);
- **the structural and text diff** against the version it replaced in PROD (never promoted: the PROD version its impact report compared it with; the baseline: none), from `config.service.get_diff`;
- **the checks** (latest per kind) and **every run of both suites** (`access_test_runs`: counts and case ids);
- **the impact report** (latest): its hash, totals and the people who gain or lose. A platform admin reads it without read counts (`readChanges`, `largestReadChange`; `vibesoar_policy.config.impact.without_read_counts`, as `getConfigImpact`), with the same hash;
- **every shadow evaluation** (counts per role, action, type and reason pair);
- **the owner approvals** with their times and notes;
- **the gate as the promoter passed it**, rebuilt from the `config.promoted_to_prod` audit record of exactly this compiled hash: every check passed (a promotion happens only then), with the shadow evaluations the promoter reviewed, their hours and decisions, whether the shadow wait was waived (emergency narrowing), the impact hash confirmed, the owner approval (or waived: nobody gains), the changed access cases of the TEST run, and the version's justification. Absent for the baseline, an unpromoted version, or while the record is not in the chain yet;
- **every activation to or away from it**: the promotion (or baseline, break-glass) that brought it into PROD, and the promotion or rollback that took it out; a rollback to it shows as a `rollback` activation to it;
- **the processes that loaded it** (`config_loads`: instance, kind, status, refusal, times).

Ids, hashes, counts, schema paths, case ids, reason codes and times only: never a title, field or value of a work item (NFR-07). The justification is the one free text of the version: escaped on the page, cut to one line in the gate row, never rendered as HTML.

### Formats (`page.py`)

- `json`: the bundle as a file (`Content-Disposition: attachment`).
- `markdown`: the printable page, one table per section. Every value is escaped before it enters a cell (`page.esc`), so nothing becomes a link, an image, code or markup; an approver's note is cut to 300 characters and kept on one line.
- `html`: that markdown rendered by `vibesoar_markdown.render` (markdown-it with HTML, images and linkify off, then nh3), in a page without script, style or external reference (`inline`, to print). The API's CSP (`default-src 'none'`) applies unchanged.

## Point in time (`as_of.py`, `directory.py`)

**The version** in force at `at` is the last `config_activations` row (append-only) at or before `at`; before the first one, nothing (`version` absent).

**The question** "could person X do Y on item Z at time T":

- **Rules:** the compiled value of the version in force then, checked against its hash (409 `hash_mismatch`), and **not** held to today's guardrails: the question is what those rules allowed then.
- **Person:** the directory facts KNOTS recorded by then, from the audit trail (`directory.roles_synced`, `directory.groups_synced`, ordered by the time of the token):
  1. `recorded`: the last record at or before `at`;
  2. `before_next_record`: no record by then, so the state the first later record changed (its roles minus those added plus those removed; its groups likewise and `clearanceBefore`);
  3. `directory_cache`: no change ever recorded, so the `users` row, only if it existed at `at` (`users.created_at`);
  4. `unknown`: no roles, so everything is denied.

  Every role set the person could hold under that version is tried (eligible roles without a conflict, `vibesoar_policy.config.impact.role_sets` as for the simulation), with their IdP groups and clearance. Per-ticket grants are not directory facts and are not simulated.
- **Answer:** per action (or every work item action), `allowed` with the least privileged role set that allows it, or the reason of the first set. The answer carries the facts it used and their sources.
- **Work item:** as KNOTS holds it today (`itemFactsAt`): its type, state, team and classification are not reconstructed.

A decision here is the pure policy, never `authz.authorize`, so it never enters the shadow counts.

## Audit

Every answered call queues **one** outbox event that only the audit writer consumes (`activity_processed_at` set, like `vibesoar_audit.reads.read_event`): one audit record and no activity entry, because nothing changed. The payload is what was asked and on which basis, never the answer:

- `config.evidence_read` (aggregate `config_version`, `rbac:<v>`): `domain`, `version`, `compiledSha256`, `basis` (`auditor` or `platform_admin`), `format` (`api`, `json`, `markdown`, `html`), `withReadCounts`;
- `config.as_of_read` (aggregate `config_domain`, `rbac`): `domain`, `at`, `version`, `basis`, `subjectUserId`, `probedTicketId`, `action`.

The source IP is recorded as for every read. Refusals write nothing, as in the rest of the configuration API.

## Tests

`apps/api/tests/config_evidence/` (the CF-020 test world, copied: a scratch database and a git repository per test):

- `test_evidence.py`: the whole life of a version (v3 without GP-009: diff, suites, impact with `lmeier` losing, shadow, the gate rebuilt from the audit record, promote and rollback activations, a load); a restored version; the baseline; no record value in any format; the exports and their headers; hostile approver notes stay text; admins without read counts; only auditors and platform admins; one audit record and no activity per read; a gate record of another hash is not used.
- `test_as_of.py`: the version follows the baseline, two promotions and the rollback; `lmeier` reads FW-REQ-31402 under v2, not under v3, again after the rollback; the recorded directory history decides (roles added at a sign-in, removed later, the state before the first record); unknown people and the `created_at` bound; only auditors ask about a person; bad questions; one audit record without the answer.
- `test_page.py`: a cell never becomes markup; every example bundle renders.

## For the issues that build on this

- **CF-030** (UI, auditors): `getConfigEvidence` for the page, `exportConfigEvidence?format=html` to open the printable page in a new tab (cookie session, no script), `format=json` or `markdown` to download; the as-of picker calls `getConfigAsOf` with `at`, and for an auditor `userId` and `ticketId`.
- **CF-040** (e2e): "the evidence bundle as `auditor1`" is `GET .../versions/2/evidence`; the audit trail then has one `config.evidence_read` record.
