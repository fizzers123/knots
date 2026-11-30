# vibesoar-demo-stories (LV-011)

The live demo's story catalog (ADR 0014, decision L3). A **story** is one work item of today's seed as data: the ticket it becomes (number, title, priority, team, source, target stage), the fictional world it needs in the products, a timeline of product events relative to a start time, the signals those events must produce, the context sections enrichment must fill, and the steps the demo people take. LV-010 plants stories into the mock world over HTTP (`/_world/plant`), LV-020 plants them in order on a reset and its Playwright operators execute the steps.

Everything is fictional: documentation IP ranges, `.example` domains, documentation MAC addresses, the seed's people, the CMDB's service owners, anonymous staff logins `u10001` to `u10400` and two technical accounts (`svc-pay-integration`, `da-ops-07`). A test checks every value.

```python
from vibesoar_demo_stories import load_stories, plant, register_all, schedule

for story in load_stories():  # planting order = ticket number order
    report = plant(story, start, suite, sources)  # MockSuite + SourceSuite, in process
register_all(registry)  # fn(suite, sources, start) per story id
```

## The catalog

`src/vibesoar_demo_stories/stories/<story id>.yaml`, one per open or recent (since 2026-10-24) incident, threat hunt, problem and vulnerability of the seed: 26 stories. The story id is the lower-case ticket id. `load_stories()` validates them all (`model.Story`) and returns them in **planting order**: ascending ticket number, because every work item type shares one number sequence.

| Order | Story | Ticket | Created by | Target stage | Team, assignee | People (operators) |
|---|---|---|---|---|---|---|
| 1 | `sec-vul-45518` | SEC-VUL-45518 | operator `bfrei` | in_progress | vulnerability-management, bfrei | `bfrei` |
| 2 | `sec-inc-48180` | SEC-INC-48180 | operator `avogel` | resolved | soc-l1, avogel | `avogel` |
| 3 | `sec-inc-48198` | SEC-INC-48198 | DLP gateway signal | in_progress | insider-risk, pfrei | `pfrei` |
| 4 | `sec-inc-48213` | SEC-INC-48213 | Defender for Endpoint (VS-020 poll) | contained | soc-l2, rkeller | `avogel`, `rkeller` |
| 5 | `sec-inc-48219` | SEC-INC-48219 | operator `msteiner` | in_progress | soc-l1, avogel | `msteiner`, `avogel` |
| 6 | `sec-hun-48222` | SEC-HUN-48222 | operator `avogel` | open | malware-analysis, none | `avogel` |
| 7 | `sec-inc-48226` | SEC-INC-48226 | operator `kzimmermann` | in_progress | soc-leads, kzimmermann | `kzimmermann` |
| 8 | `sec-hun-48228` | SEC-HUN-48228 | operator `rkeller` | resolved | malware-analysis, rkeller | `rkeller` |
| 9 | `sec-hun-48230` | SEC-HUN-48230 | operator `rkeller` | in_progress | soc-l2, rkeller | `rkeller` |
| 10 | `sec-inc-48235` | SEC-INC-48235 | Sentinel signal | contained | soc-l2, rkeller | `rkeller` |
| 11 | `sec-vul-48236` | SEC-VUL-48236 | operator `rkeller` | open | vulnerability-management, none | `rkeller` |
| 12 | `sec-inc-48240` | SEC-INC-48240 | Defender XDR signal | eradication | soc-l2, pfrei | `avogel`, `pfrei` |
| 13 | `sec-prb-48241` | SEC-PRB-48241 | operator `rkeller` | open | network-security, none | `rkeller` |
| 14 | `sec-hun-48242` | SEC-HUN-48242 | operator `pfrei` | in_progress | soc-l2, rkeller | `pfrei`, `rkeller` |
| 15 | `sec-inc-48243` | SEC-INC-48243 | FortiAnalyzer signal | recovery | soc-l2, rkeller | `avogel`, `rkeller` |
| 16 | `sec-prb-48247` | SEC-PRB-48247 | operator `pfrei` | open | soc-leads, pfrei | `pfrei` |
| 17 | `sec-inc-48249` | SEC-INC-48249 | portal report `jmeier`, converted by `avogel` | resolved | soc-l1, avogel | `jmeier`, `avogel` |
| 18 | `sec-inc-48252` | SEC-INC-48252 | operator `avogel` | eradication | soc-l2, pfrei | `avogel`, `pfrei` |
| 19 | `sec-vul-48254` | SEC-VUL-48254 | operator `rkeller` | in_progress | vulnerability-management, bfrei | `rkeller`, `bfrei` |
| 20 | `sec-hun-48255` | SEC-HUN-48255 | operator `pfrei` (seed: vibesoar) | open | insider-risk, none | `pfrei` |
| 21 | `sec-hun-48256` | SEC-HUN-48256 | operator `rkeller` | in_progress | soc-l2, rkeller | `rkeller` |
| 22 | `sec-vul-48260` | SEC-VUL-48260 | operator `bfrei` | in_progress | vulnerability-management, bfrei | `bfrei` |
| 23 | `sec-vul-48261` | SEC-VUL-48261 | operator `bfrei` | open | vulnerability-management, none | `bfrei` |
| 24 | `sec-inc-48262` | SEC-INC-48262 | Sentinel signal | new | soc-l1, none | `avogel` |
| 25 | `sec-inc-48263` | SEC-INC-48263 | Sentinel signal | in_progress | soc-l2, pfrei | `pfrei`, `kzimmermann` |
| 26 | `sec-inc-48267` | SEC-INC-48267 | Sentinel signal | new | soc-l1, none | none |

`story.operators` lists the people of a story in the order they first act (the table's last column). Stories 1 to 3 lie below the live start 48213 (`catalog.live(story)` is false): see "Open points for LV-020".

## A story (YAML, camelCase)

| Key | Meaning |
|---|---|
| `ticket` | The work item as the seed shows it: `id`, `type`, `title`, `priority`, `classification`, `team` and `assignee` at the target stage, `source` (`tickets.source` in the live demo), `seedSource` where the seed's differs, `parentId`, `requester`, `services`, `watchers`, `descriptionMd`, `cidFields` |
| `creation` | `by`: `signal` (the signal intake correlates the source item `signal` into it), `detection` (the VS-020 poll of Defender for Endpoint) or `operator`. For the first two: `routedTeam`, `routedPriority` and `title` as KNOTS creates it (`routing.yaml`); a step renames or re-prioritises it to the seed's values where they differ |
| `stage` | The target state, the last one the seed shows |
| `requires` | Stories planted before it whose world it reuses (a hunt of an incident, a vulnerability on the same hosts) |
| `people`, `groups`, `shares` | Directory accounts (AD, and Entra ID unless `entra: false`), their group memberships with the granting request (`null` = orphaned), shares with ACLs |
| `hosts` | Hosts of the CMDB (name; the IP and FQDN come from the CMDB) with what Defender (`osPlatform`, `group`, logged-on `user`), FortiNAC (`switch`, `port`, `vlan`, `mac`, `zone`) and Tenable (`findings`) know |
| `addresses`, `policies` | FortiGate address objects and policies (with provenance) on `fw-zh-01` |
| `timeline` | Product events at offsets (`6m10s`, `-7d`): `endpoint`, `endpoint_alert` (unpublished by default), `isolation`, `traffic`, `sign_in`, `mail`, `sandbox`, `scenario` (the `sec-inc-48213` replay), and source items `xdr_alert`, `sentinel_alert`, `mdo_alert`, `entra_risk`, `faz_log`, `dlp_incident`, `reported_mail`, each published `delay` after the product saw it, with `expect` (the signal: `kind`, `severity`, `title`, `entityRefs`, `classification`, `category`, and the `disposition`: `creates`, `joins`, `new`, `suppressed`, `false_positive`) |
| `sections` | Context sections enrichment must fill (`ok` and non-empty) |
| `references` | Entity ids KNOTS itself must reference in a system note of the work item (GP-001: `firewall_rule:fw-zh-01-88` on SEC-INC-48213, noted by the network enrichment). Comments do not count: posted through the UI they carry no `entityRef`, so the `entityRef` of a `comment` step is documentation only |
| `steps` | What the demo people do in the UI, in order: `create`, `portal_report`, `convert`, `assign` (assignee and/or team), `transition`, `comment` (with `entityRef`), `update` (title, priority), `run_action` (`actionId`, `params`: dry run, confirm, approval as the action requires), `reporting_decision` (`regime`, `applies`, `criteria`, `rationale`), `reporting_submission` (`regime`, `rule`, `reference`). `after` is the seed's offset from the work item's creation, for pacing only: the audit trail records the real times |
| `notes` | Where the live story deviates from the seed and why |

## Planting

`plant(story, start, suite, sources, *, include_signals=True) -> PlantReport` writes the world, then every timeline event at `start + offset` through the mocks' simulation hooks (`vibesoar_connectors_mock`), and publishes the source items on the `SourceSuite` at their publication time, so an intake reading with a cursor picks them up when they appear. Hosts, people, groups and rules shared by stories are added once; planting the same story twice into one suite is refused. `include_signals=False` plants the product data only (for a work item that stays seeded). The report has counts per connector and the transport ids of the source items, never values.

- **External ids** are deterministic and carry the story key: `<prefix>-story-<story id>-<event key>` (`da-story-sec-inc-48240-xdr-beacon`). The "Report phishing" id is a hash, so there the Message-ID carries it (`<story-sec-inc-48219-report@invoices-portal.example>`). `story_key(value)` reads it back: this is the `storyKey` that tests and operators use to find incidents (L5).
- `planter(story)` and `register_all(registry)` give LV-010's registry `fn(suite, sources, start)` per story id (a mapping or an object with `register(story_id, planter)`).
- `schedule(end)` gives start times for planting everything at once: in planting order, 31 minutes between the end of one story and the first signal of the next (longer than the correlation window, so two stories never correlate or aggregate), the last ending at `end`; the whole catalog spans about 15 hours, within the intake's 24-hour first read.

## Tests (`tests/demo_stories/`)

- `test_catalog.py`: one story per open or recent case of the seed with its number, title, priority, classification, team, assignee, parent, source and target stage, and its transitions equal to the seed's; planting order; requirements first; `story_key`; the registry; the schedule; the coherence check (every device in the CMDB, every user in the directory, a signal per story or its requirements, actors with a realm login unless a note says otherwise); every value fictional (with the checker's negative cases); the cast equal to the seed's.
- `test_signals.py`: each story planted into a fresh world; every source item normalised by the built-in normaliser **and** the legacy flow (`flows/<source>/flow.ipynb` through `knots.testing`; its cells are byte for byte those of the source's Silver notebook in `capabilities/detection/`, NB-030) gives exactly the expected signal; only signal-created stories have an escalating, creating signal; the escalation budget holds; the whole catalog plants into one world without collisions.
- `test_enrichment.py`: the worker's section specs against the planted world (no database) with the subjects enrichment would use (the alert's entities and the identifiers in the generated title and description, or the operator's create step): every declared section is `ok` and non-empty; SEC-INC-48240 shows the beacon path (rule #61 with its normalized `policy`), both NAC sessions, the blocked lateral movement and the Windows Server 2012 R2 findings.
- `test_live.py` (throwaway PostgreSQL, skipped without one unless `VIBESOAR_REQUIRE_DB=1`): all stories planted one after the other through the real worker (inventory sync, VS-020 poll, signal intake and correlator, enrichment service). Each signal or detection story opens exactly its work item with the seed's number (the sequence is set to each story's number, as the operators' work items before it leave it), routed team, priority, title, source and classification; no operator story opens one; every signal gets its disposition; every declared section is `ok` and non-empty; every rule and NAC zone a network section shows is a node of the entity graph with provenance (BD-006: SEC-INC-48240's rule #61, orphaned).

## The live reset (LV-020)

The open points of LV-011 are settled (`docs/runbook.md` section 2.1): stories below 48213 stay seeded as history and only their world is planted; from 48213 on, the reset sets the number sequence before each story KNOTS creates; SEC-INC-48213 is planted in two steps; nobody passes `SEEDED_ALERTS`; B. Frei's missing login is recorded in the plan.

### In the mock world

`vibesoar_demo_stories.mockworld:install` is the entry point `vibesoar_mockworld.planters` (`pyproject.toml`): at start-up the mock world registers three planters per story:

| Planter | Plants |
|---|---|
| `<story id>` | everything (`plant(story, start, ...)`) |
| `<story id>.world` | the products only (`include_signals=False`): history items, a detection case before its signals, and the world again after a reset of the mock world |
| `<story id>.signals` | the source items only (`include_products=False`), after `.world` |

### `vs-stories` (`vibesoar_demo_stories.live`)

| Command | |
|---|---|
| `vs-stories plan [--plan var/live-plan.json]` | Writes the plan, touches nothing |
| `vs-stories live [--operators none\|wait] [--operator-command "..."] [--background live\|off]` | Runs it (`driver.Driver`): the database as owner (local only), the mock world's admin API, a running worker |
| `vs-stories wait <ticket> [--timeout 120] [--sections endpoint,network]` | Exit 0 once the work item exists (and those sections are `ok` and non-empty), 1 after the timeout |
| `vs-stories world --signals off\|live` | Resets the mock world's PROD tenant (inventory baseline) |

- `live/plan.py`: `build_plan` orders the items (`history`, `ingest`, `operator`, `operator-extra`) by number; the extras that no story needs as a parent come after the stories. Start times come from `catalog.schedule(now)` (or the previous plan's, on a re-run of the same database).
- `live/driver.py`: per item, the sequence (`START_TICKET_NUMBERS_AT`), the planters, then it waits for the work item (number, routed title, team, priority, source, classification, type), its signals' dispositions, its declared sections (`checks.has_data`) and then its declared `references` (a system note with that `entityRef`, `Store.system_refs`; `checkedReferences` in the plan). History items get an enrichment job with the entities of their story's signals. Operators: `none`, `wait` (the plan says `operator-turn`) or a command per item. At the end, with `--background live`, the mock world is reset with its signals on and every world planted again. A miss is a `LiveError` naming the story; the item is `failed` in the plan with the reason (IDs and names only).
- `live/adapters.py`: `HttpWorld` (`WorldAdmin`) and `SqlStore` (SQLAlchemy, system scope; the enrichment job through the worker's Procrastinate queue).

### `var/live-plan.json`

camelCase JSON (`live.plan.LivePlan`), rewritten atomically after every item:

```json
{
  "version": 1, "generatedAt": "...", "finishedAt": "...", "liveStart": 48213,
  "operatorMode": "none", "background": "live",
  "realmLogins": ["admin1", "..."], "missingLogins": ["bfrei", "..."],
  "items": [
    {
      "position": 4, "kind": "ingest", "seedTicketId": "SEC-INC-48213", "ticketId": "SEC-INC-48213",
      "storyId": "sec-inc-48213", "createdBy": "detection", "creates": [],
      "operators": ["avogel", "rkeller"], "missingLogins": [],
      "start": "2026-10-30T22:41:00Z", "planters": ["sec-inc-48213.world", "sec-inc-48213.signals"],
      "sections": ["endpoint", "network", "..."], "stage": "contained",
      "target": {"type": "incident", "title": "...", "priority": "high", "team": "soc-l2", "assignee": "rkeller", "...": "..."},
      "routed": {"title": "...", "team": "soc-l1", "priority": "high", "source": "defender-endpoint", "classification": "confidential"},
      "steps": [{"action": "assign", "actor": "avogel", "team": "soc-l2", "afterSeconds": 240}],
      "definition": null, "status": "verified", "createdTicketId": "SEC-INC-48213",
      "checkedSections": {"endpoint": "ok"}, "references": ["firewall_rule:fw-zh-01-88"],
      "checkedReferences": ["firewall_rule:fw-zh-01-88"], "problem": null
    }
  ],
  "handovers": [{"team": "soc-l1", "author": "avogel", "shiftStart": "...", "items": []}]
}
```

`status`: `planned`, `planted`, `verified`, `operator-turn` (the reset waits for an operator now), `waiting-operator` (it went on without one), `failed`. An `operator-extra` has `definition` (the old seed's work item: type, title, priority, classification, team, assignee, requester, parentId, stage, people, `history` as steps with `afterSeconds`, details) and, when it comes after the stories, `ticketId: null` until `createdTicketId` names the one it got.

### Tests

`test_mockworld_entry.py` (the planters and their parts, the entry point, the live start agreed with the seed), `test_live_reset.py` (the plan, and the driver against a fake world and a fake worker: numbers, two-step SEC-INC-48213, operators in number order, a second run, every failure naming its story).
