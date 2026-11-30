# ADR 0024: Owner teams per capability

- Status: Accepted (2026-11-12, user decision on O5). Proposed by NB-093, 2026-11-11
- Builds on: ADR 0018 K5 (owner approval), ADR 0021 sections 2 and 6 (`capability.yaml`, owner approval of notebooks), NFR-04, NFR-05, NFR-06
- Changes: ADR 0018 K5 for notebooks only. The single owner group `VIBESOAR_CONFIG_OWNER_GROUP` (demo `ciso-office`) is replaced by the owner team of the notebook's capability. Connector definitions (`connectors/`), layer backends (ADR 0019) and configuration (ADR 0017 C1) keep `VIBESOAR_CONFIG_OWNER_GROUP`.

## Context

ADR 0018 K5 makes one owner group approve every change that can act on the bank's systems or that reads named statements: an Act notebook, a changed request effect, a source with named statements (today `databricks-lakehouse`). ADR 0021 section 6 applies K5 to the request notebooks (Bronze intake, Bronze requests, Act). ADR 0018 K5 ends: "Owner teams per capability later."

In a bank, detection, identity, firewall policy, UEBA, sandbox and ticketing belong to different teams. The CISO office approving every change of every capability is a bottleneck, and it approves changes it does not own. The owner of a change should be the team that owns the capability.

`CapabilityManifest` already has the field for it, `ownerGroupId` ("per capability from NB-093"), and no shipped `capability.yaml` sets it.

Three things make this harder than reading one field:

- **The candidate must not name its own approver.** If the gate read the owner from the `capability.yaml` of the version being approved, an author could commit a new owner together with an Act change and pick their approver.
- **`capability.yaml` has no versions of its own.** A commit that changes only the manifest's top level creates no notebook version (a version is the notebook, its test, its compiled definition and its scenarios). So a change of owner cannot wait for "its" promotion: there is none.
- **`ciso-office` is not an assignment group.** It is an IdP group without a queue (`vibesoar_db.seed.demo.org`), so "an owner names an assignment group" needs a rule for today's group.

## Decision

### O1 Where the owner team is declared

`capabilities/<capability>/capability.yaml` declares it at the top level, with the existing contract field:

```yaml
schemaVersion: 1
capability: detection
ownerGroupId: ciso-office
datasets: [alerts, detection_events, indicators]
```

- It is a `GroupId` (the slug pattern, validated by `CapabilityManifest`).
- The loader (`vibesoar_connector_sdk.content.capability.read_manifest`) keeps reading a folder without it, so a folder without an owner still syncs, tests, deploys and shadows. The owner is needed only where K5 applies, and there the gate fails closed (O4).
- It is never a runtime setting, an environment variable or a database row.

### O2 Which groups may own a capability

An owner team is **known** when it is one of:

- an assignment group (`assignment_groups`) whose `capability` is this capability (detection: `soc-l1`, `soc-l2`; identity: `iam`; firewall policy: `network-security`; UEBA: `insider-risk`; sandbox: `malware-analysis`; ticketing: `vulnerability-management`, `service-desk`; orchestration: `soc-leads`);
- the configured owner group `VIBESOAR_CONFIG_OWNER_GROUP` (`ciso-office`), the bank's central owner, for every capability.

Anything else, including an assignment group of another capability, is `owner_team_unknown`. Membership is the IdP's group claim, as for every team (ADR 0017 C12), never a list in content.

### O3 The owner in force: what the capability's last gated change declared

The owner team that approves is **the owner in force** of the notebook's capability, never the one the candidate declares:

- It is the `ownerGroupId` of `capability.yaml` at the version of the capability's **newest gated activation**: of all request notebooks of the capability (`connector_activations` of `<capability>--<stem>`), the newest `promote`, `upgrade` or `baseline`.
  - A `promote` or `upgrade` names a version with a commit: the file is read at that commit (`ContentRepository.read_path`).
  - A `baseline` has no commit: the shipped release's `capabilities/<capability>/capability.yaml` is read (`VIBESOAR_NOTEBOOKS_BASELINE_DIR`), as NB-070 reads the baseline's notebooks.
  - No such activation yet: the shipped release's file, as for a baseline.
- `rollback`, `break_glass`, `stop` and `resume` never move the owner. A rollback is one platform admin's click on a degraded version (ADR 0018 section 10), so it must not hand a capability back to an earlier owner.
- **Migration (M1).** A `capability.yaml` read for the owner in force that has no `ownerGroupId` was written before NB-093. Its owner in force is `VIBESOAR_CONFIG_OWNER_GROUP`: every capability keeps today's group until a gated change names another. This is the only default, and it applies only to the owner in force, never to the candidate's declaration (O4).
- If the file cannot be read (no commit in the repository, no shipped folder), the owner in force is missing (O4).

So the owner of a whole capability changes at once, when the first version that declares the new owner is promoted, and only through a promotion.

### O4 How the gate resolves and checks it (fail closed)

For a kind that has an owner approval (Bronze intake, Bronze requests, Act), the gate gets the **owner facts**: the owner in force, the candidate's declared owner and the known groups (O2). Where owner approval is required, in this order:

1. no owner facts, or no owner in force: `owner_team_missing`;
2. the owner in force is not known: `owner_team_unknown` (for example its assignment group was deleted);
3. the candidate declares no owner: `owner_team_missing`;
4. the candidate's owner is not known: `owner_team_unknown`.

Then the existing K5 rules run with the owner in force as the team: an `approver` in that team (IdP groups), holding `notebook.approve_owner`, who is not the author, a contributor, the deployer or the promoter, bound to the hashes they saw.

- The approval records the team it was given for: `approvals.approver_group_id` is the owner in force when that is an assignment group. It stays empty for `VIBESOAR_CONFIG_OWNER_GROUP`, which is no assignment group, so an empty value reads as that group, and every approval given before NB-093 keeps its meaning.
- At promotion the gate checks each approval's team against the owner in force **at that moment**. An approval given to a team that is no longer the owner no longer counts: `owner_not_in_team`.
- There is no fallback to "any approver", to the configured group for a candidate, or to the promoter.

### O5 A change of owner is itself an owner-approved change

A version whose commit's `ownerGroupId` differs from the owner in force **changes the owner** (`ownerChanged`). For the kinds with an owner approval this makes the owner approval required, even when the version would otherwise need only the second admin (a read-only Bronze change).

**Who approves a change of owner:**

- an `approver` of the **outgoing** owner team (the owner in force), who is not the author, a contributor or the deployer. The outgoing team hands the capability over, and sees the change in the review;
- a **second platform admin** promotes, who is not the author, a contributor or the deployer (four eyes, unchanged);
- the new owner must be known (O2), so ownership can only move to a team of that capability or to the CISO office.

A commit that changes only `capability.yaml` creates no version. The new owner waits, declared but not in force, until a version of a request notebook of the capability is promoted from a commit that declares it, with the approvals above. A version still declaring the old owner after that is itself an owner change (back), and the new owner in force approves it.

Flow kinds (Silver, Gold, Decide, Enrich) have no owner approval and never move the owner in force: only request-notebook activations count (O3).

**The incoming team does not approve (decision of 2026-11-12).** Ownership works like a `CODEOWNERS` file in a Git repository:

| `CODEOWNERS` in Git | This ADR |
|---|---|
| The owners are read from the base branch, never from the change | The owner in force, never the candidate's declaration (O3) |
| `capabilities/detection/ @soc-l2` | `ownerGroupId: soc-l2` in `capabilities/detection/capability.yaml` |
| A change of the owners file is approved by its current owners | A change of owner is approved by the outgoing team |
| The new owners are not asked to accept | The incoming team is not asked to accept |
| Branch protection asks for a second reviewer before the merge | A second platform admin promotes |

As with `CODEOWNERS`, an owner team without active approvers blocks every owner-approved change of its capability. The way out is the same as in Git: give the team members again. Membership is the IdP's group claim (O2), so this is a change in the IdP under the bank's own joiner and mover approvals, not in VibeSOAR. Break glass (ADR 0018) can still activate a version, but never moves the owner (O3).

### O6 Segregation of duties stays as it is (NFR-05)

- The author, a contributor or the deployer is never the owner approver (`owner_conflict`), and the promoter is never the approver.
- A platform admin cannot approve a change of their own: the same `owner_conflict`, and `approver` is a role of its own.
- The four eyes of the promotion are unchanged: a second platform admin, neither author, contributor nor deployer.
- An owner change needs the outgoing team and the second admin (O5): three people for a capability whose owner changes, as for an Act change today.

### O7 The demo and the shipped folders

- Every shipped `capabilities/*/capability.yaml` declares `ownerGroupId: ciso-office` (`scripts/capabilities_baseline.py` writes it, so its byte-exact check stays).
- So the demo is unchanged: `sbrunner` (approver, `ciso-office`) approves the Act change of `scripts/demo_capabilities.py --changes` and any notebook of `databricks-lakehouse`. The owner in force of every capability is `ciso-office`: the baseline activation reads the shipped folder, and the demo commit carries the shipped folder byte for byte.
- A bank moves detection to its SOC with a commit `ownerGroupId: soc-l2` and the next promoted request notebook of detection, approved by the CISO office.

### O8 What the API shows

- The owner approval's audit record (`notebook.owner_approved`) names the owner in force as `ownerGroup`, as today.
- The version route lets an owner reviewer read a version under review only when they are in the owner in force of its capability. An approver of another team gets 403, as any caller without `notebook.read`; the owner team's reviewer gets 404 for any other version, as for a version that does not exist (unchanged from K5).
- The Platform › Capabilities page has no owner section today (`CapabilityPage`). Showing the owner in force and a declared, pending owner is a follow-up with its own contract field. It is not part of NB-093.

## Consequences

- K5 is approved by the team that owns the capability, once a bank changes the owners. Until then nothing changes.
- The candidate never names its approver. The owner moves only through a promotion approved by the outgoing owner, and a rollback or a break glass never moves it.
- Every new refusal fails closed and has a reason code: `owner_team_missing`, `owner_team_unknown`, and `owner_not_in_team` for an approval given to another team.
- Each approval records its team, so the audit trail says which team approved, not only who.
- One more read per gate: one `capability.yaml` at one commit (or from the shipped folder) and the capability's assignment groups.
- A content repository written before NB-093 keeps working (M1). A request notebook whose version needs an owner approval is refused (`owner_team_missing`) until its commit declares an owner, so the first Act change after the upgrade also adds the line.

## Alternatives

- **The candidate's own `capability.yaml`.** Simple, but the author picks the approver. Rejected.
- **The owner at the notebook's own PROD version.** Safe, but a capability would have one owner per notebook while a change of owner rolls out, and a notebook without PROD would need a further rule. Rejected for O3's capability-wide rule.
- **A runtime setting per capability** (`VIBESOAR_CAPABILITY_OWNERS`). Not versioned, not reviewed, not in the audit trail of content. Rejected by NB-093's brief.
- **The incoming team also approves an owner change** (open question O5 until 2026-11-12). Stronger evidence that the new team accepts the capability, and it prevents handing a capability to a team without approvers. Not chosen: the user decided for the `CODEOWNERS` semantics of O5, where only the current owners approve. It can be added later, with `approver_group_id` already recording each approval's team.
- **Path-based owners, a real `CODEOWNERS` file in the content repository.** Finer than one owner per capability: one notebook, or one source's notebooks, could have their own owner. Not needed today; a later step if a bank delegates below the capability.
- **The CISO office approves every owner change.** Fits a bank that keeps the delegation central. Here the outgoing team approves, and the CISO office is the outgoing team at the first change of every capability (M1).
- **A required `ownerGroupId` in the loader.** It would refuse whole folders at sync, and every test helper that writes a manifest. Rejected for O4's refusal at the gate, where K5 applies.
