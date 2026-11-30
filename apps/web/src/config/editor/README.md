# Matrix editor (`src/config/editor/`, CF-031)

Platform → Access configuration → **Matrix editor** (`/admin/access-config/$domain/editor`): the UI way to author the RBAC documents (ADR 0017, decision C2), next to git and sync. Platform admins only (the API decides: `config.sync`, G17); everyone else sees why not.

## What it edits

| Form                                                                                              | Document          | Written as                                                                                   |
| ------------------------------------------------------------------------------------------------- | ----------------- | -------------------------------------------------------------------------------------------- |
| Role × action matrix: one cell's scope                                                            | `roles.yaml`      | `      <action>: <scope>` under the role's `actions` (added at the end, or changed in place) |
| Role × ticket type: a per-type read (GP-009's shape)                                              | `roles.yaml`      | under `readByTicketType`, created when the role has none                                     |
| Approval steps per risk class, the blast-radius step, per request type, JIT access, the downgrade | `approvals.yaml`  | a flow sequence `[{ roles: senior }, { roles: approver, scope: data_owner }]`                |
| Role sets                                                                                         | `approvals.yaml`  | `  senior: [analyst_l2, ...]`                                                                |
| Need-to-know (teams and roles), teams (capability, IdP groups), the clearance claim               | `attributes.yaml` | flow lists and maps, as the documents write them                                             |

Every edit is one `setValue` on the document's text (`yaml.ts`): the line a person would change, with its comment (the reason, for example `# GP-009, decision of the user 2026-11-01`) kept, every other byte unchanged, a flow value longer than 100 characters on its own line as Prettier wraps it. A part of a document the editor cannot place exactly (an anchor, an escape, a block mapping where a value is expected) is refused with "change it in git", never guessed. Cells show the grant in force with `extends` resolved (muted when inherited); an edit always writes the role's own grant, and an inherited grant is removed at the role it comes from. What is reviewed is still the compiled value the server computes (CF-T3).

## Propose

**Review and propose** shows the line diff of each changed document. **Propose** sends `POST /config/{domain}/proposals` (`api.ts`, body checked with `schemas.ProposeConfigChangeBody`, answer validated with `schemas.ProposeConfigChangeResponse`): the base commit (the newest version's commit), the changed documents as whole texts with one trailing newline, and the commit message (10 to 500 characters, one paragraph).

- `committed`: the version it became, with a link; the editor starts again from it. The next step is deploy to TEST with a justification (the version page), then owner approval and a second admin, as for any commit.
- `merge_request`: the merge request's iid (a GitLab repository).
- `refused`: every failure with its schema path or access case, reason and guardrail; the cells the paths name are marked, the edits are kept.
- 404: the switch `VIBESOAR_CONFIG_UI_EDITOR` is off. 409 `stale_base`: the branch moved (sync, then open again). 409 `no_change`, 422 `not_a_document`, 403, 429: explained from the catalog.

## Wiring

`routes.tsx` exports `editorRoutes` and `messages.ts` exports `editorMessages` (keys `config.editor.*`). The shell discovers features one folder deep, so CF-030's `src/config/routes.tsx` and `src/config/messages.ts` include them, and the domains page links the editor for platform admins (CF-031 report, "Contract change needed"). Until then `test/render.tsx` registers both for the tests.

## Tests

- `model.test.ts`: reading and writing the demo documents of `config/rbac/`, line by line (demo v2 C14 is one line), round trips, refusals.
- `editor.test.tsx`: demo v2 through the forms with the exact body sent, a matrix cell refused at its path, inheritance, the message rule, 404 and `stale_base`, the roles that cannot author, and the accessibility checks in both themes.
