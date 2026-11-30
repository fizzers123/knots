# ADR 0022: The notebook editor is a self-hosted VS Code with Jupyter and Claude, on draft workspaces

- Status: accepted (2026-11-06), with the user's answers in E5 and E6
- Builds on: [ADR 0021](0021-capabilities-as-data-products-with-bronze-silver-gold-notebooks.md) (capabilities as notebooks), [ADR 0020](0020-workstation-style-and-topic-navigation.md) (the window kit)
- Visual reference: `docs/design/workstation/mockups.html`, screens 7 (Notebook) and 8 (Editor)

## Context

ADR 0021 makes every Bronze, Silver, Gold, Decide and Act step a Jupyter notebook. Its notebook page (mockup screen 7) shows the cells read only. There is no way to edit them, run them on fixtures, or ask for help, except by cloning the repository on a laptop.

The user (2026-11-06): "on the notebook page add a link or integrate directly the actual Jupyter notebook editor. Make sure Claude can also be used in it. So maybe go with VS Code or something."

A bank's controls apply to the editor as much as to the runtime:

- NFR-01 and NFR-02: nothing is fetched at run time and nothing leaves without a configured connector;
- NFR-03 and NFR-04: SSO with the same session rules, deny by default;
- NFR-05: four-eyes on every promotion;
- NFR-07 and NFR-08: no client data and no secrets where they do not belong;
- NFR-10: pinned versions and a licence allowlist.

## Decision

### E1 The editor: code-server with the Jupyter extension, bundled

- [code-server](https://github.com/coder/code-server) (MIT) is pinned to an exact version and runs in its own container, `editor`. It ships in the image together with the extensions it needs as `.vsix` files: Jupyter, Python and Claude Code.
- The extension gallery, update checks and telemetry are switched off, so the editor makes no runtime calls (NFR-01).
- One editor process per user session; it stops after 15 minutes idle.

Why code-server over JupyterLab: the user asked for VS Code, Claude Code is a first-class VS Code extension, and the same editor handles the notebook, its test, its scenarios and `capability.yaml` side by side.

### E2 Integrated in the page, and in its own tab

- **Notebook page:** `Edit in the editor` opens `/platform/capabilities/<capability>/notebooks/<stem>/edit`.
- **The edit page:**
  - the KNOTS top bar and breadcrumb, and one window `Editor` that holds the editor in a same-origin frame (`/editor/`, `frame-src 'self'`);
  - the window can be opened over the page (`□`), like every window;
  - `Open in its own tab ↗` opens the same session full screen.
- **Above the frame:** the window's toolbar shows the draft, the changed files and `Submit to TEST…`.
- **Gates:** submitting, deploying and promoting stay in KNOTS. The editor never calls the life-cycle routes itself.

### E3 Draft workspaces: the editor never touches TEST or PROD

- Opening the editor creates or reopens a draft: a git worktree of `capabilities/<capability>/` on the branch `draft/<user>/<capability>-<date>`, with the notebook's tests, scenarios and fixtures.
- Saving writes to the draft only.
- `Submit to TEST…` (with a justification, BD-001) turns the draft's head commit into a new TEST version through `NotebookDeploy` of ADR 0021. From there, every gate of ADR 0021 section 5 applies unchanged: tests at 100 %, scenarios, shadow, owner approval, four-eyes and canary.
- **Who may open a draft:** only someone who may author that notebook today, that is a platform admin (`content_tests.four_eyes`). Auditors see drafts read only on the notebook page, never in the editor.
- **Audit:** opening, submitting and discarding a draft each write one audit record and one activity entry on the notebook. Saving does not, because a save changes nothing that runs.

### E4 The kernel in the editor is the KNOTS sandbox, on fixtures only

- The editor has exactly one kernel spec, `KNOTS sandbox (fixtures)`: the sandbox of ADR 0021 (`python -I -m knots.sandbox`, Landlock, seccomp, no network, empty environment).
- `knots.fetch` replays the recorded answers of the notebook's fixtures and scenarios through the same broker checks: declared requests only, paging and ceilings.
- The editor container has no route to the broker, to Bronze, Silver or Gold, or to the TEST tenant. So no client data, CID or PROD data can reach the editor or anything running in it.

### E5 Claude in the editor: Claude Code, each person with their own Claude account

The user decided (2026-11-06): "users will sign in with their normal Claude account".

- **Bundled, off by default:** the Claude Code extension is in the image, but **off until a platform admin switches on the connector `ai-assistant`** (NFR-02).
  - The connector holds no secret. It is the switch, the egress entry for Anthropic's sign-in and API endpoints, and the managed settings below.
- **Sign-in:** each person signs in to Claude inside the editor with their own Claude account, as in a local VS Code.
  - KNOTS never sees, stores or logs the account's token. It lives only in that person's editor home, a volume that only their editor process mounts.
  - The volume is wiped when the person leaves (the leaver process) or when a platform admin resets it.
- **Restricted to the bank's organisation:** managed settings set `forceLoginMethod: claudeai`, and `forceLoginOrgUUID` to the bank's Claude organisation when one is configured.
  - So only accounts of the bank's Claude Team or Enterprise organisation work, with that organisation's data terms; private accounts are refused.
  - The demo homelab leaves the organisation open.
- **Egress:** the editor container may reach only Anthropic's endpoints (one egress entry). Air-gapped installs run the editor without Claude, and the window says so.
- **What Claude sees:** what the person opens in the draft, meaning the notebook, its tests, scenarios and fixtures. Fixtures are synthetic by rule (ADR 0018), so no client data and no secrets reach the model.
- **Managed settings** (`/etc/claude-code/managed-settings.json` in the image, not editable by the user) deny web fetch and web search, deny shell commands outside the draft, and allow tests only through `make nb-test` in the draft.
- **Claude is never an author.** The person who accepts an edit is its author and stays accountable.
  - A version records `assistedBy: ["claude"]` when its commits carry the trailer `Assisted-by: Claude`, and the notebook page shows it.
  - Four-eyes is unchanged: another platform admin promotes. That reviewer sees the full diff and the label "Claude assisted".
- **Audit:** an audit record when a Claude session starts and ends, with counts of prompts and accepted edits, never their text (NFR-07, NFR-15).
- **Later:** Amazon Bedrock or Google Vertex AI in an EU region can replace personal sign-in for a bank that wants one contract and one endpoint. It is the same switch, with credentials from the secrets provider (NFR-08). Not built now.

### E6 Licences and supply chain

- code-server, the Jupyter and Python extensions are MIT.
- The Claude Code extension is under Anthropic's commercial terms. The user accepted a named exception in `licenses-allowlist.toml` (2026-11-06), with its reason, like the earlier exceptions.
- Every `.vsix` is pinned by version and SHA-256 and listed in the SBOM.

## Consequences

- One more container (`editor`), about 300 MiB RAM per active session. The homelab VMs have room for 2 or 3 sessions next to the 35 kernels measured in NB-003.
- A new attack surface: an IDE with a terminal, reachable by platform admins. It is bounded by:
  - SSO in front of it, with the same session rules;
  - the container having no route to data or the broker;
  - the sandbox kernel;
  - managed settings for Claude;
  - every change still going through the gate.

  NB-080 reviews it.
- Claude speeds up authoring but cannot weaken a control: the gate, four-eyes and the shadow are the same for assisted and unassisted versions.
- The notebook page keeps its read-only cells for auditors and reviewers.

## Alternatives

- **JupyterLab with Jupyter AI:** the real Jupyter UI and BSD licensed, but Claude would be a chat panel without agentic edits or test runs, and tests and scenarios would be second-class files. Kept as the fallback if the Claude Code licence exception is refused.
- **Monaco inside the KNOTS web app:** full control and no new container, but a notebook editor, kernel protocol and AI integration would all be built by hand. Too much for what code-server gives.
- **A link to a local VS Code (`vscode://`):** nothing to host, but the notebook would run on a laptop outside the sandbox, with the repository and possibly Claude unmanaged. Not acceptable for a bank.
- **Claude in KNOTS itself, outside the editor:** possible later for explaining a notebook to a reviewer; out of scope here.

## Backlog

New issues for `docs/history/notebooks/NOTEBOOKS_BACKLOG.md`, wave J3, after NB-015:

- **NB-073** the editor image (code-server, the `.vsix` files, the kernel spec, offline settings) and the compose service with SSO in front;
- **NB-074** draft workspaces in the API (`NotebookDraft`, open, submit, discard; audit and activity);
- **NB-075** the `ai-assistant` switch and egress entry, the per-person editor home with its wipe, the managed settings (`forceLoginMethod`, `forceLoginOrgUUID`), the Claude Code licence exception, and `assistedBy` on versions;
- **NB-076** the edit page and `Edit in the editor` on the notebook page (after NB-070).

NB-001 is already merged, so the contracts `NotebookDraft`, `AiAssistantStatus` and the `assistedBy` field go in as a `[CONTRACT]` commit on NB-074's branch.
