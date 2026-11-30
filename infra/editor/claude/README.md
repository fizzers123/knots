# Claude in the notebook editor (NB-075, ADR 0022 E5, E6)

The Claude Code extension (2.1.309, bundled by NB-073 in `extensions-ai`) in the editor, as the user decided on 2026-11-06:

- the extension is allowed, as a documented exception to the offline rule (NFR-01);
- each person signs in with their own Claude account;
- every other host stays offline.

It is **off by default**. Off, the extension is not loaded, and the edit page says why (`AiAssistantStatus`).

| File | What |
|---|---|
| `managed-settings.json` | `/etc/claude-code/managed-settings.json` in the image: the policy below. Users cannot override it |
| `editor-settings.json` | VS Code settings merged over each person's own at every start: the same environment for the extension, `.assistant` hidden |
| `knots_claude/people.py` | The person router: one code-server per person, each with their own home, behind the container's port 8080 |
| `knots_claude/confine.py` | Landlock for one person's editor: their own folders only, no signals or tracing across people |
| `knots_claude/hook.py` | The managed hooks: session counts for the audit trail, and the shell and file guard |
| `knots_claude/nbtest.py`, `bin/make` | `make nb-test [capability]`, the one shell command Claude may run; the tests run in a flat copy of the draft (FT-012: each notebook next to `tests/`, as in the worker's sandbox) |
| `knots_claude/organisation.py` | The `forceLoginOrgUUID` drop-in, when the bank configures its organisation |
| `../egress/` | The egress proxy: the only way out, to Anthropic's hosts only ([its README](../egress/README.md)) |

## Turning it on

The switch is `infra/editor/egress/compose.yml`, a compose overlay, together with the image hooks listed under "Image" below. Without the overlay none of this exists: the editor has its internal network only.

```sh
infra/editor/build.sh && infra/editor/egress/build.sh
docker compose -f infra/docker-compose.yml -f infra/editor/egress/compose.yml \
  --profile full --profile editor up -d
```

The overlay sets three things:

- in the editor: `KNOTS_EDITOR_AI_ASSISTANT=on` and `HTTPS_PROXY=http://egress:3128`;
- in the API: `VIBESOAR_NOTEBOOK_DRAFTS_AI_ASSISTANT=on` and `..._AI_EGRESS=true` (`vibesoar_api.notebook_drafts.assistant`).

What the drafts then say (`NotebookDraft.assistant`):

| Install | `enabled` | `offReason` |
|---|---|---|
| default, switch off | `false` | `switched_off` |
| switch on, no egress entry (air-gapped) | `false` | `no_egress` |
| switch on with the egress overlay | `true` | |

`organisationRestricted` is `true` when the image carries `forceLoginOrgUUID`; the organisation's id is never shown.

## Sign-in and where the token lives

Each person signs in inside their own editor, with their own claude.ai account. The browser part of the sign-in (`claude.com`, `claude.ai`, and for SSO organisations `sso.claude.com` and the bank's identity provider) runs in the person's own browser, through the bank's normal workstation proxy. Only Claude Code's own calls leave the editor, through the egress proxy:

- the token exchange (`platform.claude.com`);
- the account (`claude.ai`);
- the model (`api.anthropic.com`).

Not proven live: no Claude account was available. The live proof covers the TLS connect through the proxy and every refusal.

The token is in `~/.claude/.credentials.json` of the person's editor home ([credential management](https://code.claude.com/docs/en/authentication#credential-management)), so it is in `/home/knots/people/<person>` of the `editor-home` volume. Nothing else has it:

- **KNOTS never sees it.** The API, the worker and the database have no access to `editor-home`. The guard and nginx never carry it. The session reports have no field for it.
- **Other people never see it.** Every person's code-server and everything it starts runs in a Landlock domain of their own (`confine.py`). That domain reads and runs the image, reads `/proc`, and reads and writes only that person's home, drafts folder (`/home/knots/drafts/<person>`) and temporary folder. With ABI 6 scopes, it cannot signal, trace or read the environment of a process outside the domain. `tests/test_confine.py` proves this on the host kernel: own folder writable, another person's home unreadable, no signal to the parent, no `/proc/<pid>/environ`.
- **The router's session secret.** Each code-server runs with `--auth password` and a random `HASHED_PASSWORD`. Only the router and that code-server know it, and code-server removes it from its own environment. A process of another person cannot drive someone else's editor through its Unix socket.

**Leavers.** The leaver process calls `vibesoar_api.notebook_drafts.assistant.request_home_wipe(user)`, which leaves the tombstone `/home/knots/drafts/.leavers/<user>`. The router checks for tombstones every 30 s and before every start. When it finds one, it:

1. stops that person's editor;
2. deletes their editor home and temporary folder, without following links;
3. removes the tombstone and logs `editor_home_wiped`.

The hook into the leaver flow is outside this issue (see the NB-075 report). A platform admin's reset is the same call.

## The person router (`people.py`)

The image's entrypoint always runs `python -I -m knots_claude.people`, with the switch on or off (NB-080; before, the switch off started one code-server for every platform admin). nginx's guard (`GET /editor/access`) names the person in `X-Knots-Editor-Person`. nginx overwrites that header with the guard's answer, so a browser cannot set it. For each request, the router:

1. answers `/healthz` from loopback, and refuses anything else from inside the container. A terminal cannot pretend to be nginx;
2. refuses a request without exactly one valid person (`403`);
3. starts the person's code-server on first use, offline as NB-073 runs it (`--disable-telemetry`, `--disable-update-check`, `--disable-proxy`, the image's extensions, the idle stop), on a Unix socket;
4. passes the request on with the session secret as its only cookie, the person header removed, and `Connection: close` unless it is a websocket.

Each person's code-server stops after `KNOTS_EDITOR_IDLE_MINUTES`. The router logs one JSON line per start, stop, wipe and refusal: the person's id and a reason code, never a path, cookie or body.

## Managed settings (`managed-settings.json`)

Managed settings are read by the VS Code extension too, and "a developer's own settings files ... never override a managed value" ([managed settings](https://code.claude.com/docs/en/managed-settings)). Linux path: `/etc/claude-code/managed-settings.json`, drop-ins in `managed-settings.d/`. Every key below is documented for Claude Code 2.1.x in the [settings reference](https://code.claude.com/docs/en/settings-reference). None needs a version later than the pinned 2.1.309: `permissions.blockReadsOutsideWorkingDirectories` needs 2.1.257. `permissions.blockWritesOutsideWorkingDirectories` needs 2.1.314, so it is not used; the guard hook does that job.

| Key | Value | Why |
|---|---|---|
| `forceLoginMethod` | `claudeai` | claude.ai accounts only; applies to the VS Code extension since 2.1.212 ([settings reference](https://code.claude.com/docs/en/settings-reference#forceloginmethod)) |
| `forceLoginOrgUUID` | only in the drop-in `managed-settings.d/50-organisation.json`, when configured | logins of any other organisation are refused, so private accounts do not work ([settings reference](https://code.claude.com/docs/en/settings-reference#forceloginorguuid), [restrict login](https://code.claude.com/docs/en/authentication#restrict-login-to-your-organization)). The demo leaves it open |
| `permissions` | see below | |
| `permissions.defaultMode` | `default` | Claude asks before every edit: the person accepts each one and stays its author ([permission modes](https://code.claude.com/docs/en/permissions#permission-modes)) |
| `permissions.disableBypassPermissionsMode` | `disable` | no `--dangerously-skip-permissions` ([settings reference](https://code.claude.com/docs/en/settings-reference#permissions-disablebypasspermissionsmode)) |
| `permissions.disableAutoMode` | `disable` | no classifier-approved actions ([settings reference](https://code.claude.com/docs/en/settings-reference#disableautomode)) |
| `permissions.blockReadsOutsideWorkingDirectories` | `true` | Claude's file tools read the draft only ([settings reference](https://code.claude.com/docs/en/settings-reference#permissions-blockreadsoutsideworkingdirectories)) |
| `permissions.allow` | `Bash(make nb-test)`, `Bash(make nb-test *)` | the tests, without a prompt ([permission rules](https://code.claude.com/docs/en/permissions)) |
| `permissions.deny` | `WebFetch`, `WebSearch` | no web fetch, no web search: a bare tool name removes the tool ([permission rules](https://code.claude.com/docs/en/permissions)) |
| `allowManagedPermissionRulesOnly` | `true` | no allow rule of the person's own counts ([settings reference](https://code.claude.com/docs/en/settings-reference#allowmanagedpermissionrulesonly)) |
| `allowManagedHooksOnly` | `true` | only KNOTS' hooks run ([settings reference](https://code.claude.com/docs/en/settings-reference#allowmanagedhooksonly)) |
| `allowManagedMcpServersOnly`, `allowedMcpServers` | `true`, `[]` | no MCP server a person adds ([settings reference](https://code.claude.com/docs/en/settings-reference#allowedmcpservers)) |
| `enableAllProjectMcpServers` | `false` | no `.mcp.json` of a draft ([settings reference](https://code.claude.com/docs/en/settings-reference#enableallprojectmcpservers)) |
| `disableClaudeAiConnectors` | `true` | no claude.ai connectors (`mcp-proxy.anthropic.com`) ([settings reference](https://code.claude.com/docs/en/settings-reference#disableclaudeaiconnectors)) |
| `strictKnownMarketplaces` | `[]` | no plugin marketplace at all ([settings reference](https://code.claude.com/docs/en/settings-reference#strictknownmarketplaces)) |
| `enableArtifact` | `false` | no Artifact pages on claude.ai ([settings reference](https://code.claude.com/docs/en/settings-reference#enableartifact)) |
| `skipWebFetchPreflight` | `true` | no WebFetch domain check either ([data usage](https://code.claude.com/docs/en/data-usage#webfetch-domain-safety-check)) |
| `cleanupPeriodDays` | `7` | the person's transcripts (in their own home) are kept a week ([settings reference](https://code.claude.com/docs/en/settings-reference#cleanupperioddays)) |
| `env` | below | |
| `hooks` | below | |

**`env`** ([environment variables](https://code.claude.com/docs/en/env-vars), [network configuration](https://code.claude.com/docs/en/network-config)). `editor-settings.json` passes the same values as `claudeCode.environmentVariables` ([VS Code extension settings](https://code.claude.com/docs/en/vs-code#extension-settings)).

- `HTTPS_PROXY=http://egress:3128`, `NO_PROXY=localhost,127.0.0.1,::1`.
- `CLAUDE_CODE_PROXY_RESOLVES_HOSTS=1`: the editor resolves no external name; the proxy does.
- `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`: auto-updates, telemetry, error reporting, `/feedback`, release notes, availability checks.
- `DISABLE_TELEMETRY=1`, `DO_NOT_TRACK=1`, `DISABLE_ERROR_REPORTING=1`.
- `DISABLE_AUTOUPDATER=1`, `DISABLE_UPDATES=1`: the extension is pinned by NB-073.
- `DISABLE_FEEDBACK_COMMAND=1`, `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY=1`.
- `DISABLE_GROWTHBOOK=1`: no feature-flag fetch, so no Remote Control.
- `ENABLE_CLAUDEAI_MCP_SERVERS=false`, `CLAUDE_CODE_DISABLE_ARTIFACT=1`, `CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1`.

A person could unset some of these for their own session (the launch environment wins). The network is the backstop: the proxy refuses every host but the three Anthropic ones. Telemetry of their own session to `api.anthropic.com` is the one thing the host list cannot tell apart.

**`hooks`** ([hooks reference](https://code.claude.com/docs/en/hooks)), all `/opt/knots/venv/bin/python -I -m knots_claude.hook <event>`:

| Event | Handler | What |
|---|---|---|
| `SessionStart` | `session-start` | writes `<drafts>/<person>/.assistant/<session>.start.json` (time and source) |
| `UserPromptSubmit` | `prompt` | adds one to the session's prompt count; the prompt is never read |
| `PostToolUse` (`Edit\|Write\|MultiEdit\|NotebookEdit`) | `edited` | adds one to the accepted edits (the tool ran, so the person accepted it), then lints the edited file (AN-071, below) |
| `SessionEnd` | `session-end` | writes `<session>.end.json` (time, reason, the two counts) |
| `PreToolUse` (`Bash\|PowerShell\|Monitor\|Edit\|Write\|MultiEdit\|NotebookEdit`, `onFailure: block`) | `pre-tool` | the guard: the shell is `make nb-test [capability]` and nothing else, and files can be changed inside the person's draft folder only, never in `.assistant` or `.git`. Anything it cannot read is denied |

The API turns each report into one audit record when the person makes their next editor request (`notebook.assistant_session_started`, `notebook.assistant_session_ended`, aggregate `notebook_editor`, actor the person). The records carry the session id, times, the reason and the two counts, and `reportedBy: editor`: the counts come from the person's own editor. A report with any other field is refused whole. Tests: `apps/api/tests/notebook_drafts/test_assistant.py` and `tests/test_hook.py` look for a marker prompt in the reports, the outbox, the log and every file the hooks wrote.

**The lint after each edit (AN-071).** After an `Edit`, `Write`, `MultiEdit` or `NotebookEdit` of one file inside the person's draft folder, the `edited` hook lints that file with KNOTS's content lint (`knots.lint`, the engine the sync and the promotion gate run). It lints a notebook (with its `scenarios/<stem>/`), an action script, or a playbook or detection rule YAML. Each finding goes back to Claude only, on standard output, as `additionalContext` in three parts: what is wrong, what to write instead, and the path of a good example. With a blocking finding the hook also answers `decision: block` with the same text, so Claude fixes it before it goes on. Ruff's warnings (KL-20) are added only where the pinned ruff exists beside the kernel's Python, which the image does not have; a missing ruff never blocks. The bank's own lint rules (AN-074) are not loaded here, because the editor has no configuration runtime; the output says so (`EDITOR_NOTE`), and the sync and the gate apply them. The path is read from the tool input for this and nothing else, and it is never written anywhere (the counts stay counts). Tests: `tests/test_hook.py` (`test_the_hook_prints_the_fix_of_a_blocking_finding_right_after_the_edit`, the clean edit, only content inside the draft).

## `make nb-test`

The image has no GNU make. `bin/make` (first on the person's `PATH`) knows one target. `make nb-test [capability]` first lints every notebook of the draft with KNOTS's content lint and prints each finding with its fix and example (AN-071). It then runs the draft's notebook tests with the kernel's Python in a copy of the capability folder, so the draft gets no `__pycache__`. A blocking finding makes `make nb-test` fail even when the tests pass, because the promotion would refuse it. The gate in KNOTS (the worker's sandboxed tests at 100 %, scenarios, shadow, lint, four-eyes) is the one that counts.

## Image (NB-073's files)

The image needs these, given as a diff in the NB-075 report (NB-073 owns the Dockerfile and entrypoint):

- `knots_claude/` into the venv's site-packages;
- `managed-settings.json` to `/etc/claude-code/` (root-owned, read only);
- `editor-settings.json` and `bin/` to `/opt/knots-editor/claude/`;
- with `KNOTS_EDITOR_CLAUDE_ORG_UUID` at build time, the drop-in from `organisation.py`;
- the entrypoint execs `knots_claude.people` when `KNOTS_EDITOR_AI_ASSISTANT=on`.

## Tests

```sh
MYPYPATH=infra/editor/claude uv run mypy infra/editor/claude/knots_claude infra/editor/claude/tests
uv run pytest infra/editor/claude/tests infra/editor/egress/tests apps/api/tests/notebook_drafts/test_assistant.py
```
