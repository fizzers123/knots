# The notebook editor (NB-073, ADR 0022 E1, E2, E4)

code-server (VS Code in the browser) with the Jupyter, Python and Claude Code extensions, for platform admins who edit capability notebooks on drafts ([ADR 0022](../../docs/adr/0022-notebook-editor-with-claude.md)). It runs as the compose service `editor` (profile `editor`) and is reached only through the web container's `/editor/`, behind the KNOTS session.

```sh
infra/editor/build.sh                  # fetch and verify the inputs once, build vibesoar-editor:dev offline
docker compose -f infra/docker-compose.yml --profile full --profile editor up -d
```

| File | What |
|---|---|
| `inputs.toml` | The pins: code-server 4.143.1 (Code 1.143.1) from GitHub, and from Open VSX `ms-toolsai.jupyter` 2025.9.1, `ms-python.python` 2026.4.0 and `anthropic.claude-code` 2.1.309 (linux-x64), each with its file, URL, SHA-256, licence and publication date, and the base image `python:3.13.18-slim-trixie`. Every input was at least two weeks old on the day it was pinned (`pinned`; checked) |
| `editor_inputs.py` | `fetch` (into `vendor/editor/`, git-ignored; each file checked against its SHA-256, a mismatch is deleted; `--offline` never downloads), `context` (the build context, verified again) and `sbom` (CycloneDX 1.5). Standard library only |
| `requirements.in`, `requirements.txt` | The kernel's Python, with hashes, constrained to `uv.lock` (the worker sandbox's ipykernel, pyzmq, pydantic, pytest, coverage); the SDK and the contracts are this workspace's wheels |
| `build.sh` | Inputs, wheelhouse, context, `docker build --network=none`, `reports/sbom-editor.cdx.json` (the same file is `/opt/knots-editor/sbom.cdx.json` in the image). `KNOTS_EDITOR_IMAGE` sets the tag |
| `Dockerfile`, `install-extensions.sh` | Three stages: `context` takes every file and tree from the build context, runs `chmod -R u=rwX,go=rX` and gives git's executables (`entrypoint.sh`, `install-extensions.sh`, `claude/bin/make`) `chmod 0755` (AN-087); the venv from the wheelhouse (`--no-index --require-hashes`), code-server from its tarball, each `.vsix` installed from its verified file into two folders (`extensions`: the extensions enabled by default; `extensions-ai`: all, Claude Code too); the runtime stage runs as uid 10001 and takes the files with `COPY --from=context`. Builds on the legacy builder too (no `COPY --chmod`, no BuildKit-only syntax, AN-095) |
| `entrypoint.sh` | Writes `settings.json` as machine settings and merges it over the user's own on every start (application settings such as `telemetry.telemetryLevel` are read from the user settings only), then always starts the person router (`knots_claude.people`, `infra/editor/claude/`) on 8080: one confined code-server per person with `--auth password` (a secret only the router knows; the guard is nginx's), `--disable-telemetry`, `--disable-update-check`, `--disable-proxy`, `--disable-workspace-trust`, `--idle-timeout-seconds` (15 minutes, `KNOTS_EDITOR_IDLE_MINUTES`). The router chooses the extensions folder: `extensions` (Jupyter, Python) by default, `extensions-ai` (with Claude Code) only with `KNOTS_EDITOR_AI_ASSISTANT=on` (NB-075's switch). Never one code-server for every admin, with Claude on or off (NB-080: one admin could otherwise write into another's draft) |
| `settings.json` | The machine settings, written on every start: telemetry, updates, experiments, recommendations, schema downloads, widget CDNs and the built-in AI chat off; the venv excluded as a kernel of its own |
| `code-server-patch.json` | The webview resource rewrite of the pinned code-server (below, "Webview resources") |
| `kernel/kernel.json` | The one kernel spec, `KNOTS sandbox (fixtures)` |
| `knots_editor/launcher.py` | What the kernel spec runs (below) |
| `knots_editor/fixtures.py` | The `knots.*` calls inside the kernel, from the draft's fixtures (below) |
| `tests/` | Unit tests, the kernel end to end on the host, the compose and nginx wiring, and the live checks of `test_stack.py` |

## Offline (NFR-01, NFR-10)

- **Build:** `build.sh` downloads only what the vendored cache `vendor/editor/` lacks (the first run, or a new pin), always checking each file's SHA-256. With a complete cache it makes no network call, and `--offline` refuses to try. The image build itself runs with `--network=none`: nothing in the Dockerfile downloads. On an air-gapped host, copy `vendor/editor/` from a host that ran `build.sh`, `docker load` the base image, then run `build.sh --offline`.
- **Run time:** the extension gallery is off (`EXTENSIONS_GALLERY={}`: no service URL), as are update checks and telemetry (flags and settings), code-server's port proxy, and the Jupyter widget CDNs. The container's only network is internal, so even a missed setting cannot reach out.
- **SBOM:** `reports/sbom-editor.cdx.json` lists the base image, code-server, every extension (version, platform, SHA-256, licence, source URL), every Python distribution with its hashes, and the workspace wheels.

Extensions come from Open VSX, the registry for VS Code builds other than Microsoft's: the Visual Studio Marketplace's terms allow its extensions in Microsoft's products only. The Claude Code extension is under Anthropic's commercial terms. The user accepted it as an exception (2026-11-06), and NB-075 adds it to `licenses-allowlist.toml`. It is bundled but **not loaded** until the `ai-assistant` switch (ADR 0022 E5): the default extensions folder does not hold it.

## The kernel: `KNOTS sandbox (fixtures)` (E4)

The Jupyter extension runs `/opt/knots/venv/bin/python -I -m knots_editor.launcher {connection_file}` in the notebook's folder. The launcher:

1. finds the notebook's **capability folder** (the nearest `capability.yaml` below `KNOTS_EDITOR_WORKSPACE`, `/home/knots/drafts`). Only that folder is readable to the kernel, and only for reading;
2. starts the kernel **as the worker does** (`vibesoar_worker.flows.sandbox`): `python -I -m knots.sandbox run sandbox.json` with the worker's empty environment, in its own session, with no stdin, stdout or stderr. `knots.sandbox` sets the limits (`RLIMIT_AS` 1 GiB, files 64 MiB, 256 descriptors, no core dumps), Landlock ABI 6 (reads limited to the runtime, the SDK and the capability folder, writes to the private directory only, no TCP) and seccomp (no IP sockets, no `connect`, no new processes). It checks them and only then reports `ready`. With no `ready` within 30 s, the kernel is killed and the editor shows it as dead (fail closed). The one difference is CPU: an interactive kernel gets 3600 CPU seconds for its whole life, not 95;
3. bridges the extension's TCP sockets on 127.0.0.1 to the kernel's Unix sockets. Messages pass through unchanged and keep their HMAC signature. The kernel itself never opens a TCP socket.

Inside the kernel, `knots.fetch` replays `fixtures/<source>/<request>.json` (at the capability folder's root, also for a notebook in its kind's folder, FT-012) through the SDK's replay (`knots.testing`, the same checks the notebook's test uses):

- declared requests and parameters only;
- the declared envelope and paging, with the 200-page ceiling;
- the record mapping, and a seal (`id`, `sha256`) on every item.

`knots.tick()` returns tick 1. From a scratch cell, `knots_editor.fixtures.query(kind, params)` starts a requests notebook's query tick, `reset()` starts a fresh tick and `result()` shows what was emitted. The backend is rebuilt when the notebook file changes. There is no channel to KNOTS: no broker, no Bronze, Silver or Gold, and no tenant.

## The boundary

| What | How |
|---|---|
| No route to data | The editor's one network, `editor`, is `internal: true` and holds only the editor and `web`. PostgreSQL, the API and the worker (the broker), the mock world (the TEST tenant), Keycloak and the scenario database cannot be reached by name or by address, and nothing outside can be reached either |
| No credential | No secret, no repository mount, no `.env`. The session cookie and `Authorization` are stripped at `/editor/`. The drafts live in their own volume `editor-drafts` (NB-074 fills it); the home directory is `editor-home` (NB-075 makes it per person) |
| The container | Read-only root file system, `/tmp` as tmpfs, uid 10001, `cap_drop: ALL`, `no-new-privileges`, 2 GiB, 512 processes, no published port, `pull_policy: never` |
| Who | nginx `auth_request` to the API's `GET /api/v1/editor/access` on every request, websockets included: 401 with no session, 403 for anyone who may not author notebooks (everyone but a platform admin), and nothing reaches code-server unless the API answers 2xx. **The route is a contract change pending** (see the NB-073 report). Until it lands, nginx answers 500 to everyone (fail closed) |
| Idle | After 15 minutes idle, code-server exits and its kernels end with it; Docker starts a fresh container |
| The kernel | The sandbox above. The editor's terminal and the venv's Python run unsandboxed, but only inside the container, which reaches nothing |

## Headers

`infra/docker/nginx.conf` gives every response the SPA's CSP and `X-Frame-Options: DENY`, except those of `/editor/`. That location sets `$vibesoar_headers` to `editor` before its rewrite, and the server-level maps then choose a second CSP and `SAMEORIGIN`. code-server sends a CSP of its own, with nonces, so the browser enforces both:

- the second policy keeps scripts, styles, workers, images, fonts, connections and frames on this origin;
- it lets KNOTS alone frame the editor.

`apps/api/tests/security/test_web_headers.py` proves that the SPA's policy is unchanged everywhere else and that the editor's names no remote origin. nginx passes `Host` with its port, because code-server refuses a websocket whose `Origin` is not its host.

**Webview resources.** VS Code's webviews load notebook renderers from `https://<authority>.vscode-resource.<host>/...` URIs, which the webview's service worker answers in the browser. In the pinned code-server, `<host>` is Microsoft's `vscode-cdn.net`, which the browser would ask whenever the service worker does not answer. So the image build rewrites every `vscode-cdn.net` in code-server to `knots.invalid`, a name that never resolves (RFC 6761), and the editor's CSP allows `https://*.vscode-resource.knots.invalid` in `script-src`, `style-src`, `img-src`, `font-src` and `base-uri`, and no remote host.

The rewrite is `editor_inputs.py rewrite`, run in the image build on the verified tarball. `code-server-patch.json` records it: 9 files, the number of replacements in each, and each file's SHA-256 afterwards. Any difference, or any `vscode-cdn.net` left over, fails the build. For a new code-server pin, `editor_inputs.py rewrite <extracted verified tarball> --record` writes a new record, to be reviewed. A browser check on slot 3 found:

- cell outputs render;
- no CSP violation;
- every `knots.invalid` response came from the service worker;
- no response came from off the origin.

## Tests

```sh
MYPYPATH=infra/editor uv run mypy infra/editor/knots_editor infra/editor/tests infra/editor/editor_inputs.py
uv run pytest infra/editor/tests          # unit tests and the kernel end to end (Landlock ABI 6)
# On a running stack with the editor (profiles full and editor):
KNOTS_EDITOR_STACK=<compose project> uv run pytest infra/editor/tests/test_stack.py
# nginx of a web image in front of an editor image, with a stand-in for the guard route:
KNOTS_EDITOR_GUARD_IMAGES=vibesoar-web:dev,vibesoar-editor:dev uv run pytest infra/editor/tests/test_stack.py
```

## Next

- **NB-075, the assistant's egress.** With `KNOTS_EDITOR_AI_ASSISTANT=on`, Claude Code must reach Anthropic's sign-in and API endpoints. The editor's only network, `editor`, is `internal: true`, so it cannot today. NB-075 needs one egress path for Anthropic's endpoints only (ADR 0022 E5), for example an egress proxy on a second network with an allowlist. Opening the `editor` network itself would also give the editor a route to everything else.
- **NB-074:** the route `GET /api/v1/editor/access` (until it exists, `/editor/` answers 500 to everyone), and the drafts in the `editor-drafts` volume.
- **NB-076:** the edit page's frame (`frame-src 'self'` in `apps/web/index.html`'s meta CSP and on the edit page's response).

## Homelab

Set `KNOTS_EDITOR=on` in `infra/homelab/.env.homelab` (`make homelab-init` then keeps it; the example says `off`). `make homelab-build` then builds `knots-editor:<tag>` with `build.sh` (`KNOTS_EDITOR_OFFLINE=yes` makes it never download), every homelab compose call adds the profile `editor`, `homelab-export-images` includes the image, and `homelab-status` checks that the editor is healthy and on its internal network only. Caddy already passes `/editor/` to the web container.
