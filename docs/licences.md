# Third-party licences

KNOTS is licensed under the GNU Affero General Public License v3.0 only (`LICENSE`,
`NOTICE`). This report lists what ships with it and under which licence: the Python packages
of the backend images and of the notebook and editor images, the npm packages of the web
bundle, the tracked fonts and images, the editor's pinned inputs, the base images and OS
packages of the Dockerfiles, and the third-party images the stack runs as services.

It is generated: `uv run python scripts/check_licenses.py --report` writes it from `uv.lock`,
the installed environment, `pnpm`, the tracked tree and `licenses-allowlist.toml` (NFR-10, the
one allowlist). `make test` runs the same check (`scripts/licenses/tests/test_shipped_licences.py`)
and fails when a licence is not allowed, when strong copyleft (GPL, AGPL and their kind) is
linked or bundled, when a dependency whose licence asks for a notice has no line in `NOTICE`,
or when this file is out of date. Versions are in the CycloneDX SBOMs (`make py-sbom`,
`make ts-sbom`, `make images-sbom`); development and build tools, which do not ship, are
checked by `make licenses`.

## Summary

| What | Count |
|---|---|
| OS package | 1 |
| Python | 131 |
| asset | 6 |
| base image | 2 |
| editor input | 4 |
| npm | 70 |
| service image | 4 |

- Strong copyleft linked or bundled: none.
- Weak copyleft (used unmodified as a library): 6, listed below.
- Problems found by the check: none.

## Lines in NOTICE

Each of these has a line `- <name> (...)` in `NOTICE`.

| Name | Kind | Licence | Why |
|---|---|---|---|
| `git` | OS package | GPL-2.0-only | a copyleft program passed on in an image: where its source is |
| `certifi` | Python | Mozilla Public License 2.0 (MPL 2.0) | weak copyleft: that it is used, under which licence, and where its source is |
| `fqdn` | Python | MPL-2.0 | weak copyleft: that it is used, under which licence, and where its source is |
| `jupyterlab` | Python | BSD-3-Clause AND MIT AND ISC AND Apache-2.0 AND BSD-2-Clause AND EPL-2.0 AND CC-BY-4.0 AND OFL-1.1 | weak copyleft: that it is used, under which licence, and where its source is |
| `prometheus-client` | Python | Apache-2.0 AND BSD-2-Clause | it ships a NOTICE file (Apache-2.0 section 4(d)) |
| `psycopg` | Python | LGPL-3.0-only | weak copyleft: that it is used, under which licence, and where its source is |
| `psycopg-binary` | Python | LGPL-3.0-only | weak copyleft: that it is used, under which licence, and where its source is |
| `psycopg-pool` | Python | LGPL-3.0-only | weak copyleft: that it is used, under which licence, and where its source is |
| `requests` | Python | Apache Software License | it ships a NOTICE file (Apache-2.0 section 4(d)) |
| `structlog` | Python | MIT OR Apache-2.0 | it ships a NOTICE file (Apache-2.0 section 4(d)) |
| `login-font-atkinson-hyperlegible-next` | asset | OFL-1.1 | the font's copyright notice goes with the font (OFL-1.1) |
| `login-font-chivo` | asset | OFL-1.1 | the font's copyright notice goes with the font (OFL-1.1) |
| `login-font-chivo-mono` | asset | OFL-1.1 | the font's copyright notice goes with the font (OFL-1.1) |
| `@fontsource-variable/atkinson-hyperlegible-next` | npm | OFL-1.1 | the font's copyright notice goes with the font (OFL-1.1) |
| `@fontsource-variable/chivo` | npm | OFL-1.1 | the font's copyright notice goes with the font (OFL-1.1) |
| `@fontsource-variable/chivo-mono` | npm | OFL-1.1 | the font's copyright notice goes with the font (OFL-1.1) |
| `@fontsource-variable/inter` | npm | OFL-1.1 | the font's copyright notice goes with the font (OFL-1.1) |

## Weak copyleft in what ships

| Name | Licence | Ships in | How it is used |
|---|---|---|---|
| `certifi` | Mozilla Public License 2.0 (MPL 2.0) | the backend images, the infra/notebooks image | unmodified, as published; the MPL's copyleft covers only its own files |
| `fqdn` | MPL-2.0 | the infra/notebooks image | unmodified, as published; the MPL's copyleft covers only its own files |
| `jupyterlab` | BSD-3-Clause AND MIT AND ISC AND Apache-2.0 AND BSD-2-Clause AND EPL-2.0 AND CC-BY-4.0 AND OFL-1.1 | the infra/notebooks image | BSD-3-Clause for JupyterLab itself; its prebuilt frontend bundles elkjs 0.9.3 (EPL-2.0, weak copyleft) and Font Awesome Free 5.15.4 (CC-BY-4.0 AND OFL-1.1 AND MIT) among 275 npm packages (the wheel's jupyterlab/static/third-party-licenses.json); installed unmodified from its wheel in the authoring container only (infra/notebooks, make notebooks), never linked by KNOTS's code |
| `psycopg` | LGPL-3.0-only | the backend images | LGPL-3.0-only, used unmodified as a library |
| `psycopg-binary` | LGPL-3.0-only | the backend images | LGPL-3.0-only, used unmodified as a library |
| `psycopg-pool` | LGPL-3.0-only | the backend images | LGPL-3.0-only, used unmodified as a library |

## Exceptions

The `[exceptions]` of `licenses-allowlist.toml`, each with the reason Legal reviews.

| Name | Reason |
|---|---|
| `anthropic.claude-code` | LicenseRef-Anthropic-Commercial-Terms (Anthropic's commercial terms), an exception the user accepted on 2026-11-06 for the editor's Claude Code extension, see ADR 0022 E6; bundled unmodified, pinned by SHA-256, in the editor SBOM, off until the ai-assistant switch |
| `argparse` | Python-2.0 (the PSF licence, permissive): a build-time dependency of js-yaml through orval, which generates packages/contracts-ts; not shipped |
| `isbot` | Unlicense (public-domain dedication): shipped in the web bundle through @tanstack/react-router, used unmodified |
| `jupyterlab` | BSD-3-Clause for JupyterLab itself; its prebuilt frontend bundles elkjs 0.9.3 (EPL-2.0, weak copyleft) and Font Awesome Free 5.15.4 (CC-BY-4.0 AND OFL-1.1 AND MIT) among 275 npm packages (the wheel's jupyterlab/static/third-party-licenses.json); installed unmodified from its wheel in the authoring container only (infra/notebooks, make notebooks), never linked by KNOTS's code |
| `mdn-data` | CC0-1.0 (public-domain dedication of CSS data): a test-time dependency of css-tree through jsdom; not shipped |
| `numpy` | BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0: numpy itself is BSD-3-Clause, the other licences cover code it bundles (CC0-1.0, a public-domain dedication, for parts of its random-number code; 0BSD, MIT and Zlib for vendored helpers). A dev-only dependency of the demo video's narration (OS-015, scripts/demo_video/narrate.py, through onnxruntime): installed unmodified, never in an image (--no-dev), not shipped |
| `pillow` | MIT-CMU (the Historical Permission Notice and Disclaimer, HPND: permissive, OSI approved, no copyleft): used unmodified as a library by vibesoar-attachments to re-encode images attached to comments (ADR 0023 A4); the licence text with its copyright notice ships unchanged in the wheel (dist-info/licenses/LICENSE), and the CycloneDX SBOM names it |
| `psycopg` | LGPL-3.0-only, used unmodified as a library |
| `psycopg-binary` | LGPL-3.0-only, used unmodified as a library |
| `psycopg-pool` | LGPL-3.0-only, used unmodified as a library |

## Python packages

| Licence | Count | Packages |
|---|---|---|
| Apache 2.0 | 1 | `asttokens` |
| Apache Software License | 3 | `arrow`, `requests`, `tornado` |
| Apache Software License; BSD License | 1 | `python-dateutil` |
| Apache Software License; MIT License | 1 | `uvloop` |
| Apache-2.0 | 6 | `bleach`, `coverage`, `json5`, `opentelemetry-api`, `tzdata`, `websocket-client` |
| Apache-2.0 AND BSD-2-Clause | 1 | `prometheus-client` |
| Apache-2.0 AND BSD-2-Clause AND BSD-3-Clause AND ISC AND MIT | 1 | `jupyter-builder` |
| Apache-2.0 OR BSD-2-Clause | 1 | `packaging` |
| Apache-2.0 OR BSD-3-Clause | 1 | `cryptography` |
| BSD License | 15 | `asgiref`, `authlib`, `comm`, `fastjsonschema`, `httpx`, `ipython-pygments-lexers`, `joserfc`, `jsonpointer`, `jupyter-client`, `nbclient`, `nbformat`, `nest-asyncio2`, `prompt-toolkit`, `traitlets`, `webcolors` |
| BSD-2-Clause | 4 | `appnope`, `pygments`, `python-json-logger`, `terminado` |
| BSD-3-Clause | 31 | `babel`, `click`, `colorama`, `httpcore`, `idna`, `ipykernel`, `ipython`, `jinja2`, `jupyter-core`, `jupyter-events`, `jupyter-lsp`, `jupyter-server`, `jupyter-server-terminals`, `jupyterlab-pygments`, `jupyterlab-server`, `markupsafe`, `matplotlib-inline`, `mistune`, `nbconvert`, `notebook-shim`, `pandocfilters`, `psutil`, `pycparser`, `python-dotenv`, `pyzmq`, `send2trash`, `starlette`, `tinycss2`, `uvicorn`, `webencodings`, `websockets` |
| BSD-3-Clause AND MIT AND ISC AND Apache-2.0 AND BSD-2-Clause AND EPL-2.0 AND CC-BY-4.0 AND OFL-1.1 | 1 | `jupyterlab` |
| ISC License (ISCL) | 3 | `isoduration`, `pexpect`, `ptyprocess` |
| LGPL-3.0-only | 3 | `psycopg`, `psycopg-binary`, `psycopg-pool` |
| MIT | 30 | `alembic`, `annotated-doc`, `annotated-types`, `anyio`, `argon2-cffi`, `argon2-cffi-bindings`, `async-lru`, `attrs`, `beautifulsoup4`, `charset-normalizer`, `croniter`, `fastapi`, `httptools`, `iniconfig`, `jsonschema`, `jsonschema-specifications`, `mako`, `nh3`, `platformdirs`, `pydantic`, `pydantic-core`, `pydantic-settings`, `pytest`, `referencing`, `rfc3987-syntax`, `rpds-py`, `soupsieve`, `sqlalchemy`, `typing-inspection`, `urllib3` |
| MIT AND PSF-2.0 | 1 | `greenlet` |
| MIT License | 20 | `debugpy`, `executing`, `h11`, `jedi`, `lark`, `markdown-it-py`, `mdit-py-plugins`, `mdurl`, `parso`, `pluggy`, `procrastinate`, `pure-eval`, `pyyaml`, `rfc3339-validator`, `rfc3986-validator`, `six`, `stack-data`, `uri-template`, `watchfiles`, `wcwidth` |
| MIT OR Apache-2.0 | 1 | `structlog` |
| MIT-0 | 1 | `cffi` |
| MIT-CMU | 1 | `pillow` |
| Mozilla Public License 2.0 (MPL 2.0) | 1 | `certifi` |
| MPL-2.0 | 1 | `fqdn` |
| PSF-2.0 | 1 | `typing-extensions` |
| Python Software Foundation License | 1 | `defusedxml` |

## npm packages of the web bundle

| Licence | Count | Packages |
|---|---|---|
| (MIT OR CC0-1.0) | 1 | `type-fest` |
| (MPL-2.0 OR Apache-2.0) | 1 | `dompurify` |
| BSD-3-Clause | 1 | `tough-cookie` |
| ISC | 7 | `cli-width`, `cliui`, `get-caller-file`, `mute-stream`, `signal-exit`, `y18n`, `yargs-parser` |
| MIT | 55 | `@inquirer/ansi`, `@inquirer/confirm`, `@inquirer/core`, `@inquirer/figures`, `@inquirer/type`, `@msw/url`, `@mswjs/interceptors`, `@open-draft/until`, `@tanstack/history`, `@tanstack/query-core`, `@tanstack/react-query`, `@tanstack/react-router`, `@tanstack/react-store`, `@tanstack/router-core`, `@tanstack/store`, `@types/debug`, `@types/ms`, `@types/node`, `@types/set-cookie-parser`, `ansi-regex`, `ansi-styles`, `cookie`, `cookie-es`, `debug`, `emoji-regex`, `escalade`, `fast-string-truncated-width`, `fast-string-width`, `fast-wrap-ansi`, `get-east-asian-width`, `headers-polyfill`, `is-node-process`, `js-tokens`, `loose-envify`, `ms`, `msw`, `outvariant`, `react`, `react-dom`, `rettime`, `scheduler`, `seroval`, `seroval-plugins`, `set-cookie-parser`, `string-width`, `strip-ansi`, `tagged-tag`, `tldts`, `tldts-core`, `undici-types`, `until-async`, `use-sync-external-store`, `wrap-ansi`, `yargs`, `zod` |
| OFL-1.1 | 4 | `@fontsource-variable/atkinson-hyperlegible-next`, `@fontsource-variable/chivo`, `@fontsource-variable/chivo-mono`, `@fontsource-variable/inter` |
| Unlicense | 1 | `isbot` |

## Fonts, images and icons

Every tracked font and image file belongs to one `[assets]` entry. The icons of the web app are inline SVG paths in its own source (`apps/web/src/ui/icons.tsx`, `apps/web/src/activity/FileIcon.tsx`), part of KNOTS under AGPL-3.0-only; the web bundle's fonts are the `@fontsource-variable` packages above.

| Entry | Licence | Ships in | Origin |
|---|---|---|---|
| `knots-brand` | AGPL-3.0-only | the web bundle, the Keycloak login theme | 5 files: the KNOTS mark, logo and favicon, hand-drawn for KNOTS (apps/web/public/brand/README.md); the login theme's copies are the same files |
| `knots-demo-video` | AGPL-3.0-only | the repository's documentation | 1 files: the README's demo preview, recorded from the KNOTS web app with the fictional demo data (scripts/demo_video); silent. The narration of the WebM beside it (docs/media/knots-demo.webm, OS-015) is spoken by the voice LJSpeech (high) for Piper by Bryce Beattie, public domain, trained from scratch (no base checkpoint) on The LJ Speech Dataset 1.1, public domain; pronunciations from CMUdict (BSD-2-Clause); pinned with their sources in scripts/demo_video/voice.py |
| `knots-screenshots` | AGPL-3.0-only | the repository's documentation | 24 files: screenshots of the KNOTS web app with the fictional demo data (docs/design/workstation) |
| `login-font-atkinson-hyperlegible-next` | OFL-1.1 | the Keycloak login theme | 2 files: unmodified from @fontsource-variable/atkinson-hyperlegible-next 5.3.0, OFL.txt beside the files |
| `login-font-chivo` | OFL-1.1 | the Keycloak login theme | 2 files: unmodified from @fontsource-variable/chivo 5.3.0, OFL.txt beside the files |
| `login-font-chivo-mono` | OFL-1.1 | the Keycloak login theme | 2 files: unmodified from @fontsource-variable/chivo-mono 5.3.0, OFL.txt beside the files |

## The editor image's pinned inputs

| Input | Licence | Note |
|---|---|---|
| `anthropic.claude-code` | LicenseRef-Anthropic-Commercial-Terms | enabled: off until its switch |
| `code-server` | MIT | - |
| `ms-python.python` | MIT | enabled: on |
| `ms-toolsai.jupyter` | MIT | enabled: on |

## Images

Base images, OS packages and service images are separate programs: KNOTS runs them or runs beside them and never links them, so their licences do not reach KNOTS's code (aggregation). The GPL packages of the Debian and Alpine bases are of that kind too; a scan of a built image (syft, as `make images-sbom` runs it on the service images) lists them.

| Image or package | Kind | Licence | Used by | Note |
|---|---|---|---|---|
| `git` | OS package | GPL-2.0-only | infra/docker/backend.Dockerfile | Installed unmodified from Debian trixie by apt in the backend image; the flow repository sync (KN-014) runs it as a subprocess, never links it |
| `nginxinc/nginx-unprivileged:1.31.7-alpine` | base image | BSD-2-Clause | infra/docker/web.Dockerfile | nginx 1.31.7 on Alpine: Serves the built web bundle as static files; the configuration is a copied file, the program is unmodified |
| `python:3.13.18-slim-trixie` | base image | PSF-2.0 | infra/docker/backend.Dockerfile, infra/editor/Dockerfile, infra/editor/egress/Dockerfile, infra/notebooks/Dockerfile | CPython 3.13.18 on Debian trixie: The interpreter of the backend, editor, egress and notebook images, unmodified; its Debian packages are the base's own, aggregated in the image |
| `caddy:2.10.2-alpine` | service image | Apache-2.0 | the compose stacks | Caddy 2.10.2: The homelab kit's TLS reverse proxy (infra/homelab), reached only over HTTP(S); the Caddyfile is a mounted file, the image is unmodified |
| `postgres:16.14-alpine` | service image | PostgreSQL | the compose stacks | PostgreSQL 16.14: The database server (and the worker's scratch server scenario-db), reached only over the PostgreSQL protocol; the Alpine base's GPL packages are aggregated, not linked (ADR 0026 I2) |
| `quay.io/keycloak/keycloak:26.8.0` | service image | Apache-2.0 | the compose stacks | Keycloak 26.8.0: The demo's identity provider, reached only over OIDC and its admin REST API; the realm and the login theme are mounted files, the image is unmodified |
| `quay.io/openbao/openbao:2.7.2` | service image | MPL-2.0 | the compose stacks | OpenBao 2.7.2: The demo's optional secrets provider (FT-060), reached only over the Vault HTTP API; configuration and scripts are mounted files; its Alpine packages and Go modules outside the allowlist are recorded in its SBOM (ADR 0026 I2) |
