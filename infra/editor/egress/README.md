# The editor's egress proxy (NB-075, ADR 0022 E5)

The notebook editor has one network, `editor`, which is `internal: true` (NB-073), so nothing can leave it. With the `ai-assistant` switch on, Claude Code needs Anthropic's sign-in and API endpoints. This folder adds exactly one way out, and only to those hosts. It does not open the `editor` network.

```
editor ──(editor-egress, internal)──▶ egress ──(egress-out)──▶ api.anthropic.com, claude.ai, platform.claude.com :443
   └──(editor, internal)──▶ web
```

| File | What |
|---|---|
| `allowlist.toml` | **The reviewed list:** one `[[host]]` per host, each with why it is needed and its source in Claude Code's [network requirements](https://code.claude.com/docs/en/network-config#network-access-requirements). The comment at the top lists the hosts the docs name that are left out on purpose, and why |
| `egress_proxy.py` | The proxy, standard library only. `--check` lists the hosts; `sbom` writes the image's SBOM |
| `Dockerfile`, `build.sh` | The image `vibesoar-editor-egress:dev` (`KNOTS_EGRESS_IMAGE`), on the editor's pinned base `python:3.13.18-slim-trixie`, nothing installed, built with `--network=none`. The two files go through a `context` stage that runs `chmod -R u=rwX,go=rX` (AN-087), so the image builds on the legacy builder too (AN-095). `build.sh` writes `reports/sbom-editor-egress.cdx.json` |
| `compose.yml` | The switch: a compose overlay that adds the proxy, its two networks, and the editor's and API's switch settings |

## What the proxy allows

- `CONNECT <host>:443` only. A plain HTTP request is refused, so the proxy never sees a path, a header or a body. It does not terminate TLS: the editor talks TLS to Anthropic end to end, with no custom CA.
- `<host>` exactly as listed, case-insensitive. Never an IP literal, never a wildcard, never a suffix match (`api.anthropic.com.evil.example` is refused).
- Every address the name resolves to must be public. A name resolving to a private, loopback, link-local, shared or reserved address is refused, so DNS rebinding cannot reach the bank's network. The editor resolves no external name itself (`CLAUDE_CODE_PROXY_RESOLVES_HOSTS=1`).
- Limits: 128 tunnels at a time, 8 KiB of request head, 10 s to connect, and a tunnel closes after 15 minutes without a byte.

Everything else is refused with `403`. That covers `example.com`, `pypi.org`, Datadog, GitHub and npm, other ports and other methods.

**Logs:** one JSON line per tunnel, and one per refusal. Never a path, a header, a body or a client address (`tests/test_proxy.py` sends a marked path and a bearer token through a tunnel and looks for them in the log).

```json
{"event":"tunnel","host":"api.anthropic.com","sent":5120,"received":80431,"seconds":12.4}
{"event":"refused","host":"pypi.org","reason":"not_allowed"}
```

## The networks

| Network | Members | |
|---|---|---|
| `editor` (NB-073) | editor, web | internal |
| `editor-egress` | editor, egress | internal: the editor reaches the proxy and nothing else on it |
| `egress-out` | egress | the proxy's own way out; no other service joins it (test) |

PostgreSQL, the API, the worker (the broker), the mock world (the TEST tenant), Keycloak and the scenario database stay off all three networks. The live check on slot 3 confirms it.

**With the switch off** (no overlay), the editor has only its `editor` network, `KNOTS_EDITOR_AI_ASSISTANT=off`, and no `HTTPS_PROXY`. No proxy runs, so there is no route out at all.

**Air-gapped installs** leave the overlay out. The drafts then say `no_egress` if the switch is set on anyway.

## What a person in the editor can still do

The editor's terminal can reach the three hosts too, for example with the person's own API key. That is the same destination and the same data Claude Code already sends: whatever the person opens in the draft, which is synthetic by rule (ADR 0018). It cannot reach any other host.

## Run, check, SBOM

```sh
infra/editor/egress/build.sh
docker compose -f infra/docker-compose.yml -f infra/editor/egress/compose.yml --profile full --profile editor up -d
python3 -I infra/editor/egress/egress_proxy.py --allowlist infra/editor/egress/allowlist.toml --check
uv run pytest infra/editor/egress/tests
```

A new host is a change of `allowlist.toml` and a security review. If Claude Code's sign-in ever needs a host that is not Anthropic's, it is not added here: stop and ask.
