# KNOTS GAPS: summary of the run (2026-11-01)

The fourth run, after VibeSOAR, KNOTS and KNOTS LIVE. It took over from the laptop session on a new PC, closed the seven open gaps of the LIVE final run, added five issues the user asked for during the day, and deployed to the test host. The plan is [GAPS_BACKLOG.md](GAPS_BACKLOG.md), the run state [GAPS_PROGRESS.md](GAPS_PROGRESS.md). Everything is merged on `main`: 55 commits, 174 files from 956fa62.

## Environment (new PC)

| Item | Result |
|---|---|
| Toolchain | uv 0.13.6 and pnpm 12.13.0 installed into `~/.local/bin` (pnpm fetches Node 22.23.3) |
| Kernel | Updated by the user: the flow sandbox needs Landlock ABI 6, which the old kernel lacked |
| Docker | Set up by the user |
| `make check` | 14 min on a quiet machine (laptop: 22), 20 to 25 min with four agents |
| VMs | knots-test `<KNOTS_SITE_TEST_ADDRESS>`, knots-prod `<KNOTS_SITE_PROD_ADDRESS>`, with the deploy's prerequisites installed on both. The hypervisor's CPU setting changed by the user (the Keycloak image needs x86-64-v2) |
| Public names | The user's reverse proxy (`<KNOTS_SITE_PROXY>`) in front of both VMs: `<KNOTS_SITE_TEST_HOSTNAME>`, `<KNOTS_SITE_TEST_AUTH_HOSTNAME>` (and the same for prod) |

## What was built

| Issue | What you get |
|---|---|
| GP-001 Rule #88 provenance | The network enrichment writes one system note per effective rule with provenance ("SMB to FS-ZH01 allowed by rule #88, created by FW-REQ-31402"), idempotent per ticket and rule. Demo A step 3 works again; FS-ZH01 is in the affected hosts |
| GP-002 Back to the list | Returns to the exact list with its filters (the router moved its location before the list unmounted) |
| GP-003 Sign out | No Keycloak question: the API ends the SSO session on the back channel with its refresh token; no token in any URL; with Keycloak down the page says the SSO session may still be open (RA-17) |
| GP-004 Advisory vulnerabilities | A sweep requests missing prioritisation decisions once enrichment settled; the flow reads Tenable's field names (it had never decided a live vulnerability); with no host known the due date follows the severity. SEC-VUL-48254 is now critical, 7 days |
| GP-005 FINMA submissions | The cause was the web rail: the card unmounted when the submission met the urgent deadline. It stays open now |
| GP-006 Canary items | Readable, read only, for activated SOC leads and auditors; never platform admins (deviation from the default, accepted); the rule rests on facts KNOTS sets (LT-C6) |
| GP-007 UEBA Entra | An on-premises-only account (`da-ops-07`) correctly answered 404 and degraded the whole source; Entra is asked only for accounts it holds |
| GP-008 Homelab on public names | Fresh one-time code seeds per installation (published ones refused); `KNOTS_UPSTREAM_PROXY` so the audit and Keycloak record the real client address through the reverse proxy and Caddy; codes cannot be switched off on public names; auth audit records carry the client address; threat model HL-1 to HL-8 |
| GP-009 SOC reads firewall tickets | Decided by the user ("no security by obscurity"): SOC roles read every firewall request, change and recertification, read only; identity requests keep the need-to-know trail (KT-V5) |
| GP-010 Demo snapshot | `make homelab-snapshot` and `make homelab-demo-ready`: the demo state back in about 2 minutes instead of a 15-minute reset, secrets untouched |
| GP-011 Admin → Topology | The live star of the pitch: 19 products around KNOTS with live state, calls, signals, actions, flows and canaries; totals that show the scale; "It is real" live strip; "Simulated" notice. Counts across row level security come from a `SECURITY DEFINER` function (`topology_counts()`, migration 0018) |
| GP-012 Design | ADR 0017 (proposed) and [CONFIG_BACKLOG.md](../config/CONFIG_BACKLOG.md): configuration as versioned content, RBAC first, 17 guardrails in code, 14 decisions for the user |
| Test fixes | The firewall step-up fixture expired on slow runs; the scratch-sweep test collided between parallel runs. Both fixed at the cause |

## Proof

| Where | Result |
|---|---|
| `make check` on `main` | Passes (ae49c9e: 7311 Python, 1797 Vitest, 47 of 47 scenarios, 14.4 min; every later merge checked by `merge.sh`; GP-011's branch: 7921 Python, 1587 + 242 Vitest) |
| e2e, isolated stack, first final run (62e8e8c) | **68 of 69** (was 60 of 68): the only failure was the new "Keycloak stopped" sign-out test (intermittent on Docker); demo-play afterwards 0 failed |
| `make demo-showcase` (fresh reset) | Passed in 11 min: broken commit fails its scenario, the gate refuses; the fix passes; shadow run `changed: title`; promoted; canary green |
| e2e, second final run (3e787fb, everything) | **69 of 70**: the only failure was the keyboard shortcut test of 01-demo, which passed 3 of 3 alone (a timing flake under load); the sign-out "Keycloak stopped" test passed this time; demo-play 0 failed |
| knots-test (3e787fb) | Reset 41 of 41 verified, demo-play 0 failed, audit OK; snapshot; `demo-ready` 1 min 56 s (proven on afd5f2d); smoke 21 of 21 direct, 20 of 20 through the reverse proxy; the audit records the real client address through the reverse proxy; secrets unchanged across init, build, up, reset and restore |
| knots-prod | Deployed from tag **`knots-gaps-2026-11-01`** (3e787fb) with the user's OK, own names (`<KNOTS_SITE_PROD_HOSTNAME>`, `<KNOTS_SITE_PROD_AUTH_HOSTNAME>`), upstream proxy `<KNOTS_SITE_PROXY>` and its own passwords and seeds: reset 924 s, 41 of 41 verified, demo-play 0 failed, audit OK 918; snapshot `demo-ready`; smoke 21 of 21 direct and 20 of 20 through the reverse proxy; the newest sign-in recorded from the client (`<KNOTS_SITE_PROD_ADDRESS>`), not the proxy |

## Decisions taken today

- G2 back-channel sign-out instead of `id_token_hint` in the browser.
- G3 canary items: SOC lead and auditor read, platform admin not (agent's proposal, accepted).
- GP-009: SOC reads every firewall ticket (user).
- GP-011: no scope switch in the API; counts through a `SECURITY DEFINER` function; the M6 security test gets one exact exception (the full policy definition asserted), not a wider role list.
- knots-prod waits for GP-009 (user).

## Open

- **For the user:** the 14 decisions of ADR 0017 (C1 to C14 in `CONFIG_BACKLOG.md`); GitLab credentials (pushing `main` asks for a username; read works); optionally install Chromium's three missing system libraries on the PC (the agents extracted the packages into the scratchpad without installing them).
- **Follow-ups:**
  - two intermittent e2e tests on Docker: "Keycloak stopped" (sign-out) and the keyboard shortcuts of 01-demo (both pass alone; the product paths are proven);
  - the web shows the comment composer to readers who may not comment (403);
  - the CMDB enrichment flow cannot see `cid` hosts (E-Banking), so their services are not linked;
  - Keycloak's account page is reachable on the front door (HL-5), and anyone can lock a demo user by name (HL-4: keep the reverse proxy's access list tight during demos);
  - need-to-know grants are never handed out, and team membership has two sources (ADR 0017 findings).

## Before a demo (both VMs)

```sh
ssh knots-prod   # or knots-test
cd ~/knots && export PATH=$HOME/.local/bin:$PATH
make homelab-demo-ready CONFIRM=yes   # about 2 minutes back to the snapshot taken tonight
```

Sign-in details per user: `grep -h '^<user> ' infra/homelab/secrets/demo-users.txt infra/homelab/secrets/demo-totp.txt` (the seed is base32, SHA-1, 6 digits, 30 s). knots-test and knots-prod have different secrets. Keep the reverse proxy's access list tight during a demo (HL-4).
