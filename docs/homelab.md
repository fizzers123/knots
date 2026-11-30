# KNOTS on a homelab host

The KNOTS demo on one Linux machine with Docker, reached from the other machines of your home network over HTTPS. Caddy is the only service with a port on the host (80 and 443). Everything else (PostgreSQL, the API, the worker, the mock world, Keycloak's admin side) listens on the compose network only.

```
 browser ──https──▶ host:443  Caddy ──▶ web (static app)
                     │             └──▶ api      (/api, /readyz)
                     └─ auth name ──▶ keycloak  (realm vibesoar; no /admin, no master realm)
```

> **Demo only.** The bank, the people and the data are fictional. Every demo login has a generated password and a generated one-time code seed (`make homelab-init`); the seeds published with the realm export in `infra/keycloak/` never work on a homelab stack. Keep the stack on a trusted home network, or publish it only through your own TLS-terminating reverse proxy with an access list, as in section 11 ("Behind your own reverse proxy"). **No port forward to Caddy, no reverse tunnel.**

## 1. Requirements

| | Needed | Check |
|---|---|---|
| Linux, x86_64 | Kernel **5.13+ with Landlock active**, ABI 6 or later (the flow sandbox needs it) | `grep -w landlock /sys/kernel/security/lsm` prints a line; `make homelab-status` names the ABI (it asks the kernel itself where securityfs is not mounted, as on WSL) |
| Docker | Engine **24+** with Compose v2; buildx is not needed | `docker version`, `docker compose version` |
| Memory, disk | **8 GB RAM**, 15 GB free disk | `free -g`, `df -h` |
| Ports | **80 and 443** free on the host | `sudo ss -ltnp '( sport = :80 or sport = :443 )'` prints nothing |
| Tools | `git`, `make`, `curl`, `python3`, `openssl`, `certutil` | `sudo apt install git make curl python3 openssl libnss3-tools` |
| For the demo reset | `uv` and `pnpm` on `PATH` (`~/.local/bin`), as in `docs/runbook.md` section 1 | `uv --version`, `pnpm --version` |

**The image builds.** The backend and web images build through `docker compose build`, which brings BuildKit. The editor, its egress proxy and the notebooks image build with plain `docker build --network=none`. On a host without the buildx plugin, such as Ubuntu's `docker.io` package, that is Docker's legacy builder, so those Dockerfiles use no BuildKit-only syntax (no `COPY --chmod`, no `RUN --mount`, no heredocs, no `# syntax=`). Each copies its files into a build stage that runs `chmod -R u=rwX,go=rX`, and the image takes them from that stage (AN-095). `make homelab-build` checks this before it builds (`scripts/homelab/readable_context.py`), together with the file modes of the checkout (AN-087). Docker prints a deprecation notice for the legacy builder; the build goes on.

**Landlock not active?** Ubuntu 22.04+ and Fedora have it on. Elsewhere (Debian 12, for example), add it to the kernel's LSM list and reboot:

```sh
cat /sys/kernel/security/lsm          # e.g. lockdown,capability,yama,apparmor
sudo sed -i 's/^GRUB_CMDLINE_LINUX="/&lsm=landlock,lockdown,capability,yama,apparmor /' /etc/default/grub
sudo update-grub && sudo reboot       # keep the LSMs you saw above, landlock first
```

Without Landlock the stack runs, but every flow run and every notebook kernel fails (`SandboxUnavailable`, `kernel_unavailable:<id>`), the products are not read, and the reset's step `capabilities` does not finish.

## 2. Names (DNS)

The browsers use two names, by default `knots.home.arpa` (web app) and `auth.knots.home.arpa` (sign-in). Both must point to the host's LAN address, on **every client and on the host itself** (the reset's browser runs there).

- **Local DNS** (router, Pi-hole, AdGuard, Unbound): two A records to the host, for example `192.0.2.50`.
- **Or `/etc/hosts`** on each machine (`C:\Windows\System32\drivers\etc\hosts` on Windows):

  ```
  192.0.2.50  knots.home.arpa auth.knots.home.arpa
  ```

  On the host itself use `127.0.0.1` instead of the LAN address.

Other names: set `KNOTS_HOSTNAME` and `KNOTS_AUTH_HOSTNAME` in step 3 (the second must differ from the first). Public names (for example `knots-test.example` and `knots-test-auth.example` on your own domain) work behind your own reverse proxy (section 11): the visitors' DNS points to the proxy, and **this host still resolves both names to `127.0.0.1`** (`/etc/hosts`), because the reset's browser, `homelab-status` and `homelab-smoke` reach Caddy directly. Codes off (`make homelab-mfa-off`) is refused for public names.

## 3. First start

```sh
git clone <repository> knots && cd knots
export PATH="$HOME/.local/bin:$PATH"
make setup                      # uv and pnpm dependencies (the reset's tools and the operators)
make homelab-init               # infra/homelab/.env.homelab and every secret
```

`homelab-init` prints the generated secrets **once**, and only to a terminal: the PostgreSQL passwords, the Keycloak admin password, one password and one one-time code seed per demo user. When standard output is not a terminal (a deploy script, `nohup`, a pipe or a redirect into a log), it prints no value: it names each new secret (the key, or `demo user <login>` and `demo code <login>`) and the file below that holds it (AN-056, NFR-08). `SHOW_SECRETS=no make homelab-init` names them on a terminal too; `SHOW_SECRETS=yes` asks for the values and is refused (exit 2, nothing written) without a terminal, so a log never gets them. The values are in three files only you can read (mode 0600, git-ignored):

- `infra/homelab/.env.homelab`: the settings and the service secrets;
- `infra/homelab/secrets/demo-users.txt`: `<user> <password>` per demo person;
- `infra/homelab/secrets/demo-totp.txt`: `<user> <seed>` per demo person, the seed in base32 as an authenticator app takes it (HMAC-SHA1, 6 digits, 30 s). `make homelab-up` makes it the user's only one-time code in Keycloak, in place of the seed the realm export publishes.

To change a setting (names, ports, your own certificate, project name), edit `infra/homelab/.env.homelab` and run `make homelab-init` again: it keeps the secrets and recomputes the URLs. Then:

```sh
make homelab-build              # images knots-backend:homelab and knots-web:homelab (+ pulls postgres, keycloak, caddy)
make homelab-up                 # starts everything, waits for https://knots.home.arpa
make homelab-status             # Landlock, containers, ports, TLS, sign-in, forwarding, secrets: all "ok"
make homelab-reset CONFIRM=yes  # the live demo: history, stories, operators (about 15-20 minutes)
```

The reset is the same live reset as on a laptop (`docs/runbook.md` section 2.1): it seeds the history, plants every story into the mock world, lets the worker ingest and enrich it, and the Playwright operators work every story to its stage through `https://knots.home.arpa`, with the generated passwords and seeds (`KNOTS_DEMO_PASSWORDS_FILE`, `KNOTS_DEMO_TOTP_FILE`). `CONFIRM=yes` skips the question for the database name. It ends with `vs-audit verify` OK.

Check it end to end with a real browser (signs in as `rkeller`, shows that the published one-time code seed is refused and the generated one works, opens SEC-INC-48240 with its context, checks the cookie, the headers and the origin guard, signs out):

```sh
make homelab-smoke
make homelab-smoke SMOKE_VIA=192.0.2.40   # the same through your reverse proxy (section 11)
```

## 4. Trust the certificate

By default Caddy issues the certificates from its own CA, offline (`KNOTS_TLS=internal`). Export its root certificate and import it on every client once:

```sh
make homelab-ca                 # writes infra/homelab/knots-homelab-ca.crt and prints the steps per OS
```

Copy `knots-homelab-ca.crt` to the client and compare the SHA-256 fingerprint that `make homelab-ca` printed. The CA lives in the volume `caddy-data`: it stays the same across restarts, upgrades and `homelab-down` (only `PURGE=yes` deletes it).

**Your own certificate** (for example from your internal CA, valid for both names): put `fullchain.pem` and `privkey.pem` into `infra/homelab/certs/`, then set in `.env.homelab`:

```
KNOTS_TLS='/etc/caddy/certs/fullchain.pem /etc/caddy/certs/privkey.pem'
```

and run `make homelab-init homelab-up`.

## 5. Sign in

Open `https://knots.home.arpa`. Sign in with a demo user (`infra/keycloak/README.md` lists who is who: `rkeller` SOC L2, `msteiner` approver, `admin1` platform admin, ...) and the password from `infra/homelab/secrets/demo-users.txt`. One-time codes are on: add the user's seed from `infra/homelab/secrets/demo-totp.txt` (base32, HMAC-SHA1, 6 digits, 30 s) to an authenticator app; the published seeds of `infra/keycloak/README.md` do not work on a homelab stack (GP-008). The top bar says "DEMO" (and "Demo: no MFA" while `make homelab-mfa-off` is on).

**Sign out** goes straight to KNOTS's signed-out page, without a Keycloak page in between (GP-003). The API ends your KNOTS session, then ends the Keycloak single sign-on session itself, on the compose network (`keycloak:8080`, not through Caddy), with the session's refresh token. No token passes through the browser or appears in a URL, so none lands in the browser history or Caddy's log. The page says "Your single sign-on session has ended too", and the next sign-in asks for the password (and code) again.

If Keycloak cannot be reached or does not confirm within 3 s (`VIBESOAR_AUTH_IDP_LOGOUT_TIMEOUT_SECONDS`), your KNOTS session still ends, and the page says the single sign-on session may still be open: close all browser windows before you leave a shared machine. Each sign-out is one `auth.logout` audit record with `idpSessionEnded` true or false.

One-time codes off for a demo (password only, the step-up for privileged actions included):

```sh
make homelab-mfa-off            # Keycloak and the API; make homelab-mfa-on restores codes
```

`homelab-reset` needs codes on and refuses to run otherwise.

## 6. Day to day

| Task | Command |
|---|---|
| Status | `make homelab-status` |
| Stop (data kept) | `make homelab-down` |
| Start again | `make homelab-up` |
| Fresh demo | `make homelab-reset CONFIRM=yes` (`PLAY=no`: no operators; `FROM=<step>`, `ONLY=<step>` as in the runbook) |
| Backup | `make homelab-backup` → `var/homelab/backups/<UTC time>/` |
| A demo user's one-time code | `grep '^rkeller ' infra/homelab/secrets/demo-totp.txt` (base32 seed for the authenticator app) |
| Restore | `make homelab-restore BACKUP=var/homelab/backups/<UTC time>` (asks; `CONFIRM=yes`) |
| Keep a good state for demos | `make homelab-snapshot` → `var/homelab/snapshots/demo-ready/` (section 12) |
| That state back before a demo | `make homelab-demo-ready` (asks; `CONFIRM=yes`; section 12) |
| The breach demo, two days after a reset | `make homelab-demo-breaches` (section 12) |
| Logs | `docker compose -p knots-homelab logs -f api worker` |
| Everything away | `make homelab-down PURGE=yes` (containers, volumes, CA, the two images) |

The containers restart on their own after a reboot (`restart: unless-stopped`). The mock world keeps its world in memory: after a reboot or a restart of `mock-world`, plant it again with `make homelab-reset CONFIRM=yes ONLY=live`, or bring back the snapshot with it: `make homelab-demo-ready CONFIRM=yes` (section 12).

**Backup** saves the database (`pg_dump`), the stack's content repository (the volume `content-repo`, right after the dump) and its draft worktrees (the volume `editor-drafts`, right after that), the token volumes, Caddy's CA, the demo content repository `var/flows-repo`, the reset's live plan `var/live-plan.json` and copies of the three secret files, with checksums. It holds secrets: keep it like the env file. **Restore** checks the checksums, stops the apps, replaces the database and the volumes, plants the mock world again from the live plan while the apps are still stopped (section 12, "What a restore brings back"), starts the stack, runs `vs-audit verify` and compares the work items (their count, and the backup's own ones unchanged: state, priority, team, assignee, classification) and the audit chain head with the backup.

**The content repository comes back with the database** (NB-060b), on every installation and whatever `SECRETS` says: the API and the worker read notebooks, flows and scenarios from the volume `content-repo`, the database's versions name its commits, and a draft's submit commits only there, so a fetch from `var/flows-repo` would not give the same `main`. A backup made before NB-060b has no `volume-content-repo.tar.gz`: the restore then keeps the volume as it is and says so. To replace its `main` with the restored `var/flows-repo`'s (exact only when no draft was submitted since that reset; the fetch is described in runbook section 18):

```bash
KNOTS_CONTENT_FETCH=reset docker compose -p knots-homelab -f infra/docker-compose.yml \
  -f infra/homelab/docker-compose.homelab.yml --env-file infra/homelab/.env.homelab \
  --profile full run --rm -T -e KNOTS_CONTENT_FETCH content-repo
```

**The editor's drafts come back with the content repository** (NB-060c), on every installation and whatever `SECRETS` says. They are not disposable. A draft has no table: it is a branch of the content repository plus a worktree in the volume `editor-drafts` that the repository's worktree entries name. Its saved files exist only in that worktree until the submit, because saving writes nothing else. The database names no file of the volume, but the restored content repository does, so the two come back together. A restore never undoes a leaver's pending editor wipe: the tombstones in `.leavers/` of the volume stay, and the backup's are added. A backup made before NB-060c has no `volume-editor-drafts.tar.gz`. The restore then keeps the volume as it is and says so. A draft of the restored repository whose worktree is not there shows no saved files, and opening it again checks it out from its branch. What was saved in it is gone.

| Restore knob | Default | |
|---|---|---|
| `REPLANT=auto\|yes\|no` | `auto` | Plant every story's world into the mock world again; `auto`: when the backup has a live plan (every backup since GP-010). Needs `make setup` on this host, like the reset |
| `GAP=read\|skip` | `read` | `read`: the worker reads what the simulated sources published since the backup (nothing lost; new work items possible). `skip`: the sources' cursors start at the restore, as `homelab-demo-ready` does |
| `SECRETS=keep\|backup` | `keep` | Whose secrets, see below |

**Whose secrets.** The env file `infra/homelab/.env.homelab` (settings and service secrets) is **never** replaced by a restore. The installation is the compose project on its host name (`KNOTS_COMPOSE_PROJECT`, `KNOTS_HOSTNAME`, compared with the backup's copy of the env file):

| Secret | Restore of the same installation | Restore onto another installation | Another one with `SECRETS=backup` |
|---|---|---|---|
| Env file (PostgreSQL, Keycloak admin passwords, settings) | kept | kept | kept |
| Demo users' passwords and one-time code seeds (`demo-users.txt`, `demo-totp.txt`) | kept (never replaced) | kept | the backup's; the previous files stay as `<file>.before-restore-<UTC time>` (0600) |
| Token volumes (`dev-secrets`, `mock-world-admin`, `scenario-db-secrets`) and Caddy's CA (`caddy-data`) | the backup's (the same, unless a `PURGE=yes` came in between) | kept | the backup's |

**The insider case subject key** (`insider/subject-key`, AN-026) is in the `dev-secrets` volume: `make homelab-up` generates it there once (`vs-sim dev-secrets`, the volume's init service), mode 0600, never printed, never the value of a developer's stack, and keeps it on every later start. It is the HMAC key that tells Insider Risk "this subject has earlier cases": a restore onto another installation keeps that installation's key, so the backup's cases are no longer counted as earlier cases of new ones there (use `SECRETS=backup` to keep the count). `make homelab-check-secrets` checks that it is there (its length, never its value).

The database roles' passwords always come from this env file (`db-roles` runs after every restore; the dump has no roles). `make homelab-up` applies the demo users' files to Keycloak on every start, so the people's authenticator entries and passwords are whatever the kept files say. For a new host that should look like the old one: copy `env.homelab` to `infra/homelab/.env.homelab`, `demo-users.txt` and `demo-totp.txt` to `infra/homelab/secrets/` (mode 0600), then `make homelab-build homelab-up homelab-restore BACKUP=...` (it is then the same installation).

## 7. Upgrade

```sh
make homelab-backup
git pull
make homelab-init homelab-build homelab-up
make homelab-reset CONFIRM=yes  # when the release notes change the demo world or the schema
```

An upgrade run from a script (for example under `nohup`, its output in a log file) needs none of the values: `homelab-init` writes the new ones into the 0600 files and its log names only which ones are new. Read a new demo user's password or one-time code seed from `infra/homelab/secrets/demo-users.txt` or `demo-totp.txt` afterwards (sections 5 and 6), never from the log.

**Upgrading to AN-051 without a reset** (a shadow window is running, so the database stays): the PROD `compliance` version stays demo version 2, which has no `satisfiedByNotice`. After the upgrade, commit compliance demo version 3 (`config/compliance/demo-v3/` over demo version 2, as `scripts/demo_config.py` commits it), sync, deploy it to TEST as `admin1` with its justification, approve it as `sbrunner` and promote it as `admin2` (no shadow window for `compliance`). Until then a sent notice does not meet the data-subject clocks and such a breach cannot close (`deadline_open`); a breach opened while demo version 2 was in PROD stays so after the promotion too (both versions must mark the clock), and closes only with a submission for that clock; `docs/runbook.md`, "Upgrade step: the data-subject clocks as data". A `make homelab-reset` commits and promotes demo version 3 itself.

Keycloak re-imports the realm file when its container is recreated, and the init service `keycloak-homelab` sets the URLs, the code setting, the generated passwords and the generated one-time code seeds again on every `homelab-up` (a re-import brings the published seeds back for a moment; `homelab-up` replaces them before the API and Caddy start). The first `make homelab-init` of a release with seeds (GP-008) generates `demo-totp.txt`; `homelab-up` refuses to start without it. From then on a demo user's authenticator entry is the seed from that file: a code set up from `infra/keycloak/README.md`, or enrolled in Keycloak's account console, stops working at the next `homelab-up`.

**The notebook editor** (NB-073) is off by default, and a notebook's edit page then says so with this how-to (FT-001: the API reads the same switch). To turn it on, set `KNOTS_EDITOR=on` in `infra/homelab/.env.homelab`, pull its pinned base image once (the image build runs without network): `docker pull python:3.13.18-slim-trixie` (the pin is in `infra/editor/inputs.toml`), then `make homelab-build homelab-up`. The first build downloads code-server and the extensions once, each checked against its SHA-256 (`infra/editor/README.md`, "Offline"). No reset is needed. `make homelab-status` then shows "editor is healthy" and "editor is on its internal networks only".

Compose recreates Keycloak only when its image or settings change, not when the realm file changes. When an upgrade changes `infra/keycloak/import/` (for example from the tag `homelab-demo-2026-11-01` to role activation, which adds eligible roles), remove its container before `homelab-up`, which creates it again from the new realm file: `docker rm -f knots-homelab-keycloak-1` (the project name from `KNOTS_COMPOSE_PROJECT`). Otherwise the operators fail with "… is not eligible for …".

## 8. Without internet

On a machine with internet and the same checkout:

```sh
make homelab-init homelab-build homelab-export-images   # var/homelab/knots-images-homelab.tar.gz (+ .sha256)
```

Copy the archive, its `.sha256` and the checkout (with `make wheelhouse` and `docs/runbook.md` section 3 for the reset's tools) to the homelab host, then:

```sh
make homelab-import-images FILE=var/homelab/knots-images-homelab.tar.gz
make homelab-init homelab-up
```

The running stack makes no call to the internet (NFR-01): no CDN, no telemetry, the CA is local.

## 9. What is demo-only

- The realm "KNOTS (LOCAL DEV ONLY)"; the users exist only for the demo. Its published passwords and one-time code seeds are replaced on every `homelab-up` by the generated ones; the usernames stay public (`infra/keycloak/README.md`).
- The mock world, its tokens and its admin API; the scenario database.
- `make homelab-mfa-off` (password-only sign-in): the API's demo switch `VIBESOAR_AUTH_DEMO_PASSWORD_ONLY` with its acknowledgement `VIBESOAR_AUTH_DEMO_PASSWORD_ONLY_ACK=mfa-off-demo-only`, accepted only for demo host names (`*.home.arpa`, `*.localhost`, …), shown in `/readyz` and in the top bar. Sign-ins and step-ups are recorded as `demo-no-mfa`.
- During `homelab-reset` only: PostgreSQL and the mock world are reachable on `127.0.0.1` of the host while the reset runs (service `reset-tunnel`). The operators sign in with the generated passwords from `infra/homelab/secrets/demo-users.txt` (`KNOTS_DEMO_PASSWORDS_FILE`).

What is like production: TLS on the front door (NFR-09), the API in its `production` profile (strict database role check, HSTS, forwarding headers only from Caddy's address, allowed host and CORS origin only `https://knots.home.arpa`), the session cookie `__Host-` with Secure, HttpOnly and SameSite=Strict, the strict CSP, Keycloak's admin console and master realm closed on the front door, random secrets and one-time code seeds in 0600 files, and behind your own proxy the visitor's address in the audit trail and the rate limits (section 11).

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `make homelab-up`: `Pool overlaps with other one on this address space` | The edge network collides with one of yours. Pick another private /28 in `.env.homelab`: `KNOTS_EDGE_SUBNET=10.213.78.0/28`, `KNOTS_EDGE_RANGE=10.213.78.8/29`, `KNOTS_PROXY_IP=10.213.78.2`; `make homelab-init homelab-up` |
| `Bind for 0.0.0.0:443 failed: port is already allocated` | Another web server runs. Stop it, or set `KNOTS_HTTPS_PORT=8443` and `KNOTS_HTTP_PORT=8080`; the URLs become `https://knots.home.arpa:8443`. `make homelab-init homelab-up` |
| Browser: "Your connection is not private" | The CA is not trusted on that client (section 4), or the client cached an older CA after `PURGE=yes`: import the new `knots-homelab-ca.crt` |
| Browser cannot reach the name at all | DNS (section 2): `getent hosts knots.home.arpa` on Linux, `nslookup` on Windows. Firewall on the host: `sudo ufw allow 80,443/tcp` |
| Sign-in loops back to the Keycloak page, or `invalid redirect_uri` | The init service did not run with the current names: `make homelab-init homelab-up`, then `docker compose -p knots-homelab logs keycloak-homelab` |
| `mfa_required` after sign-in | Codes are off in Keycloak but on in the API (or the reverse): `make homelab-mfa-on` (or `-off`) |
| Sign-in "Invalid username or password" for every user | The passwords of `demo-users.txt` were not applied (for example a reset was killed hard): `make homelab-up`; `make homelab-status` shows "the last init set the generated passwords and one-time code seeds" |
| "Invalid authenticator code" | The authenticator app has the published seed of `infra/keycloak/README.md`, or an older one: add the user's seed from `infra/homelab/secrets/demo-totp.txt`. Check the phone's clock (30 s steps) |
| `make homelab-up` after an upgrade: `/readyz does not answer`; `/readyz` says `"config": "config_unavailable"` and the API logs `config.load_refused ... refusal=hash_mismatch check=not_the_shipped_baseline` | The database still holds an older release's config baseline (seen upgrading knots-prod from 2026-11-06 to 2026-11-12). Run the reset of section 7, which rebuilds the database with this release's baseline: `make homelab-reset CONFIRM=yes` |
| `make homelab-up`: `no demo users' one-time code seeds` | A checkout from before GP-008: `make homelab-init` (keeps every other secret), then `make homelab-up` |
| Any homelab command: `required variable VIBESOAR_WORKER_DB_PASSWORD is missing a value: run make homelab-init` | A checkout from before FT-081 (the worker's own database login, `vibesoar_worker`): `make homelab-init` (generates its password, keeps every other secret), then `make homelab-up` |
| `make homelab-status`: `the newest sign-in came from <address>: the proxy, Caddy or the gateway, not the visitor` | Behind your own proxy, Caddy does not see the proxy's own address: section 11, "Which address Caddy sees" |
| Every visitor gets `429 rate_limited` at sign-in, or the audit trail shows the proxy's address for everybody | A reverse proxy in front without `KNOTS_UPSTREAM_PROXY`: section 11 |
| Account locked after failed codes | Keycloak's brute-force protection (5 failures). Wait 15 minutes, or `docker compose -p knots-homelab restart keycloak` and `make homelab-up` (the realm is re-imported only on recreate) |
| Flow runs fail with `SandboxUnavailable` | Landlock is not active (section 1); `make homelab-status` says so |
| `make homelab-reset`: `... does not resolve on this host` | Add both names to `/etc/hosts` of the host with `127.0.0.1` (section 2) |
| `make homelab-reset`: `certutil is missing` | `sudo apt install libnss3-tools` (the operators' Chromium reads the CA from `~/.pki/nssdb`) |
| Reset prints "the capabilities demo setup did not finish" or "the Silver record and Gold notebooks are not all in PROD" | Read the lines above it (ids and reason codes); then `make homelab-reset CONFIRM=yes FROM=capabilities` (or `FROM=finish`). Without Landlock it cannot finish (section 1) |
| `make homelab-reset` fails in step `live` or `play` | Read the named story in `var/live-plan.json` and `var/demo-play-report.json`; run the rest again: `make homelab-reset CONFIRM=yes FROM=live` (or `FROM=play`) |
| Incidents without endpoint or network context after a reboot | The mock world is in memory: `make homelab-reset CONFIRM=yes ONLY=live` |
| `make homelab-snapshot`: `no finished live demo to keep` or `<ticket>: failed` | The last reset did not finish: `make homelab-reset CONFIRM=yes FROM=live` (or a full reset), then snapshot again. The old snapshot is unchanged |
| `make homelab-snapshot`: `a canary run is in flight after three tries` | A canary takes up to 3 minutes; run it again a few minutes later |
| `make homelab-demo-ready`: `the snapshot's work items changed since the start` | Something changed a work item of the snapshot right after the start (a person signed in and worked, or the worker): run `make homelab-demo-ready CONFIRM=yes` again; if it repeats, read `docker compose -p <project> logs worker` |
| `make homelab-demo-ready` fails in the replant (`vs-stories: ...`) | The mock world or the tunnel; the message names the story. `make homelab-status`, then run it again |
| `api` keeps restarting | `docker compose -p knots-homelab logs api`: a refused setting names itself (for example a database role check after a manual role change: `make homelab-restore` or `make homelab-reset`) |

Everything about the reset itself, the stories and the operators: `docs/runbook.md` section 2.1 and `e2e/operators/README.md`.

## 11. Behind your own reverse proxy

To show the demo outside your home network, publish it through a reverse proxy you already run (nginx proxy manager, Traefik, HAProxy, ...), for example only while you present it, and only to the countries or addresses that need it. The proxy terminates TLS with its own certificate on public names and forwards to Caddy over TLS; Caddy keeps its own certificate (internal CA or yours) towards the proxy.

```
 visitor ──https──▶ your proxy (public names, real certificate, access list)
                       └──https──▶ host:443  Caddy ──▶ web, api, keycloak (as above)
 this host (reset, status, smoke) ─────▶ 127.0.0.1:443  Caddy
```

**1. Names.** Two public names, both to the proxy, for example `knots-test.example` and `knots-test-auth.example`. On this host both point to `127.0.0.1` (`/etc/hosts`, section 2). Set them in `.env.homelab`:

```
KNOTS_HOSTNAME=knots-test.example
KNOTS_AUTH_HOSTNAME=knots-test-auth.example
KNOTS_UPSTREAM_PROXY=192.0.2.40       # the proxy's address as Caddy sees it
```

and run `make homelab-init homelab-up`. Keep `KNOTS_HTTPS_PORT=443`: the browsers use the URLs without a port, and Caddy builds every URL from that port. `KNOTS_MFA=off` is refused for public names, in `homelab-init` and in the API.

**2. The proxy.** One proxy host per name, both to `https://<this host>:443`, with:

- the `Host` header passed on unchanged (the name the visitor used);
- **SNI** towards Caddy with that name, or Caddy cannot choose its certificate. nginx and nginx proxy manager ("Advanced" of the proxy host):

  ```nginx
  proxy_ssl_server_name on;
  proxy_ssl_name $host;
  ```

- `X-Forwarded-For` appended (`$proxy_add_x_forwarded_for`, nginx proxy manager's default);
- websockets and caching not needed; HTTP to HTTPS redirect on the proxy;
- an access list or a geo restriction, and the proxy host disabled when there is no demo.

The proxy does not need to trust Caddy's internal CA. To check Caddy's certificate as well, give the proxy `knots-homelab-ca.crt` (`make homelab-ca`): `proxy_ssl_trusted_certificate /data/knots-homelab-ca.crt; proxy_ssl_verify on;`.

**3. What `KNOTS_UPSTREAM_PROXY` does.** Empty (the default), Caddy believes no forwarding header: behind a proxy, the API and Keycloak then see the proxy's address for every visitor, so one visitor's failed sign-ins rate-limit everyone, and the audit trail records the proxy as the source of every action. With the proxy's address (or several, separated by commas; narrow networks down to /24 allowed):

- Caddy believes `X-Forwarded-For` from those addresses only (`trusted_proxies`), strictly: the visitor is the first address from the right that is not the proxy, so an `X-Forwarded-For` the visitor wrote themselves never counts;
- Caddy passes exactly that one address on to the API, the web app and Keycloak (`X-Forwarded-For`), with its own scheme and host (`X-Forwarded-Proto`, `X-Forwarded-Host`), never the chain or headers the proxy passed along;
- the API (`VIBESOAR_TRUSTED_PROXIES`) and Keycloak (`KC_PROXY_TRUSTED_ADDRESSES`) still trust Caddy's address only: they get the visitor's address through Caddy, and nothing else can reach them;
- a request straight to Caddy (from this host or any other machine of the LAN) keeps its own address, whatever headers it brings.

`homelab-init` refuses an entry that would trust too much: a name, loopback, Caddy itself, Docker's gateway of the edge network or the containers' range (`KNOTS_EDGE_RANGE`), or a network wider than /24 (IPv6 /64).

**4. Which address Caddy sees.** On a Linux host, Docker forwards a connection from another machine with its source address, so Caddy sees the proxy's LAN address: that is the value for `KNOTS_UPSTREAM_PROXY`. Check it after the first sign-in through the proxy: `make homelab-status` prints, under "forwarding", the address of the newest sign-in in the audit trail, and warns when it is the proxy, Caddy or Docker's gateway. If Docker's userland proxy handles the connection (Docker Desktop, some IPv6 setups), every connection comes from Docker's gateway and Caddy cannot tell the proxy from anyone else: run the proxy in front of a native Docker engine, or on the same host on the edge network with a fixed address of its own (as the test's stand-in does, `scripts/homelab/tests/standin-proxy.sh`).

**5. Check it.**

```sh
make homelab-status                           # "upstream proxy: Caddy believes X-Forwarded-For from ... only"
make homelab-smoke SMOKE_VIA=192.0.2.40     # the browser through the proxy, with the public names
```

With a site file (section 15), `make homelab-smoke` takes `SMOKE_VIA` from its `KNOTS_SITE_PROXY`; `make homelab-smoke SMOKE_VIA=` then smokes Caddy directly, and any explicit `SMOKE_VIA` wins. `make homelab-demo-ready` always smokes directly unless you pass `SMOKE_VIA`: the proxy is off between demos.

`SMOKE_VIA=<address>[:<port>]` sends the smoke's browser and its own requests to the proxy instead of to `127.0.0.1`, with the names in TLS and `Host`; `SMOKE_VIA_CA=<file>` trusts a proxy certificate that is not in the system store. `SMOKE_FORWARDED_FOR=198.51.100.7` adds a forged `X-Forwarded-For` to every request: the audit records of that sign-in still show the visitor (`make homelab-status`).

**What stays demo-only on public names:** the fictional bank and people, the mock world, the public usernames, Keycloak's brute-force protection per user (anyone who can reach the sign-in page can lock a demo user out for 15 minutes with 5 wrong passwords: keep the access list tight), Keycloak's account console (a signed-in demo user can change their own password or one-time code until the next `homelab-up`), and everything in section 9. The remaining risks are in `docs/threat-model.md`, section 13.

## 12. Before a demo

A live reset takes 15 to 20 minutes. Do it the day before, keep the result as a **snapshot**, and bring that state back in a few minutes right before the demo, with the same passwords and one-time code seeds (they are never part of a restore of the same installation, section 6).

```sh
make homelab-snapshot             # after a good reset: var/homelab/snapshots/demo-ready/
make homelab-demo-ready           # before the demo: restore, mock world, status, smoke, "ready in ..." (asks; CONFIRM=yes)
```

`SNAPSHOT=<name>` keeps and restores other snapshots next to `demo-ready` (for example one per customer story).

**A shadow window needs 24 hours and 1000 decisions.** A version of the access rules in TEST is promoted only after its shadow window against PROD has completed, and a window completes once it holds both `VIBESOAR_CONFIG_SHADOW_MIN_HOURS` (24) and `VIBESOAR_CONFIG_SHADOW_MIN_DECISIONS` (1000): every access decision the API makes while the version is in TEST counts once. An idle homelab makes few of them (on knots-test the window of C14 had counted 193 decisions after 27 hours), so the hours pass but the window does not close. Give it the decisions of a working day with read traffic, without changing anything:

```sh
make homelab-traffic ROUNDS=<n>   # every demo person reads their queues, work items, feed, reports and menu pages (default 1)
```

It works against the stack as it runs, from any newer checkout: no upgrade, no restart, nothing reset, so the running window goes on. It signs in with this installation's passwords and one-time code seeds (by their paths, never printed) and trusts Caddy's certificate as `homelab-reset` does. Before and after, it prints each running shadow evaluation (its id, the decisions it has counted, its hours) and the gate's shadow check; a guard fails the run on any request that is not a read (apart from the sign-in and the role activation), and the audit check fails it on any record of its people other than sign-ins, role activations and reads. One round adds at least 250 decisions and takes about 3 to 4 minutes (measured on an e2e stack, AN-053: 247 decisions, 4576 requests, 13 people; the other 7 demo people read too once the operators know their logins), so `ROUNDS=4` brings a window from nothing to 1000 and `ROUNDS=5` leaves a margin. Run it any time inside the 24 hours; the window closes at the first count after both are reached, and `config.op.ts` can promote C14 then. Only the API's `authorize()` decisions count: work items and their lists are filtered by row-level security and are not decided again, so most decisions come from the other pages of each person's sidebar. `e2e/operators/README.md` ("Read traffic for the shadow windows") has the details.

**The breach demo needs two more days** (AN-015, `docs/demo-script.md` add-on K). The breach rules (rbac demo version 3) come after the demo change C14, and each waits for its own shadow window (24 hours and 1000 decisions): at least 48 hours after a reset, and only with the decisions, so run `make homelab-traffic` in each window. Play C14 (`config.op.ts`) once its window has passed, then `make homelab-demo-breaches` once the breach rules' window has passed (it reports the hours still needed and changes nothing before), and take the snapshot after that: `homelab-demo-ready` then restores the breach demo in a few minutes.

```sh
make homelab-demo-breaches        # the breach rules into PROD (after C14 and their window), then the live breach stories
```

`make homelab-demo-breaches` (AN-067) is `make demo-breaches` on this stack. Its host tools (`scripts/demo_config.py --breach-rules` and `--breach-stories`) reach PostgreSQL only through the reset tunnel, so it opens the tunnel as `homelab-reset` does (127.0.0.1:`KNOTS_RESET_PG_PORT`, the env file's `VIBESOAR_DATABASE_URL`) and removes it on every exit, also after a failure. It gives the operators what `homelab-reset` gives them: Caddy's root certificate (curl, Node and Chromium in `$KNOTS_PKI_HOME/.pki/nssdb`), the demo passwords and one-time code seeds by their paths (never printed), the stack's URL, and `DEMO_CONTENT_PUSH`, the push of admin1's commit into the stack's content repository with each overlay of `DEMO_COMPOSE_OVERLAY` as its own `-f`. It refuses to start, before the tunnel opens, when a name does not resolve on this host or a secrets file is missing. Plain `make demo-breaches` on the homelab host fails at its first step: without the tunnel, nothing on the host reaches PostgreSQL.

Only `homelab-reset`, the replant of `homelab-restore` and `homelab-demo-ready`, and `homelab-demo-breaches` reach PostgreSQL or the mock world from the host, all through the tunnel. Backup, restore, snapshot and status use `psql` and `pg_dump` inside the `postgres` container, and `homelab-traffic` and `homelab-smoke` use HTTPS through Caddy only. `config.op.ts` (C14) talks to the API only. Two operators have no homelab target: `connectors.op.ts` reaches the mock world from the host (`e2e/src/changes.ts`, with its admin token file), and `make demo-showcase` needs no database but pushes its commits with `DEMO_CONTENT_PUSH` (or `DEMO_ENV_FILE` and `DEMO_COMPOSE_OVERLAY`), which only the homelab targets set.

**The day before**

1. `make homelab-reset CONFIRM=yes` (15 to 20 minutes), then `make homelab-status` and `make homelab-smoke`: everything "ok".
2. Look at what you will show (sign in, open the stories of your script), but change nothing: what you change goes into the snapshot.
3. `make homelab-snapshot`. It refuses a stack that fails `homelab-status`, a reset whose live plan did not finish or has a failed item, and an audit chain that does not verify. It stops the worker for the backup, after the canary run in flight (if any) has ended, so the snapshot holds no half-done job. The new snapshot is written next to the old one, checked (checksums, every archive read to the end of its gzip stream, nothing missing that the checksums name and no file a backup does not have, the dump's table of contents, the plan), and only then replaces it: a failed snapshot leaves the previous one as it was.

**15 minutes before**

1. `make homelab-demo-ready CONFIRM=yes`. It prints `ready: https://<name> from the snapshot demo-ready (taken <time>) in <minutes>` and the time of each part: under 2 minutes on the kit's test machine (below); `make homelab-reset` takes 13 to 20.
2. Your proxy (section 11): the access list or geo restriction on, the proxy hosts enabled.
3. Sign in once in each demo window (`docs/customer-demos.md`, "Before every demo"), with the codes from `infra/homelab/secrets/demo-totp.txt`.

**After the demo**

Nothing to clean up: the next `make homelab-demo-ready` restores the snapshot again, whatever was done in the demo. Disable the proxy hosts if the demo was public.

### What it does

`make homelab-demo-ready` is `make homelab-restore BACKUP=var/homelab/snapshots/demo-ready REPLANT=yes GAP=skip SECRETS=keep`, then `make homelab-status`, `make homelab-smoke` and a last check. Measured on the kit's test machine (WSL 2, other stacks running, 26 stories, 133 work items, a 3.6 MB snapshot): **1 min 35 s, 1 min 39 s and 1 min 36 s** in three runs, against 13 minutes for the reset. Most of it is the start of the stack.

| Step | What | Time |
|---|---|---|
| Stop | The apps (Caddy, API, worker, writers, reconciler); PostgreSQL, Keycloak and the mock world keep running | seconds |
| Database and volumes | `pg_restore` of the snapshot's dump, the content repository and the editor's drafts, the token volumes and Caddy's CA, the flows repository, the reset's live plan `var/live-plan.json`, the login roles | 16 to 19 s |
| **Mock world** | Planted again while the apps are still stopped (below) | 5 s |
| Signal sources | Their cursors start now (`GAP=skip`): what the simulated sources published since the snapshot is not read, so no work item appears that the snapshot does not have | instant |
| Start | `make homelab-up`: the worker with canaries on, Keycloak with this installation's passwords and seeds | 50 to 53 s |
| Checks | `vs-audit verify`; the snapshot's audit records are the start of the chain (same hash at its head); its work items are all there and unchanged (a digest of id, state, priority, team, assignee and classification of each); `homelab-status`; `homelab-smoke`; the digest once more | about 15 s (smoke 5 to 7 s) |

**The mock world** keeps its products in memory, so a restore of the database alone would leave the incidents' products (endpoints, mails, firewall logs, sign-ins, findings) as the last demo left them. The restore runs the live step of the reset again (`scripts/homelab/replant.sh`: `scripts/demo_reset.sh --only live` without operators, through the reset tunnel), with the snapshot's live plan:

- the mock world's PROD tenant is reset (inventory baseline), then every story's world is planted at its time from the plan, in plan order (26 stories): the products' records and timelines of each incident, hunt, problem and vulnerability;
- every work item of the plan exists, so nothing is opened, no number is set and no signal is planted again; each item's signals, context sections and system note references are checked against the database;
- at the end the tenant is reset with live background signals and every story's world is planted once more (as at the end of a reset);
- the worker is still stopped meanwhile, so enrichment, the intake, canaries and the sweeps never see a half-planted or an old world.

Not replanted: what people's actions changed in the simulated products after the reset (for example the isolation of the SEC-INC-48240 host or a firewall block run by the operators). The work items keep their action runs, notes and context sections. Checked on the test machine: after a restore onto a mock world that had been restarted (back to its start-up baseline, as after a reboot), enriching SEC-INC-48213 and SEC-INC-48240 (whose host the operators isolated and whose address they blocked) again gave exactly the snapshot's sections, apart from their fetch times.

**What stays as it was in the snapshot, and what not**

- The same: every work item, comment, approval, action run, context section, reporting clock and audit record of the snapshot; the flows repository and every flow's PROD version; the passwords, the one-time code seeds and Caddy's CA (this installation's).
- Not frozen: time. Ages, SLA clocks and reporting deadlines have run on since the snapshot, so take it the day before, not a week before. Canary runs, UEBA scores and live background signals go on from the restore, as after a reset.
- Sessions: everybody signs in again.


## 13. An internal product as a connector instance

The demo's connectors call the mock world only. To connect one to a real product on your LAN (for example `taxii-cti` to an OpenCTI behind a TLS proxy whose certificate a homelab CA signed, AN-037), four settings in `infra/homelab/.env.homelab` carry it to the API and the worker. Without them nothing changes: the allowlist stays `mock-world` and the compose project is rendered exactly as before.

| Setting | What | Default |
|---|---|---|
| `KNOTS_CONNECTOR_EGRESS_ALLOWLIST` | Exact host names the connectors may call, comma-separated (`VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST`, ADR 0018 CG2). Stricter than in production: no address, network, `.suffix` or wildcard, no compose service but `mock-world`, not KNOTS's own names | `mock-world` |
| `KNOTS_CONNECTOR_EGRESS_DENIED` | Further networks no connector reaches (CIDRs), for example this host's management LAN. The edge network (`KNOTS_EDGE_SUBNET`) is always denied; `make homelab-init` writes both into `KNOTS_CONNECTOR_EGRESS_DENIED_NETWORKS` (`VIBESOAR_CONNECTOR_EGRESS_DENIED`, the runbook's production rule) | empty |
| `KNOTS_CONNECTOR_CA_FILE` | The CA bundle (PEM, CA certificates only) of the product's certificate: a **file name** in `infra/homelab/connector-ca/`, mounted read-only at `/run/knots/connector-ca/` (`VIBESOAR_CONNECTOR_CA_FILE`). Trusted besides the public CAs, for connector egress only | empty |
| `KNOTS_CONNECTOR_HOST` | Only if the product's name has no DNS record Docker resolves: one host entry `<name>=<address>` for the API and the worker. The name must be on the allowlist; the address must not be loopback, link-local, multicast or in a denied network | empty |

**Add an internal product**, for example `cti.knots-test.example`:

1. **DNS name.** Give the product (or its TLS proxy) a name with an **A record** in your LAN's DNS, the one this host uses (`getent hosts cti.knots-test.example` on the host). Docker's resolver forwards to the host's resolvers, so the containers see the same record. The product's certificate must name it (`subjectAltName`). Only if there is no DNS record: `KNOTS_CONNECTOR_HOST=cti.knots-test.example=<LAN address>`.
2. **Allowlist.** `KNOTS_CONNECTOR_EGRESS_ALLOWLIST=mock-world,cti.knots-test.example` (keep `mock-world`: the other connectors of the demo use it).
3. **CA.** Copy the CA certificate that signed the product's certificate (the root, and the intermediates if the proxy does not send them) into `infra/homelab/connector-ca/`, for example `knots-test-ca.pem`, mode `0644` (it is public; the containers' user must read it). Never a private key: `make homelab-init` refuses a file with one, and the API and the worker refuse to start with it. Set `KNOTS_CONNECTOR_CA_FILE=knots-test-ca.pem`.
4. **Apply.** `make homelab-init` (checks the four settings) and `make homelab-up`. The API's and the worker's start log name the CA by fingerprint (`connector CA file loaded`, `sha256:...`; compare with `openssl x509 -in infra/homelab/connector-ca/knots-test-ca.pem -noout -fingerprint -sha256`). A file that is not a CA bundle stops both with its reason code (`VIBESOAR_CONNECTOR_CA_FILE refused: connector_ca_not_a_ca`; the codes are in the runbook, section 15).
5. **Secret reference.** The product's credential goes into the secrets provider under a reference that names the connector (`taxii-cti/<name>`, CON1; the homelab's provider is the dev secrets file in the `dev-secrets` volume: add the entry atomically, mode 0600, owner 10001; `make homelab-up` keeps existing entries). Use a new name rather than the mock world's `taxii-cti/api-token`. For `taxii-cti`, the four settings of section 14 do this, and steps 5 and 6, on every reset.
6. **The instance.** The base URL, the instance's attributes and the secret reference are a `connectors` version, promoted with the owner's approval (ADR 0018, `config/connectors/README.md`); the egress settings above only allow it.

`make homelab-reset` recreates the API and the worker with the same overlays. Rotating the CA: put the new file next to the old one (the directory is mounted, not the file), point `KNOTS_CONNECTOR_CA_FILE` at it, `make homelab-init` and `make homelab-up`; both CAs may sit in one bundle during the change. The CA file widens trust for **connector egress only**: not for Keycloak, the secrets provider (`VIBESOAR_SECRETS_CA_FILE`) or the browsers.

**What the homelab cannot deny.** The mock world shares the compose network with PostgreSQL and Keycloak, so that network cannot be denied while the mock world is an instance. The allowlist's names-only rule keeps connectors off it (`postgres`, `keycloak` and addresses are refused); the second layer, a firewall for the containers' egress, is the runbook's (section 15).

## 14. The homelab's CTI source: an external TAXII server

Every `make homelab-reset` rebuilds the database and promotes the demo's `connectors` version, whose `taxii-cti` instance is the mock world's `cti-mock`, so a `taxii-cti` wired to a real server by hand is gone after the next upgrade. Four settings in `infra/homelab/.env.homelab` make the reset itself read an external TAXII 2.1 server (AN-039). **All four or none**; empty (the default), the reset is exactly as before: the same commits, versions and promotions, and no token is placed. `make demo-reset` on a laptop and the e2e stacks never read them.

| Setting | What |
|---|---|
| `KNOTS_CTI_TAXII_URL` | The server's API root, `https://<name>:<port>/<api root>/` (https, a lower-case DNS name, the port, plain path segments, the closing slash; no credentials, query or dot segment). The name must be on `KNOTS_CONNECTOR_EGRESS_ALLOWLIST` (section 13) |
| `KNOTS_CTI_READ_COLLECTION` | The id of the collection KNOTS reads: one plain path segment |
| `KNOTS_CTI_INSTANCE_ID` | The name of the source in Silver, the graph (`cti.<id>`) and the advisories: a lower-case slug of 3 to 40 characters, never `cti-mock`, no connector id and no KNOTS secret namespace. Its secret reference is `taxii-cti/<id>/api-token` |
| `KNOTS_CTI_TOKEN_FILE` | A **file name** in `infra/homelab/secrets/` holding the reader's token: the bare token on one line (an optional trailing newline, no `KEY=`), yours, mode `0600`. Never the token itself |

`make homelab-init` refuses a partial set, a name not on the allowlist, a URL that is not an API root, a collection id that is not one plain segment, a reserved instance id and a token file that others can read or that is not one bare token, each with a reason code (`cti_token_empty`, `cti_token_multiline`, `cti_token_whitespace`, `cti_token_invalid`, `cti_token_readable_by_others`, `cti_token_not_yours`, `cti_token_not_a_file`, `cti_token_missing`, `cti_token_too_large`). It reads the token file to check it and never prints it.

**What the reset does with them**

1. **The token** (before the first step): the settings are checked again (`make homelab-init`'s rules), then the one-shot service `dev-secrets`, the secrets volume's own writer, runs `scripts/homelab/cti_secret.py` (mounted read-only) with the token file **on stdin**: one entry `taxii-cti/<id>/api-token` in the dev secrets file, the other entries kept, the file replaced atomically with mode 0600 and the containers' user as owner. The token is never an argument, an environment variable or a line of output. The mock world's `taxii-cti/api-token` is never touched.
2. **Step `capabilities`**: one more commit by `admin1` lays the root-relative notebook version (`content-versions/detection-taxii-cti-any-root/`, AN-038) over `capabilities/detection/`. After the live flows, both Bronze notebooks (`bronze-taxii-cti`, `-requests`) run the request notebooks' life cycle with the worker's jobs in process: unit tests, replay and the TEST pipeline at the mock world's OpenCTI-like tenant, deploy to TEST by `admin1` with the justification, the generated checks and author scenarios, the owner approval by `sbrunner` where the gate asks for it, the promotion by `admin2` when the gate allows it.
3. **Step `config`**: demo version 2 of `connectors` is generated from the shipped one: the `taxii-cti` block replaced by the external instance (the API root as `endpoint.url`, `instanceId`, `readCollections`, `advisoryCollections` the same collection, `defaultClassification: confidential`, the reference `taxii-cti/<id>/api-token`) and the `taxii-cti-publish` block removed (no sightings go to an external server). Every other block is the shipped one byte for byte; the version is compiled with the domain's guardrails before it is committed. It is staged as today (TEST by `admin1`, owner approval by `sbrunner`) and promoted by `admin2` **only when both root-relative notebooks run in PROD**: version 1's paths at the external URL would only be refused there. Otherwise it stays approved in TEST and the step reports it.

> **The read shadow across the endpoint change (AN-039, AN-048).** Both Bronze notebooks pass TEST (the worker's test jobs, the generated checks and the author scenarios at the mock world's OpenCTI-like tenant) and wait in TEST with `shadow:shadow_insufficient`: the read shadow (ADR 0018 K7) reads the candidate on PROD's instance, where version 1 reads the mock world's paths and the root-relative version the instance's API root, so on one endpoint one of the two is always refused. The reset stops there and reports it; nothing is waived automatically. Since AN-048 an operator may end it with the **audited waiver** (ADR 0018, amendment of 2026-11-20), in the web (Platform › Capabilities › Detection › the notebook › the TEST card's "Read shadow waiver") or through the routes, for `bronze-taxii-cti` and then `bronze-taxii-cti-requests`:
>
> 1. **Request** as `admin1` (who deployed them; any platform admin may): "Request a waiver…" with a reason (20 to 2000 characters, Markdown; name the bank change and that TEST passed at the OpenCTI-like root). The window shows "API root and instance changed" (version 1's `/taxii/api1` against the version's empty base path, the mock world against the `connectors` version in TEST).
> 2. **Approve** as `admin2` with a note: not `admin1` (the author, the deployer and the requester).
> 3. **Promote** as `admin2` (never the requester): the gate shows the shadow as "read shadow waived, requested by admin1, approved by admin2"; the owner approval by `sbrunner` where the gate asks for it.
> 4. Then promote the external `connectors` version that the step `config` left approved in TEST (`admin2`, `config.op.ts` or the Configuration page). Until it is in PROD, the root-relative notebooks read at the mock world's root and are refused: run steps 3 and 4 back to back.
>
> A new deployment, a change of PROD or of the `connectors` version in TEST voids the waiver (`shadow_waiver_stale`): request a new one. Every request and decision is one audit record (`notebook.shadow_waiver_requested`, `notebook.shadow_waiver_decided`) and shows in the version's evidence.

**On the test host, knots-test** (OpenCTI on the host itself behind a TLS proxy, no DNS record for its name). The two values in angle brackets are the installation's own: they go into the host's untracked `infra/homelab/.env.homelab`, and the owner keeps them in the site file (section 15, `KNOTS_SITE_TEST_ADDRESS`, `KNOTS_SITE_TEST_CTI_COLLECTION`):

```sh
KNOTS_CONNECTOR_EGRESS_ALLOWLIST=mock-world,cti.knots-test.example
KNOTS_CONNECTOR_CA_FILE=knots-test-ca.pem            # infra/homelab/connector-ca/, 0644
KNOTS_CONNECTOR_HOST=cti.knots-test.example=<the test host's LAN address>
KNOTS_CTI_TAXII_URL=https://cti.knots-test.example:9443/taxii2/root/
KNOTS_CTI_READ_COLLECTION=<the collection's id>
KNOTS_CTI_INSTANCE_ID=cti-opencti
KNOTS_CTI_TOKEN_FILE=cti-opencti.token               # infra/homelab/secrets/, 0600
```

The collection's id is the one OpenCTI shows under Data, Data sharing, TAXII collections: the last path segment of the collection's URL (`.../taxii2/root/collections/<id>/`). Then `make homelab-init`, `make homelab-up` and `make homelab-reset CONFIRM=yes`. Switching back: empty the four settings and reset again (the old token entry stays in the secrets volume until `make homelab-down PURGE=yes`; remove it there if the server's token is revoked).

## 15. The site file: your own values, never in the repository

Everything that belongs to your own installation and not to KNOTS (your hosts' addresses, your public names and domain, your proxy, your users, your git server) lives in one untracked file, `infra/site/site.env`, never in a tracked file (OS-002). It is git-ignored, and it must be yours only:

```sh
cp infra/site/site.env.example infra/site/site.env && chmod 600 infra/site/site.env
python3 -I scripts/homelab/site_file.py check     # names every key of the example the file lacks
```

`infra/site/site.env.example` documents every key with placeholders (documentation addresses, `.example` names). One `KEY=VALUE` per line, unquoted, no spaces; an empty value means "none", and every key stays in the file, so a reader tells a forgotten key from an empty one. A reader that needs a key the file lacks stops with the key's name. Messages name the file, the key and the line, never a value. The guide calls the two hosts knots-test (the test host) and knots-prod (the production host); the site file's `KNOTS_SITE_TEST_*` and `KNOTS_SITE_PROD_*` keys say which machines they are.

| Key | What | Where it is used |
|---|---|---|
| `KNOTS_SITE_GIT_HOST`, `KNOTS_SITE_GIT_USER`, `KNOTS_SITE_GIT_ORIGIN` | Your git server, your login there, the `origin` remote's URL | the orchestration scripts (`scripts/orchestration/`) |
| `KNOTS_SITE_DOMAIN`, `KNOTS_SITE_PUBLIC_ADDRESS` | The public names' domain and the address they resolve to | the scan of tracked files |
| `KNOTS_SITE_PROXY` | Your reverse proxy's LAN address (section 11) | `make homelab-smoke`'s default `SMOKE_VIA`; each host's `KNOTS_UPSTREAM_PROXY` |
| `KNOTS_SITE_LAN_RANGE`, `KNOTS_SITE_LAN_DOMAIN` | Your LAN (CIDR) and its DNS domain | the scan of tracked files |
| `KNOTS_SITE_REMOTE_USER`, `KNOTS_SITE_CHECKOUT` | The user on the hosts and the checkout's absolute path there | the orchestration scripts |
| `KNOTS_SITE_LOCAL_USERS` | Your user names on the machines you build on, comma-separated | the scan of tracked files (they show up in paths) |
| `KNOTS_SITE_TEST_ADDRESS`, `KNOTS_SITE_PROD_ADDRESS` | Each host's LAN address | the test host's `KNOTS_CONNECTOR_HOST` (section 14) |
| `KNOTS_SITE_TEST_REMOTE`, `KNOTS_SITE_PROD_REMOTE` | The bare repository on each host, as `git push` takes it | the orchestration scripts |
| `KNOTS_SITE_TEST_HOSTNAME`, `KNOTS_SITE_TEST_AUTH_HOSTNAME`, `KNOTS_SITE_PROD_HOSTNAME`, `KNOTS_SITE_PROD_AUTH_HOSTNAME` | Each host's two public names | each host's `KNOTS_HOSTNAME` and `KNOTS_AUTH_HOSTNAME` |
| `KNOTS_SITE_TEST_CTI_COLLECTION` | The TAXII collection the test host's OpenCTI serves | the test host's `KNOTS_CTI_READ_COLLECTION` (section 14) |
| `KNOTS_SITE_PUBLIC_KEYS` | The keys whose values you made public on purpose, comma-separated (empty: none) | the scans of tracked files (VL-11 and `test_site.py`) skip exactly their values |

`SITE_ENV=<file>` points the homelab targets at another site file. Without a site file nothing changes: `make homelab-smoke` smokes Caddy directly, as on a stranger's checkout. `make -n homelab-smoke` prints the `SMOKE_VIA` it would use.

**What each host needs.** Nothing new. The deploy works as in section 7: each host's checkout keeps its own untracked `infra/homelab/.env.homelab` (its public names, `KNOTS_UPSTREAM_PROXY`, the CTI settings of section 14) and `infra/homelab/secrets/`, which `make homelab-init` keeps on every run. The site file stays on the machine you build and deploy from. Copy it to a host's checkout (`infra/site/site.env`, mode 0600) only if `make homelab-smoke` there should default to the proxy.

**The check.** `scripts/homelab/tests/test_site.py` (in `make homelab-test`) checks that every `KNOTS_SITE_*` key a tracked file names is in the example, and that the example holds placeholders only. With your site file in place, it also checks that no tracked file holds one of its values (a word match per value, and any address inside `KNOTS_SITE_LAN_RANGE`), and reports the key, the file and the line, never the value.
