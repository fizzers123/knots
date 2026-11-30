# e2e stacks

Two ways to run the demo on its own database, never on the developer's `vibesoar` one.

| File | What it does |
|---|---|
| `docker-compose.e2e.yml` | Points the app containers of the developer's stack at another database on the same server (`E2E_DB`). It recreates the developer's containers. See `e2e/README.md` |
| `docker-compose.isolated.yml` | A second stack next to the developer's (LV-020): its own compose project, volumes, network, images (`:e2e`) and host ports. Nothing of the developer's stack is touched |

## The isolated stack

```sh
cp e2e/stack/isolated.env.example var/isolated.env   # database URL on 127.0.0.1:55433
export COMPOSE_PROJECT_NAME=knots-e2e DEMO_COMPOSE_OVERLAY=e2e/stack/docker-compose.isolated.yml \
  DEMO_ENV_FILE=var/isolated.env DEMO_API_URL=http://127.0.0.1:18000 \
  DEMO_MOCK_WORLD_URL=http://127.0.0.1:18010
docker compose -f infra/docker-compose.yml -f "$DEMO_COMPOSE_OVERLAY" --env-file "$DEMO_ENV_FILE" \
  --profile full build migrate web                    # vibesoar-backend:e2e, vibesoar-web:e2e
VIBESOAR_DATABASE_URL=$(grep '^VIBESOAR_DATABASE_URL=' var/isolated.env | cut -d= -f2-) \
  make demo-reset CONFIRM=yes                         # the live reset, docs/runbook.md 2.1
docker compose -f infra/docker-compose.yml -f "$DEMO_COMPOSE_OVERLAY" --env-file "$DEMO_ENV_FILE" \
  --profile full down -v                              # tear it down, volumes included
```

Ports: PostgreSQL 55433, Keycloak 18080, API 18000, worker 18001, mock world 18010, web 14173 (`E2E_PORT_*`). The `VIBESOAR_DATABASE_URL` of the shell wins over the env file, so set it as above (or leave it unset).

### Signing in on the isolated stack (LV-022)

The realm export names the developer's ports (callback `http://127.0.0.1:8000/api/v1/auth/callback`). The overlay therefore:

- runs the one-shot `keycloak-isolated` (`keycloak-isolated.sh`, kcadm against the stack's own Keycloak, idempotent on every `up`): the client `vibesoar` gets this stack's callback `http://127.0.0.1:18000/api/v1/auth/callback` and post-logout URI `http://127.0.0.1:14173/`; the API waits for it;
- gives the API this stack's issuer (`VIBESOAR_OIDC_ISSUER=http://127.0.0.1:18080/realms/vibesoar`, Keycloak's `KC_HOSTNAME`) and callback (`VIBESOAR_OIDC_REDIRECT_URI`).

Sign in at `http://127.0.0.1:18000/api/v1/auth/login?returnTo=/`; KNOTS opens on `http://127.0.0.1:14173`. One-time codes are on (the realm's default); for codes off set `VIBESOAR_KC_OTP_REQUIREMENT=DISABLED` and `VIBESOAR_AUTH_LOCAL_DEV_SKIP_MFA=true` in the env file before the first `up` (as `make dev-mfa-off` does). The Playwright operators (`e2e/operators/`) need the two URLs:

```sh
export E2E_WEB_URL=http://127.0.0.1:14173 E2E_API_URL=http://127.0.0.1:18000
make demo-reset CONFIRM=yes        # with the variables above: reset, operator turns, demo-play
make demo-play                     # again: skips every step already done
make demo-showcase                 # docs/demo-script.md, add-on D
```

Both stacks put their session cookie on `127.0.0.1`; use separate browser profiles for the developer's stack and this one.

### The e2e suite on the isolated stack (LV-030)

The order of the CI job `e2e:demo`: the live world with the operators, the suite, then demo-play once more on top of it (0 failed steps). One-time codes on (the suite signs in with TOTP). Not `PLAY=no`: the suite needs the operator items (docs/runbook.md 2.1).

```sh
export E2E_WEB_URL=http://127.0.0.1:14173 E2E_API_URL=http://127.0.0.1:18000 \
  E2E_KEYCLOAK_URL=http://127.0.0.1:18080 \
  VIBESOAR_DATABASE_URL=$(grep '^VIBESOAR_DATABASE_URL=' var/isolated.env | cut -d= -f2-)
make demo-reset CONFIRM=yes           # with the variables of "The isolated stack" above
make e2e                              # 09-audit runs vs-audit against VIBESOAR_DATABASE_URL
make demo-play                        # again: 0 failed steps; blocked ones are product rules
```

`08-layers` (LY-040) needs the worker on the image variant with the Databricks adapter: build it next to the others and start the stack with `KNOTS_WORKER_VARIANT=-lakehouse` (the overlay's worker image is `vibesoar-backend:${E2E_IMAGE_TAG}${KNOTS_WORKER_VARIANT}`), and name the worker for the spec:

```sh
docker build -q -f infra/docker/backend.Dockerfile --build-arg KNOTS_LAKEHOUSE=1 -t vibesoar-backend:e2e-lakehouse .
export KNOTS_WORKER_VARIANT=-lakehouse E2E_WORKER_CONTAINER=knots-e2e-worker-1
```

`13-config` promotes the demo change C14 after its shadow evaluation: the env file sets the shortest one the settings allow (`VIBESOAR_CONFIG_SHADOW_MIN_HOURS=1`, `VIBESOAR_CONFIG_SHADOW_MIN_DECISIONS=1`, as `isolated.env.example`; compose passes them to the API and the worker), and the spec waits until an hour after the reset deployed it.

Never run two of these at the same time: on a loaded machine Playwright and Vitest time out and report false failures.

### OpenBao on the isolated stack (FT-060)

The worker can read its connector secrets from OpenBao instead of the dev file (`infra/openbao/README.md`, `docs/runbook.md` section 8.4). Put both lines into the stack's env file (they are in `isolated.env.example`, commented out) before the `up` or the reset:

```sh
KNOTS_OPENBAO=full
KNOTS_SECRETS_PROVIDER=vault
```

`openbao` keeps its pinned image and publishes no port; `openbao-bootstrap` runs on this stack's backend image (`vibesoar-backend:${E2E_IMAGE_TAG}`). Its volumes belong to the compose project, so `down -v` removes OpenBao's storage, seal key and AppRole files with the rest.
