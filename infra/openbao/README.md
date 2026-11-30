# OpenBao in the demo stack (FT-060 step 2, ADR 0026)

OpenBao 2.7.2, the open-source fork of HashiCorp Vault (MPL-2.0), as the worker's connector secrets provider (`VIBESOAR_SECRETS_PROVIDER=vault`, `vibesoar_connector_sdk.secret_stores.vault`). **Opt-in and demo only**: without the two settings below the stack is unchanged and the worker reads the dev secrets file. The procedures (bootstrap, rotation, the outage, break glass) and what a bank runs instead are in [`docs/runbook.md` section 8.4](../../docs/runbook.md#84-secrets-provider-vault-openbao-or-azure-key-vault-ft-060).

```sh
# .env, or the env file of an isolated stack: both lines
KNOTS_OPENBAO=full            # openbao and openbao-bootstrap join the compose profile "full"
KNOTS_SECRETS_PROVIDER=vault  # the worker reads its connector secrets from OpenBao
make demo-reset CONFIRM=yes
```

| File | What |
|---|---|
| `openbao.hcl` | The server: integrated storage (raft) in the volume `openbao-data`, a static auto-unseal key, plain HTTP on the compose network (no published port), an audit device on standard output, no UI, no telemetry; and the one-time self-initialisation (KV v2 at `secret/`, AppRole, the two policies and roles) with a root token that OpenBao revokes afterwards |
| `knots-worker.hcl` | The worker's policy: `read` on `secret/data/knots/*`, nothing else |
| `knots-seeder.hcl` | The demo bootstrap's policy: write the connector secrets, read the worker's role id, issue and destroy its secret ids |
| `start.sh` | The service's entrypoint (as root): on the first start the seal key (`openbao-seal`) and the bootstrap role's secret id (`openbao-seeder`), 0400, owner `openbao`; on a later start it refuses to make new ones. Then the image's own entrypoint, which drops to the user `openbao` |
| `openbao_bootstrap.py` | The one-shot `openbao-bootstrap` (backend image, every `up`): the dev file's `<connector id>/api-token` entries into `secret/knots/<connector id>` (a new version only on change), the worker's role id and secret id into `openbao-approle` (0400, uid 10001, read-only in the worker), a check that the worker's grant reads and cannot write. Names and counts only on its output. `KNOTS_OPENBAO_ROTATE_SECRET_ID=1` rotates the worker's secret id |
| `tests/` | The bootstrap against a fake OpenBao, the compose wiring, the configuration and policies, `start.sh` in temporary folders. No container: the live proof is FT-060 step B on an isolated stack |

The image is used unmodified, pinned by version and digest, and listed in `licenses-allowlist.toml` `[images]` (ADR 0026 I2, I4); `make images-sbom` writes its CycloneDX SBOM. The API stays on the dev file in the demo (`vibesoar_api.demo` reads it, and the mock world checks the same values). Not in the homelab kit yet: on a host reached over the network the listener needs TLS first (NFR-09).
