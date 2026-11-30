"""The mock world's own credentials in the development secrets files (demo only, NFR-08).

``vs-sim dev-secrets`` writes the connector tokens (``<id>/api-token``) into the
connectors' file, which the API, the worker and the scenario children read. This module
adds the mock world's two credentials, each where it belongs (LR-6):

- ``mock-world/scenario-token`` into the connectors' file: it creates TEST tenants and
  reaches only those, never PROD, so the scenario runs may hold it;
- ``mock-world/admin-token`` into a file of its own (``ADMIN_SECRETS_FILE``), mounted only
  for the mock world, the worker's canaries and the demo reset. An admin token found in the
  connectors' file (an older setup) is removed from it, and the admin file gets a fresh one:
  the old value was readable by every process of the stack.

The lakehouse principals' client secrets (LY-030, ``layers-databricks/api-token`` and
``databricks-lakehouse/api-token``) go into the connectors' file too, by
:func:`ensure_lakehouse_secrets`: the worker's adapter and connector read them there, like
every product token.

The demo deployment's conformance report key (LY-040, ``layers/conformance-report-hmac-key``,
``vibesoar_layers.conformance.key``) goes there too, by :func:`ensure_report_key`: ``vs-layers
conformance`` in the worker signs with it, and the API and the worker's loader verify with
it. It is never the audit checkpoint key.

Values are random, added only when missing, written atomically with mode 0600 in a
directory with mode 0700, and never printed.
"""

import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from pydantic import TypeAdapter, ValidationError

from vibesoar_connectors_mock.remote.wire import (
    ADMIN_TOKEN_REF,
    LAKEHOUSE_CREDENTIALS,
    SCENARIO_TOKEN_REF,
    token_ref,
)

TOKEN_BYTES = 32
REPORT_KEY_REF = "layers/conformance-report-hmac-key"
"""The conformance report key's reference (``vibesoar_layers.conformance.key.REPORT_KEY_REF``)."""
_FILE: TypeAdapter[dict[str, str]] = TypeAdapter(dict[str, str])


def _load(path: Path) -> dict[str, str]:
    """The file's values; a malformed file is refused without echoing its content."""
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    try:
        return _FILE.validate_python(json.loads(raw))
    except (json.JSONDecodeError, ValidationError):
        msg = f"{path} must be a JSON object of string values"
        raise ValueError(msg) from None


def _write(path: Path, values: dict[str, str]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(values, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def ensure_admin_token(path: Path) -> bool:
    """Add ``mock-world/admin-token`` to the admin file ``path`` if missing. Returns
    whether it was added. The admin file holds nothing else."""
    values = _load(path)
    if values.get(ADMIN_TOKEN_REF):
        return False
    values[ADMIN_TOKEN_REF] = secrets.token_urlsafe(TOKEN_BYTES)
    _write(path, values)
    return True


@dataclass(frozen=True)
class WorldSecrets:
    """What :func:`ensure_world_secrets` changed (references only, never values)."""

    admin_added: bool
    scenario_added: bool
    admin_removed_from_connectors: bool


def ensure_world_secrets(connectors: Path, admin: Path) -> WorldSecrets:
    """The scenario token in the connectors' file, the admin token in its own file, and
    no admin token in the connectors' file. A misplaced admin token is rotated: the old
    value was in a file every process of the stack reads."""
    if connectors.resolve() == admin.resolve():
        msg = "the admin token needs a file of its own, not the connectors' file"
        raise ValueError(msg)
    values = _load(connectors)
    misplaced = values.pop(ADMIN_TOKEN_REF, None) is not None
    added_scenario = not values.get(SCENARIO_TOKEN_REF)
    if added_scenario:
        values[SCENARIO_TOKEN_REF] = secrets.token_urlsafe(TOKEN_BYTES)
    if misplaced:
        _write(admin, {ADMIN_TOKEN_REF: secrets.token_urlsafe(TOKEN_BYTES)})
        added_admin = True
    else:
        added_admin = ensure_admin_token(admin)
    if misplaced or added_scenario:
        _write(connectors, values)
    return WorldSecrets(added_admin, added_scenario, misplaced)


def ensure_lakehouse_secrets(connectors: Path) -> list[str]:
    """Add each lakehouse principal's client secret (``<credential>/api-token``) to the
    connectors' file where it is missing. Returns the references added, never values."""
    values = _load(connectors)
    added = [
        token_ref(credential)
        for credential in sorted(LAKEHOUSE_CREDENTIALS)
        if not values.get(token_ref(credential))
    ]
    for ref in added:
        values[ref] = secrets.token_urlsafe(TOKEN_BYTES)
    if added:
        _write(connectors, values)
    return added


def ensure_report_key(connectors: Path) -> bool:
    """Add the demo's conformance report key to the connectors' file if missing. Returns
    whether it was added, never the value."""
    values = _load(connectors)
    if values.get(REPORT_KEY_REF):
        return False
    values[REPORT_KEY_REF] = secrets.token_urlsafe(TOKEN_BYTES)
    _write(connectors, values)
    return True
