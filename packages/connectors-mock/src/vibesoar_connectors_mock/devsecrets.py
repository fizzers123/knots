"""Local development tokens for the mock connectors (demo only, NFR-08).

Every mock authenticates the way its real product would: it asks the secrets provider for
``<connector id>/api-token`` on each call (``MockConnector._enter``). In the demo that
provider is ``DevFileSecretsProvider`` over a git-ignored JSON file. :func:`ensure_dev_secrets`
adds a random token for every mock that has none and keeps every existing entry (for
example ``audit/checkpoint-hmac-key``), so ``make setup`` and the compose init service can
run it as often as they like. The tokens are generated on the machine, never stored in the
repository, and protect nothing but the mocks.

The same command adds KNOTS's own local keys (:data:`LOCAL_KEY_REFS`, AN-026: the insider
case subject key), each a random value generated on the machine, so a fresh stack (the
compose init service ``dev-secrets``, also on the homelab) can open an insider case.

The mock world's own credentials are not written here: ``vs-mockworld dev-secrets`` adds
the scenario token to this file and the admin token to a file of its own, which the API and
the scenario children never read (LR-6).
"""

import json
import os
import secrets
from pathlib import Path

from pydantic import TypeAdapter, ValidationError

from vibesoar_connectors_mock.sources.mock import SOURCE_CLASSES
from vibesoar_connectors_mock.suite import MOCK_CLASSES

REFERENCE_SUFFIX = "api-token"
"""The secret reference is `<connector id>/api-token` (a name, not a value)."""
ADMIN_TOKEN_REF = "mock-world/admin-token"  # noqa: S105 - a reference name, not a value
"""The mock world's admin API token (``vibesoar_connectors_mock.remote.wire``)."""
TOKEN_BYTES = 32
_FILE: TypeAdapter[dict[str, str]] = TypeAdapter(dict[str, str])


def mock_connector_ids() -> list[str]:
    """Every mock connector id: the action and context mocks and the signal sources.

    ``defender-office`` is both an action mock and a source; it has one token.
    """
    return sorted({cls.connector_id for cls in (*MOCK_CLASSES, *SOURCE_CLASSES)})


def mock_token_refs() -> list[str]:
    """The secret references the mocks read, for example ``fortigate/api-token``."""
    return [f"{connector_id}/{REFERENCE_SUFFIX}" for connector_id in mock_connector_ids()]


def _load(path: Path) -> dict[str, str]:
    """Read the secrets file. A malformed file is refused without echoing its content,
    which holds secrets."""
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    try:
        return _FILE.validate_python(json.loads(raw))
    except (json.JSONDecodeError, ValidationError):
        msg = f"{path} must be a JSON object of string values"
        raise ValueError(msg) from None


def ensure_dev_secrets(path: Path) -> list[str]:
    """Add a fresh random token for each mock reference missing in ``path``.

    Returns the references added (never values). The file is written atomically with mode
    0600 in a directory with mode 0700; existing entries are kept unchanged. The mock
    world's admin token is never added: it has a file of its own (LR-6).
    """
    return _ensure(path, mock_token_refs())


LOCAL_KEY_REFS: tuple[str, ...] = ("insider/subject-key",)
"""KNOTS's own keys that a local or demo stack reads through the same secrets provider:
``insider/subject-key``, the HMAC key of an insider case's subject (ADR 0029 IR4,
``vibesoar_api.insider_cases.subject_key``, at least 32 characters; AN-026). Each stack
generates its own value on its own machine (the compose init service ``dev-secrets``, on
the homelab too), so no two stacks share one and none is in the repository."""


def ensure_local_keys(path: Path) -> list[str]:
    """Add a fresh random key for each of :data:`LOCAL_KEY_REFS` missing in ``path``, as
    :func:`ensure_dev_secrets` adds the tokens. Returns the references added."""
    return _ensure(path, list(LOCAL_KEY_REFS))


def _ensure(path: Path, wanted: list[str]) -> list[str]:
    values = _load(path)
    missing = [ref for ref in wanted if not values.get(ref)]
    if not missing:
        return []
    for ref in missing:
        values[ref] = secrets.token_urlsafe(TOKEN_BYTES)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(values, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return missing


SCENARIO_DB_REFS = ("scenario-db/password", "scenario-db/superuser-password")
"""The scenario server's two local-dev-only passwords (LR-8): the worker's ``CREATEDB``
login, and the server's bootstrap superuser, which no service ever gets."""


def ensure_scenario_db_secrets(directory: Path) -> list[str]:
    """Generate the scenario server's passwords into ``directory`` (demo only, LR-8).

    ``secrets.json`` holds them for the dev secrets provider (the worker reads
    ``scenario-db/password`` through it); ``password`` and ``superuser-password`` hold the
    same values as plain files for the PostgreSQL container's start script. Existing
    values are kept. Every file is mode 0600, the directory 0700. Returns the references
    added (never values)."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    store = directory / "secrets.json"
    values = _load(store)
    missing = [ref for ref in SCENARIO_DB_REFS if not values.get(ref)]
    for ref in missing:
        values[ref] = secrets.token_urlsafe(TOKEN_BYTES)
    files = {
        store: json.dumps(values, indent=2, sort_keys=True) + "\n",
        directory / "password": values[SCENARIO_DB_REFS[0]],
        directory / "superuser-password": values[SCENARIO_DB_REFS[1]],
    }
    for path, text in files.items():
        tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
            os.replace(tmp, path)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    return missing
