"""Bootstrap of OpenBao for the KNOTS demo (FT-060 step 2): demo only, idempotent.

The compose one-shot service ``openbao-bootstrap`` runs it in the backend image on every
``up``, after ``openbao`` is healthy and ``dev-secrets`` has written the development tokens.
OpenBao configured itself on its first start (``openbao.hcl``: KV v2 at ``secret/``,
AppRole, the policies ``knots-worker`` and ``knots-seeder``, their roles). This script:

1. waits until OpenBao is initialised, unsealed and active;
2. logs in as the demo's bootstrap role ``knots-seeder`` (its secret id from the file
   ``start.sh`` generated);
3. writes every connector token of the development secrets file (``<connector id>/api-token``)
   into ``secret/knots/<connector id>``, a new KV version only where a value changed; the
   other entries of the file (the mock world's scenario token, signing keys) stay out;
4. hands the worker its AppRole credential as two files, role id and secret id (mode 0400,
   the worker's user): a secret id that still logs in is kept, unless ``--rotate-secret-id``
   asks for a new one, in which case the old one is destroyed once the new file is in place;
5. checks the worker's grant with those files: it reads a seeded path and is refused a write;
6. revokes its own tokens.

It prints steps, names and counts, never a value, a token or a response body.

    python -I /opt/knots-openbao/openbao_bootstrap.py --addr http://openbao:8200 \\
        --dev-secrets /run/vibesoar/secrets/dev-secrets.json \\
        --seeder-secret-id-file /run/openbao/seeder/secret-id --approle-dir /run/vibesoar/openbao
"""

import argparse
import json
import os
import secrets
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import httpx
from pydantic import BaseModel, ConfigDict, Field, JsonValue, SecretStr, ValidationError

TOKEN_SUFFIX: Final = "/api-token"  # noqa: S105 - a reference suffix, not a value
"""The connectors' secret references: ``<connector id>/api-token``."""
TOKEN_KEY: Final = "api-token"  # noqa: S105 - a key name, not a value
CONNECTOR_ID: Final = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
MAX_CONNECTOR_ID: Final = 63
SEEDER_ROLE_ID: Final = "knots-seeder"
WORKER_ROLE: Final = "knots-worker"
WRITE_PROBE: Final = "_bootstrap-write-probe"
"""The path the worker's grant must be refused a write on (never created)."""
TIMEOUT_SECONDS: Final = 10.0


class BootstrapError(RuntimeError):
    """A step failed; the message names the step and the HTTP status, never a value."""


class _Health(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    initialized: bool
    sealed: bool
    standby: bool = False


class _AuthBody(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    client_token: SecretStr = Field(min_length=8, max_length=4096)


class _Login(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    auth: _AuthBody


class _KvBody(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    data: dict[str, JsonValue] | None


class _KvRead(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    data: _KvBody


class _RoleIdBody(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    role_id: SecretStr = Field(min_length=1, max_length=4096)


class _RoleId(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    data: _RoleIdBody


class _SecretIdBody(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    secret_id: SecretStr = Field(min_length=8, max_length=4096)


class _SecretId(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    data: _SecretIdBody


Sleep = Callable[[float], None]
Clock = Callable[[], float]
Say = Callable[[str], None]


class OpenBao:
    """The few OpenBao HTTP calls of the bootstrap. Errors carry the step and status only."""

    def __init__(self, client: httpx.Client) -> None:
        self._http = client

    def send(
        self,
        step: str,
        method: str,
        path: str,
        *,
        token: SecretStr | None = None,
        body: Mapping[str, JsonValue] | None = None,
    ) -> httpx.Response:
        headers = {"X-Vault-Request": "true"}
        if token is not None:
            headers["X-Vault-Token"] = token.get_secret_value()
        try:
            return self._http.request(method, f"/v1/{path}", headers=headers, json=body)
        except httpx.HTTPError as error:
            msg = f"{step}: {type(error).__name__}"
            raise BootstrapError(msg) from None

    def expect(
        self,
        step: str,
        method: str,
        path: str,
        *,
        token: SecretStr | None = None,
        body: Mapping[str, JsonValue] | None = None,
        ok: tuple[int, ...] = (200, 204),
    ) -> httpx.Response:
        answer = self.send(step, method, path, token=token, body=body)
        if answer.status_code not in ok:
            msg = f"{step}: HTTP {answer.status_code}"
            raise BootstrapError(msg)
        return answer

    def login(self, step: str, role_id: SecretStr, secret_id: SecretStr) -> SecretStr | None:
        """The token, or ``None`` when OpenBao refused the pair (HTTP 400)."""
        answer = self.send(
            step,
            "POST",
            "auth/approle/login",
            body={
                "role_id": role_id.get_secret_value(),
                "secret_id": secret_id.get_secret_value(),
            },
        )
        if answer.status_code == 400:
            return None
        if answer.status_code != 200:
            msg = f"{step}: HTTP {answer.status_code}"
            raise BootstrapError(msg)
        return _parse(_Login, answer, step).auth.client_token

    def revoke_self(self, token: SecretStr) -> None:
        self.expect("revoke token", "POST", "auth/token/revoke-self", token=token, body={})


def _parse[M: BaseModel](model: type[M], answer: httpx.Response, step: str) -> M:
    try:
        return model.model_validate_json(answer.content)
    except ValidationError:
        msg = f"{step}: invalid response"
        raise BootstrapError(msg) from None


def wait_until_active(bao: OpenBao, *, timeout_seconds: float, sleep: Sleep, clock: Clock) -> None:
    """Initialised (OpenBao's self-initialisation ran), unsealed and the active node."""
    deadline = clock() + timeout_seconds
    last = "unreachable"
    while True:
        try:
            answer = bao.send("health", "GET", "sys/health")
        except BootstrapError:
            answer = None
        if answer is not None:
            if answer.status_code == 200:
                return
            if answer.status_code in (429, 501, 503):
                health = _parse(_Health, answer, "health")
                last = (
                    "not initialised"
                    if not health.initialized
                    else "sealed"
                    if health.sealed
                    else "standby"
                )
            else:
                last = f"HTTP {answer.status_code}"
        if clock() >= deadline:
            msg = f"health: OpenBao not active after {timeout_seconds:.0f} s ({last})"
            raise BootstrapError(msg)
        sleep(1.0)


def connector_tokens(values: Mapping[str, str]) -> dict[str, str]:
    """``{connector id: token}`` for every ``<connector id>/api-token`` entry with a value."""
    tokens: dict[str, str] = {}
    for reference, value in values.items():
        if not reference.endswith(TOKEN_SUFFIX) or not value:
            continue
        connector_id = reference.removesuffix(TOKEN_SUFFIX)
        if (
            not connector_id
            or len(connector_id) > MAX_CONNECTOR_ID
            or not set(connector_id) <= CONNECTOR_ID
            or connector_id.startswith("-")
        ):
            continue
        tokens[connector_id] = value
    return dict(sorted(tokens.items()))


@dataclass(frozen=True)
class SeedResult:
    written: int
    unchanged: int


def seed(
    bao: OpenBao, token: SecretStr, tokens: Mapping[str, str], mount: str, prefix: str
) -> SeedResult:
    """One KV v2 secret per connector, holding its ``api-token``; unchanged ones are kept."""
    written = unchanged = 0
    for connector_id, value in tokens.items():
        path = f"{mount}/data/{prefix}/{connector_id}"
        step = f"seed {connector_id}"
        answer = bao.send(step, "GET", path, token=token)
        if answer.status_code == 200:
            current = _parse(_KvRead, answer, step).data.data
            if current == {TOKEN_KEY: value}:
                unchanged += 1
                continue
        elif answer.status_code != 404:
            msg = f"{step}: read HTTP {answer.status_code}"
            raise BootstrapError(msg)
        bao.expect(step, "POST", path, token=token, body={"data": {TOKEN_KEY: value}})
        written += 1
    return SeedResult(written=written, unchanged=unchanged)


def read_credential(path: Path, label: str) -> SecretStr | None:
    """The stripped content of a one-value file; ``None`` when missing or empty."""
    try:
        text = path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError):
        msg = f"{label}: cannot be read"
        raise BootstrapError(msg) from None
    return SecretStr(text) if text else None


def write_credential(path: Path, value: SecretStr, owner: tuple[int, int] | None) -> None:
    """Atomically: a temporary file in the same folder (0400), then rename."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(value.get_secret_value())
        if owner is not None:
            os.chown(tmp, *owner)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def own_folder(folder: Path, owner: tuple[int, int] | None) -> None:
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if owner is not None:
        os.chown(folder, *owner)
    folder.chmod(0o700)


@dataclass(frozen=True)
class WorkerCredential:
    role_id: SecretStr
    secret_id: SecretStr
    issued: bool
    """A new secret id was issued in this run."""
    destroyed_old: bool = False
    """The secret id it replaced was destroyed (a rotation, or one that no longer logged in)."""


def worker_credential(
    bao: OpenBao,
    seeder: SecretStr,
    folder: Path,
    *,
    rotate: bool,
    owner: tuple[int, int] | None,
) -> WorkerCredential:
    """The worker's role id and secret id files (see the module docstring, step 4). Without
    a rotation, a secret id that no longer logs in may already be gone: destroying it may
    then answer 400 or 404."""
    role = f"auth/approle/role/{WORKER_ROLE}"
    answer = bao.expect("worker role id", "GET", f"{role}/role-id", token=seeder)
    role_id = _parse(_RoleId, answer, "worker role id").data.role_id
    own_folder(folder, owner)
    role_id_file, secret_id_file = folder / "role-id", folder / "secret-id"
    if read_credential(role_id_file, "role id file") != role_id:
        write_credential(role_id_file, role_id, owner)

    old = read_credential(secret_id_file, "secret id file")
    if old is not None and not rotate:
        token = bao.login("worker login check", role_id, old)
        if token is not None:
            bao.revoke_self(token)
            return WorkerCredential(role_id=role_id, secret_id=old, issued=False)
    answer = bao.expect("worker secret id", "POST", f"{role}/secret-id", token=seeder, body={})
    new = _parse(_SecretId, answer, "worker secret id").data.secret_id
    write_credential(secret_id_file, new, owner)
    destroyed = False
    if old is not None:
        answer = bao.expect(
            "destroy old secret id",
            "POST",
            f"{role}/secret-id/destroy",
            token=seeder,
            body={"secret_id": old.get_secret_value()},
            ok=(200, 204) if rotate else (200, 204, 400, 404),
        )
        destroyed = answer.status_code in (200, 204)
    return WorkerCredential(role_id=role_id, secret_id=new, issued=True, destroyed_old=destroyed)


def check_worker_grant(
    bao: OpenBao,
    credential: WorkerCredential,
    tokens: Mapping[str, str],
    mount: str,
    prefix: str,
) -> None:
    """The worker's files log in; the token reads a seeded value and may not write."""
    token = bao.login("worker grant check", credential.role_id, credential.secret_id)
    if token is None:
        msg = "worker grant check: login refused (HTTP 400)"
        raise BootstrapError(msg)
    try:
        for connector_id, value in list(tokens.items())[:1]:
            step = "worker grant check: read"
            answer = bao.expect(step, "GET", f"{mount}/data/{prefix}/{connector_id}", token=token)
            if _parse(_KvRead, answer, step).data.data != {TOKEN_KEY: value}:
                msg = f"{step}: the value differs from the one written"
                raise BootstrapError(msg)
        refused = bao.send(
            "worker grant check: write",
            "POST",
            f"{mount}/data/{prefix}/{WRITE_PROBE}",
            token=token,
            body={"data": {"probe": "never-stored"}},
        )
        if refused.status_code != 403:
            msg = f"worker grant check: a write answered HTTP {refused.status_code}, not 403"
            raise BootstrapError(msg)
    finally:
        bao.revoke_self(token)


@dataclass(frozen=True)
class Options:
    dev_secrets: Path
    seeder_secret_id_file: Path
    approle_dir: Path
    mount: str = "secret"
    prefix: str = "knots"
    rotate_secret_id: bool = False
    owner: tuple[int, int] | None = None
    wait_seconds: float = 120.0


def load_dev_secrets(path: Path) -> dict[str, str]:
    """The development secrets; a refusal names the file, never its content."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raw = None
    if not isinstance(raw, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in raw.items()
    ):
        msg = f"{path} must be a readable JSON object of string values"
        raise BootstrapError(msg)
    return {str(k): str(v) for k, v in raw.items()}


def run(
    bao: OpenBao,
    options: Options,
    *,
    say: Say,
    sleep: Sleep = time.sleep,
    clock: Clock = time.monotonic,
) -> None:
    """Seed the connector tokens and the worker's credential. OpenBao reports itself
    unsealed and active a moment before its self-initialisation has created the role, so a
    refused seeder login is retried within the same budget."""
    tokens = connector_tokens(load_dev_secrets(options.dev_secrets))
    if not tokens:
        msg = f"{options.dev_secrets} holds no connector token (<connector id>{TOKEN_SUFFIX})"
        raise BootstrapError(msg)
    wait_until_active(bao, timeout_seconds=options.wait_seconds, sleep=sleep, clock=clock)
    say("openbao: active")
    seeder_secret = read_credential(options.seeder_secret_id_file, "seeder secret id file")
    if seeder_secret is None:
        msg = "seeder login: the seeder secret id file is missing or empty"
        raise BootstrapError(msg)
    deadline = clock() + options.wait_seconds
    while (seeder := bao.login("seeder login", SecretStr(SEEDER_ROLE_ID), seeder_secret)) is None:
        if clock() >= deadline:
            msg = (
                "seeder login: refused (HTTP 400); OpenBao's self-initialisation did not "
                "finish, see the openbao log (docs/runbook.md section 8.4)"
            )
            raise BootstrapError(msg)
        sleep(1.0)
    try:
        result = seed(bao, seeder, tokens, options.mount, options.prefix)
        say(
            f"connector tokens: {len(tokens)} connectors, {result.written} written, "
            f"{result.unchanged} unchanged"
        )
        credential = worker_credential(
            bao, seeder, options.approle_dir, rotate=options.rotate_secret_id, owner=options.owner
        )
        say(
            "worker approle: "
            + ("new secret id issued" if credential.issued else "secret id kept")
            + (", old one destroyed" if credential.destroyed_old else "")
        )
        check_worker_grant(bao, credential, tokens, options.mount, options.prefix)
        say("worker grant: read allowed, write refused")
    finally:
        bao.revoke_self(seeder)


def _owner(text: str | None) -> tuple[int, int] | None:
    if text is None:
        return None
    uid, _, gid = text.partition(":")
    try:
        return int(uid), int(gid or uid)
    except ValueError:
        msg = "--owner is <uid>:<gid>"
        raise BootstrapError(msg) from None


def main(argv: Sequence[str] | None = None, transport: httpx.BaseTransport | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="openbao_bootstrap.py", description=__doc__.split("\n")[0]
    )
    parser.add_argument("--addr", required=True, help="for example http://openbao:8200")
    parser.add_argument("--dev-secrets", type=Path, required=True)
    parser.add_argument("--seeder-secret-id-file", type=Path, required=True)
    parser.add_argument("--approle-dir", type=Path, required=True)
    parser.add_argument("--mount", default="secret")
    parser.add_argument("--prefix", default="knots")
    parser.add_argument("--owner", help="uid:gid of the worker's files (needs root)")
    parser.add_argument("--rotate-secret-id", action="store_true")
    parser.add_argument("--wait-seconds", type=float, default=120.0)
    args = parser.parse_args(argv)
    rotate = bool(args.rotate_secret_id) or os.environ.get("KNOTS_OPENBAO_ROTATE_SECRET_ID") == "1"
    try:
        options = Options(
            dev_secrets=args.dev_secrets,
            seeder_secret_id_file=args.seeder_secret_id_file,
            approle_dir=args.approle_dir,
            mount=args.mount,
            prefix=args.prefix,
            rotate_secret_id=rotate,
            owner=_owner(args.owner),
            wait_seconds=args.wait_seconds,
        )
        with httpx.Client(
            base_url=str(args.addr).rstrip("/"),
            transport=transport,
            timeout=TIMEOUT_SECONDS,
            trust_env=False,
            follow_redirects=False,
        ) as client:
            run(OpenBao(client), options, say=_say)
    except BootstrapError as error:
        print(f"openbao bootstrap failed: {error}", file=sys.stderr)  # noqa: T201 - CLI output
        return 1
    _say("openbao bootstrap: done")
    return 0


def _say(line: str) -> None:
    print(line, flush=True)  # noqa: T201 - CLI output


if __name__ == "__main__":
    raise SystemExit(main())
