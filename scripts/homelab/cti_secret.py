"""The homelab's CTI source (AN-039): the external TAXII server's reader token into the
stack's secrets provider, the dev secrets file of the ``dev-secrets`` volume.

    python -I cti_secret.py <reference> [--file PATH] < token

``make homelab-reset`` runs it in the compose service ``dev-secrets`` (the volume's own
writer, as root, with this file mounted read-only) and feeds the token file on stdin, so
the token is never an argument, an environment variable or a line of output. It sets one
entry, ``taxii-cti/<instance id>/api-token`` (never the mock world's
``taxii-cti/api-token``), keeps every other entry, and replaces the file atomically: a new
file created with ``O_EXCL | O_NOFOLLOW``, mode 0600, the owner of the file it replaces
(the containers' user, 10001), synced, then renamed over it. A missing file is refused:
``make homelab-up`` creates it first. Standard library only; prints the reference, never
the value.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import stat
import sys
from pathlib import Path
from typing import BinaryIO

FILE = Path("/run/vibesoar/secrets/dev-secrets.json")
"""``VIBESOAR_DEV_SECRETS_FILE`` of the API and the worker (infra/docker-compose.yml)."""
REFERENCE = re.compile(r"^taxii-cti/(?=[a-z0-9-]{3,40}/)[a-z][a-z0-9]*(?:-[a-z0-9]+)*/api-token$")
MOCK_REFERENCE = "taxii-cti/api-token"
TOKEN = re.compile(r"^[A-Za-z0-9._~+/-]+=*$")
"""RFC 6750 ``b64token``, as ``make homelab-init`` checks the token file."""
MAX_TOKEN_BYTES = 4096


class PlaceError(ValueError):
    """The token cannot be placed; the message never holds a value."""


def read_token(stream: BinaryIO) -> str:
    """The bare token on stdin, one line with an optional trailing newline, as ``make
    homelab-init`` checks the file (``init.token_refusal``)."""
    raw = stream.read(MAX_TOKEN_BYTES + 1)
    if len(raw) > MAX_TOKEN_BYTES:
        raise PlaceError("cti_token_too_large")
    body = raw[:-1] if raw.endswith(b"\n") else raw
    if not body.strip():
        raise PlaceError("cti_token_empty")
    if b"\n" in body:
        raise PlaceError("cti_token_multiline")
    if any(chr(c).isspace() for c in body):
        raise PlaceError("cti_token_whitespace")
    try:
        text = body.decode("ascii")
    except UnicodeDecodeError:
        raise PlaceError("cti_token_invalid") from None
    if not TOKEN.fullmatch(text):
        raise PlaceError("cti_token_invalid")
    return text


def _load(path: Path) -> tuple[dict[str, str], os.stat_result]:
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise PlaceError(f"{path} is missing; run make homelab-up first") from None
    if not stat.S_ISREG(info.st_mode):
        raise PlaceError(f"{path} must be a regular file, no link")
    try:
        values = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise PlaceError(f"{path} must be a JSON object of string values") from None
    if not isinstance(values, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in values.items()
    ):
        raise PlaceError(f"{path} must be a JSON object of string values")
    return values, info


def place(path: Path, reference: str, token: str) -> bool:
    """Sets ``reference`` to ``token`` in the secrets file at ``path``; ``False`` when it
    held that value already (nothing written)."""
    if reference == MOCK_REFERENCE or not REFERENCE.fullmatch(reference):
        raise PlaceError("the reference must be taxii-cti/<instance id>/api-token")
    if not TOKEN.fullmatch(token):
        raise PlaceError("cti_token_invalid")
    values, info = _load(path)
    if values.get(reference) == token:
        return False
    values[reference] = token
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        if (info.st_uid, info.st_gid) != (os.getuid(), os.getgid()):
            os.fchown(fd, info.st_uid, info.st_gid)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(values, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return True


def main(argv: list[str] | None = None, stdin: BinaryIO | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("reference")
    parser.add_argument("--file", type=Path, default=FILE)
    args = parser.parse_args(argv)
    try:
        token = read_token(stdin if stdin is not None else sys.stdin.buffer)
        changed = place(args.file, args.reference, token)
    except PlaceError as error:
        sys.stderr.write(f"cti-secret: {error}\n")
        return 2
    state = "placed" if changed else "unchanged"
    sys.stdout.write(f"cti-secret: {args.reference} {state} (value not shown)\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
