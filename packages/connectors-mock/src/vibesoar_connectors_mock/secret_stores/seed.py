"""Seed a secret store from the development secrets file (demo only, FT-060).

The demo's connector tokens are generated into ``secrets/dev-secrets.json`` (``vs-sim
dev-secrets``), which the mock world reads to check them. To let the worker read the same
tokens through Vault or Key Vault, the values are written into the store over its own HTTP
API, so the same seeding works against the Vault-API mock, OpenBao or HashiCorp Vault
(KV v2 write, one version per connector path holding all its keys) and against the fake
Key Vault (Set Secret). It prints counts only, never a value.

    python -m vibesoar_connectors_mock.secret_stores.seed vault \\
        --from secrets/dev-secrets.json --addr http://127.0.0.1:8200 --token-file <file>
"""

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

import httpx
from pydantic import SecretStr, TypeAdapter, ValidationError

from vibesoar_connector_sdk import SecretNotFoundError
from vibesoar_connector_sdk.secret_stores import secret_name, split_reference

_FILE: TypeAdapter[dict[str, str]] = TypeAdapter(dict[str, str])
TIMEOUT_SECONDS = 10.0


class SeedError(RuntimeError):
    """A write was refused; the message names the path or name and the status only."""


def group_for_vault(values: Mapping[str, str], prefix: str) -> dict[str, dict[str, str]]:
    """``{"knots/fortigate": {"api-token": ...}}``; references Vault cannot hold are skipped."""
    grouped: dict[str, dict[str, str]] = {}
    for reference, value in sorted(values.items()):
        try:
            path, key = split_reference(reference)
        except SecretNotFoundError:
            continue
        grouped.setdefault(f"{prefix}/{path}", {})[key] = value
    return grouped


async def seed_vault(
    values: Mapping[str, str],
    *,
    addr: str,
    token: SecretStr,
    mount: str = "secret",
    prefix: str = "knots",
    transport: httpx.AsyncBaseTransport | None = None,
) -> list[str]:
    """Write one KV v2 version per path; returns the paths written."""
    grouped = group_for_vault(values, prefix)
    async with httpx.AsyncClient(
        base_url=addr.rstrip("/"),
        transport=transport,
        timeout=TIMEOUT_SECONDS,
        trust_env=False,
        follow_redirects=False,
    ) as http:
        for path, data in grouped.items():
            answer = await http.post(
                f"/v1/{mount}/data/{path}",
                json={"data": data},
                headers={"X-Vault-Token": token.get_secret_value()},
            )
            if answer.status_code not in (200, 204):
                msg = f"vault write of {path} refused (HTTP {answer.status_code})"
                raise SeedError(msg)
    return list(grouped)


async def seed_key_vault(
    values: Mapping[str, str],
    *,
    vault_url: str,
    access_token: SecretStr,
    api_version: str = "7.4",
    transport: httpx.AsyncBaseTransport | None = None,
) -> list[str]:
    """Set each secret Key Vault can name; returns the names written."""
    written: list[str] = []
    async with httpx.AsyncClient(
        base_url=vault_url.rstrip("/"),
        transport=transport,
        timeout=TIMEOUT_SECONDS,
        trust_env=False,
        follow_redirects=False,
    ) as http:
        for reference, value in sorted(values.items()):
            try:
                name = secret_name(reference)
            except SecretNotFoundError:
                continue
            answer = await http.put(
                f"/secrets/{name}",
                params={"api-version": api_version},
                json={"value": value},
                headers={"Authorization": f"Bearer {access_token.get_secret_value()}"},
            )
            if answer.status_code != 200:
                msg = f"key vault write of {name} refused (HTTP {answer.status_code})"
                raise SeedError(msg)
            written.append(name)
    return written


def _load(path: Path) -> dict[str, str]:
    try:
        return _FILE.validate_python(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValidationError):
        msg = f"{path} must be a readable JSON object of string values"
        raise SeedError(msg) from None


def _credential(path: Path) -> SecretStr:
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        text = ""
    if not text:
        msg = f"{path} must hold the credential"
        raise SeedError(msg)
    return SecretStr(text)


def main(argv: Sequence[str] | None = None) -> int:
    import asyncio

    parser = argparse.ArgumentParser(prog="python -m vibesoar_connectors_mock.secret_stores.seed")
    sub = parser.add_subparsers(dest="store", required=True)
    vault = sub.add_parser("vault", help="Vault KV v2 (the mock, OpenBao, HashiCorp Vault)")
    vault.add_argument("--from", dest="source", type=Path, required=True)
    vault.add_argument("--addr", required=True)
    vault.add_argument("--token-file", type=Path, required=True)
    vault.add_argument("--mount", default="secret")
    vault.add_argument("--prefix", default="knots")
    akv = sub.add_parser("key-vault", help="Azure Key Vault (the fake)")
    akv.add_argument("--from", dest="source", type=Path, required=True)
    akv.add_argument("--vault-url", required=True)
    akv.add_argument("--access-token-file", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        values = _load(args.source)
        if args.store == "vault":
            written = asyncio.run(
                seed_vault(
                    values,
                    addr=args.addr,
                    token=_credential(args.token_file),
                    mount=args.mount,
                    prefix=args.prefix,
                )
            )
        else:
            written = asyncio.run(
                seed_key_vault(
                    values,
                    vault_url=args.vault_url,
                    access_token=_credential(args.access_token_file),
                )
            )
    except (SeedError, httpx.HTTPError) as error:
        detail = str(error) if isinstance(error, SeedError) else type(error).__name__
        print(f"seed failed: {detail}", file=sys.stderr)  # noqa: T201 - CLI output
        return 1
    print(f"{len(written)} {args.store} entr(y/ies) written")  # noqa: T201 - CLI output
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
