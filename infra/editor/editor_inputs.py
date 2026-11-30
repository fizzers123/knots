"""The editor image's pinned inputs: fetch, verify, build context, SBOM (NB-073).

    python3 -I infra/editor/editor_inputs.py fetch [--offline] [--vendor DIR]
    python3 -I infra/editor/editor_inputs.py context DIR [--vendor DIR] [--wheels DIR]
    python3 -I infra/editor/editor_inputs.py sbom FILE [--wheels DIR]
    python3 -I infra/editor/editor_inputs.py rewrite ROOT [--record]

- ``fetch``: every file of ``inputs.toml`` into the vendored cache (``vendor/editor``,
  git-ignored), each checked against its SHA-256. A file already there with the right
  hash is kept, so a second run is offline; ``--offline`` never downloads and fails on a
  missing or wrong file. A download that does not match is deleted, never used.
- ``context``: the Docker build context (``build.sh`` builds it with ``--network=none``):
  the Dockerfile, settings, kernel spec, ``knots_editor``, the verified files and the
  wheelhouse, each file checked again on the way in.
- ``rewrite``: in the extracted code-server (the image build), every ``vscode-cdn.net``
  becomes ``knots.invalid`` (RFC 6761: never resolves), so webview resources are
  ``https://*.vscode-resource.knots.invalid`` URIs that the webview's service worker
  answers and the CSP can name without a remote host. The files, the number of
  replacements per file and each file's SHA-256 afterwards must be those of
  ``code-server-patch.json``, or the build fails. ``--record`` writes that file for a new
  pin (from the verified tarball only).
- ``sbom``: a CycloneDX 1.5 JSON document of the image: the base image, code-server,
  every extension (version, platform, SHA-256, licence, source), every Python
  distribution of ``requirements.txt`` (with its hashes) and the workspace wheels.

Standard library only; run on the host with ``python3 -I``.
"""

import argparse
import hashlib
import json
import re
import shutil
import sys
import tomllib
import urllib.request
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Final

HERE: Final = Path(__file__).resolve().parent
ROOT: Final = HERE.parents[1] if len(HERE.parents) > 1 else HERE
"""The repository root; in the image build the script sits alone in /tmp."""
INPUTS: Final = HERE / "inputs.toml"
REQUIREMENTS: Final = HERE / "requirements.txt"
VENDOR: Final = ROOT / "vendor" / "editor"
WHEELS: Final = VENDOR / "wheels"
MIN_AGE: Final = timedelta(days=14)
CONTEXT_FILES: Final = (
    "Dockerfile",
    "entrypoint.sh",
    "install-extensions.sh",
    "editor_inputs.py",
    "code-server-patch.json",
    "settings.json",
    "requirements.txt",
    "kernel/kernel.json",
)
WORKSPACE_WHEELS: Final = ("vibesoar_knots_sdk", "vibesoar_contracts")
PATCH: Final = HERE / "code-server-patch.json"
"""The webview resource rewrite of the pinned code-server (``patch``)."""
_SHA256: Final = re.compile(r"^[0-9a-f]{64}$")
_ID: Final = re.compile(r"^[a-z0-9-]+\.[a-z0-9-]+$")
_FILE: Final = re.compile(r"^[A-Za-z0-9._@-]+$")
_REQUIREMENT: Final = re.compile(r"^([A-Za-z0-9._-]+)==([A-Za-z0-9.+!-]+)")
_HASH: Final = re.compile(r"--hash=sha256:([0-9a-f]{64})")


class InputError(Exception):
    """An input is missing, malformed or does not match its pin."""


@dataclass(frozen=True)
class Pinned:
    name: str
    version: str
    file: str
    url: str
    sha256: str
    license: str
    published: date
    platform: str = "universal"
    enabled: bool = True


@dataclass(frozen=True)
class Inputs:
    pinned: date
    base_image: str
    code_server: Pinned
    code_version: str
    extensions: tuple[Pinned, ...]

    @property
    def files(self) -> tuple[Pinned, ...]:
        return (self.code_server, *self.extensions)


def _text(table: dict[str, object], key: str) -> str:
    value = table.get(key)
    if not isinstance(value, str) or not value:
        raise InputError(f"inputs.toml: {key} is missing")
    return value


def _pinned(table: dict[str, object], name: str) -> Pinned:
    file, url, sha = _text(table, "file"), _text(table, "url"), _text(table, "sha256")
    if not _FILE.match(file):
        raise InputError(f"inputs.toml: {name} has a file name that is not plain")
    if not url.startswith(("https://github.com/coder/", "https://open-vsx.org/api/")):
        raise InputError(f"inputs.toml: {name} is not from an official source")
    if not _SHA256.match(sha):
        raise InputError(f"inputs.toml: {name} has no SHA-256")
    published = table.get("published")
    if not isinstance(published, date):
        raise InputError(f"inputs.toml: {name} has no published date")
    enabled = table.get("enabled", True)
    return Pinned(
        name=name,
        version=_text(table, "version"),
        file=file,
        url=url,
        sha256=sha,
        license=_text(table, "license"),
        published=published,
        platform=str(table.get("platform", "universal")),
        enabled=enabled is True,
    )


def load(path: Path = INPUTS) -> Inputs:
    raw: dict[str, object] = tomllib.loads(path.read_text(encoding="utf-8"))
    pinned, base, server = raw.get("pinned"), raw.get("base"), raw.get("code-server")
    extensions = raw.get("extension")
    if not isinstance(pinned, date) or not isinstance(base, dict) or not isinstance(server, dict):
        raise InputError("inputs.toml: pinned, [base] and [code-server] are required")
    if not isinstance(extensions, list) or not extensions:
        raise InputError("inputs.toml: no [[extension]]")
    found: list[Pinned] = []
    for table in extensions:
        if not isinstance(table, dict):
            raise InputError("inputs.toml: an [[extension]] is not a table")
        name = _text(table, "id")
        if not _ID.match(name):
            raise InputError(f"inputs.toml: {name} is not a publisher.name id")
        found.append(_pinned(table, name))
    return Inputs(
        pinned=pinned,
        base_image=_text(base, "image"),
        code_server=_pinned(server, "code-server"),
        code_version=_text(server, "code"),
        extensions=tuple(found),
    )


def too_new(inputs: Inputs) -> list[str]:
    """The inputs published less than two weeks before they were pinned."""
    return [p.name for p in inputs.files if inputs.pinned - p.published < MIN_AGE]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def verified(pin: Pinned, vendor: Path) -> Path:
    path = vendor / pin.file
    if not path.is_file():
        raise InputError(f"{pin.file} is not in {vendor}: run editor_inputs.py fetch")
    if sha256(path) != pin.sha256:
        raise InputError(f"{pin.file} does not match its SHA-256 in inputs.toml")
    return path


def fetch(inputs: Inputs, vendor: Path, *, offline: bool) -> list[str]:
    """Each file into ``vendor``, verified; returns the names downloaded now."""
    vendor.mkdir(parents=True, exist_ok=True)
    fetched: list[str] = []
    for pin in inputs.files:
        path = vendor / pin.file
        if path.is_file() and sha256(path) == pin.sha256:
            continue
        if offline:
            raise InputError(f"{pin.file} is missing or wrong and --offline is set")
        partial = path.with_suffix(path.suffix + ".part")
        with urllib.request.urlopen(pin.url, timeout=600) as answer, partial.open("wb") as out:  # noqa: S310 - https, from inputs.toml
            shutil.copyfileobj(answer, out)
        if sha256(partial) != pin.sha256:
            partial.unlink()
            raise InputError(f"{pin.file}: the download does not match its SHA-256")
        partial.replace(path)
        fetched.append(pin.file)
    return fetched


def workspace_wheels(wheels: Path) -> list[Path]:
    found = [w for name in WORKSPACE_WHEELS for w in sorted(wheels.glob(f"{name}-*.whl"))]
    if len(found) != len(WORKSPACE_WHEELS):
        raise InputError(f"the workspace wheels are not in {wheels}: run build.sh")
    return found


def context(inputs: Inputs, target: Path, vendor: Path, wheels: Path) -> None:
    """The build context in ``target`` (emptied first), with NB-075's ``claude/``: Claude
    Code's managed settings, the person router and its hooks."""
    if target.exists():
        shutil.rmtree(target)
    (target / "vendor").mkdir(parents=True)
    for name in CONTEXT_FILES:
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(HERE / name, target / name)
    shutil.copytree(
        HERE / "knots_editor",
        target / "knots_editor",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    shutil.copytree(
        HERE / "claude",
        target / "claude",
        ignore=shutil.ignore_patterns("__pycache__", "tests", "README.md"),
    )
    (target / "claude" / "managed-settings.d").mkdir(exist_ok=True)
    for pin in inputs.files:
        shutil.copy2(verified(pin, vendor), target / "vendor" / pin.file)
    manifest = {
        "codeServer": inputs.code_server.file,
        "extensions": [
            {"id": p.name, "file": p.file, "enabled": p.enabled} for p in inputs.extensions
        ],
    }
    (target / "vendor" / "manifest.json").write_text(json.dumps(manifest, indent=2))
    shutil.copytree(wheels, target / "wheels")
    sbom_path = target / "sbom.cdx.json"
    sbom_path.write_text(json.dumps(sbom(inputs, wheels), indent=2) + "\n")


def requirements(path: Path = REQUIREMENTS) -> list[tuple[str, str, list[str]]]:
    """``(name, version, sha256 hashes)`` of every pinned distribution."""
    found: list[tuple[str, str, list[str]]] = []
    current: tuple[str, str, list[str]] | None = None
    for line in path.read_text(encoding="utf-8").splitlines():
        match = _REQUIREMENT.match(line)
        if match:
            current = (match.group(1).lower(), match.group(2), [])
            found.append(current)
        elif current is not None:
            current[2].extend(_HASH.findall(line))
    return found


def _hashes(values: Sequence[str]) -> list[dict[str, str]]:
    return [{"alg": "SHA-256", "content": v} for v in values]


def sbom(inputs: Inputs, wheels: Path | None = None) -> dict[str, object]:
    """CycloneDX 1.5 of the editor image. Deterministic for the same inputs."""
    components: list[dict[str, object]] = [
        {
            "type": "container",
            "bom-ref": "base",
            "name": inputs.base_image.split(":")[0],
            "version": inputs.base_image.split(":")[1],
            "purl": f"pkg:docker/library/{inputs.base_image.replace(':', '@')}",
        },
        {
            "type": "application",
            "bom-ref": "code-server",
            "name": "code-server",
            "version": inputs.code_server.version,
            "description": f"code-server with Code {inputs.code_version}",
            "licenses": [{"license": {"id": inputs.code_server.license}}],
            "hashes": _hashes([inputs.code_server.sha256]),
            "purl": f"pkg:github/coder/code-server@v{inputs.code_server.version}",
            "externalReferences": [{"type": "distribution", "url": inputs.code_server.url}],
        },
    ]
    for pin in inputs.extensions:
        licence: dict[str, object] = (
            {"license": {"id": pin.license}}
            if not pin.license.startswith("LicenseRef-")
            else {"license": {"name": pin.license}}
        )
        publisher, name = pin.name.split(".", 1)
        components.append(
            {
                "type": "application",
                "bom-ref": f"vsix:{pin.name}",
                "group": publisher,
                "name": name,
                "version": pin.version,
                "description": f"VS Code extension ({pin.platform})"
                + ("" if pin.enabled else ", disabled by default"),
                "licenses": [licence],
                "hashes": _hashes([pin.sha256]),
                "purl": f"pkg:generic/{pin.name}@{pin.version}?platform={pin.platform}",
                "externalReferences": [{"type": "distribution", "url": pin.url}],
            }
        )
    for name, version, hashes in requirements():
        components.append(
            {
                "type": "library",
                "bom-ref": f"pypi:{name}",
                "name": name,
                "version": version,
                "hashes": _hashes(hashes),
                "purl": f"pkg:pypi/{name}@{version}",
            }
        )
    for wheel in workspace_wheels(wheels) if wheels is not None else []:
        dist, version = wheel.name.split("-")[:2]
        components.append(
            {
                "type": "library",
                "bom-ref": f"workspace:{dist}",
                "name": dist.replace("_", "-"),
                "version": version,
                "hashes": _hashes([sha256(wheel)]),
                "description": "built from this repository",
            }
        )
    stamp = datetime.combine(inputs.pinned, datetime.min.time(), UTC)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(components))}",
        "version": 1,
        "metadata": {
            "timestamp": stamp.isoformat().replace("+00:00", "Z"),
            "component": {
                "type": "container",
                "bom-ref": "knots-editor",
                "name": "knots-editor",
                "version": inputs.code_server.version,
            },
        },
        "components": components,
    }


@dataclass(frozen=True)
class Rewrite:
    """``from`` becomes ``to`` in exactly ``files`` (path: replacements, SHA-256 after)."""

    source: str
    target: str
    files: dict[str, tuple[int, str]]


def load_rewrite(path: Path = PATCH) -> Rewrite:
    raw = json.loads(path.read_text(encoding="utf-8"))
    files: dict[str, tuple[int, str]] = {}
    for name, entry in raw["files"].items():
        count, digest = entry["replacements"], entry["sha256"]
        if not isinstance(count, int) or count < 1 or not _SHA256.match(str(digest)):
            raise InputError(f"code-server-patch.json: {name} is malformed")
        files[str(name)] = (count, str(digest))
    source, target = str(raw["from"]), str(raw["to"])
    if not target.endswith(".invalid") or source == target or not files:
        raise InputError("code-server-patch.json: the target must be a .invalid name")
    return Rewrite(source, target, files)


def _containing(root: Path, needle: bytes) -> list[Path]:
    found: list[Path] = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink() and needle in path.read_bytes():
            found.append(path)
    return found


def rewrite(root: Path, plan: Rewrite) -> dict[str, tuple[int, str]]:
    """Rewrite the tree under ``root``; refuse unless every file, every count and every
    resulting hash is the plan's. Returns what was done (``files`` of the plan)."""
    needle = plan.source.encode()
    done: dict[str, tuple[int, str]] = {}
    for path in _containing(root, needle):
        name = path.relative_to(root).as_posix()
        data = path.read_bytes()
        count = data.count(needle)
        patched = data.replace(needle, plan.target.encode())
        done[name] = (count, hashlib.sha256(patched).hexdigest())
        if plan.files.get(name) != done[name]:
            raise InputError(f"code-server rewrite: {name} differs from code-server-patch.json")
        path.write_bytes(patched)
    if set(done) != set(plan.files):
        raise InputError("code-server rewrite: the files differ from code-server-patch.json")
    if _containing(root, needle):
        raise InputError("code-server rewrite: the old name is still there")
    return done


def record_rewrite(root: Path, source: str, target: str) -> Rewrite:
    """The plan for a freshly extracted, verified code-server (a new pin)."""
    needle = source.encode()
    files: dict[str, tuple[int, str]] = {}
    for path in _containing(root, needle):
        data = path.read_bytes()
        patched = data.replace(needle, target.encode())
        files[path.relative_to(root).as_posix()] = (
            data.count(needle),
            hashlib.sha256(patched).hexdigest(),
        )
    return Rewrite(source, target, files)


def rewrite_json(plan: Rewrite, version: str) -> str:
    files = {k: {"replacements": c, "sha256": h} for k, (c, h) in sorted(plan.files.items())}
    document = {"codeServer": version, "from": plan.source, "to": plan.target, "files": files}
    return json.dumps(document, indent=2) + "\n"


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="editor_inputs.py")
    commands = parser.add_subparsers(dest="command", required=True)
    fetching = commands.add_parser("fetch")
    fetching.add_argument("--offline", action="store_true")
    fetching.add_argument("--vendor", type=Path, default=VENDOR)
    building = commands.add_parser("context")
    building.add_argument("target", type=Path)
    building.add_argument("--vendor", type=Path, default=VENDOR)
    building.add_argument("--wheels", type=Path, default=WHEELS)
    patching = commands.add_parser("rewrite")
    patching.add_argument("root", type=Path)
    patching.add_argument("--record", action="store_true")
    listing = commands.add_parser("sbom")
    listing.add_argument("out", type=Path)
    listing.add_argument("--wheels", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        in_the_image_build_beside_the_patch_without_inputs = (
            args.command == "rewrite" and not args.record
        )
        if in_the_image_build_beside_the_patch_without_inputs:
            done = rewrite(args.root, load_rewrite())
            sys.stdout.write(f"code-server rewrite: {len(done)} files verified\n")
            return 0
        inputs = load()
        young = too_new(inputs)
        if young:
            raise InputError(f"published less than two weeks before pinning: {young}")
        if args.command == "fetch":
            fetched = fetch(inputs, args.vendor, offline=args.offline)
            sys.stdout.write(f"editor inputs verified in {args.vendor} ({len(fetched)} fetched)\n")
        elif args.command == "rewrite":
            plan = record_rewrite(args.root, "vscode-cdn.net", "knots.invalid")
            PATCH.write_text(rewrite_json(plan, inputs.code_server.version))
        elif args.command == "context":
            context(inputs, args.target, args.vendor, args.wheels)
        else:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(sbom(inputs, args.wheels), indent=2) + "\n")
    except (InputError, OSError) as error:
        sys.stderr.write(f"editor_inputs: {error}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
