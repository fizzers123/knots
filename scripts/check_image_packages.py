"""Check the Python distributions installed in a backend image (NFR-10, LAYERS L11).

Input: a JSON list of ``name==version`` strings, as printed inside the image by::

    python -c 'import importlib.metadata as m, json; print(json.dumps(sorted(
        f"{d.name}=={d.version}" for d in m.distributions())))'

- ``--absent NAME``: the distribution must not be installed (the default image carries no
  ``vibesoar-layers-databricks``);
- ``--present NAME``: it must be installed (the ``<tag>-lakehouse`` variant carries it);
- ``--lock FILE``: every installed distribution that is not a workspace package
  (``vibesoar-*``) must be pinned, with the same version, in ``FILE`` (``uv export
  --all-packages --locked --no-emit-workspace``). The audit, SBOM and licence jobs cover
  exactly that export, so an image that passes covers nothing they did not check.

Exit 0 when every check holds, 1 otherwise; one line per finding, names and versions only.
"""

import argparse
import json
import re
import sys
from pathlib import Path

_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;]+)")


def normal(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def installed(path: Path) -> dict[str, str]:
    found: dict[str, str] = {}
    for entry in json.loads(path.read_text(encoding="utf-8")):
        name, _, version = str(entry).partition("==")
        found[normal(name)] = version
    return found


def pinned(path: Path) -> dict[str, str]:
    found: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = _PIN.match(line.strip())
        if match:
            found[normal(match[1])] = match[2]
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("installed", type=Path)
    parser.add_argument("--absent", action="append", default=[])
    parser.add_argument("--present", action="append", default=[])
    parser.add_argument("--lock", type=Path)
    args = parser.parse_args(argv)
    dists = installed(args.installed)
    findings = [f"installed but must be absent: {n}" for n in args.absent if normal(n) in dists]
    findings += [f"missing: {n}" for n in args.present if normal(n) not in dists]
    if args.lock is not None:
        lock = pinned(args.lock)
        for name, version in sorted(dists.items()):
            if name.startswith("vibesoar-"):
                continue
            if lock.get(name) != version:
                findings.append(f"not in the audited lock export: {name}=={version}")
    for finding in findings:
        print(finding)  # noqa: T201 - a CI check's report
    print(f"{len(dists)} distributions checked, {len(findings)} finding(s)")  # noqa: T201 - a CI check's report
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
