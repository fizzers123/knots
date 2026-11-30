"""``python -m vibesoar_policy.config check``: the configuration suites (``make config-test``).

- compiles the shipped baseline and, with ``--golden``, compares its rule tables with the
  golden snapshot byte for byte;
- runs the guardrail sweep on it;
- with ``--domain config/rbac``, compiles that folder's documents, sweeps them and runs the
  access suites of ``config/rbac/tests/*.yaml`` on them;
- with ``--suites <dir>``, runs those suite files on the shipped baseline.

The report names counts, schema paths, invariant ids and case ids, never a value. The
exit code is 1 when anything failed, 2 for a usage error.
"""

import argparse
import json
import sys
import time
from collections.abc import Sequence
from pathlib import Path

from pydantic import JsonValue

from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import compile_baseline, compile_rbac
from vibesoar_policy.config.refusals import ConfigRefusedError
from vibesoar_policy.config.suite import load_suites, run_suites
from vibesoar_policy.config.sweep import guardrail_sweep
from vibesoar_policy.config.vocabulary import DOCUMENTS


def _emit(report: dict[str, JsonValue]) -> None:
    sys.stdout.write(json.dumps(report, sort_keys=True) + "\n")


def _refused(what: str, error: ConfigRefusedError) -> None:
    _emit(
        {
            "check": what,
            "passed": False,
            "refusals": [
                {
                    "path": r.path,
                    "reason": r.reason.value,
                    "guardrail": None if r.guardrail is None else r.guardrail.value,
                }
                for r in error.refusals
            ],
        }
    )


def _sweep(what: str, compiled: CompiledRbac) -> bool:
    started = time.monotonic()
    result = guardrail_sweep(compiled.policy)
    _emit(
        {
            "check": f"{what}:guardrail-sweep",
            "passed": result.passed,
            "decisions": result.decisions,
            "failures": result.failure_count,
            "byGuardrail": {g.value: n for g, n in sorted(result.by_guardrail.items())},
            "firstFailures": [f.to_json() for f in result.failures[:20]],
            "seconds": round(time.monotonic() - started, 2),
        }
    )
    return result.passed


def _suites(what: str, compiled: CompiledRbac, folder: Path) -> bool:
    files = {path.stem: path.read_bytes() for path in sorted(folder.glob("*.yaml"))}
    try:
        suites = load_suites(files)
    except ConfigRefusedError as error:
        _refused(f"{what}:access-suite", error)
        return False
    result = run_suites(compiled.policy, suites)
    _emit(
        {
            "check": f"{what}:access-suite",
            "passed": result.passed,
            "suites": [s.suite for s in suites],
            "cases": result.cases_total,
            "passedCases": len(result.passed_case_ids),
            "failedCases": [
                {
                    "caseId": f.case_id,
                    "expected": f.expected.value,
                    "got": f.got.value,
                    "reason": f.reason,
                }
                for f in result.failures
            ],
        }
    )
    return result.passed


def _domain(folder: Path) -> bool:
    files = {
        name: (folder / f"{name}.yaml").read_bytes()
        for name in DOCUMENTS
        if (folder / f"{name}.yaml").is_file()
    }
    try:
        compiled = compile_rbac(files)
    except ConfigRefusedError as error:
        _refused(f"{folder}:compile", error)
        return False
    _emit({"check": f"{folder}:compile", "passed": True, "compiledSha256": compiled.sha256()})
    ok = _sweep(str(folder), compiled)
    tests = folder / "tests"
    if tests.is_dir():
        ok = _suites(str(folder), compiled, tests) and ok
    return ok


def check(golden: Path | None, domain: Path | None, suites: Sequence[Path]) -> bool:
    try:
        baseline = compile_baseline()
    except ConfigRefusedError as error:
        _refused("baseline:compile", error)
        return False
    ok = True
    report: dict[str, JsonValue] = {
        "check": "baseline:compile",
        "passed": True,
        "compiledSha256": baseline.sha256(),
        "policySha256": baseline.policy.sha256(),
    }
    if golden is not None:
        same = golden.read_bytes() == baseline.policy.to_json().encode()
        report["passed"] = same
        report["goldenEqual"] = same
        ok = same
    _emit(report)
    ok = _sweep("baseline", baseline) and ok
    for folder in suites:
        ok = _suites(f"baseline:{folder}", baseline, folder) and ok
    if domain is not None:
        ok = _domain(domain) and ok
    return ok


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m vibesoar_policy.config")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("check", help="compile, sweep and run the access suites")
    run.add_argument("--golden", type=Path, help="golden snapshot the baseline must equal")
    run.add_argument("--domain", type=Path, help="a config/<domain> folder to compile and test")
    run.add_argument(
        "--suites", type=Path, action="append", default=[], help="suite folder for the baseline"
    )
    args = parser.parse_args(argv)
    golden: Path | None = args.golden
    domain: Path | None = args.domain
    folders: list[Path] = args.suites
    return 0 if check(golden, domain, folders) else 1


if __name__ == "__main__":
    sys.exit(main())
