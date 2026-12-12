"""OS-001: KNOTS is AGPL-3.0-only (the owner, 2026-12-12), every workspace member says so,
and what ships passes the licence check of ``scripts/check_licenses.py`` with its report
``docs/licences.md`` current.

The repository tests read the real tree and environment; the others build small inputs."""

import hashlib
import importlib.util
import json
import re
import subprocess
import tomllib
from pathlib import Path
from types import ModuleType
from typing import Final, Protocol

import pytest

ROOT: Final = Path(__file__).resolve().parents[3]
AGPL_3_0_SHA256: Final = "0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0"
"""SHA-256 of https://www.gnu.org/licenses/agpl-3.0.txt, the official text (LF)."""
LICENCE: Final = "AGPL-3.0-only"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_licenses_shipped", ROOT / "scripts" / "check_licenses.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECK = _script()


class ShippedItem(Protocol):
    """The fields of ``check_licenses.Shipped`` these tests read."""

    @property
    def name(self) -> str: ...
    @property
    def license(self) -> str: ...


CONFIG: Final[dict[str, object]] = {
    "allowed": ["MIT", "Apache-2.0", "BSD-3-Clause", "MPL-2.0", "PSF-2.0"],
    "exceptions": {"psycopg": "LGPL-3.0-only, used unmodified as a library"},
}


def _tracked(pattern: str) -> list[Path]:
    listed = subprocess.run(  # noqa: S603 git of PATH with fixed arguments
        ["git", "ls-files", "-z", "--", pattern],  # noqa: S607 git of PATH
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [ROOT / path for path in listed.split("\0") if path]


def test_licence_is_the_official_agpl_3_0_text() -> None:
    text = (ROOT / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(text).hexdigest() == AGPL_3_0_SHA256


def test_notice_names_the_project_and_its_copyright() -> None:
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert notice.startswith("KNOTS\nCopyright 2026 The KNOTS authors\n")


def test_every_uv_workspace_member_and_every_pyproject_declares_the_licence() -> None:
    root = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    members = root["tool"]["uv"]["workspace"]["members"]
    assert members
    projects = {ROOT / member / "pyproject.toml" for member in members}
    projects |= {path for path in _tracked("*pyproject.toml") if path != ROOT / "pyproject.toml"}
    for path in sorted(projects):
        project = tomllib.loads(path.read_text(encoding="utf-8"))["project"]
        assert project.get("license") == LICENCE, path.relative_to(ROOT)
    assert "project" not in root, "the root is a virtual workspace and has no [project]"


def test_every_pnpm_workspace_member_and_every_package_json_declares_the_licence() -> None:
    workspace = (ROOT / "pnpm-workspace.yaml").read_text(encoding="utf-8")
    listed = workspace.split("packages:", 1)[1].split("\n\n", 1)[0]
    members = re.findall(r"^\s+-\s+(\S+)\s*$", listed, flags=re.MULTILINE)
    assert members
    manifests = {ROOT / member / "package.json" for member in members}
    manifests |= {ROOT / "package.json", *_tracked("*package.json")}
    for path in sorted(manifests):
        manifest = json.loads(path.read_text(encoding="utf-8"))
        assert manifest.get("license") == LICENCE, path.relative_to(ROOT)


def test_what_ships_passes_and_the_report_is_current() -> None:
    config = CHECK.load_config(ROOT)
    inventory = CHECK.gather(config, ROOT)
    assert inventory.problems == (), "\n".join(inventory.problems)
    kinds = {item.kind for item in inventory.shipped}
    assert {"Python", "npm", "asset", "base image", "editor input"} <= kinds
    report = (ROOT / "docs" / "licences.md").read_text(encoding="utf-8")
    assert report == CHECK.render_report(config, inventory), (
        "docs/licences.md is out of date: uv run python scripts/check_licenses.py --report"
    )
    assert "- Strong copyleft linked or bundled: none." in report


def _python(
    runtime: dict[str, str],
    installed: dict[str, tuple[str, str]],
    config: dict[str, object] = CONFIG,
    images: dict[str, dict[str, str]] | None = None,
) -> tuple[list[ShippedItem], list[str]]:
    found = {
        name: CHECK.Installed(licence, notice) for name, (licence, notice) in installed.items()
    }
    shipped, problems = CHECK.python_packages(config, runtime, images or {}, found)
    return list(shipped), list(problems)


def _check(
    python: tuple[list[ShippedItem], list[str]],
    *,
    npm: list[ShippedItem] | None = None,
    notice: str = "",
    config: dict[str, object] = CONFIG,
) -> list[str]:
    inventory = CHECK.check_shipped(config, python, npm or [], ([], []), [], ([], []), notice)
    return list(inventory.problems)


@pytest.mark.parametrize("licence", ["GPL-3.0-only", "AGPL-3.0-or-later", "MIT AND GPL-2.0"])
def test_strong_copyleft_never_ships_even_with_an_exception(licence: str) -> None:
    config = {**CONFIG, "exceptions": {"tool": "someone said so"}}
    problems = _check(_python({"tool": "1.0"}, {"tool": (licence, "")}, config), config=config)
    assert any("strong copyleft never ships" in problem for problem in problems), problems


def test_a_choice_with_a_permissive_licence_is_not_copyleft() -> None:
    problems = _check(_python({"tool": "1.0"}, {"tool": ("MIT OR GPL-3.0-only", "")}))
    assert problems == []


def test_weak_copyleft_needs_its_exception_and_a_notice_line() -> None:
    lgpl = {"psycopg": ("LGPL-3.0-only", ""), "other": ("LGPL-2.1-only", "")}
    problems = _check(_python({"psycopg": "3.3.6", "other": "1.0"}, lgpl))
    assert any("Python other (LGPL-2.1-only" in p and "no exception" in p for p in problems)
    assert any("NOTICE has no line '- psycopg (...)'" in p for p in problems)
    notice = "- psycopg (LGPL-3.0-only): source at its project\n- other (LGPL-2.1-only)\n"
    remaining = _check(_python({"psycopg": "3.3.6"}, lgpl), notice=notice)
    assert remaining == []


def test_a_dependency_with_a_notice_file_needs_a_notice_line() -> None:
    installed = {"lib": ("Apache-2.0", "lib\nCopyright 2015 Its Authors")}
    problems = _check(_python({"lib": "1.0"}, installed))
    assert problems == [
        "NOTICE has no line '- lib (...)' for the Python lib (Apache-2.0): "
        "it ships a NOTICE file (Apache-2.0 section 4(d))"
    ]
    assert _check(_python({"lib": "1.0"}, installed), notice="- lib (Apache-2.0): ...\n") == []


def test_a_package_not_installed_here_needs_a_reviewed_entry_for_its_version() -> None:
    images = {"the infra/notebooks image": {"jupyterlab": "4.6.4"}}
    _, missing = _python({}, {}, images=images)
    assert missing == [
        "Python jupyterlab 4.6.4 ships in the infra/notebooks image but is not installed here: "
        "add it to [packages-not-installed] with the licence of that version"
    ]
    reviewed = {
        **CONFIG,
        "packages-not-installed": {"jupyterlab": {"version": "4.6.3", "license": "BSD-3-Clause"}},
    }
    _, stale = _python({}, {}, reviewed, images)
    assert stale == [
        "[packages-not-installed] jupyterlab is reviewed at 4.6.3, but 4.6.4 ships: "
        "review the licence of the new version"
    ]
    current = {
        **CONFIG,
        "packages-not-installed": {
            "jupyterlab": {"version": "4.6.4", "license": "BSD-3-Clause"},
            "gone": {"version": "1.0", "license": "MIT"},
        },
    }
    shipped, problems = _python({}, {}, current, images)
    assert problems == ["[packages-not-installed] gone: nothing ships it, remove the entry"]
    assert [(item.name, item.license) for item in shipped] == [("jupyterlab", "BSD-3-Clause")]


def test_our_own_packages_are_left_out() -> None:
    shipped, problems = _python({"vibesoar-api": "0.1.0"}, {})
    assert shipped == []
    assert problems == []


def test_every_tracked_font_and_image_belongs_to_exactly_one_asset_entry() -> None:
    files = CHECK.asset_files(["a/logo.svg", "a/b/font.woff2", "a/readme.md", "c/shot.PNG"])
    assert files == ["a/b/font.woff2", "a/logo.svg", "c/shot.PNG"]
    entry = {"license": "OFL-1.1", "origin": "a font", "ships-in": "the theme"}
    config = {
        "assets": {
            "font": {**entry, "paths": ["a/**/*.woff2"]},
            "logo": {**entry, "license": "Apache-2.0", "paths": ["a/*.svg", "a/**/*.woff2"]},
            "stale": {**entry, "paths": ["z/*.png"]},
        }
    }
    shipped, problems = CHECK.assets(config, files)
    assert problems == [
        "a/b/font.woff2: named by more than one [assets] entry (font, logo)",
        "c/shot.PNG: a tracked font or image that no [assets] entry names",
        "[assets.font]: no tracked file matches its paths, remove the entry",
        "[assets.stale]: no tracked file matches its paths, remove the entry",
    ]
    assert [item.name for item in shipped] == ["logo"]


def test_an_asset_font_needs_a_notice_line() -> None:
    config = {
        **CONFIG,
        "assets": {
            "login-font": {
                "paths": ["f/*.woff2"],
                "license": "OFL-1.1",
                "origin": "unmodified",
                "ships-in": "the theme",
            }
        },
        "allowed": ["OFL-1.1"],
    }
    asset = CHECK.assets(config, ["f/a.woff2"])
    inventory = CHECK.check_shipped(config, ([], []), [], asset, [], ([], []), "")
    assert inventory.problems == (
        "NOTICE has no line '- login-font (...)' for the asset login-font (OFL-1.1): "
        "the font's copyright notice goes with the font (OFL-1.1)",
    )


DOCKERFILE: Final = """\
FROM python:3.13.18-slim-trixie AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.1 /uv /usr/local/bin/uv
FROM python:3.13.18-slim-trixie
RUN apt-get update \\
    && apt-get install --yes --no-install-recommends git curl=8.0 \\
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /app /app
COPY --from=docker.io/library/busybox:1.37 /bin/sh /bin/sh
"""


def test_the_final_stage_names_its_base_its_copied_images_and_its_os_packages() -> None:
    stage = CHECK.final_stage("infra/x/Dockerfile", DOCKERFILE)
    assert stage.base == "python:3.13.18-slim-trixie"
    assert stage.copied_images == ("docker.io/library/busybox:1.37",)
    assert stage.os_packages == ("curl", "git")


def test_a_base_image_and_an_os_package_must_be_listed() -> None:
    stage = CHECK.final_stage("infra/x/Dockerfile", DOCKERFILE)
    config = {
        **CONFIG,
        "base-images": {
            "python": {
                "image": "python:3.13.18-slim-trixie",
                "program": "CPython",
                "license": "PSF-2.0",
                "reason": "the interpreter",
            },
            "unused": {"image": "node:22", "program": "Node", "license": "MIT", "reason": "x"},
        },
        "os-packages": {"git": {"license": "GPL-2.0-only", "reason": "a separate program"}},
    }
    shipped, problems = CHECK.image_contents(config, [stage])
    assert problems == [
        "infra/x/Dockerfile: the final stage takes busybox:1.37, not listed in [base-images]",
        "[base-images.unused]: no final stage takes it, remove it",
        "infra/x/Dockerfile: the final stage installs curl; list it in [os-packages] with its "
        "licence and why it is a separate program",
    ]
    git = next(item for item in shipped if item.name == "git")
    assert git.needs_notice
    assert "where its source is" in git.why_notice


def test_a_base_image_with_strong_copyleft_never_passes() -> None:
    stage = CHECK.final_stage("infra/x/Dockerfile", "FROM gpl-thing:1\n")
    config = {
        "base-images": {
            "thing": {
                "image": "gpl-thing:1",
                "program": "Thing",
                "license": "GPL-3.0-only",
                "reason": "x",
                "exception": "someone said so",
            }
        }
    }
    _, problems = CHECK.image_contents(config, [stage])
    assert problems == ["[base-images.thing] GPL-3.0-only: never a base image's program"]


def test_a_service_image_needs_no_notice_line() -> None:
    config = {
        "images": {
            "openbao": {
                "image": "quay.io/openbao/openbao:2.7.2",
                "program": "OpenBao",
                "license": "MPL-2.0",
                "reason": "a service",
            }
        }
    }
    [image] = CHECK.service_images(config)
    assert not image.needs_notice


def test_npm_packages_carry_their_notice_files(tmp_path: Path) -> None:
    package = tmp_path / "lib"
    package.mkdir()
    (package / "NOTICE.md").write_text("lib\nCopyright Its Authors\n", encoding="utf-8")
    report = {"Apache-2.0": [{"name": "lib", "paths": [str(package)]}], "MIT": []}
    [lib] = CHECK.npm_packages(json.dumps(report))
    assert lib.notice_text == "lib\nCopyright Its Authors"
    assert lib.ships_in == ("the web bundle",)


def test_knots_own_files_carry_the_project_licence_and_need_no_notice() -> None:
    own = CHECK.Shipped("asset", "knots-brand", LICENCE, ("the web bundle",), own=True)
    assert CHECK.PROJECT_LICENCE == LICENCE
    assert CHECK._licence_problems(own, {}, set()) == []
    assert not own.needs_notice


def test_knots_own_files_under_another_licence_are_refused() -> None:
    own = CHECK.Shipped("asset", "knots-brand", "MIT", ("the web bundle",), own=True)
    assert CHECK._licence_problems(own, {}, {"MIT"}) != []


def test_a_third_party_asset_under_the_agpl_is_still_strong_copyleft() -> None:
    other = CHECK.Shipped("asset", "someone-else", LICENCE, ("the web bundle",))
    problems = CHECK._licence_problems(other, {}, set())
    assert any("strong copyleft never ships" in problem for problem in problems), problems
