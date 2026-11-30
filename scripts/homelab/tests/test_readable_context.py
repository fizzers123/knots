from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest
import readable_context
from readable_context import IMAGES, Image

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BUILD = HERE.parent / "build.sh"

DOCKERFILE = """FROM python:3.13.18-slim-trixie AS context
COPY capabilities /context/capabilities
RUN chmod -R u=rwX,go=rX /context

FROM python:3.13.18-slim-trixie
COPY --chmod=0644 pyproject.toml ./
COPY --from=context /context/capabilities /app/capabilities
"""
SCRATCH_IMAGES = (Image("Dockerfile", ".", ".dockerignore"),)


def _git(repo: Path, *args: str) -> None:
    git = shutil.which("git")
    assert git is not None
    subprocess.run(  # noqa: S603 - git found on PATH, fixed arguments, no shell
        [git, "-C", str(repo), *args], check=True, capture_output=True
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "checkout"
    (root / "capabilities" / "detection" / "silver").mkdir(parents=True)
    (root / "Dockerfile").write_text(DOCKERFILE)
    (root / ".dockerignore").write_text(".git\n**/__pycache__\nsecrets\n")
    (root / "pyproject.toml").write_text("[project]\n")
    (root / "capabilities" / "detection" / "capability.yaml").write_text("schemaVersion: 1\n")
    notebook = root / "capabilities" / "detection" / "silver" / "silver-taxii-cti.ipynb"
    notebook.write_text("{}\n")
    (root / "secrets").mkdir()
    (root / "secrets" / "dev.txt").write_text("not a value\n")
    (root / "notes.txt").write_text("not copied\n")
    for path in root.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    return root


def _check(root: Path) -> list[str]:
    return [u.path for u in readable_context.unreadable(root, SCRATCH_IMAGES)]


def test_a_world_readable_checkout_passes(repo: Path) -> None:
    assert _check(repo) == []


def test_a_0600_file_the_image_copies_is_refused_with_its_name_and_the_fix(repo: Path) -> None:
    notebook = "capabilities/detection/silver/silver-taxii-cti.ipynb"
    (repo / notebook).chmod(0o600)
    assert _check(repo) == [notebook]
    found = readable_context.unreadable(repo, SCRATCH_IMAGES)
    message = readable_context.report(found)
    assert f"  {notebook} (file 0600)" in message
    assert "chmod go+r <file>" in message
    assert "git ls-files -z | xargs -0 chmod go+r" in message
    (repo / notebook).chmod(0o644)
    assert _check(repo) == []


def test_a_0600_single_file_copy_is_refused(repo: Path) -> None:
    (repo / "pyproject.toml").chmod(0o600)
    assert _check(repo) == ["pyproject.toml"]


def test_a_folder_of_a_copied_tree_others_cannot_search_is_refused(repo: Path) -> None:
    (repo / "capabilities" / "detection").chmod(0o700)
    try:
        found = readable_context.unreadable(repo, SCRATCH_IMAGES)
    finally:
        (repo / "capabilities" / "detection").chmod(0o755)
    assert [(u.path, u.directory) for u in found] == [("capabilities/detection", True)]
    assert "chmod go+rx <folder>" in readable_context.report(found)


def test_what_no_image_copies_is_not_checked(repo: Path) -> None:
    (repo / "notes.txt").chmod(0o600)
    (repo / "secrets" / "dev.txt").chmod(0o600)
    untracked = repo / "capabilities" / "detection" / "draft.ipynb"
    untracked.write_text("{}\n")
    untracked.chmod(0o600)
    assert _check(repo) == []


def test_the_report_names_at_most_20_paths(repo: Path) -> None:
    folder = repo / "capabilities" / "detection" / "fixtures"
    folder.mkdir()
    folder.chmod(0o755)
    for index in range(25):
        (folder / f"page_{index:02}.json").write_text("{}\n")
        (folder / f"page_{index:02}.json").chmod(0o600)
    _git(repo, "add", "-A")
    found = readable_context.unreadable(repo, SCRATCH_IMAGES)
    assert len(found) == 25
    message = readable_context.report(found)
    assert message.count(" (file 0600)") == 20
    assert "  and 5 more" in message


def test_the_command_exits_1_on_a_refusal_and_0_when_clean(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert readable_context.main(["--root", str(repo)], SCRATCH_IMAGES) == 0
    (repo / "pyproject.toml").chmod(0o600)
    assert readable_context.main(["--root", str(repo)], SCRATCH_IMAGES) == 1
    assert "pyproject.toml (file 0600)" in capsys.readouterr().err


def test_without_a_git_checkout_the_command_exits_2(tmp_path: Path) -> None:
    assert readable_context.main(["--root", str(tmp_path)], SCRATCH_IMAGES) == 2


def test_make_homelab_build_runs_the_check_before_any_build() -> None:
    script = BUILD.read_text()
    check = script.index("scripts/homelab/readable_context.py")
    assert check < script.index("compose build")
    assert check < script.index("infra/editor/build.sh")


def test_the_check_covers_the_five_dockerfiles() -> None:
    assert sorted(i.dockerfile for i in IMAGES) == [
        "infra/docker/backend.Dockerfile",
        "infra/docker/web.Dockerfile",
        "infra/editor/Dockerfile",
        "infra/editor/egress/Dockerfile",
        "infra/notebooks/Dockerfile",
    ]


@pytest.mark.parametrize("image", IMAGES, ids=lambda i: i.dockerfile)
def test_every_context_copy_is_a_single_file_with_chmod_or_goes_through_a_normalising_stage(
    image: Image,
) -> None:
    text = (ROOT / image.dockerfile).read_text(encoding="utf-8")
    executables = readable_context.executable_files(ROOT)
    assert readable_context.dockerfile_findings(ROOT, image, executables) == []
    assert list(readable_context.context_copies(text)), "the Dockerfile copies from its context"


PLAIN_BUILD_SCRIPTS = {
    "infra/editor/build.sh": "infra/editor/Dockerfile",
    "infra/editor/egress/build.sh": "infra/editor/egress/Dockerfile",
    "infra/notebooks/run.sh": "infra/notebooks/Dockerfile",
}
PLAIN_BUILD = re.compile(r"\bdocker\s+(?:image\s+)?build\b")
DOCKERFILE_FLAG = re.compile(r"\s-f\s+\"?(?:\$root/)?([\w./-]*Dockerfile)")
SCRIPT_SUFFIXES = (".sh", ".yml", ".yaml", ".mk")


def _plain_builds() -> dict[str, str]:
    found: dict[str, str] = {}
    for path in readable_context.tracked(ROOT):
        if "/tests/" in f"/{path}" or not (
            path.endswith(SCRIPT_SUFFIXES) or path.rsplit("/", 1)[-1] == "Makefile"
        ):
            continue
        for number, line in enumerate((ROOT / path).read_text(encoding="utf-8").splitlines()):
            if line.strip().startswith("#") or not PLAIN_BUILD.search(line):
                continue
            named = DOCKERFILE_FLAG.search(line)
            assert named or path in PLAIN_BUILD_SCRIPTS, (
                f"{path}:{number + 1} runs plain docker build: name its Dockerfile here and "
                "mark the image plain_build in readable_context.IMAGES"
            )
            found[f"{path}:{number + 1}"] = named.group(1) if named else PLAIN_BUILD_SCRIPTS[path]
    return found


def test_every_plain_docker_build_in_the_repository_is_of_a_plain_built_image() -> None:
    builds = _plain_builds()
    assert set(PLAIN_BUILD_SCRIPTS) <= {site.split(":")[0] for site in builds}
    assert set(builds.values()) == {i.dockerfile for i in IMAGES if i.plain_build}


def test_the_images_built_by_plain_docker_build() -> None:
    assert sorted(i.dockerfile for i in IMAGES if i.plain_build) == [
        "infra/docker/backend.Dockerfile",
        "infra/editor/Dockerfile",
        "infra/editor/egress/Dockerfile",
        "infra/notebooks/Dockerfile",
    ]


LEGACY_CLEAN = """FROM python:3.13.18-slim-trixie AS context
COPY requirements.txt entrypoint.sh /context/
COPY knots_editor /context/knots_editor
RUN chmod -R u=rwX,go=rX /context && chmod 0755 /context/entrypoint.sh

FROM python:3.13.18-slim-trixie
COPY --from=context /context/requirements.txt /context/entrypoint.sh /opt/knots/
COPY --from=context --chown=10001:10001 /context/knots_editor /opt/knots/knots_editor
"""


def _legacy(text: str, executables: set[str] | None = None) -> list[str]:
    found = readable_context.legacy_findings(text)
    return found + readable_context.copy_findings(
        text, ROOT / "infra" / "editor", executables or set(), plain_build=True
    )


ENTRYPOINT = (ROOT / "infra" / "editor" / "entrypoint.sh").as_posix()


def test_the_legacy_check_passes_a_dockerfile_of_stages_and_copy_from() -> None:
    assert _legacy(LEGACY_CLEAN, {ENTRYPOINT}) == []


def test_the_legacy_check_refuses_copy_chmod_and_names_the_fix() -> None:
    text = "FROM python:3.13.18-slim-trixie\nCOPY --chmod=0644 requirements.txt /opt/knots/\n"
    [finding] = _legacy(text)
    assert finding.startswith("COPY --chmod=0644: BuildKit only;")
    assert "legacy builder" in finding
    assert "build stage that runs `chmod -R u=rwX,go=rX` and take it with COPY --from" in finding


def test_a_buildkit_built_image_may_still_copy_with_chmod() -> None:
    text = "FROM python:3.13.18-slim-trixie\nCOPY --chmod=0644 requirements.txt /opt/knots/\n"
    assert readable_context.copy_findings(text, ROOT / "infra" / "editor", set()) == []


@pytest.mark.parametrize(
    ("line", "named"),
    [
        ("RUN --mount=type=cache,target=/root/.cache pip install x", "RUN --mount="),
        ("RUN --network=none true", "RUN --network=none"),
        ("COPY --chown=$UID:$GID requirements.txt /opt/knots/", "COPY --chown=$UID:$GID"),
        ("COPY --link requirements.txt /opt/knots/", "COPY --link"),
        ("COPY --parents knots_editor/ /opt/", "COPY --parents"),
        ("ADD --checksum=sha256:00 https://example.invalid/x /x", "ADD --checksum="),
        ("FROM --platform=$BUILDPLATFORM python:3.13.18-slim-trixie", "FROM --platform="),
        ("RUN <<EOF", "heredoc"),
        ("COPY <<-'EOT' /opt/knots/x.txt", "heredoc"),
    ],
)
def test_the_legacy_check_refuses_buildkit_only_syntax(line: str, named: str) -> None:
    text = f"FROM python:3.13.18-slim-trixie AS context\n{line}\n"
    found = readable_context.legacy_findings(text)
    assert any(named in f and "BuildKit only" in f for f in found), found


@pytest.mark.parametrize("directive", ["# syntax=docker/dockerfile:1", "#check=error=true"])
def test_the_legacy_check_refuses_a_buildkit_parser_directive(directive: str) -> None:
    [finding] = readable_context.legacy_findings(f"{directive}\nFROM python:3.13.18-slim-trixie\n")
    assert "BuildKit parser directive" in finding


def test_the_legacy_check_wants_chmod_0755_for_gits_executables() -> None:
    without = LEGACY_CLEAN.replace(" && chmod 0755 /context/entrypoint.sh", "")
    [finding] = _legacy(without, {ENTRYPOINT})
    assert "entrypoint.sh is executable in git" in finding
    assert "`chmod 0755 /context/entrypoint.sh`" in finding


def test_the_legacy_check_wants_chmod_0755_inside_a_copied_tree() -> None:
    executable = (ROOT / "infra" / "editor" / "knots_editor" / "tool.sh").as_posix()
    [finding] = _legacy(LEGACY_CLEAN, {ENTRYPOINT, executable})
    assert "knots_editor/tool.sh is executable in git" in finding
    assert "`chmod 0755 /context/knots_editor/tool.sh`" in finding


def test_the_command_refuses_a_plain_built_dockerfile_with_buildkit_syntax(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    plain = (Image("Dockerfile", ".", ".dockerignore", plain_build=True),)
    assert readable_context.main(["--root", str(repo)], plain) == 1
    message = capsys.readouterr().err
    assert "readable-context: 1 Dockerfile findings" in message
    assert "Dockerfile: COPY --chmod=0644: BuildKit only" in message
    (repo / "Dockerfile").write_text(
        DOCKERFILE.replace(
            "COPY capabilities /context/capabilities\n",
            "COPY capabilities /context/capabilities\nCOPY pyproject.toml /context/\n",
        ).replace(
            "COPY --chmod=0644 pyproject.toml ./\n",
            "COPY --from=context /context/pyproject.toml ./\n",
        )
    )
    assert readable_context.main(["--root", str(repo)], plain) == 0


def test_the_static_check_refuses_a_copy_without_chmod_in_the_final_stage() -> None:
    text = "FROM python:3.13.18-slim-trixie\nCOPY capabilities /app/capabilities\n"
    [finding] = readable_context.copy_findings(text, ROOT, set())
    assert "build stage" in finding


def test_the_static_check_refuses_a_tree_without_its_normalising_run() -> None:
    text = (
        "FROM python:3.13.18-slim-trixie AS context\n"
        "COPY capabilities /context/capabilities\n"
        "RUN chmod -R u=rwX,go=rX /elsewhere\n"
        "FROM python:3.13.18-slim-trixie\n"
        "COPY --from=context /context/capabilities /app/capabilities\n"
    )
    [finding] = readable_context.copy_findings(text, ROOT, set())
    assert "no later `chmod -R u=rwX,go=rX` covers /context/capabilities" in finding


def test_the_static_check_refuses_chmod_on_a_folder_and_a_symbolic_mode() -> None:
    folder = "FROM python:3.13.18-slim-trixie\nCOPY --chmod=0644 capabilities /app/capabilities\n"
    [finding] = readable_context.copy_findings(folder, ROOT, set())
    assert "is a folder" in finding
    symbolic = "FROM python:3.13.18-slim-trixie\nCOPY --chmod=u=rwX,go=rX pyproject.toml ./\n"
    [finding] = readable_context.copy_findings(symbolic, ROOT, set())
    assert "octal" in finding


def test_the_static_check_wants_0755_for_a_file_with_gits_executable_bit() -> None:
    entrypoint = ROOT / "infra" / "editor" / "entrypoint.sh"
    text = "FROM python:3.13.18-slim-trixie\nCOPY --chmod=0644 entrypoint.sh /opt/\n"
    [finding] = readable_context.copy_findings(
        text, ROOT / "infra" / "editor", {entrypoint.as_posix()}
    )
    assert "--chmod=0755" in finding
