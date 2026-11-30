"""Refuse an image build whose copied files are not readable by every user (AN-087, AN-095).

Every tracked file that a COPY of the five KNOTS Dockerfiles takes from its build context
(less the context's .dockerignore) must be readable by others, and every folder of a copied
tree searchable by others. Git under umask 077 checks files out as 0600; an image that kept
that mode, owned by root, cannot be read by its uid 10001. The Dockerfiles normalise modes
themselves; this check keeps the host checkout from being the next surprise.

A Dockerfile built by plain ``docker build`` (the editor, its egress proxy, the notebooks
image, and the backend image in CI and the kernel bench) must also build on the legacy
builder, which a host without buildx uses (Ubuntu's docker.io, AN-095): no BuildKit-only
syntax, so no ``COPY --chmod``. Its files and trees go through a build stage that runs
``chmod -R u=rwX,go=rX`` and git's executables get ``chmod 0755`` there. The check refuses
such a Dockerfile before any build starts.

Exit 0 when clean, 1 with the findings named (at most 20 paths) and the fix, 2 when git
cannot list the files.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import shutil
import stat
import subprocess
import sys
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

SHOWN = 20
FIX_FILES = "git ls-files -z | xargs -0 chmod go+r"
OCTAL_CHMOD = re.compile(r"^--chmod=0?[0-7]{3}$")
NORMALISE = "chmod -R u=rwX,go=rX"
EXECUTABLE_MODES = ("0755", "755")
LEGACY_COPY_FLAGS = ("--from=", "--chown=")
LEGACY_FROM_FLAGS = ("--platform=",)
BUILDKIT_DIRECTIVE = re.compile(r"^\s*#\s*(syntax|check)\s*=", re.IGNORECASE)
HEREDOC = re.compile(r"<<-?\s*[\"']?[A-Za-z_][A-Za-z0-9_]*")
LEGACY_FIX = "plain docker build on a host without buildx uses the legacy builder, which refuses it"


@dataclass(frozen=True)
class Image:
    """A KNOTS image: its Dockerfile, its build context and how it is built.

    ``plain_build`` is true when some build runs plain ``docker build`` on it, which takes
    the legacy builder on a host without buildx; ``docker compose build`` brings BuildKit.
    """

    dockerfile: str
    context: str
    ignore_file: str | None = None
    plain_build: bool = False


IMAGES: tuple[Image, ...] = (
    Image("infra/docker/backend.Dockerfile", ".", ".dockerignore", plain_build=True),
    Image("infra/docker/web.Dockerfile", ".", ".dockerignore"),
    Image("infra/editor/Dockerfile", "infra/editor", plain_build=True),
    Image("infra/editor/egress/Dockerfile", "infra/editor/egress", plain_build=True),
    Image("infra/notebooks/Dockerfile", "infra/notebooks", plain_build=True),
)


@dataclass(frozen=True)
class Copy:
    flags: tuple[str, ...]
    sources: tuple[str, ...]
    destination: str

    @property
    def from_stage(self) -> bool:
        return any(f.startswith("--from=") for f in self.flags)

    @property
    def chmod(self) -> str | None:
        return next((f for f in self.flags if f.startswith("--chmod=")), None)


@dataclass
class Stage:
    name: str | None
    copies: list[Copy] = field(default_factory=list)
    runs: list[tuple[int, str]] = field(default_factory=list)
    copy_order: list[int] = field(default_factory=list)


@dataclass(frozen=True)
class Unreadable:
    path: str
    mode: int
    directory: bool

    def line(self) -> str:
        kind = "folder" if self.directory else "file"
        return f"  {self.path} ({kind} {stat.S_IMODE(self.mode):04o})"


def instructions(text: str) -> Iterator[str]:
    pending = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not pending and (not line or line.startswith("#")):
            continue
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        yield pending + line
        pending = ""
    if pending:
        yield pending


def _copy(arguments: str) -> Copy:
    words = shlex.split(arguments, posix=True)
    flags = tuple(w for w in words if w.startswith("--"))
    rest = [w for w in words if not w.startswith("--")]
    if rest and rest[0].startswith("["):
        rest = list(json.loads(" ".join(rest)))
    return Copy(flags, tuple(rest[:-1]), rest[-1] if rest else "")


def stages(text: str) -> list[Stage]:
    found: list[Stage] = []
    for index, instruction in enumerate(instructions(text)):
        keyword, _, arguments = instruction.partition(" ")
        keyword = keyword.upper()
        if keyword == "FROM":
            words = arguments.split()
            named = len(words) >= 3 and words[1].upper() == "AS"
            found.append(Stage(words[2] if named else None))
        elif found and keyword in ("COPY", "ADD"):
            found[-1].copies.append(_copy(arguments))
            found[-1].copy_order.append(index)
        elif found and keyword == "RUN":
            found[-1].runs.append((index, arguments))
    return found


def context_copies(text: str) -> Iterator[Copy]:
    for stage in stages(text):
        yield from (c for c in stage.copies if not c.from_stage)


def _normalised_paths(run: str) -> list[str]:
    found: list[str] = []
    for part in re.split(r"&&|;", run):
        words = part.split()
        if " ".join(words[:3]) == NORMALISE:
            found.extend(words[3:])
    return found


def _covers(paths: Iterable[str], destination: str) -> bool:
    target = PurePosixPath(destination)
    return any(target == PurePosixPath(p) or PurePosixPath(p) in target.parents for p in paths)


def copy_findings(
    text: str, context: Path, executables: set[str], *, plain_build: bool = False
) -> list[str]:
    findings: list[str] = []
    every = stages(text)
    for number, stage in enumerate(every):
        final = number == len(every) - 1
        for copy, index in zip(stage.copies, stage.copy_order, strict=True):
            if copy.from_stage:
                continue
            shown = " ".join((*copy.flags, *copy.sources, copy.destination))
            if copy.chmod is None:
                later_runs = [run for i, run in stage.runs if i > index]
                later = [p for run in later_runs for p in _normalised_paths(run)]
                if final or not copy.destination.startswith("/"):
                    findings.append(
                        f"COPY {shown}: a tree goes to a build stage at an absolute path"
                    )
                elif not _covers(later, copy.destination):
                    findings.append(
                        f"COPY {shown}: no later `{NORMALISE}` covers {copy.destination}"
                    )
                elif plain_build:
                    findings.extend(
                        _executable_findings(copy, shown, later_runs, context, executables)
                    )
                continue
            if plain_build:
                continue
            if not OCTAL_CHMOD.match(copy.chmod):
                findings.append(f"COPY {shown}: --chmod is octal (Docker Engine 24)")
                continue
            for source in copy.sources:
                findings.extend(_single_file(copy.chmod, source, context, executables, shown))
    return findings


def _executable_paths(run: str) -> list[str]:
    found: list[str] = []
    for part in re.split(r"&&|;", run):
        words = part.split()
        if len(words) >= 3 and words[0] == "chmod" and words[1] in EXECUTABLE_MODES:
            found.extend(words[2:])
    return found


def _landing(copy: Copy, source: str, inside: PurePosixPath | None) -> str:
    destination = PurePosixPath(copy.destination)
    if inside is not None:
        return str(destination / inside)
    if len(copy.sources) > 1 or copy.destination.endswith("/"):
        return str(destination / PurePosixPath(source).name)
    return str(destination)


def _executable_findings(
    copy: Copy, shown: str, later_runs: Sequence[str], context: Path, executables: set[str]
) -> list[str]:
    kept = {p for run in later_runs for p in _executable_paths(run)}
    findings: list[str] = []
    for source in copy.sources:
        top = PurePosixPath((context / source).as_posix())
        for executable in sorted(PurePosixPath(e) for e in executables):
            if executable == top:
                landing = _landing(copy, source, None)
            elif top in executable.parents:
                landing = _landing(copy, source, executable.relative_to(top))
            else:
                continue
            if landing not in kept:
                name = executable.relative_to(PurePosixPath(context.as_posix()))
                findings.append(
                    f"COPY {shown}: {name} is executable in git; "
                    f"a later `chmod 0755 {landing}` in this stage keeps its bit"
                )
    return findings


def _leading_flags(arguments: str) -> list[str]:
    flags: list[str] = []
    for word in arguments.split():
        if not word.startswith("--"):
            break
        flags.append(word)
    return flags


def _refused_flags(keyword: str, flags: Sequence[str]) -> list[str]:
    allowed = {"COPY": LEGACY_COPY_FLAGS, "ADD": LEGACY_COPY_FLAGS, "FROM": LEGACY_FROM_FLAGS}
    taken = allowed.get(keyword, ())
    return [f for f in flags if "$" in f or not f.startswith(taken)]


def legacy_findings(text: str) -> list[str]:
    """BuildKit-only syntax that the legacy builder refuses (AN-095)."""
    findings = [
        f"{line.strip()}: a BuildKit parser directive; {LEGACY_FIX}"
        for line in text.splitlines()
        if BUILDKIT_DIRECTIVE.match(line)
    ]
    for instruction in instructions(text):
        keyword, _, arguments = instruction.partition(" ")
        keyword = keyword.upper()
        for flag in _refused_flags(keyword, _leading_flags(arguments)):
            fix = (
                f"; copy it into a build stage that runs `{NORMALISE}` and take it with COPY --from"
                if flag.startswith("--chmod")
                else ""
            )
            findings.append(f"{keyword} {flag}: BuildKit only; {LEGACY_FIX}{fix}")
        if keyword in ("RUN", "COPY", "ADD") and HEREDOC.search(arguments):
            findings.append(f"{keyword} {arguments}: a heredoc is BuildKit only; {LEGACY_FIX}")
    return findings


def dockerfile_findings(root: Path, image: Image, executables: set[str]) -> list[str]:
    text = (root / image.dockerfile).read_text(encoding="utf-8")
    found = copy_findings(text, root / image.context, executables, plain_build=image.plain_build)
    if image.plain_build:
        found = legacy_findings(text) + found
    return [f"{image.dockerfile}: {finding}" for finding in found]


def _single_file(
    chmod: str, source: str, context: Path, executables: set[str], shown: str
) -> list[str]:
    path = context / source
    if (
        path.is_dir()
        or source.endswith("/")
        or (not path.exists() and "." not in Path(source).name)
    ):
        return [f"COPY {shown}: {source} is a folder; it goes through a normalising stage"]
    wanted = "0755" if (context / source).as_posix() in executables else "0644"
    if chmod.removeprefix("--chmod=").rjust(4, "0") != wanted:
        return [f"COPY {shown}: {source} needs --chmod={wanted} (git's executable bit)"]
    return []


def ignore_patterns(text: str) -> list[tuple[bool, re.Pattern[str]]]:
    found: list[tuple[bool, re.Pattern[str]]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        keep = line.startswith("!")
        pattern = line.removeprefix("!").strip().strip("/")
        found.append((keep, re.compile(_regex(pattern))))
    return found


def _regex(pattern: str) -> str:
    out = ""
    index = 0
    while index < len(pattern):
        if pattern.startswith("**/", index):
            out += "(?:.*/)?"
            index += 3
        elif pattern.startswith("**", index):
            out += ".*"
            index += 2
        elif pattern[index] == "*":
            out += "[^/]*"
            index += 1
        elif pattern[index] == "?":
            out += "[^/]"
            index += 1
        else:
            out += re.escape(pattern[index])
            index += 1
    return f"^{out}$"


def ignored(path: str, patterns: Sequence[tuple[bool, re.Pattern[str]]]) -> bool:
    parts = path.split("/")
    prefixes = ["/".join(parts[: n + 1]) for n in range(len(parts))]
    result = False
    for keep, pattern in patterns:
        if any(pattern.match(p) for p in prefixes):
            result = not keep
    return result


def _git_listing(root: Path, *options: str) -> list[str]:
    git = shutil.which("git")
    if git is None:
        raise FileNotFoundError("git")
    listing = subprocess.run(  # noqa: S603 - git found on PATH, fixed arguments, no shell
        [git, "-C", str(root), "ls-files", "-z", *options], check=True, capture_output=True
    ).stdout
    return [p for p in listing.decode("utf-8", "surrogateescape").split("\0") if p]


def tracked(root: Path) -> list[str]:
    return _git_listing(root)


def executable_files(root: Path) -> set[str]:
    found: set[str] = set()
    for entry in _git_listing(root, "-s"):
        meta, _, path = entry.partition("\t")
        if meta.startswith("100755"):
            found.add((root / path).as_posix())
    return found


def _under(path: str, source: str) -> bool:
    clean = source.rstrip("/")
    return clean in ("", ".") or path == clean or path.startswith(f"{clean}/")


def copied(root: Path, image: Image, files: Sequence[str]) -> Iterator[tuple[str, str]]:
    context = PurePosixPath(image.context)
    patterns = []
    if image.ignore_file is not None and (root / image.ignore_file).is_file():
        patterns = ignore_patterns((root / image.ignore_file).read_text(encoding="utf-8"))
    inside = {
        p: str(PurePosixPath(p).relative_to(context)) if str(context) != "." else p
        for p in files
        if str(context) == "." or p.startswith(f"{context}/")
    }
    text = (root / image.dockerfile).read_text(encoding="utf-8")
    for copy in context_copies(text):
        for source in copy.sources:
            for path, relative in inside.items():
                if _under(relative, source) and not ignored(relative, patterns):
                    yield path, source.rstrip("/")


def _folders(path: str, source: str, context: str) -> Iterator[str]:
    relative = PurePosixPath(path)
    top = PurePosixPath(context) / source if context != "." else PurePosixPath(source)
    for parent in relative.parents:
        if parent == top or top in parent.parents:
            yield str(parent)


def unreadable(root: Path, images: Sequence[Image] = IMAGES) -> list[Unreadable]:
    files = tracked(root)
    found: dict[str, Unreadable] = {}
    for image in images:
        for path, source in copied(root, image, files):
            full = root / path
            try:
                info = full.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(info.st_mode):
                continue
            if not info.st_mode & stat.S_IROTH:
                found.setdefault(path, Unreadable(path, info.st_mode, directory=False))
            for folder in _folders(path, source, image.context):
                mode = (root / folder).stat().st_mode
                if (mode & (stat.S_IROTH | stat.S_IXOTH)) != (stat.S_IROTH | stat.S_IXOTH):
                    found.setdefault(folder, Unreadable(folder, mode, directory=True))
    return [found[k] for k in sorted(found)]


def report(found: Sequence[Unreadable]) -> str:
    files = [u for u in found if not u.directory]
    folders = [u for u in found if u.directory]
    lines = [
        f"readable-context: {len(found)} copied paths are not readable by every user "
        "(was git run under umask 077?); the build is refused before it starts:"
    ]
    lines += [u.line() for u in found[:SHOWN]]
    if len(found) > SHOWN:
        lines.append(f"  and {len(found) - SHOWN} more")
    if files:
        lines.append(f"fix a file: chmod go+r <file>; every tracked file: {FIX_FILES}")
    if folders:
        lines.append("fix a folder: chmod go+rx <folder>")
    lines.append("then run git and the build under umask 022")
    return "\n".join(lines)


def dockerfile_report(found: Sequence[str]) -> str:
    lines = [
        f"readable-context: {len(found)} Dockerfile findings; the build is refused before "
        "it starts:"
    ]
    lines += [f"  {finding}" for finding in found[:SHOWN]]
    if len(found) > SHOWN:
        lines.append(f"  and {len(found) - SHOWN} more")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None, images: Sequence[Image] = IMAGES) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args(argv)
    try:
        found = unreadable(args.root, images)
        executables = executable_files(args.root)
        refused = [f for i in images for f in dockerfile_findings(args.root, i, executables)]
    except (OSError, subprocess.CalledProcessError) as error:
        sys.stderr.write(f"readable-context: cannot list the tracked files: {error}\n")
        return 2
    if refused:
        sys.stderr.write(dockerfile_report(refused) + "\n")
    if found:
        sys.stderr.write(report(found) + "\n")
    if refused or found:
        return 1
    sys.stdout.write("readable-context: every copied file is readable\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
