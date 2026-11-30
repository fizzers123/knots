#!/usr/bin/env bash
# usage: scripts/release/export-public.sh <dir> --author "<name> <email>"
#          [--ref <ref>] [--site-dir <folder>] [--allow-no-site]
# OS-006: writes a new repository in <dir> with one commit that holds exactly the tracked
# tree of <ref> (default main) of this checkout, read from the object database, never from
# the working tree. It refuses a tracked file that .gitignore ignores, a tree that would not
# be byte-identical to <ref>'s, and any finding of OS-003's private scan. Then it runs
# make setup and make check inside the export, through the guard, in a stranger's
# environment, and leaves the export holding only its commit. It never adds a remote and
# never pushes. Its own lines name no absolute path, and it never echoes the author.
# Exit: 0 exported and checked; 1 refused, nothing left behind; 2 usage;
#       3 exported, but setup, check or a root probe failed, or they changed the tree.
set -euo pipefail

MESSAGE="KNOTS: initial public commit"
TOOLING=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
GUARD=$TOOLING/scripts/orchestration/guard.sh
CALLER_VENV=${VIRTUAL_ENV:-}
unset VIRTUAL_ENV GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
  GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE GIT_CEILING_DIRECTORIES
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0

say() { echo "export: $*"; }
usage() { echo "export-public: $*" >&2; echo "usage: scripts/release/export-public.sh <dir> --author \"<name> <email>\" [--ref <ref>] [--site-dir <folder>] [--allow-no-site]" >&2; exit 2; }
refuse() { echo "export-public: refused: $*" >&2; exit 1; }

DIR_ARG="" AUTHOR="" REF=main SITE_DIR="" ALLOW_NO_SITE=no
while [ $# -gt 0 ]; do
  case $1 in
    --author) [ $# -ge 2 ] || usage "--author needs a value"; AUTHOR=$2; shift 2 ;;
    --ref) [ $# -ge 2 ] || usage "--ref needs a value"; REF=$2; shift 2 ;;
    --site-dir) [ $# -ge 2 ] || usage "--site-dir needs a value"; SITE_DIR=$2; shift 2 ;;
    --allow-no-site) ALLOW_NO_SITE=yes; shift ;;
    -*) usage "unknown option $1" ;;
    *) [ -z "$DIR_ARG" ] || usage "one <dir> only"; DIR_ARG=$1; shift ;;
  esac
done
[ -n "$DIR_ARG" ] || usage "no <dir>"
[ -n "$AUTHOR" ] || usage "no --author: the author is never taken from git config"
AUTHOR_PATTERN='^([^<>]*[^<> ]) <([^<>[:space:]@]+@[^<>[:space:]@]+)>$'
[[ $AUTHOR =~ $AUTHOR_PATTERN ]] || usage "--author must read \"<name> <email>\""
AUTHOR_NAME=${BASH_REMATCH[1]} AUTHOR_EMAIL=${BASH_REMATCH[2]}
[ -x "$GUARD" ] || refuse "the guard scripts/orchestration/guard.sh is missing or not executable"

COMMIT=$(git -C "$TOOLING" rev-parse --verify --quiet "$REF^{commit}") || refuse "no commit $REF"
SOURCE_TREE=$(git -C "$TOOLING" rev-parse "$COMMIT^{tree}")

SITE_DIR=$(realpath -m "${SITE_DIR:-$TOOLING/infra/site}")
SITE_MISSING=()
for site_file in site.env private-words.txt; do
  [ -f "$SITE_DIR/$site_file" ] || SITE_MISSING+=("$site_file")
done
if [ ${#SITE_MISSING[@]} -gt 0 ] && [ "$ALLOW_NO_SITE" = no ]; then
  refuse "the site folder has no ${SITE_MISSING[*]}: an export without the owner's site file and deny list proves nothing (--allow-no-site for a stranger's checkout)"
fi

DIR=$(realpath -m "$DIR_ARG")
PARENT=$(dirname "$DIR")
[ -d "$PARENT" ] || refuse "the parent folder of the export does not exist"
if [ -e "$DIR" ]; then
  [ -d "$DIR" ] && [ ! -L "$DIR_ARG" ] || refuse "the export path exists and is not a folder"
  [ -z "$(ls -A "$DIR")" ] || refuse "the export folder is not empty"
  EXISTED=yes
else
  EXISTED=no
fi

refuse_unless_ignored_here() {
  local probe=$1 top rel
  [ "$(git -C "$probe" rev-parse --is-inside-git-dir 2>/dev/null || echo outside)" != true ] ||
    refuse "the export would be inside a .git folder"
  top=$(git -C "$probe" rev-parse --show-toplevel 2>/dev/null) || return 0
  top=$(realpath "$top")
  [ "$DIR" != "$top" ] || refuse "the export would be the top of a working tree"
  rel=${DIR#"$top"/}
  [ -z "$(git -C "$top" ls-files -- ":(literal)$rel")" ] || refuse "the export would hold tracked paths of the working tree around it"
  git -C "$top" check-ignore -q -- "$rel/" ||
    refuse "the working tree around the export does not ignore it: choose an ignored folder, such as var/public-export"
  if [ "$(git -C "$top" rev-parse --path-format=absolute --git-common-dir)" = \
       "$(git -C "$TOOLING" rev-parse --path-format=absolute --git-common-dir)" ] &&
     [ -n "$(git -C "$TOOLING" ls-tree -r --name-only "$COMMIT" -- ":(literal)$rel")" ]; then
    refuse "the export would be inside tracked paths of $REF"
  fi
}
if [ "$EXISTED" = yes ]; then refuse_unless_ignored_here "$DIR"; else refuse_unless_ignored_here "$PARENT"; fi

WROTE=no KEEP=no
remove_what_was_written() {
  [ "$WROTE" = yes ] && [ "$KEEP" = no ] || return 0
  if [ "$EXISTED" = yes ]; then find "$DIR" -mindepth 1 -delete; else rm -rf -- "$DIR"; fi
}
trap remove_what_was_written EXIT

xgit() { git -C "$DIR" "$@"; }

WROTE=yes
mkdir -p "$DIR"
xgit init --quiet --template= --initial-branch=main
git -C "$TOOLING" archive --format=tar "$COMMIT" | tar -x -C "$DIR"

IGNORED=$(xgit ls-files --others --ignored --exclude-standard)
if [ -n "$IGNORED" ]; then
  while IFS= read -r ignored_path; do echo "export-public: a tracked file that .gitignore ignores: $ignored_path" >&2; done <<<"$IGNORED"
  refuse "$(wc -l <<<"$IGNORED") tracked file(s) that .gitignore ignores: untrack them, or stop ignoring them"
fi

xgit add --all
EXPORT_TREE=$(xgit write-tree)
[ "$EXPORT_TREE" = "$SOURCE_TREE" ] ||
  refuse "the exported tree differs from $REF's (attributes, filters, modes or submodules): nothing is committed"

SCAN=(uv run vs-repo-lint --root "$DIR")
if [ ${#SITE_MISSING[@]} -eq 0 ]; then
  SCAN+=(--site-dir "$SITE_DIR")
  SCAN_KIND="with the site file and the deny list"
else
  SCAN_KIND="without the owner's site files (--allow-no-site)"
fi
SCAN+=(private)
set +e
(cd "$TOOLING" && "${SCAN[@]}")
scan_status=$?
set -e
case $scan_status in
  0) SCAN_RESULT="clean, $SCAN_KIND" ;;
  1) refuse "the private scan found values of the owner's site in the export (above: path, line and key)" ;;
  *) refuse "the private scan could not run (exit $scan_status)" ;;
esac

EXPORT_TIME="$(date -u +%s) +0000"
EXPORT_COMMIT=$(GIT_AUTHOR_NAME=$AUTHOR_NAME GIT_AUTHOR_EMAIL=$AUTHOR_EMAIL GIT_AUTHOR_DATE=$EXPORT_TIME \
  GIT_COMMITTER_NAME=$AUTHOR_NAME GIT_COMMITTER_EMAIL=$AUTHOR_EMAIL GIT_COMMITTER_DATE=$EXPORT_TIME \
  xgit -c core.logAllRefUpdates=false commit-tree "$EXPORT_TREE" -m "$MESSAGE")
xgit -c core.logAllRefUpdates=false update-ref refs/heads/main "$EXPORT_COMMIT"
KEEP=yes
FILE_COUNT=$(xgit ls-files | wc -l)
say "commit $EXPORT_COMMIT"
say "files $FILE_COUNT"
say "scan $SCAN_RESULT"

stranger_path() {
  local entry kept="" IFS=:
  for entry in $PATH; do
    case $entry in
      /*) ;;
      *) continue ;;
    esac
    case $entry in "$TOOLING" | "$TOOLING"/* | "$DIR" | "$DIR"/*) continue ;; esac
    [ -z "$CALLER_VENV" ] || [ "$entry" != "$CALLER_VENV/bin" ] || continue
    kept=${kept:+$kept:}$entry
  done
  printf '%s' "$kept"
}
STRANGER_PATH=$(stranger_path)

stranger() (
  for name in $(compgen -e); do
    case $name in HOME | TMPDIR | VIBESOAR_TEST_DATABASE_URL | GUARD_*) ;; *) unset "$name" 2>/dev/null || true ;; esac
  done
  export PATH=$STRANGER_PATH LANG=C.UTF-8 GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 VIBESOAR_REQUIRE_DB=1
  exec "$@"
)

FAILED=no
in_export() {
  local label=$1 path
  path=$(realpath -m -- "$2" 2>/dev/null) || path=""
  [ -n "$2" ] || path=""
  case $path in
    "$DIR") say "root $label: ." ;;
    "$DIR"/*) say "root $label: ${path#"$DIR"/}" ;;
    *) echo "export-public: $label resolves outside the export" >&2; FAILED=yes ;;
  esac
}
probe() { (cd "$DIR" && stranger "$@") 2>&1 || true; }

probe_roots() {
  in_export "git toplevel" "$(probe git rev-parse --show-toplevel)"
  if [ -f "$DIR/pyproject.toml" ]; then
    in_export "uv environment" "$(probe uv run --no-sync python -c 'import sys; print(sys.prefix)')"
    in_export "ruff settings" "$(probe uv run --no-sync ruff check --show-settings pyproject.toml | sed -n 's/^Settings path: "\(.*\)"$/\1/p')"
    in_export "mypy config" "$(probe uv run --no-sync mypy -v --cache-dir=/dev/null -c 'x = 1' | sed -n 's/^LOG: *Config File: *//p')"
  fi
  if [ -f "$DIR/pnpm-workspace.yaml" ]; then
    in_export "pnpm workspace" "$(probe pnpm root -w)"
  fi
}

guarded_make() {
  local target=$1 status
  set +e
  (cd "$TOOLING" && stranger "$GUARD" make --no-print-directory -C "$DIR" "$target")
  status=$?
  set -e
  return $status
}

SETUP_RESULT="not run" CHECK_RESULT="not run"
if guarded_make setup; then
  SETUP_RESULT=passed
  probe_roots
  if [ "$FAILED" = no ]; then
    if guarded_make check; then CHECK_RESULT=passed; else CHECK_RESULT="failed (exit $?)"; FAILED=yes; fi
  else
    CHECK_RESULT="not run: a tool resolves outside the export"
  fi
else
  SETUP_RESULT="failed (exit $?)"
  FAILED=yes
fi

CHANGED=$(xgit status --porcelain=v1 --untracked-files=all)
if [ -n "$CHANGED" ]; then
  while IFS= read -r line; do echo "export-public: setup or check changed the tree: $line" >&2; done <<<"$CHANGED"
  TREE_RESULT="changed by setup or check"
  FAILED=yes
else
  TREE_RESULT="unchanged by setup and check"
fi
xgit clean -ffdxq
xgit checkout --quiet -- .
[ -z "$(xgit status --porcelain=v1 --ignored --untracked-files=all)" ] || { echo "export-public: the export could not be cleaned" >&2; FAILED=yes; }

echo
say "commit $EXPORT_COMMIT"
say "files $FILE_COUNT"
say "scan $SCAN_RESULT"
say "setup $SETUP_RESULT"
say "check $CHECK_RESULT"
say "tree $TREE_RESULT"
say "no remote, nothing pushed"
[ "$FAILED" = no ] || exit 3
