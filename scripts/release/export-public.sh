#!/usr/bin/env bash
# usage: scripts/release/export-public.sh <dir> --author "<name> <email>"
#          [--ref <ref>] [--site-dir <folder>] [--allow-no-site]
#          [--onto <commit> --published <local clone> [--since <ref>] [--message-file <file>]]
# OS-006: writes a new repository in <dir> with one commit that holds exactly the tracked
# tree of <ref> (default main) of this checkout, read from the object database, never from
# the working tree. It refuses a tracked file that .gitignore ignores, a tree that would not
# be byte-identical to <ref>'s, and any finding of OS-003's private scan. Then it runs
# make setup and make check inside the export, through the guard, in a stranger's
# environment, and leaves the export holding only its commit. It never adds a remote and
# never pushes. Its own lines name no absolute path, and it never echoes the author.
# OS-012: with --onto, the commit's parent is the published commit, fetched from a local clone
# of the public repository (a local path only, never a network transport), and its message
# lists the private first-parent titles since the last export, scrubbed of commit ids and
# scanned by VL-11. It refuses when the published main is not an ancestor of the new commit,
# so a push never needs force. Every export is recorded in var/release/public-exports.tsv.
# Exit: 0 exported and checked; 1 refused, nothing left behind; 2 usage;
#       3 exported, but setup, check or a root probe failed, or they changed the tree.
set -euo pipefail

MESSAGE="KNOTS: initial public commit"
UPDATE_SUBJECT="KNOTS: public update"
COMMIT_ID_PATTERN='\b[0-9a-fA-F]{7,40}\b'
TOOLING=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
GUARD=$TOOLING/scripts/orchestration/guard.sh
CALLER_VENV=${VIRTUAL_ENV:-}
unset VIRTUAL_ENV GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
  GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE GIT_CEILING_DIRECTORIES
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0

say() { echo "export: $*"; }
usage() { echo "export-public: $*" >&2; echo "usage: scripts/release/export-public.sh <dir> --author \"<name> <email>\" [--ref <ref>] [--site-dir <folder>] [--allow-no-site] [--onto <commit> --published <local clone> [--since <ref>] [--message-file <file>]]" >&2; exit 2; }
refuse() { echo "export-public: refused: $*" >&2; exit 1; }

DIR_ARG="" AUTHOR="" REF=main SITE_DIR="" ALLOW_NO_SITE=no
ONTO="" PUBLISHED_ARG="" SINCE="" MESSAGE_ARG=""
while [ $# -gt 0 ]; do
  case $1 in
    --author) [ $# -ge 2 ] || usage "--author needs a value"; AUTHOR=$2; shift 2 ;;
    --ref) [ $# -ge 2 ] || usage "--ref needs a value"; REF=$2; shift 2 ;;
    --site-dir) [ $# -ge 2 ] || usage "--site-dir needs a value"; SITE_DIR=$2; shift 2 ;;
    --allow-no-site) ALLOW_NO_SITE=yes; shift ;;
    --onto) [ $# -ge 2 ] || usage "--onto needs a value"; ONTO=$2; shift 2 ;;
    --published) [ $# -ge 2 ] || usage "--published needs a value"; PUBLISHED_ARG=$2; shift 2 ;;
    --since) [ $# -ge 2 ] || usage "--since needs a value"; SINCE=$2; shift 2 ;;
    --message-file) [ $# -ge 2 ] || usage "--message-file needs a value"; MESSAGE_ARG=$2; shift 2 ;;
    -*) usage "unknown option $1" ;;
    *) [ -z "$DIR_ARG" ] || usage "one <dir> only"; DIR_ARG=$1; shift ;;
  esac
done
[ -n "$DIR_ARG" ] || usage "no <dir>"
[ -n "$AUTHOR" ] || usage "no --author: the author is never taken from git config"
AUTHOR_PATTERN='^([^<>]*[^<> ]) <([^<>[:space:]@]+@[^<>[:space:]@]+)>$'
[[ $AUTHOR =~ $AUTHOR_PATTERN ]] || usage "--author must read \"<name> <email>\""
AUTHOR_NAME=${BASH_REMATCH[1]} AUTHOR_EMAIL=${BASH_REMATCH[2]}
if [ -n "$ONTO" ] || [ -n "$PUBLISHED_ARG" ]; then
  [ -n "$ONTO" ] && [ -n "$PUBLISHED_ARG" ] || usage "--onto and --published go together: the published commit and the local clone it is fetched from"
  UPDATE=yes
else
  [ -z "$SINCE" ] || usage "--since needs --onto"
  [ -z "$MESSAGE_ARG" ] || usage "--message-file needs --onto"
  UPDATE=no
fi
[ -x "$GUARD" ] || refuse "the guard scripts/orchestration/guard.sh is missing or not executable"

COMMIT=$(git -C "$TOOLING" rev-parse --verify --quiet "$REF^{commit}") || refuse "no commit $REF"
SOURCE_TREE=$(git -C "$TOOLING" rev-parse "$COMMIT^{tree}")
RECORD_DIR=$TOOLING/var/release
RECORD=$RECORD_DIR/public-exports.tsv
PRIVATE_COMMON=$(git -C "$TOOLING" rev-parse --path-format=absolute --git-common-dir)

local_git() { git -c protocol.allow=never -c protocol.file.allow=always "$@"; }

if [ "$UPDATE" = yes ]; then
  [ -d "$PUBLISHED_ARG" ] || refuse "--published must be a local folder holding a clone of the public repository, never a URL"
  PUBLISHED=$(realpath "$PUBLISHED_ARG")
  PUBLISHED_COMMON=$(git -C "$PUBLISHED" rev-parse --path-format=absolute --git-common-dir 2>/dev/null) ||
    refuse "--published is not a git repository"
  [ "$(realpath "$PUBLISHED_COMMON")" != "$(realpath "$PRIVATE_COMMON")" ] ||
    refuse "--published is this private repository, not a clone of the public one"
  PUBLISHED_TIP=$(local_git ls-remote "$PUBLISHED" refs/heads/main | awk '$2 == "refs/heads/main" { print $1 }')
  [ -n "$PUBLISHED_TIP" ] || refuse "the published clone has no main branch"
  if [ -n "$SINCE" ]; then
    SINCE_COMMIT=$(git -C "$TOOLING" rev-parse --verify --quiet "$SINCE^{commit}") || refuse "no commit $SINCE for --since"
    git -C "$TOOLING" merge-base --is-ancestor "$SINCE_COMMIT" "$COMMIT" || refuse "--since is not an ancestor of $REF"
  fi
  if [ -n "$MESSAGE_ARG" ]; then
    [ -f "$MESSAGE_ARG" ] && [ -r "$MESSAGE_ARG" ] || refuse "the --message-file cannot be read"
    [ -n "$(tr -d '[:space:]' <"$MESSAGE_ARG")" ] || refuse "the --message-file is empty"
  fi
fi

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

WROTE=no KEEP=no MESSAGE_SCAN=""
remove_what_was_written() {
  [ -z "$MESSAGE_SCAN" ] || rm -rf -- "$MESSAGE_SCAN"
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

fetch_the_published_history() {
  local_git -C "$DIR" fetch --quiet --no-tags --no-write-fetch-head "$PUBLISHED" "$PUBLISHED_TIP" ||
    refuse "the published main could not be fetched from the local clone"
  local in_private
  in_private=$(xgit rev-list "$PUBLISHED_TIP" | git -C "$TOOLING" cat-file --batch-check | grep -v ' missing$' || true)
  if [ -n "$in_private" ]; then
    refuse "the published history holds commits of this private repository: --published must be a clone of the public one"
  fi
  ONTO_COMMIT=$(xgit rev-parse --verify --quiet "$ONTO^{commit}") ||
    refuse "--onto is not a commit of the published main"
  xgit merge-base --is-ancestor "$ONTO_COMMIT" "$PUBLISHED_TIP" ||
    refuse "--onto is not a commit of the published main"
  xgit merge-base --is-ancestor "$PUBLISHED_TIP" "$ONTO_COMMIT" ||
    refuse "the published main is not an ancestor of the new commit: a push would need force (fetch the public repository and export --onto its main)"
  ONTO_TREE=$(xgit rev-parse "$ONTO_COMMIT^{tree}")
}

recorded_source() {
  [ -f "$RECORD" ] || return 1
  awk -F '\t' -v public="$1" '$1 == public { found = $2 } END { if (found == "") exit 1; print found }' "$RECORD"
}

find_the_start() {
  local recorded
  if [ -n "$SINCE" ]; then
    SINCE_HOW="from --since"
  elif recorded=$(recorded_source "$ONTO_COMMIT") &&
       git -C "$TOOLING" merge-base --is-ancestor "$recorded" "$COMMIT" 2>/dev/null; then
    SINCE_COMMIT=$recorded SINCE_HOW="from the record"
  elif SINCE_COMMIT=$(git -C "$TOOLING" log --first-parent --format='%H %T' "$COMMIT" |
                      awk -v tree="$ONTO_TREE" '$2 == tree { print $1; exit }') && [ -n "$SINCE_COMMIT" ]; then
    SINCE_HOW="by its tree"
  else
    refuse "the private commit the published one was exported from is unknown: not in the record, no commit of $REF has its tree (name it with --since)"
  fi
}

is_private_commit_id() {
  local token=$1
  [[ $token =~ [0-9] ]] && return 0
  git -C "$TOOLING" rev-parse --verify --quiet "$token^{object}" >/dev/null 2>&1
}

scrub_commit_ids() {
  local text token replaced=0
  text=$(cat)
  while IFS= read -r token; do
    [ -n "$token" ] || continue
    if is_private_commit_id "$token"; then
      text=$(sed -E "s/\b$token\b/<commit>/g" <<<"$text")
      replaced=$((replaced + 1))
    fi
  done < <(grep -oE "$COMMIT_ID_PATTERN" <<<"$text" | sort -u)
  printf '%s\n' "$text"
  echo "$replaced" >"$MESSAGE_SCAN/replaced"
}

private_titles() {
  git -C "$TOOLING" log --first-parent --reverse --format=%s "$SINCE_COMMIT..$COMMIT" | awk 'NF && !seen[$0]++'
}

write_the_message() {
  local titles
  MESSAGE_SCAN=$(mktemp -d "${TMPDIR:-/tmp}/export-message.XXXXXX")
  git -C "$MESSAGE_SCAN" init --quiet --template=
  if [ -n "$MESSAGE_ARG" ]; then
    MESSAGE_HOW="from --message-file"
    scrub_commit_ids <"$MESSAGE_ARG" >"$MESSAGE_SCAN/commit-message.txt"
  else
    titles=$(private_titles)
    TITLE_COUNT=$(grep -c . <<<"$titles" || true)
    MESSAGE_HOW="$TITLE_COUNT private title(s) since the last export"
    {
      echo "$UPDATE_SUBJECT"
      echo
      echo "Changes since the last public commit:"
      echo
      [ -z "$titles" ] || sed 's/^/- /' <<<"$titles"
    } | scrub_commit_ids >"$MESSAGE_SCAN/commit-message.txt"
  fi
  MESSAGE_HOW="$MESSAGE_HOW, $(cat "$MESSAGE_SCAN/replaced") commit id(s) replaced"
  rm -f -- "$MESSAGE_SCAN/replaced"
}

SCAN_SITE=()
if [ ${#SITE_MISSING[@]} -eq 0 ]; then
  SCAN_SITE=(--site-dir "$SITE_DIR")
  SCAN_KIND="with the site file and the deny list"
else
  SCAN_KIND="without the owner's site files (--allow-no-site)"
fi
private_scan() {
  local root=$1 status
  set +e
  (cd "$TOOLING" && uv run vs-repo-lint --root "$root" "${SCAN_SITE[@]}" private)
  status=$?
  set -e
  return $status
}

if [ "$UPDATE" = yes ]; then
  fetch_the_published_history
  [ "$EXPORT_TREE" != "$ONTO_TREE" ] || refuse "$REF's tree is the published commit's tree: nothing to publish"
  find_the_start
fi

scan_status=0
private_scan "$DIR" || scan_status=$?
case $scan_status in
  0) SCAN_RESULT="clean, $SCAN_KIND" ;;
  1) refuse "the private scan found values of the owner's site in the export (above: path, line and key)" ;;
  *) refuse "the private scan could not run (exit $scan_status)" ;;
esac

if [ "$UPDATE" = yes ]; then
  write_the_message
  scan_status=0
  private_scan "$MESSAGE_SCAN" || scan_status=$?
  case $scan_status in
    0) SCAN_RESULT="$SCAN_RESULT; commit message clean" ;;
    1) refuse "the private scan found values of the owner's site in the commit message (above: line and key): fix the private title, or give --message-file" ;;
    *) refuse "the private scan could not run on the commit message (exit $scan_status)" ;;
  esac
fi

EXPORT_TIME="$(date -u +%s) +0000"
if [ "$UPDATE" = yes ]; then
  COMMIT_ARGS=(-p "$ONTO_COMMIT" -F "$MESSAGE_SCAN/commit-message.txt")
else
  COMMIT_ARGS=(-m "$MESSAGE")
fi
EXPORT_COMMIT=$(GIT_AUTHOR_NAME=$AUTHOR_NAME GIT_AUTHOR_EMAIL=$AUTHOR_EMAIL GIT_AUTHOR_DATE=$EXPORT_TIME \
  GIT_COMMITTER_NAME=$AUTHOR_NAME GIT_COMMITTER_EMAIL=$AUTHOR_EMAIL GIT_COMMITTER_DATE=$EXPORT_TIME \
  xgit -c core.logAllRefUpdates=false commit-tree "$EXPORT_TREE" "${COMMIT_ARGS[@]}")
if [ "$UPDATE" = yes ]; then
  xgit merge-base --is-ancestor "$PUBLISHED_TIP" "$EXPORT_COMMIT" ||
    refuse "the published main is not an ancestor of the new commit: a push would need force"
fi
xgit -c core.logAllRefUpdates=false update-ref refs/heads/main "$EXPORT_COMMIT"
KEEP=yes
FILE_COUNT=$(xgit ls-files | wc -l)

record_the_export() {
  (
    umask 077
    mkdir -p "$RECORD_DIR"
    printf '%s\t%s\t%s\n' "$EXPORT_COMMIT" "$COMMIT" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >>"$RECORD"
    chmod 600 "$RECORD"
  )
}
record_the_export

summarise_the_changes() {
  local short changes added removed changed
  short=$(xgit rev-parse --short=12 "$EXPORT_COMMIT")
  PATHS_FILE=$RECORD_DIR/public-export-$short.paths
  changes=$(xgit diff-tree -r --no-renames --name-status "$ONTO_COMMIT" "$EXPORT_COMMIT")
  added=$(grep -c '^A' <<<"$changes" || true)
  removed=$(grep -c '^D' <<<"$changes" || true)
  changed=$(grep -c '^[MT]' <<<"$changes" || true)
  CHANGES_RESULT="$added added, $removed removed, $changed changed"
  (umask 077; printf '%s\n' "$changes" >"$PATHS_FILE"; chmod 600 "$PATHS_FILE")
  say "changes $CHANGES_RESULT"
  while IFS= read -r line; do say "change $line"; done <<<"$changes"
  say "paths var/release/public-export-$short.paths"
}

say "commit $EXPORT_COMMIT"
if [ "$UPDATE" = yes ]; then
  say "onto $ONTO_COMMIT"
  say "since the private commit found $SINCE_HOW"
  say "message $MESSAGE_HOW"
  summarise_the_changes
fi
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
if [ "$UPDATE" = yes ]; then
  say "onto $ONTO_COMMIT"
  say "changes $CHANGES_RESULT"
fi
say "files $FILE_COUNT"
say "scan $SCAN_RESULT"
say "setup $SETUP_RESULT"
say "check $CHECK_RESULT"
say "tree $TREE_RESULT"
say "no remote, nothing pushed"
[ "$FAILED" = no ] || exit 3
