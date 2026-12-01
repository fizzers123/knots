#!/bin/sh
# Entrypoint of the one-shot compose service content-repo (NB-076, ADR 0022 E3), demo only.
# Runs as uid 10001 in the backend image.
#
# The content repository the API writes is bare, in its own volume, and never the source
# tree (the drafts refuse that, content_repository_refused) nor a working copy (a submit
# moves the branch with update-ref). Without KNOTS_CONTENT_FETCH (every `up`) only a missing
# repository is made, and main is never moved:
# - the demo content repository (var/flows-repo, a git working copy that only the demo
#   scripts create) exists: a bare clone of it;
# - it does not (a fresh clone, AN-131): an empty bare repository with HEAD on main, and a
#   line saying so. The stack starts without demo content; the reset's first commit fills
#   it through the fetch below ("reset" creates main).
# NB-060: the demo scripts commit in var/flows-repo and fetch its main into this repository
# with `run -e KNOTS_CONTENT_FETCH content-repo`: "reset" after the reset's commit (a new
# world: main is replaced), "fast-forward" after a later demo commit (refused when main
# moved here, for example by a draft's submit). A fetch without the demo content repository
# fails (git exits 128): a demo commit that does not arrive is never silent.
#
# The source belongs to the host user: safe.directory names it in a global git config of
# this container's own temporary HOME, which git's local upload-pack reads too (it ignores
# `-c` there). Whether the source exists is read from its .git, never with `git -C`, which
# would climb to the mounted source tree's own repository.
set -eu

source=${KNOTS_CONTENT_SOURCE:-/flows-repo/var/flows-repo}
repository=${KNOTS_CONTENT_REPOSITORY:-/var/lib/knots/content.git}
fetch_mode=${KNOTS_CONTENT_FETCH:-}

case $fetch_mode in
  "" | reset | fast-forward) ;;
  *) echo "KNOTS_CONTENT_FETCH is reset or fast-forward" >&2; exit 2 ;;
esac

HOME=${KNOTS_CONTENT_HOME:-/tmp/content-repo}
export HOME
mkdir -p "$HOME"
git config --global --add safe.directory "$source"
git config --global --add safe.directory "$source/.git"

if [ ! -f "$repository/HEAD" ]; then
  if [ -e "$source/.git" ]; then
    git clone --bare --quiet "$source" "$repository/"
  else
    git init --bare --quiet --initial-branch=main "$repository/"
    echo "content-repo: no demo content repository ($source) yet: the content repository" \
      "starts empty; make demo-reset CONFIRM=yes (or make demo-capabilities) fills it" >&2
  fi
fi

case $fetch_mode in
  reset) git -C "$repository" fetch --quiet --no-tags "$source" +refs/heads/main:refs/heads/main ;;
  fast-forward) git -C "$repository" fetch --quiet --no-tags "$source" refs/heads/main:refs/heads/main ;;
esac
