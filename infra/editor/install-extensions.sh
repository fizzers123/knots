#!/bin/sh
# In the image build only (Dockerfile): install the given verified .vsix files from /vendor
# into the extensions folder $1, offline, and list what it holds in $1.txt.
set -eu
dir=$1
shift
mkdir -p "$dir"
for vsix in "$@"; do
  HOME=/tmp/install /opt/code-server/bin/code-server --user-data-dir /tmp/install/data \
    --extensions-dir "$dir" --install-extension "/vendor/$vsix"
done
HOME=/tmp/install /opt/code-server/bin/code-server --user-data-dir /tmp/install/data \
  --extensions-dir "$dir" --list-extensions --show-versions > "$dir.txt"
