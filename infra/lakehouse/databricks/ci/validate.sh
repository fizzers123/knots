#!/bin/sh
# terraform fmt -check, then init and validate against the pinned providers and the
# committed lock file (LY-033; the CI job lakehouse:terraform-validate, or locally through
# the pinned image, README "Checking the reference").
#
# The provider source is KNOTS_TF_PROVIDER_MIRROR (a network mirror of
# registry.terraform.io, for runners without internet) or, when it is empty, the public
# registry. Where that source is unreachable, fmt still runs, validate does not, and the
# script exits 77: the job shows as allowed to fail with a warning, never as passed.
# Every other failure exits non-zero and fails the job.
#
# Nothing is applied and no credential is used: validate never configures a provider.
set -eu

SKIPPED=77
cd "$(dirname "$0")/.."

echo "terraform fmt -check"
terraform fmt -check -recursive -diff

mirror="${KNOTS_TF_PROVIDER_MIRROR:-}"
if [ -n "$mirror" ]; then
  mirror="${mirror%/}"
  probe="$mirror/registry.terraform.io/databricks/databricks/index.json"
  config="${TF_CLI_CONFIG_FILE:-$(pwd)/.terraform-ci.tfrc}"
  printf 'provider_installation {\n  network_mirror {\n    url = "%s/"\n  }\n}\n' "$mirror" > "$config"
  export TF_CLI_CONFIG_FILE="$config"
  echo "provider source: the configured network mirror"
else
  probe="https://registry.terraform.io/v1/providers/databricks/databricks/versions"
  echo "provider source: the public registry"
fi

if ! wget -q -T 20 -O /dev/null "$probe"; then
  echo "SKIPPED: the provider source is unreachable; fmt -check passed, init and validate did not run." >&2
  exit "$SKIPPED"
fi

echo "terraform init (lock file read-only)"
terraform init -backend=false -input=false -lockfile=readonly -no-color
echo "terraform validate"
terraform validate -no-color
