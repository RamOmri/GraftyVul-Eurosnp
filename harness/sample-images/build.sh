#!/usr/bin/env bash
# Builds one sample image for each target image in the local Docker store: the target image plus the harness
# files that Dockerfile copies and the sample aliases. Loads it into the local Docker store as
# graftyvul-sample:<first 12 hex of its image id>. Nothing is pushed to a registry.
# Prints one line per image: the target image reference and the image id of its sample image.
# Build the target images first, from the harness folder: python -m agents.lib.target_repositories.images build --repo <name>
# The builder must read the local Docker store, as the default docker driver does.
# Usage: build.sh <target image reference>...
set -euo pipefail

usage="usage: build.sh <target image reference>..."
[[ $# -gt 0 ]] || { echo "$usage" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
for base in "$@"; do
  docker image inspect "$base" > /dev/null
  idfile=$(mktemp)
  docker buildx build --provenance=false \
    --build-arg "BASE=$base" \
    --build-context "harness=$here/../agents/lib/target_repositories" \
    --iidfile "$idfile" --load "$here" >&2
  id=$(cat "$idfile")
  rm -f "$idfile"
  docker image tag "$id" "graftyvul-sample:${id:7:12}"
  echo "$base $id"
done
