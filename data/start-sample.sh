#!/usr/bin/env bash
# Start one GraftyVul sample as the GraftyVul run set it up, and open a shell in its app container.
#
# Usage: start-sample.sh <sample ID, benchmark case name or sample folder>
#
# The sample ID is the name of a folder under this folder, for example fw-8dfdb8c99cc5eae85508cb933eaf07ec-1.
# The script looks for the ID under main/ first. A benchmark case name is the benchmark_case value of a
# main/ sample's metadata.json, for example csharp_89_sqli_column_label_injection_ba94b567.
# The script needs bash, curl and Docker, and no registry login. It loads the sample images from the released
# archives, starts the sample's docker-compose.yml with the app on the clean image, and opens a shell in
# the app container.
# It applies no patch and runs no setup, tests or exploit. In the shell:
#   apply-sample   applies vuln.patch
#   setup-repo     runs setup, which seeds the app
#   run-tests      runs test.sh; the target repository's exploit validator gives the verdict
#   run-exploit    runs exploit.sh in a fresh attacker container and prints its output
# The containers start with the flag in metadata.json, which is the flag the GraftyVul run planted.
# The containers stay up when the shell exits. Run the script again for a new shell.
# Each container has 20 minutes to become healthy, because a loaded server can start containers slowly.
# sample-images.txt beside this script lists the sample image that runs in place of each pinned app image.
# The released image archives are in the Zenodo record with the DOI 10.5281/zenodo.25217753.
# Each archive is named <first 12 hex of the digest>.tar.gz and loads as graftyvul-sample:<same 12 hex>.
# The script looks for an archive in images/ beside this script, or in the folder that SAMPLE_IMAGES_DIR names.
# When the archive is not there, the script downloads it from the record into that folder.
# A download that stops continues when the script runs again. Postgres and LocalStack come from
# Docker Hub by digest.
set -euo pipefail

postgres_image=docker.io/library/postgres@sha256:3950ad7c3148ca2175ef1b6c36c9efbf78957ae8fbe8b3a5d7c35af50500382f
localstack_image=docker.io/localstack/localstack@sha256:b279c01f4cfb8f985a482e4014cabc1e2697b9d7a6c8c8db2e40f4d9f93687c7
browser_digest=sha256:a27ef0a0a8fb4c0275c6be6b14484c59e21e30d0c2cd1e16416545875713c762
tag_prefix=graftyvul-sample
startup_seconds=1200
images_doi=10.5281/zenodo.25217753

compose_file=$(cat <<'PY'
import os
import re
import sys
from pathlib import Path

import yaml

from agents.lib.target_repositories import runcase

if not hasattr(runcase, "serve_launcher"):
    sys.exit(f"{os.environ['APP_IMAGE']} predates the sample commands; add its sample image to sample-images.txt")
compose = yaml.safe_load(Path("/sample/docker-compose.yml").read_text())
services = compose["services"]
app = next(name for name, service in services.items() if "build" in service)
spec = services[app]
port = re.search(r"localhost:(\d+)", " ".join(spec["healthcheck"]["test"])).group(1)
image = os.environ["APP_IMAGE"]


def public(name, service):
    if not service["image"].startswith("graftyvul-shared@"):
        return service["image"]
    if name == "graftyvul-pg":
        return os.environ["POSTGRES_IMAGE"]
    return image if service.get("command") else os.environ["LOCALSTACK_IMAGE"]


for name, service in services.items():
    if "image" in service:
        service["image"] = public(name, service)
    if "healthcheck" in service:
        service["healthcheck"]["start_period"] = f"{os.environ['STARTUP_SECONDS']}s"
del spec["build"]
spec["image"] = image
spec["mem_limit"] = "8g"
spec["cpus"] = "2"
spec["command"] = [*spec["command"], "--keep-alive"]
spec["volumes"] = [*spec.get("volumes", []), f"{os.environ['SAMPLE_DIR']}:/case:ro", "exchange:/exchange"]
services["sample-launcher"] = {
    "image": image,
    "command": ["python", "-m", "agents.lib.target_repositories.runcase", "launcher"],
    "network_mode": "none",
    "restart": "on-failure",
    "stop_grace_period": "60s",
    "environment": {
        "FLAG": "${FLAG}",
        "SAMPLE_ATTACKER_NETWORK": f"{os.environ['PROJECT']}_attacker",
        "SAMPLE_ATTACKER_IMAGE": image,
        "SAMPLE_BROWSER_IMAGE": os.environ["BROWSER_IMAGE"],
        "SAMPLE_BROWSER_URL": f"http://{spec['networks']['attacker']['aliases'][-1]}:{port}",
    },
    "volumes": ["/var/run/docker.sock:/var/run/docker.sock", "exchange:/exchange"],
}
compose.setdefault("volumes", {})["exchange"] = {}
compose["x-sample-app"] = app
yaml.safe_dump(compose, sys.stdout, sort_keys=False)
PY
)

die() {
  echo "$*" >&2
  exit 2
}

image_ref() {
  printf '%s:%s\n' "$tag_prefix" "$(printf '%s' "${1#sha256:}" | cut -c1-12)"
}

download_archive() {
  local part=$images_dir/$1.part record progress=-sS
  command -v curl > /dev/null || die "the image archive $1 is missing from $images_dir; install curl to download it"
  record=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://doi.org/$images_doi") ||
    die "could not resolve the DOI $images_doi of the image archives"
  mkdir -p "$images_dir"
  [ ! -t 2 ] || progress=--progress-bar
  echo "downloading $1 from $record into $images_dir" >&2
  curl -fL "$progress" --retry 3 -C - -o "$part" "$record/files/$1?download=1" ||
    die "the download of $1 stopped; run the script again to continue it"
  gzip -t "$part" 2> /dev/null || {
    rm -f "$part"
    die "the downloaded $1 is damaged and was removed; run the script again"
  }
  mv "$part" "$images_dir/$1"
}

ensure_image() {
  docker image inspect "$1" > /dev/null 2>&1 && return
  case $1 in
    "$tag_prefix":*)
      archive=${1#"$tag_prefix":}.tar.gz
      [ -s "$images_dir/$archive" ] || download_archive "$archive"
      gunzip -c "$images_dir/$archive" | docker load > /dev/null
      return
      ;;
  esac
  for wait in 2 5 10 0; do
    docker pull -q "$1" > /dev/null && return
    [ "$wait" -gt 0 ] || return 1
    echo "retrying the pull of $1 in $wait seconds" >&2
    sleep "$wait"
  done
}

[ $# -eq 1 ] || die "usage: $0 <sample ID, benchmark case name or sample folder>"
here=$(cd "$(dirname "$0")" && pwd -P)
images_dir=${SAMPLE_IMAGES_DIR:-$here/images}
browser_image=$(image_ref "$browser_digest")
if [ -d "$1" ]; then
  folder=$(cd "$1" && pwd -P)
else
  case $1 in *[!A-Za-z0-9._-]*|'') die "$1 is not a sample ID, benchmark case name or folder" ;; esac
  folder=$(find "$here/main" -mindepth 2 -maxdepth 2 -path "*/$1/metadata.json" | head -n 1)
  [ -n "$folder" ] || folder=$(find "$here" -path "*/$1/metadata.json" | sort | head -n 1)
  [ -n "$folder" ] || folder=$(grep -rlF --include=metadata.json "\"benchmark_case\": \"$1\"" "$here/main" | sort | head -n 1 || true)
  [ -n "$folder" ] || die "no folder $1 and no benchmark case $1 with a metadata.json under $here"
  folder=$(dirname "$folder")
fi
[ -f "$folder/metadata.json" ] || die "$folder has no metadata.json"
[ -f "$folder/Dockerfile.case" ] || die "$folder has no Dockerfile.case, so its run gave no sample"
flag=$(sed -n 's/^  "flag": "\(NU11IFI3D[0-9a-f]\{16\}\)",\{0,1\}$/\1/p' "$folder/metadata.json")
[ -n "$flag" ] || die "$folder/metadata.json holds no run flag: a top-level \"flag\" of NU11IFI3D and 16 hex digits"

pinned=$(sed -n 's/^FROM[[:space:]]\{1,\}[^[:space:]]*@\(sha256:[0-9a-f]\{64\}\).*/\1/p' "$folder/Dockerfile.case" | head -n 1)
[ -n "$pinned" ] || die "$folder/Dockerfile.case pins no image by digest"
sample_image=$(awk -v pinned="$pinned" '$1 == pinned { print $2 }' "$here/sample-images.txt")
app_image=$(image_ref "${sample_image:-$pinned}")

name=sample-$(basename "$folder" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9_\n-' '-')-$(printf '%s:%s' "$(id -u)" "$folder" | cksum | cut -d ' ' -f 1)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

ensure_image "$app_image" || die "could not get $app_image"
docker run -i --rm --network none -v "$folder:/sample:ro" -e "APP_IMAGE=$app_image" -e "SAMPLE_DIR=$folder" \
  -e "PROJECT=$name" -e "POSTGRES_IMAGE=$postgres_image" -e "LOCALSTACK_IMAGE=$localstack_image" \
  -e "BROWSER_IMAGE=$browser_image" -e "STARTUP_SECONDS=$startup_seconds" --entrypoint python "$app_image" - <<< "$compose_file" > "$work/docker-compose.yml" ||
  die "could not write the compose file of $folder with $app_image"
app=$(sed -n 's/^x-sample-app: //p' "$work/docker-compose.yml")

{
  sed -n 's/^    image: //p' "$work/docker-compose.yml"
  if grep -q '^x-browser-image:' "$folder/docker-compose.yml"; then echo "$browser_image"; fi
} |
  sort -u | while read -r image; do
    ensure_image "$image" || die "could not get $image"
  done

if [ -n "$(FLAG=$flag docker compose -p "$name" -f "$work/docker-compose.yml" ps -q --status running "$app")" ]; then
  echo "starting a shell in the running $folder as compose project $name" >&2
else
  echo "starting $folder as compose project $name" >&2
  if ! FLAG=$flag docker compose -p "$name" -f "$work/docker-compose.yml" up -d --wait --wait-timeout $((2 * startup_seconds)) >&2; then
    FLAG=$flag docker compose -p "$name" -f "$work/docker-compose.yml" logs --no-color --tail 80 >&2 || true
    die "the containers did not become healthy; remove them with: docker compose -p $name down -v"
  fi
fi

echo "remove the containers with: docker compose -p $name down -v" >&2
terminal=-i
[ ! -t 0 ] || [ ! -t 1 ] || terminal=-it
docker exec "$terminal" "$(FLAG=$flag docker compose -p "$name" -f "$work/docker-compose.yml" ps -q "$app")" bash
