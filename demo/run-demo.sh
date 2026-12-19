#!/usr/bin/env bash
# One-command demo of the MailCow Threat Hunting Toolkit.
#
# Builds a disposable "mail host" container (Ubuntu with its own Docker daemon), starts a simulated mailcow
# 2026-11b inside it, fills it with a benign baseline and inert attacker artefacts, runs the hunt and copies
# the report out. Nothing touches this machine's own Docker containers, files or network configuration.
#
# Usage: demo/run-demo.sh [--out DIR] [--keep] [--purge]
#   --out DIR  where the report is copied             (default: demo/output)
#   --keep     leave the sandbox running to explore it (docker exec -it mcth-demo bash)
#   --purge    remove the sandbox, its image and its image cache, then exit
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KIT="$(dirname "$HERE")"
IMAGE=mcth-demo-sandbox:latest
NAME=mcth-demo
CACHE=mcth-demo-docker
OUT_DIR="$HERE/output"
KEEP=0

while [ $# -gt 0 ]; do
  case "$1" in
    --out) [ $# -ge 2 ] || { echo "--out needs a value" >&2; exit 1; }; OUT_DIR="$2"; shift 2;;
    --keep) KEEP=1; shift;;
    --purge) docker rm -f "$NAME" >/dev/null 2>&1 || true; docker volume rm "$CACHE" >/dev/null 2>&1 || true
             docker image rm "$IMAGE" >/dev/null 2>&1 || true; echo "demo sandbox removed"; exit 0;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0;;
    *) echo "unknown option: $1" >&2; exit 1;;
  esac
done

command -v docker >/dev/null 2>&1 || { echo "docker is required" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "cannot talk to the Docker daemon (are you in the docker group, or root?)" >&2; exit 1; }

echo "==> building the sandbox image ($IMAGE)"
docker build -q -t "$IMAGE" "$HERE/sandbox" >/dev/null

echo "==> starting the sandbox ($NAME, privileged: it runs its own Docker daemon)"
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --hostname mx1.demo.example --privileged \
  -v "$CACHE:/var/lib/docker" -v "$KIT:/opt/kit:ro" "$IMAGE" >/dev/null

teardown(){
  [ "$KEEP" -eq 1 ] && { echo "==> sandbox left running: docker exec -it $NAME bash   (remove: $0 --purge)"; return; }
  docker exec "$NAME" sh -c 'docker compose --project-directory /opt/mailcow-dockerized --env-file /opt/mailcow-dockerized/mailcow.conf -f /opt/sandbox/compose.yml down -v' >/dev/null 2>&1 || true
  docker rm -f "$NAME" >/dev/null 2>&1 || true
}
trap teardown EXIT

rc=0
docker exec "$NAME" bash /opt/kit/demo/sandbox/inside.sh || rc=$?

RUN_DIR=$(docker exec "$NAME" sh -c 'ls -d /opt/hunt/mailcow-hunt-* 2>/dev/null | sort | tail -1')
if [ -n "$RUN_DIR" ]; then
  mkdir -p "$OUT_DIR"
  docker cp -q "$NAME:$RUN_DIR" "$OUT_DIR/"
  echo
  echo "==> report: $OUT_DIR/$(basename "$RUN_DIR")/REPORT.html"
  echo "    also:   REPORT.md, FINDINGS.tsv and the evidence tree next to it"
fi
exit "$rc"
