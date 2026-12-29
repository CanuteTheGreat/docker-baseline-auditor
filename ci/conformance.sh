#!/bin/sh
# Runs ci/conformance.py (the Errant CLI standard, docs/CLI-STANDARD.md) against this repo's own tool, inside a
# throwaway capped python container (same shape as ci/run-tests.sh). Fixtures only: local files and localhost servers.
#
#   ci/conformance.sh [python-version]      default 3.13
set -eu
PY="${1:-3.13}"
case "$PY" in *-*) IMAGE="python:$PY" ;; *) IMAGE="python:$PY-bookworm" ;; esac
REPO="$(basename "$(pwd)")"
NAME="conf-${REPO}-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-0}-py${PY}-$$"
cleanup() { docker rm -f -v "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM
docker run -d --name "$NAME" --memory 2g --cpus 2 --cpu-shares 64 --pids-limit 512 \
  --tmpfs "/tmp:rw,exec,mode=1777,size=${CI_TMP_SIZE:-384m}" -e PIP_NO_CACHE_DIR=1 "$IMAGE" sleep 900 >/dev/null
docker cp . "$NAME:/src"
docker exec -w /src "$NAME" sh -ec '
  python --version
  # only what the conformance fixtures import (not the test suite'"'"'s setup: no docker socket, no apt packages here)
  if [ -f tests/conformance_requirements.txt ]; then
    pip install -q --disable-pip-version-check --root-user-action=ignore -r tests/conformance_requirements.txt
  fi
  python ci/conformance.py --tool-dir .
'
