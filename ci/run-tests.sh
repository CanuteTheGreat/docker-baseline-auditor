#!/bin/sh
# Run this repo's unit/integration tests inside a throwaway, resource-capped
# python:<version>-bookworm (or python:<version>-<distro>) container (Forgejo CI runs this; the same command
# works on any host with docker). Fails if any test errors, fails OR is
# skipped -- a skipped test is an untested feature.
#
# On Python >= 3.8 it then checks the package the way a user installs it:
# `pip install .` into a fresh venv (what `pipx install` does), and the installed
# command must print this repo's __version__ for --version and exit 0 for --help.
#
#   ci/run-tests.sh 3.13
#   EXTRA_DOCKER_ARGS="-v /var/run/docker.sock:/var/run/docker.sock" ci/run-tests.sh 3.13
set -eu
PY="${1:?usage: ci/run-tests.sh <python-version>[-<debian>]}"
case "$PY" in *-*) IMAGE="python:$PY" ;; *) IMAGE="python:$PY-bookworm" ;; esac
REPO="$(basename "$(pwd)")"
NAME="ci-${REPO}-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-0}-py${PY}-$$"
cleanup() { docker rm -f -v "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM
# /tmp is a size-capped tmpfs (CI_TMP_SIZE, default 384m): the suite's temp files (certs, dhparams, fixtures,
# the pip venv) never touch the runner host's disk, so a full host cannot fail the tests with ENOSPC
# (nightly run 77, python-matrix 3.12: 14 x "[Errno 28] No space left on device: /tmp/tmp...").
# It is freed with the container; its pages count against --memory.
# shellcheck disable=SC2086
docker run -d --name "$NAME" --memory 2g --cpus 2 --cpu-shares 64 --pids-limit 512 \
  --tmpfs "/tmp:rw,exec,mode=1777,size=${CI_TMP_SIZE:-384m}" -e PIP_NO_CACHE_DIR=1 \
  ${EXTRA_DOCKER_ARGS:-} "$IMAGE" sleep 1800 >/dev/null
docker cp . "$NAME:/src"
docker exec -w /src "$NAME" sh -ec '
  if [ -x ci/setup.sh ]; then ci/setup.sh; fi
  python --version
  python - <<EOF
import sys, unittest
suite = unittest.defaultTestLoader.discover("tests")
r = unittest.TextTestRunner(verbosity=2).run(suite)
print("TEST SUMMARY: ran=%d failures=%d errors=%d skipped=%d" % (r.testsRun, len(r.failures), len(r.errors), len(r.skipped)))
sys.exit(0 if r.wasSuccessful() and not r.skipped and r.testsRun > 0 else 1)
EOF
  python ci/check_claims.py   # claims ledger: every README claim names a test (claims.json)
  python ci/conformance.py --tool-dir .   # the Errant CLI standard (docs/CLI-STANDARD.md) against ci/tools.json
  if python -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)"; then
    CMD=$(sed -n "/^\[project.scripts\]/{n;s/ =.*//p;}" pyproject.toml)
    VPATH=$(sed -n "/^\[tool.hatch.version\]/{n;s/^path = \"\(.*\)\"/\1/p;}" pyproject.toml)
    VER=$(sed -n "s/^__version__ = \"\(.*\)\"/\1/p" "$VPATH")
    python -m venv /tmp/pkg
    /tmp/pkg/bin/pip install -q --disable-pip-version-check /src
    OUT=$(/tmp/pkg/bin/$CMD --version)
    echo "installed: $OUT"
    case "$OUT" in *" $VER") ;; *) echo "PACKAGE CHECK FAILED: --version printed \"$OUT\", expected $VER"; exit 1;; esac
    /tmp/pkg/bin/$CMD --help >/dev/null
    echo "PACKAGE CHECK: pip install . -> $CMD $VER (--version, --help) OK"
  fi
'
