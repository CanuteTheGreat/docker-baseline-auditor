#!/usr/bin/env python3
"""Fixtures for ci/conformance.py (docs/CLI-STANDARD.md E8): prints one JSON line with the cases, then waits for stdin to close.
Local files only (static --dockerfile scans need no docker daemon). The tool is not a network tool (it only runs the
local `docker` CLI), so there is no `unreachable` case."""
import json
import os
import sys

work = sys.argv[1]
os.makedirs(work, exist_ok=True)


def write(name, text):
    path = os.path.join(work, name)
    with open(path, "w") as f:
        f.write(text)
    return path


good = write("good.Dockerfile", "FROM alpine:3.20\nUSER app\nHEALTHCHECK CMD true\n")
bad = write("bad.Dockerfile", "FROM alpine:3.20\nUSER app\nHEALTHCHECK CMD true\nENV PASSWORD=hunter2\n")  # 4.10, HIGH
cases = {
    "clean": {"args": ["--dockerfile", good]},
    "findings": {"args": ["--dockerfile", bad]},
    "bad_input": {"args": ["--dockerfile", os.path.join(work, "does-not-exist.Dockerfile")]},
}
print(json.dumps({"cases": cases}), flush=True)
sys.stdin.read()
