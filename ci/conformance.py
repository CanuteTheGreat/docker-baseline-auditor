#!/usr/bin/env python3
"""Conformance check of the Errant free tools against docs/CLI-STANDARD.md and ci/tools.json (stdlib only).

    python3 ci/conformance.py --tool-dir .                       one tool, from inside its own repo (every repo's CI)
    python3 ci/conformance.py --pins ci/tool-pins.json           all 13 tools at their pinned tags (the site repo's CI)
    python3 ci/conformance.py --introspect FILE.py               print the argparse table of a tool as JSON (gen_tools_table.py)

It is red when a tool, the table (ci/tools.json) or a page changes alone: every rule below compares the
running tool with the table, and the table with the tool's own parser. Fixtures only: each tool repo ships
tests/conformance_fixture.py, which prepares local files and localhost servers (fake crt.sh, local resolver,
local DoH, fake AWS environment, example.com-style names, fake credentials) and prints one JSON line:
    {"cases": {"clean": {"args": [...]}, "findings": {"args": [...]}, "bad_input": {"args": [...]},
               "unreachable": {"args": [...]}   # network tools only, a closed localhost port
              }, "env": {...}}
and then keeps serving until its stdin is closed. A rule that a tool cannot meet yet goes into
ci/cli-exceptions.json ({"tool", "rule", "reason", "recheck": "YYYY-MM-DD"}); an expired recheck date is red.
"""
import argparse
import datetime
import importlib.util
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
RULES = (
    "version-format", "quiet", "json-keys", "exit-0", "exit-1", "exit-2", "exit-3", "exit-unreachable", "unreachable-exit-3",
    "help-width", "help-example", "help-summary", "help-groups", "help-exit-table", "help-internal-names",
    "no-args", "typo-suggestion", "no-abbreviation", "error-style", "fail-on", "timeout", "table-flags",
    "legacy-flags", "block-synced", "ci-files-synced",
)
INTERNAL_NAMES = ("forgejo", "canutethegreat.com", "occlumency", "ctg-infrastructure", "rw-man", "ollivanders")
GROUPS_OK = {"usage", "positional arguments", "options", "optional arguments", "Target", "Input", "Output", "Failing", "Network", "Checks",
             "Examples", "Exit codes"}
STEM_RE = re.compile(r"^(?P<cmd>[a-z0-9-]+) (?P<ver>\d+\.\d+\.\d+)$")


# ----------------------------------------------------------------------------------------------- introspection
def introspect_parser(parser):
    """The table row of a tool's argparse parser: every option with its value set and default."""
    import argparse as ap
    group_of = {}
    for g in parser._action_groups:
        for a in g._group_actions:
            group_of[id(a)] = g.title
    out = []
    for a in parser._actions:
        if isinstance(a, ap._HelpAction):
            continue
        out.append({
            "flags": list(a.option_strings) or [a.dest],
            "dest": a.dest,
            "positional": not a.option_strings,
            "takes_value": a.nargs != 0,
            "choices": [str(c) for c in a.choices] if a.choices else None,
            "default": a.default if isinstance(a.default, (str, int, float, bool, type(None))) else str(a.default),
            "metavar": a.metavar if isinstance(a.metavar, (str, type(None))) else list(a.metavar),
            # argparse changed what `required` means for nargs="?"/"*" positionals between Python versions: derive it
            "required": bool(a.required) if a.option_strings else a.nargs not in ("?", "*", ap.REMAINDER),
            "hidden": a.help == ap.SUPPRESS,
            "group": group_of.get(id(a)),
            "help": None if a.help in (None, ap.SUPPRESS) else " ".join(str(a.help).split()),
        })
    return out


def load_module(path):
    spec = importlib.util.spec_from_file_location("tool_under_test_" + re.sub(r"\W", "_", os.path.basename(path)), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def introspect_file(path):
    mod = load_module(path)
    if not hasattr(mod, "build_parser"):
        raise SystemExit("%s has no build_parser(): the standard needs one (docs/CLI-STANDARD.md)" % path)
    return {"version": getattr(mod, "__version__", None), "flags": introspect_parser(mod.build_parser()),
            "cli": getattr(mod, "ERRANT_CLI_INFO", None),
            "block": block_of(open(path, encoding="utf-8").read())}


def block_of(text):
    m = re.search(r"^# BEGIN errant_cli\n.*?^# END errant_cli\n", text, re.S | re.M)
    return m.group(0) if m else None


# ---------------------------------------------------------------------------------------------------- the run
class Result:
    def __init__(self, tool, exceptions, today):
        self.tool, self.today = tool, today
        self.exc = {e["rule"]: e for e in exceptions if e.get("tool") == tool}
        self.failures, self.excepted, self.passed = [], [], 0

    def check(self, rule, ok, msg):
        assert rule in RULES, rule
        if ok:
            self.passed += 1
            return
        e = self.exc.get(rule)
        if e and e["recheck"] >= self.today:
            self.excepted.append("%s: %s: %s (exception until %s: %s)" % (self.tool, rule, msg, e["recheck"], e["reason"]))
        else:
            self.failures.append("%s: %s: %s" % (self.tool, rule, msg))


def run(argv, env, timeout=60, stdin=b""):
    p = subprocess.run(argv, env=env, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def help_sections(text):
    return [ln.rstrip(":") for ln in text.splitlines() if re.match(r"^[A-Za-z][A-Za-z ]*:$", ln)]


# files every tool repo carries in ci/ as identical copies of the site repo's (ci/sync-errant-cli.py --files writes them)
SHARED_FILES = {"conformance.py": "conformance.py", "errant_cli.py": "errant_cli.py",
                "check_claims.py": "shared/check_claims.py",
                "release.py": "shared/release.py", "install-channels.sh": "shared/install-channels.sh",
                "run-tests.sh": "shared/run-tests.sh", "conformance.sh": "shared/conformance.sh"}
# the manual PyPI publish (docs/CLI-STANDARD.md): identical wherever present (the pinned tags of 2026-12-29 predate it)
# the tests of the shared block and the list of its proven-equivalent mutants (@MODULE@ = the tool's module): identical wherever present
PARSER_FILES = {"tests/test_errant_parser.py": "shared/test_errant_parser.py",
                "ci/mutation-equivalent-errant.txt": "shared/mutation-equivalent-errant.txt"}
PUBLISH_FILES = {"ci/publish_pypi.py": "shared/publish_pypi.py",
                 ".forgejo/workflows/publish-pypi.yml": "shared/publish-pypi.yml"}


def check_tool(spec, tool_dir, exceptions, today, ci_dir=None, extra_env=None):
    cmd = spec["command"]
    res = Result(cmd, exceptions, today)
    path = os.path.join(tool_dir, spec["file"])
    py = [sys.executable, path]
    base_env = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "CTW_"))}
    base_env.update({"NO_COLOR": "1", "COLUMNS": "200", "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C.UTF-8",
                     "HOME": tempfile.mkdtemp(prefix="conf-home-")})
    base_env.update(extra_env or {})

    # table vs the tool's own parser (red when either changes alone)
    try:
        info = introspect_file(path)
    except (SystemExit, Exception) as e:
        res.check("table-flags", False, "cannot introspect %s: %s" % (spec["file"], e))
        return res
    res.check("version-format", info["version"] == spec["version"],
              "__version__ %s but ci/tools.json says %s" % (info["version"], spec["version"]))
    table = {tuple(f["flags"]): f for f in spec["flags"]}
    real = {tuple(f["flags"]): f for f in info["flags"] if not f["hidden"]}
    cli = info["cli"]
    res.check("table-flags", isinstance(cli, dict), "the tool has no ERRANT_CLI_INFO dict (docs/CLI-STANDARD.md E8)")
    cli = cli if isinstance(cli, dict) else {}
    for key in ("network", "unreachable_exit", "legacy_flags", "fail_on_aliases", "no_fail_on"):
        want = {"fail_on_aliases": (spec.get("fail_on") or {}).get("aliases", {}), "no_fail_on": spec.get("no_fail_on")}.get(key, spec.get(key))
        res.check("table-flags", cli.get(key) == want, "%s: tool says %r, ci/tools.json says %r" % (key, cli.get(key), want))
    legacy_names = set(spec.get("legacy_flags", []))
    for key in sorted(set(table) ^ set(real)):
        res.check("table-flags", False, "%s is %s" % (" ".join(key), "in the parser but not in ci/tools.json"
                                                     if key in real else "in ci/tools.json but not in the parser"))
    for key in set(table) & set(real):
        for field in ("choices", "default", "required"):
            res.check("table-flags", table[key][field] == real[key][field],
                      "%s %s: table %r, tool %r" % (" ".join(key), field, table[key][field], real[key][field]))
    allflags = {f for k in (tuple(x["flags"]) for x in info["flags"]) for f in k}
    for lf in sorted(legacy_names):
        res.check("legacy-flags", lf in allflags, "legacy flag %s no longer accepted" % lf)
    fo_real = real.get(("--fail-on",))
    fo_table = spec.get("fail_on")
    if fo_table is None:
        res.check("fail-on", fo_real is None, "tool has --fail-on but ci/tools.json says it has none")
    else:
        res.check("fail-on", fo_real is not None, "ci/tools.json lists --fail-on but the tool has none")
        if fo_real:
            res.check("fail-on", fo_real["default"] == fo_table["default"],
                      "--fail-on default: tool %r, table %r" % (fo_real["default"], fo_table["default"]))
            want = list(fo_table["values"]) + sorted(fo_table.get("aliases", {}))
            res.check("fail-on", sorted(fo_real["choices"] or []) == sorted(want),
                      "--fail-on values: tool %r, table %r" % (fo_real["choices"], want))
            res.check("fail-on", all(v in ("high", "medium", "low", "never") for v in fo_table["aliases"].values()),
                      "--fail-on aliases must map onto high|medium|low|never")
    if spec.get("unreachable_exit") is not None:
        res.check("unreachable-exit-3", spec["unreachable_exit"] == 3,
                  "an unreachable target exits %s, the standard is 3 (legacy code kept for existing scripts: list it in ci/cli-exceptions.json with a recheck date)"
                  % spec["unreachable_exit"])
    if spec.get("network"):
        t = real.get(("--timeout",))
        res.check("timeout", t is not None and t["metavar"] == "SECONDS", "network tool without `--timeout SECONDS`")
    if ci_dir:
        want = block_of(open(os.path.join(ci_dir, "errant_cli.py"), encoding="utf-8").read())
        res.check("block-synced", info["block"] == want,
                  "the errant_cli block differs from ci/errant_cli.py (run ci/sync-errant-cli.py)")

    if ci_dir:
        lp = os.path.join(ci_dir, "shared-legacy.json")
        legacy = json.load(open(lp)) if os.path.exists(lp) else {}
        for name, src in sorted(SHARED_FILES.items()):
            a, b = os.path.join(ci_dir, src), os.path.join(tool_dir, "ci", name)
            if os.path.exists(a):
                res.check("ci-files-synced", os.path.exists(b) and (open(a, "rb").read() == open(b, "rb").read()
                                                                    or hashlib.sha256(open(b, "rb").read()).hexdigest() in legacy.get(name, [])),
                          "ci/%s differs from errant-solutions-web ci/%s (run ci/sync-errant-cli.py --files)" % (name, src))

        for dst, src in sorted(PUBLISH_FILES.items()):
            a, b = os.path.join(ci_dir, src), os.path.join(tool_dir, dst)
            if os.path.exists(a) and os.path.exists(b):
                res.check("ci-files-synced", open(a, "rb").read() == open(b, "rb").read(),
                          "%s differs from errant-solutions-web ci/%s (run ci/sync-errant-cli.py --files)" % (dst, src))

        module = os.path.basename(path)[:-3]
        for dst, src in sorted(PARSER_FILES.items()):
            a, b = os.path.join(ci_dir, src), os.path.join(tool_dir, dst)
            if os.path.exists(a) and os.path.exists(b):
                res.check("ci-files-synced", open(a, encoding="utf-8").read().replace("@MODULE@", module) == open(b, encoding="utf-8").read(),
                          "%s differs from errant-solutions-web ci/%s (run ci/sync-errant-cli.py --files)" % (dst, src))

        vend = os.path.join(tool_dir, "ci", "tools.json")
        if os.path.exists(vend):
            mine = json.load(open(vend))["tools"].get(cmd)
            res.check("ci-files-synced", {k: v for k, v in (mine or {}).items() if k != "install"} == {k: v for k, v in spec.items() if k != "install"}, "ci/tools.json of the tool repo has a different row for %s than errant-solutions-web ci/tools.json" % cmd)
        vex = os.path.join(tool_dir, "ci", "cli-exceptions.json")
        if os.path.exists(vex):
            theirs = [e for e in json.load(open(vex)) if e.get("tool") == cmd]
            ours = [e for e in exceptions if e.get("tool") == cmd]
            res.check("ci-files-synced", theirs == ours, "ci/cli-exceptions.json of the tool repo lists other exceptions for %s than errant-solutions-web" % cmd)

    # help
    code, out, err = run(py + ["--help"], base_env)
    res.check("help-width", code == 0 and max(len(l) for l in out.splitlines()) <= 80,
              "--help has a line over 80 columns (%d): %r" % (max((len(l) for l in out.splitlines()), default=0),
                                                              max(out.splitlines(), key=len, default="")[:60]))
    ex = [l for l in out.splitlines() if re.match(r"^  \$ %s\b" % re.escape(cmd), l)]
    res.check("help-example", 2 <= len(ex) <= 4, "--help has %d example commands (`  $ %s ...`), standard: 2 to 4" % (len(ex), cmd))
    first = next((l for l in out.split("\n\n")[1:2]), "")
    word = first.split(" ", 1)[0] if first else ""
    res.check("help-summary", bool(re.match(r"^[A-Z][a-z]+$", word)) and word.lower() not in ("a", "an", "the") and "\n" not in first.strip()
              and first.strip().endswith("."), "summary must be one line, start with a verb and end with a full stop: %r" % first[:70])
    secs = help_sections(out)
    res.check("help-groups", all(s in GROUPS_OK for s in secs), "unknown help sections %r (allowed %s)" % (
        [s for s in secs if s not in GROUPS_OK], sorted(GROUPS_OK)))
    block = out.split("Exit codes:", 1)[1] if "Exit codes:" in out else ""
    codes = re.findall(r"^  ([0-3])  \S", block, re.M)
    res.check("help-exit-table", sorted(set(codes)) == ["0", "1", "2", "3"] or sorted(set(codes)) == ["0", "2", "3"],
              "--help needs one `Exit codes:` table with the codes 0, 1, 2, 3 (found %r)" % codes)
    low = out.lower()
    res.check("help-internal-names", not [n for n in INTERNAL_NAMES if n in low],
              "internal names in --help: %r" % [n for n in INTERNAL_NAMES if n in low])
    if fo_table is None:
        res.check("fail-on", "no --fail-on" in out, "tool has no --fail-on and must say so explicitly in --help ('no --fail-on')")
    code, out2, err2 = run(py + ["--version"], base_env)
    m = STEM_RE.match(out2.strip())
    res.check("version-format", code == 0 and bool(m) and m.group("cmd") == cmd and m.group("ver") == spec["version"],
              "--version printed %r, want '%s %s'" % (out2.strip(), cmd, spec["version"]))

    # no arguments, typos, abbreviations, error style
    code, out, err = run(py, base_env)
    res.check("no-args", code == 2 and out == "" and err.startswith("usage:"),
              "no arguments: exit %s, stdout %d bytes, stderr starts %r (want help on stderr, exit 2)" % (code, len(out), err[:20]))
    code, out, err = run(py + ["--jsn"], base_env)
    res.check("typo-suggestion", code == 2 and "did you mean --json" in err and len(err.strip().splitlines()) == 1,
              "`--jsn` gave exit %s, stderr %r (want exit 2 and one line with 'did you mean --json')" % (code, err[:100]))
    res.check("error-style", re.match(r"^%s: error: .+ \(.+\)$" % re.escape(cmd), err.strip() or "-") is not None,
              "error line is not '<command>: error: <what> (<what to do>)': %r" % err[:100])
    code, out, err = run(py + ["--jso"], base_env)
    res.check("no-abbreviation", code == 2 and "did you mean --json" in err, "abbreviation `--jso` was accepted (exit %s)" % code)
    if fo_table is not None:
        code, out, err = run(py + ["--fail-on", "hihg"], base_env)
        res.check("error-style", code == 2 and "did you mean 'high'" in err or "choose from" in err,
                  "`--fail-on hihg` gave exit %s, stderr %r" % (code, err[:120]))
    else:
        code, out, err = run(py + ["--fail-on", "high"], base_env)
        res.check("fail-on", code == 2, "tool without --fail-on accepted `--fail-on high` (exit %s)" % code)

    # fixtures: exit codes 0/1/2/3, --json, -q
    work = tempfile.mkdtemp(prefix="conf-fix-")
    fix = os.path.join(tool_dir, "tests", "conformance_fixture.py")
    proc = None
    cases, fenv = {}, {}
    if os.path.exists(fix):
        proc = subprocess.Popen([sys.executable, fix, work], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, env=base_env)
        line = proc.stdout.readline().decode()
        try:
            doc = json.loads(line)
            cases, fenv = doc["cases"], doc.get("env", {})
        except Exception:
            res.check("exit-0", False, "tests/conformance_fixture.py printed no JSON line: %r" % line[:80])
    else:
        res.check("exit-0", False, "tests/conformance_fixture.py is missing")
    try:
        env = dict(base_env, **fenv)
        runc = lambda case, extra=(), e=None: run(py + list(cases[case]["args"]) + list(extra), dict(env, **(e or {})))
        if "clean" in cases:
            code, out, err = runc("clean")
            res.check("exit-0", code == 0, "clean fixture exited %s (stderr %r)" % (code, err[-120:]))
            code, out, err = runc("clean", ["--json"])
            try:
                doc = json.loads(out)
                top = isinstance(doc, dict)
            except ValueError:
                doc, top = None, False
            res.check("json-keys", top and isinstance(doc.get("schema_version"), int) and doc.get("tool") == cmd
                      and doc.get("version") == spec["version"] and doc.get("exit_code") == code,
                      "--json is not one object with schema_version, tool=%s, version=%s, exit_code=%s: %r" % (cmd, spec["version"], code, out[:100]))
            code, out, err = runc("clean", ["-q"])
            res.check("quiet", out == "" and code == 0, "-q on the clean fixture: exit %s, stdout %d bytes" % (code, len(out)))
            code, out, err = runc("clean", [], {"ERRANT_SELFTEST_CRASH": "1"})
            res.check("exit-3", code == 3 and err.count("\n") <= 3 and "Traceback" not in err and ": error:" in err,
                      "forced unexpected error: exit %s, stderr %r (want exit 3 and one `error:` line)" % (code, err[-120:]))
        if "findings" in cases:
            code, out, err = runc("findings")
            res.check("exit-1", code == 1, "findings fixture exited %s (stderr %r)" % (code, err[-120:]))
            code2, out2, _ = runc("findings", ["-q"])
            res.check("quiet", out2 == "" and code2 == code, "-q on the findings fixture: exit %s (want %s), stdout %d bytes" % (code2, code, len(out2)))
            code3, out3, _ = runc("findings", ["--json"])
            try:
                ok = json.loads(out3).get("exit_code") == code3 == 1
            except Exception:
                ok = False
            res.check("json-keys", ok, "--json on the findings fixture: exit_code does not match the exit status (%s)" % code3)
        else:
            res.check("exit-1", False, "no findings fixture")
        if "bad_input" in cases:
            code, out, err = runc("bad_input")
            res.check("exit-2", code == 2 and out == "" if False else code == 2, "bad-input fixture exited %s (stderr %r)" % (code, err[-120:]))
            res.check("error-style", re.search(r"^%s: error: .+ \(.+\)$" % re.escape(cmd), err, re.M) is not None,
                      "bad input error line is not '<command>: error: <what> (<what to do>)': %r" % err[-160:])
        else:
            res.check("exit-2", False, "no bad_input fixture")
        if spec.get("network"):
            want = spec.get("unreachable_exit")
            if "unreachable" in cases:
                code, out, err = runc("unreachable", ["--timeout", "2"])
                res.check("exit-unreachable", code == want, "unreachable target exited %s, ci/tools.json says %s" % (code, want))
                legacy = [l for l in err.splitlines() if l.startswith("exit ") and "legacy:" in l]
                if want == 2:
                    res.check("exit-unreachable", legacy == ["exit 2 (legacy: unreachable target)"],
                              "legacy exit 2 needs the stderr line `exit 2 (legacy: unreachable target)`, got %r" % legacy)
                else:
                    res.check("exit-unreachable", not legacy, "no legacy line expected for exit %s, got %r" % (want, legacy))
            else:
                res.check("exit-unreachable", False, "network tool without an unreachable fixture")
    finally:
        if proc:
            try:
                proc.stdin.close()
                proc.wait(timeout=10)
            except Exception:
                proc.kill()
    return res


def check_exceptions(exceptions, tools, today):
    bad = []
    for e in exceptions:
        for k in ("tool", "rule", "reason", "recheck"):
            if not e.get(k):
                bad.append("cli-exceptions.json: entry %r lacks %s" % (e, k))
        if e.get("rule") not in RULES:
            bad.append("cli-exceptions.json: unknown rule %r" % e.get("rule"))
        if e.get("tool") not in tools:
            bad.append("cli-exceptions.json: unknown tool %r" % e.get("tool"))
        try:
            datetime.datetime.strptime(e.get("recheck", ""), "%Y-%m-%d")
        except ValueError:
            bad.append("cli-exceptions.json: bad recheck date %r" % e.get("recheck"))
        if e.get("recheck", "9999") < today:
            bad.append("cli-exceptions.json: the exception for %s/%s expired on %s: fix the tool or renew it with a new reason"
                       % (e.get("tool"), e.get("rule"), e.get("recheck")))
    return bad


def fetch_pinned(pins, dest):
    import io, tarfile, urllib.request
    out = {}
    for tool, tag in sorted(pins["tools"].items()):
        url = "%s/%s/archive/%s.tar.gz" % (pins["archive_base"], tool, tag)
        data = urllib.request.urlopen(url, timeout=60).read()
        with tarfile.open(fileobj=io.BytesIO(data)) as tf:
            tf.extractall(os.path.join(dest, tool))
        out[tool] = os.path.join(dest, tool, os.listdir(os.path.join(dest, tool))[0])
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool-dir", help="checkout of one tool repo (default: current directory)")
    ap.add_argument("--tool", help="command name in ci/tools.json (default: from the checkout's pyproject.toml)")
    ap.add_argument("--table", default=os.path.join(HERE, "tools.json"))
    ap.add_argument("--exceptions", default=os.path.join(HERE, "cli-exceptions.json"))
    ap.add_argument("--pins", help="ci/tool-pins.json: check every tool at its pinned tag (downloads the tag archives)")
    ap.add_argument("--tools-root", help="directory with one checkout per tool (instead of --pins downloads)")
    ap.add_argument("--introspect", metavar="FILE", help="print the argparse table of a tool file as JSON")
    ap.add_argument("--today", default=datetime.date.today().isoformat())
    a = ap.parse_args()
    if a.introspect:
        print(json.dumps(introspect_file(a.introspect), indent=1))
        return 0
    table = json.load(open(a.table))["tools"]
    exceptions = json.load(open(a.exceptions)) if os.path.exists(a.exceptions) else []
    exceptions = exceptions.get("exceptions", exceptions) if isinstance(exceptions, dict) else exceptions
    problems = check_exceptions(exceptions, table, a.today)
    targets = {}
    if a.pins:
        pins = json.load(open(a.pins))
        if a.tools_root:
            targets = {t: os.path.join(a.tools_root, t) for t in pins["tools"]}
        else:
            targets = fetch_pinned(pins, tempfile.mkdtemp(prefix="conf-pins-"))
        for t in table:
            if t not in pins["tools"]:
                problems.append("%s is in ci/tools.json but not in ci/tool-pins.json" % t)
            elif table[t]["tag"] != pins["tools"][t]:
                problems.append("%s: ci/tools.json says tag %s, ci/tool-pins.json pins %s" % (t, table[t]["tag"], pins["tools"][t]))
    else:
        d = os.path.abspath(a.tool_dir or ".")
        name = a.tool
        if not name:
            m = re.search(r'^name\s*=\s*"([^"]+)"', open(os.path.join(d, "pyproject.toml")).read(), re.M)
            name = m.group(1)
        targets = {name: d}
    failures, excepted, passed, failing = list(problems), [], 0, set()
    for name, d in sorted(targets.items()):
        if name not in table:
            failures.append("%s is not in ci/tools.json" % name)
            failing.add(name)
            continue
        ci_dir = HERE if os.path.exists(os.path.join(HERE, "errant_cli.py")) else None
        r = check_tool(table[name], d, exceptions, a.today, ci_dir)
        failures += r.failures
        if r.failures:
            failing.add(name)
        excepted += r.excepted
        passed += r.passed
        print("%-26s %s  (%d checks ok, %d failed, %d excepted)" % (name, "ok " if not r.failures else "RED", r.passed,
                                                                    len(r.failures), len(r.excepted)))
    for line in excepted:
        print("EXCEPTED  " + line)
    for line in failures:
        print("FAIL      " + line)
    print("conformance: %d tools checked, %d tools failing, %d exceptions in use, %d checks passed"
          % (len(targets), len(failing), len(excepted), passed))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
