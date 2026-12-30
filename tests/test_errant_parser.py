"""The shared command-line block (ErrantParser, ErrantFormatter, errant_* helpers) of this tool, tested as a user sees it.

One file, identical in all 13 tool repos (source: errant-solutions-web ci/shared/test_errant_parser.py, kept the same by
ci/conformance.py, copied by ci/sync-errant-cli.py --files). It imports the tool's own module and calls the block in
process, so the nightly mutation run (mutmut) sees which test covers which line. Real parser, real stderr and stdout
(captured with contextlib), no mocks of the code under test. Every message is asserted word for word, with its exit code,
and with which stream it goes to: errors on stderr (stdout empty), --help on stdout.
"""
import argparse
import contextlib
import glob
import importlib.util
import io
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_tool():
    for path in sorted(glob.glob(os.path.join(ROOT, "*.py"))):
        with open(path, encoding="utf-8") as f:
            if "# BEGIN errant_cli\n" not in f.read():
                continue
        name = os.path.basename(path)[:-3]
        mod = sys.modules.get(name)
        if mod is None or os.path.abspath(getattr(mod, "__file__", "")) != os.path.abspath(path):
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        return mod
    raise RuntimeError("no single-file tool with an errant_cli block in " + ROOT)


M = _load_tool()
HINT = "run `demo --help`"


def run(fn, *args, **kwargs):
    """Call fn(*args) with stdout and stderr captured: (return value or None, SystemExit code or None, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    value = code = None
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            value = fn(*args, **kwargs)
        except SystemExit as e:
            code = e.code
    return value, code, out.getvalue(), err.getvalue()


def parse(ap, argv):
    value, code, out, err = run(ap.parse_args, argv)
    return value, code, out, err


def demo(**kw):
    """A parser with every kind of argument the tools use."""
    ap = M.ErrantParser(prog="demo", description="Check things.", **kw)
    ap.add_argument("target", nargs="?")
    ap.add_argument("--json", action="store_true", help="machine readable output")
    ap.add_argument("--scheme", choices=["github", "stripe", "slack", "zoom", "shopify", "square", "twilio"],
                    help="signature scheme")
    ap.add_argument("--mode", choices=["fast", "slow"])
    ap.add_argument("-s", "--short-mode", dest="smode", choices=["on", "off"])
    ap.add_argument("--count", type=int)
    ap.add_argument("--ratio", type=float)
    ap.add_argument("--pair", nargs=2)
    ap.add_argument("--many", nargs="+")
    ap.add_argument("--hidden", help=argparse.SUPPRESS)
    ap.add_argument("-n", type=int)
    ap.add_argument("-v", action="store_true")
    ap.add_argument("-q", action="store_true")
    ap.add_argument("-k", "--keys", type=int)
    M.errant_add_fail_on(ap, "high", {"missing": "high", "weak": "medium"})
    M.errant_add_timeout(ap, 5)
    return ap


class Base(unittest.TestCase):
    def fails(self, argv, expect_err, ap=None):
        """argv must end in exit 2 with exactly `expect_err` on stderr and nothing on stdout."""
        _, code, out, err = parse(ap or demo(), argv)
        self.assertEqual(code, 2, argv)
        self.assertEqual(out, "", argv)
        self.assertEqual(err, expect_err, argv)

    def line(self, what, todo=HINT):
        return "demo: error: %s (%s)\n" % (what, todo)


class TestErrorLine(Base):
    def test_errant_error_returns_and_prints_the_one_line(self):
        value, code, out, err = run(M.errant_error, "tool", "cannot read x", "check the path")
        self.assertEqual(value, "tool: error: cannot read x (check the path)")
        self.assertIsNone(code)
        self.assertEqual(out, "")
        self.assertEqual(err, "tool: error: cannot read x (check the path)\n")

    def test_unexpected_error_is_one_line_and_exit_code_3(self):
        value, code, out, err = run(M.errant_unexpected, "tool", ValueError("boom"))
        self.assertEqual(value, 3)
        self.assertIsNone(code)
        self.assertEqual(out, "")
        self.assertEqual(err, "tool: error: unexpected ValueError: boom (this is a bug in tool, "
                              "please report it at https://errant.solutions/contact.html)\n")
        _, _, _, err = run(M.errant_unexpected, "other", KeyError("k"))
        self.assertTrue(err.startswith("other: error: unexpected KeyError: 'k' (this is a bug in other, "), err)

    def test_selftest_crashes_only_when_asked(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("ERRANT_SELFTEST_CRASH", None)
            self.assertIsNone(M.errant_selftest())
            os.environ["ERRANT_SELFTEST_CRASH"] = ""
            self.assertIsNone(M.errant_selftest())
            os.environ["ERRANT_SELFTEST_CRASH"] = "1"
            with self.assertRaises(RuntimeError) as cm:
                M.errant_selftest()
            self.assertEqual(str(cm.exception), "forced by ERRANT_SELFTEST_CRASH")
            os.environ["ERRANT_SELFTEST_CRASH"] = "yes"
            with self.assertRaises(RuntimeError):
                M.errant_selftest()

    def test_legacy_exit_line_goes_to_stderr(self):
        value, code, out, err = run(M.errant_legacy_exit, 2, "unreachable target")
        self.assertIsNone(value)
        self.assertIsNone(code)
        self.assertEqual(out, "")
        self.assertEqual(err, "exit 2 (legacy: unreachable target)\n")
        self.assertEqual(run(M.errant_legacy_exit, 4, "alert hook failed")[3], "exit 4 (legacy: alert hook failed)\n")

    def test_fail_prints_one_line_and_exits_2(self):
        ap = demo()
        _, code, out, err = run(ap.fail, "cannot do it", "try this")
        self.assertEqual((code, out, err), (2, "", "demo: error: cannot do it (try this)\n"))
        _, code, out, err = run(ap.fail, "cannot do it")
        self.assertEqual((code, out, err), (2, "", "demo: error: cannot do it (run `demo --help`)\n"))
        self.assertIs(type(code), int)

    def test_error_called_by_tool_code(self):
        _, code, out, err = run(demo().error, "boom")
        self.assertEqual((code, out, err), (2, "", self.line("boom")))


class TestSeconds(Base):
    BAD = "must be a number of seconds above 0, e.g. 10"

    def test_good_values(self):
        for text, value in (("10", 10.0), ("0.5", 0.5), ("1e2", 100.0), (" 3 ", 3.0), ("0.001", 0.001)):
            got = M.errant_positive_seconds(text)
            self.assertEqual(got, value)
            self.assertIsInstance(got, float)

    def test_bad_values_all_say_the_same(self):
        for text in ("0", "-1", "-0.5", "abc", "", "nan", "NaN", "inf", "-inf", "1e999", "1,5", "ten"):
            with self.assertRaises(argparse.ArgumentTypeError, msg=text) as cm:
                M.errant_positive_seconds(text)
            self.assertEqual(str(cm.exception), self.BAD, text)

    def test_add_timeout_defaults_and_help(self):
        ap = M.ErrantParser(prog="demo")
        act = M.errant_add_timeout(ap)
        self.assertEqual(act.option_strings, ["--timeout"])
        self.assertEqual(act.dest, "timeout")
        self.assertEqual(act.default, 10.0)
        self.assertEqual(act.metavar, "SECONDS")
        self.assertIs(act.type, M.errant_positive_seconds)
        self.assertEqual(act.help, "give up on each network request after SECONDS (default 10)")
        ap2 = M.ErrantParser(prog="demo")
        act2 = M.errant_add_timeout(ap2, 2.5, "the DNS query")
        self.assertEqual(act2.default, 2.5)
        self.assertEqual(act2.help, "give up on the DNS query after SECONDS (default 2.5)")
        self.assertEqual(ap2.parse_args(["--timeout", "7"]).timeout, 7.0)
        self.assertEqual(ap2.parse_args(["--timeout=0.25"]).timeout, 0.25)

    def test_default_when_not_given(self):
        ap = M.ErrantParser(prog="demo", help_on_empty=False)
        M.errant_add_timeout(ap, 4)
        self.assertEqual(ap.parse_args([]).timeout, 4)
        self.assertEqual(ap.parse_args(["--timeout", "9"]).timeout, 9.0)

    def test_bad_timeout_on_the_command_line(self):
        want = self.line("--timeout: " + self.BAD)
        for argv in (["--timeout", "0"], ["--timeout=-1"], ["--timeout", "abc"], ["--timeout", "nan"]):
            self.fails(argv, want)


class TestFailOn(Base):
    def test_severity_reaches_every_pair(self):
        reaches = {
            ("high", "high"): True, ("high", "medium"): True, ("high", "low"): True, ("high", "never"): False,
            ("medium", "high"): False, ("medium", "medium"): True, ("medium", "low"): True, ("medium", "never"): False,
            ("low", "high"): False, ("low", "medium"): False, ("low", "low"): True, ("low", "never"): False,
        }
        for (sev, fail_on), want in reaches.items():
            self.assertIs(M.errant_severity_reaches(sev, fail_on), want, (sev, fail_on))
            self.assertIs(M.errant_severity_reaches(sev.upper(), fail_on), want, (sev.upper(), fail_on))
            self.assertIs(M.errant_severity_reaches(sev.title(), fail_on), want, (sev.title(), fail_on))

    def test_severity_that_is_not_one_of_the_three_never_reaches(self):
        for sev in ("info", "", "critical", None, 3, "none"):
            for fail_on in ("high", "medium", "low", "never"):
                self.assertIs(M.errant_severity_reaches(sev, fail_on), False, (sev, fail_on))

    def test_fail_on_maps_aliases(self):
        self.assertEqual(M.errant_fail_on("weak", {"weak": "medium"}), "medium")
        self.assertEqual(M.errant_fail_on("high", {"weak": "medium"}), "high")
        self.assertEqual(M.errant_fail_on("high"), "high")
        self.assertEqual(M.errant_fail_on("high", None), "high")
        self.assertEqual(M.errant_fail_on("never", {}), "never")

    def test_values_without_aliases(self):
        self.assertEqual(M.ERRANT_FAIL_ON, ("high", "medium", "low", "never"))
        ap = M.ErrantParser(prog="demo")
        act = M.errant_add_fail_on(ap, "low")
        self.assertEqual(act.option_strings, ["--fail-on"])
        self.assertEqual(act.choices, ["high", "medium", "low", "never"])
        self.assertEqual(act.default, "low")
        self.assertEqual(act.metavar, "{high,medium,low,never}")
        self.assertEqual(act.help, "exit 1 when a finding is at or above this severity; never = always exit 0 "
                                   "for findings (default low).")

    def test_values_with_aliases_what_and_extra(self):
        ap = M.ErrantParser(prog="demo")
        aliases = {"warn": "medium", "any": "low"}
        act = M.errant_add_fail_on(ap, "high", aliases, what="a weak cipher", extra="Applies to every host.")
        self.assertEqual(aliases, {"warn": "medium", "any": "low"})
        self.assertEqual(act.choices, ["high", "medium", "low", "never", "any", "warn"])
        self.assertEqual(act.default, "high")
        self.assertEqual(act.metavar, "{high,medium,low,never}")
        self.assertEqual(act.help, "exit 1 when a weak cipher is at or above this severity; never = always exit 0 "
                                   "for findings (default high). Also accepted: any (= low), warn (= medium). "
                                   "Applies to every host.")
        act = M.errant_add_fail_on(M.ErrantParser(prog="demo"), "never", {"x": "high"})
        self.assertTrue(act.help.endswith("(default never). Also accepted: x (= high)."), act.help)
        act = M.errant_add_fail_on(M.ErrantParser(prog="demo"), "never", None, extra="More.")
        self.assertTrue(act.help.endswith("(default never). More."), act.help)

    def test_on_the_command_line(self):
        ap = demo()
        self.assertEqual(parse(ap, ["x"])[0].fail_on, "high")
        for v in ("high", "medium", "low", "never", "missing", "weak"):
            self.assertEqual(parse(demo(), ["--fail-on", v, "x"])[0].fail_on, v)
        self.fails(["--fail-on", "hihg", "x"],
                   self.line("invalid value 'hihg' for --fail-on",
                             "did you mean 'high'? choose from high, medium, low, never, missing, weak"))


class TestFlagCheck(Base):
    def test_typo_gets_a_suggestion(self):
        self.fails(["--jsn", "x"], self.line("unknown option --jsn", "did you mean --json? run `demo --help` for all options"))

    def test_value_after_equals_is_not_part_of_the_name(self):
        self.fails(["--jsn=1"], self.line("unknown option --jsn", "did you mean --json? run `demo --help` for all options"))

    def test_abbreviation_is_not_accepted_and_names_the_flag(self):
        self.fails(["--fail", "high", "x"],
                   self.line("unknown option --fail", "did you mean --fail-on? run `demo --help` for all options"))
        self.fails(["--time", "3", "x"],
                   self.line("unknown option --time", "did you mean --timeout? run `demo --help` for all options"))

    def test_abbreviations_list_at_most_three(self):
        ap = M.ErrantParser(prog="demo")
        for n in ("--alpha1", "--alpha2", "--alpha3", "--alpha4", "--alpha5"):
            ap.add_argument(n)
        self.fails(["--alp"], self.line("unknown option --alp",
                                        "did you mean --alpha1 or --alpha2 or --alpha3? run `demo --help` for all options"), ap)

    def test_near_misses_list_at_most_two_best_first(self):
        ap = M.ErrantParser(prog="demo")
        for n in ("--verbose", "--verbosd", "--verbosf", "--other"):
            ap.add_argument(n, action="store_true")
        _, code, out, err = parse(ap, ["--verbosx"])
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err.count(" or "), 1, err)
        self.assertTrue(err.startswith("demo: error: unknown option --verbosx (did you mean --verbos"), err)
        self.assertTrue(err.endswith("? run `demo --help` for all options)\n"), err)
        self.assertNotIn("--other", err)

    def test_nothing_close_says_where_to_look(self):
        self.fails(["--zzzzzz"], self.line("unknown option --zzzzzz", "run `demo --help` for the options"))

    def test_hidden_flags_are_known_but_never_suggested(self):
        self.assertEqual(parse(demo(), ["--hidden", "v", "x"])[0].hidden, "v")
        self.fails(["--hiddn", "v"], self.line("unknown option --hiddn", "run `demo --help` for the options"))

    def test_short_flags(self):
        self.fails(["-z"], self.line("unknown option -z", "run `demo --help` for the options"))
        self.fails(["-zq"], self.line("unknown option -z", "run `demo --help` for the options"))
        if sys.version_info >= (3, 8):
            # KNOWN FAULT before 3.8: allow_abbrev=False also makes argparse refuse `-n5` and `-vq` (exit 2); the fix
            # (no allow_abbrev=False, _ec_check_flags rejects abbreviations anyway) changes the tool files and so needs a release
            self.assertEqual(parse(demo(), ["-n5", "x"])[0].n, 5)
            ns = parse(demo(), ["-vq", "x"])[0]
            self.assertEqual((ns.v, ns.q, ns.target), (True, True, "x"))
            ns = parse(demo(), ["-vn7"])[0]
            self.assertEqual((ns.v, ns.n), (True, 7))
        self.assertEqual(parse(demo(), ["-n", "5", "x"])[0].n, 5)
        self.assertEqual(parse(demo(), ["-s", "on", "x"])[0].smode, "on")

    def test_a_mistyped_short_flag_may_be_matched_to_a_close_long_one(self):
        ap = M.ErrantParser(prog="demo")
        ap.add_argument("--jj", action="store_true")
        self.fails(["-j"], self.line("unknown option -j", "did you mean --jj? run `demo --help` for all options"), ap)

    def test_negative_numbers_and_dash_are_values_not_flags(self):
        ap = demo()
        ns = parse(ap, ["--count", "-5", "-"])[0]
        self.assertEqual((ns.count, ns.target), (-5, "-"))
        self.assertEqual(parse(demo(), ["--ratio", "-0.5"])[0].ratio, -0.5)

    def test_double_dash_ends_the_check(self):
        ns = parse(demo(), ["--", "--not-a-flag"])[0]
        self.assertEqual(ns.target, "--not-a-flag")
        self.fails(["--", "--not-a-flag", "--other-one"], self.line("unexpected argument --other-one"))

    def test_flags_before_double_dash_are_checked(self):
        self.fails(["--jsn", "--", "x"], self.line("unknown option --jsn", "did you mean --json? run `demo --help` for all options"))

    def test_unknown_flag_comes_before_a_missing_required_argument(self):
        ap = M.ErrantParser(prog="demo")
        ap.add_argument("must")
        self.fails(["--oops"], self.line("unknown option --oops", "run `demo --help` for the options"), ap)

    def test_flags_after_positionals_known_flags_and_values_are_checked_too(self):
        want = self.line("unknown option --jsn", "did you mean --json? run `demo --help` for all options")
        for argv in (["x", "--jsn"], ["-", "--jsn"], ["-5", "--jsn"], ["--json", "--jsn"], ["-n", "5", "--jsn"],
                     ["--timeout", "3", "--jsn"], ["--count=3", "--jsn"], ["x", "y", "--json", "--jsn"]):
            self.fails(argv, want)

    def test_only_the_first_equals_sign_splits_the_value_off(self):
        self.fails(["--jsn=a=b"], self.line("unknown option --jsn", "did you mean --json? run `demo --help` for all options"))
        self.assertEqual(parse(demo(), ["--scheme=slack", "x"])[0].scheme, "slack")

    def test_first_unknown_flag_is_the_one_reported(self):
        self.fails(["--aaaaaa", "--bbbbbb"], self.line("unknown option --aaaaaa", "run `demo --help` for the options"))

    def test_known_long_short_and_help_flags_pass(self):
        ns = parse(demo(), ["--json", "--scheme", "slack", "--timeout", "3", "--fail-on", "low", "t"])[0]
        self.assertEqual((ns.json, ns.scheme, ns.timeout, ns.fail_on, ns.target), (True, "slack", 3.0, "low", "t"))

    def test_flag_helpers(self):
        ap = demo()
        self.assertEqual(ap._ec_flags(), sorted(["--help", "--json", "--scheme", "--mode", "--short-mode", "--count",
                                                 "--ratio", "--pair", "--many", "--keys", "--fail-on", "--timeout"]))
        known = ap._ec_known()
        for f in ("-h", "--help", "-s", "--short-mode", "-n", "--hidden", "--json", "--timeout"):
            self.assertIn(f, known)
        self.assertNotIn("--jsn", known)
        self.assertEqual(ap._ec_hint(), "run `demo --help`")
        self.assertEqual(M.ErrantParser(prog="other")._ec_hint(), "run `other --help`")


class TestParse(Base):
    def test_no_arguments_prints_help_on_stderr_and_exits_2(self):
        ap = demo()
        _, code, out, err = parse(ap, [])
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, demo().format_help())
        self.assertTrue(err.startswith("usage: demo"), err)
        self.assertIn("Check things.", err)

    def test_no_arguments_reads_sys_argv(self):
        with mock.patch.object(sys, "argv", ["demo"]):
            _, code, out, err = run(demo().parse_args)
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("usage: demo"), err)
        with mock.patch.object(sys, "argv", ["demo", "--json", "thing"]):
            ns = demo().parse_args()
        self.assertEqual((ns.json, ns.target), (True, "thing"))
        with mock.patch.object(sys, "argv", ["demo", "--jsn"]):
            _, code, out, err = run(demo().parse_args)
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, self.line("unknown option --jsn", "did you mean --json? run `demo --help` for all options"))

    def test_help_on_empty_can_be_switched_off(self):
        ap = demo(help_on_empty=False)
        self.assertIs(ap._ec_help_on_empty, False)
        ns, code, out, err = parse(ap, [])
        self.assertEqual((code, out, err), (None, "", ""))
        self.assertEqual((ns.target, ns.fail_on, ns.timeout), (None, "high", 5))
        self.assertIs(demo()._ec_help_on_empty, True)
        self.assertIs(demo(help_on_empty=True)._ec_help_on_empty, True)

    def test_arguments_are_copied_and_namespace_is_kept(self):
        argv = ("--json", "x")
        ns = demo().parse_args(argv)
        self.assertEqual((ns.json, ns.target), (True, "x"))
        pre = argparse.Namespace(preset=42)
        ns, extra = demo().parse_known_args(["--json", "x", "y"], pre)
        self.assertIs(ns, pre)
        self.assertEqual((ns.preset, ns.json, ns.target, extra), (42, True, "x", ["y"]))
        lst = ["--json", "x"]
        demo().parse_known_args(lst)
        self.assertEqual(lst, ["--json", "x"])

    def test_help_goes_to_stdout_with_exit_0(self):
        for flag in ("--help", "-h"):
            _, code, out, err = parse(demo(), [flag])
            self.assertEqual((code, err), (0, ""), flag)
            self.assertEqual(out, demo().format_help(), flag)

    def test_constructor_defaults_and_overrides(self):
        ap = M.ErrantParser("demo")
        self.assertEqual(ap.prog, "demo")
        self.assertIs(ap.formatter_class, M.ErrantFormatter)
        self.assertIs(ap.allow_abbrev, False)
        ap = M.ErrantParser(prog="demo", allow_abbrev=True, formatter_class=argparse.HelpFormatter, description="d")
        self.assertIs(ap.allow_abbrev, True)
        self.assertIs(ap.formatter_class, argparse.HelpFormatter)
        self.assertEqual(ap.description, "d")
        self.assertTrue(issubclass(M.ErrantParser, argparse.ArgumentParser))
        self.assertTrue(issubclass(M.ErrantFormatter, argparse.RawDescriptionHelpFormatter))


class TestErrorStyle(Base):
    def test_missing_required_argument_prints_help_then_the_line(self):
        ap = M.ErrantParser(prog="demo", description="Check things.")
        ap.add_argument("must")
        ap.add_argument("--secret", required=True)
        ap_help = M.ErrantParser(prog="demo", description="Check things.")
        ap_help.add_argument("must")
        ap_help.add_argument("--secret", required=True)
        _, code, out, err = parse(ap, ["--secret", "s"])
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, ap_help.format_help() + "\n" + self.line("missing required argument: must", "see the usage above"))

    def test_several_missing_required_arguments_are_listed(self):
        ap = M.ErrantParser(prog="demo", help_on_empty=False)
        ap.add_argument("--aa", required=True)
        ap.add_argument("--bb", required=True)
        _, code, out, err = parse(ap, [])
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.endswith("\n\n" + self.line("missing required argument: --aa, --bb", "see the usage above")), err)
        self.assertTrue(err.startswith("usage: demo"), err)

    def test_unexpected_argument_names_the_first(self):
        ap = M.ErrantParser(prog="demo")
        ap.add_argument("--json", action="store_true")
        self.fails(["x"], self.line("unexpected argument x"), ap)
        self.fails(["--json", "x", "y"], self.line("unexpected argument x"), ap)

    def test_invalid_choice_suggests_the_nearest(self):
        choose = "choose from github, stripe, slack, zoom, shopify, square, twilio"
        self.fails(["--scheme", "githb"], self.line("invalid value 'githb' for --scheme", "did you mean 'github'? " + choose))
        self.fails(["--scheme", "GitHub"], self.line("invalid value 'GitHub' for --scheme", "did you mean 'github'? " + choose))
        self.fails(["--scheme", "stripee"], self.line("invalid value 'stripee' for --scheme", "did you mean 'stripe'? " + choose))

    def test_invalid_choice_that_differs_only_in_case(self):
        self.fails(["--mode", "FAST"], self.line("invalid value 'FAST' for --mode", "did you mean 'fast'? choose from fast, slow"))
        self.fails(["--mode", "Slow"], self.line("invalid value 'Slow' for --mode", "did you mean 'slow'? choose from fast, slow"))

    def test_invalid_choice_with_two_suggestions(self):
        ap = M.ErrantParser(prog="demo")
        ap.add_argument("--kind", choices=["tcp4", "tcp6", "udp"])
        self.fails(["--kind", "tcp5"], self.line("invalid value 'tcp5' for --kind",
                                                  "did you mean 'tcp6' or 'tcp4'? choose from tcp4, tcp6, udp"), ap)

    def test_invalid_choice_with_nothing_close_has_no_suggestion(self):
        self.fails(["--mode", "zzzzzzzz"], self.line("invalid value 'zzzzzzzz' for --mode", "choose from fast, slow"))
        ap = M.ErrantParser(prog="demo")
        ap.add_argument("--n", choices=[1, 2, 3], type=int)
        self.fails(["--n", "9"], self.line("invalid value '9' for --n", "choose from 1, 2, 3"), ap)

    def test_invalid_choice_names_the_first_alias_and_a_positional_by_name(self):
        self.fails(["-s", "maybe"], self.line("invalid value 'maybe' for -s", "choose from on, off"))
        self.fails(["--short-mode", "onn"], self.line("invalid value 'onn' for -s", "did you mean 'on'? choose from on, off"))
        ap = M.ErrantParser(prog="demo")
        ap.add_argument("action", choices=["start", "halt"])
        self.fails(["strt"], self.line("invalid value 'strt' for action", "did you mean 'start'? choose from start, halt"), ap)

    def test_option_without_its_value(self):
        self.fails(["--timeout"], self.line("--timeout needs a value", "for example `demo --timeout VALUE`; run `demo --help`"))
        self.fails(["--scheme"], self.line("--scheme needs a value", "for example `demo --scheme VALUE`; run `demo --help`"))
        self.fails(["--pair", "a"], self.line("--pair needs a value", "for example `demo --pair VALUE`; run `demo --help`"))
        self.fails(["--many"], self.line("--many needs a value", "for example `demo --many VALUE`; run `demo --help`"))
        self.fails(["-s"], self.line("-s needs a value", "for example `demo -s VALUE`; run `demo --help`"))

    def test_value_of_the_wrong_type(self):
        self.fails(["--count", "abc"], self.line("invalid value 'abc' for --count", "expected a whole number"))
        self.fails(["--count", "1.5"], self.line("invalid value '1.5' for --count", "expected a whole number"))
        self.fails(["--ratio", "abc"], self.line("invalid value 'abc' for --ratio", "expected a number"))
        self.fails(["-n", "x"], self.line("invalid value 'x' for -n", "expected a whole number"))

    def test_value_of_another_named_type(self):
        def hexint(text):
            return int(text, 16)
        ap = M.ErrantParser(prog="demo")
        ap.add_argument("--mask", type=hexint)
        self.assertEqual(parse(ap, ["--mask", "ff"])[0].mask, 255)
        self.fails(["--mask", "zz"], self.line("invalid value 'zz' for --mask", "expected a hexint"), ap)

    def test_message_of_a_type_function_is_passed_on(self):
        def small(text):
            raise argparse.ArgumentTypeError("must be below 5")
        ap = M.ErrantParser(prog="demo")
        ap.add_argument("--size", type=small)
        self.fails(["--size", "9"], self.line("--size: must be below 5"), ap)

    def test_other_argparse_messages_keep_their_words(self):
        ap = M.ErrantParser(prog="demo")
        group = ap.add_mutually_exclusive_group()
        group.add_argument("--aa", action="store_true")
        group.add_argument("--bb", action="store_true")
        self.fails(["--aa", "--bb"], self.line("--bb: not allowed with argument --aa"), ap)
        ap = M.ErrantParser(prog="demo", help_on_empty=False)
        group = ap.add_mutually_exclusive_group(required=True)
        group.add_argument("--aa", action="store_true")
        group.add_argument("--bb", action="store_true")
        _, code, out, err = parse(ap, [])
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.endswith("\n\n" + self.line("missing required argument: --aa/--bb", "see the usage above")) or
                        err.endswith(self.line("one of the arguments --aa --bb is required")), err)

    def test_choices_that_start_or_end_with_x_or_a_quote_are_listed_whole(self):
        ap = M.ErrantParser(prog="demo")
        ap.add_argument("--kind", choices=["Xmas", "fixX", "plain"])
        self.fails(["--kind", "nope"], self.line("invalid value 'nope' for --kind", "choose from Xmas, fixX, plain"), ap)
        self.fails(["--kind", "Xmass"], self.line("invalid value 'Xmass' for --kind", "did you mean 'Xmas'? choose from Xmas, fixX, plain"), ap)

    def test_at_most_two_choices_are_suggested(self):
        ap = M.ErrantParser(prog="demo")
        ap.add_argument("--kind", choices=["tcp4", "tcp5", "tcp6", "tcp7"])
        _, code, out, err = parse(ap, ["--kind", "tcp8"])
        self.assertEqual((code, out), (2, ""))
        self.assertRegex(err, r"^demo: error: invalid value 'tcp8' for --kind \(did you mean 'tcp\d' or 'tcp\d'\? choose from tcp4, tcp5, tcp6, tcp7\)\n$")

    def test_a_choice_that_is_half_right_is_suggested(self):
        ap = M.ErrantParser(prog="demo")
        ap.add_argument("--kind", choices=["abxyz", "qqqqq"])
        self.fails(["--kind", "abc"], self.line("invalid value 'abc' for --kind", "did you mean 'abxyz'? choose from abxyz, qqqqq"), ap)
        self.fails(["--kind", "zzz"], self.line("invalid value 'zzz' for --kind", "choose from abxyz, qqqqq"), ap)

    def test_options_with_two_names_are_named_by_the_first_in_every_message(self):
        self.fails(["-k", "x"], self.line("invalid value 'x' for -k", "expected a whole number"))
        self.fails(["--keys", "x"], self.line("invalid value 'x' for -k", "expected a whole number"))

        def small(text):
            raise argparse.ArgumentTypeError("must be below 5")
        ap = M.ErrantParser(prog="demo")
        ap.add_argument("-q", "--quiet-size", type=small)
        self.fails(["--quiet-size", "9"], self.line("-q: must be below 5"), ap)

    def test_every_error_is_exit_2_and_one_line_on_stderr(self):
        for argv in (["--jsn"], ["--timeout"], ["--count", "x"], ["--scheme", "nope"], ["a", "b"], ["--timeout", "0"]):
            _, code, out, err = parse(demo(), argv)
            self.assertEqual((code, out), (2, ""), argv)
            self.assertEqual(len(err.splitlines()), 1, argv)
            self.assertTrue(err.startswith("demo: error: "), argv)
            self.assertTrue(err.endswith(")\n"), argv)
            self.assertNotIn("Traceback", err)


class TestFormatter(Base):
    def wrap(self, text, width, indent=""):
        return M.ErrantFormatter("demo")._fill_text(text, width, indent)

    def test_a_paragraph_is_wrapped_and_joined(self):
        self.assertEqual(self.wrap("one two three four five six seven eight nine ten", 24),
                         "one two three four five\nsix seven eight nine ten")
        self.assertEqual(self.wrap("one two three four five six seven eight nine ten", 23),
                         "one two three four five\nsix seven eight nine\nten")
        self.assertEqual(self.wrap("one two three four five six seven eight nine ten", 22),
                         "one two three four\nfive six seven eight\nnine ten")
        self.assertEqual(self.wrap("soft\nwrapped\nsource", 40), "soft wrapped source")
        self.assertEqual(self.wrap("padded  \nwords  ", 40), "padded words")

    def test_indent_is_put_in_front_of_every_wrapped_line(self):
        self.assertEqual(self.wrap("one two three four five six seven eight nine ten", 24, "  "),
                         "  one two three four\n  five six seven eight\n  nine ten")

    def test_paragraphs_stay_apart(self):
        self.assertEqual(self.wrap("first one\n\nsecond one", 40), "first one\n\nsecond one")
        self.assertEqual(self.wrap("first one\n  \n\nsecond one", 40), "first one\n\nsecond one")
        self.assertEqual(self.wrap("\n\nfirst\n\nsecond\n\n", 40), "first\n\nsecond")
        self.assertEqual(self.wrap("a\n\n\n\nb", 40), "a\n\nb")
        self.assertEqual(self.wrap("Xylophone Xs\n\nXenon X", 40), "Xylophone Xs\n\nXenon X")
        self.assertEqual(self.wrap("\nXylophone\n", 40), "Xylophone")

    def test_a_block_with_indented_lines_is_kept_as_written(self):
        text = "Examples:\n  $ demo a.example\n  $ demo b.example --json"
        self.assertEqual(self.wrap(text, 20), text)
        self.assertEqual(self.wrap(text, 20, "  "),
                         "  Examples:\n    $ demo a.example\n    $ demo b.example --json")
        self.assertEqual(self.wrap("Exit codes:\n\ttab indented line", 10), "Exit codes:\n\ttab indented line")
        self.assertEqual(self.wrap("Block:\n  x\n  ", 40, "> "), "> Block:\n>   x\n  ")

    def test_a_block_starting_with_dollar_or_indent_is_kept_as_written(self):
        self.assertEqual(self.wrap("$ demo --long-flag value --other-flag value", 10), "$ demo --long-flag value --other-flag value")
        self.assertEqual(self.wrap("  indented start words words words", 10), "  indented start words words words")
        self.assertEqual(self.wrap("\tindented by tab words words words", 10), "\tindented by tab words words words")
        self.assertEqual(self.wrap("x\n\n$ demo --long-flag value --other-flag", 10, "> "),
                         "> x\n\n> $ demo --long-flag value --other-flag")

    def test_other_text_is_wrapped_even_if_a_later_paragraph_has_a_block(self):
        text = "Plain words that need wrapping here.\n\nExamples:\n  $ demo x"
        self.assertEqual(self.wrap(text, 20),
                         "Plain words that\nneed wrapping here.\n\nExamples:\n  $ demo x")

    def test_wrap_width_has_a_floor_of_20(self):
        self.assertEqual(self.wrap("aaaa bbbb cccc dddd eeee ffff", 5), "aaaa bbbb cccc dddd\neeee ffff")
        self.assertEqual(self.wrap("aaaa bbbb cccc dddd eeee ffff", 19), "aaaa bbbb cccc dddd\neeee ffff")
        self.assertEqual(self.wrap("aaaa bbbb cccc dddd eeee ffff", 20), "aaaa bbbb cccc dddd\neeee ffff")
        self.assertEqual(self.wrap("aaaa bbbb cccc dddd eeee ffff", 24), "aaaa bbbb cccc dddd eeee\nffff")

    def test_long_words_and_hyphens_are_not_broken(self):
        word = "x" * 50
        self.assertEqual(self.wrap("see " + word + " now", 20), "see\n" + word + "\nnow")
        self.assertEqual(self.wrap("aaaa bbbb well-known-thing-here", 20), "aaaa bbbb\nwell-known-thing-here")

    def test_help_text_is_80_columns_at_most(self):
        for cols, want in (("200", 78), ("81", 78), ("80", 78), ("79", 77), ("60", 58), ("30", 28)):
            with mock.patch.dict(os.environ, {"COLUMNS": cols}):
                self.assertEqual(M.ErrantFormatter("demo")._width, want, cols)
        with mock.patch.dict(os.environ, {"COLUMNS": "200"}):
            ap = M.ErrantParser(prog="demo", description="Check things. " * 12, epilog="word " * 60)
            ap.add_argument("--json", action="store_true", help="machine readable output " * 8)
            text = ap.format_help()
        self.assertLessEqual(max(len(ln) for ln in text.splitlines()), 80, text)
        self.assertGreater(max(len(ln) for ln in text.splitlines()), 70, text)

    def test_help_text_follows_a_narrow_terminal(self):
        with mock.patch.dict(os.environ, {"COLUMNS": "50"}):
            ap = M.ErrantParser(prog="demo", description="Check things. " * 12)
            text = ap.format_help()
        self.assertLessEqual(max(len(ln) for ln in text.splitlines()), 50, text)

    def test_an_explicit_width_is_used_as_given(self):
        self.assertEqual(M.ErrantFormatter("demo", width=33)._width, 33)
        self.assertEqual(M.ErrantFormatter("demo", 2, 24, 44)._width, 44)

    def test_option_layout(self):
        with mock.patch.dict(os.environ, {"COLUMNS": "100"}):
            ap = M.ErrantParser(prog="demo")
            ap.add_argument("--json", action="store_true", help="short help")
            ap.add_argument("--a-really-quite-long-option-name", metavar="X", help="long help")
            lines = ap.format_help().splitlines()
        short = [ln for ln in lines if "--json" in ln and "short help" in ln][0]
        self.assertEqual(short.index("--json"), 2)
        self.assertEqual(short.index("short help"), 24)
        long_at = [i for i, ln in enumerate(lines) if ln.startswith("  --a-really-quite-long-option-name X")][0]
        self.assertEqual(lines[long_at], "  --a-really-quite-long-option-name X")
        self.assertEqual(lines[long_at + 1], " " * 24 + "long help")

    def test_long_choice_lists_are_spelled_out_in_the_help_text(self):
        with mock.patch.dict(os.environ, {"COLUMNS": "100"}):
            ap = M.ErrantParser(prog="demo")
            ap.add_argument("--scheme", choices=["github", "stripe", "slack", "zoom", "shopify"], help="a scheme")
            ap.add_argument("--mode", choices=["fast", "slow"], help="speed")
            text = ap.format_help()
        self.assertTrue(text.startswith("usage: demo [-h] [--scheme SCHEME] [--mode {fast,slow}]\n"), text)
        self.assertIn("  --scheme SCHEME     a scheme (one of: github, stripe, slack, zoom, shopify)\n", text)
        self.assertIn("--mode {fast,slow}", text)
        self.assertNotIn("(one of: fast", text)

    def test_long_choices_threshold_is_24_characters(self):
        def act(choices, **kw):
            return argparse.Action(option_strings=["--x"], dest="xx", choices=choices, **kw)
        fmt = M.ErrantFormatter("demo")
        self.assertFalse(fmt._long_choices(act(["a" * 24])))
        self.assertTrue(fmt._long_choices(act(["a" * 25])))
        self.assertFalse(fmt._long_choices(act(["a" * 11, "b" * 11])))  # 11 + "," + 11 = 23
        self.assertFalse(fmt._long_choices(act(["a" * 12, "b" * 11])))  # 24: still short
        self.assertTrue(fmt._long_choices(act(["a" * 12, "b" * 12])))   # 25: long
        self.assertFalse(fmt._long_choices(act(None)))
        self.assertFalse(fmt._long_choices(act(["a" * 30], metavar="X")))
        self.assertTrue(fmt._long_choices(act(list(range(10, 30)))))
        self.assertFalse(fmt._long_choices(act([1, 2, 3])))

    def test_metavar_of_a_long_choice_list(self):
        fmt = M.ErrantFormatter("demo")
        opt = argparse.Action(option_strings=["--scheme"], dest="scheme_kind", choices=["github", "stripe", "slack", "zoom", "shopify"])
        self.assertEqual(fmt._metavar_formatter(opt, "X")(1), ("SCHEME_KIND",))
        self.assertEqual(fmt._metavar_formatter(opt, "X")(2), ("SCHEME_KIND", "SCHEME_KIND"))
        pos = argparse.Action(option_strings=[], dest="action_name", choices=["github", "stripe", "slack", "zoom", "shopify"])
        self.assertEqual(fmt._metavar_formatter(pos, "X")(1), ("action_name",))
        short = argparse.Action(option_strings=["--mode"], dest="mode", choices=["fast", "slow"])
        self.assertEqual(fmt._metavar_formatter(short, "X")(1), ("{fast,slow}",))
        named = argparse.Action(option_strings=["--mode"], dest="mode", metavar="MODE")
        self.assertEqual(fmt._metavar_formatter(named, "X")(2), ("MODE", "MODE"))
        plain = argparse.Action(option_strings=["--mode"], dest="mode")
        self.assertEqual(fmt._metavar_formatter(plain, "DEFAULT")(1), ("DEFAULT",))

    def test_help_string_of_an_action(self):
        fmt = M.ErrantFormatter("demo")
        long = ["github", "stripe", "slack", "zoom", "shopify"]
        a = argparse.Action(option_strings=["--x"], dest="x", choices=long, help="a scheme")
        self.assertEqual(fmt._get_help_string(a), "a scheme (one of: github, stripe, slack, zoom, shopify)")
        a = argparse.Action(option_strings=["--x"], dest="x", choices=long)
        self.assertEqual(fmt._get_help_string(a), " (one of: github, stripe, slack, zoom, shopify)")
        a = argparse.Action(option_strings=["--x"], dest="x", choices=["a", "b"], help="plain")
        self.assertEqual(fmt._get_help_string(a), "plain")
        a = argparse.Action(option_strings=["--x"], dest="x")
        self.assertEqual(fmt._get_help_string(a), "")
        a = argparse.Action(option_strings=["--x"], dest="x", default="d", help="has default %(default)s")
        self.assertEqual(fmt._get_help_string(a), "has default %(default)s")


if __name__ == "__main__":
    unittest.main()
