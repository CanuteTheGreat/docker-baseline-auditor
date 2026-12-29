"""docs/CLI-STANDARD.md: --fail-on, help width, errors, typo hints, no-args, legacy exit line, exit 3.

Static --dockerfile scans need no docker daemon; the missing-docker and unreachable-daemon cases use an empty PATH and a
DOCKER_HOST that points at nothing, both real conditions."""
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import contract_support as cs  # noqa: E402

ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, "docker_baseline_auditor.py")
BASE = "FROM alpine:3.20\nUSER app\nHEALTHCHECK CMD true\n"
FILES = {  # worst severity of each Dockerfile (see the CIS ids): 4.10 HIGH, 4.9 MEDIUM, 4.7 LOW
    "high": BASE + "ENV PASSWORD=hunter2\n",
    "medium": BASE + "ADD http://example.com/y /y\n",
    "low": BASE + "RUN apt-get update\n",
    "clean": BASE,
}
EXPECT = {  # --fail-on value -> exit code per file: the mapping the README and --help list
    "high": {"high": 1, "medium": 0, "low": 0, "clean": 0},
    "medium": {"high": 1, "medium": 1, "low": 0, "clean": 0},
    "low": {"high": 1, "medium": 1, "low": 1, "clean": 0},
    "never": {"high": 0, "medium": 0, "low": 0, "clean": 0},
}


def cli(*args, env=None):
    return cs.run_cli(TOOL, args, env=env)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="dba-std-")
        cls.f = {}
        for name, text in FILES.items():
            cls.f[name] = os.path.join(cls.dir, name + ".Dockerfile")
            with open(cls.f[name], "w") as fh:
                fh.write(text)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)


class TestFailOn(Base):
    def test_every_value_gives_the_documented_exit_code(self):
        for value, per_file in EXPECT.items():
            for name, code in per_file.items():
                with self.subTest(fail_on=value, file=name):
                    rc, _out, err = cli("--dockerfile", self.f[name], "--fail-on", value)
                    self.assertEqual(rc, code, err)

    def test_default_is_high(self):
        for name, code in EXPECT["high"].items():
            self.assertEqual(cli("--dockerfile", self.f[name])[0], code, name)

    def test_info_findings_never_fail(self):
        # 4.5 (Docker Content Trust) is the only INFO id and exists live only: no static finding is selected
        rc, _out, err = cli("--dockerfile", self.f["high"], "--include", "4.5", "--fail-on", "low")
        self.assertEqual(rc, 0, err)

    def test_there_are_no_aliases(self):
        rc, out, err = cli("--dockerfile", self.f["high"], "--fail-on", "warn")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("invalid value 'warn' for --fail-on", err)

    def test_value_typo_is_suggested(self):
        rc, out, err = cli("--dockerfile", self.f["high"], "--fail-on", "hgh")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("did you mean 'high'?", err)

    def test_json_summary_follows_the_flag(self):
        rc, out, _err = cli("--dockerfile", self.f["high"], "--json", "--fail-on", "never")
        self.assertEqual(rc, 0)
        self.assertIn('"fail_on": "never"', out)


class TestHelpAndErrors(Base):
    def test_help_width_and_sections(self):
        for cols in ("200", "30"):
            rc, out, err = cli("--help", env={"COLUMNS": cols, "NO_COLOR": "1"})
            self.assertEqual((rc, err), (0, ""))
            self.assertLessEqual(max(len(ln) for ln in out.splitlines()), 80, cols)
        for word in ("Target:", "Checks:", "Output:", "Failing:", "Examples:", "Exit codes:",
                     "  $ docker-baseline-auditor --live"):
            self.assertIn(word, out)
        self.assertIn("\n\nAudit a Docker host and", out)

    def test_no_arguments_prints_help_on_stderr_and_exits_2(self):
        rc, out, err = cli()
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("usage: docker-baseline-auditor", err)
        self.assertIn("Exit codes:", err)

    def test_live_alone_is_the_old_no_argument_run(self):
        rc, out, err = cli("--live", env={"PATH": self.dir})  # no docker CLI: reaches the docker check, not the help
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("`docker` CLI not found", err)
        self.assertNotIn("usage:", err)

    def test_flag_typo_is_suggested(self):
        rc, out, err = cli("--dockerfil", self.f["high"])
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("docker-baseline-auditor: error: unknown option --dockerfil (did you mean --dockerfile", err)

    def test_abbreviation_is_not_accepted(self):
        rc, _out, err = cli("--docker", self.f["high"])
        self.assertEqual(rc, 2)
        self.assertIn("unknown option --docker", err)

    def test_errors_are_in_the_one_style(self):
        cases = [("--dockerfile", os.path.join(self.dir, "nope")), ("--compose", os.path.join(self.dir, "nope")),
                 ("--dockerfile", self.dir + "/no-such-dir")]
        for args in cases:
            rc, out, err = cli(*args)
            self.assertEqual((rc, out), (2, ""), args)
            self.assertRegex(err, r"^docker-baseline-auditor: error: .+ \(.+\)\n$", args)

    def test_unexpected_error_is_exit_3_one_line(self):
        rc, out, err = cli("--dockerfile", self.f["clean"], env={"ERRANT_SELFTEST_CRASH": "1"})
        self.assertEqual((rc, out), (3, ""))
        self.assertRegex(err, r"^docker-baseline-auditor: error: unexpected RuntimeError: .* \(this is a bug in ")
        self.assertNotIn("Traceback", err)

    def test_no_timeout_flag_because_it_only_runs_the_local_docker_cli(self):
        rc, _out, err = cli("--live", "--timeout", "5")
        self.assertEqual(rc, 2)
        self.assertIn("unknown option --timeout", err)


class TestLegacyExit(Base):
    def test_missing_docker_cli_keeps_exit_2_and_prints_the_legacy_line(self):
        rc, out, err = cli("--live", env={"PATH": self.dir})
        self.assertEqual((rc, out), (2, ""))
        lines = err.strip().split("\n")
        self.assertEqual(len(lines), 2, err)
        self.assertRegex(lines[0], r"^docker-baseline-auditor: error: `docker` CLI not found")
        self.assertEqual(lines[1], "exit 2 (legacy: unreachable target)")

    def test_unreachable_daemon_keeps_exit_2_and_prints_the_legacy_line(self):
        if not shutil.which("docker"):
            self.skipTest("needs the docker CLI to reach the failing `docker ps`")
        rc, out, err = cli("--live", env={"DOCKER_HOST": "unix:///nonexistent/docker.sock"})
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("`docker ps` failed", err)
        self.assertTrue(err.endswith("exit 2 (legacy: unreachable target)\n"), err)

    def test_usage_errors_print_no_legacy_line(self):
        rc, _out, err = cli("--dockerfile", os.path.join(self.dir, "nope"))
        self.assertEqual(rc, 2)
        self.assertNotIn("legacy", err)


if __name__ == "__main__":
    unittest.main()
