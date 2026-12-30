"""The words of docker-baseline-auditor's own usage errors and parser (the shared parser's are in test_errant_parser.py):
every message with its exit code on stderr and nothing on stdout, and the description and groups of --help."""
import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import docker_baseline_auditor as dba  # noqa: E402


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = dba.main(argv)
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


class TestParser(unittest.TestCase):
    def test_description(self):
        self.assertEqual(dba.build_parser().description,
                         "Audit a Docker host and its containers against the CIS Benchmark.\n\n"
                         "Checks the daemon, the host files and every running container, and with --dockerfile "
                         "or --compose the files before anything is built or started.")

    def test_group_titles(self):
        self.assertEqual([g.title for g in dba.build_parser()._action_groups][2:],
                         ["Target", "Checks", "Output", "Failing"])

    def test_fail_on_default_and_help(self):
        a = [x for x in dba.build_parser()._actions if x.dest == "fail_on"][0]
        self.assertEqual(a.default, "high")
        self.assertEqual(a.help, "exit 1 when a finding is at or above this severity; never = always exit 0 "
                                 "for findings (default high).")


class TestMainMessages(unittest.TestCase):
    def test_daemon_unavailable(self):
        with mock.patch.object(dba, "run", side_effect=dba.DockerUnavailableError("no daemon here")):
            rc, out, err = run(["--live"])
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, "docker-baseline-auditor: error: no daemon here (start Docker or fix DOCKER_HOST; "
                              "--dockerfile/--compose need no daemon)\nexit 2 (legacy: unreachable target)\n")

    def test_static_scan_error(self):
        missing = os.path.join(tempfile.mkdtemp(), "nope")
        rc, out, err = run(["--dockerfile", missing])
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, "docker-baseline-auditor: error: Dockerfile path not found: %s (fix the file, or "
                              "check the path given to --dockerfile/--compose)\n" % missing)


if __name__ == "__main__":
    unittest.main()
