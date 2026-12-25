"""inspect() must not silently drop a container because the shared daemon failed transiently (CI flake:
parallel matrix jobs share one docker daemon); a container that vanished ("No such ...") is skipped."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import docker_baseline_auditor as dba  # noqa: E402


class P:
    def __init__(self, rc, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class TestInspectRetry(unittest.TestCase):
    def test_transient_failure_is_retried(self):
        seq = [P(1, "", "Cannot connect: timeout"), P(1, "", "error"), P(0, json.dumps([{"Id": "x"}]))]
        with mock.patch.object(dba, "sh", lambda *a: seq.pop(0)), mock.patch.object(dba.time, "sleep"):
            self.assertEqual(dba.inspect("x"), {"Id": "x"})
        self.assertEqual(seq, [])

    def test_vanished_container_is_skipped_without_retry(self):
        calls = []
        def fake(*a):
            calls.append(a)
            return P(1, "", "Error: No such object: x")
        with mock.patch.object(dba, "sh", fake), mock.patch.object(dba.time, "sleep") as sl:
            self.assertEqual(dba.inspect("x"), {})
        self.assertEqual(len(calls), 1)
        sl.assert_not_called()

    def test_gives_up_after_four_attempts(self):
        calls = []
        def fake(*a):
            calls.append(a)
            return P(1, "", "boom")
        with mock.patch.object(dba, "sh", fake), mock.patch.object(dba.time, "sleep"):
            self.assertEqual(dba.inspect("x"), {})
        self.assertEqual(len(calls), 4)


if __name__ == "__main__":
    unittest.main()
