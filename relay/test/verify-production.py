"""Offline regression checks for the closed-production restore launcher."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ops"))
import verify_production as ops


class VerifyProductionTests(unittest.TestCase):
    def setUp(self):
        self.proof = Mock()
        self.proof.read_text.return_value = "a" * 64
        self.report = {"verified": True, "clean": True, "marker": "present"}

    @patch.object(ops.subprocess, "run")
    def test_invalid_arguments_never_reach_ssh(self, run):
        for bucket, mode in [("bad name", "present"), ("fixture", "mark")]:
            with self.assertRaises(ValueError):
                ops.verify(bucket, self.proof, mode)
        self.proof.read_text.return_value = "invalid"
        with self.assertRaises(ValueError):
            ops.verify("fixture", self.proof, "expired")
        run.assert_not_called()

    @patch.object(ops.subprocess, "run")
    def test_requires_completed_cleanup_and_requested_phase(self, run):
        for change in [{"verified": False}, {"clean": False}, {"marker": "expired"}]:
            run.return_value = Mock(returncode=0, stdout="CHECK " + json.dumps(self.report | change))
            with self.assertRaises(RuntimeError):
                ops.verify("fixture", self.proof, "present")

    @patch.object(ops.subprocess, "run")
    def test_only_prints_the_result(self, run):
        run.return_value = Mock(returncode=0, stdout="unrelated output\nCHECK " + json.dumps(self.report))
        with redirect_stdout(io.StringIO()) as output:
            ops.verify("fixture", self.proof, "present")
        self.assertEqual(json.loads(output.getvalue()), self.report)
        self.assertIn("node", run.call_args.args[0])
        self.assertTrue(run.call_args.kwargs["capture_output"])


if __name__ == "__main__":
    unittest.main()
