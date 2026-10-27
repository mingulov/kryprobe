# SPDX-License-Identifier: GPL-3.0-or-later
"""The v0.2.0 release requires all four exact-commit CI jobs."""

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "v020_ci", ROOT / "packaging/release/verify-ci-v020.py")
CI = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CI)
SHA = "a" * 40


def run(jobs, sha=SHA, status="completed", conclusion="success"):
    return {"headSha": sha, "status": status, "conclusion": conclusion,
            "jobs": [{"name": name, "conclusion": "success"} for name in jobs]}


class V020CI(unittest.TestCase):
    def test_four_jobs_on_exact_commit_accept(self):
        self.assertEqual(CI.validate(SHA, run(CI.REQUIRED_JOBS)), [])

    def test_missing_privileged_job_and_wrong_commit_refuse(self):
        self.assertTrue(CI.validate(SHA, run(CI.REQUIRED_JOBS[:-1])))
        self.assertTrue(CI.validate(SHA, run(CI.REQUIRED_JOBS, sha="b" * 40)))

    def test_skipped_duplicate_or_incomplete_refuse(self):
        doc = run(CI.REQUIRED_JOBS)
        doc["jobs"][0]["conclusion"] = "skipped"
        self.assertTrue(CI.validate(SHA, doc))
        self.assertTrue(CI.validate(SHA, run(CI.REQUIRED_JOBS + (CI.REQUIRED_JOBS[0],))))
        self.assertTrue(CI.validate(SHA, run(CI.REQUIRED_JOBS, status="in_progress")))

    def test_candidate_workflow_has_no_publication_step(self):
        text = (ROOT / ".github/workflows/release-v020.yml").read_text()
        self.assertIn("workflow_dispatch:", text)
        self.assertNotIn("  push:\n", text)
        self.assertIn("verify-ci-v020.py", text)
        self.assertIn("--pins tools/packaging/release-pins-v020.json", text)
        self.assertIn("git -C tools diff --name-only", text)
        self.assertIn("dist/SHA256SUMS", text)
        self.assertNotIn("gh release upload", text)
        self.assertNotIn("gh release edit", text)
        self.assertIn("RELEASE_TAG: ${{ inputs.tag }}", text)
        self.assertNotIn('TAG="${{ inputs.tag }}"', text)


if __name__ == "__main__":
    unittest.main()
