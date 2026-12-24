#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests of the release gate: all jobs that the ci.yml of the tag names must
have passed on exactly this commit.

Stdlib only. Run from the product worktree root::

    python3 -B -m unittest discover -s tests/release -p 'test_verify_ci.py' -v
"""

import importlib.util
import subprocess
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

_SPEC = importlib.util.spec_from_file_location(
    "release_verify_ci",
    str(ROOT / "packaging" / "release" / "verify-release-ci.py"))
VERIFY_CI = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(VERIFY_CI)

SHA = "0123456789abcdef0123456789abcdef01234567"
OTHER_SHA = "ffffffffffffffffffffffffffffffffffffffff"

THREE_LANE_JOBS = ("host gate", "BPF lane (unprivileged)", "supply chain")
FOUR_LANE_JOBS = ("host gate", "BPF lane (unprivileged)",
                  "privileged sudo lane", "supply chain")


def job(name, conclusion="success"):
    return {"name": name, "conclusion": conclusion}


def run_doc(head_sha=SHA, status="completed", conclusion="success"):
    return {"headSha": head_sha, "status": status, "conclusion": conclusion}


def green(required):
    return [job(name) for name in required]


class ValidateRequiredJobsTest(unittest.TestCase):
    """Pure verifier fixtures; every case runs under both lane sets."""

    SETS = {"three-lane": THREE_LANE_JOBS, "four-lane": FOUR_LANE_JOBS}

    def test_all_green_accepts(self):
        for label, required in self.SETS.items():
            with self.subTest(lanes=label):
                self.assertEqual(
                    VERIFY_CI.validate_required_jobs(
                        SHA, run_doc(), green(required), required), [])

    def test_missing_required_refuses(self):
        for label, required in self.SETS.items():
            with self.subTest(lanes=label):
                jobs = green(required)[:-1]
                reasons = VERIFY_CI.validate_required_jobs(
                    SHA, run_doc(), jobs, required)
                self.assertTrue(reasons)
                self.assertTrue(any(required[-1] in r for r in reasons))

    def test_required_not_successful_refuses(self):
        for label, required in self.SETS.items():
            for conclusion in ("failure", "cancelled", "skipped", None):
                with self.subTest(lanes=label, conclusion=conclusion):
                    jobs = green(required)
                    jobs[0] = job(required[0], conclusion)
                    reasons = VERIFY_CI.validate_required_jobs(
                        SHA, run_doc(), jobs, required)
                    self.assertTrue(reasons)
                    self.assertTrue(any(required[0] in r for r in reasons))

    def test_duplicate_required_refuses(self):
        for label, required in self.SETS.items():
            with self.subTest(lanes=label):
                jobs = green(required) + [job(required[0])]
                reasons = VERIFY_CI.validate_required_jobs(
                    SHA, run_doc(), jobs, required)
                self.assertTrue(reasons)
                self.assertTrue(any("duplicate" in r for r in reasons))

    def test_wrong_sha_refuses(self):
        for label, required in self.SETS.items():
            with self.subTest(lanes=label):
                reasons = VERIFY_CI.validate_required_jobs(
                    SHA, run_doc(head_sha=OTHER_SHA), green(required), required)
                self.assertTrue(reasons)

    def test_extra_unrelated_green_accepts(self):
        for label, required in self.SETS.items():
            with self.subTest(lanes=label):
                jobs = green(required) + [job("nightly docs check")]
                self.assertEqual(
                    VERIFY_CI.validate_required_jobs(
                        SHA, run_doc(), jobs, required), [])

    def test_incomplete_run_refuses(self):
        for label, required in self.SETS.items():
            with self.subTest(lanes=label):
                reasons = VERIFY_CI.validate_required_jobs(
                    SHA, run_doc(status="in_progress", conclusion=None),
                    green(required), required)
                self.assertTrue(reasons)

    def test_malformed_job_records_refuse(self):
        for label, required in self.SETS.items():
            with self.subTest(lanes=label):
                self.assertTrue(VERIFY_CI.validate_required_jobs(
                    SHA, run_doc(), "not-a-list", required))
                reasons = VERIFY_CI.validate_required_jobs(
                    SHA, run_doc(), green(required) + ["not-an-object"],
                    required)
                self.assertTrue(reasons)

    def test_legacy_three_success_string_rejects_four_green(self):
        """QUAL-03 regression oracle: the old fixed-count gate refused the
        all-green four-job CI. The new verifier must accept it."""
        jobs = green(FOUR_LANE_JOBS)
        legacy = ",".join(sorted(j["conclusion"] for j in jobs))
        self.assertNotEqual(legacy, "success,success,success")
        self.assertEqual(
            VERIFY_CI.validate_required_jobs(
                SHA, run_doc(), jobs, FOUR_LANE_JOBS), [])


class RequiredSetFromTagTreeTest(unittest.TestCase):
    """The required set is parsed from the tag's own ci.yml, never hardcoded."""

    def tag_ci(self, tag):
        return subprocess.check_output(
            ["git", "show", tag + ":.github/workflows/ci.yml"],
            cwd=ROOT, text=True, timeout=60)

    def test_newer_tags_parse_to_four_lanes(self):
        for tag in ("v0.3.0", "v0.4.0"):
            with self.subTest(tag=tag):
                self.assertEqual(
                    VERIFY_CI.required_jobs_from_ci_yml(self.tag_ci(tag)),
                    FOUR_LANE_JOBS)

    def test_the_jobs_of_this_tree(self):
        self.assertEqual(
            VERIFY_CI.required_jobs_from_ci_yml(
                (ROOT / ".github/workflows/ci.yml").read_text()),
            ("host gate", "privileged sudo lane", "supply chain"))

    def test_empty_or_duplicate_job_set_refuses(self):
        with self.assertRaises(ValueError):
            VERIFY_CI.required_jobs_from_ci_yml("name: ci\non: push\n")
        with self.assertRaises(ValueError):
            VERIFY_CI.required_jobs_from_ci_yml(
                "jobs:\n  a:\n    name: host gate\n"
                "  b:\n    name: host gate\n")

    def test_each_tag_gated_on_its_own_lanes(self):
        """P1 oracle: a 3-lane all-green run ACCEPTS under the 3-lane set
        and REFUSES under the 4-lane set (missing privileged lane); a
        4-lane all-green run ACCEPTS under the 4-lane set parsed from a
        tag tree."""
        three = THREE_LANE_JOBS
        four = VERIFY_CI.required_jobs_from_ci_yml(self.tag_ci("v0.4.0"))
        self.assertEqual(
            VERIFY_CI.validate_required_jobs(
                SHA, run_doc(), green(three), three), [])
        self.assertTrue(
            VERIFY_CI.validate_required_jobs(
                SHA, run_doc(), green(three), four))
        self.assertEqual(
            VERIFY_CI.validate_required_jobs(
                SHA, run_doc(), green(four), four), [])


if __name__ == "__main__":
    unittest.main()
