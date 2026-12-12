#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Release-gate regression tests: exact-SHA CI verifier with the required
lane set resolved from the release tag's own ci.yml, trusted-checkout
wiring of the general release workflow, and the any-tag scope.

Stdlib only. Run from the product worktree root::

    python3 -B -m unittest discover -s tests/release -p 'test_verify_ci.py' -v
"""

import importlib.util
import subprocess
import sys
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

V010_JOBS = ("host gate", "BPF lane (unprivileged)", "supply chain")
CURRENT_JOBS = ("host gate", "BPF lane (unprivileged)",
                "privileged sudo lane", "supply chain")


def job(name, conclusion="success"):
    return {"name": name, "conclusion": conclusion}


def run_doc(head_sha=SHA, status="completed", conclusion="success"):
    return {"headSha": head_sha, "status": status, "conclusion": conclusion}


def green(required):
    return [job(name) for name in required]


class ValidateRequiredJobsTest(unittest.TestCase):
    """Pure verifier fixtures; every case runs under both lane sets."""

    SETS = {"v0.1.0-tag": V010_JOBS, "current": CURRENT_JOBS}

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
        jobs = green(CURRENT_JOBS)
        legacy = ",".join(sorted(j["conclusion"] for j in jobs))
        self.assertNotEqual(legacy, "success,success,success")
        self.assertEqual(
            VERIFY_CI.validate_required_jobs(
                SHA, run_doc(), jobs, CURRENT_JOBS), [])


class RequiredSetFromTagTreeTest(unittest.TestCase):
    """The required set is parsed from the tag's own ci.yml, never hardcoded."""

    def tag_ci(self, tag):
        return subprocess.check_output(
            ["git", "show", tag + ":.github/workflows/ci.yml"],
            cwd=ROOT, text=True, timeout=60)

    def test_v010_tag_parses_to_three_lanes(self):
        self.assertEqual(
            VERIFY_CI.required_jobs_from_ci_yml(self.tag_ci("v0.1.0")),
            V010_JOBS)

    def test_newer_tags_parse_to_four_lanes(self):
        for tag in ("v0.3.0", "v0.4.0"):
            with self.subTest(tag=tag):
                self.assertEqual(
                    VERIFY_CI.required_jobs_from_ci_yml(self.tag_ci(tag)),
                    CURRENT_JOBS)

    def test_current_tree_parses_to_four_lanes(self):
        self.assertEqual(
            VERIFY_CI.required_jobs_from_ci_yml(
                (ROOT / ".github/workflows/ci.yml").read_text()),
            CURRENT_JOBS)

    def test_empty_or_duplicate_job_set_refuses(self):
        with self.assertRaises(ValueError):
            VERIFY_CI.required_jobs_from_ci_yml("name: ci\non: push\n")
        with self.assertRaises(ValueError):
            VERIFY_CI.required_jobs_from_ci_yml(
                "jobs:\n  a:\n    name: host gate\n"
                "  b:\n    name: host gate\n")

    def test_each_tag_gated_on_its_own_lanes(self):
        """P1 oracle: a 3-lane all-green run ACCEPTS under the v0.1.0 tag
        set and REFUSES under the v0.4.0 tag set (missing privileged lane);
        a 4-lane all-green run ACCEPTS under v0.4.0."""
        v010 = VERIFY_CI.required_jobs_from_ci_yml(self.tag_ci("v0.1.0"))
        v040 = VERIFY_CI.required_jobs_from_ci_yml(self.tag_ci("v0.4.0"))
        self.assertEqual(
            VERIFY_CI.validate_required_jobs(
                SHA, run_doc(), green(v010), v010), [])
        self.assertTrue(
            VERIFY_CI.validate_required_jobs(
                SHA, run_doc(), green(v010), v040))
        self.assertEqual(
            VERIFY_CI.validate_required_jobs(
                SHA, run_doc(), green(v040), v040), [])


def require_green_section(release_yml):
    start = release_yml.index("  require-green:")
    end = release_yml.index("\n  publish:")
    return release_yml[start:end]


def publish_section(release_yml):
    return release_yml[release_yml.index("\n  publish:"):]


def job_permissions(section):
    import re
    perms = re.search(r"    permissions:\n((?:      .*\n)+)", section)
    assert perms is not None, "no permissions block in job section"
    return sorted(line.strip() for line in
                  perms.group(1).strip().splitlines())


class ReleaseWorkflowWiringTest(unittest.TestCase):
    """Static release.yml wiring: trusted checkout + verifier + attest."""

    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / ".github" / "workflows" / "release.yml").read_text()
        cls.require_green = require_green_section(cls.text)
        cls.publish = publish_section(cls.text)

    def test_no_legacy_three_success_gate(self):
        self.assertNotIn("success,success,success", self.text)

    def test_top_level_permissions_empty(self):
        import re
        self.assertIsNotNone(
            re.search(r"^permissions: \{\}\s*$", self.text, re.M))

    def test_require_green_least_privilege(self):
        self.assertEqual(job_permissions(self.require_green),
                         ["actions: read", "contents: read"])

    def test_attest_permissions_only_on_publish(self):
        import re
        self.assertEqual(job_permissions(self.publish),
                         ["attestations: write", "contents: write",
                          "id-token: write"])
        self.assertNotIn("id-token", self.require_green)
        self.assertNotIn("attestations", self.require_green)
        top = self.text[:self.text.index("jobs:")]
        self.assertNotIn("id-token", top)
        self.assertNotIn("attestations", top)
        self.assertNotRegex(self.text, r"permissions:\s*write-all")

    def test_pinned_checkout_precedes_verifier(self):
        import re
        checkout = None
        for match in re.finditer(
                r"uses: actions/checkout@([0-9a-f]{40})", self.require_green):
            checkout = match.start()
        self.assertIsNotNone(checkout, "no pinned checkout in require-green")
        invoke = self.require_green.index("verify-release-ci.py")
        self.assertLess(checkout, invoke)
        self.assertIn("pins_sha", self.require_green)

    def test_verifier_uses_tag_tree_ci_yml(self):
        self.assertIn("--ci-yml", self.require_green)
        self.assertIn("tagci/.github/workflows/ci.yml", self.require_green)
        self.assertIn("sparse-checkout: .github/workflows/ci.yml",
                      self.require_green)

    def test_verifier_bound_to_tag_peel(self):
        self.assertIn("steps.resolve.outputs.peel", self.require_green)
        invoke_line = next(
            line for line in self.require_green.splitlines()
            if "verify-release-ci.py" in line)
        window = self.require_green[
            max(0, self.require_green.index(invoke_line) - 800):
            self.require_green.index(invoke_line) + len(invoke_line)]
        self.assertIn("steps.resolve.outputs.peel", window)

    def test_publish_consumes_same_pins_sha(self):
        self.assertIn("needs.require-green.outputs.pins_sha", self.publish)
        self.assertIn("merge-base --is-ancestor", self.publish)
        self.assertIn("diff --name-only", self.publish)

    def test_no_version_refusal(self):
        # No per-version gating language: the workflow serves any tag.
        # The v0.1.0 already-published refusal is the one exception,
        # pinned by test_v010_refused_as_already_published.
        self.assertNotIn("only v0.1.0", self.text)
        self.assertNotIn("only v0.2.0", self.text)
        self.assertIn(r"^v[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*$", self.text)

    def test_v010_refused_as_already_published(self):
        refusal = ("v0.1.0 is already published; "
                   "the release workflow refuses v0.1.0")
        self.assertIn(refusal, self.require_green)
        self.assertIn(refusal, self.publish)

    def test_v010_refusal_precedes_first_tag_use_in_publish(self):
        import re
        refusal = ("v0.1.0 is already published; "
                   "the release workflow refuses v0.1.0")

        def split_blocks(publish_text, pattern):
            steps = [match.start() for match in
                     re.finditer(pattern, publish_text, re.M)]
            self.assertGreaterEqual(len(steps), 2,
                                    "publish job must have steps")
            bounds = steps + [len(publish_text)]
            return [publish_text[bounds[i]:bounds[i + 1]]
                    for i in range(len(steps))]

        # Hardened split: every valid-YAML block-sequence step spelling
        # at step indent: `- name:`, `- run:`, `- uses:` AND a bare `-`
        # at end-of-line followed by an indented mapping. Per the YAML
        # spec a `-` not followed by space/EOL is a plain scalar, never
        # a sequence entry — so `-(?:\s|$)` is exhaustive here.
        hardened_pat = r"^      -(?:\s|$)"
        blocks = split_blocks(self.publish, hardened_pat)
        refusal_idx = next(
            i for i, block in enumerate(blocks) if refusal in block)
        self.assertEqual(
            refusal_idx, 0,
            "v0.1.0 refusal must be the first publish step")
        tag_use_idx = next(
            i for i, block in enumerate(blocks) if "env.TAG" in block)
        checkout_idx = next(
            i for i, block in enumerate(blocks)
            if "actions/checkout@" in block)
        self.assertLess(refusal_idx, tag_use_idx)
        self.assertLess(refusal_idx, checkout_idx)
        refusal_pos = self.publish.index(refusal)
        self.assertLess(refusal_pos, self.publish.index("env.TAG"))
        self.assertLess(refusal_pos,
                        self.publish.index("actions/checkout@"))
        # Negative control: an unnamed TAG-reading run step smuggled
        # before the refusal must trip the hardened idx-0 gate while the
        # legacy named-only split stays blind to it.
        probe = ('      - run: |\n'
                 '          echo "probe $TAG"\n')
        first_step = next(
            match.start() for match in
            re.finditer(hardened_pat, self.publish, re.M))
        mutated = (self.publish[:first_step] + probe
                   + self.publish[first_step:])
        hardened = split_blocks(mutated, hardened_pat)
        hardened_refusal_idx = next(
            i for i, block in enumerate(hardened) if refusal in block)
        self.assertNotEqual(
            hardened_refusal_idx, 0,
            "hardened split must flag an unnamed TAG read before refusal")
        legacy = split_blocks(mutated, r"^      - name: ")
        legacy_refusal_idx = next(
            i for i, block in enumerate(legacy) if refusal in block)
        self.assertEqual(
            legacy_refusal_idx, 0,
            "negative-control sanity: named-only split misses the probe")
        # Second probe: bare-dash form (`-` at EOL + indented mapping).
        # The hardened split must flag it; the old space-requiring split
        # stays blind, proving the probe exercises the gap it closed.
        bare_probe = ('      -\n'
                      '        run: echo "probe $TAG"\n')
        mutated_bare = (self.publish[:first_step] + bare_probe
                        + self.publish[first_step:])
        hardened_bare = split_blocks(mutated_bare, hardened_pat)
        hardened_bare_refusal_idx = next(
            i for i, block in enumerate(hardened_bare)
            if refusal in block)
        self.assertNotEqual(
            hardened_bare_refusal_idx, 0,
            "hardened split must flag a bare-dash TAG read before refusal")
        legacy_space = split_blocks(mutated_bare, r"^      - ")
        legacy_space_refusal_idx = next(
            i for i, block in enumerate(legacy_space) if refusal in block)
        self.assertEqual(
            legacy_space_refusal_idx, 0,
            "negative-control sanity: space-requiring split misses the "
            "bare-dash probe")

    def test_checkouts_do_not_persist_credentials(self):
        import re
        checkouts = [match.start() for match in
                     re.finditer(r"uses: actions/checkout@", self.text)]
        self.assertEqual(len(checkouts), 4)
        for start in checkouts:
            window = self.text[start:start + 400]
            self.assertIn("persist-credentials: false", window)

    def test_pins_filename_derivation_arms(self):
        self.assertIn('0.1.0) PINS_FILE="packaging/release-pins.json"',
                      self.publish)
        self.assertIn('0.2.0) PINS_FILE="packaging/release-pins-v020.json"',
                      self.publish)
        self.assertIn('PINS_FILE="packaging/release-pins-$VER.json"',
                      self.publish)

    def test_no_unexpected_inputs_tag_injection(self):
        self.assertIn("RELEASE_TAG: ${{ inputs.tag }}", self.text)
        self.assertNotIn('TAG="${{ inputs.tag }}"', self.text)

    def test_no_auto_delete_of_stray_assets(self):
        self.assertIn("never auto-deletes", self.publish)
        self.assertNotIn("gh release delete", self.publish)
        self.assertIn("asset-allowlist.txt", self.publish)

    def test_attest_step_pinned_with_subject_path(self):
        import re
        uses = re.findall(
            r"uses: actions/attest-build-provenance@([0-9a-f]{40})",
            self.publish)
        self.assertEqual(len(uses), 1, "attest action must be pinned by SHA")
        self.assertIn("subject-path:", self.publish)
        self.assertIn("dist/", self.publish)

    def test_attestation_runs_before_publish(self):
        attest = self.publish.index("attest-build-provenance")
        publish = self.publish.index("- name: publish")
        readback = self.publish.index("- name: download back and verify")
        self.assertLess(readback, attest)
        self.assertLess(attest, publish)


class TagScopeTest(unittest.TestCase):
    """Any vX.Y.Z tag passes the tag gate; malformed tags refuse silently."""

    RELEASE = ROOT / "packaging" / "release" / "release.py"

    def run_release(self, tag):
        return subprocess.run(
            [sys.executable, str(self.RELEASE), "--tag", tag,
             "--src", "/nonexistent-src", "--staging", "/nonexistent-staging",
             "--pins", "/nonexistent-pins.json", "--verify-only"],
            capture_output=True, text=True, timeout=60)

    def test_any_version_tag_passes_tag_gate(self):
        for tag in ("v0.1.0", "v0.2.0", "v0.4.0", "v9.9.9"):
            with self.subTest(tag=tag):
                proc = self.run_release(tag)
                self.assertNotEqual(proc.returncode, 0)
                self.assertNotIn("tag is not a vX.Y.Z release tag",
                                 proc.stderr + proc.stdout)

    def test_malformed_tag_refused_early(self):
        proc = self.run_release("release-9.9.9")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("tag is not a vX.Y.Z release tag", proc.stderr)

    def test_refusal_never_echoes_input(self):
        for tag in ("release-9.9.9", "v1.2.3.4", "v9.9.x"):
            with self.subTest(tag=tag):
                proc = self.run_release(tag)
                self.assertNotIn(tag, proc.stderr)
                self.assertNotIn(tag, proc.stdout)

    def test_wrong_pins_basename_refused(self):
        proc = self.run_release("v0.4.0")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("release-pins-0.4.0.json", proc.stderr)


if __name__ == "__main__":
    unittest.main()
