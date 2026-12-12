# SPDX-License-Identifier: GPL-3.0-or-later
"""The general release requires exact-commit CI green plus the full
staging-to-publish flow with attestation, for any tag."""

import importlib.util
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "release_ci", ROOT / "packaging/release/verify-release-ci.py")
CI = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CI)
SHA = "a" * 40

THREE_LANE_JOBS = ("host gate", "BPF lane (unprivileged)", "supply chain")
CURRENT_JOBS = ("host gate", "BPF lane (unprivileged)",
                "privileged sudo lane", "supply chain")


def run(jobs, sha=SHA, status="completed", conclusion="success"):
    return {"headSha": sha, "status": status, "conclusion": conclusion,
            "jobs": [{"name": name, "conclusion": "success"} for name in jobs]}


class ReleaseCI(unittest.TestCase):
    SETS = {"three-lane": THREE_LANE_JOBS, "current": CURRENT_JOBS}

    def test_all_jobs_on_exact_commit_accept(self):
        for label, required in self.SETS.items():
            with self.subTest(lanes=label):
                self.assertEqual(
                    CI.validate_required_jobs(
                        SHA, run(required), run(required)["jobs"], required),
                    [])

    def test_missing_job_and_wrong_commit_refuse(self):
        for label, required in self.SETS.items():
            with self.subTest(lanes=label):
                doc = run(required)
                self.assertTrue(CI.validate_required_jobs(
                    SHA, doc, doc["jobs"][:-1], required))
                doc = run(required, sha="b" * 40)
                self.assertTrue(CI.validate_required_jobs(
                    SHA, doc, doc["jobs"], required))

    def test_skipped_duplicate_or_incomplete_refuse(self):
        for label, required in self.SETS.items():
            with self.subTest(lanes=label):
                doc = run(required)
                doc["jobs"][0]["conclusion"] = "skipped"
                self.assertTrue(CI.validate_required_jobs(
                    SHA, doc, doc["jobs"], required))
                doc = run(required + (required[0],))
                self.assertTrue(CI.validate_required_jobs(
                    SHA, doc, doc["jobs"], required))
                doc = run(required, status="in_progress")
                self.assertTrue(CI.validate_required_jobs(
                    SHA, doc, doc["jobs"], required))

    def test_current_tree_lanes_match_parser(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertEqual(CI.required_jobs_from_ci_yml(text), CURRENT_JOBS)


class PublishFlowWiringTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / ".github/workflows/release.yml").read_text()
        cls.require_green = cls.text[cls.text.index("  require-green:"):
                                     cls.text.index("\n  publish:")]
        cls.publish = cls.text[cls.text.index("\n  publish:"):]

    def test_manual_dispatch_with_tag_and_pins(self):
        self.assertIn("workflow_dispatch:", self.text)
        self.assertIn("tag:", self.text)
        self.assertIn("pins_sha:", self.text)
        self.assertNotIn("  push:\n", self.text)

    def test_tools_ref_input_defaults_to_tag(self):
        self.assertIn("tools_ref:", self.text)
        # tools_ref input must reach the script via env indirection,
        # mirroring the RELEASE_TAG pattern — never interpolated
        # directly into the run script.
        self.assertIn(
            "TOOLS_REF_INPUT: ${{ inputs.tools_ref }}",
            self.require_green)
        self.assertIn(
            "RESOLVED_TAG: ${{ steps.resolve.outputs.tag }}",
            self.require_green)
        self.assertIn(
            'TOOLS_REF="${TOOLS_REF_INPUT:-$RESOLVED_TAG}"',
            self.require_green)

    def test_no_inputs_interpolation_in_tooling_run_script(self):
        step_start = self.require_green.index("- name: resolve tooling ref")
        step_end = self.require_green.index(
            "- name:", step_start + len("- name: resolve tooling ref"))
        step = self.require_green[step_start:step_end]
        run_start = step.index("run: |")
        run_script = step[run_start:]
        self.assertNotIn("${{ inputs", run_script)

    def test_tooling_resolution_pins_full_sha(self):
        self.assertIn("- name: resolve tooling ref", self.require_green)
        self.assertIn("tooling_sha: ${{ steps.tooling.outputs.tooling_sha }}",
                      self.require_green)
        self.assertIn("echo \"tooling_sha=$TOOLING_SHA\" >> \"$GITHUB_OUTPUT\"",
                      self.require_green)
        # Full-SHA fast path plus tag/branch/refs spellings, hex-validated.
        self.assertIn("grep -Eq '^[0-9a-f]{40}$'", self.require_green)
        self.assertIn('"refs/tags/$TOOLS_REF"', self.require_green)
        self.assertIn('"refs/heads/$TOOLS_REF"', self.require_green)
        self.assertIn("tooling SHA malformed", self.require_green)

    def test_publish_consumes_resolved_tooling_sha(self):
        # Publish checks out and asserts the same SHA require-green
        # resolved: the tooling cannot drift from the tree the verifier
        # ran from.
        self.assertIn(
            "TOOLING_SHA: ${{ needs.require-green.outputs.tooling_sha }}",
            self.publish)
        self.assertIn("ref: ${{ env.TOOLING_SHA }}", self.publish)
        self.assertIn(
            'test "$(git -C tools rev-parse HEAD)" = "$TOOLING_SHA"',
            self.publish)
        self.assertIn(
            'test "$(git -C tools rev-parse HEAD)" = '
            '"${{ steps.tooling.outputs.tooling_sha }}"',
            self.require_green)

    def test_single_verifier_with_tag_tree_ci_yml(self):
        self.assertIn("verify-release-ci.py", self.text)
        self.assertIn("--ci-yml tagci/.github/workflows/ci.yml", self.text)
        for deleted in ("verify-ci.py", "verify-ci-v020.py"):
            self.assertNotIn(deleted, self.text.replace(
                "verify-release-ci.py", ""))

    def test_single_assembler_for_any_tag(self):
        self.assertIn("packaging/release/release.py", self.text)
        for deleted in ("assemble.py", "verify-inputs.py", "v020.py"):
            self.assertNotIn(deleted, self.text)

    def test_pins_only_descendant_wiring(self):
        self.assertIn("merge-base --is-ancestor", self.publish)
        self.assertIn("diff --name-only", self.publish)
        # The pins commit is fetched into the tag checkout, gated there,
        # and its reviewed pins file extracted under the derived name.
        self.assertIn('git -C src fetch --no-tags origin "$PINS_SHA"',
                      self.publish)
        self.assertIn(
            'git -C src show "$PINS_SHA:${{ steps.names.outputs.pins_file }}"',
            self.publish)
        self.assertIn("--pins \"${{ steps.names.outputs.pins_file }}\"",
                      self.publish)
        self.assertNotIn("--pins \"tools/", self.publish)

    def test_publish_flow_order(self):
        steps = [
            "- name: verify staging against git pins",
            "- name: assemble release deterministically",
            "- name: replace staging bytes with pipeline bytes",
            "- name: download back and verify",
            "- name: attest release assets",
            "- name: publish",
        ]
        positions = [self.publish.index(step) for step in steps]
        self.assertEqual(positions, sorted(positions))

    def test_verify_only_precedes_full_assemble(self):
        verify = self.publish.index("release.py --verify-only")
        assemble = self.publish.index(
            "release.py --tag \"$TAG\" --src src --staging staging")
        self.assertLess(verify, assemble)

    def test_readback_discipline_before_attest_and_publish(self):
        readback = self.publish.index("- name: download back and verify")
        attest = self.publish.index("- name: attest release assets")
        self.assertLess(readback, attest)
        self.assertIn("cmp dist/SHA256SUMS readback/SHA256SUMS", self.publish)
        self.assertIn("(cd readback && sha256sum -c SHA256SUMS)", self.publish)
        self.assertIn("readback-have.txt", self.publish)

    def test_publish_uploads_pipeline_bytes(self):
        self.assertIn('gh release upload "$TAG"', self.publish)
        self.assertIn("--clobber", self.publish)
        self.assertIn('gh release edit "$TAG"', self.publish)
        self.assertIn("--draft=false", self.publish)

    def test_tag_derived_five_asset_allowlist(self):
        self.assertIn("RELEASE-MANIFEST.json", self.publish)
        self.assertIn("RELEASE-NOTES.md", self.publish)
        self.assertIn("SHA256SUMS", self.publish)
        self.assertIn("${{ steps.names.outputs.bin_asset }}", self.publish)
        self.assertIn("${{ steps.names.outputs.src_asset }}", self.publish)
        self.assertNotIn("kryprobe-v0.1.0-", self.publish)
        self.assertNotIn("kryprobe-v0.2.0-", self.publish)

    def test_candidate_workflow_deleted(self):
        self.assertFalse(
            (ROOT / ".github/workflows/release-v020.yml").exists())
        self.assertFalse(
            (ROOT / "packaging/release/README-v020.md").exists())


class DeletedModulesGoneTest(unittest.TestCase):
    """No deleted per-version module may be referenced or imported."""

    DELETED = ("packaging/release/assemble.py",
               "packaging/release/verify-inputs.py",
               "packaging/release/v020.py",
               "packaging/release/verify-ci.py",
               "packaging/release/verify-ci-v020.py")

    # Version-locked releaser module names must never come back: one
    # releaser serves every tag. Only the grandfathered notices tool
    # keeps a versioned name (renaming it is a pending owner decision).
    VERSION_LOCKED_NAME = re.compile(r"v0[12]0|0\.[12]\.0|[-_]v1[-_.]|schema[-_]?1")
    VERSIONED_GRANDFATHERED = {"make-notices-v020.py"}

    def test_deleted_files_absent(self):
        for rel in self.DELETED:
            with self.subTest(module=rel):
                self.assertFalse((ROOT / rel).exists())

    def test_no_references_to_deleted_modules(self):
        roots = [ROOT / "packaging", ROOT / ".github", ROOT / "tests"]
        hits = []
        for root in roots:
            for path in sorted(root.rglob("*")):
                if not path.is_file() or path.suffix == ".pyc":
                    continue
                if path.resolve() == Path(__file__).resolve():
                    continue  # this test names the deleted modules to forbid them
                try:
                    text = path.read_text()
                except (OSError, UnicodeDecodeError):
                    continue
                # verify-release-ci.py legitimately contains "verify-ci" as
                # a substring; strip it before matching the deleted names.
                scrubbed = text.replace("verify-release-ci.py", "")
                for name in ("assemble.py", "verify-inputs", "verify-ci.py",
                             "verify-ci-v020.py", "release-v020",
                             "README-v020"):
                    if name in scrubbed:
                        hits.append(f"{path.relative_to(ROOT)}: {name}")
                if "v020.py" in scrubbed and "make-notices-v020" not in scrubbed:
                    hits.append(f"{path.relative_to(ROOT)}: v020.py")
        self.assertEqual(hits, [])

    def test_no_version_locked_releaser_modules(self):
        release_dir = ROOT / "packaging" / "release"
        hits = []
        for path in sorted(release_dir.rglob("*")):
            if not path.is_file() or path.suffix == ".pyc":
                continue
            if path.name in self.VERSIONED_GRANDFATHERED:
                continue
            if self.VERSION_LOCKED_NAME.search(path.name):
                hits.append(str(path.relative_to(ROOT)))
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
