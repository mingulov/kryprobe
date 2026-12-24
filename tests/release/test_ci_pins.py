# SPDX-License-Identifier: GPL-3.0-or-later
"""Finite CI contract: external action code is selected by immutable SHA."""

import ast
from fnmatch import fnmatchcase
import re
import unittest
from pathlib import Path


WORKFLOWS = Path(__file__).resolve().parents[2] / ".github/workflows"
CI = WORKFLOWS / "ci.yml"
PACKAGE = WORKFLOWS / "package.yml"
PORTABLE = WORKFLOWS / "portable.yml"
KERNELS = WORKFLOWS / "kernels.yml"
WATCH = WORKFLOWS / "watch.yml"
TOOLS = WORKFLOWS.parent / "actions/build-tools/action.yml"


class CiPins(unittest.TestCase):
    def test_every_action_uses_a_full_commit(self):
        uses = re.findall(r"(?m)^\s*(?:-\s+)?uses:\s*(\S+)",
                          CI.read_text() + PACKAGE.read_text() + PORTABLE.read_text()
                          + KERNELS.read_text() + WATCH.read_text() + TOOLS.read_text())
        uses = [item for item in uses if item != "./.github/actions/build-tools"]
        self.assertTrue(uses, "CI must contain action steps")
        self.assertTrue(any(item.startswith("actions/checkout@") for item in uses))
        self.assertTrue(any(item.startswith("actions/upload-artifact@") for item in uses))
        for item in uses:
            with self.subTest(item=item):
                self.assertRegex(item, r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")

    def test_workflow_defaults_to_no_token_permissions(self):
        for workflow in (CI, PACKAGE, PORTABLE, KERNELS, WATCH):
            with self.subTest(workflow=workflow.name):
                self.assertRegex(workflow.read_text(), r"(?m)^permissions: \{\}$")

    def test_native_qualification_is_readonly_and_pins_both_floor_images(self):
        workflow = PORTABLE.read_text()
        self.assertNotIn(": write", workflow)
        self.assertNotIn("release upload", workflow)
        images = re.findall(r"image=([a-z]+)@sha256:([0-9a-f]{64}) ", workflow)
        self.assertEqual(sorted(name for name, _ in images), ["almalinux", "debian"])

    def test_portable_qualification_covers_build_tooling(self):
        # build-release uses cargo xtask build --bpf, not just the shipped crates.
        text = PORTABLE.read_text()
        for path in ("crates/**", "xtask/**", ".cargo/**", "packaging/**",
                     ".github/workflows/stage-portable.yml"):
            self.assertIn(f'      - "{path}"', text)

    def test_portable_qualification_covers_every_shipped_manual_input(self):
        # Parse the real native package input manifest without importing the
        # builder or requiring external RPM/DEB tools. Its inputs, not this
        # test's list, determine which documentation changes need qualification.
        root = WORKFLOWS.parents[1]
        builder = ast.parse((root / "packaging/build-native.py").read_text())
        manifests = [node.value for node in builder.body
                     if isinstance(node, ast.Assign) and any(
                         isinstance(t, ast.Name) and t.id == "OPERATOR_DOCS" for t in node.targets)]
        self.assertEqual(len(manifests), 1)
        docs = ast.literal_eval(manifests[0])
        self.assertTrue(docs, "native distribution must ship an operator manual")
        paths = PORTABLE.read_text().split("    paths:\n", 1)[1].split("  workflow_dispatch:", 1)[0]
        patterns = re.findall(r'(?m)^      - "([^"]+)"$', paths)
        self.assertTrue(patterns, "read-only qualification must declare trigger paths")
        self.assertTrue(all(not p.startswith("!") for p in patterns))
        for src in (*docs, "LICENSES/GPL-3.0-or-later.txt"):
            with self.subTest(src=src):
                self.assertTrue((root / src).is_file(), f"missing shipped input: {src}")
                self.assertTrue(any(fnmatchcase(src, pattern) for pattern in patterns),
                                f"{src} is shipped but its ordinary PR would not qualify")

    def test_portable_exact_release_rebuild_must_not_restore_compiled_cargo_cache(self):
        # The manual qualifier and staging's read-only reusable build are both
        # non-PR runs. Only regular PRs may restore prior compiled cargo output.
        text = PORTABLE.read_text()
        self.assertNotIn("rust-cache", text)
        self.assertEqual(text.count("./.github/actions/build-tools"), 1)
        self.assertIn("cache: ${{ github.event_name == 'pull_request' }}", text)
        self.assertRegex(TOOLS.read_text(), r"rust-cache@\S+\n\s+if: inputs.cache == 'true'\n")
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("workflow_call:", text)

    def test_only_the_weekly_workflow_has_a_schedule(self):
        # GitHub switches off a workflow file with a schedule after 60 days
        # without a commit: also its other triggers, and so a required check.
        scheduled = [path.name for path in sorted(WORKFLOWS.iterdir())
                     if re.search(r"(?m)^\s*schedule:", path.read_text())]
        self.assertEqual(scheduled, ["watch.yml"])
        self.assertNotIn("pull_request", WATCH.read_text())
        self.assertIn("workflows/watch.yml/enable", WATCH.read_text())

    def test_versions_of_tools_have_one_place(self):
        texts = [path.read_text() for path in (CI, PORTABLE, KERNELS, WATCH, TOOLS)]
        for text in texts:
            self.assertNotRegex(text, r"nightly-\d|bpf-linker[^\n]*\d\.\d|toolchain: ")
        linker = (WORKFLOWS.parents[1] / "xtask/src/bpf/mod.rs").read_text()
        pattern = re.search(r"sed -n 's/(\^.*)\\\((\.\*)\\\)(.*)/\\1/p'", TOOLS.read_text())
        self.assertRegex(linker, "(?m)" + pattern[1] + r"\d+\.\d+\.\d+" + pattern[3])

    def test_package_build_job_cannot_write(self):
        build, publish = PACKAGE.read_text().split("\n  publish:\n")
        self.assertNotIn(": write", build)
        self.assertNotIn("actions/checkout", publish)


if __name__ == "__main__":
    unittest.main()
