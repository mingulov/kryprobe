# SPDX-License-Identifier: GPL-3.0-or-later
"""The general release requires exact-commit CI green plus the full
staging-to-publish flow with attestation, for any tag."""

import importlib.util
import os
import re
import subprocess
import tempfile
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

    def _tooling_run_script(self):
        step_start = self.require_green.index("- name: resolve tooling ref")
        step_end = self.require_green.index(
            "- name:", step_start + len("- name: resolve tooling ref"))
        step = self.require_green[step_start:step_end]
        return step[step.index("run: |"):]

    def _tooling_code(self):
        # Full-line comments stripped: rationale comments name the
        # anti-patterns (grep, ls-remote) they forbid.
        return "\n".join(
            line for line in self._tooling_run_script().splitlines()
            if not line.strip().startswith("#"))

    def _step_run_script(self, name):
        step_start = self.require_green.index(f"- name: {name}")
        step_end = self.require_green.index(
            "- name:", step_start + len(f"- name: {name}"))
        step = self.require_green[step_start:step_end]
        return step[step.index("run: |"):]

    def _step_code(self, name):
        # Full-line comments stripped: rationale comments name the
        # anti-patterns (grep, ls-remote) they forbid.
        return "\n".join(
            line for line in self._step_run_script(name).splitlines()
            if not line.strip().startswith("#"))

    def _sh_function(self, run_script, name):
        lines = run_script.splitlines()
        start = next(i for i, line in enumerate(lines)
                     if line.strip() == f"{name}() {{")
        end = next(i for i in range(start + 1, len(lines))
                   if lines[i].strip() == "}")
        return "\n".join(lines[start:end + 1])

    def test_tools_ref_input_defaults_to_tag(self):
        self.assertIn("tools_ref:", self.text)
        # tools_ref input must reach the script via env indirection,
        # mirroring the RELEASE_TAG pattern — never interpolated
        # directly into the run script.
        self.assertIn(
            "TOOLS_REF_INPUT: ${{ inputs.tools_ref }}",
            self.require_green)
        # Default-equals-tag via the already-resolved, CI-gated peel:
        # empty/unset input assigns PEEL directly instead of
        # re-resolving the tag name (which could drift commits).
        self.assertIn(
            "RESOLVED_PEEL: ${{ steps.resolve.outputs.peel }}",
            self.require_green)
        self.assertIn(
            'if [ -z "${TOOLS_REF_INPUT:-}" ]; then',
            self.require_green)
        self.assertIn(
            'TOOLING_SHA="$RESOLVED_PEEL"',
            self.require_green)
        self.assertNotIn("RESOLVED_TAG", self.require_green)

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
        # require-green validates whole values (case patterns), never
        # line-oriented grep: grep passes when ANY line matches.
        require_green_code = "\n".join(
            line for line in self.require_green.splitlines()
            if not line.strip().startswith("#"))
        self.assertNotIn("grep", require_green_code)
        self.assertIn('"refs/tags/$TOOLS_REF"', self.require_green)
        self.assertIn('"refs/heads/$TOOLS_REF"', self.require_green)
        self.assertIn("tooling SHA malformed", self.require_green)
        # The tooling step itself spells refs/ detection as a
        # whole-value parameter expansion, never line-oriented grep.
        self.assertIn('"${TOOLS_REF#refs/}"', self.require_green)
        self.assertIn('is_full_sha "$TOOLS_REF"', self.require_green)

    def test_default_tooling_reuses_peel_without_reresolution(self):
        code = self._tooling_code()
        empty_branch = code.index('if [ -z "${TOOLS_REF_INPUT:-}" ]')
        peel_assign = code.index('TOOLING_SHA="$RESOLVED_PEEL"')
        else_match = re.search(r"^ *else$", code[peel_assign:], re.M)
        self.assertIsNotNone(else_match)
        else_branch = peel_assign + else_match.start()
        self.assertLess(empty_branch, peel_assign)
        self.assertLess(peel_assign, else_branch)
        # Both ls-remote calls sit in the explicit-input branch: the
        # default path reuses PEEL and never re-resolves.
        remotes = [match.start() for match in
                   re.finditer("ls-remote", code)]
        self.assertEqual(len(remotes), 2)
        for pos in remotes:
            self.assertGreater(pos, else_branch)

    def test_tooling_exact_match_beats_original_decoy(self):
        run_script = self._tooling_run_script()
        # Full ref names compared for equality, never substring or
        # suffix match: ls-remote patterns can return decoys such as
        # refs/original/refs/heads/main for refs/heads/main.
        self.assertIn('$2 == ENVIRON["WANT"]', run_script)
        self.assertIn('$2 == ENVIRON["WANT"]"^{}"', run_script)
        self.assertIn('$2 == ENVIRON["WANT_TAG"]', run_script)
        self.assertIn('$2 == ENVIRON["WANT_BRANCH"]', run_script)
        # Fail closed on zero or multiple exact hits.
        self.assertIn("c_plain > 1 || c_peeled > 1", run_script)
        self.assertIn("tag_hit && branch_hit", run_script)
        # Functional: the documented rule against a fixture carrying a
        # refs/original/ decoy, in both orders; the exact ref wins.
        rule = (
            '$2 == ENVIRON["WANT"] {plain=$1; c_plain++} '
            '$2 == ENVIRON["WANT"]"^{}" {peeled=$1; c_peeled++} '
            "END { if (c_plain > 1 || c_peeled > 1) exit 1; "
            'if (peeled != "") print peeled; '
            'else if (plain != "") print plain; else exit 1 }'
        )

        def run_rule(want, body):
            return subprocess.run(
                ["awk", rule], input=body, capture_output=True, text=True,
                env={**os.environ, "WANT": want})

        exact, decoy = "b" * 40, "a" * 40
        fixtures = (
            f"{decoy}\trefs/original/refs/heads/main\n"
            f"{exact}\trefs/heads/main\n",
            f"{exact}\trefs/heads/main\n"
            f"{decoy}\trefs/original/refs/heads/main\n",
        )
        for body in fixtures:
            proc = run_rule("refs/heads/main", body)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout.strip(), exact)
        # Peeled ^{} wins when present; zero hits fail closed.
        proc = run_rule(
            "refs/tags/v0.4.0",
            f"{'c' * 40}\trefs/tags/v0.4.0\n"
            f"{'d' * 40}\trefs/tags/v0.4.0^{{}}\n")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "d" * 40)
        proc = run_rule("refs/heads/missing", fixtures[0])
        self.assertNotEqual(proc.returncode, 0)

    def test_tooling_ref_format_validated_before_ls_remote(self):
        run_script = self._tooling_run_script()
        # The exact queried names are ref-format-validated before any
        # ls-remote runs: TOOLS_REF for the refs/ spelling, the
        # refs/tags/ + refs/heads/ constructions for short names.
        self.assertIn('git check-ref-format "$WANT"', run_script)
        self.assertIn('git check-ref-format "$WANT_TAG"', run_script)
        self.assertIn('git check-ref-format "$WANT_BRANCH"', run_script)
        self.assertIn("tooling ref invalid", run_script)
        # Each validation precedes its own query (comment-stripped code:
        # rationale comments name ls-remote too).
        code = self._tooling_code()
        first_remote = code.index("ls-remote")
        second_remote = code.index(
            "ls-remote", first_remote + len("ls-remote"))
        self.assertLess(
            code.index('git check-ref-format "$WANT"'),
            first_remote)
        self.assertLess(
            code.index('git check-ref-format "$WANT_TAG"'),
            second_remote)
        self.assertLess(
            code.index('git check-ref-format "$WANT_BRANCH"'),
            second_remote)
        # Functional: the shipped validation accepts real ref names and
        # refuses traversal and escape spellings.

        def valid(*args):
            return subprocess.run(
                ["git", "check-ref-format", *args],
                capture_output=True).returncode == 0

        for good in ("refs/heads/main", "refs/tags/v0.4.0",
                     "refs/heads/feature/qualify"):
            with self.subTest(ref=good):
                self.assertTrue(valid(good))
        for bad in ("refs/tags/../escape", "refs/heads/a b",
                    "refs/heads/a\\b", "refs/tags/v0.4.0^{}",
                    "refs/heads/a..b", "refs/heads/@{u}",
                    "refs/heads/a:b", "refs/tags/v0.4.0.lock"):
            with self.subTest(ref=bad):
                self.assertFalse(valid(bad))
        # Probe-validated short-name form: --allow-onelevel accepts a
        # plain tag name and rejects escapes and traversal.
        self.assertTrue(valid("--allow-onelevel", "v0.4.0"))
        for bad in ("^{}", "../x", "a\\b", "a b", "a..b"):
            with self.subTest(short=bad):
                self.assertFalse(valid("--allow-onelevel", bad))

    def test_tooling_awk_uses_environ_not_dash_v(self):
        run_script = self._tooling_run_script()
        # Values reach awk via the environment, never -v: -v interprets
        # backslash escapes in the value, so a crafted tools_ref could
        # corrupt the exact-match comparison (and mawk/gawk differ).
        self.assertNotIn("awk -v", self._tooling_code())
        self.assertIn('WANT="$WANT" awk', run_script)
        self.assertIn(
            'WANT_TAG="$WANT_TAG" WANT_BRANCH="$WANT_BRANCH" awk',
            run_script)
        # Functional: a literal backslash in the value matches literally
        # -- ENVIRON performs no escape interpretation, unlike -v.
        rule = (
            '$2 == ENVIRON["WANT"] {plain=$1; c_plain++} '
            '$2 == ENVIRON["WANT"]"^{}" {peeled=$1; c_peeled++} '
            "END { if (c_plain > 1 || c_peeled > 1) exit 1; "
            'if (peeled != "") print peeled; '
            'else if (plain != "") print plain; else exit 1 }'
        )
        want = "refs/heads/a\\tb"
        proc = subprocess.run(
            ["awk", rule], input=f"{'e' * 40}\t{want}\n",
            capture_output=True, text=True,
            env={**os.environ, "WANT": want})
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "e" * 40)

    def test_tooling_rejects_multiline_input_first(self):
        run_script = self._tooling_run_script()
        # A literal-newline case arm refuses multiline input...
        self.assertRegex(run_script, r"\*'\n\s+'\*\)")
        self.assertIn("tools_ref must be a single line", run_script)
        # ...before any other check in the script.
        guard = run_script.index("tools_ref must be a single line")
        self.assertLess(guard, run_script.index("is_full_sha() {"))
        self.assertLess(
            guard, run_script.index('if [ -z "${TOOLS_REF_INPUT:-}" ]'))
        # No line-oriented matching left in the tooling code: grep
        # passes when ANY line matches.
        self.assertNotIn("grep", self._tooling_code())
        # Functional: the guard arm refuses a newline-bearing value.
        guard_arm = "case \"$1\" in *'\n'*) exit 1 ;; esac; exit 0"
        proc = subprocess.run(
            ["sh", "-c", guard_arm, "guard", "x\ny"])
        self.assertNotEqual(proc.returncode, 0)
        proc = subprocess.run(
            ["sh", "-c", guard_arm, "guard", "refs/heads/main"])
        self.assertEqual(proc.returncode, 0)

    def test_tooling_sha_check_is_whole_value(self):
        run_script = self._tooling_run_script()
        # Length 40 plus lowercase-hex charset as whole-value case
        # patterns; the tooling script never pipes a value to grep.
        self.assertIn("?" * 40 + ") ;;", run_script)
        self.assertIn("*[!0-9a-f]*)", run_script)
        self.assertIn("tooling SHA malformed", run_script)
        self.assertIn('is_full_sha "$TOOLING_SHA"', run_script)
        # Functional: valid SHAs accepted, malformed refused.
        check = (
            'is_full_sha() { case "$1" in ' + "?" * 40 + ") ;; "
            "*) return 1 ;; esac; "
            'case "$1" in *[!0-9a-f]*) return 1 ;; esac; }; '
            'is_full_sha "$1"'
        )

        def accepts(value):
            return subprocess.run(
                ["sh", "-c", check, "check", value],
                capture_output=True).returncode == 0

        self.assertTrue(accepts("a" * 40))
        self.assertTrue(accepts("0123456789abcdef" * 2 + "01234567"))
        for bad in ("", "a" * 39, "a" * 41, "g" * 40, "A" * 40,
                    "a" * 40 + "\n" + "b" * 40, " a" * 20):
            with self.subTest(value=repr(bad)):
                self.assertFalse(accepts(bad))

    def test_tag_pins_use_env_indirection(self):
        self.assertIn(
            "RELEASE_TAG: ${{ inputs.tag }}",
            self.require_green)
        self.assertIn(
            "PINS_SHA_INPUT: ${{ inputs.pins_sha }}",
            self.require_green)
        for name in ("resolve tag", "validate pins ref"):
            with self.subTest(step=name):
                self.assertNotIn(
                    "${{ inputs", self._step_run_script(name))

    def test_tag_pins_reject_multiline_input_first(self):
        # A literal-newline case arm refuses multiline input before any
        # other check, so a crafted tag or pins_sha cannot smuggle
        # extra lines into $GITHUB_OUTPUT.
        resolve = self._step_run_script("resolve tag")
        self.assertRegex(resolve, r"\*'\n\s+'\*\)")
        self.assertIn("tag must be a single line", resolve)
        tag_guard = resolve.index("tag must be a single line")
        self.assertLess(tag_guard, resolve.index("is_release_tag() {"))
        self.assertLess(tag_guard, resolve.index('is_release_tag "$TAG"'))
        self.assertLess(tag_guard, resolve.index("ls-remote"))
        # The ls-remote-derived peel is newline-guarded too, before its
        # own validation; both guards fail closed with static messages.
        self.assertIn('case "${PEEL:-}" in', resolve)
        peel_guard = resolve.index('case "${PEEL:-}" in')
        self.assertLess(peel_guard, resolve.index('is_full_sha "$PEEL"'))
        pins = self._step_run_script("validate pins ref")
        self.assertRegex(pins, r"\*'\n\s+'\*\)")
        self.assertIn("pins ref must be a single line", pins)
        pins_guard = pins.index("pins ref must be a single line")
        self.assertLess(pins_guard, pins.index("is_full_sha() {"))
        self.assertLess(
            pins_guard, pins.index('is_full_sha "$PINS_SHA"'))
        # No line-oriented matching left in either step: grep passes
        # when ANY line matches.
        self.assertNotIn("grep", self._step_code("resolve tag"))
        self.assertNotIn("grep", self._step_code("validate pins ref"))
        # Functional: the guard arm refuses a newline-bearing value.
        guard_arm = "case \"$1\" in *'\n'*) exit 1 ;; esac; exit 0"
        proc = subprocess.run(
            ["sh", "-c", guard_arm, "guard", "v0.4.0\nv9.9.9"])
        self.assertNotEqual(proc.returncode, 0)
        proc = subprocess.run(
            ["sh", "-c", guard_arm, "guard", "v0.4.0"])
        self.assertEqual(proc.returncode, 0)

    def test_tag_check_is_whole_value(self):
        run_script = self._step_run_script("resolve tag")
        # vX.Y.Z shape as whole-value case patterns; the step never
        # pipes the tag to grep.
        self.assertIn("is_release_tag() {", run_script)
        self.assertIn('is_release_tag "$TAG"', run_script)
        self.assertIn("tag is not a vX.Y.Z release tag", run_script)
        self.assertIn("*[!0-9.]*)", run_script)
        # Functional: the shipped function accepts valid tags and
        # refuses malformed and multiline values.
        func = self._sh_function(run_script, "is_release_tag")

        def accepts(value):
            return subprocess.run(
                ["sh", "-c", func + '; is_release_tag "$1"',
                 "check", value],
                capture_output=True).returncode == 0

        for good in ("v0.4.0", "v10.20.30", "v0.0.0", "v1.2.300"):
            with self.subTest(value=good):
                self.assertTrue(accepts(good))
        for bad in ("", "v1.2", "v1.2.3.4", "1.2.3", "v1.2.x",
                    "v1..3", "vv1.2.3", "v.2.3", "v1.2.", "V1.2.3",
                    "v1.2.3a", " v1.2.3", "v1.2.3 ",
                    "v1.2.3\nv9.9.9", "v1.2.3\n"):
            with self.subTest(value=repr(bad)):
                self.assertFalse(accepts(bad))

    def test_pins_sha_check_is_whole_value(self):
        run_script = self._step_run_script("validate pins ref")
        # Length 40 plus lowercase-hex charset as whole-value case
        # patterns; the step never pipes the value to grep.
        self.assertIn("?" * 40 + ") ;;", run_script)
        self.assertIn("*[!0-9a-f]*)", run_script)
        self.assertIn("pins ref is not a full commit SHA", run_script)
        self.assertIn('is_full_sha "$PINS_SHA"', run_script)
        # Functional: the shipped function accepts valid SHAs and
        # refuses malformed and multiline values.
        func = self._sh_function(run_script, "is_full_sha")

        def accepts(value):
            return subprocess.run(
                ["sh", "-c", func + '; is_full_sha "$1"',
                 "check", value],
                capture_output=True).returncode == 0

        self.assertTrue(accepts("a" * 40))
        self.assertTrue(accepts("0123456789abcdef" * 2 + "01234567"))
        for bad in ("", "a" * 39, "a" * 41, "g" * 40, "A" * 40,
                    "a" * 40 + "\n" + "b" * 40, " a" * 20):
            with self.subTest(value=repr(bad)):
                self.assertFalse(accepts(bad))

    def test_tag_exact_match_beats_decoy(self):
        run_script = self._step_run_script("resolve tag")
        # Full ref names compared for equality, never substring or
        # suffix match: ls-remote patterns can return decoys such as
        # refs/original/refs/tags/v0.4.0 for refs/tags/v0.4.0.
        self.assertIn('WANT="refs/tags/$TAG"', run_script)
        self.assertIn("$2 == want", run_script)
        self.assertIn('$2 == want"^{}"', run_script)
        # Fail closed on zero or multiple exact hits.
        self.assertIn("c_plain > 1 || c_peeled > 1", run_script)
        # Functional: the documented rule against a fixture carrying a
        # refs/original/ decoy, in both orders; the exact ref wins.
        rule = (
            "$2 == want {plain=$1; c_plain++} "
            '$2 == want"^{}" {peeled=$1; c_peeled++} '
            "END { if (c_plain > 1 || c_peeled > 1) exit 1; "
            'if (peeled != "") print peeled; '
            'else if (plain != "") print plain; else exit 1 }'
        )
        exact, decoy = "b" * 40, "a" * 40
        fixtures = (
            f"{decoy}\trefs/original/refs/tags/v0.4.0\n"
            f"{exact}\trefs/tags/v0.4.0\n",
            f"{exact}\trefs/tags/v0.4.0\n"
            f"{decoy}\trefs/original/refs/tags/v0.4.0\n",
        )
        for body in fixtures:
            proc = subprocess.run(
                ["awk", "-v", "want=refs/tags/v0.4.0", rule],
                input=body, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout.strip(), exact)
        # Peeled ^{} wins when present; zero hits and duplicate exact
        # hits fail closed.
        proc = subprocess.run(
            ["awk", "-v", "want=refs/tags/v0.4.0", rule],
            input=f"{'c' * 40}\trefs/tags/v0.4.0\n"
                  f"{'d' * 40}\trefs/tags/v0.4.0^{{}}\n",
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "d" * 40)
        proc = subprocess.run(
            ["awk", "-v", "want=refs/tags/v9.9.9", rule],
            input=fixtures[0], capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        proc = subprocess.run(
            ["awk", "-v", "want=refs/tags/v0.4.0", rule],
            input=f"{exact}\trefs/tags/v0.4.0\n"
                  f"{decoy}\trefs/tags/v0.4.0\n",
            capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)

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

    def test_tooling_ancestry_gated_before_verifier(self):
        # A dedicated require-green step gates TOOLING_SHA into main
        # history before the verifier executes.
        gate_step = "- name: require tooling from main history"
        wait_step = "- name: wait for green ci.yml on the tag commit"
        self.assertIn(gate_step, self.require_green)
        gate_at = self.require_green.index(gate_step)
        wait_at = self.require_green.index(wait_step)
        self.assertLess(gate_at, wait_at)
        self.assertIn("verify-release-ci.py", self.require_green[wait_at:])
        gate = self._step_run_script("require tooling from main history")
        # Exact refs/heads/main resolution with the equality rule...
        self.assertIn('WANT_MAIN="refs/heads/main"', gate)
        self.assertIn('$2 == ENVIRON["WANT_MAIN"]', gate)
        self.assertIn("main has no single exact ref", gate)
        # ...whole-value MAIN_SHA validation...
        self.assertIn("?" * 40 + ") ;;", gate)
        self.assertIn("*[!0-9a-f]*)", gate)
        # ...both SHAs fetched, then the ancestry gate, fail closed...
        self.assertIn('"$TOOLING_SHA" "$MAIN_SHA"', gate)
        self.assertLess(
            gate.index("git -C toolhist fetch"),
            gate.index(
                'merge-base --is-ancestor "$TOOLING_SHA" "$MAIN_SHA"'))
        self.assertIn("tooling is not in main history", gate)
        # ...and TOOLING_SHA arrives via env indirection, never
        # interpolated into the run script.
        self.assertIn(
            "TOOLING_SHA: ${{ steps.tooling.outputs.tooling_sha }}",
            self.require_green)
        self.assertNotIn("${{ steps.", gate)
        self.assertNotIn("${{ inputs", gate)
        # Functional: exact-main resolution beats a refs/original decoy;
        # zero or duplicate exact hits fail closed.
        main_rule = (
            '$2 == ENVIRON["WANT_MAIN"] {sha=$1; c++} '
            "END { if (c != 1) exit 1; print sha }"
        )

        def run_main(want, body):
            return subprocess.run(
                ["awk", main_rule], input=body, capture_output=True,
                text=True, env={**os.environ, "WANT_MAIN": want})

        exact, decoy = "b" * 40, "a" * 40
        body = (f"{decoy}\trefs/original/refs/heads/main\n"
                f"{exact}\trefs/heads/main\n")
        proc = run_main("refs/heads/main", body)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), exact)
        proc = run_main("refs/heads/missing", body)
        self.assertNotEqual(proc.returncode, 0)
        proc = run_main(
            "refs/heads/main",
            f"{exact}\trefs/heads/main\n{decoy}\trefs/heads/main\n")
        self.assertNotEqual(proc.returncode, 0)
        # Functional: the ancestry rule against a fixture repo (no
        # network) -- a main-history commit passes, a side-branch
        # commit is refused.
        with tempfile.TemporaryDirectory() as tmp:
            repo = str(Path(tmp) / "hist")
            subprocess.run(["git", "init", "-q", "-b", "main", repo],
                           check=True)
            subprocess.run(
                ["git", "-C", repo, "config", "user.email", "t@example.com"],
                check=True)
            subprocess.run(
                ["git", "-C", repo, "config", "user.name", "t"],
                check=True)
            (Path(repo) / "f").write_text("a")
            subprocess.run(["git", "-C", repo, "add", "f"], check=True)
            subprocess.run(["git", "-C", repo, "commit", "-qm", "a"],
                           check=True)
            base = subprocess.run(
                ["git", "-C", repo, "rev-parse", "HEAD"],
                capture_output=True, text=True, check=True).stdout.strip()
            (Path(repo) / "f").write_text("b")
            subprocess.run(["git", "-C", repo, "commit", "-qam", "b"],
                           check=True)
            main = subprocess.run(
                ["git", "-C", repo, "rev-parse", "HEAD"],
                capture_output=True, text=True, check=True).stdout.strip()
            subprocess.run(
                ["git", "-C", repo, "checkout", "-qb", "side", base],
                check=True)
            (Path(repo) / "f").write_text("s")
            subprocess.run(["git", "-C", repo, "commit", "-qam", "s"],
                           check=True)
            side = subprocess.run(
                ["git", "-C", repo, "rev-parse", "HEAD"],
                capture_output=True, text=True, check=True).stdout.strip()

            def is_ancestor(tooling, main_sha):
                return subprocess.run(
                    ["git", "-C", repo, "merge-base", "--is-ancestor",
                     tooling, main_sha]).returncode == 0

            self.assertTrue(is_ancestor(base, main))
            self.assertTrue(is_ancestor(main, main))
            self.assertFalse(is_ancestor(side, main))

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

    def test_pins_object_type_checked_after_fetch(self):
        # The fetched pins SHA is type-checked as a commit object before
        # the ancestry gate: only commit objects reach merge-base.
        check = 'test "$(git -C src cat-file -t "$PINS_SHA")" = commit'
        self.assertIn(check, self.publish)
        fetch = self.publish.index(
            'git -C src fetch --no-tags origin "$PINS_SHA"')
        self.assertLess(fetch, self.publish.index(check))
        self.assertLess(self.publish.index(check),
                        self.publish.index("merge-base --is-ancestor"))
        # Functional: commit objects pass the type check while tag and
        # tree objects fail it.
        with tempfile.TemporaryDirectory() as tmp:
            repo = str(Path(tmp) / "pins")
            subprocess.run(["git", "init", "-q", "-b", "main", repo],
                           check=True)
            subprocess.run(
                ["git", "-C", repo, "config", "user.email", "t@example.com"],
                check=True)
            subprocess.run(
                ["git", "-C", repo, "config", "user.name", "t"],
                check=True)
            (Path(repo) / "f").write_text("a")
            subprocess.run(["git", "-C", repo, "add", "f"], check=True)
            subprocess.run(["git", "-C", repo, "commit", "-qm", "a"],
                           check=True)
            subprocess.run(
                ["git", "-C", repo, "tag", "-a", "-m", "v", "vtest"],
                check=True)

            def obj_type(obj):
                return subprocess.run(
                    ["git", "-C", repo, "cat-file", "-t", obj],
                    capture_output=True, text=True).stdout.strip()

            self.assertEqual(obj_type("HEAD"), "commit")
            self.assertEqual(obj_type("vtest"), "tag")
            self.assertEqual(obj_type("HEAD^{tree}"), "tree")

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
