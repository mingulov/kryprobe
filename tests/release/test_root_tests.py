# SPDX-License-Identifier: GPL-3.0-or-later
"""The runner of the root tests must not take an unclear result for a pass."""
import importlib.util
from pathlib import Path
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/root-tests.py"
SPEC = importlib.util.spec_from_file_location("root_tests", SCRIPT)
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)

END = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 9 filtered out; finished in 0.1s\n"
MARK = "SKIP (env-gated): t requires a thing; see docs/development.md\n"


class Verdict(unittest.TestCase):
    def test_pass_needs_one_test_that_ran(self):
        pins = "kryprobe: BPF object pin check SKIPPED (empty pins in dev build)\n"
        self.assertEqual(RUNNER.verdict("t", 0, "test t ... ok\n" + pins + END), "PASS")
        for code, output in [
            (101, END),
            (124, "test t ... "),
            (0, ""),
            (0, END.replace("1 passed", "0 passed")),
            (0, END.replace("0 ignored", "1 ignored")),
            (0, END + END),
            (0, "text " + END),
            (0, END.replace("ok", "FAILED")),
        ]:
            with self.subTest(code=code, output=output):
                self.assertEqual(RUNNER.verdict("t", code, output), "FAIL")

    def test_a_skip_is_never_a_pass(self):
        self.assertEqual(RUNNER.verdict("t", 0, MARK + END), "SKIP")
        self.assertEqual(RUNNER.verdict("t", 0, "test t ... " + MARK + END), "SKIP")
        for text in ["SKIP: no root\n", "t: skipped\n", "NOT_RUN\n", MARK.replace(" t ", " other ")]:
            with self.subTest(text=text):
                self.assertEqual(RUNNER.verdict("t", 0, text + END), "UNCLEAR")
        self.assertEqual(RUNNER.verdict("t", 1, MARK + END), "FAIL")

    def test_only_the_listed_tests_may_skip(self):
        listed = sorted(RUNNER.MAY_SKIP)[0]
        self.assertTrue(RUNNER.accepted(listed, "SKIP", False))
        self.assertFalse(RUNNER.accepted(listed, "UNCLEAR", False))
        self.assertFalse(RUNNER.accepted("t", "SKIP", False))
        self.assertTrue(RUNNER.accepted("t", "UNCLEAR", True))
        self.assertFalse(RUNNER.accepted(listed, "FAIL", True))

    def test_the_listed_tests_exist(self):
        sources = "".join(path.read_text() for path in SCRIPT.parents[1].glob("crates/*/tests/*.rs"))
        for test in RUNNER.MAY_SKIP:
            self.assertIn(f"fn {test}()", sources)


if __name__ == "__main__":
    unittest.main()
