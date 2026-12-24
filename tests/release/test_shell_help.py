# SPDX-License-Identifier: GPL-3.0-or-later
"""The manual page and the completions say what the help of the program says."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packaging"))
import shell_help

HELP = {
    "": """usage: kryprobe COMMAND [OPTIONS]

commands:
  report    shows a table
  watch     the same, again and again
  caps      rights of the program

options:
  --help     this text
  --version  the version
""",
    "report": "usage: kryprobe report [--duration T] [--json] [FILE]\n\n.json and \\n stay as they are\n",
    "watch": "usage: kryprobe watch [--interval T]\n\nIt takes the options of `report`.\n",
    "caps": "usage: kryprobe caps grant [--user U]\n       kryprobe caps status\n",
}


class ShellHelp(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        program = Path(work.name) / "kryprobe"
        program.write_text(f"#!{sys.executable}\nimport sys\nHELP = {HELP!r}\n"
                           "words = sys.argv[1:-1]\n"
                           "print(HELP[words[0] if words else ''], end='')\n")
        program.chmod(0o755)
        self.made = shell_help.files(program, "1.2.3")

    def complete(self, *words):
        script = self.made["bash-completion/completions/kryprobe"]
        line = " ".join(f"'{word}'" for word in words)
        done = subprocess.run(
            ["bash", "-c", f"{script}\nCOMP_WORDS=({line}); COMP_CWORD={len(words) - 1}\n"
             "_kryprobe; printf '%s\\n' \"${COMPREPLY[@]}\""],
            check=True, capture_output=True, text=True)
        return done.stdout.split()

    def test_bash_completes_commands_subcommands_and_options(self):
        self.assertEqual(self.complete("kryprobe", "re"), ["report"])
        self.assertEqual(self.complete("kryprobe", "caps", ""), ["grant", "status"])
        self.assertEqual(self.complete("kryprobe", "report", "--"), ["--duration", "--json"])
        # `watch` has its own options and those of `report`.
        self.assertIn("--duration", self.complete("kryprobe", "watch", "--"))
        self.assertEqual(self.complete("kryprobe", "nothing", "--"), [])

    def test_the_manual_has_all_commands_and_keeps_the_text(self):
        manual = self.made["man/man1/kryprobe.1"]
        for name in ("REPORT", "WATCH", "CAPS"):
            self.assertIn(f'.SH "KRYPROBE {name}"', manual)
        # A line that begins with a dot would be an instruction, and would vanish.
        self.assertIn("\\&.json and \\en stay", manual)
        self.assertIn('"KryProbe 1.2.3"', manual)

    @unittest.skipUnless(shutil.which("groff"), "needs groff")
    def test_the_manual_has_no_unknown_instruction(self):
        done = subprocess.run(["groff", "-man", "-Tutf8", "-ww"], capture_output=True, text=True,
                              input=self.made["man/man1/kryprobe.1"])
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assertIn(".json and \\n stay as they are", done.stdout)

    def test_other_shells_know_the_same_commands(self):
        for name in ("zsh/site-functions/_kryprobe", "fish/vendor_completions.d/kryprobe.fish"):
            for word in ("report", "watch", "caps", "grant", "status", "duration"):
                self.assertIn(word, self.made[name], name)


if __name__ == "__main__":
    unittest.main()
