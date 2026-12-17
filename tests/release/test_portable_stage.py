# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the exact draft-staging shell against a local file-backed fake GitHub."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = (ROOT / ".github/workflows/stage-portable.yml").read_text()
FAKE = """#!/usr/bin/env python3
import json, os, shutil, sys
from pathlib import Path
remote = Path(os.environ['FAKE_RELEASE'])
cmd = sys.argv[1:]
if cmd[:2] == ['release','view']:
    assets = [{'name': p.name} for p in sorted(remote.iterdir())]
    if '--jq' in cmd:
        assert cmd[-1] == '.assets[].name'
        for a in assets: print(a['name'])
    else: print(json.dumps({'isDraft': os.environ['DRAFT']=='true','assets':assets}))
elif cmd[:2] == ['release','upload']:
    assert os.environ['DRAFT']=='true' and len(cmd)==4
    source = Path(cmd[3])
    dest = remote / source.name
    assert not dest.exists()
    shutil.copyfile(source, dest)
elif cmd[:2] == ['release','download']:
    source = remote / cmd[cmd.index('--pattern')+1]
    shutil.copyfile(source, Path(cmd[cmd.index('--dir')+1]) / source.name)
else: sys.exit(127)
"""


class DraftStage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.remote = self.root / "remote"
        self.remote.mkdir()
        self.dist = self.root / "dist"
        self.dist.mkdir()
        for filename in ("a", "b", "SHA256SUMS"):
            (self.dist / filename).write_bytes(filename.encode())
        stub = self.root / "gh"
        stub.write_text(FAKE)
        stub.chmod(0o755)

    def stage(self, draft=True):
        # Execute the actual trusted writer shell, not a Python facsimile.
        after = WORKFLOW.split("      - name: Attach to draft without overwriting; read back every byte\n", 1)[1]
        script = textwrap.dedent(after.split("        run: |\n", 1)[1])
        return subprocess.run(["bash", "-c", script], cwd=self.root, capture_output=True, text=True,
                              env={**os.environ, "PATH": str(self.root) + ":" + os.environ["PATH"],
                                   "FAKE_RELEASE": str(self.remote), "GITHUB_REF_NAME": "v0.6.0",
                                   "DRAFT": "true" if draft else "false"}, timeout=10)

    def test_fresh_and_partial_exact_resume(self):
        (self.remote / "a").write_bytes(b"a")
        p = self.stage()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual({f.name: f.read_bytes() for f in self.dist.iterdir()},
                         {f.name: f.read_bytes() for f in self.remote.iterdir()})

    def test_unexpected_draft_asset_refuses_before_input(self):
        (self.remote / "stray").write_bytes(b"private")
        self.assertNotEqual(self.stage().returncode, 0)
        self.assertEqual([p.name for p in self.remote.iterdir()], ["stray"])

    def test_existing_conflicting_asset_is_never_clobbered(self):
        (self.remote / "SHA256SUMS").write_bytes(b"previous")
        self.assertNotEqual(self.stage().returncode, 0)
        self.assertEqual((self.remote / "SHA256SUMS").read_bytes(), b"previous")

    def test_published_release_is_never_modified(self):
        self.assertNotEqual(self.stage(draft=False).returncode, 0)
        self.assertEqual(list(self.remote.iterdir()), [])

    def test_both_legacy_writers_refuse_the_portable_family(self):
        base = Path(__file__).resolve().parents[2] / ".github/workflows"
        # Execute exactly the product guards, not a Python recreation, without
        # allowing any subsequent network or release operations.
        legacy = (base/"release.yml").read_text()
        start = legacy.index('case "$TAG" in', legacy.index("Never apply it to a 0.6+"))
        four = legacy[start:legacy.index("esac", start)+4]
        six = next(line.strip() for line in (base/"package.yml").read_text().splitlines()
                   if 'use stage-portable.yml' in line)
        for script in (four, six):
            for tag, expected in (("v0.4.0",0),("v0.5.1",0),("v0.6.0",1),("v0.16.0",1),("v1.0.0",1)):
                with self.subTest(tag=tag, guard=script):
                    r = subprocess.run(["bash","-c",script], env={**os.environ,"TAG":tag},
                                       capture_output=True, timeout=3)
                    self.assertEqual(r.returncode, expected)

    def test_no_checkout_or_code_in_writing_job(self):
        build, stage = WORKFLOW.split("\n  stage:\n", 1)
        self.assertNotIn(": write", build)
        self.assertNotIn("actions/checkout@", stage)
        self.assertIn("needs: [build, verify]", stage)
        self.assertIn("uses: ./.github/workflows/portable.yml", build)
        self.assertNotIn("gh release edit", stage)
        self.assertNotIn("--clobber", stage)
        self.assertNotIn("push:", WORKFLOW)
