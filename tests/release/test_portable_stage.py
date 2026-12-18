# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the exact draft-staging shell against a local file-backed fake GitHub."""
import hashlib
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
    else: print(json.dumps({'isDraft': os.environ['DRAFT']=='true','assets':assets,
                            'tagName': 'v0.6.0', 'databaseId': int(os.environ['FAKE_RELEASE_ID'])}))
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


def shell_step(name):
    marker = f"      - name: {name}\n"
    if marker not in WORKFLOW:
        raise AssertionError(f"missing workflow step: {name}")
    after = WORKFLOW.split(marker, 1)[1]
    after = after.split("        run: |\n", 1)[1]
    script = []
    for line in after.splitlines():
        if line and not line.startswith("          "):
            break
        script.append(line[10:])
    return "\n".join(script)


QUALIFICATION = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
fixture = json.loads(Path(os.environ["QUALIFICATION_FIXTURE"]).read_text())
assert sys.argv[1] == "api", sys.argv
url = sys.argv[2].split("?", 1)[0]
routes = {
    "repos/mingulov/kryprobe/actions/workflows/portable.yml": "workflow",
    "repos/mingulov/kryprobe/actions/runs/50295749241": "run",
    "repos/mingulov/kryprobe/actions/runs/50295749241/jobs": "jobs",
    "repos/mingulov/kryprobe/actions/runs/50295749241/artifacts": "artifacts",
}
assert url in routes, url
print(json.dumps(fixture[routes[url]]))
"""


class QualifiedArtifact(unittest.TestCase):
    SOURCE = "cf51866d863c83f523e8e72a8962fc8a23c26230"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        stub = self.root / "gh"
        stub.write_text(QUALIFICATION)
        stub.chmod(0o755)
        self.data = {
            "workflow": {"id": 458450965},
            "run": {
                "id": 50295749241, "workflow_id": 458450965,
                "head_sha": self.SOURCE,
                "head_repository": {"full_name": "mingulov/kryprobe"},
                "event": "workflow_dispatch", "status": "completed",
                "conclusion": "success", "run_attempt": 1,
            },
            "jobs": {
                "total_count": 1,
                "jobs": [{
                    "name": "qualify", "head_sha": self.SOURCE,
                    "status": "completed", "conclusion": "success",
                    "run_id": 50295749241, "run_attempt": 1,
                }],
            },
            "artifacts": {
                "total_count": 1,
                "artifacts": [{
                    "id": 17224749256, "name": "kryprobe-x86_64-candidate",
                    "expired": False,
                    "workflow_run": {"id": 50295749241, "head_sha": self.SOURCE},
                }],
            },
        }

    def select(self):
        fixture = self.root / "qualification.json"
        fixture.write_text(json.dumps(self.data))
        output = self.root / "output"
        p = subprocess.run(
            ["bash", "-c", shell_step("Select the exact qualified portable artifact")],
            cwd=self.root, capture_output=True, text=True,
            env={**os.environ, "PATH": str(self.root) + ":" + os.environ["PATH"],
                 "GH_REPO": "mingulov/kryprobe", "SOURCE_SHA": self.SOURCE,
                 "QUALIFICATION_RUN_ID": "50295749241",
                 "QUALIFICATION_FIXTURE": str(fixture), "GITHUB_OUTPUT": str(output)},
            timeout=8,
        )
        return p, output.read_text() if output.exists() else ""

    def test_exact_successful_read_only_run_yields_only_immutable_artifact_id(self):
        p, output = self.select()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(output, "artifact_id=17224749256\n")

    def test_wrong_source_run_workflow_attempt_or_job_refuses(self):
        for key, value in (
            ("head_sha", "a" * 40), ("workflow_id", 123),
            ("event", "pull_request"), ("conclusion", "failure"),
            ("run_attempt", 2), ("head_repository", {"full_name": "someone/kryprobe"}),
        ):
            with self.subTest(field=key, value=value):
                before = self.data["run"][key]
                self.data["run"][key] = value
                p, output = self.select()
                self.assertNotEqual(p.returncode, 0, p.stderr)
                self.assertEqual(output, "")
                self.data["run"][key] = before
        self.data["jobs"]["jobs"][0]["conclusion"] = "skipped"
        p, output = self.select()
        self.assertNotEqual(p.returncode, 0, p.stderr)
        self.assertEqual(output, "")

    def test_wrong_or_expired_artifact_and_duplicate_refuse(self):
        item = self.data["artifacts"]["artifacts"][0]
        for key, value in (
            ("expired", True), ("workflow_run", {"id": 999, "head_sha": self.SOURCE}),
            ("name", "other"),
        ):
            with self.subTest(field=key):
                before = item[key]
                item[key] = value
                p, output = self.select()
                self.assertNotEqual(p.returncode, 0, p.stderr)
                self.assertEqual(output, "")
                item[key] = before
        self.data["artifacts"]["artifacts"].append({**item, "id": 17224749257})
        self.data["artifacts"]["total_count"] = 2
        p, output = self.select()
        self.assertNotEqual(p.returncode, 0, p.stderr)
        self.assertEqual(output, "")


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

    def guard(self, tag_at_source=True, draft=True, changed_payload=False):
        source = QualifiedArtifact.SOURCE
        sums = self.dist / "SHA256SUMS"
        data = "".join(f"{hashlib.sha256((self.dist / name).read_bytes()).hexdigest()}  {name}\n"
                       for name in ("a", "b"))
        sums.write_text(data)
        reviewed = hashlib.sha256(data.encode()).hexdigest()
        if changed_payload:
            (self.dist / "a").write_text("unexpected content")
        git = self.root / "git"
        git.write_text('#!/bin/sh\n'
                       'test "$1" = ls-remote || exit 92\n'
                       'printf "%s\\trefs/tags/v0.6.0\\n" "$FAKE_TAG_SHA"\n')
        git.chmod(0o755)
        return subprocess.run(
            ["bash", "-c", shell_step("Check the exact tag and existing draft before writes")],
            cwd=self.root, capture_output=True, text=True,
            env={**os.environ, "PATH": str(self.root) + ":" + os.environ["PATH"],
                 "RUNNER_TEMP": str(self.root), "GITHUB_OUTPUT": str(self.root / "output"),
                 "FAKE_RELEASE": str(self.remote), "GH_REPO": "mingulov/kryprobe",
                 "TAG": "v0.6.0", "SOURCE_SHA": source, "PIN": reviewed,
                 "QUALIFICATION_RUN_ID": "50295749241", "QUALIFICATION_ARTIFACT_ID": "17224749256",
                 "FAKE_TAG_SHA": source if tag_at_source else "a" * 40,
                 "FAKE_RELEASE_ID": "815", "DRAFT": "true" if draft else "false"},
            timeout=8,
        )

    def test_exact_tag_and_draft_emit_source_bound_predicate_only_after_digest_check(self):
        p = self.guard()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual((self.root / "output").read_text(), "release_id=815\n")
        record = json.loads((self.root / "portable-promotion.json").read_text())
        self.assertEqual(record["sourceCommit"], QualifiedArtifact.SOURCE)
        self.assertEqual(record["qualificationRunId"], "50295749241")
        self.assertEqual(record["qualificationArtifactId"], "17224749256")
        self.assertEqual(record["sha256sumsSha256"],
                         hashlib.sha256((self.dist / "SHA256SUMS").read_bytes()).hexdigest())
        self.assertEqual(list(self.remote.iterdir()), [])

    def test_writer_guard_refuses_moved_tag_published_release_or_wrong_bytes_before_signature(self):
        for args in ({"tag_at_source": False}, {"draft": False}, {"changed_payload": True}):
            with self.subTest(args=args):
                p = self.guard(**args)
                self.assertNotEqual(p.returncode, 0, p.stderr)
                self.assertFalse((self.root / "portable-promotion.json").exists())
                self.assertEqual(list(self.remote.iterdir()), [])

    def stage(self, draft=True, release_id=815):
        # Execute the actual trusted writer shell, not a Python facsimile.
        after = WORKFLOW.split("      - name: Attach to draft without overwriting; read back every byte\n", 1)[1]
        script = textwrap.dedent(after.split("        run: |\n", 1)[1])
        return subprocess.run(["bash", "-c", script], cwd=self.root, capture_output=True, text=True,
                              env={**os.environ, "PATH": str(self.root) + ":" + os.environ["PATH"],
                                   "FAKE_RELEASE": str(self.remote), "GITHUB_REF_NAME": "v0.6.0",
                                   "TAG": "v0.6.0", "DRAFT_ID": "815", "FAKE_RELEASE_ID": str(release_id),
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

    def test_replaced_draft_refuses_before_upload(self):
        self.assertNotEqual(self.stage(release_id=816).returncode, 0)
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
        self.assertIn("needs: [preflight, verify]", stage)
        self.assertNotIn("gh release view", build)
        self.assertNotIn("actions: read", stage)
        self.assertEqual(stage.count("artifact-ids: ${{ needs.verify.outputs.artifact_id }}"), 1)
        self.assertIn("artifact-ids: ${{ needs.preflight.outputs.artifact_id }}", build)
        self.assertIn("artifact_id: ${{ steps.verified.outputs.artifact-id }}", build)
        self.assertIn("predicate-type: https://github.com/mingulov/kryprobe/attestations/portable-promotion/v1", stage)
        self.assertNotIn("GITHUB_REF_NAME", stage)
        self.assertNotIn("gh release edit", stage)
        self.assertNotIn("--clobber", stage)
        self.assertNotIn("push:", WORKFLOW)
