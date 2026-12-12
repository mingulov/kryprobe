#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exact-SHA required-jobs verifier for the release gate.

Pure contract: success requires every required lane successful on exactly
the expected commit, with duplicate required names rejected. Jobs outside
the required set are ignored (a completed-success run conclusion already
covers the whole run). All refusal reasons are static strings: raw run/job
input is never echoed (required job names echoed in reasons come from the
trusted required set, never from the run record).

The required set is never hardcoded here. It is the display names
(`name:`) parsed from the release tag's own .github/workflows/ci.yml,
passed via --ci-yml, so each tag is gated on the lanes its own tree ran.
A tag-tree rename fails loudly (missing required job) instead of silently
widening the gate.

Usage: verify-release-ci.py --expected-sha SHA --run-json FILE --ci-yml FILE
FILE is one JSON object shaped like `gh run view --json
headSha,status,conclusion,jobs`.
"""
import argparse
import json
import re
import sys
from pathlib import Path

_SHA40 = re.compile(r"[0-9a-f]{40}\Z")
# Job display names sit at exactly four spaces of indent (jobs.<id>.name);
# step names are deeper and the workflow name is shallower, so neither
# matches. Same extractor the release tests use against tag trees.
_JOB_NAME = re.compile(r"^    name: (.+)$", re.M)


def required_jobs_from_ci_yml(text):
    """Parse the required lane set from a tag tree's ci.yml text."""
    names = [name.strip() for name in _JOB_NAME.findall(text)]
    names = [name for name in names if name]
    if not names:
        raise ValueError("tag ci.yml has no job display names")
    if len(set(names)) != len(names):
        raise ValueError("tag ci.yml has duplicate job display names")
    if len(names) > 64:
        raise ValueError("tag ci.yml has too many job display names")
    return tuple(names)


def validate_required_jobs(expected_sha, run, jobs, required_jobs):
    """Return static refusal reasons; [] means the gate accepts."""
    reasons = []
    if not isinstance(run, dict) or run.get("headSha") != expected_sha:
        reasons.append("run head SHA is not the expected commit")
    if (not isinstance(run, dict) or run.get("status") != "completed"
            or run.get("conclusion") != "success"):
        reasons.append("run is not a completed success")
    if not isinstance(jobs, list):
        reasons.append("job list is not a list")
        return reasons
    seen = {}
    for job in jobs:
        if not isinstance(job, dict):
            reasons.append("a job record is not an object")
            continue
        name = job.get("name")
        if name not in required_jobs:
            continue  # unrelated extra: accepted, never trusted
        if name in seen:
            reasons.append(f"duplicate required job: {name}")
        else:
            seen[name] = job.get("conclusion")
    for name in required_jobs:
        if name not in seen:
            reasons.append(f"missing required job: {name}")
        elif seen[name] != "success":
            reasons.append(f"required job did not succeed: {name}")
    return reasons


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--expected-sha", required=True)
    ap.add_argument("--run-json", required=True)
    ap.add_argument("--ci-yml", required=True,
                    help="tag tree's .github/workflows/ci.yml")
    args = ap.parse_args()
    if not _SHA40.fullmatch(args.expected_sha):
        print("verify-release-ci: REFUSED: expected SHA is not a full commit SHA",
              file=sys.stderr)
        return 1
    try:
        doc = json.loads(Path(args.run_json).read_text())
    except (OSError, ValueError):
        print("verify-release-ci: REFUSED: run JSON is unreadable", file=sys.stderr)
        return 1
    if not isinstance(doc, dict):
        print("verify-release-ci: REFUSED: run JSON is not an object", file=sys.stderr)
        return 1
    try:
        required = required_jobs_from_ci_yml(Path(args.ci_yml).read_text())
    except (OSError, ValueError):
        print("verify-release-ci: REFUSED: tag ci.yml is unreadable or has no usable job set",
              file=sys.stderr)
        return 1
    reasons = validate_required_jobs(
        args.expected_sha, doc, doc.get("jobs"), required)
    if reasons:
        print(f"verify-release-ci: REFUSED: {'; '.join(reasons)}", file=sys.stderr)
        return 1
    print(f"verify-release-ci: ACCEPT: {len(required)}/{len(required)} "
          f"required jobs green on the expected commit")
    return 0


if __name__ == "__main__":
    sys.exit(main())
