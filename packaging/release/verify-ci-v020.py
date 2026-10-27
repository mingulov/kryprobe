#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Require all four v0.2.0 CI lanes successful on the exact release commit."""

import argparse
import json
import re
import sys
from pathlib import Path

REQUIRED_JOBS = (
    "host gate",
    "BPF lane (unprivileged)",
    "supply chain",
    "privileged sudo lane",
)
SHA40 = re.compile(r"[0-9a-f]{40}\Z")


def validate(expected_sha, run):
    reasons = []
    if not isinstance(run, dict):
        return ["CI run is not an object"]
    if run.get("headSha") != expected_sha:
        reasons.append("CI commit differs from release commit")
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        reasons.append("CI run is not a completed success")
    jobs = run.get("jobs")
    if not isinstance(jobs, list):
        return reasons + ["CI job list is missing"]
    seen = {}
    for job in jobs:
        if not isinstance(job, dict):
            reasons.append("CI job record is malformed")
            continue
        name = job.get("name")
        if name not in REQUIRED_JOBS:
            continue
        if name in seen:
            reasons.append(f"duplicate required job: {name}")
        seen[name] = job.get("conclusion")
    for name in REQUIRED_JOBS:
        if name not in seen:
            reasons.append(f"missing required job: {name}")
        elif seen[name] != "success":
            reasons.append(f"required job did not succeed: {name}")
    return reasons


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--expected-sha", required=True)
    ap.add_argument("--run-json", required=True)
    args = ap.parse_args()
    if not SHA40.fullmatch(args.expected_sha):
        print("verify-ci-v020: REFUSED: expected SHA is not a full commit", file=sys.stderr)
        return 1
    try:
        run = json.loads(Path(args.run_json).read_text())
    except (OSError, ValueError):
        print("verify-ci-v020: REFUSED: CI run JSON is unreadable", file=sys.stderr)
        return 1
    reasons = validate(args.expected_sha, run)
    if reasons:
        print("verify-ci-v020: REFUSED: " + "; ".join(reasons), file=sys.stderr)
        return 1
    print("verify-ci-v020: ACCEPT: four required jobs green on the exact commit")
    return 0


if __name__ == "__main__":
    sys.exit(main())
