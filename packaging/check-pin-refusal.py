#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Finite typed checker for the `KRYPROBE_REQUIRE_PINS` fail-closed gate.

Replaces the bare inverted gate (`! KRYPROBE_REQUIRE_PINS=1 cargo
check -p kryprobe-privilege`), which passed on *any* failure —
including a typo'd crate name. This checker asserts the intended
refusal's type, stage, exit code, and diagnostic, and distinguishes
it from success, a crash, a timeout, a missing binary, a missing
fixture, and an unrelated nonzero exit.

Three legs run by default:
  refusal           REQUIRE_PINS=1 with both pin sets empty must
                    fail in the kryprobe-privilege build script
                    with the exact unpinned-binary diagnostic.
  positive-control  the same check with both profile pins supplied
                    must succeed (the refusal is caused by the
                    missing pins, not by a broken build).
  negative-control  an unrelated cargo error (unknown package) must
                    NOT classify as the intended refusal.

`--self-test` runs the classifier against recorded outputs without
invoking cargo. Exit 0 only when every leg passes.
"""

import argparse
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

CRATE = "kryprobe-privilege"
EXPECTED_EXIT = 101  # cargo's build-failure exit
DIAGNOSTIC = ("KRYPROBE_REQUIRE_PINS=1 but both pin sets are empty: "
              "refusing to bake an unpinned binary")
STAGE_MARKER = "custom build command for `kryprobe-privilege"
PIN_OBJECTS_CONTROL = (
    "kcrypto.bpf.o=" + "0" * 64 + ",kcrypto-lifecycle.bpf.o=" + "1" * 64)
LEG_TIMEOUT_SECS = 600


@dataclass(frozen=True)
class Verdict:
    ok: bool
    kind: str
    stage: str
    exit_code: int


def classify_refusal(exit_code, stderr):
    """Pure classifier over one finished process outcome."""
    if exit_code < 0:
        return Verdict(False, "crash", "unknown", exit_code)
    if exit_code == 0:
        return Verdict(False, "no-refusal", "unknown", exit_code)
    if (exit_code == EXPECTED_EXIT and DIAGNOSTIC in stderr
            and STAGE_MARKER in stderr):
        return Verdict(True, "pin-required", "build-script", exit_code)
    stage = "build-script" if STAGE_MARKER in stderr else "unknown"
    return Verdict(False, "unrelated-error", stage, exit_code)


class LegFailure(Exception):
    def __init__(self, kind, detail):
        super().__init__(detail)
        self.kind = kind


def run_leg(cargo, root, argv, env_extra):
    env = {k: v for k, v in os.environ.items()}
    env.pop("KRYPROBE_PIN_OBJECTS", None)
    env.pop("KRYPROBE_PIN_DIGESTS", None)
    env.pop("KRYPROBE_REQUIRE_PINS", None)
    env.update(env_extra)
    try:
        proc = subprocess.run(
            [cargo, *argv], cwd=root, env=env, capture_output=True,
            text=True, timeout=LEG_TIMEOUT_SECS)
    except FileNotFoundError as exc:
        raise LegFailure("missing-binary", f"cargo not found: {cargo}") from exc
    except subprocess.TimeoutExpired as exc:
        raise LegFailure(
            "timeout", f"leg exceeded {LEG_TIMEOUT_SECS}s: {argv}") from exc
    return proc.returncode, proc.stdout, proc.stderr


def check_gate(cargo, root):
    """Run the three legs; print one verdict line each. Returns 0/1."""
    exit_code, _, stderr = run_leg(
        cargo, root,
        ["check", "--locked", "-p", CRATE],
        {"KRYPROBE_REQUIRE_PINS": "1"})
    verdict = classify_refusal(exit_code, stderr)
    print(f"leg refusal: type={verdict.kind} stage={verdict.stage} "
          f"exit={verdict.exit_code} verdict={'pass' if verdict.ok else 'fail'}")
    if not verdict.ok:
        print(stderr, file=sys.stderr)
        return 1

    exit_code, _, stderr = run_leg(
        cargo, root,
        ["check", "--locked", "-p", CRATE],
        {"KRYPROBE_REQUIRE_PINS": "1",
         "KRYPROBE_PIN_OBJECTS": PIN_OBJECTS_CONTROL})
    ok = exit_code == 0
    print(f"leg positive-control: type=pinned-build exit={exit_code} "
          f"verdict={'pass' if ok else 'fail'}")
    if not ok:
        print(stderr, file=sys.stderr)
        return 1

    exit_code, _, stderr = run_leg(
        cargo, root,
        ["check", "--locked", "-p", "kryprobe-no-such-crate"],
        {"KRYPROBE_REQUIRE_PINS": "1"})
    verdict = classify_refusal(exit_code, stderr)
    ok = not verdict.ok and verdict.kind == "unrelated-error"
    print(f"leg negative-control: type={verdict.kind} exit={verdict.exit_code} "
          f"verdict={'pass' if ok else 'fail'}")
    if not ok:
        print(stderr, file=sys.stderr)
        return 1
    return 0


_RECORDED_INTENDED = (
    "error: failed to run custom build command for `kryprobe-privilege v0.1.0`\n"
    "  thread 'main' panicked at crates/kryprobe-privilege/build.rs:66:9:\n"
    "  KRYPROBE_REQUIRE_PINS=1 but both pin sets are empty: "
    "refusing to bake an unpinned binary\n")
_RECORDED_UNRELATED = (
    "error: package ID specification `kryprobe-no-such-crate` "
    "did not match any packages\n")


def self_test():
    cases = [
        ("intended refusal", classify_refusal(101, _RECORDED_INTENDED), True),
        ("unrelated-error control",
         classify_refusal(101, _RECORDED_UNRELATED), False),
        ("success", classify_refusal(0, _RECORDED_INTENDED), False),
        ("crash", classify_refusal(-9, _RECORDED_INTENDED), False),
        ("wrong exit", classify_refusal(2, _RECORDED_INTENDED), False),
    ]
    failed = 0
    for name, verdict, want_ok in cases:
        ok = verdict.ok == want_ok
        failed += 0 if ok else 1
        print(f"self-test {name}: type={verdict.kind} stage={verdict.stage} "
              f"exit={verdict.exit_code} verdict={'pass' if ok else 'fail'}")
    return 1 if failed else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cargo", default=os.environ.get("CARGO", "cargo"))
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parent.parent),
        help="workspace root (default: parent of packaging/)")
    parser.add_argument("--self-test", action="store_true",
                        help="classifier-only checks against recorded outputs")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    try:
        return check_gate(args.cargo, args.root)
    except LegFailure as exc:
        print(f"leg failure: type={exc.kind} {exc}", file=sys.stderr)
        print(f"verdict=fail type={exc.kind}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
