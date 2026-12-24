#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Runs the tests that need root: every test with #[ignore], one at a time.

Use it in CI or in a virtual machine. The tests hook the running kernel, and
other programs with BPF or crypto work disturb their counts. They are built as
the current user, and only they themselves run with sudo.

Before it: cargo xtask build --bpf
"""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
OBJECTS = ROOT / "target/kryprobe-bpf"
LOGS = ROOT / "target/root-tests"
SECONDS = 180

# What the machines of GitHub do not have, see docs/development.md. Any other
# test that skips is a failure there.
MAY_SKIP = {
    "akcipher_sync_terminal_error_is_err_with_first_errno",
    "canary_kcrypto_extended_markers",
    "issue5_akcipher_live_encrypt_decrypt",
    "issue5_akcipher_verify_via_decrypt",
    "issue5_pcspkr_module_case",
    "lifecycle_canary_extended_markers",
}


def verdict(test, code, output):
    """PASS only for one test that ran and did not say that it skipped."""
    ran = re.findall(r"^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", output, re.M)
    if code != 0 or ran != [("1", "0", "0")]:
        return "FAIL"
    # This message of a debug build is about the object, not about the test.
    output = output.replace("BPF object pin check SKIPPED", "")
    if not re.search(r"\b(skip(ped|ping)?|not_run)\b", output, re.I):
        return "PASS"
    return "SKIP" if f"SKIP (env-gated): {test} requires " in output else "UNCLEAR"


def accepted(test, result, allow_skips):
    if allow_skips:
        return result in ("PASS", "SKIP", "UNCLEAR")
    return result == "PASS" or (result == "SKIP" and test in MAY_SKIP)


def test_programs():
    """The test programs of the workspace, by the name of their target."""
    subprocess.run(["cargo", "build", "--locked", "--workspace"], cwd=ROOT, check=True)
    built = subprocess.run(
        ["cargo", "test", "--locked", "--workspace", "--no-run", "--message-format=json"],
        cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True)
    for line in built.stdout.splitlines():
        message = json.loads(line)
        if message["reason"] == "compiler-artifact" and message["profile"]["test"] and message["executable"]:
            yield message["target"]["name"], Path(message["executable"])


def ignored_tests(program):
    listed = subprocess.run([program, "--ignored", "--list", "--format", "terse"],
                            cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True)
    return [line.removesuffix(": test") for line in listed.stdout.splitlines() if line.endswith(": test")]


def run(program, test, log):
    # Under sudo only the program with its limit of time: `timeout` runs as
    # root too, so it can stop what it started.
    command = ["sudo", "-n", "env", "KRYPROBE_ALLOW_UNPINNED=1", "timeout", "-k", "10", str(SECONDS),
               program, "--ignored", "--exact", test, "--nocapture", "--test-threads=1"]
    done = subprocess.run(command, cwd=ROOT, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    log.write_bytes(done.stdout)
    return done.returncode, done.stdout.decode(errors="replace")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--allow-skips", action="store_true", help="tests may skip what this computer does not have")
    parser.add_argument("name", nargs="*", help="run only the tests that have one of these texts in their name")
    arguments = parser.parse_args()
    if not (OBJECTS / "kcrypto.bpf.o").is_file():
        sys.exit("root-tests: first run: cargo xtask build --bpf")
    subprocess.run(["sudo", "-n", "true"], check=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    results = {}
    programs = [(target, program, ignored_tests(program)) for target, program in test_programs()]
    # A program that runs as root takes its objects only from beside itself.
    for folder in {program.parent for _, program, tests in programs if tests} | {ROOT / "target/debug"}:
        shutil.copytree(OBJECTS, folder / "kryprobe-bpf", dirs_exist_ok=True)
    for target, program, tests in programs:
        for test in tests:
            name = f"{target}::{test}"
            if arguments.name and not any(text in name for text in arguments.name):
                continue
            code, output = run(program, test, LOGS / f"{target}-{test.replace(':', '-')}.log")
            short = test.rsplit("::", 1)[-1]
            results[name] = verdict(short, code, output)
            print(f"{results[name]:8}{name}", flush=True)
            if not accepted(short, results[name], arguments.allow_skips):
                print(f"  exit code {code}, the end of its output:")
                print("".join(f"  | {line}\n" for line in output.splitlines()[-60:]), flush=True)
    failed = [name for name, result in results.items()
              if not accepted(name.rsplit("::", 1)[-1], result, arguments.allow_skips)]
    counts = {result: list(results.values()).count(result) for result in sorted(set(results.values()))}
    print(f"{len(results)} tests: {counts}; not accepted: {failed or 'none'}")
    return 1 if failed or not results else 0


if __name__ == "__main__":
    sys.exit(main())
