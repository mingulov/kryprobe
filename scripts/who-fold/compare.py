# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare elapsed time in two in-memory caller-fold loops, excluding map lookups.

Usage: python3 scripts/who-fold/compare.py /new/path/trials.csv [--rounds 11]
Run from a checkout containing the pre-change commit with the pinned rustc.
Uses synthetic metadata only; does not open a BPF map or attach a probe.
"""
import argparse
import csv
import itertools
import random
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory


BASE = "ea99a565e87d81c1e4de11f141eb5e02b994dad8"
ROOT = Path(__file__).resolve().parents[2]
ABI = Path("crates/kryprobe-abi/src")


def output(*command):
    return subprocess.check_output(command, cwd=ROOT)


def compile_variants(tmp):
    # Build both versions separately: the typed fold changed as well.
    # Limit materialized files to the old checked-in ABI Rust source.
    old = tmp / "old"
    old.mkdir()
    for encoded in output("git", "ls-tree", "-rz", "--name-only", BASE, "--", str(ABI)).split(b"\0"):
        if not encoded:
            continue
        git_path = Path(encoded.decode())
        relative = git_path.relative_to(ABI)
        if any(part == ".." for part in relative.parts) or relative.suffix != ".rs":
            raise ValueError(f"unexpected ABI source {relative}")
        target = old / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(output("git", "show", f"{BASE}:{git_path}"))

    common = ["rustc", "--edition=2024", "-C", "opt-level=3"]
    for variant, source in [("before", old), ("after", ROOT / ABI)]:
        out = tmp / variant
        out.mkdir()
        lib = out / "libkryprobe_abi.rlib"
        subprocess.run([*common, "--crate-name", "kryprobe_abi", "--crate-type", "rlib",
                        str(source / "lib.rs"), "-o", str(lib)], cwd=ROOT, check=True)
        subprocess.run([*common, str(Path(__file__).with_name("input.rs")),
                        "--extern", f"kryprobe_abi={lib}",
                        *(["--cfg", "old"] if variant == "before" else []),
                        "-o", str(out / "fold")], cwd=ROOT, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_csv", type=Path, help="new file for the raw paired observations")
    parser.add_argument("--rounds", type=int, default=11)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    rng = random.Random(6100)
    values = defaultdict(list)
    with TemporaryDirectory(prefix="kryprobe-who-") as name:
        tmp = Path(name)
        compile_variants(tmp)
        with args.output_csv.open("x", newline="") as f:
            w = csv.writer(f)
            w.writerow(("round", "ncpu", "pattern", "variant", "elapsed_ns", "folds", "result_hash"))
            for turn in range(-2, args.rounds):
                configs = list(itertools.product((1, 8, 32, 128, 512), range(3)))
                rng.shuffle(configs)
                for ncpu, pattern in configs:
                    variants = ["before", "after"]
                    rng.shuffle(variants)
                    checks = []
                    for variant in variants:
                        checksum, ns, folds = map(int, output(str(tmp / variant / "fold"), str(ncpu), str(pattern)).split())
                        checks.append((checksum, folds))
                        if turn >= 0:
                            w.writerow((turn, ncpu, pattern, variant, ns, folds, checksum))
                            values[ncpu, pattern, variant].append(ns / folds)
                    if checks[0] != checks[1]:
                        raise ValueError(f"measured outputs differ: {ncpu=} {pattern=} {checks=}")
    print(f"reference {BASE}; {output('rustc', '--version').decode().strip()}", file=sys.stderr)
    print("possible_cpus pattern before_ns_per_fold after_ns_per_fold ratio_of_medians")
    for ncpu, pattern in sorted({(n, p) for n, p, _ in values}):
        before, after = (median(values[ncpu, pattern, v]) for v in ("before", "after"))
        print(ncpu, pattern, round(before, 2), round(after, 2), round(before / after, 2))


if __name__ == "__main__":
    main()
