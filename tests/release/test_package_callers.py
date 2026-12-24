# SPDX-License-Identifier: GPL-3.0-or-later
"""Packaging API: argument location and coherent dev profiles, all rootless."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[2]
PROGRAMS = ("kryprobe", "kryprobe-workload-helper")
FILES = ("kcrypto.bpf.o", "kcrypto-lifecycle.bpf.o")
WRAPPER = """#!/bin/sh
set -eu
[ "$(pwd -P)" = "$FIXTURE_ROOT" ] || exit 3
case "$1" in
    xtask)
        mkdir target/kryprobe-bpf
        printf 'fixture-1' > target/kryprobe-bpf/kcrypto.bpf.o
        printf 'fixture-2' > target/kryprobe-bpf/kcrypto-lifecycle.bpf.o
        ;;
    build)
        echo "reached host build"
        exit 42
        ;;
    *)
        exit 4
        ;;
esac
"""


class PackageCaller(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="package caller ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "source"
        self.caller = self.root.parent / "caller"
        self.caller.mkdir()
        (self.root / "packaging").mkdir(parents=True)
        for file in ("build-release.sh", "install.sh"):
            shutil.copyfile(SOURCE / "packaging" / file, self.root / "packaging" / file)
        self.env = {"PATH": os.environ["PATH"], "FIXTURE_ROOT": str(self.root)}

    def test_the_script_alone_chooses_where_the_host_build_goes(self):
        wrapper = self.caller / "record-cargo"
        recorder = WRAPPER.replace('mkdir target/kryprobe-bpf',
            'printf "%s\\n" "$@" >"$FIXTURE_ROOT/bpf.args"\n        mkdir -p target/kryprobe-bpf')
        recorder = recorder.replace('echo "reached host build"',
            'printf "%s\\n" "$@" >"$FIXTURE_ROOT/host.args"')
        wrapper.write_text(recorder)
        wrapper.chmod(0o700)
        self.env |= {"CARGO_TARGET_DIR": "elsewhere", "CARGO_BUILD_TARGET": "x86_64-pc-windows-gnu"}
        for option, target in (["--portable"], "musl"), ([], "gnu"):
            with self.subTest(target=target):
                proc = subprocess.run(["sh", self.root / "packaging/build-release.sh", *option,
                                       "--cargo", wrapper, "--dest", "stage"],
                                      cwd=self.caller, env=self.env, capture_output=True, timeout=10)
                self.assertEqual(proc.returncode, 42, proc.stderr)
                self.assertNotIn("--target", (self.root / "bpf.args").read_text().splitlines())
                host = (self.root / "host.args").read_text().splitlines()
                self.assertEqual(host[host.index("--target") + 1], f"x86_64-unknown-linux-{target}")
                self.assertEqual(host[host.index("--target-dir") + 1], str(self.root / "target"))

    def wrapper(self, relative, via_env=False):
        cargo = self.caller / "test cargo"
        cargo.write_text(WRAPPER)
        cargo.chmod(0o700)
        selected = "./test cargo" if relative else str(cargo)
        argv = ["sh", self.root / "packaging/build-release.sh", "--dest", "stage"]
        if via_env:
            self.env["CARGO"] = selected
        else:
            argv += ["--cargo", selected]
        result = subprocess.run(argv, cwd=self.caller, env=self.env, timeout=10,
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertIn("reached host build", result.stdout)

    def test_control_absolute_cargo(self):
        self.wrapper(False)

    def test_caller_relative_cargo_argument(self):
        self.wrapper(True)

    def test_caller_relative_cargo_environment(self):
        self.wrapper(True, via_env=True)

    def profiles(self, masks):
        obj = self.root / "target/kryprobe-bpf"
        obj.mkdir(parents=True)
        for name in FILES:
            (obj / name).write_bytes(b"object placeholder")
        for mask in masks:
            with self.subTest(mask=f"{mask:04b}"):
                build = self.caller / f"target {mask}"
                dest = self.caller / f"stage {mask}"
                for offset, profile in ((0, "debug"), (2, "release")):
                    for idx, name in enumerate(PROGRAMS):
                        if mask & (1 << (offset + idx)):
                            (build / profile).mkdir(parents=True, exist_ok=True)
                            (build / profile / name).write_text(f"{profile}:{name}")
                result = subprocess.run(
                    ["sh", self.root / "packaging/install.sh", "--destdir", dest,
                     "--prefix", "/usr", "--no-mint"],
                    cwd=self.caller, env={**self.env, "CARGO_TARGET_DIR": build.name},
                    timeout=10, capture_output=True, text=True,
                )
                expected = "release" if mask & 12 == 12 else "debug" if mask & 3 == 3 else None
                if not expected:
                    installed = [p.read_text() for p in (dest / "usr/bin").glob("kryprobe*")
                                 if p.is_file()]
                    self.assertEqual(result.returncode, 1,
                                     f"no complete pair; installed {sorted(installed)}")
                    self.assertFalse(dest.exists())
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                for name in PROGRAMS:
                    self.assertEqual((dest / "usr/bin" / name).read_text(), f"{expected}:{name}")

    def test_control_complete_pairs_and_missing_executables(self):
        self.profiles([0, 1, 2, 3, 4, 5, 8, 10, 12, 13, 14, 15])

    def test_prefer_one_complete_pair(self):
        self.profiles([7, 11])

    def test_refuse_when_neither_profile_is_complete(self):
        self.profiles([6, 9])


if __name__ == "__main__":
    unittest.main()
