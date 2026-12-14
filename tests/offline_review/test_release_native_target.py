# SPDX-License-Identifier: GPL-3.0-or-later
"""Opt-in: real offline host builds. No object loading or live installation."""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[2]
PROGRAMS = ("kryprobe", "kryprobe-workload-helper")
CARGO = """#!/bin/sh
set -eu
[ "$(pwd -P)" = "$REVIEW_SCRATCH" ] || exit 2
if [ "$*" = "xtask build --bpf" ]; then
    mkdir -p target/kryprobe-bpf
    printf '%s\\n' 'API PLACEHOLDER' > target/kryprobe-bpf/kcrypto.bpf.o
    printf '%s\\n' 'LIFECYCLE PLACEHOLDER' > target/kryprobe-bpf/kcrypto-lifecycle.bpf.o
    printf '%s\\n' 'SPINE PLACEHOLDER' > target/kryprobe-bpf/spine.bpf.o
    exit 0
fi
[ "$1" = build ] || exit 2
exec cargo "$@"
"""


def digests(directory):
    return {name: sha256((directory / name).read_bytes()).hexdigest() for name in PROGRAMS}


class NativeTarget(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="native-target-")
        cls.addClassCleanup(tmp.cleanup)
        tree = Path(tmp.name).resolve()
        for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml"):
            shutil.copyfile(SOURCE / name, tree / name)
        for name in ("crates", "schemas", "xtask", ".cargo", "packaging"):
            shutil.copytree(SOURCE / name, tree / name,
                            ignore=shutil.ignore_patterns("target", "__pycache__", ".git"))
        wrapper = tree / "fixture-cargo"
        wrapper.write_text(CARGO)
        wrapper.chmod(0o700)
        env = os.environ.copy()
        for key in ("CARGO_BUILD_TARGET", "CARGO_TARGET_DIR", "CARGO_PROFILE_RELEASE_STRIP",
                    "KRYPROBE_BPF_DIR", "KRYPROBE_BPF_OBJ"):
            env.pop(key, None)
        env.update(CARGO_NET_OFFLINE="true", CARGO_PROFILE_RELEASE_OPT_LEVEL="0",
                   CARGO_INCREMENTAL="0", REVIEW_SCRATCH=str(tree))
        verbose = subprocess.check_output(["rustc", "-vV"], text=True, cwd=tree, env=env)
        host = next(line.split(": ")[1] for line in verbose.splitlines() if line.startswith("host: "))
        default_dir = tree / "target/release"
        native_dir = tree / "target" / host / "release"

        def build(stage, **overrides):
            return subprocess.run(
                ["sh", "packaging/build-release.sh", "--cargo", wrapper, "--dest", stage],
                cwd=tree, env={**env, **overrides}, timeout=300, text=True,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            )

        cls.cold = build("cold", CARGO_BUILD_TARGET=host)
        cls.expected = digests(native_dir)  # Cargo produced both binaries.
        cls.prior = build("prior", CARGO_PROFILE_RELEASE_STRIP="symbols")
        cls.old = digests(default_dir)
        cls.warm = build("warm", CARGO_BUILD_TARGET=host)
        cls.current = digests(native_dir)
        # Test the repository Cargo setting as well: checking one env var is insufficient.
        with (tree / ".cargo/config.toml").open("a") as out:
            out.write('\n[build]\ntarget = "' + host + '"\n')
        cls.configured = build("configured")
        cls.configured_pair = digests(native_dir)
        cls.tree = tree

    def test_control_distinct_prior_stage(self):
        self.assertEqual(self.prior.returncode, 0, self.prior.stdout[-500:])
        self.assertEqual(self.old, digests(self.tree / "prior/bin"))
        self.assertEqual(self.expected, self.current)
        for name in PROGRAMS:
            self.assertNotEqual(self.old[name], self.current[name], name)

    def test_explicit_native_target_from_clean_checkout(self):
        self.assertEqual(self.cold.returncode, 0, self.cold.stdout[-500:])
        self.assertEqual(self.expected, digests(self.tree / "cold/bin"))

    def test_warm_stage_matches_the_requested_build(self):
        self.assertEqual(self.warm.returncode, 0, self.warm.stdout[-500:])
        stage = self.tree / "warm"
        manifest = json.loads((stage / "manifest.json").read_text())
        actual = digests(stage / "bin")
        self.assertEqual((manifest["binary"]["sha256"], manifest["helper"]["sha256"]),
                         tuple(actual[name] for name in PROGRAMS))
        self.assertEqual(self.current, actual,
                         "staged host pair differs; matches prior build: " + str(actual == self.old))

    def test_workspace_config_selects_native_target(self):
        self.assertEqual(self.configured.returncode, 0, self.configured.stdout[-500:])
        actual = digests(self.tree / "configured/bin")
        self.assertEqual(self.configured_pair, actual,
                         "configuration selected prior build: " + str(actual == self.old))


if __name__ == "__main__":
    unittest.main()
