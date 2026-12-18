#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Prove a bare CLI resolves both name-bound profiles; never load BPF."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

PROFILES = {"kcrypto": "kcrypto.bpf.o", "kcrypto_lifecycle": "kcrypto-lifecycle.bpf.o"}


def verify(stage):
    stage = stage.resolve()
    expected = {key: hashlib.sha256((stage / "bin/kryprobe-bpf" / name).read_bytes()).hexdigest()
                for key, name in PROFILES.items()}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        cli = root / "kryprobe"
        shutil.copyfile(stage / "bin/kryprobe", cli)
        cli.chmod(0o755)
        env = dict(os.environ)
        env.pop("KRYPROBE_BPF_DIR", None)
        def read():
            r = subprocess.run([cli, "doctor", "--versions", "--json"], cwd=root, env=env,
                               check=True, stdout=subprocess.PIPE, timeout=10)
            return json.loads(r.stdout)
        bare = read()
        if not (bare["pins_enforced"] and bare["profile_pins_enforced"]):
            raise ValueError("bare CLI does not enforce both profile pins")
        for key, name in PROFILES.items():
            if bare[key] != {"path": None, "source": "embedded", "object": name, "sha256": expected[key]}:
                raise ValueError(f"bare executable did not resolve the exact embedded {name}")
        # A declared installation is different from a bare executable:
        # partial or mismatched sidecars must not silently turn into embedded data.
        bundled = root / "kryprobe-bpf"
        # A dangling directory symlink is a broken installation too.
        bundled.symlink_to(root / "missing-install", target_is_directory=True)
        if any(read()[key] is not None for key in PROFILES):
            raise ValueError("masked a dangling packaged directory")
        bundled.unlink()
        # The normal qualification runner is a non-elevated process. Elevated
        # hosts ignore environment overrides, so never assert this there.
        capeff = next((x.split(":",1)[1].strip() for x in Path("/proc/self/status").read_text().splitlines()
                       if x.startswith("CapEff:")), None)
        if os.geteuid() != 0 and capeff is not None and int(capeff,16)==0:
            env["KRYPROBE_BPF_DIR"] = str(root/"explicit-missing")
            if any(read()[key] is not None for key in PROFILES):
                raise ValueError("masked a missing explicit override")
            del env["KRYPROBE_BPF_DIR"]
        bundled.mkdir()
        for key, name in PROFILES.items():
            if read()[key] is not None:
                raise ValueError(f"masked a missing packaged {name}")
        for key, name in PROFILES.items():
            (bundled/name).write_bytes(b"not-the-pinned-object")
        if any(read()[key] is not None for key in PROFILES):
            raise ValueError("masked a mismatched sidecar")
        for name in PROFILES.values():
            shutil.copyfile(stage/"bin/kryprobe-bpf"/name, bundled/name)
        installed = read()
        for key, name in PROFILES.items():
            if installed[key] != {"path": str(bundled/name), "sha256": expected[key]}:
                raise ValueError(f"did not preserve the original installation identity for {name}")
    return expected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    print(json.dumps(verify(parser.parse_args().stage), sort_keys=True))
