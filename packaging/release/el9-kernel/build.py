#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the test-only initramfs from six explicitly staged, hash-verified files."""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import sys

NAMES=("bin/kryprobe","bin/kryprobe-workload-helper","bin/spine_fixture",
       "bin/kryprobe-bpf/kcrypto.bpf.o","bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o","kryprobe-bpf/spine.bpf.o")
def build(root,stage,busybox,witness):
    spec=importlib.util.spec_from_file_location("kryprobe_test_cpio",root/"scripts/kcrypto_qemu_demo/cpio.py")
    c=importlib.util.module_from_spec(spec);sys.modules[spec.name]=c;spec.loader.exec_module(c)
    for executable in [busybox,witness,*[stage/n for n in NAMES[:3]]]:
        for opt,forbidden in [("-lW","INTERP"),("-dW","(NEEDED)")]:
            p=subprocess.run(["readelf",opt,executable],check=True,capture_output=True,text=True)
            if forbidden in p.stdout: raise ValueError(f"not a standalone host ELF: {executable.name}")
    entries=[c.dir_entry(n) for n in ["bin","dev","etc","proc","sys","run","tmp","opt","opt/kryprobe","opt/kryprobe/bin","opt/kryprobe/bin/kryprobe-bpf","opt/kryprobe/kryprobe-bpf"]]
    entries+=[c.file_entry("init",Path(__file__).with_name("init").read_bytes(),0o755),
              c.file_entry("bin/busybox",busybox.read_bytes(),0o755),
              c.file_entry("bin/el9_hash_witness",witness.read_bytes(),0o755)]
    for n in ("sh","base64","mount","uname","head","wc","grep","sleep"):
        entries.append(c.symlink_entry("bin/"+n,"busybox"))
    rows={}
    for line in (stage/"sha256sums.txt").read_text().splitlines():
        digest, name=line.split("  ")
        if name in rows: raise ValueError("duplicate stage manifest input")
        rows[name]=digest
    if set(rows)!=set(NAMES):raise ValueError("expected the complete six-payload stage")
    for n in NAMES:
        b=(stage/n).read_bytes()
        if hashlib.sha256(b).hexdigest()!=rows[n]:raise ValueError(f"stage payload mismatch: {n}")
        entries.append(c.file_entry("opt/kryprobe/"+n,b,0o755 if n in NAMES[:3] else 0o644))
    return c.build_cpio_gz(entries)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("repo","stage","busybox","witness","out"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();b=build(a.repo,a.stage,a.busybox,a.witness);a.out.write_bytes(b)
    print(f"guest_initramfs_sha256={hashlib.sha256(b).hexdigest()} size={len(b)}")
