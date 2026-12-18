#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare two real helper executables on fixed synthetic metadata.

Start as an ordinary nonroot, capability-free Linux user with no_new_privs
(e.g. setpriv --no-new-privs python3 compare-helpers.py ./old ./new).
Outputs one JSON object per measured observation. No collector, runtime
socket, live workload, deployment-provided metadata, or root access needed.
"""

import argparse
import hashlib
import json
from pathlib import Path
import random
import resource
import subprocess
import tempfile
from time import perf_counter_ns


def wire(obj):
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def cpu_ns():
    sample = resource.getrusage(resource.RUSAGE_CHILDREN)
    return int((sample.ru_utime + sample.ru_stime) * 1_000_000_000)


def one_entry(i, width):
    return {
        "container": {"runtime": "r"*width, "id": "c"*width, "lifetime": "t"*width},
        "pod": {"cluster": "g"*width, "uid": "u"*width, "name": "p"*width, "namespace": "s"*width},
        "cluster": "g"*width, "node": "n"*width, "display_name": f"tenant-{i}", "cgroup_id": i,
        "binding": {"method": "metadata_file", "source": "operator_metadata_file", "status": "asserted",
                    "validity": {"start_ns": 10, "end_ns": 90, "clock": "monotonic_boot"}},
    }


def compare(variants, rounds):
    if not 1 <= rounds <= 500:
        raise SystemExit("rounds must be 1..500")
    if variants[0][1].read_bytes() == variants[1][1].read_bytes():
        raise SystemExit("identical executables: compare distinct builds of the same target")
    rng = random.Random(614)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        proc, cgroup, metadata = root/"proc", root/"cgroup", root/"metadata.json"
        cgroup.mkdir()
        for rel, value in [("sys/kernel/osrelease", "7.0.0-test"), ("sys/kernel/random/boot_id", "demo-boot"), ("uptime", "100.00 200.00")]:
            p = proc/rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(value+"\n", encoding="ascii")
        kernel = "7.0.0-test/demo-boot"
        for label, n, keys, width in (("tiny",1,1,8),("wide",40,40,200),("manyrows",1024,40,8),("manyrows_onekey",1024,1,8)):
            entries = [one_entry(i, width) for i in range(1,n+1)]
            meta = wire({"collector":"synthetic","snapshot_interval":{"start_ns":10,"end_ns":90},
                         "kernel_identity":{"known":kernel},"entries":entries})
            metadata.write_bytes(meta)
            req = wire({"session_id":"ab"*16,"keys":[{"kernel_scope":kernel,"cgroup":i,"tgid":i,"start_ns":1} for i in range(1,keys+1)],
                        "capture_interval":{"start_ns":40,"end_ns":60}})
            expected = None
            for turn in range(-2, rounds):
                order = variants[:]
                rng.shuffle(order)
                for variant,binary in order:
                    args = [binary, "--require-no-new-privs", "--metadata", metadata, "--proc-root", proc, "--cgroup-root", cgroup]
                    t, c = perf_counter_ns(), cpu_ns()
                    run = subprocess.run(args, input=req, capture_output=True, timeout=5, check=False)
                    elapsed, used = perf_counter_ns()-t, cpu_ns()-c
                    if run.returncode:
                        raise SystemExit(f"{label}/{variant}: helper refused ({run.returncode}); verify the required unprivileged environment")
                    obs = json.loads(run.stdout)
                    att = json.loads(run.stderr.splitlines()[0])["attestation"]
                    if not (att["no_new_privs"] and att["euid"] != 0 and att["fds"] == [0,1,2] and set(att["caps"].values()) == {"0"}):
                        raise SystemExit("helper runtime did not meet ordinary-user attestation")
                    if not obs["associations"] or len(obs["associations"])+len(obs["errors"]) != keys:
                        raise SystemExit("not all requested keys received corresponding outcomes")
                    pair = run.stdout,run.stderr
                    if expected is None:
                        expected = pair
                    if pair != expected:
                        raise SystemExit(f"{label}/{variant}: operational stdout or stderr changed")
                    if turn >= 0:
                        yield {"case":label,"round":turn,"variant":variant,"wall_ns":elapsed,"child_cpu_ns":used,
                               "kept":len(obs["associations"]),"errors":len(obs["errors"]),"metadata_bytes":len(meta),
                               "wire":len(run.stdout),"stdout_sha256":hashlib.sha256(run.stdout).hexdigest(),
                               "stderr_sha256":hashlib.sha256(run.stderr).hexdigest()}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline", type=Path)
    p.add_argument("candidate", type=Path)
    p.add_argument("--rounds", type=int, default=31)
    args = p.parse_args()
    for record in compare([("baseline",args.baseline.resolve()),("candidate",args.candidate.resolve())], args.rounds):
        print(json.dumps(record, separators=(",",":")))
