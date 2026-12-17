#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent offline judge of a no-network QEMU guest's synthetic capture.
No guest output or package is trusted as a command. Synthetic rows may contain
process metadata, but only the compact numeric verdict below is printed.
"""
import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

KREL = "5.14.0-70.13.1.el9_0.x86_64"
# Fixture selection only, never a kernel-version rule inside the product.
PINS = {
    "9.0": (KREL, "d54025b85466fd10f96238ce647b5f51575d7167e5cdb76c25e58378ceb2b39d"),
    "9.2": ("5.14.0-284.11.1.el9_2.x86_64", "4560e75420f93896b9dc651ededd71ff9075ec33633694b96df61e9385181da3"),
}
MAX_LOG = 4 << 20

def need(condition, message):
    if not condition:
        raise ValueError(message)

def _object(pairs):
    result = {}
    for key,val in pairs:
        need(key not in result, "duplicate JSON key")
        result[key] = val
    return result

def verify(transcript, expected_kernel=KREL):
    need(expected_kernel in {release for release,_ in PINS.values()}, "unregistered control kernel")
    need(len(transcript) <= MAX_LOG, "oversize transcript")
    data = {}
    for line in transcript.splitlines():
        if line.startswith(b"KQ:"):
            key, sep, val = line[3:].partition(b"=")
            need(sep and key not in data, "duplicate/malformed guest marker")
            data[key] = val
    need(data.get(b"release") == expected_kernel.encode(), "wrong or missing native kernel")
    need(data.get(b"live") in (b"0", b"3"), "readiness refused or guest incomplete")
    need(data.get(b"replay_exit") == b"0", "saved session failed independent replay")
    need(data.get(b"done") == b"1", "guest did not complete")
    def obj(key):
        if key not in data:
            raise ValueError("guest omitted a receipt")
        try:
            return json.loads(base64.b64decode(data[key],validate=True), object_pairs_hook=_object)
        except (UnicodeError,ValueError) as e:
            raise ValueError("invalid guest receipt") from e

    s,r,rr = map(obj,(b"session",b"render",b"replay"))
    try:
        ready=s["readiness"]; op=ready["counted_op"]
        need(op in ("digest","final"),"unknown native completion")
        seq={"digest":("v1",5),"final":("v2",8)}
        version,opcode=seq[op]
        need(s["schema"]=="kryprobe.api-return-session/"+version,"native operation/schema mismatch")
        need(s["session"]["kernel_identity"]==expected_kernel and rr==s,"kernel/replay mismatch")
        need(ready["attach_coverage"]=="complete" and ready["failure_reason"] is None and
             ready["live_since_ns"] and ready["counted_family"]=="ahash" and
             ready["counted_algorithm"]=="sha256" and ready["canary_expected"]==32 and
             ready["canary_seen"]=="32","native readiness not established")
        need(ready["ktot_gap"]=="0" and ready["driven_agg_calls"]==ready["driven_who_calls"] and
             int(ready["driven_who_calls"])>=32,"capture lacks reconciled route counters")
        need(s["terminal"]["state"]=="complete" and s["terminal"]["stop_reason"] is None,
             "incomplete terminal capture")
        need(int(ready["live_since_ns"]) > 0, "no positive live boundary")
        who = [x for x in s["rows"] if x["phase"]=="pre_live" and x["tgid"]==ready["capture_tgid"]
               and x["family"]==3 and x["algorithm"]=="sha256" and x["op"] in (5,8)]
        need(all(x["op"]==opcode and x["result"]==0 for x in who) and
             sum(int(x["calls"]) for x in who)==32,"mixed or uncorroborated completion rows")
        need(r["readiness"]=={"session_id":s["session"]["session_id"],
                              "live_since_ns":ready["live_since_ns"],"scope":"all-session"},
             "render belongs to a different session")
        # Independent partition from the preserved phase rows. A matching
        # scalar can hide deletion of the wrong process's equal-count row.
        raw, pre, measured = {}, {}, {}
        for row in s["rows"]:
            key = (int(row["kh"]), row["tgid"])
            count = int(row["calls"])
            need(count > 0 and row["phase"] in ("pre_live", "measured"),
                 "unclassified raw who row")
            raw[key] = raw.get(key, 0) + count
            side = pre if row["phase"] == "pre_live" else measured
            side[key] = side.get(key, 0) + count
        excluded = {key for key in raw if key[1] == ready["capture_tgid"]
                    and pre.get(key, 0) > 0 and measured.get(key, 0) == 0}
        expected_visible = {key: count for key, count in raw.items() if key not in excluded}
        visible = {}
        for item in r["observations"]:
            payload = item["backend_payload"]
            if isinstance(payload, dict) and payload.get("row") == "who":
                key = (payload["key_hash"], payload["tgid"])
                calls = payload["calls"]
                need(type(calls) is int and calls >= 0, "invalid visible who count")
                need(key not in visible, "duplicate visible who row")
                visible[key] = calls
        need(visible == expected_visible, "filtered the wrong key/count")
        # A comparison of an empty measured partition would be vacuous. Seven
        # known single-shot digests ran under a different process after ready.
        witness=int(data.get(b"witness", b"-1"))
        need(witness>0 and witness!=ready["capture_tgid"], "missing independent workload")
        measured_sha=[x for x in s["rows"] if x["phase"]=="measured" and x["tgid"]==witness
                      and x["family"]==3 and x["algorithm"]=="sha256" and x["op"] in (5,8)]
        need(measured_sha and all(x["op"]==opcode and x["result"]==0 for x in measured_sha) and
             sum(int(x["calls"]) for x in measured_sha)==7, "external SHA-256 workload not preserved")
        e=r["excluded_selftest"]
        need(e == {"excluded_rows": len(excluded), "excluded_calls": sum(raw[k] for k in excluded),
                   "raw_who_calls": sum(raw.values()), "visible_who_calls": sum(visible.values())}
             and e["excluded_calls"] >= 32, "filter accounting failure")
    except (KeyError,TypeError) as ex:
        raise ValueError("missing/invalid receipt field") from ex
    return {"kernel":expected_kernel,"route":op,"pre_live_own_sha256_completions":32,
            "independent_measured_sha256_completions":7,"excluded_rows":e["excluded_rows"],"excluded_calls":e["excluded_calls"],
            "live_report_status":("complete" if data[b"live"]==b"0" else "partial"),
            "session_replay":"complete","transcript_sha256":hashlib.sha256(transcript).hexdigest()}

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stream", choices=PINS, required=True)
    source=parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--print-pin", action="store_true")
    source.add_argument("--console", type=Path)
    o=parser.parse_args()
    kernel,digest=PINS[o.stream]
    if o.print_pin:
        print(kernel, digest)
    else:
        try:
            with o.console.open("rb") as f:
                print(json.dumps(verify(f.read(MAX_LOG+1), kernel),sort_keys=True))
        except ValueError as e:
            sys.exit(f"not qualified: {e}")
