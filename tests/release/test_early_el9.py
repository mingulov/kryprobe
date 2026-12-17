# SPDX-License-Identifier: GPL-3.0-or-later
# Synthetic host-side controls only. No provider run or application traffic.
import base64
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
p = ROOT/"packaging/release/el9-kernel/qualify.py"
spec = importlib.util.spec_from_file_location("qualify", p)
qa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qa)
D = json.loads((ROOT/"tests/fixtures/p2g/p2g-integrity.json").read_text())
D["session"]["kernel_identity"] = qa.KREL
R = {"readiness": {"session_id": D["session"]["session_id"],"live_since_ns":"2000000000","scope":"all-session"}, "excluded_selftest":{"excluded_calls":32,"excluded_rows":1,"visible_who_calls":2008,"raw_who_calls":2040}}
R["observations"] = [{"backend_payload": {"row": "who", "key_hash": int(D["rows"][1]["kh"]),
                                          "tgid": D["rows"][1]["tgid"], "calls": 2008}}]
witness=copy.deepcopy(D["rows"][0]);witness.update(phase="measured",tgid=1717,calls="7",kh="9393");D["rows"].append(witness)
R["observations"].append({"backend_payload":{"row":"who","key_hash":9393,"tgid":1717,"calls":7}})
for name in ("raw_who_calls","visible_who_calls"):R["excluded_selftest"][name]+=7
def transcript(session=D, report=R, replay=None, live=0, release=None):
    def blob(value):
        return base64.b64encode(json.dumps(value).encode()).decode()
    return (f"boot\r\nKQ:release={release or qa.KREL}\r\nKQ:live={live}\r\nKQ:witness=1717\r\nKQ:session={blob(session)}\r\nKQ:render={blob(report)}\r\nKQ:replay={blob(session if replay is None else replay)}\r\nKQ:replay_exit=0\r\nKQ:done=1\r\n").encode()

class ReceiptTests(unittest.TestCase):
    def test_preselected_kernel_binds_both_boot_marker_and_session_identity(self):
        later="5.14.0-284.11.1.el9_2.x86_64"
        s=copy.deepcopy(D);s["session"]["kernel_identity"]=later
        self.assertEqual(qa.verify(transcript(s,release=later), later)["kernel"],later)
        for data, expected in [(transcript(),later),(transcript(s,release=later),qa.KREL),
                               (transcript(s,release=qa.KREL),qa.KREL),
                               (transcript(s,release=later),"5.14")]:
            with self.assertRaises(ValueError):
                qa.verify(data,expected)

    def test_both_routes(self):
        for op,schema,opcode in (("digest","v1",5),("final","v2",8)):
            s=copy.deepcopy(D);s["readiness"]["counted_op"]=op;s["schema"]="kryprobe.api-return-session/"+schema;s["rows"][0]["op"]=opcode;s["rows"][-1]["op"]=opcode
            self.assertEqual(qa.verify(transcript(s))["route"],op)
    def test_broken(self):
        cases = [transcript(live=4), transcript(release="5.14"),transcript().replace(b"KQ:done=1",b"KQ:done=0"),transcript()+b"KQ:done=1\n",transcript(replay={})]
        for path,value in [(("readiness","canary_seen"),"31"),(("rows",0,"tgid"),4243),(("rows",0,"calls"),"31"),(("terminal","state"),"failed"),(("readiness","ktot_gap"),"1"),(("readiness","counted_op"),"final"),(("readiness","driven_who_calls"),"31")]:
            s=copy.deepcopy(D); parent=s
            for key in path[:-1]:parent=parent[key]
            parent[path[-1]]=value;cases.append(transcript(s))
        cases.extend([transcript().replace(b"KQ:witness=1717",b"KQ:witness=4242"),transcript().replace(b"KQ:witness=1717",b"KQ:witness=101")])
        bad=copy.deepcopy(R);bad["excluded_selftest"]["raw_who_calls"]+=1;cases.append(transcript(report=bad))
        for field, value in (("tgid",4242),("key_hash",7),("calls",32)):
            bad=copy.deepcopy(R)
            bad["observations"][0]["backend_payload"][field] = value
            cases.append(transcript(report=bad))
        dup=copy.deepcopy(R);dup["observations"].append(copy.deepcopy(dup["observations"][0]));cases.append(transcript(report=dup))
        mixed=copy.deepcopy(D); last=mixed["rows"][-1];last["calls"]="6";parallel=copy.deepcopy(last);parallel["op"]=8;parallel["calls"]="1";mixed["rows"].append(parallel)
        cases.append(transcript(mixed))
        for bad in cases:
            with self.subTest(bad=bad[-30:]),self.assertRaises(ValueError):qa.verify(bad)

if __name__ == "__main__":unittest.main()
