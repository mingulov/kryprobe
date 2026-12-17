# SPDX-License-Identifier: GPL-3.0-or-later
import base64
import importlib.util
import json
import unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location("earlydiag",Path(__file__).resolve().parents[2]/"packaging/release/el9-kernel/diagnostics.py")
d=importlib.util.module_from_spec(spec); spec.loader.exec_module(d)
def enc(label,source):
    return b"KQ:"+label+b"="+base64.b64encode(source)
class DiagnosticTests(unittest.TestCase):
    def test_narrow(self):
        stderr=b'kryprobe: readiness state=attaching\nkryprobe: not live: canary_attach_shortfall:hook=crypto_ahash_final,bucket=darkened\nprog load failed at kcrypto_ahashfinal: errno 22: arbitrary-private-token; invalid bpf_context access off=24 size=8\n'
        receipt=json.dumps({"readiness":{"canary_seen":"32","failure_reason":"canary_timeout:seen=32,elapsed_ms=31","OTHER":"never-publish"}}).encode()
        got=d.summarize(b'\n'.join([enc(b'stderr',stderr),enc(b'refusal',receipt),b'KQ:live=4']))
        for desired in ("stage=attaching","canary_attach_shortfall","hook=crypto_ahash_final","hook=kcrypto_ahashfinal",
                    "errno=22","off=24","size=8","canary_timeout","seen=32","receipt.canary_seen=32","live=4"):
            self.assertIn(desired,got)
        self.assertNotIn("never-publish","|".join(got));self.assertNotIn("arbitrary-private","|".join(got))
    def test_no_raw_console_or_substituted_hook(self):
        self.assertEqual(d.summarize(b'private raw text\nKQ:stderr=!bad!'),["malformed-stderr"])
        self.assertEqual(d.summarize(enc(b'stderr',b"hook=not_kcrypto_ahashfinal")),["no-classified-reason"])
    def test_phase_errno_belongs_to_exact_point_not_next_field(self):
        source = (b"kcrypto_no_point_attached: 5 points: "
                  b"kcrypto_ahash=unsupported:prog load refused: errno 13; class=context-layout, "
                  b"kcrypto_destroy=loaded+attach-failed:link create failed at fexit_link: errno 22, "
                  b"kcrypto_rngreset=missing, kcrypto_ahashinit=incompatible:some-private-string, "
                  b"kcrypto_ahashfinal=unsupported:prog load refused: errno 7")
        got = d.summarize(enc(b"stderr",source))
        self.assertIn("point=kcrypto_ahash:load-refused:errno=13",got)
        self.assertIn("point=kcrypto_ahash:load-class=context-layout",got)
        self.assertIn("point=kcrypto_destroy:attach-refused:errno=22",got)
        self.assertIn("point=kcrypto_rngreset:missing",got)
        self.assertIn("point=kcrypto_ahashinit:incompatible",got)
        self.assertIn("point=kcrypto_ahashfinal:load-refused:errno=7",got)
        self.assertFalse(any("private" in item or "kcrypto_ahash:load-refused:errno=22" in item for item in got))
    def test_unknown_or_unrecognized_detail_cannot_borrow_neighbor_errno(self):
        got=d.summarize(enc(b"stderr", b"kcrypto_ahash=unsupported:custom text, unknown=unsupported:prog load refused: errno 99, kcrypto_ahashfinal=missing"))
        self.assertIn("point=kcrypto_ahash:unsupported",got)
        self.assertFalse(any(x.startswith("point=unknown:") or x.startswith("point=kcrypto_ahash:load-refused") for x in got))
