# SPDX-License-Identifier: GPL-3.0-or-later
"""Only fixed vocabulary and bounded numerics may leave this diskless test guest."""
import base64
import json
import re
import sys
from pathlib import Path

STAGES = ("resolving","attaching","canary","live")
REASONS = tuple(("canary_"+r) for r in ("attach_shortfall","shape_final","wrong_family","issuance_failed",
    "loss","timeout","undercount","overcount","error_rows","inconsistent_native_completion","alg_refused",
    "snapshot","interrupted")) + tuple(("kcrypto_"+r) for r in ("load","resolve","no_point_attached",
    "attach_setup","session_busy","resolved_gate_unattached"))+("kcrypto configure","kcrypto object",
    "kcrypto detect","kcrypto attach","map create failed","prog load failed","session requires",
    "Permission denied","Invalid argument","Operation not permitted","cannot allocate memory","not supported",
    "Unknown BTF","no route","Kernel panic","unbounded memory access","invalid bpf_context access",
    "invalid mem access","unbounded min value","unbounded max value","invalid indirect read",
    "invalid read from stack","invalid access to map value","back-edge","infinite loop","too many states",
    "unsized register","type=scalar expected","misaligned access","invalid size","unknown func",
    "processed 1000001 insns","R0 !read_ok","arg#","incompatible","darkened","unsupported",
    "context capacity","map lookup","missing")
HOOKS=("unknown","crypto_ahash_digest","crypto_ahash_final","crypto_ahash_finup","crypto_ahash_init",
    "crypto_ahash_update","crypto_shash_final","crypto_shash_update","crypto_shash_digest","crypto_shash_finup",
    *("kcrypto_"+s for s in ("alloc","destroy","skenc","skdec","aeadenc","aeaddec","ahash",
    "shash","finup","ahashfinal","ahashfinup","ahashinit","shashupdate","shashfinal","ahashupdate",
    "akcipherenc","akcipherdec","rngreset","setkey_sk","setkey_aead","aeadenc_len","aeaddec_len")))
FIELDS=("seen","expected","elapsed_ms","digest","final","count","n","errno","ring_drops","who_drops",
    "qskip","overflow","ctx_overflow","attached","insns","off","size","imm")
# Accept only the product's configured_point summary grammar.  A detail can
# contain arbitrary text: never copy it or borrow an errno from another point.
POINT = re.compile(r"(?<![a-zA-Z0-9_])(?P<name>kcrypto_[a-z0-9_]+)=(?P<state>loaded\+attach-failed|loaded\+unattached|loaded\+attached|unsupported|incompatible|missing)\b(?P<detail>[^,\n]*)")
POINT_ERRNOS = {
    "unsupported": ("load-refused", re.compile(r"^:prog load refused: errno ([0-9]{1,4})\b")),
    "loaded+attach-failed": ("attach-refused", re.compile(r"^:link create failed at fexit_link: errno ([0-9]{1,4})\b")),
}

def summarized_points(line):
    for match in POINT.finditer(line):
        name, state, detail = match.group("name", "state", "detail")
        if name not in HOOKS:
            continue
        if state in POINT_ERRNOS:
            label, grammar = POINT_ERRNOS[state]
            errno = grammar.match(detail)
            if errno:
                yield f"point={name}:{label}:errno={int(errno[1])}"
                if state == "unsupported":
                    classification = re.match(r"; class=(context-layout|instruction-limit|helper-unavailable)\b", detail[errno.end():])
                    if classification:
                        yield f"point={name}:load-class={classification[1]}"
                continue
        yield f"point={name}:{state}"

def summarize(data):
    out=set(); text=[]
    for line in data.splitlines():
        for label in ("live","replay_exit","done"):
            m=re.fullmatch(rb"KQ:"+label.encode()+rb"=(\d{1,3})",line)
            if m: out.add(f"{label}={int(m[1])}")
        if line.startswith(b"KQ:stderr="):
            try: text.extend(base64.b64decode(line[10:],validate=True).decode(errors="replace").splitlines())
            except ValueError: out.add("malformed-stderr")
        if line.startswith(b"KQ:refusal="):
            try:
                obj=json.loads(base64.b64decode(line[11:],validate=True))
                r=obj.get("readiness",{});reason=r.get("failure_reason")
                if isinstance(reason,str):text.append(reason)
                for name in ("canary_seen","canary_expected","ktot_gap","driven_agg_calls","driven_who_calls","foreign_error_rows"):
                    v=str(r.get(name))
                    if re.fullmatch(r"[0-9]{1,20}",v):out.add(f"receipt.{name}={int(v)}")
            except (AttributeError,ValueError,TypeError):out.add("malformed-refusal")
        # The guest kernel itself can print a panic prior to /init.
        if b"kernel panic" in line.lower() and not line.startswith(b"KQ:"):out.add("Kernel panic")
    for line in text:
        out.update(summarized_points(line))
        for stage in STAGES:
            if "readiness state="+stage in line:out.add("stage="+stage)
        for s in REASONS:
            if s.lower() in line.lower():out.add(s)
        for h in HOOKS:
            if re.search(r"(?<![a-z_])"+h+r"(?![a-z_])",line):out.add("hook="+h)
        for field in FIELDS:
            for m in re.finditer(r"(?<![a-z_])"+field+r'(?:[= :]+|":)\s*(-?[0-9]{1,20})(?![0-9])',line):
                out.add(f"{field}={int(m[1])}")
    return sorted(out) or ["no-classified-reason"]
if __name__=="__main__":
    p=Path(sys.argv[1])
    if p.is_file():
        with p.open("rb") as f: print("guest diagnostics:",", ".join(summarize(f.read(4<<20))),file=sys.stderr)
