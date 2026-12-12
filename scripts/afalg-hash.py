#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""AF_ALG hash workload mirroring kryprobe-testkit hash_digest (single-shot).

One op socket, N x (send 64B 0xAA + read digest). Ground truth comes
from ftrace on the same guest, not from this script's count.
Usage: afalg-hash.py <alg> <n> (a lone <n> means sha256).
"""
import socket
import sys

alg = sys.argv[1] if len(sys.argv) > 2 else "sha256"
n = int(sys.argv[2]) if len(sys.argv) > 2 else int(sys.argv[1])

s = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0)
s.bind(("hash", alg))
op, _ = s.accept()
data = b"\xaa" * 64
digests = 0
dlen = 0
for _ in range(n):
    sent = op.send(data)
    assert sent == len(data), (sent,)
    out = op.recv(128)
    assert len(out) > 0
    dlen = len(out)
    digests += 1
print(f"digests done: {digests} len={dlen}")
