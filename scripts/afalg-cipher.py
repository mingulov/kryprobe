#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""AF_ALG skcipher workload mirroring kryprobe-testkit skcipher_roundtrip.

key 16B 0x42, IV 16B 0x11, pt 32B 0xAA, accept per op.
Usage:
  afalg-cipher.py enc <alg> <n> [<ctdir>]
  afalg-cipher.py dec <alg> <n> <ctdir>
The enc leg writes the first op's 32B ciphertext to <ctdir>/ct.bin
(exclusive create, 0600); it makes a private temp dir when <ctdir>
is omitted and prints it. The dec leg reads that file once (must
be exactly 32B) and decrypts it back N times, asserting the
32B 0xAA plaintext each time. Remove the ct dir when done.
"""
import os
import socket
import stat
import struct
import sys
import tempfile

ALG_SET_KEY, ALG_SET_IV, ALG_SET_OP = 1, 2, 3
ALG_OP_ENCRYPT, ALG_OP_DECRYPT = 1, 0

which, alg, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
if which not in ("enc", "dec"):
    raise SystemExit(f"verb must be enc or dec, got {which!r}")
opflag = ALG_OP_ENCRYPT if which == "enc" else ALG_OP_DECRYPT

if which == "enc":
    if len(sys.argv) > 4:
        ctdir = sys.argv[4]
        if not os.path.isdir(ctdir):
            raise SystemExit(f"not a directory: {ctdir}")
    else:
        ctdir = tempfile.mkdtemp(prefix="afalg-ct-")
    ctpath = os.path.join(ctdir, "ct.bin")
    print(f"ctdir: {ctdir}", flush=True)
else:
    if len(sys.argv) <= 4:
        raise SystemExit("dec needs the enc run's <ctdir>")
    if not os.path.isdir(sys.argv[4]):
        raise SystemExit(f"not a directory: {sys.argv[4]}")
    ctpath = os.path.join(sys.argv[4], "ct.bin")
    # No symlink follow, no FIFO hang (O_NONBLOCK + regular-file
    # check), no unbounded read: at most 33 bytes, exactly 32 wanted.
    try:
        fd = os.open(ctpath, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise SystemExit(f"cannot open ciphertext file {ctpath}: {e}") from None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise SystemExit(f"not a regular file: {ctpath}")
        ct = f.read(33)
    if len(ct) != 32:
        raise SystemExit(f"bad ciphertext file {ctpath}: {len(ct)} bytes")

s = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0)
s.bind(("skcipher", alg))
s.setsockopt(socket.SOL_ALG, ALG_SET_KEY, b"\x42" * 16)
iv = [(socket.SOL_ALG, ALG_SET_IV, struct.pack("I", 16) + b"\x11" * 16)]
opc = [(socket.SOL_ALG, ALG_SET_OP, struct.pack("i", opflag))]
pt = b"\xaa" * 32
done = 0
for _ in range(n):
    o, _ = s.accept()
    o.settimeout(10)
    if which == "enc":
        o.sendmsg([pt], iv + opc)
        out = o.recv(64)
        assert len(out) == 32, (len(out),)
        if done == 0:
            fd = os.open(ctpath, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(out)
    else:
        o.sendmsg([ct], iv + opc)
        out = o.recv(64)
        assert out == pt, (len(out),)
    o.close()
    done += 1
print(f"{which} done: {done}")
