"""AF_ALG skcipher workload mirroring kryprobe-testkit skcipher_roundtrip.

key 16B 0x42, IV 16B 0x11, pt 32B 0xAA, accept per op.
Usage: afalg-cipher.py <enc|dec> <alg> <n>
The dec leg decrypts /tmp/afalg-ct.bin (first enc op's
ciphertext), so an enc run must come first.
"""
import socket
import struct
import sys

ALG_SET_KEY, ALG_SET_IV, ALG_SET_OP = 1, 2, 3
ALG_OP_ENCRYPT, ALG_OP_DECRYPT = 1, 0

which, alg, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
opflag = ALG_OP_ENCRYPT if which == "enc" else ALG_OP_DECRYPT

s = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0)
s.bind(("skcipher", alg))
s.setsockopt(socket.SOL_ALG, ALG_SET_KEY, b"\x42" * 16)
iv = [(socket.SOL_ALG, ALG_SET_IV, struct.pack("I", 16) + b"\x11" * 16)]
opc = [(socket.SOL_ALG, ALG_SET_OP, struct.pack("i", opflag))]
pt = b"\xaa" * 32 if which == "enc" else None
done = 0
for _ in range(n):
    o, _ = s.accept()
    o.settimeout(10)
    if which == "enc":
        o.sendmsg([pt], iv + opc)
        out = o.recv(64)
        assert len(out) == 32, (len(out),)
        if done == 0:
            open("/tmp/afalg-ct.bin", "wb").write(out)
    else:
        ct = open("/tmp/afalg-ct.bin", "rb").read()
        o.sendmsg([ct], iv + opc)
        out = o.recv(64)
        assert out == b"\xaa" * 32, (len(out),)
    o.close()
    done += 1
print(f"{which} done: {done}")
