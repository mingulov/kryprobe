#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Native CI qualification in disposable, isolated network namespaces.

Never run against a preexisting network: no external endpoint, payload capture,
ftrace reconfiguration, persistent pin or key material from an installation.
nft counts only local UDP ports; there is no packet logging or payload matching.
"""
import argparse
import base64
import contextlib
import hashlib
import json
import os
import re
from pathlib import Path
import selectors
import signal
import socket
import subprocess
import time

POINTS = ("chacha20poly1305_encrypt_sg_inplace", "chacha20poly1305_decrypt_sg_inplace")


def command(*argv, stdin=None):
    r = subprocess.run(argv, input=stdin, text=True, capture_output=True, timeout=15,
                       env={**os.environ, "LC_ALL": "C"})
    if r.returncode:
        raise RuntimeError(f"{argv[0]} exited {r.returncode}: {r.stderr[:500]}")
    return r.stdout


@contextlib.contextmanager
def peer():
    parent_net = os.stat("/proc/self/ns/net").st_ino
    with subprocess.Popen(["unshare", "--net", "--", "sleep", "90"]) as proc:
        try:
            until = time.monotonic() + 3
            while os.stat(f"/proc/{proc.pid}/ns/net").st_ino == parent_net:
                if proc.poll() is not None or time.monotonic() > until:
                    raise RuntimeError("isolated peer namespace unavailable")
                time.sleep(0.01)
            yield str(proc.pid)
        finally:
            proc.terminate()


def number(direction):
    doc = json.loads(command("nft", "-j", "list", "counter", "inet", "kp31", direction))
    results = [x["counter"]["packets"] for x in doc["nftables"] if "counter" in x]
    assert len(results) == 1
    return results[0]


def expect_directional(rows, independent):
    """Compare ordered fixed entry counts, not their total or average."""
    actual = tuple(n for _, n in rows)
    assert len(actual) == 2 and all(type(n) is int and n >= 0 for n in actual)
    assert actual == tuple(independent), (actual, independent)


def live_programs():
    # Retain only the IDs of this one public fixed sensor, no other program info.
    doc = json.loads(command("bpftool", "-j", "prog", "show"))
    return {p["id"] for p in doc if p.get("name") == "kp_libentry" and p.get("type") == "tracing"}


def observe(binary, seconds, work, *options, stop=False):
    """One capture around work(): (attached functions, functions asked, document)."""
    baseline = live_programs()
    with subprocess.Popen([binary, "library-counts", "--system", "--duration", str(seconds), *options],
                          text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as observer:
        try:
            with selectors.DefaultSelector() as ready:
                ready.register(observer.stderr, selectors.EVENT_READ)
                if not ready.select(timeout=20):
                    raise RuntimeError("no attachment receipt within fixture budget")
                line = observer.stderr.readline().strip()
            receipt = re.fullmatch(r"library-counts: attached (\d+)/(\d+); sample window open", line)
            if not receipt:
                if observer.poll() is None and line:
                    observer.send_signal(signal.SIGTERM)
                out, err = observer.communicate(timeout=3)
                raise AssertionError(f"no qualified witness: {line} {out} {err}")
            work()
            if stop:
                observer.send_signal(signal.SIGTERM)
            out, err = observer.communicate(timeout=seconds + 5)
            assert observer.returncode == (3 if stop else 0), (observer.returncode, out, err)
        finally:
            if observer.poll() is None:
                observer.kill()
    doc = json.loads(out)
    assert doc["interrupted"] is stop and doc["loss_known"] is False
    until = time.monotonic() + 5
    while live_programs() != baseline:
        if time.monotonic() >= until:
            raise AssertionError("fixed sensor still retained after process exit")
        time.sleep(0.05)
    return int(receipt[1]), int(receipt[2]), doc


def sample(binary, seconds, work, *, stop=False):
    attached, asked, doc = observe(binary, seconds, work, stop=stop)
    assert (attached, asked) == (2, 2), (attached, asked, doc)
    assert doc["schema"] == "kryprobe/library-entry-counts/v1"
    assert [p["symbol"] for p in doc["points"]] == list(POINTS)
    assert all(p["state"] == "observed" and type(p["observed_entries"]) is int
               and 0 <= p["attach_us"][0] <= p["attach_us"][1] <= p["sample_us"][0] <= p["sample_us"][1]
               for p in doc["points"]), doc
    return [(p["btf_owner"], p["observed_entries"]) for p in doc["points"]]


def sample_all(binary, seconds, work):
    """The full set: observed entries by function, and the absent functions."""
    attached, asked, doc = observe(binary, seconds, work, "--all")
    assert doc["schema"] == "kryprobe/library-entry-counts/v2"
    assert len(doc["points"]) == asked == len({p["symbol"] for p in doc["points"]})
    entries = {p["symbol"]: p["observed_entries"] for p in doc["points"] if p["state"] == "observed"}
    absent = [p["symbol"] for p in doc["points"] if p["state"] == "not_in_base_or_loaded_library_btf"]
    # Exit 0 was checked: every function is counted or absent, none refused.
    assert len(entries) == attached and attached + len(absent) == asked, doc
    return entries, absent


def expect_handshake(entries):
    """One WireGuard handshake is fixed by the protocol: the initiation seals
    the static key and the timestamp, the response seals an empty payload, and
    the peer opens all three. None of it uses the scatterlist functions, which
    carry the ping and its reply."""
    exact = {"chacha20poly1305_encrypt": 3, "chacha20poly1305_decrypt": 3, POINTS[0]: 2, POINTS[1]: 2}
    actual = {name: entries.get(name) for name in exact}
    assert actual == exact, (actual, exact)
    assert entries.get("blake2s_final", 0) > 0, "handshake hashing not observed"


def api_only_sha():
    # Independent registered Crypto API work, NOT a direct ChaCha library call.
    msg = b"public KryProbe fixture"
    with socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0) as s:
        s.bind(("hash", "sha256"))
        for _ in range(96):
            with s.accept()[0] as op:
                op.sendall(msg)
                assert op.recv(32) == hashlib.sha256(msg).digest()


def main(binary):
    if os.getuid() != 0 or os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise SystemExit("requires a NEW disposable network namespace; refusing host network")
    links = json.loads(command("ip", "-j", "link", "show"))
    if len(links) != 1 or links[0].get("ifname") != "lo" or "UP" in links[0].get("flags", []):
        raise SystemExit("requires a pristine network namespace with only a down loopback")
    if json.loads(command("ip", "-j", "route", "show", "table", "main")):
        raise SystemExit("refusing a namespace with existing routes")
    command("ip", "link", "set", "lo", "up")
    with peer() as a, peer() as b:
        peers = [("kp31a", a, "192.0.2.1", 50131), ("kp31b", b, "192.0.2.2", 50132)]
        # Deliberately PUBLIC known fixture bytes, never a deployment key. These
        # interfaces only see UDP loopback in their isolated birth namespace.
        keys = [base64.b64encode(bytes(range(start, start+32))).decode()+"\n" for start in [0, 32]]
        pub = [command("wg", "pubkey", stdin=k).strip() for k in keys]
        for i, (dev, pid, addr, port) in enumerate(peers):
            other = peers[1-i]
            command("ip", "link", "add", dev, "type", "wireguard")
            command("wg", "set", dev, "private-key", "/dev/stdin", "listen-port", str(port),
                    "peer", pub[1-i], "allowed-ips", other[2]+"/32", "endpoint", "127.0.0.1:"+str(other[3]),
                    stdin=keys[i])
            command("ip", "link", "set", dev, "netns", pid)
            ns = ["nsenter", "-t", pid, "-n", "--"]
            command(*ns, "ip", "addr", "add", addr+"/30", "dev", dev)
            command(*ns, "ip", "link", "set", dev, "up")
            command(*ns, "ip", "link", "set", "lo", "up")
        # Controls are sequential; the machine is a fresh hosted native runner.
        zero = sample(binary, 2, api_only_sha)
        assert [x[1] for x in zero] == [0,0], ("non-quiescent negative control",zero)
        ping = ["nsenter", "-t", a, "-n", "--", "ping", "-4", "-n", "-q", "-i", "0.02", "-w", "3"]
        def exchange(count):
            summary = command(*ping, "-c", str(count), peers[1][2])
            assert re.search(rf"^{count} packets transmitted, {count} (?:packets )?received, 0% packet loss",
                             summary, re.MULTILINE), "incomplete independent ICMP control"

        # The kernel hashes every BPF program it loads: a capture that counts
        # its own start shows one entry per function attached later. Another
        # program loading in this short window would only add a few.
        quiet, _ = sample_all(binary, 1, lambda: None)
        own = {k: v for k, v in quiet.items() if k in ("sha1", "sha1_init", "sha256") and v > 3}
        assert not own, ("capture counts its own program loads", own)
        # Establishes the session outside the two-function windows below.
        handshake, absent = sample_all(binary, 4, lambda: exchange(1))
        expect_handshake(handshake)
        command("nft","-f","-",stdin="""
table inet kp31 {
    counter sent { }
    counter received { }
    chain output { type filter hook output priority 0; policy accept; oifname "lo" udp dport { 50131, 50132 } counter name sent; }
    chain input { type filter hook input priority 0; policy accept; iifname "lo" udp dport { 50131, 50132 } counter name received; }
}
""")
        n = 24
        before = [number("sent"),number("received")]
        observed = sample(binary,3,lambda:exchange(n))
        delta = [number(k)-v for k,v in zip(("sent","received"),before,strict=True)]
        assert delta == [2*n,2*n], ("UDP control not exact/quiescent",delta)
        expect_directional(observed,delta)
        # A symmetric ping alone would accept swapped/aliased event-counter
        # streams. Drop ONLY selected local WireGuard outer UDP frames here,
        # AFTER the existing output counter but BEFORE loopback delivery to
        # the peer. No packet contents, captures or unrelated host networks.
        command("nft","-f","-",stdin="""
add counter inet kp31 dropped
add chain inet kp31 undelivered { type filter hook output priority 10; policy accept; }
add rule inet kp31 undelivered oifname "lo" udp dport 50132 counter name dropped drop
""")
        count = 7
        initial = [number(k) for k in ("sent","received","dropped")]
        def one_way():
            # A tiny fixed benign payload on a disposable RFC 5737 inner address.
            # A closed remote port cannot elicit a reply: no outer frame arrives.
            command("nsenter","-t",a,"-n","--","python3","-c",
                "import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
                "peer=(sys.argv[1],32131); assert all(s.sendto(b'k',peer)==1 for _ in range(7))",
                peers[1][2])
            deadline = time.monotonic()+1.5
            while number("dropped")-initial[2] < count:
                if time.monotonic() >= deadline:
                    raise AssertionError("isolated transport not drained during observation")
                time.sleep(0.02)
        asymmetric = sample(binary,3,one_way)
        direction = [number(k)-prior for k,prior in zip(("sent","received","dropped"),initial,strict=True)]
        assert direction == [count,0,count], ("not the isolated seven-drop trace",direction)
        expect_directional(asymmetric,direction[:2])
        command("nft","flush","chain","inet","kp31","undelivered")
        command("nft","delete","chain","inet","kp31","undelivered")
        short = sample(binary,15,lambda:None,stop=True)
        assert [x[1] for x in short] == [0,0], ("interrupted quiet control",short)
        print(json.dumps({"runner_kernel":os.uname().release,"negative_api_digests":96,
              "quiet_library_entries":zero,"handshake_entries":{k:v for k,v in handshake.items() if v},
              "absent_functions":absent,"ping_echoes":n,"udp_sent_received":delta,
              "positive_library_entries":observed,"asymmetric_encrypted_received_dropped":direction,
              "asymmetric_library_entries":asymmetric,"interrupted_entries":short,
              "post_exit_program_set_restored":True},sort_keys=True))


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary",type=Path)
    main(str(parser.parse_args().binary.resolve(strict=True)))
