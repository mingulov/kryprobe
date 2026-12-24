#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Interval captures, SIGTERM and the capture window on a real kernel.

Needs root. The load is AF_ALG work on fixed public bytes, and packets between
two network namespaces that end with the test. Files are written to a private
temporary directory, and nothing outside it changes.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import pty
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time

SOL_ALG, SET_KEY, SET_IV, SET_OP = 279, 1, 2, 3
BYTES = 64


def encrypt(times, pause, key=16, algorithm="cbc(aes)"):
    """Exactly `times` calls of crypto_skcipher_encrypt, 64 bytes each. `key` is
    a key, or the length of one."""
    with socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0) as tfm:
        tfm.bind(("skcipher", algorithm))
        tfm.setsockopt(SOL_ALG, SET_KEY, bytes(key))
        control = [(SOL_ALG, SET_OP, struct.pack("=I", 1)),
                   (SOL_ALG, SET_IV, struct.pack("=I", 16) + bytes(16))]
        with tfm.accept()[0] as op:
            op.settimeout(30)
            for _ in range(times):
                op.sendmsg([bytes(BYTES)], control)
                assert len(op.recv(4096)) == BYTES
                time.sleep(pause)


def load(times, pause):
    """The same in a process of its own; returns its PID."""
    pid = os.fork()
    if pid == 0:
        status = 1
        try:
            encrypt(times, pause)
            status = 0
        finally:
            os._exit(status)
    return pid


def finished(pid):
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0, "load failed"


def wait_for(what, condition, seconds=60):
    until = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < until, f"no {what} within {seconds} s"
        time.sleep(0.05)


def stop(process, seconds=60):
    process.send_signal(signal.SIGTERM)
    return process.wait(timeout=seconds)


def captured(binary, directory, seconds, work):
    """Runs `work` during an interval capture. Returns what it returned, the
    exit code of the capture and its records."""
    path = directory / "capture.jsonl"
    with open(directory / "stderr", "wb") as log:
        process = subprocess.Popen(
            [binary, "report", "--interval", str(seconds), "--json", "--out", path],
            stdin=subprocess.DEVNULL, stderr=log)
        try:
            wait_for("start record", lambda: process.poll() is not None
                     or (path.exists() and path.stat().st_size > 0))
            assert process.poll() is None, (directory / "stderr").read_text()
            result = work()
            code = stop(process)
        finally:
            if process.poll() is None:
                process.kill()
    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert records[0]["record"] == "start" and records[-1]["record"] == "end", records[-1]
    return result, code, records


def intervals(binary, directory):
    path = directory / "capture.jsonl"

    def work():
        # One process ends inside the capture, one lives across intervals.
        expected = {load(40, 0.001): 40, load(120, 0.02): 120}
        for pid in expected:
            finished(pid)
        time.sleep(1.5)
        return expected

    expected, code, records = captured(binary, directory, 1, work)
    end, rows = records[-1], [r for r in records if r["record"] == "calls"]
    intervals = [r for r in records if r["record"] == "interval"]
    # Linux before 5.12 does not say how many probe runs it skipped, so no
    # interval can be complete there. An interrupt can call the library while a
    # probe runs, and the kernel skips that call. Nothing else may be missing.
    unknown = tuple(map(int, os.uname().release.split(".")[:2])) < (5, 12)
    loss = [{"reason": "skipped_probes", "count": None}] if unknown else []
    assert all([one for one in r["loss"] if one["reason"] != "skipped_library_probes"] == loss
               for r in intervals), intervals
    incomplete = sum(r["loss"] != [] for r in intervals)
    assert incomplete == sum(not r["complete"] for r in intervals), intervals
    ended = (code, end["reason"], end["incomplete_intervals"], end["unexplained_calls"])
    status = 3 if incomplete else 0
    assert ended == (status, "sigterm", incomplete, 0), (ended, records[-2])
    for pid, calls in expected.items():
        # Before 6.15 one call also enters the inner `__cbc(aes)`.
        mine = [r for r in rows if (r["tgid"], r["algorithm"]) == (pid, "cbc(aes)")
                and r["operation"] == "encrypt"]
        got = (sum(r["calls"] for r in mine), sum(r["bytes"] for r in mine))
        assert got == (calls, calls * BYTES), (pid, got, mine)
        assert {r["origin"] for r in mine} == {"af_alg"}, mine
        facts = {(r["key_bytes"], r["error"]) for r in mine}
        assert facts == {(16, None)}, mine
    assert len({r["seq"] for r in rows if r["tgid"] in expected}) > 1, "one interval only"
    replay = subprocess.run([binary, "report", path], capture_output=True, text=True)
    assert replay.returncode == status, (replay.returncode, replay.stderr)
    return {"intervals": len(intervals), "rows": len(rows)}


def busy_cpus(binary, directory):
    """Three processes on each CPU. When a kernel pauses one of them inside an
    fexit program, the others miss their calls until it goes on."""
    calls = 30_000

    def work():
        loads = [load(calls, 0) for _ in range(3 * os.cpu_count())]
        for pid in loads:
            finished(pid)
        return loads

    loads, _, records = captured(binary, directory, 2, work)
    seen = dict.fromkeys(loads, 0)
    for row in records:
        if row["record"] == "calls" and row["tgid"] in seen and (
                row["algorithm"], row["operation"]) == ("cbc(aes)", "encrypt"):
            seen[row["tgid"]] += row["calls"]
    # An interrupt can call the library while a probe runs. The kernel skips that call.
    lost = sum(loss["count"] or 0 for row in records if row["record"] == "interval"
               for loss in row["loss"] if loss["reason"] != "skipped_library_probes")
    expected, counted = calls * len(loads), sum(seen.values())
    result = {"probes": records[0].get("probes"), "expected": expected, "counted": counted,
              "lost": lost}
    if records[0].get("probes") == "kprobe.session":
        # Linux 7.0 skips 2 or 4 of them in a few of 100 captures, and says so.
        assert lost <= 10, result
    # A missed call is at least counted as such.
    assert counted <= expected <= counted + lost, result
    return result


def one_digest_counts_once(binary, directory):
    """Each key of ESSIV is hashed with `crypto_shash_tfm_digest`. Older kernels
    call `crypto_shash_digest` in it, newer ones do not."""
    keys = 25

    def work():
        with socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0) as tfm:
            try:
                tfm.bind(("skcipher", "essiv(cbc(aes),sha256)"))
            except OSError as error:
                return f"not tested: no ESSIV ({error})"
            for number in range(keys):
                tfm.setsockopt(SOL_ALG, SET_KEY, bytes([number]) * 16)
        return None

    skipped, _, records = captured(binary, directory, 1, work)
    if skipped:
        return skipped
    mine = [r for r in records if r["record"] == "calls" and r["tgid"] == os.getpid()
            and (r["family"], r["operation"]) == ("shash", "digest")]
    got = (sum(r["calls"] for r in mine), sum(r["bytes"] for r in mine))
    assert got == (keys, keys * 16), (got, mine)
    return None


def invented_names_do_not_hide_the_others(binary, directory):
    """Any user can ask AF_ALG for algorithms that do not exist. They must not
    fill the table of algorithms."""
    names = 1500

    # Not one start of `modprobe` for each name. New kernels refuse unknown names
    # before they look for them, unless this is switched off.
    settings = {Path("/proc/sys/kernel/modprobe"): "\n",
                Path("/proc/sys/crypto/af_alg_restrict"): "0\n"}

    def work():
        before = {path: path.read_text() for path in settings if path.exists()}
        for path in before:
            path.write_text(settings[path])
        try:
            for number in range(names):
                with socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0) as tfm:
                    try:
                        tfm.bind(("hash", f"invented{number}"))
                    except FileNotFoundError:
                        pass
        finally:
            for path, text in before.items():
                path.write_text(text)
        encrypt(100, 0)

    _, _, records = captured(binary, directory, 1, work)
    mine = [r for r in records if r["record"] == "calls" and r["tgid"] == os.getpid()]
    of = {}
    for row in mine:
        key = (row["operation"], row["algorithm"].rstrip("0123456789"))
        of[key] = of.get(key, 0) + row["calls"]
    assert of.get(("encrypt", "cbc(aes)")) == 100, of
    assert of.get(("alloc", "invented"), 0) + of.get(("alloc", "(other names)"), 0) == names, of
    rows = sum(row["algorithm"].startswith("invented") for row in mine)
    assert rows <= 130, rows
    return {"rows": rows}


def ip(*arguments, pid=None):
    """Runs `ip` in this network namespace, or in that of a process."""
    enter = ["nsenter", f"--net=/proc/{pid}/ns/net"] if pid else []
    subprocess.run([*enter, "ip", *arguments], check=True, capture_output=True, text=True)


def send_ipsec_packets(times):
    """Sends packets over IPsec to another network namespace. Both ends are new
    and end with this process."""
    sender, receiver = "10.99.0.1", "10.99.0.2"
    # Python has this since 3.12 only.
    if ctypes.CDLL(None, use_errno=True).unshare(0x40000000) != 0:  # CLONE_NEWNET
        raise OSError(ctypes.get_errno(), "cannot make a network namespace")
    peer = subprocess.Popen(["unshare", "--net", "sleep", "60"])
    try:
        wait_for("second network namespace", lambda: os.readlink(f"/proc/{peer.pid}/ns/net")
                 != os.readlink("/proc/self/ns/net"))
        ip("link", "add", "one", "type", "veth", "peer", "name", "two")
        ip("link", "set", "two", "netns", str(peer.pid))
        for pid, name, address, direction in [(None, "one", sender, "out"),
                                              (peer.pid, "two", receiver, "in")]:
            ip("address", "add", f"{address}/24", "dev", name, pid=pid)
            ip("link", "set", name, "up", pid=pid)
            way = ["src", sender, "dst", receiver]
            ip("xfrm", "state", "add", *way, "proto", "esp", "spi", "0x100", "reqid", "1",
               "mode", "transport", "aead", "rfc4106(gcm(aes))", "0x" + "11" * 20, "128", pid=pid)
            ip("xfrm", "policy", "add", *way, "dir", direction, "tmpl", "proto", "esp",
               "reqid", "1", "mode", "transport", pid=pid)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            for _ in range(times):
                udp.sendto(bytes(100), (receiver, 9))
                time.sleep(0.002)
    finally:
        peer.kill()
        peer.wait()


def received_packets_belong_to_nobody(binary, directory):
    """The kernel decrypts a received packet in a softirq, on top of whatever
    runs. That process must not get the calls."""
    packets, log = 200, directory / "skipped"

    def work():
        pid = os.fork()
        if pid == 0:
            status = 1
            try:
                send_ipsec_packets(packets)
                status = 0
            except (OSError, subprocess.CalledProcessError) as error:
                log.write_text(str(error) + str(getattr(error, "stderr", "")))
            finally:
                os._exit(status)
        os.waitpid(pid, 0)
        return pid

    sender, _, records = captured(binary, directory, 1, work)
    if log.exists():
        return "not tested: " + log.read_text().strip()
    calls = {"encrypt": {}, "decrypt": {}}
    for row in records:
        if row["record"] == "calls" and row["algorithm"] == "rfc4106(gcm(aes))" and (
                row["operation"] in calls):
            who = tuple(row[name] for name in ("context", "tgid", "comm", "cgroup_id",
                                               "process_start_ns"))
            of = calls[row["operation"]]
            of[who] = of.get(who, 0) + row["calls"]
    nobody = ("softirq", 0, None, None, None)
    assert calls["decrypt"] == {nobody: packets}, calls
    assert [who[:2] for who in calls["encrypt"]] == [("process", sender)], calls
    assert sum(calls["encrypt"].values()) == packets, calls
    return None


def sigterm_keeps_the_report(binary, directory):
    path = directory / "report.json"
    with open(directory / "stderr", "w+b") as log:
        process = subprocess.Popen(
            [binary, "report", "--system", "--duration", "300", "--format", "json", "--out", path],
            stdin=subprocess.DEVNULL, stderr=log)
        try:
            wait_for("progress line", lambda: process.poll() is not None
                     or b"progress tick=" in (directory / "stderr").read_bytes())
            assert process.poll() is None, (directory / "stderr").read_text()
            code = stop(process)
        finally:
            if process.poll() is None:
                process.kill()
    document = json.loads(path.read_text())
    window = document["capture_window"]
    assert (code, document["verdict"]["interrupted"], window["stop_reason"]) == (3, True, "sigterm"), (
        code, document["verdict"], window)


def a_terminal_does_not_end_the_capture(binary, _directory):
    """In a terminal, standard input and output are the same open file. `watch`
    took "nothing typed" for the end of its input and stopped after a second."""
    main, terminal = pty.openpty()
    written = []

    def read():
        try:
            while data := os.read(main, 65536):
                written.append(data)
        except OSError:
            pass  # The program closed the terminal.

    process = subprocess.Popen([binary, "watch", "--interval", "1"],
                               stdin=terminal, stdout=terminal, stderr=terminal)
    os.close(terminal)
    reader = threading.Thread(target=read)
    reader.start()
    try:
        wait_for("capture", lambda: process.poll() is not None
                 or b"Ctrl-C ends it" in b"".join(written))
        time.sleep(3)
        assert process.poll() is None, b"".join(written).decode(errors="replace")
        process.send_signal(signal.SIGINT)
        # Linux before 5.12 does not say how many calls are missing.
        assert process.wait(timeout=60) in (0, 3), process.returncode
    finally:
        if process.poll() is None:
            process.kill()
        reader.join()
        os.close(main)
    text = b"".join(written).decode(errors="replace")
    assert text.count(" calls") >= 3, text  # A table for each second.


def a_terminal_gets_a_table(binary, _directory):
    """`library-counts` writes JSON for programs and a table for people."""
    main, terminal = pty.openpty()
    command = [binary, "library-counts", "--duration", "1"]
    process = subprocess.Popen(command, stdin=terminal, stdout=terminal, stderr=subprocess.DEVNULL)
    os.close(terminal)
    shown = b""
    try:
        while data := os.read(main, 65536):
            shown += data
    except OSError:
        pass  # The program closed the terminal.
    os.close(main)
    assert process.wait(timeout=60) in (0, 3, 4), process.returncode
    assert shown.startswith(b"Kernel library functions"), shown
    piped = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True)
    assert json.loads(piped.stdout)["points"], piped


def one_command_and_what_differs(binary, directory):
    """`run` shows the command and its children and nobody else, and `diff`
    shows a changed key size."""
    script = Path(__file__).resolve()
    other = load(1_000_000, 0.001)
    files = []
    try:
        for size in (16, 32):
            path = directory / f"run-{size}.jsonl"
            files.append(path)
            done = subprocess.run(
                [binary, "run", "--json", "--out", path, "--", "sh", "-c",
                 'python3 -B "$0" --encrypt "$1" && exit 7', script, str(size)],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
            assert done.returncode == 7, (done.returncode, done.stderr)
            rows = [row for row in map(json.loads, path.read_text().splitlines())
                    if row["record"] == "calls" and not row["inner"]]
            facts = [(r["process"] or r["comm"], r["algorithm"], r["key_bytes"], r["origin"], r["calls"])
                     for r in rows if r["operation"] == "encrypt"]
            assert facts == [("python3", "cbc(aes)", size, "af_alg", 50)], facts
            assert all(row["tgid"] != other for row in rows), rows
    finally:
        os.kill(other, signal.SIGKILL)
        os.waitpid(other, 0)
    done = subprocess.run([binary, "diff", *files], capture_output=True, text=True)
    cells = [line.split()[:4] for line in done.stdout.splitlines() if " encrypt " in line]
    sizes = [(row[1], row[-1]) for row in cells]
    assert sizes == [("cbc(aes)", "128"), ("cbc(aes)", "256")], done.stdout


def key_sizes_of_the_library(binary, directory):
    """The crypto library gets the same keys as the API, which calls it since
    Linux 7.0. Older kernels have rows of the API only."""
    keys = {"xts(aes)": bytes(range(64)), "cbc(aes)": bytes(range(32))}

    def work():
        for algorithm, key in keys.items():
            encrypt(5, 0, key, algorithm)

    _, _, records = captured(binary, directory, 1, work)
    seen = {"calls": {}, "library_calls": {}}
    for row in records:
        if row["record"] in seen and row["comm"] == "python3" and row["algorithm"] in keys:
            sizes = seen[row["record"]].setdefault(row["algorithm"], set())
            if row["operation"] != "alloc":
                sizes.add(row["key_bytes"])
    expected = {algorithm: {len(key)} for algorithm, key in keys.items()}
    assert seen["calls"] == expected, seen
    library = seen["library_calls"]
    assert all(sizes == expected[algorithm] for algorithm, sizes in library.items()), seen
    return {"in the library": sorted(library)}


def a_late_module_is_a_loss(binary, directory):
    """Nobody saw the first calls of a module that is loaded while KryProbe
    runs, however short the capture is."""
    def can_come(name):
        known = subprocess.run(["modprobe", "--dry-run", name], capture_output=True)
        return known.returncode == 0 and not Path("/sys/module", name).exists()

    # Both have the same functions in all kernels.
    module = next(filter(can_come, ["libarc4", "libdes"]), None)
    if module is None:
        return "not tested: this kernel has no such module that is not loaded"
    try:
        _, code, records = captured(
            binary, directory, 100, lambda: subprocess.run(["modprobe", module], check=True))
    finally:
        subprocess.run(["modprobe", "--remove", module])
    loss = [loss["reason"] for row in records if row["record"] == "interval"
            for loss in row["loss"]]
    assert "hooks_not_attached" in loss and code == 3, (module, code, loss)
    return module


def the_window_is_what_was_asked(binary, directory):
    """Hooks take seconds to attach; that time is announced, and it is not
    part of the capture."""
    path = directory / "report.json"
    seconds = 3
    pid = load(1_000_000, 0.001)
    try:
        seen, begin = {}, time.monotonic()
        with subprocess.Popen(
                [binary, "report", "--system", "--duration", str(seconds), "--format", "json",
                 "--out", path], stdin=subprocess.DEVNULL, stderr=subprocess.PIPE,
                text=True) as process:
            limit = threading.Timer(120, process.kill)
            limit.start()
            said = []
            for line in process.stderr:
                said.append(line)
                for word in ("attaching", "attached"):
                    if f"kryprobe: {word}" in line:
                        seen.setdefault(word, time.monotonic())
            limit.cancel()
        assert process.returncode in (0, 3), (process.returncode, said[-3:])
    finally:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    document = json.loads(path.read_text())
    actual = int(document["capture_window"]["actual_duration_ns"]) / 1e9
    # Attaching took 10 s and detaching 2 s when they were part of it.
    assert seconds <= actual < seconds + 1.8, actual
    assert seen["attaching"] - begin < seen["attached"] - seen["attaching"], (begin, seen)
    start = int(document["coverage"]["aggregate_counts"]["interval"]["start_ns"])
    first = [int(row["started_ns"]) for row in document["observations"] if row["started_ns"]]
    assert first and min(first) >= start, (start, first)
    return {"seconds": round(actual, 2)}


def main(binary):
    if os.getuid() != 0:
        raise SystemExit("needs root")
    # A development build loads its own objects; release builds ignore this.
    os.environ["KRYPROBE_ALLOW_UNPINNED"] = "1"
    summary = {"kernel": os.uname().release}
    with tempfile.TemporaryDirectory(prefix="kryprobe-intervals-") as scratch:
        for name, check in [("intervals", intervals), ("busy", busy_cpus),
                            ("digest", one_digest_counts_once),
                            ("names", invented_names_do_not_hide_the_others),
                            ("softirq", received_packets_belong_to_nobody),
                            ("sigterm", sigterm_keeps_the_report),
                            ("terminal", a_terminal_does_not_end_the_capture),
                            ("table", a_terminal_gets_a_table),
                            ("run", one_command_and_what_differs),
                            ("keys", key_sizes_of_the_library),
                            ("module", a_late_module_is_a_loss),
                            ("window", the_window_is_what_was_asked)]:
            directory = Path(scratch) / name
            directory.mkdir()
            summary[name] = check(binary, directory) or "ok"
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, nargs="?")
    parser.add_argument("--encrypt", type=int, metavar="KEY_BYTES", help="only make 50 calls")
    arguments = parser.parse_args()
    if arguments.encrypt:
        encrypt(50, 0, arguments.encrypt)
    else:
        main(str(arguments.binary.resolve(strict=True)))
