#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Interval captures, SIGTERM and the capture window on a real kernel.

Needs root. The load is AF_ALG work on fixed public bytes. Files are written
to a private temporary directory, and nothing outside it changes.
"""
import argparse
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


def encrypt(times, pause):
    """Exactly `times` calls of crypto_skcipher_encrypt, 64 bytes each."""
    with socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0) as tfm:
        tfm.bind(("skcipher", "cbc(aes)"))
        tfm.setsockopt(SOL_ALG, SET_KEY, bytes(16))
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


def intervals(binary, directory):
    path = directory / "capture.jsonl"
    with open(directory / "stderr", "wb") as log:
        process = subprocess.Popen(
            [binary, "report", "--system", "--interval", "1", "--format", "jsonl", "--out", path],
            stdin=subprocess.DEVNULL, stderr=log)
        try:
            wait_for("start record", lambda: process.poll() is not None
                     or (path.exists() and path.stat().st_size > 0))
            assert process.poll() is None, (directory / "stderr").read_text()
            # One process ends inside the capture, one lives across intervals.
            expected = {load(40, 0.001): 40, load(120, 0.02): 120}
            for pid in expected:
                finished(pid)
            time.sleep(1.5)
            code = stop(process)
        finally:
            if process.poll() is None:
                process.kill()
    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert records[0]["record"] == "start" and records[-1]["record"] == "end", records[-1]
    end, rows = records[-1], [r for r in records if r["record"] == "calls"]
    intervals = [r for r in records if r["record"] == "interval"]
    # Linux before 5.12 does not say how many probe runs it skipped, so no
    # interval can be complete there. Nothing else may be missing.
    unknown = tuple(map(int, os.uname().release.split(".")[:2])) < (5, 12)
    loss = [{"reason": "skipped_probes", "count": None}] if unknown else []
    assert all(r["loss"] == loss for r in intervals), intervals
    ended = (code, end["reason"], end["incomplete_intervals"], end["unexplained_calls"])
    status = 3 if unknown else 0
    assert ended == (status, "sigterm", len(intervals) if unknown else 0, 0), (ended, records[-2])
    for pid, calls in expected.items():
        # Before 6.15 one call also enters the inner `__cbc(aes)`.
        mine = [r for r in rows if (r["tgid"], r["algorithm"]) == (pid, "cbc(aes)")
                and r["operation"] == "encrypt"]
        got = (sum(r["calls"] for r in mine), sum(r["bytes"] for r in mine))
        assert got == (calls, calls * BYTES), (pid, got, mine)
        assert {r["origin"] for r in mine} == {"af_alg"}, mine
    assert len({r["seq"] for r in rows if r["tgid"] in expected}) > 1, "one interval only"
    replay = subprocess.run([binary, "report", path], capture_output=True, text=True)
    assert replay.returncode == status, (replay.returncode, replay.stderr)
    return {"intervals": len(intervals), "rows": len(rows)}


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

    process = subprocess.Popen([binary, "watch", "--system"],
                               stdin=terminal, stdout=terminal, stderr=terminal)
    os.close(terminal)
    reader = threading.Thread(target=read)
    reader.start()
    try:
        wait_for("capture", lambda: process.poll() is not None
                 or b"kryprobe: attached" in b"".join(written))
        time.sleep(3)
        assert process.poll() is None, b"".join(written).decode(errors="replace")
        process.send_signal(signal.SIGINT)
        assert process.wait(timeout=60) in (0, 3), process.returncode
    finally:
        if process.poll() is None:
            process.kill()
        reader.join()
        os.close(main)
    assert b"stop_reason=sigint" in b"".join(written), b"".join(written).decode(errors="replace")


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
            for line in process.stderr:
                for word in ("attaching", "attached"):
                    if f"kryprobe: {word}" in line:
                        seen.setdefault(word, time.monotonic())
            limit.cancel()
        assert process.returncode in (0, 3), process.returncode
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
        for name, check in [("intervals", intervals), ("sigterm", sigterm_keeps_the_report),
                            ("terminal", a_terminal_does_not_end_the_capture),
                            ("window", the_window_is_what_was_asked)]:
            directory = Path(scratch) / name
            directory.mkdir()
            summary[name] = check(binary, directory) or "ok"
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    main(str(parser.parse_args().binary.resolve(strict=True)))
