#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host tests for the T14 perf judge hardening (P9 round-1 A-N5/N6/N7).

A nonzero driver exit, an unreaped/timed-out host run, a
staged-pin mismatch against the sealed bytes, a shortened
measurement window, and a non-alternating pair order must all
FAIL — never ride a consistent seal to PASS. ``verify`` must
judge into an explicit ``--out-dir`` instead of rewriting the
sealed evidence (O-N9). Run from the product worktree root::

    python3 -B -m unittest discover -s tests/kcrypto_perf -p 'test_judge.py'
"""

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

_SPEC = importlib.util.spec_from_file_location(
    "kcrypto_perf_cli",
    str(ROOT / "scripts" / "kcrypto-perf.py"))
CLI = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(CLI)

WINDOWS = (10.0, 30.0)


def _t0():
    return 1_000_000_000_000


def _summary(ops=4, warm_s=10.0, meas_s=30.0, rc=0, fails=0,
             late=0, paced=0, threads=1, bulk=False):
    t0 = _t0()
    t_meas = t0 + int(warm_s * 1e9)
    t_end = t_meas + int(meas_s * 1e9)
    return {"ops_total": ops, "ops_meas": ops, "rows_meas": 2 * ops,
            "class": "skcipher", "size": 64,
            "t_warm_start_ns": t0, "t_meas_start_ns": t_meas,
            "t_end_ns": t_end, "meas_window_s": meas_s,
            "bulk": bulk, "paced": paced, "threads": threads,
            "offered": ops, "late": late, "fails": fails, "rc": rc,
            "timed_out": False}


def _csv(ops=4):
    lines = ["seq,phase,op,dt_ns"]
    for seq in range(ops):
        lines.append(f"{seq},meas,encrypt,1000")
        lines.append(f"{seq},meas,decrypt,2000")
    return "\n".join(lines) + "\n"


def _leg_dict(leg_id="leg00A", side="A", mode="disabled", bulk=0,
              threads=1):
    return {"leg_id": leg_id, "side": side, "mode": mode, "cls": "P-64",
            "driver": "skcipher", "size": 64, "workload": "flat",
            "paced": 0, "bulk": bulk, "threads": threads}


def _write_leg(cell, leg_id, summary, csv_text="",
               driver_rc=0, driver_timeout=0):
    legs = Path(cell) / "legs"
    legs.mkdir(parents=True, exist_ok=True)
    (legs / f"{leg_id}-driver.csv.summary.json").write_text(
        json.dumps(summary))
    (legs / f"{leg_id}-driver.csv").write_text(
        csv_text if csv_text else _csv(summary["ops_meas"]))
    (legs / f"{leg_id}-driver-rc.txt").write_text(
        f"driver_rc={driver_rc}\ndriver_timeout={driver_timeout}\n")


def _quiet_report(calls=0):
    counters = [{"name": name, "value": 0}
                for name in CLI.kparsers.LOSS_COUNTERS]
    return {"observations": [{"backend_payload":
                              {"row": "totals",
                               "counts": {"calls": calls, "errors": 0,
                                          "ok": calls, "queued": 0}}}],
            "coverage": {"aggregate_counts": {"counters": counters},
                         "detailed_events": {"counters": []}},
            "verdict": {"status": "partial"}}


def _receipt(wait_exit=0, timed_out=False, reaped=True, vng_exit=0,
             remaining=None, preexisting=True):
    if remaining is None:
        remaining = {}
    return {"process": {"wait": {"exit": wait_exit,
                                "timed_out": timed_out},
                        "stop": {"vng_exit": vng_exit, "reaped": reaped,
                                 "remaining_owned_qemu": remaining},
                        "vng_exit": vng_exit, "reaped": reaped},
            "cleanup": {"remaining_owned_qemu": remaining,
                        "preexisting_qemu_unchanged": preexisting}}


def _sealed_cell(tmp, name="cell-A", manifest_sha="MANIFEST",
                 receipt=None, kryprobe_bytes=b"fake-kryprobe",
                 kryprobe_pin=None, legs=2):
    """Minimal sealed cell: quiet + N disabled legs, consistent pins.

    Carries every MANDATORY_STAGE_PINS row (like a real staged
    cell) plus the historical unshipped validity.py pin.
    """
    cell = Path(tmp) / name
    (cell / "legs").mkdir(parents=True)
    (cell / "kryprobe-bpf").mkdir(parents=True)
    (cell / "quiet-report.json").write_text(
        json.dumps(_quiet_report(0)))
    rows = []
    for idx in range(legs):
        leg_id = f"leg{idx // 2:02d}{'A' if idx % 2 == 0 else 'B'}"
        _write_leg(cell, leg_id, _summary())
        rows.append("\t".join(
            [leg_id, "A" if idx % 2 == 0 else "B", "disabled", "P-64",
             "skcipher", "64", "flat", "0", "0", "1"]))
    (cell / "legs.tsv").write_text("\n".join(rows) + "\n")
    (cell / "kryprobe").write_bytes(kryprobe_bytes)
    if kryprobe_pin is None:
        kryprobe_pin = hashlib.sha256(kryprobe_bytes).hexdigest()
    staged = {
        "kcrypto_perf.py": b"fake-driver",
        "kryprobe-bpf/kcrypto.bpf.o": b"fake-obj-agg",
        "kryprobe-bpf/kcrypto-lifecycle.bpf.o": b"fake-obj-lc",
        "inner.sh": b"fake-inner",
        "guest-config": b"fake-config",
        "head-sha.txt": b"fake-head",
    }
    pins = {"kryprobe": kryprobe_pin,
            "kcrypto_fixture.ko": "none",
            "validity.py": "unshipped-judge-pin"}
    for rel, blob in staged.items():
        (cell / rel).write_bytes(blob)
        pins[rel] = hashlib.sha256(blob).hexdigest()
    pins["legs.tsv"] = hashlib.sha256(
        (cell / "legs.tsv").read_bytes()).hexdigest()
    (cell / "stage.json").write_text(json.dumps(
        {"kind": "set", "set": "S", "diag": None, "kernel": "7.0.14",
         "manifest_sha256": manifest_sha, "sha256": pins}))
    (cell / "environment.txt").write_text(
        "ko=\n"
        f"kryprobe={hashlib.sha256(kryprobe_bytes).hexdigest()}\n"
        f"driver={pins['kcrypto_perf.py']}\n"
        f"obj_agg={pins['kryprobe-bpf/kcrypto.bpf.o']}\n"
        f"obj_lc={pins['kryprobe-bpf/kcrypto-lifecycle.bpf.o']}\n")
    (cell / "host-receipt.json").write_text(
        json.dumps(receipt if receipt is not None else _receipt()))
    (cell / "done.txt").write_text("step=done\n")
    (cell / "legs-done.txt").write_text(f"legs_done={legs}\n")
    names = ["quiet-report.json", "legs.tsv", "kryprobe", "stage.json",
             "environment.txt", "host-receipt.json", "done.txt",
             "legs-done.txt"] + sorted(staged)
    for idx in range(legs):
        leg_id = f"leg{idx // 2:02d}{'A' if idx % 2 == 0 else 'B'}"
        names += [f"legs/{leg_id}-driver.csv.summary.json",
                  f"legs/{leg_id}-driver.csv",
                  f"legs/{leg_id}-driver-rc.txt"]
    CLI.krecept.seal_artifacts(cell, names, writers_done=True)
    return cell


def _manifest(sha="MANIFEST"):
    return {"_manifest_sha256": sha,
            "global": {"warmup_s": 10.0, "measure_s": 30.0}}


def _observed_cell(tmp, name="cell-A", field_config="p2-only"):
    """Sealed cell with one disabled + one observed aggregation leg.

    The observed leg carries a real loader evidence line for the
    given field_config (skcipher stimulus), so verify_cell runs
    the true check_conformance path (I-1: no fabricated stamp).
    """
    gates = {"p2-only": "aead_len_ok=0 setkey_ok=1 tfm_flags_present=0",
             "combined": "aead_len_ok=1 setkey_ok=1 tfm_flags_present=1"}
    cell = Path(tmp) / name
    (cell / "legs").mkdir(parents=True)
    (cell / "kryprobe-bpf").mkdir(parents=True)
    (cell / "quiet-report.json").write_text(
        json.dumps(_quiet_report(0)))
    rows = ["\t".join(["leg00A", "A", "disabled", "P-64",
                        "skcipher", "64", "flat", "0", "0", "1"]),
            "\t".join(["leg00B", "B", "aggregation", "P-64",
                        "skcipher", "64", "flat", "0", "0", "1"])]
    (cell / "legs.tsv").write_text("\n".join(rows) + "\n")
    _write_leg(cell, "leg00A", _summary())
    _write_leg(cell, "leg00B", _summary())
    (cell / "legs" / "leg00B-capture.stderr.log").write_text(
        f"kryprobe_perf_fields: config={field_config} "
        f"profile=api-returns {gates[field_config]}\n")
    kryprobe_bytes = b"fake-kryprobe"
    (cell / "kryprobe").write_bytes(kryprobe_bytes)
    staged = {
        "kcrypto_perf.py": b"fake-driver",
        "kryprobe-bpf/kcrypto.bpf.o": b"fake-obj-agg",
        "kryprobe-bpf/kcrypto-lifecycle.bpf.o": b"fake-obj-lc",
        "inner.sh": b"fake-inner",
        "guest-config": b"fake-config",
        "head-sha.txt": b"fake-head",
    }
    pins = {"kryprobe": hashlib.sha256(kryprobe_bytes).hexdigest(),
            "kcrypto_fixture.ko": "none",
            "validity.py": "unshipped-judge-pin"}
    for rel, blob in staged.items():
        (cell / rel).write_bytes(blob)
        pins[rel] = hashlib.sha256(blob).hexdigest()
    pins["legs.tsv"] = hashlib.sha256(
        (cell / "legs.tsv").read_bytes()).hexdigest()
    (cell / "stage.json").write_text(json.dumps(
        {"kind": "set", "set": "S", "diag": None, "kernel": "7.0.14",
         "manifest_sha256": "MANIFEST", "sha256": pins}))
    (cell / "environment.txt").write_text(
        "ko=\n"
        f"kryprobe={hashlib.sha256(kryprobe_bytes).hexdigest()}\n"
        f"driver={pins['kcrypto_perf.py']}\n"
        f"obj_agg={pins['kryprobe-bpf/kcrypto.bpf.o']}\n"
        f"obj_lc={pins['kryprobe-bpf/kcrypto-lifecycle.bpf.o']}\n")
    (cell / "host-receipt.json").write_text(json.dumps(_receipt()))
    (cell / "done.txt").write_text("step=done\n")
    (cell / "legs-done.txt").write_text("legs_done=2\n")
    names = ["quiet-report.json", "legs.tsv", "kryprobe", "stage.json",
             "environment.txt", "host-receipt.json", "done.txt",
             "legs-done.txt"] + sorted(staged)
    for leg_id in ("leg00A", "leg00B"):
        names += [f"legs/{leg_id}-driver.csv.summary.json",
                  f"legs/{leg_id}-driver.csv",
                  f"legs/{leg_id}-driver-rc.txt"]
    names.append("legs/leg00B-capture.stderr.log")
    CLI.krecept.seal_artifacts(cell, names, writers_done=True)
    return cell


class DriverExitTests(unittest.TestCase):
    def test_actual_driver_exit_9_invalid_despite_summary_rc_0(self):
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            cell = Path(tmp) / "cell"
            _write_leg(cell, "leg00A", _summary(rc=0), driver_rc=9)
            got = CLI.judge_leg(cell, _leg_dict(), "7.0.14", WINDOWS)
        self.assertFalse(got["valid"])
        self.assertTrue(any("driver_rc" in r for r in got["reasons"]),
                        got["reasons"])

    def test_driver_timeout_invalid(self):
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            cell = Path(tmp) / "cell"
            _write_leg(cell, "leg00A", _summary(rc=0),
                       driver_rc=0, driver_timeout=1)
            got = CLI.judge_leg(cell, _leg_dict(), "7.0.14", WINDOWS)
        self.assertFalse(got["valid"])

    def test_bulk_leg_driver_exit_nonzero_invalid(self):
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            cell = Path(tmp) / "cell"
            _write_leg(cell, "leg05B", _summary(rc=0, bulk=True),
                       driver_rc=5)
            leg = _leg_dict("leg05B", "B", bulk=1)
            got = CLI.judge_leg(cell, leg, "7.0.14", WINDOWS)
        self.assertFalse(got["valid"])
        self.assertTrue(any("driver_rc" in r for r in got["reasons"]),
                        got["reasons"])

    def test_clean_disabled_leg_valid(self):
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            cell = Path(tmp) / "cell"
            _write_leg(cell, "leg00A", _summary())
            got = CLI.judge_leg(cell, _leg_dict(), "7.0.14", WINDOWS)
        self.assertTrue(got["valid"], got.get("reasons"))


class TimingGateTests(unittest.TestCase):
    def test_zero_warm_one_second_window_invalid(self):
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            cell = Path(tmp) / "cell"
            _write_leg(cell, "leg00A",
                       _summary(warm_s=0.0, meas_s=1.0))
            got = CLI.judge_leg(cell, _leg_dict(), "7.0.14", WINDOWS)
        self.assertFalse(got["valid"])
        self.assertTrue(any("window" in r or "warm" in r
                            for r in got["reasons"]),
                        got["reasons"])

    def test_sealed_like_windows_valid(self):
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            cell = Path(tmp) / "cell"
            _write_leg(cell, "leg00A",
                       _summary(warm_s=10.0001, meas_s=30.0855))
            got = CLI.judge_leg(cell, _leg_dict(), "7.0.14", WINDOWS)
        self.assertTrue(got["valid"], got.get("reasons"))


class HostReceiptGateTests(unittest.TestCase):
    def test_timeout_unreaped_nonzero_host_fails_cell(self):
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            cell = _sealed_cell(
                tmp, receipt=_receipt(wait_exit=137, timed_out=True,
                                      reaped=False, vng_exit=137))
            got = CLI.verify_cell(cell, _manifest())
        self.assertTrue(got["errors"], "timed-out host must fail")

    def test_clean_host_receipt_passes_cell(self):
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            cell = _sealed_cell(tmp)
            got = CLI.verify_cell(cell, _manifest())
        self.assertEqual(got.get("errors"), [])
        self.assertTrue(all(leg["valid"] for leg in got["legs"]))


class HostFactsTests(unittest.TestCase):
    # R1 closes the P9R1O-N7 gap (host load/governor/CPU/tracing
    # unrecorded): every fact is present or explicitly unavailable
    # with a reason — never silently absent.
    REQUIRED = {"kernel", "cpu_flags", "loadavg", "governor",
                "tracing_on", "btf", "vmlinux_btf_sha256",
                "kernel_config_sha256"}

    def test_every_fact_present_or_unavailable_with_reason(self):
        facts, unavailable = CLI._host_facts()
        for key in self.REQUIRED:
            self.assertTrue(
                key in facts or key in unavailable, key)
        for key, reason in unavailable.items():
            self.assertTrue(str(reason).strip(),
                            f"empty reason for {key}")


def _sealed_names(cell: Path) -> list:
    """Names listed in a sealed cell's SHA256SUMS manifest."""
    return [line.split("  ")[1]
            for line in (cell / "SHA256SUMS").read_text().splitlines()]


class PinGateTests(unittest.TestCase):
    def test_missing_mandatory_artifact_file_fails_cell(self):
        # P9R2A-N01: a removed binary must FAIL even when the
        # remaining bytes re-seal consistently — only the named
        # unshipped pre-repair validity.py pin is unverifiable.
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            cell = _sealed_cell(tmp)
            (cell / "kryprobe").unlink()
            names = [name for name in _sealed_names(cell)
                     if name != "kryprobe"]
            CLI.krecept.seal_artifacts(cell, names, writers_done=True)
            got = CLI.verify_cell(cell, _manifest())
        self.assertTrue(got["seal_ok"], "re-seal must hold")
        self.assertTrue(got["errors"], "missing binary must fail")
        self.assertTrue(any("kryprobe" in err
                            for err in got["errors"]),
                        got["errors"])

    def test_missing_mandatory_pin_key_fails_cell(self):
        # P9R2A-N01: a removed pin row must FAIL just like a
        # removed file — mandatory pin keys are enforced, not
        # skipped when absent.
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            cell = _sealed_cell(tmp)
            stage = json.loads((cell / "stage.json").read_text())
            del stage["sha256"]["kryprobe"]
            (cell / "stage.json").write_text(json.dumps(stage))
            CLI.krecept.seal_artifacts(cell, _sealed_names(cell),
                                       writers_done=True)
            got = CLI.verify_cell(cell, _manifest())
        self.assertTrue(got["seal_ok"], "re-seal must hold")
        self.assertTrue(got["errors"], "missing pin key must fail")
        self.assertTrue(any("kryprobe" in err
                            for err in got["errors"]),
                        got["errors"])

    def test_pin_mismatch_fails_cell_despite_consistent_seal(self):
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            cell = _sealed_cell(tmp, kryprobe_bytes=b"mutated-bytes",
                                kryprobe_pin="0" * 64)
            got = CLI.verify_cell(cell, _manifest())
        self.assertTrue(got["errors"], "pin mismatch must fail")
        self.assertTrue(any("pin" in err.lower()
                            for err in got["errors"]),
                        got["errors"])

    def test_unshipped_pin_file_recorded_not_fatal(self):
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            cell = _sealed_cell(tmp)
            got = CLI.verify_cell(cell, _manifest())
        self.assertEqual(got.get("errors"), [])
        self.assertIn("validity.py",
                      got.get("pin_check", {}).get("unverifiable", []))

    def test_none_pin_on_mandatory_artifact_fails_cell(self):
        # P9R3A-N01: "none" must not bypass the mandatory gate —
        # a kryprobe pin of "none" with the binary removed must
        # FAIL even when the remaining bytes re-seal consistently.
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            cell = _sealed_cell(tmp)
            stage = json.loads((cell / "stage.json").read_text())
            stage["sha256"]["kryprobe"] = "none"
            (cell / "stage.json").write_text(json.dumps(stage))
            (cell / "kryprobe").unlink()
            names = [name for name in _sealed_names(cell)
                     if name != "kryprobe"]
            CLI.krecept.seal_artifacts(cell, names, writers_done=True)
            got = CLI.verify_cell(cell, _manifest())
        self.assertTrue(got["seal_ok"], "re-seal must hold")
        self.assertTrue(got["errors"],
                        "mandatory pin set to none must fail")
        self.assertTrue(any("kryprobe" in err
                            for err in got["errors"]),
                        got["errors"])

    def test_none_pin_on_other_pin_fails_cell(self):
        # P9R3A-N01: "none" is allowed ONLY for
        # kcrypto_fixture.ko — any other "none" pin is a stage
        # defect and fails closed.
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            cell = _sealed_cell(tmp)
            stage = json.loads((cell / "stage.json").read_text())
            stage["sha256"]["validity.py"] = "none"
            (cell / "stage.json").write_text(json.dumps(stage))
            CLI.krecept.seal_artifacts(cell, _sealed_names(cell),
                                       writers_done=True)
            got = CLI.verify_cell(cell, _manifest())
        self.assertTrue(got["seal_ok"], "re-seal must hold")
        self.assertTrue(got["errors"],
                        "unexpected none pin must fail")
        self.assertTrue(any("validity.py" in err
                            for err in got["errors"]),
                        got["errors"])

    def test_none_pin_on_fixture_module_still_verifies(self):
        # P9R3A-N01 positive control: kcrypto_fixture.ko pinned
        # "none" (no module needed) still verifies — sealed cells
        # depend on this exception.
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            cell = _sealed_cell(tmp)
            self.assertFalse((cell / "kcrypto_fixture.ko").exists())
            got = CLI.verify_cell(cell, _manifest())
        self.assertEqual(got.get("errors"), [])


class AlternationTests(unittest.TestCase):
    def _verdict(self, leg_id, side, order):
        return {"legs": [{"leg_id": leg_id, "side": side,
                          "bulk": 0, "valid": True, "reasons": [],
                          "order": order,
                          "stats": {"throughput": 100.0, "p50_ns": 1,
                                    "p99_ns": 2}}]}

    def test_all_AB_order_invalid_on_odd_pair(self):
        pair00 = CLI.form_pairs(
            [self._verdict("leg00A", "A", 0),
             self._verdict("leg00B", "B", 1)])
        pair01 = CLI.form_pairs(
            [self._verdict("leg01A", "A", 2),
             self._verdict("leg01B", "B", 3)])
        self.assertTrue(pair00[0]["valid"], pair00[0].get("reasons"))
        self.assertFalse(pair01[0]["valid"],
                         "pair leg01 must start with B")
        self.assertTrue(any("alternat" in r for r in pair01[0]["reasons"]),
                        pair01[0]["reasons"])

    def test_alternating_pairs_valid(self):
        pairs = CLI.form_pairs(
            [self._verdict("leg00A", "A", 0),
             self._verdict("leg00B", "B", 1),
             self._verdict("leg01B", "B", 2),
             self._verdict("leg01A", "A", 3)])
        self.assertEqual(len(pairs), 2)
        self.assertTrue(all(pair["valid"] for pair in pairs),
                        [pair.get("reasons") for pair in pairs])


class OutDirTests(unittest.TestCase):
    def test_verify_writes_to_out_dir_leaving_evidence_untouched(self):
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            tmp = Path(tmp)
            ev = tmp / "evidence"
            ev.mkdir()
            manifest_path = tmp / "cells.json"
            manifest_path.write_text(json.dumps({
                "$schema": "kryprobe-perf-campaign/v1",
                "campaign": "test", "manifest_version": 1,
                "frozen_utc": "2026-09-29", "freeze_rule": "test",
                "budgets": {"B1_throughput_ratio_min": 0.95,
                            "B2_p99_ratio_max": 1.10},
                "global": {"kernels": ["7.0.14"],
                           "vng": {"7.0.14": "v7.0.14"},
                           "warmup_s": 10.0, "measure_s": 30.0,
                           "capture_s": 50, "settle_s": 5,
                           "quiet_s": 5, "pairs_per_set": 5,
                           "max_attempted_pairs": 6,
                           "guest_cpus": 4, "guest_memory": "4G",
                           "detail_cap": 100000},
                "classes": {"P-64": {"driver": "skcipher",
                                     "size": 64}},
                "modes": {"disabled": {}, "aggregation": {}},
                "sets": [{"id": "S", "class": "P-64",
                          "mode": "aggregation", "kernel": "7.0.14",
                          "workload": "flat", "budgeted": False}],
                "diagnostics": []}))
            sha = CLI.kmanifest.manifest_sha256(manifest_path)
            cell = _sealed_cell(ev, name="cell-A", manifest_sha=sha)
            lock_a = tmp / "a.lock"
            lock_b = tmp / "b.lock"
            lock_a.write_text("a")
            lock_b.write_text("b")
            (cell / "spawn.json").write_text(json.dumps(
                {"lock_paths": [str(lock_a), str(lock_b)]}))
            sums = CLI.krecept.seal_artifacts(
                cell,
                [line.split("  ")[1]
                 for line in (cell / "SHA256SUMS").read_text()
                 .splitlines()] + ["spawn.json"],
                writers_done=True)
            self.assertIn("spawn.json", sums)
            out = tmp / "out"
            rc = CLI.main(["verify", "--manifest", str(manifest_path),
                           "--evidence-dir", str(ev),
                           "--out-dir", str(out)])
            self.assertIn(rc, (0, 1))
            self.assertTrue((out / "verdicts" / "cell-A.json").is_file())
            self.assertTrue((out / "campaign.json").is_file())
            self.assertFalse((ev / "verdicts").exists())
            self.assertFalse((ev / "campaign.json").exists())

    def test_verify_rejects_out_dir_inside_evidence_dir(self):
        # P9R2O-N6: an --out-dir inside --evidence-dir would
        # write judgments into the sealed tree; fail closed.
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            tmp = Path(tmp)
            ev = tmp / "evidence"
            ev.mkdir()
            manifest_path = tmp / "cells.json"
            manifest_path.write_text(json.dumps({
                "$schema": "kryprobe-perf-campaign/v1",
                "campaign": "test", "manifest_version": 1,
                "frozen_utc": "2026-09-29", "freeze_rule": "test",
                "budgets": {"B1_throughput_ratio_min": 0.95,
                            "B2_p99_ratio_max": 1.10},
                "global": {"kernels": ["7.0.14"],
                           "vng": {"7.0.14": "v7.0.14"},
                           "warmup_s": 10.0, "measure_s": 30.0,
                           "capture_s": 50, "settle_s": 5,
                           "quiet_s": 5, "pairs_per_set": 5,
                           "max_attempted_pairs": 6,
                           "guest_cpus": 4, "guest_memory": "4G",
                           "detail_cap": 100000},
                "classes": {"P-64": {"driver": "skcipher",
                                     "size": 64}},
                "modes": {"disabled": {}, "aggregation": {}},
                "sets": [{"id": "S", "class": "P-64",
                          "mode": "aggregation", "kernel": "7.0.14",
                          "workload": "flat", "budgeted": False}],
                "diagnostics": []}))
            rc = CLI.main(["verify", "--manifest", str(manifest_path),
                           "--evidence-dir", str(ev),
                           "--out-dir", str(ev / "out")])
            self.assertEqual(rc, 2)

    def test_verify_refuses_implicit_in_place(self):
        with tempfile.TemporaryDirectory(prefix="t14j") as tmp:
            tmp = Path(tmp)
            ev = tmp / "evidence"
            ev.mkdir()
            manifest_path = tmp / "cells.json"
            manifest_path.write_text("{}")
            rc = CLI.main(["verify", "--manifest", str(manifest_path),
                           "--evidence-dir", str(ev)])
            self.assertEqual(rc, 2)


class FieldsWiringTest(unittest.TestCase):
    """U-INT4 coordinator wiring: gating + measured conjunction."""

    def _manifest(self, entry):
        return {"sets": [entry]}

    def test_fields_set_entry_gates(self):
        entry = {"id": "P-4K-agg-001", "field_config": "p2-only"}
        man = self._manifest(entry)
        got, err = CLI.fields_set_entry(
            {"kind": "set", "set": "P-4K-agg-001"}, man)
        self.assertIs(got, entry)
        self.assertIsNone(err)
        self.assertEqual(
            CLI.fields_set_entry(
                {"kind": "diag", "set": "P-4K-agg-001"}, man),
            (None, None))
        self.assertEqual(
            CLI.fields_set_entry(
                {"kind": "set", "set": "P-4K-agg-001"},
                self._manifest({"id": "P-4K-agg-001"})),
            (None, None))
        self.assertEqual(
            CLI.fields_set_entry({"kind": "set"}, man), (None, None))
        # M-2: a set id absent from a manifest that HAS a set
        # list is loud, not a skip.
        got, err = CLI.fields_set_entry(
            {"kind": "set", "set": "nope"}, man)
        self.assertIsNone(got)
        self.assertIn("unknown set", err)
        # Legacy manifest shape (no set list at all): silent skip.
        self.assertEqual(
            CLI.fields_set_entry(
                {"kind": "set", "set": "S"}, {"global": {}}),
            (None, None))
        # Legacy manifest WITH a set list but no field gating
        # anywhere (v1/v2 campaigns): unknown stage set keeps its
        # pre-existing tolerated meaning — the conformance regime
        # is inactive. (CI regression: test_review_ledger v1/v2
        # end-to-end cells seal set id "S".)
        legacy = self._manifest({"id": "perf-P-64-agg-7014"})
        self.assertEqual(
            CLI.fields_set_entry(
                {"kind": "set", "set": "S"}, legacy),
            (None, None))
        # N-1: present-but-falsy is loud at the gate, never legacy.
        for falsy in ("", None, []):
            got, err = CLI.fields_set_entry(
                {"kind": "set", "set": "P-4K-agg-001"},
                self._manifest({"id": "P-4K-agg-001",
                                "field_config": falsy}))
            self.assertIsNone(got)
            self.assertIn("empty field_config", err)

    def _cell(self, credited, legs):
        return {"cell": "c0", "errors": [],
                "fields": {"verdict": "CONFORMANT",
                           "credited_fields": credited},
                "legs": legs}

    def _leg(self, mode="aggregation", valid=True, ops=100):
        return {"leg_id": "leg00A", "mode": mode, "valid": valid,
                "driver": {"ops_meas": ops, "rc": 0}}

    def _entry(self):
        return {"id": "P-4K-agg-001", "field_config": "p2-only",
                "mode": "aggregation", "budgeted": True}

    def test_conjunction_holds(self):
        cell = self._cell(("p2",), [self._leg()])
        reasons, obs = CLI.check_measured_conjunction(
            self._entry(), [cell])
        self.assertEqual(reasons, [])
        self.assertEqual(obs["expected"], ["p2"])
        self.assertEqual(obs["legs_checked"], 1)

    def test_conjunction_credit_shortfall(self):
        cell = self._cell((), [self._leg()])
        reasons, _ = CLI.check_measured_conjunction(
            self._entry(), [cell])
        self.assertEqual(len(reasons), 1)
        self.assertIn("claims ['p2']", reasons[0])

    def test_conjunction_zero_ops_fails(self):
        cell = self._cell(("p2",), [self._leg(ops=0)])
        reasons, _ = CLI.check_measured_conjunction(
            self._entry(), [cell])
        self.assertEqual(len(reasons), 1)
        self.assertIn("never ran", reasons[0])

    def test_conjunction_invalid_leg_fails(self):
        cell = self._cell(("p2",), [self._leg(valid=False)])
        reasons, _ = CLI.check_measured_conjunction(
            self._entry(), [cell])
        self.assertEqual(len(reasons), 1)

    def test_conjunction_skips_quiet_legs(self):
        cell = self._cell(("p2",), [
            self._leg(mode="disabled", valid=False, ops=0),
            self._leg(mode="attached-idle"),
            self._leg(),
        ])
        reasons, obs = CLI.check_measured_conjunction(
            self._entry(), [cell])
        self.assertEqual(reasons, [])
        self.assertEqual(obs["legs_checked"], 1)

    def test_conjunction_union_across_cells(self):
        entry = {"id": "P-4K-agg-726", "field_config": "combined",
                 "mode": "aggregation", "budgeted": True}
        cells = [self._cell(("p2",), [self._leg()]),
                 self._cell(("p3",), [self._leg()])]
        reasons, obs = CLI.check_measured_conjunction(entry, cells)
        self.assertEqual(reasons, [])
        self.assertEqual(obs["credited"], ["p2", "p3"])

    def test_conjunction_empty_expected_fails_closed(self):
        # I-3: a budgeted lifecycle-combined set claims no
        # creditable field — PASS-shaped input still INVALID.
        entry = {"id": "P-4K-lc-726", "field_config": "combined",
                 "mode": "full-details", "budgeted": True}
        cell = self._cell((), [self._leg(mode="full-details")])
        reasons, obs = CLI.check_measured_conjunction(entry, [cell])
        self.assertTrue(any("not MEASURED" in r for r in reasons))
        self.assertEqual(obs["expected"], [])

    def test_conjunction_zero_legs_fails_closed(self):
        # I-3: no observed leg reconciled is not MEASURED.
        cell = self._cell(("p2",), [
            self._leg(mode="disabled", valid=False, ops=0)])
        reasons, obs = CLI.check_measured_conjunction(
            self._entry(), [cell])
        self.assertTrue(any("no observed leg reconciled" in r
                            for r in reasons))
        self.assertEqual(obs["legs_checked"], 0)

    def test_verify_cell_stamps_real_credit(self):
        # I-1: the credit stamp is produced on the real
        # verify_cell path (no fabricated credited_fields).
        with tempfile.TemporaryDirectory(prefix="t14w") as tmp:
            cell = _observed_cell(tmp, field_config="p2-only")
            manifest = {"_manifest_sha256": "MANIFEST",
                        "global": {"warmup_s": 10.0,
                                   "measure_s": 30.0},
                        "sets": [{"id": "S", "field_config": "p2-only",
                                  "mode": "aggregation",
                                  "budgeted": True}]}
            verdict = CLI.verify_cell(cell, manifest)
            self.assertEqual(verdict.get("errors"), [])
            conf = verdict["fields"]
            self.assertEqual(conf["verdict"], "CONFORMANT")
            self.assertEqual(conf["credited_fields"], ("p2",))

    def test_verify_cell_withholds_p3_on_skcipher(self):
        # I-1 control: skcipher-only combined credits p2, never p3.
        with tempfile.TemporaryDirectory(prefix="t14w") as tmp:
            cell = _observed_cell(tmp, field_config="combined")
            manifest = {"_manifest_sha256": "MANIFEST",
                        "global": {"warmup_s": 10.0,
                                   "measure_s": 30.0},
                        "sets": [{"id": "S", "field_config": "combined",
                                  "mode": "aggregation",
                                  "budgeted": True}]}
            verdict = CLI.verify_cell(cell, manifest)
            self.assertEqual(verdict.get("errors"), [])
            conf = verdict["fields"]
            self.assertEqual(conf["verdict"], "CONFORMANT")
            self.assertEqual(conf["credited_fields"], ("p2",))

    def test_verify_cell_falsy_config_invalid(self):
        # N-1 end to end: falsy field_config INVALIDs at verify.
        for falsy in ("", None, []):
            with tempfile.TemporaryDirectory(prefix="t14w") as tmp:
                cell = _observed_cell(tmp, field_config="p2-only")
                manifest = {
                    "_manifest_sha256": "MANIFEST",
                    "global": {"warmup_s": 10.0, "measure_s": 30.0},
                    "sets": [{"id": "S", "field_config": falsy,
                              "mode": "aggregation",
                              "budgeted": True}]}
                verdict = CLI.verify_cell(cell, manifest)
                self.assertEqual(len(verdict.get("errors")), 1,
                                 falsy)
                self.assertIn("empty field_config",
                              verdict["errors"][0], falsy)

    def test_conjunction_unhashable_invalid_not_crash(self):
        # N-3: unhashable shapes INVALID, never TypeError.
        for bad in ({"field_config": [], "mode": "aggregation"},
                    {"field_config": "p2-only",
                     "mode": ["aggregation"]}):
            entry = {"id": "S", "budgeted": True}
            entry.update(bad)
            cell = self._cell(("p2",), [self._leg()])
            reasons, obs = CLI.check_measured_conjunction(
                entry, [cell])
            self.assertTrue(any("not MEASURED" in r for r in reasons))
            self.assertEqual(obs["legs_checked"], 0)

    def test_conjunction_falsy_config_invalid(self):
        # N-1 judge side: falsy config reaching the conjunction
        # fails closed on empty expected (never budget PASS).
        entry = {"id": "S", "field_config": "",
                 "mode": "aggregation", "budgeted": True}
        cell = self._cell(("p2",), [self._leg()])
        reasons, obs = CLI.check_measured_conjunction(entry, [cell])
        self.assertTrue(any("not MEASURED" in r for r in reasons))
        self.assertEqual(obs["expected"], [])

    def test_verify_cell_unknown_config_invalid(self):
        # I-2: a bad field_config INVALIDs the cell, never aborts.
        with tempfile.TemporaryDirectory(prefix="t14w") as tmp:
            cell = _observed_cell(tmp, field_config="p2-only")
            manifest = {"_manifest_sha256": "MANIFEST",
                        "global": {"warmup_s": 10.0,
                                   "measure_s": 30.0},
                        "sets": [{"id": "S", "field_config": "bogus",
                                  "mode": "aggregation",
                                  "budgeted": True}]}
            verdict = CLI.verify_cell(cell, manifest)
            self.assertEqual(len(verdict.get("errors")), 1)
            self.assertIn("fields conformance", verdict["errors"][0])
            # M-1: the judged legs survive on the INVALID verdict.
            self.assertTrue(verdict["legs"])


if __name__ == "__main__":
    unittest.main()
