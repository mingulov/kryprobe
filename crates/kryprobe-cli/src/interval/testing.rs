// SPDX-License-Identifier: GPL-3.0-or-later
//! Readings, a kernel side and a clock for tests.

use super::{Clock, Counters};
use crate::live::LiveError;
use kryprobe_abi::kcrypto_ctx::{KCtxKey, VCtx};
use kryprobe_privilege::call_origin::{CallOrigin, Origin};
use kryprobe_privilege::kcrypto_backend::{
    CallIdentity, Caller, CtxSnapshot, CumulativeReading, FinalReading, KeyInUse, LossTotals,
    RetireCandidate,
};
use kryprobe_privilege::kcrypto_lifecycle::proc_crypto::ProcCryptoEntry;
use kryprobe_privilege::probe_cost::ProbeCost;
use std::collections::{BTreeMap, HashMap};

pub(super) const NANOS: u64 = 1_000_000_000;
/// Calls that return to this address are made by the crypto API itself.
pub(super) const INSIDE_THE_API: u64 = 0xc0de;

/// A caller row of process `tgid` with 16 bytes for each call.
pub(super) fn caller(tgid: u32, calls: u64) -> CtxSnapshot {
    CtxSnapshot {
        key: KCtxKey {
            kh: 1,
            cgroup: 7,
            tgid,
            uid: 1000,
            start_ns: 100 + u64::from(tgid),
            key_bytes: 0,
            errno: 0,
            caller: 0,
        },
        val: VCtx {
            calls,
            bytes: calls * 16,
            last_ns: calls,
            ..VCtx::default()
        },
    }
}

/// The same for a function of the crypto library.
pub(super) fn library_caller(tgid: u32, calls: u64) -> CtxSnapshot {
    let mut row = caller(tgid, calls);
    row.key.kh = LIBRARY_ROW;
    row
}

const LIBRARY_ROW: u64 = 2;

/// A reading without loss; its totals match its rows.
pub(super) fn reading(callers: &[CtxSnapshot]) -> CumulativeReading {
    let calls = |of_library: bool| {
        let rows = callers.iter();
        rows.filter(|row| (row.key.kh == LIBRARY_ROW) == of_library)
            .map(|row| row.val.calls)
            .sum()
    };
    let library = CallIdentity {
        family: "library",
        operation: "digest",
        result: "ok",
        context: "process",
        algorithm: "sha256".to_owned(),
        driver: None,
        library_function: Some("sha256"),
        bytes_known: true,
    };
    CumulativeReading {
        read_start_ns: 0,
        read_end_ns: 0,
        callers: callers.to_vec(),
        identities: HashMap::from([
            (
                1,
                CallIdentity {
                    family: "skcipher",
                    operation: "encrypt",
                    result: "ok",
                    context: "process",
                    algorithm: "cbc(aes)".to_owned(),
                    driver: Some("cbc-aes-aesni".to_owned()),
                    library_function: None,
                    bytes_known: true,
                },
            ),
            (LIBRARY_ROW, library),
        ]),
        identity_table_full: false,
        identity_overflows: 0,
        total_calls: calls(false),
        library_calls: calls(true),
        losses: LossTotals {
            skipped_runs: Some(0),
            skipped_library_runs: Some(0),
            ..LossTotals::default()
        },
        skipped_at: BTreeMap::new(),
        library_unavailable: Vec::new(),
    }
}

/// Plays back readings. The clock is shared through `now`.
pub(super) struct Script<'a> {
    pub(super) readings: std::vec::IntoIter<CumulativeReading>,
    pub(super) quiescent: bool,
    pub(super) now: &'a std::cell::Cell<u64>,
    /// Rows whose name is not known (any more).
    pub(super) nameless: Vec<KCtxKey>,
    /// How long each reading takes.
    pub(super) read_time_ns: u64,
    /// How long it takes to detach the hooks.
    pub(super) detach_time_ns: u64,
    pub(super) retired: Vec<KCtxKey>,
    pub(super) finished: bool,
    /// What `/proc/crypto` lists.
    pub(super) drivers: Vec<ProcCryptoEntry>,
    /// The kernel runs no probes at these times.
    pub(super) switched_off_ns: std::ops::Range<u64>,
    /// Somebody asked for the own cost.
    pub(super) measured: bool,
    /// The keys in use, when somebody asked for them.
    pub(super) keys: Option<Vec<KeyInUse>>,
    pub(super) keys_without_place: u64,
    /// Readings that were still to come when the keys were read.
    pub(super) readings_after_keys: Vec<usize>,
}

impl<'a> Script<'a> {
    pub(super) fn new(now: &'a std::cell::Cell<u64>, readings: Vec<CumulativeReading>) -> Self {
        Self {
            readings: readings.into_iter(),
            quiescent: true,
            now,
            nameless: Vec::new(),
            read_time_ns: 5,
            detach_time_ns: 0,
            retired: Vec::new(),
            finished: false,
            drivers: Vec::new(),
            switched_off_ns: 0..0,
            measured: false,
            keys: None,
            keys_without_place: 0,
            readings_after_keys: Vec::new(),
        }
    }

    fn next(&mut self) -> Result<CumulativeReading, LiveError> {
        let mut reading = self
            .readings
            .next()
            .ok_or_else(|| LiveError::Internal("no more readings".to_owned()))?;
        reading.read_start_ns = self.now.get();
        self.now.set(self.now.get() + self.read_time_ns);
        reading.read_end_ns = self.now.get();
        Ok(reading)
    }
}

impl Counters for Script<'_> {
    fn read(&mut self) -> Result<CumulativeReading, LiveError> {
        assert!(!self.finished, "read after finish");
        self.next()
    }

    fn callers(&mut self, rows: &[(KCtxKey, &CallIdentity)]) -> Result<Vec<Caller>, LiveError> {
        let caller = |(key, _): &(KCtxKey, &CallIdentity)| match self.nameless.contains(key) {
            true => Caller::default(),
            false => Caller {
                command: Some(format!("cmd{}", key.tgid)),
                origin: Some(Origin {
                    kind: CallOrigin::Random,
                    function: Some("_get_random_bytes".to_owned()),
                    inner: key.caller == INSIDE_THE_API,
                }),
                cgroup_path: Some(format!("/system.slice/job{}.service", key.tgid)),
                ..Caller::default()
            },
        };
        Ok(rows.iter().map(caller).collect())
    }

    fn driver(&mut self, name: &str) -> Option<ProcCryptoEntry> {
        self.drivers
            .iter()
            .find(|entry| entry.driver.as_deref() == Some(name))
            .cloned()
    }

    fn retire(&mut self, rows: &[RetireCandidate]) -> Result<Vec<KCtxKey>, LiveError> {
        let keys: Vec<_> = rows.iter().map(|row| row.key).collect();
        self.retired.extend(&keys);
        Ok(keys)
    }

    fn finish(&mut self) -> Result<FinalReading, LiveError> {
        self.finished = true;
        self.now.set(self.now.get() + self.detach_time_ns);
        Ok(FinalReading {
            reading: self.next()?,
            quiescent: self.quiescent,
        })
    }

    fn cost(&mut self) -> Result<Option<ProbeCost>, LiveError> {
        // Three runs a second.
        let seconds = self.now.get() / NANOS;
        Ok(self.measured.then_some(ProbeCost {
            runs: seconds * 3,
            probe_ns: seconds * 1_000,
            process_ns: seconds * 100,
        }))
    }

    fn keys(&mut self) -> Result<Option<(Vec<KeyInUse>, u64)>, LiveError> {
        self.readings_after_keys.push(self.readings.len());
        Ok(self
            .keys
            .clone()
            .map(|keys| (keys, self.keys_without_place)))
    }

    fn switched_off(&mut self) -> bool {
        self.switched_off_ns.contains(&self.now.get())
    }
}

/// Time passes only while waiting and reading.
pub(super) struct FakeClock<'a> {
    pub(super) now: &'a std::cell::Cell<u64>,
    /// When the stop signal arrives.
    pub(super) signal_at_ns: Option<u64>,
    /// When the first interval began.
    pub(super) begun_at_ns: Option<u64>,
}

impl Clock for FakeClock<'_> {
    fn wait_until(&mut self, deadline_ns: u64) -> Result<Option<&'static str>, LiveError> {
        // Like the real clock: a signal that came during a reading counts.
        let until = deadline_ns.max(self.now.get());
        if let Some(signal) = self.signal_at_ns.filter(|at| *at < until) {
            self.now.set(self.now.get().max(signal));
            return Ok(Some("sigterm"));
        }
        self.now.set(until);
        Ok(None)
    }

    fn now(&self) -> Result<u64, LiveError> {
        Ok(self.now.get())
    }

    fn utc(&self) -> String {
        crate::token::format_unix_utc(self.now.get() / NANOS)
    }

    fn begun(&mut self) {
        self.begun_at_ns = Some(self.now.get());
    }
}
