// SPDX-License-Identifier: GPL-3.0-or-later
//! Processor time of the probes and of this process.

use crate::fd::OwnedFd;
use crate::probe::bpf_sys::{bpf, fd_or_errno, obj_get_info};
use std::ffi::c_void;

const BPF_ENABLE_STATS: u32 = 32;
/// `run_time_ns` and `run_cnt` of `struct bpf_prog_info`, both `u64`.
const RUN_TIME_OFF: usize = 192;
const INFO_LEN: usize = 208;

/// What observing took so far. All numbers only grow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProbeCost {
    /// Runs of the probes.
    pub runs: u64,
    /// Time in the probes. Entering and leaving them is not in it.
    pub probe_ns: u64,
    /// Processor time of this process, for starting and for reading counters.
    pub process_ns: u64,
}

/// The kernel measures all BPF programs while this exists, also those of others.
#[derive(Debug)]
pub struct Measuring {
    _statistics: OwnedFd,
}

impl Measuring {
    /// Switches the measuring on.
    ///
    /// # Errors
    ///
    /// Says why it is not possible. It needs Linux 5.8 and `CAP_SYS_ADMIN`.
    pub fn begin() -> Result<Self, String> {
        // `BPF_STATS_RUN_TIME`
        let mut kind = 0u32;
        // SAFETY: the kernel reads these four bytes during the call.
        let answer = unsafe { bpf(BPF_ENABLE_STATS, (&raw mut kind).cast::<c_void>(), 4) };
        match fd_or_errno(answer) {
            Ok(statistics) => Ok(Self {
                _statistics: statistics,
            }),
            Err(libc::EPERM) => Err("only root can do that".to_owned()),
            Err(errno) => Err(format!(
                "the kernel answers: {}",
                std::io::Error::from_raw_os_error(errno)
            )),
        }
    }
}

/// The sum of these programs.
pub(crate) fn of_programs<'a>(
    programs: impl Iterator<Item = &'a OwnedFd>,
) -> Result<ProbeCost, String> {
    let mut cost = ProbeCost::default();
    for program in programs {
        let mut info = [0u8; INFO_LEN];
        let got = obj_get_info(program.as_raw_fd(), &mut info)
            .map_err(|errno| std::io::Error::from_raw_os_error(errno).to_string())?;
        if (got as usize) < INFO_LEN {
            return Err("this kernel does not measure programs".to_owned());
        }
        let number = |offset: usize| {
            let bytes = std::array::from_fn(|index| info[offset + index]);
            u64::from_ne_bytes(bytes)
        };
        cost.probe_ns = cost.probe_ns.saturating_add(number(RUN_TIME_OFF));
        cost.runs = cost.runs.saturating_add(number(RUN_TIME_OFF + 8));
    }
    cost.process_ns = crate::host::process_ns().map_err(|err| err.to_string())?;
    Ok(cost)
}
