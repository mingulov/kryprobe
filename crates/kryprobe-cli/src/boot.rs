// SPDX-License-Identifier: GPL-3.0-or-later
//! Opt-in boot capture legs (v0.5.0).
//!
//! Phase 3 reuses the Phase 2 readiness contract at boot: the same
//! counted 32-row ahash digest canary gates `live_since`, the same
//! `kryprobe.api-return-session/v1` bytes carry the readiness receipt
//! and pre-live rows, and the same R-vocabulary names every refusal.
//! No BPF, schema, or refusal-vocabulary changes live here.
//!
//! Three legs, one shared layout:
//!
//! - `boot capture` (the unit's `ExecStart`): runs the gated capture,
//!   lands `session.json` + human/JSON/JSONL renders + `timing.json`
//!   under `/run/kryprobe/boot/<boot-id>/`, and releases boot ordering
//!   through the `Type=notify` `READY` point — at the gate's live
//!   decision, or at its terminal failure. The measurement window
//!   keeps running after `READY`; boot does not wait for it.
//! - `boot finalize` (the unit's `ExecStopPost`, the owned failure
//!   handler): persists the systemd service result and synthesizes a
//!   boot failure receipt when the capture left none (systemd kill on
//!   `TimeoutStartSec`, or a typed pre-gate error). Always exits 0:
//!   boot MUST continue, and an explicit coverage failure rides the
//!   receipt instead of a silent skip.
//! - `boot persist` (the companion oneshot unit, queue-started by the
//!   capture unit's `ExecStopPost` after finalize — `systemctl start
//!   --no-block`, fire-and-forget so the stop job never waits on
//!   persistence or storage — once writable local storage is
//!   available): copies the boot directory into
//!   `/var/lib/kryprobe/boot/<boot-id>/` and hashes it. A second boot
//!   creates a distinct boot-ID directory and preserves the first
//!   boot's files. Shutdown persistence is best-effort: the trigger
//!   can fire during a shutdown stop, and the queued start may then
//!   never run.
//!
//! Every path, unit name, file name, timeout, and ordering target is a
//! constant in this module: the unit files under
//! `packaging/systemd/` are generated from them (`boot units`), and a
//! golden test refuses drift. Nothing here is copy-pasted.
//!
//! Failure-receipt mapping (synthesis reuses R-vocabulary only):
//!
//! | rundir state | service result | synthesized `failure_reason` |
//! |---|---|---|
//! | `session.json` present | any | (no synthesis — the capture emitted) |
//! | `failure.txt` present | any | `canary_attach_shortfall:hook=unknown,bucket=unobserved` |
//! | else | `timeout` | `canary_timeout:seen=0,elapsed_ms=<t0-measured, else unknown>` |
//! | else | other | `canary_attach_shortfall:hook=unknown,bucket=unobserved` |
//!
//! The synthesized `elapsed_ms` on the timeout row is measured from the
//! capture's `started_ns` stamp when it survived; without a t0 the
//! duration is genuinely unknown (systemd's verdict proves only that
//! the unit's bound — possibly a drop-in override, not the stock 30 s
//! — expired), so the receipt says `unknown` rather than fabricating
//! a number. The synthesized session carries zero rows, `Unproven`
//! consistency, a `failed` terminal, and `Unavailable` attach coverage
//! — an explicit incomplete receipt, never a fabricated measurement.

use crate::live::{GateSignal, LiveError, LiveOutcome};
use kryprobe_report::api_session::{ApiSessionAssembly, assemble_api_session};
use kryprobe_report::{
    ApiReturnSession, ApiSessionTerminal, ApiTerminalState, AttachCoverage, ReadinessReceipt,
};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};

/// Capture unit name (the `Type=notify` gated capture).
pub const BOOT_UNIT_NAME: &str = "kryprobe-boot.service";
/// Persistence unit name (the companion oneshot after local storage).
pub const BOOT_PERSIST_UNIT_NAME: &str = "kryprobe-boot-persist.service";
/// The single bound, seconds, from systemd process execution to
/// `live_since` (frozen by the release plan; the unit pins it as
/// `TimeoutStartSec`, and the capture notifies `READY` at the gate
/// decision so the enforced bound IS the execution-to-live bound).
pub const BOOT_START_TIMEOUT_SECS: u64 = 30;
/// Active output root (tmpfs, per-boot).
pub const BOOT_RUN_ROOT: &str = "/run/kryprobe/boot";
/// Persistent store root (writable local storage).
pub const BOOT_STORE_ROOT: &str = "/var/lib/kryprobe/boot";
/// Default capture window, seconds (boot-lean: the window runs after
/// `READY`, so it never holds boot ordering; 30 s spans the first
/// cryptsetup device-mapper load with margin — tune per host).
pub const BOOT_DEFAULT_DURATION_SECS: u64 = 30;
/// Default install prefix for generated unit files (matches
/// `packaging/install.sh --prefix`).
pub const BOOT_DEFAULT_PREFIX: &str = "/usr/local";
/// Binary path under a prefix (the installed layout).
pub const BOOT_EXE_REL: &str = "bin/kryprobe";

/// Ordering set: units this capture runs before. Every generated
/// `systemd-cryptsetup@…` instance orders itself after
/// `cryptsetup-pre.target`, so that edge holds each device setup back
/// until the capture is live. `cryptsetup.target` alone would not: it
/// is reached after the devices are set up, and orders nothing
/// against the instances.
///
/// `initrd-switch-root.target` matters on the way out: leaving the
/// initramfs stops this unit, and systemd finishes a stop before it
/// starts a unit ordered after it. Without the edge the root switches
/// while the evidence is still being written. The target exists only
/// in an initramfs, so the edge is inert in the real root.
pub const BOOT_ORDER_BEFORE: &[&str] = &[
    "cryptsetup-pre.target",
    "cryptsetup.target",
    "initrd-switch-root.target",
];
/// `TimeoutStopSec=`: how long a stop may hold the boot while a live
/// capture detaches and writes its evidence (about 2.5 s on the tested
/// guest). systemd kills the capture after that and finalize records
/// the loss.
pub const BOOT_STOP_TIMEOUT_SECS: u64 = 15;
/// `cryptsetup-pre.target` is passive (systemd.special(7)): it only
/// joins the boot transaction, and only then orders anything, when
/// the unit that wants to run before it pulls it in.
pub const BOOT_ORDER_WANTS: &[&str] = &["cryptsetup-pre.target"];
/// Persistence ordering: after writable local storage, and ONLY
/// that — ordering WITHOUT activation (no mount-pulling directive
/// rides alongside: `RequiresMountsFor=` would create effective
/// `Requires=`+`After=` and could pull an inactive `noauto` mount, so
/// an unavailable store fails loudly instead of being dragged up).
/// Deliberately NOT after the capture unit: persist is trigger-only
/// (the capture unit's `ExecStopPost` starts it after finalize),
/// because `After=` on a `Type=notify` unit releases at `READY` —
/// ~30 s before the evidence lands — so a boot-transaction run would
/// always be premature and degrade the boot.
pub const BOOT_PERSIST_AFTER: &[&str] = &["local-fs.target"];

/// `session.json`: canonical api-return-session/v1 bytes (readiness
/// receipt + rows + terminal receipt).
pub const BOOT_FILE_SESSION: &str = "session.json";
/// `readiness.json`: the extracted readiness receipt object.
pub const BOOT_FILE_READINESS: &str = "readiness.json";
/// `report.txt`: human render (same bytes as live `report`).
pub const BOOT_FILE_REPORT_TXT: &str = "report.txt";
/// `report.json`: JSON render (same bytes as live `report`).
pub const BOOT_FILE_REPORT_JSON: &str = "report.json";
/// `events.jsonl`: JSONL render (same bytes as live `report`).
pub const BOOT_FILE_EVENTS_JSONL: &str = "events.jsonl";
/// `timing.json`: execution-to-live duration record.
pub const BOOT_FILE_TIMING: &str = "timing.json";
/// `service-result.txt`: systemd service result, verbatim.
pub const BOOT_FILE_SERVICE_RESULT: &str = "service-result.txt";
/// `failure.txt`: capture-owned typed-error handoff to finalize.
pub const BOOT_FILE_FAILURE: &str = "failure.txt";
/// `started_ns`: capture's monotonic t0 stamp (rundir only — the
/// persist list excludes it; `timing.json` carries t0 forward).
pub const BOOT_FILE_STARTED: &str = "started_ns";
/// `SHA256SUMS`: hashes over the persisted files (storedir only).
pub const BOOT_FILE_SHA256SUMS: &str = "SHA256SUMS";

/// Files the persist leg copies, in `SHA256SUMS` order. `started_ns`
/// stays behind (rundir-local); `SHA256SUMS` is written fresh.
pub const BOOT_PERSISTED_FILES: &[&str] = &[
    BOOT_FILE_SESSION,
    BOOT_FILE_READINESS,
    BOOT_FILE_REPORT_TXT,
    BOOT_FILE_REPORT_JSON,
    BOOT_FILE_EVENTS_JSONL,
    BOOT_FILE_TIMING,
    BOOT_FILE_SERVICE_RESULT,
    BOOT_FILE_FAILURE,
];

/// Every file capture or finalize writes: a rundir holding any of these
/// at capture entry belongs to a PRIOR invocation, and a retry must
/// refuse rather than mix invocations (an old `session.json` would
/// otherwise survive under a new failure — the failed retry would
/// finalize against an earlier live session).
pub const BOOT_INVOCATION_FILES: &[&str] = &[
    BOOT_FILE_STARTED,
    BOOT_FILE_SESSION,
    BOOT_FILE_READINESS,
    BOOT_FILE_REPORT_TXT,
    BOOT_FILE_REPORT_JSON,
    BOOT_FILE_EVENTS_JSONL,
    BOOT_FILE_TIMING,
    BOOT_FILE_SERVICE_RESULT,
    BOOT_FILE_FAILURE,
];

/// Capture exit when the rundir holds a prior invocation's artifacts
/// (the retry refusal): distinct from internal 1 so finalize can tell
/// "this invocation refused, the evidence is another invocation's"
/// from a genuine capture failure and preserve the rundir instead of
/// rebinding the old session under a new verdict.
pub const BOOT_RETRY_REFUSAL_EXIT: i32 = 5;

/// Env override for the run root (tests and induced-failure boots).
pub const BOOT_ENV_RUN_ROOT: &str = "KRYPROBE_BOOT_RUN_ROOT";
/// Env override for the store root (tests and induced-failure boots).
pub const BOOT_ENV_STORE_ROOT: &str = "KRYPROBE_BOOT_STORE_ROOT";
/// Env override for the boot id (tests and induced-failure boots).
pub const BOOT_ENV_BOOT_ID: &str = "KRYPROBE_BOOT_ID";
/// Induction-only pre-gate stall in ms (fix 4): honored ONLY via the
/// induced-failure drop-in (the packaged units never set it — pinned),
/// slept after the t0 stamp write and before the gate wait so the
/// lowered-bound kill provably lands pre-READY. Deliberately NOT in
/// the overrides table: it is not production surface.
pub const BOOT_ENV_INDUCTION_STALL_MS: &str = "KRYPROBE_BOOT_INDUCTION_STALL_MS";
/// Stall cap: 1 hour (the recipe needs 30 s; the cap fails typos fast
/// instead of hanging a leg — and the unit bound kills first anyway).
pub const BOOT_STALL_MAX_MS: u64 = 3_600_000;

/// Maximum boot-id length (a UUID is 36; 128 leaves headroom while
/// bounding the path).
pub const BOOT_ID_MAX_LEN: usize = 128;
/// Maximum single-line detail length (`STATUS=`, `DETAIL=`,
/// service-result values).
pub const BOOT_LINE_MAX_CHARS: usize = 200;

/// Synthesized reason when the capture died without a receipt for a
/// typed reason (or never ran): coverage was never established, so
/// the incoherent-coverage bucket refuses — the true cause rides
/// `failure.txt` / the journal, never a new vocabulary word.
pub const BOOT_SYNTH_UNOBSERVED: &str = "canary_attach_shortfall:hook=unknown,bucket=unobserved";

/// Resolved boot layout: both roots plus the boot-ID-scoped dirs.
/// Every leg derives its paths from here — no other path literals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootLayout {
    /// Active output root.
    pub run_root: PathBuf,
    /// Persistent store root.
    pub store_root: PathBuf,
    /// This boot's id (validated).
    pub boot_id: String,
    /// Active boot directory (`run_root`/`boot_id`).
    pub rundir: PathBuf,
    /// Persistent boot directory (`store_root`/`boot_id`).
    pub storedir: PathBuf,
}

/// Explicit CLI overrides (each flag beats its env override).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LayoutOverrides {
    /// `--run-root` value.
    pub run_root: Option<PathBuf>,
    /// `--store-root` value.
    pub store_root: Option<PathBuf>,
    /// `--boot-id` value.
    pub boot_id: Option<String>,
}

/// Layout resolution failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutError {
    /// The boot id (explicit, env, or `/proc`-read) is malformed.
    InvalidBootId(String),
    /// `/proc/sys/kernel/random/boot_id` is unreadable and no override
    /// was given.
    BootIdUnreadable(String),
}

impl std::fmt::Display for LayoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidBootId(detail) => write!(f, "unusable boot id: {detail}"),
            Self::BootIdUnreadable(detail) => write!(f, "boot id unreadable: {detail}"),
        }
    }
}

impl std::error::Error for LayoutError {}

/// Validates one boot-id spelling: non-empty, bounded, UUID-shaped
/// (`[0-9a-fA-F-]`) — anything else (empty, traversal, separators,
/// controls) refuses. Fail-closed: an unvalidated id must never join
/// a path.
pub fn validate_boot_id(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("boot id is empty".to_owned());
    }
    if id.len() > BOOT_ID_MAX_LEN {
        return Err(format!("boot id exceeds {BOOT_ID_MAX_LEN} bytes"));
    }
    if !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err("boot id is not UUID-shaped ([0-9a-fA-F-] only)".to_owned());
    }
    Ok(())
}

/// Reads the kernel boot id under one proc root (bounded 4 KiB read,
/// trimmed). The empty string refuses — an absent id is environmental
/// data loss, never a default.
pub fn read_boot_id_from(proc_root: &Path) -> Result<String, String> {
    let path = proc_root.join("sys/kernel/random/boot_id");
    let text = std::fs::read_to_string(&path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    if text.len() > 4096 {
        return Err(format!("{} exceeds 4096 bytes", path.display()));
    }
    let id = text.trim().to_owned();
    if id.is_empty() {
        return Err(format!("{} is empty", path.display()));
    }
    Ok(id)
}

/// Resolves the layout: each flag beats its env override beats the
/// default; the boot id validates whatever its source (even `/proc`
/// — fail-closed). Env reads happen here, so tests inject explicit
/// overrides and never touch process env.
pub fn resolve_layout(overrides: &LayoutOverrides) -> Result<BootLayout, LayoutError> {
    let run_root = overrides.run_root.clone().unwrap_or_else(|| {
        std::env::var_os(BOOT_ENV_RUN_ROOT)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(BOOT_RUN_ROOT))
    });
    let store_root = overrides.store_root.clone().unwrap_or_else(|| {
        std::env::var_os(BOOT_ENV_STORE_ROOT)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(BOOT_STORE_ROOT))
    });
    let boot_id = match overrides.boot_id.clone() {
        Some(id) => id,
        // A lossy id carries U+FFFD, which the validation refuses.
        None => match std::env::var_os(BOOT_ENV_BOOT_ID)
            .map(|v| v.to_string_lossy().into_owned())
            .filter(|v| !v.is_empty())
        {
            Some(id) => id,
            None => read_boot_id_from(Path::new("/proc")).map_err(LayoutError::BootIdUnreadable)?,
        },
    };
    validate_boot_id(&boot_id).map_err(LayoutError::InvalidBootId)?;
    Ok(BootLayout {
        rundir: run_root.join(&boot_id),
        storedir: store_root.join(&boot_id),
        run_root,
        store_root,
        boot_id,
    })
}

/// Sanitizes one status/detail line: controls and non-ASCII become
/// `?` (a reason must never inject a second `STATUS=` line), then a
/// char-boundary truncate to [`BOOT_LINE_MAX_CHARS`]. Empty input
/// stays empty (the caller picks the fallback).
pub fn sanitize_single_line(text: &str) -> String {
    let flat: String = text
        .chars()
        .map(|c| {
            if c.is_control() || !c.is_ascii() {
                '?'
            } else {
                c
            }
        })
        .collect();
    if flat.len() <= BOOT_LINE_MAX_CHARS {
        return flat;
    }
    let mut end = BOOT_LINE_MAX_CHARS;
    while !flat.is_char_boundary(end) {
        end -= 1;
    }
    flat[..end].to_owned()
}

/// Resolves one `NOTIFY_SOCKET` value to a datagram address: a
/// leading `@` names an abstract socket (the `@` maps to the leading
/// NUL per the systemd protocol), anything else a filesystem path.
pub fn notify_addr(socket: &str) -> std::io::Result<std::os::unix::net::SocketAddr> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::SocketAddr;
    if let Some(name) = socket.strip_prefix('@') {
        SocketAddr::from_abstract_name(name.as_bytes())
    } else {
        SocketAddr::from_pathname(socket)
    }
}

/// Sends one `sd_notify` state datagram (no systemd client library —
/// the protocol is one datagram to `$NOTIFY_SOCKET`). Errors carry
/// the socket path, never the state bytes.
pub fn sd_notify_at(socket: &str, state: &str) -> std::io::Result<()> {
    use std::os::unix::net::UnixDatagram;
    let addr = notify_addr(socket)?;
    let sock = UnixDatagram::unbound()?;
    sock.send_to_addr(state.as_bytes(), &addr)
        .map_err(|err| std::io::Error::new(err.kind(), format!("notify to {socket}: {err}")))?;
    Ok(())
}

/// Renders one gate signal as its `(summary, state)` pair: the
/// summary rides human notes, the state rides the datagram. Both
/// arms send `READY=1` — live releases ordering by succeeding, and a
/// terminal failure releases it by completing (the receipt, not the
/// ordering, carries the verdict).
pub fn notify_state(signal: &GateSignal) -> (String, String) {
    match signal {
        GateSignal::Live { live_since_ns } => (
            format!("live live_since_ns={live_since_ns}"),
            format!("READY=1\nSTATUS=kryprobe boot live live_since_ns={live_since_ns}"),
        ),
        GateSignal::TerminalFailure { reason } => {
            let clean = sanitize_single_line(reason);
            (
                format!("not live: {clean}"),
                format!("READY=1\nSTATUS=kryprobe boot not live: {clean}"),
            )
        }
    }
}

/// The boot `READY` notifier: exactly-once `sd_notify` over one
/// socket (or a recorded skip without one — manual runs have no
/// `$NOTIFY_SOCKET` and must not fail over it). Notes drain to
/// stderr at leg end; a failed send is loud, never fatal (capture
/// evidence outranks the ordering signal, and the process exit still
/// releases ordering).
#[derive(Debug)]
pub struct BootNotify {
    socket: Option<String>,
    fired: AtomicBool,
    notes: Mutex<Vec<String>>,
}

impl BootNotify {
    /// Builds the notifier over one socket (`None` records skips).
    pub fn new(socket: Option<String>) -> Self {
        Self {
            socket,
            fired: AtomicBool::new(false),
            notes: Mutex::new(Vec::new()),
        }
    }

    /// Reads `$NOTIFY_SOCKET` (`None` when unset or empty).
    pub fn socket_from_env() -> Option<String> {
        std::env::var("NOTIFY_SOCKET")
            .ok()
            .filter(|v| !v.is_empty())
    }

    /// Fires once: the first call notifies (or records the skip),
    /// later calls are silent no-ops. Infallible by construction —
    /// safe as the capture-thread hook.
    pub fn fire(&self, signal: &GateSignal) {
        if self.fired.swap(true, Ordering::SeqCst) {
            return;
        }
        let (summary, state) = notify_state(signal);
        match self.socket.as_deref() {
            None => self.note(format!("notify skipped (no NOTIFY_SOCKET; {summary})")),
            Some(socket) => match sd_notify_at(socket, &state) {
                Ok(()) => self.note(format!("notified READY ({summary})")),
                Err(err) => self.note(format!("notify failed ({err}; {summary})")),
            },
        }
    }

    /// Backstop: notifies a terminal failure only when the gate hook
    /// never fired (pre-gate errors, stops before decision). Calling
    /// it unconditionally after every path keeps exactly-once
    /// ordering release without reasoning about which arm ran.
    pub fn backstop_failure(&self, reason: &str) {
        self.fire(&GateSignal::TerminalFailure {
            reason: reason.to_owned(),
        });
    }

    /// Whether the notifier fired (tests assert the gate-vs-backstop
    /// split through this plus the drained notes).
    pub fn fired(&self) -> bool {
        self.fired.load(Ordering::SeqCst)
    }

    /// Drains the recorded notes, in order.
    pub fn drain_notes(&self) -> Vec<String> {
        self.notes
            .lock()
            .map(|mut notes| std::mem::take(&mut *notes))
            .unwrap_or_default()
    }

    fn note(&self, text: String) {
        if let Ok(mut notes) = self.notes.lock() {
            notes.push(text);
        }
    }
}

/// Quotes one executable path per systemd command-line syntax: a
/// plain path renders bare (goldens stay literal); a path carrying
/// whitespace, quotes, backslashes, or an apostrophe renders
/// double-quoted with `\` and `"` escaped (an apostrophe is literal
/// inside double quotes, but parses as quoting syntax when bare).
/// Every `%` doubles to `%%` unconditionally — specifiers expand
/// even inside quotes, so a bare `%` would rewrite the path at
/// runtime. Control bytes can never render — the parse layer refuses
/// them in `--prefix` (a newline would inject a unit directive, and
/// no quoting survives it) — and neither can an apostrophe reach a
/// generated unit (PID 1 rejects apostrophe executable paths at
/// load, so the parse layer refuses those prefixes too); the quote
/// trigger only keeps a direct render from corrupting the line.
pub fn systemd_quote_exe(exe: &str) -> String {
    let spec = exe.replace('%', "%%");
    if !exe
        .bytes()
        .any(|b| b == b' ' || b == b'\t' || b == b'"' || b == b'\\' || b == b'\'')
    {
        return spec;
    }
    let mut out = String::with_capacity(spec.len() + 2);
    out.push('"');
    for c in spec.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// Renders the capture unit for one binary path. Every systemd fact
/// comes from this module's constants — the checked-in file is a
/// golden of this function, never a hand copy.
pub fn render_capture_unit(exe: &str, prefix: &str) -> String {
    let before = BOOT_ORDER_BEFORE.join(" ");
    let wants = BOOT_ORDER_WANTS.join(" ");
    let quoted = systemd_quote_exe(exe);
    format!(
        "# Generated by `kryprobe boot units --prefix {prefix}` — do not hand-edit.\n\
         # Source of truth: `kryprobe-cli/src/boot.rs` (`render_capture_unit`).\n\
         # KryProbe opt-in boot capture (v0.5.0): a gated 32-row ahash\n\
         # canary capture runs before cryptsetup; Type=notify releases boot\n\
         # ordering at live_since or a terminal readiness failure. No\n\
         # Condition*= gates: every failure path leaves an explicit receipt\n\
         # (fail-loud, never silent skip).\n\
         [Unit]\n\
         Description=KryProbe boot capture (opt-in)\n\
         DefaultDependencies=no\n\
         # Every systemd-cryptsetup@ instance starts after\n\
         # cryptsetup-pre.target. That target is passive, so this unit has\n\
         # to pull it in for the ordering to hold device setup back.\n\
         Wants={wants}\n\
         Before={before}\n\
         \n\
         [Service]\n\
         Type=notify\n\
         NotifyAccess=main\n\
         TimeoutStartSec={}s\n\
         TimeoutStopSec={BOOT_STOP_TIMEOUT_SECS}s\n\
         Restart=no\n\
         ExecStart={quoted} boot capture --duration {}\n\
         ExecStopPost={quoted} boot finalize\n\
         ExecStopPost=-/usr/bin/systemctl start --no-block {BOOT_PERSIST_UNIT_NAME}\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        BOOT_START_TIMEOUT_SECS, BOOT_DEFAULT_DURATION_SECS,
    )
}

/// Renders the persistence unit for one binary path (same golden
/// rule as [`render_capture_unit`]).
pub fn render_persist_unit(exe: &str, prefix: &str) -> String {
    let after = BOOT_PERSIST_AFTER.join(" ");
    let quoted = systemd_quote_exe(exe);
    format!(
        "# Generated by `kryprobe boot units --prefix {prefix}` — do not hand-edit.\n\
         # Source of truth: `kryprobe-cli/src/boot.rs` (`render_persist_unit`).\n\
         # KryProbe boot evidence persistence (v0.5.0): copies the active\n\
         # /run boot directory into the persistent store after writable local\n\
         # storage is available, then hashes. Trigger-only (no [Install]):\n\
         # the capture unit starts this from ExecStopPost after finalize,\n\
         # so it always runs after the evidence is complete — a failed\n\
         # capture still persists its failure receipt.\n\
         [Unit]\n\
         Description=KryProbe boot evidence persistence (opt-in)\n\
         DefaultDependencies=no\n\
         After={after}\n\
         # Evidence store: {BOOT_STORE_ROOT} (ordered after {after} only;\n\
         # this unit pulls no mounts and fails loudly without the store).\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         Restart=no\n\
         ExecStart={quoted} boot persist\n",
    )
}

/// Renders both unit files for one install prefix (`{prefix}` +
/// [`BOOT_EXE_REL`] is the binary path).
pub fn render_units(prefix: &str) -> (String, String) {
    let exe = if prefix == "/" {
        format!("/{}", BOOT_EXE_REL)
    } else {
        format!("{prefix}/{}", BOOT_EXE_REL)
    };
    (
        render_capture_unit(&exe, prefix),
        render_persist_unit(&exe, prefix),
    )
}

/// Capture-owned typed-error handoff (`failure.txt`): the `ExecStart`
/// leg writes it when the capture dies without a receipt (missing
/// object, pre-gate denial, internal defect); finalize maps it to
/// the synthesized R-vocabulary reason. The free-form detail never
/// enters a receipt — it rides this file and the journal only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootFailureNote {
    /// Capture exit code for this error.
    pub exit: i32,
    /// Milliseconds from t0 to the error.
    pub elapsed_ms: u64,
    /// Sanitized one-line detail.
    pub detail: String,
}

/// Serializes one failure note (`KEY=value` lines).
pub fn render_failure_note(note: &BootFailureNote) -> String {
    format!(
        "CAUSE=capture_error\nEXIT={}\nELAPSED_MS={}\nDETAIL={}\n",
        note.exit,
        note.elapsed_ms,
        sanitize_single_line(&note.detail),
    )
}

/// Parses one `failure.txt` (`None` on any shape break — the caller
/// treats present-but-unparsable as a typed failure with unknown
/// detail, loudly).
pub fn parse_failure_note(text: &str) -> Option<BootFailureNote> {
    let mut exit = None;
    let mut elapsed_ms = None;
    let mut detail = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("EXIT=") {
            exit = Some(value.parse::<i32>().ok()?);
        } else if let Some(value) = line.strip_prefix("ELAPSED_MS=") {
            elapsed_ms = Some(value.parse::<u64>().ok()?);
        } else if let Some(value) = line.strip_prefix("DETAIL=") {
            detail = Some(value.to_owned());
        } else if line == "CAUSE=capture_error" || line.is_empty() {
            // Recognized header / trailing newline.
        } else {
            return None;
        }
    }
    Some(BootFailureNote {
        exit: exit?,
        elapsed_ms: elapsed_ms?,
        detail: detail?,
    })
}

/// Execution-to-live duration record (`timing.json`): digit strings
/// (or null) in one flat object, compact plus a trailing newline.
/// `live_since_ns`/`exec_to_live_ms` are null exactly when the gate
/// never declared live. `started_monotonic_ns` is the capture t0 when
/// the stamp survived, else the honest string `"unknown"` — a missing
/// t0 is never papered over with a substituted clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootTiming {
    /// Capture t0 (monotonic ns), when the stamp survived (`None`
    /// renders as `"unknown"`, never a fabricated clock).
    pub started_ns: Option<u64>,
    /// Gate `live_since` (monotonic ns), when declared.
    pub live_since_ns: Option<u64>,
    /// Total execution-to-live in ms, when declared AND measurable
    /// (without a genuine t0 the total is unknowable, so it stays
    /// null even beside a recovered `live_since` — never a fake `0`).
    pub exec_to_live_ms: Option<u64>,
}

/// Serializes one timing record.
pub fn render_timing(timing: &BootTiming) -> String {
    let mut text = serde_json::to_string(&serde_json::json!({
        "started_monotonic_ns": match timing.started_ns {
            Some(ns) => ns.to_string(),
            None => "unknown".to_owned(),
        },
        "live_since_ns": timing.live_since_ns.map(|n| n.to_string()),
        "exec_to_live_ms": timing.exec_to_live_ms.map(|n| n.to_string()),
    }))
    .expect("timing renders");
    text.push('\n');
    text
}

/// Measures the execution-to-live total in ms: `Some` only when BOTH
/// a genuine t0 and live exist AND the clock is not inverted
/// (t0 ≤ live). An inverted clock proves nothing, so the total is
/// unknown — never a saturating-subtraction `0` (fix 4'').
fn exec_total_ms(started_ns: Option<u64>, live_since_ns: Option<u64>) -> Option<u64> {
    match (started_ns, live_since_ns) {
        (Some(t0), Some(live)) if t0 <= live => Some((live - t0) / 1_000_000),
        _ => None,
    }
}

/// Extracts the readiness receipt object from canonical session/v1
/// bytes (compact plus a trailing newline). The value equals the
/// embedded `readiness` object; a foreign document refuses instead
/// of yielding a partial receipt.
pub fn extract_readiness_json(session_bytes: &[u8]) -> Result<String, String> {
    let doc: serde_json::Value = serde_json::from_slice(session_bytes)
        .map_err(|_| "session bytes are not JSON".to_owned())?;
    let readiness = doc
        .get("readiness")
        .ok_or_else(|| "session has no readiness object".to_owned())?;
    if !readiness.is_object() {
        return Err("session readiness is not an object".to_owned());
    }
    let mut text =
        serde_json::to_string(readiness).map_err(|_| "readiness does not render".to_owned())?;
    text.push('\n');
    Ok(text)
}

/// Capture-leg configuration (resolved layout, window, t0, socket).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootCaptureConfig {
    /// Resolved boot layout.
    pub layout: BootLayout,
    /// Capture window in seconds.
    pub duration_secs: u64,
    /// Execution t0 (monotonic ns — stamped by the caller at leg
    /// entry, the true execution start).
    pub started_ns: u64,
    /// `NOTIFY_SOCKET` value (`None` records the skip).
    pub notify_socket: Option<String>,
    /// Induction-only pre-gate stall in ms (fix 4): slept after the
    /// t0 stamp write, before the gate wait — `None` in production
    /// (the packaged units never set it), `Some` only via a test
    /// induction drop-in. Pre-validated (`parse_induction_stall_ms`).
    pub induction_stall_ms: Option<u64>,
}

/// Writes text atomically into the rundir (the shared atomic seam —
/// private evidence stays 0600: the temp file is created `0600`
/// before any byte lands, and the rename replaces-never-follows, so
/// a symlink at the destination is replaced, never written through).
fn write_rundir_file(rundir: &Path, name: &str, text: &str) -> std::io::Result<()> {
    kryprobe_report::write_str_atomic(&rundir.join(name), text).map_err(std::io::Error::other)
}

/// Ensures a directory the leg WRITES (capture/finalize rundir, persist
/// storedir) is an owned private directory BEFORE any write lands: it
/// must exist as a real directory (never a symlink), belong to the
/// caller, and carry exactly `0700` (enforced, then verified — a
/// permissive pre-existing dir is tightened, not trusted). Any failure
/// names its reason; callers fail loudly and write nothing (capture
/// and persist exit nonzero; finalize notes to the journal and still
/// exits 0, because boot MUST continue — but the receipt is then lost
/// loudly, never written half-confined).
///
/// Trust boundary: the operator-given RUN roots (`--run-root`,
/// env, defaults) are followed like any operator path (a symlinked
/// run root is the operator's own spelling); STORE paths must be
/// symlink-free — persist's preflight refuses symlink components
/// before this function ever runs (a symlinked store root could
/// redirect under an automount). The kryprobe-managed entries under
/// either root (the boot-ID dirs, every copied file) are never links.
/// A swapped parent mid-leg races this check-then-use shape — the
/// documented residual, shared with the atomic seam; the per-file
/// `O_NOFOLLOW` opens close the plantable race, which is the one an
/// unprivileged sibling could win, and persist re-checks the
/// canonical store path after the create.
fn ensure_owned_private_dir(dir: &Path, role: &str) -> Result<(), String> {
    if let Err(err) = std::fs::create_dir_all(dir) {
        return Err(format!("cannot create {role} {}: {err}", dir.display()));
    }
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|err| format!("cannot stat {role} {}: {err}", dir.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{} {} is a symlink; refusing to write through it",
            role,
            dir.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!("{} {} is not a directory", role, dir.display()));
    }
    if meta.uid() != kryprobe_privilege::host::effective_uid() {
        return Err(format!(
            "{} {} is not owned by the caller; refusing",
            role,
            dir.display()
        ));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|err| format!("cannot restrict {role} {}: {err}", dir.display()))?;
    let mode = std::fs::metadata(dir)
        .map_err(|err| format!("cannot re-stat {role} {}: {err}", dir.display()))?
        .permissions()
        .mode()
        & 0o777;
    if mode != 0o700 {
        return Err(format!(
            "{} {} restricts to {mode:o}, not 700; refusing",
            role,
            dir.display()
        ));
    }
    Ok(())
}

/// Checks a directory the leg only READS (persist's rundir): it must
/// exist as a real directory, never a symlink — reads must not escape
/// through a planted link. Modes and ownership are the writer's
/// enforcement (capture/finalize own the rundir); the reader only
/// refuses to follow.
fn check_readable_dir(dir: &Path, role: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "{role} {} is a symlink; refusing to read through it",
            dir.display()
        )),
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(format!("{role} {} is not a directory", dir.display())),
        Err(_) => Err(format!(
            "{role} {} is missing (capture never ran?)",
            dir.display()
        )),
    }
}

/// Lists the prior-invocation artifacts present in a rundir (any
/// [`BOOT_INVOCATION_FILES`] entry, including a symlink planted under
/// an artifact name — either way the directory is not fresh). Empty
/// means this invocation owns the directory.
fn prior_invocation_files(rundir: &Path) -> Vec<&'static str> {
    BOOT_INVOCATION_FILES
        .iter()
        .copied()
        .filter(|name| std::fs::symlink_metadata(rundir.join(name)).is_ok())
        .collect()
}

/// Parses one induction-stall value: strict ASCII digits,
/// `1..=BOOT_STALL_MAX_MS` (`None` on empty, non-digits, zero,
/// overflow, or over-cap — a malformed stall must fail the leg at the
/// parse layer, never silently unstall it).
pub fn parse_induction_stall_ms(raw: &str) -> Option<u64> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match raw.parse::<u64>() {
        Ok(ms) if (1..=BOOT_STALL_MAX_MS).contains(&ms) => Some(ms),
        _ => None,
    }
}

/// Reads the induction-only stall from the environment: `Ok(None)`
/// when unset or empty (empty means unset, like every `BOOT_ENV_*`),
/// `Ok(Some(ms))` when well-formed, `Err` (loud, at the caller — exit
/// 2, operator input) when malformed or non-UTF-8 (RR4 minor 4: a
/// non-UTF-8 value must fail the leg, never silently unstall it).
pub fn induction_stall_from_env() -> Result<Option<u64>, String> {
    let raw = match std::env::var(BOOT_ENV_INDUCTION_STALL_MS) {
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!(
                "{BOOT_ENV_INDUCTION_STALL_MS} is not valid Unicode \
                 (strict digits, 1..={} ms)",
                BOOT_STALL_MAX_MS,
            ));
        }
        Ok(raw) => raw,
    };
    if raw.is_empty() {
        return Ok(None);
    }
    parse_induction_stall_ms(&raw).map(Some).ok_or_else(|| {
        format!(
            "{BOOT_ENV_INDUCTION_STALL_MS}={raw:?} is malformed (strict digits, 1..={} ms)",
            BOOT_STALL_MAX_MS,
        )
    })
}

/// Runs one capture leg with an injected capture function: production
/// passes [`production_capture`]; tests pass scripted outcomes (live,
/// 31-of-32 refusal, missing-object error, timeout shape) without
/// touching BPF. Returns the leg exit code (0 live-complete, 3
/// partial/interrupted, 4 decided refusal or unusable lane, 5
/// prior-invocation retry refusal, 1 internal or unwritable
/// evidence).
///
/// The gate hook inside `capture` fires the `READY` point at the
/// live/refusal decision; every other path backstops exactly once at
/// leg end, so boot ordering always releases. Notifier notes drain
/// to `stderr` before return.
pub fn run_boot_capture_with(
    cfg: &BootCaptureConfig,
    capture: impl FnOnce(
        &BootNotify,
    )
        -> Result<(LiveOutcome, Option<crate::live::canary::CanaryReceipt>), LiveError>,
    stderr: &mut dyn Write,
) -> i32 {
    let notify = BootNotify::new(cfg.notify_socket.clone());
    let rundir = &cfg.layout.rundir;
    // Owned private dir BEFORE any write: a confinement failure fails
    // the leg loudly (exit 1) — no continue-after-error, no evidence
    // into a half-confined directory.
    if let Err(detail) = ensure_owned_private_dir(rundir, "rundir") {
        let _ = writeln!(stderr, "boot capture: {detail}");
        notify.backstop_failure("rundir unavailable");
        drain_notify(&notify, stderr);
        return 1;
    }
    // Invocation binding: a retry into a rundir holding a prior
    // invocation's artifacts would overwrite `started_ns` while the old
    // `session.json` survives — the failed retry would then finalize
    // against an earlier live session. Refuse loudly instead (the
    // operator clears the rundir for an explicit retry), keeping each
    // invocation's results distinct. Refusal beats rotation here: no new
    // layout names, no archive lifecycle for persist to exclude, and a
    // retry that silently produced a fresh bundle could pass off
    // invocation N as invocation 1. The refusal carries the DISTINCT
    // retry exit (not internal 1): systemd still runs finalize with
    // this verdict, and finalize preserves the prior invocation on
    // exactly this signal instead of rebinding its result.
    let stale = prior_invocation_files(rundir);
    if !stale.is_empty() {
        let _ = writeln!(
            stderr,
            "boot capture: rundir {} holds artifacts from a prior invocation ({}) \
             — clear it before retrying; same-boot retries must not mix invocations",
            rundir.display(),
            stale.join(", "),
        );
        notify.backstop_failure("rundir holds a prior invocation");
        drain_notify(&notify, stderr);
        return BOOT_RETRY_REFUSAL_EXIT;
    }
    if let Err(err) = write_rundir_file(rundir, BOOT_FILE_STARTED, &format!("{}\n", cfg.started_ns))
    {
        let _ = writeln!(
            stderr,
            "boot capture: cannot write {BOOT_FILE_STARTED}: {err}"
        );
        notify.backstop_failure("t0 stamp unwritable");
        drain_notify(&notify, stderr);
        return 1;
    }
    // Fix 4(a): the induction-only pre-READY stall — slept AFTER the
    // t0 stamp write (so the stamp survives the induction kill and the
    // elapsed measures it) and BEFORE the gate wait (so a guest that
    // reaches the stall is killed pre-gate, pre-READY — `None` in
    // production, where the packaged units never set the var). A slow
    // guest can time out before the pre-stall marker, so acceptance is
    // marker-gated (see the lowered recipe): the pre-stall line plus an
    // absent post-stall line plus the PID 1 START-timeout record prove
    // the kill landed in the stall.
    if let Some(ms) = cfg.induction_stall_ms {
        let _ = writeln!(
            stderr,
            "boot capture: induction stall: sleeping {ms} ms before the gate \
             ({BOOT_ENV_INDUCTION_STALL_MS} — induction only, never set in production)"
        );
        std::thread::sleep(std::time::Duration::from_millis(ms));
        let _ = writeln!(stderr, "boot capture: induction stall complete");
    }
    match capture(&notify) {
        Ok((outcome, receipt)) => {
            finish_boot_session(cfg, &notify, &outcome, receipt.as_ref(), stderr)
        }
        Err(LiveError::CanaryRefused {
            reason,
            receipt,
            cleanup_error,
            api_session,
        }) => {
            debug_assert!(
                receipt.live_since_ns.is_none(),
                "a decided refusal withholds live_since"
            );
            let _ = writeln!(stderr, "boot capture: live session unusable: {reason}");
            if let Some(cleanup) = cleanup_error.as_deref() {
                let _ = writeln!(stderr, "boot capture: cleanup also failed: {cleanup}");
            }
            match api_session.as_deref() {
                Some(session) => {
                    persist_boot_session(session, rundir, stderr);
                }
                None => {
                    let _ = writeln!(
                        stderr,
                        "boot capture: refused-session retention unavailable; no session persisted"
                    );
                }
            }
            if let Err(err) = write_rundir_file(
                rundir,
                BOOT_FILE_TIMING,
                &render_timing(&BootTiming {
                    started_ns: Some(cfg.started_ns),
                    live_since_ns: None,
                    exec_to_live_ms: None,
                }),
            ) {
                // The refusal verdict dominates: the timing gap notes
                // loudly (finalize backstops the file) and exit stays 4.
                let _ = writeln!(
                    stderr,
                    "boot capture: cannot write {BOOT_FILE_TIMING}: {err}"
                );
            }
            // The gate already fired at the refusal decision; the
            // backstop only covers a hook that never ran.
            notify.backstop_failure(&reason);
            drain_notify(&notify, stderr);
            4
        }
        Err(err) => {
            let code = err.exit_code();
            let _ = writeln!(stderr, "boot capture: {err}");
            let elapsed_ms = kryprobe_privilege::host::monotonic_ns()
                .map(|now| now.saturating_sub(cfg.started_ns) / 1_000_000)
                .unwrap_or(0);
            // No receipt exists, so no session synthesizes HERE —
            // the owned failure handler (finalize) owns synthesis.
            // This leg leaves the typed handoff plus null timing.
            let note = BootFailureNote {
                exit: code,
                elapsed_ms,
                detail: err.to_string(),
            };
            if let Err(write_err) =
                write_rundir_file(rundir, BOOT_FILE_FAILURE, &render_failure_note(&note))
            {
                let _ = writeln!(
                    stderr,
                    "boot capture: cannot write {BOOT_FILE_FAILURE}: {write_err}"
                );
            }
            if let Err(write_err) = write_rundir_file(
                rundir,
                BOOT_FILE_TIMING,
                &render_timing(&BootTiming {
                    started_ns: Some(cfg.started_ns),
                    live_since_ns: None,
                    exec_to_live_ms: None,
                }),
            ) {
                let _ = writeln!(
                    stderr,
                    "boot capture: cannot write {BOOT_FILE_TIMING}: {write_err}"
                );
            }
            notify.backstop_failure(&err.to_string());
            drain_notify(&notify, stderr);
            code
        }
    }
}

/// Persists one raw session/v1 plus its extracted readiness receipt
/// (the shared gated seam, then the `readiness.json` projection).
/// Returns false when either write fails.
fn persist_boot_session(session: &ApiReturnSession, rundir: &Path, stderr: &mut dyn Write) -> bool {
    if !crate::cmd_report::persist_gated_session(session, &rundir.join(BOOT_FILE_SESSION), stderr) {
        return false;
    }
    match session
        .to_json_bytes()
        .and_then(|bytes| extract_readiness_json(&bytes))
    {
        Ok(text) => {
            if let Err(err) = write_rundir_file(rundir, BOOT_FILE_READINESS, &text) {
                let _ = writeln!(
                    stderr,
                    "boot capture: cannot write {BOOT_FILE_READINESS}: {err}"
                );
                return false;
            }
            true
        }
        Err(detail) => {
            let _ = writeln!(stderr, "boot capture: cannot extract readiness: {detail}");
            false
        }
    }
}

/// Finishes one captured session: session + readiness, the three
/// shared renders, timing, and the backstop notify. Exit folds the
/// render codes (a write failure beats partial beats complete).
fn finish_boot_session(
    cfg: &BootCaptureConfig,
    notify: &BootNotify,
    outcome: &LiveOutcome,
    receipt: Option<&crate::live::canary::CanaryReceipt>,
    stderr: &mut dyn Write,
) -> i32 {
    let rundir = &cfg.layout.rundir;
    let mut failed_write = false;
    match outcome.api_session.as_ref() {
        Some(session) => {
            if !persist_boot_session(session, rundir, stderr) {
                failed_write = true;
            }
        }
        None => {
            // The gate stopped before any decision (no receipt, no
            // declaration): nothing was proven, so nothing persists —
            // mirroring the gated report path verbatim.
            let _ = writeln!(
                stderr,
                "boot capture: gate stopped before decision; no session persisted"
            );
        }
    }
    let mut sink = Vec::new();
    let mut codes = Vec::new();
    // Three renders of one capture repeat the same notices; the journal
    // gets each once.
    let mut notices: Vec<String> = Vec::new();
    for (format, name) in [
        (crate::args::ReportFormat::Human, BOOT_FILE_REPORT_TXT),
        (crate::args::ReportFormat::Json, BOOT_FILE_REPORT_JSON),
        (crate::args::ReportFormat::Jsonl, BOOT_FILE_EVENTS_JSONL),
    ] {
        let mut diagnostics = Vec::new();
        codes.push(crate::cmd_report::write_plain_report(
            outcome,
            format,
            &rundir.join(name),
            &mut sink,
            &mut diagnostics,
        ));
        for line in String::from_utf8_lossy(&diagnostics).lines() {
            if !notices.iter().any(|seen| seen == line) {
                let _ = writeln!(stderr, "{line}");
                notices.push(line.to_owned());
            }
        }
    }
    let gate_receipt = receipt.or(outcome.canary_receipt.as_ref());
    // One authoritative boot-start for the metric: `exec_to_live_ms` is
    // measured from the leg-entry t0 (`cfg.started_ns`, the same stamp
    // `timing.json` records as `started_monotonic_ns`) — NOT copied from
    // the gate receipt, whose origin is the library's later session-entry
    // clock. Two origins would make the record self-contradictory.
    let live_since_ns = gate_receipt.and_then(|r| r.live_since_ns);
    let exec_to_live_ms = exec_total_ms(Some(cfg.started_ns), live_since_ns);
    if let Err(err) = write_rundir_file(
        rundir,
        BOOT_FILE_TIMING,
        &render_timing(&BootTiming {
            started_ns: Some(cfg.started_ns),
            live_since_ns,
            exec_to_live_ms,
        }),
    ) {
        let _ = writeln!(
            stderr,
            "boot capture: cannot write {BOOT_FILE_TIMING}: {err}"
        );
        failed_write = true;
    }
    if !notify.fired() {
        // The gate never signaled (stop before decision, or an
        // interruption the hook predates): release ordering with the
        // best terminal reason available.
        let reason = gate_receipt
            .and_then(|r| r.failure_reason.clone())
            .unwrap_or_else(|| {
                if outcome.interrupted {
                    format!(
                        "interrupted ({})",
                        kryprobe_privilege::host::stop_signal_name()
                    )
                } else {
                    "stopped before decision".to_owned()
                }
            });
        notify.backstop_failure(&reason);
    }
    drain_notify(notify, stderr);
    // The render codes rate policy coverage, and a plain system report is
    // always PARTIAL (3) there. The unit's question is narrower: was live
    // evidence captured and kept? Exiting 3 would mark every healthy boot
    // `failed` and the system `degraded`. The session still records an
    // early stop or a failed reconcile.
    let live_session_kept = outcome.api_session.as_ref().is_some_and(|session| {
        session.readiness.live_since_ns.is_some()
            && session.terminal.state != ApiTerminalState::Failed
    });
    if failed_write || codes.contains(&1) {
        1
    } else if live_session_kept {
        0
    } else if codes.contains(&3) {
        3
    } else {
        0
    }
}

/// Drains notifier notes to stderr, one `boot capture: …` line each.
fn drain_notify(notify: &BootNotify, stderr: &mut dyn Write) {
    for note in notify.drain_notes() {
        let _ = writeln!(stderr, "boot capture: {note}");
    }
}

/// The production capture function: the gated 32-canary live capture
/// (api-returns, machine audit trail, no workload mode) with the
/// `READY` hook armed at the gate's terminal verdict.
pub fn production_capture(
    duration_secs: u64,
    token: Option<PathBuf>,
    notify: &BootNotify,
) -> Result<(LiveOutcome, Option<crate::live::canary::CanaryReceipt>), LiveError> {
    let cfg = crate::live::LiveConfig {
        source: crate::live::LIVE_SOURCE.to_owned(),
        duration_secs: Some(duration_secs),
        tick_ms: crate::live::DEFAULT_TICK_MS,
        token,
        json_audit: true,
        profile: kryprobe_privilege::kcrypto_lifecycle::profile::LifecycleProfile::ApiReturns,
        workload: false,
    };
    debug_assert_eq!(cfg.source, crate::live::LIVE_SOURCE);
    let hook = |signal: GateSignal| {
        // A live capture has evidence to lose, and leaving the
        // initramfs stops this unit with SIGTERM. Armed before READY is
        // sent, so no stop can fall in between. Before this point
        // SIGTERM keeps its default action: a start timeout must kill a
        // stuck attach at once, because the boot is waiting on it.
        if matches!(signal, GateSignal::Live { .. })
            && let Err(err) = kryprobe_privilege::host::install_sigterm_flag()
        {
            notify.note(format!("SIGTERM handler unavailable: {err}"));
        }
        notify.fire(&signal);
    };
    crate::live::run_live_capture_with_canary_and_hook(
        &cfg,
        &crate::runtime_facts::live_runtime(),
        Some(&hook),
    )
}

/// Systemd service result (the `ExecStopPost` environment —
/// `SERVICE_RESULT`, `EXIT_CODE`, `EXIT_STATUS` — verbatim).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceResult {
    /// `$SERVICE_RESULT` (`success`, `timeout`, `exit-code`, …).
    pub result: String,
    /// `$EXIT_CODE` (`exited`, `killed`, …).
    pub code: String,
    /// `$EXIT_STATUS` (numeric exit or signal).
    pub status: String,
}

impl ServiceResult {
    /// Reads the `ExecStopPost` environment (`unknown` per variable
    /// when unset — direct CLI runs have no systemd verdict, and an
    /// absent verdict must read honestly, never as success).
    pub fn from_env() -> Self {
        Self {
            result: std::env::var("SERVICE_RESULT").unwrap_or_else(|_| "unknown".to_owned()),
            code: std::env::var("EXIT_CODE").unwrap_or_else(|_| "unknown".to_owned()),
            status: std::env::var("EXIT_STATUS").unwrap_or_else(|_| "unknown".to_owned()),
        }
    }
}

/// Serializes one service result (`KEY=value` lines plus the
/// synthesis flag).
pub fn render_service_result(service: &ServiceResult, synthesized: bool) -> String {
    format!(
        "SERVICE_RESULT={}\nEXIT_CODE={}\nEXIT_STATUS={}\nSYNTHESIZED={}\n",
        sanitize_single_line(&service.result),
        sanitize_single_line(&service.code),
        sanitize_single_line(&service.status),
        if synthesized { "1" } else { "0" },
    )
}

/// Synthesized-session inputs: the mapped R-vocabulary reason plus
/// the clock, kernel, and session-id facts finalize owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthesizeInputs {
    /// Mapped R-vocabulary failure reason.
    pub reason: String,
    /// Capture t0 when the stamp survived (`None` starts the
    /// interval at `now_ns`).
    pub started_ns: Option<u64>,
    /// Finalize clock read (monotonic ns — interval end).
    pub now_ns: u64,
    /// Kernel identity (the shared truncated release).
    pub kernel_identity: String,
    /// Minted session id (32 lowercase hex).
    pub session_id: String,
}

/// Synthesizes one boot failure session: zero rows, `Unproven`
/// consistency, a `failed` terminal, `Unavailable` attach coverage,
/// and the mapped reason — an explicit incomplete receipt through
/// the shared v1 producer (which validates its own output, so a
/// synthesis that fails its schema refuses instead of landing
/// half-built bytes).
pub fn synthesize_failure_session(inputs: &SynthesizeInputs) -> Result<ApiReturnSession, String> {
    let started_ns = inputs
        .started_ns
        .unwrap_or(inputs.now_ns)
        .min(inputs.now_ns);
    assemble_api_session(ApiSessionAssembly {
        session_id: inputs.session_id.clone(),
        kernel_identity: inputs.kernel_identity.clone(),
        readiness: ReadinessReceipt {
            canary_seen: 0,
            canary_expected: 32,
            counted_family: "ahash".to_owned(),
            counted_op: "digest".to_owned(),
            counted_algorithm: "sha256".to_owned(),
            attach_coverage: AttachCoverage::Unavailable,
            live_since_ns: None,
            failure_reason: Some(inputs.reason.clone()),
            foreign_error_rows: 0,
            driven_agg_calls: 0,
            driven_who_calls: 0,
            ktot_gap: None,
            // Unproven: finalize never learns the capture pid, and
            // with zero rows the tgid matches nothing.
            capture_tgid: 0,
        },
        boundary: Vec::new(),
        pre_stamp_ns: inputs.now_ns,
        terminal_rows: Vec::new(),
        terminal_ns: inputs.now_ns,
        started_ns,
        consistency: kryprobe_core::workload::SnapshotConsistency::Unproven,
        terminal: ApiSessionTerminal {
            state: ApiTerminalState::Failed,
            stop_reason: Some(inputs.reason.clone()),
            ended_ns: inputs.now_ns,
        },
    })
    .map_err(|err| err.to_string())
}

/// Reads the capture t0 stamp through a link-refusing open:
/// `Ok(Some)` when present and strict, `Ok(None)` when absent or
/// malformed — and `Err` (loud, at the caller) when the stamp is a
/// symlink or a hard-link alias, which must never measure a foreign
/// clock into a receipt.
pub fn read_started_ns(rundir: &Path) -> Result<Option<u64>, String> {
    let mut file =
        match kryprobe_privilege::nofollow::open_read_nofollow(&rundir.join(BOOT_FILE_STARTED)) {
            Ok(file) => file,
            Err(err) if kryprobe_privilege::nofollow::is_symlink_refusal(&err) => {
                return Err(format!(
                    "{BOOT_FILE_STARTED} is a symlink; refusing to read through it"
                ));
            }
            Err(err) if kryprobe_privilege::nofollow::is_hardlink_refusal(&err) => {
                return Err(format!(
                    "{BOOT_FILE_STARTED} is a hard-link alias; refusing to read through it"
                ));
            }
            Err(_) => return Ok(None),
        };
    let mut text = String::new();
    use std::io::Read as _;
    if file.read_to_string(&mut text).is_err() {
        return Ok(None);
    }
    let trimmed = text.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    if trimmed.len() > 1 && trimmed.starts_with('0') {
        return Ok(None);
    }
    Ok(trimmed.parse::<u64>().ok())
}

/// Maps the rundir state plus the service result to the synthesized
/// R-vocabulary reason (the module-docs table, verbatim).
pub fn synthesize_reason(
    failure_present: bool,
    service_result: &str,
    exit_status: &str,
    started_ns: Option<u64>,
    now_ns: u64,
) -> String {
    // systemd reports a start bound and a stop bound with the same word.
    // SIGTERM ends a capture that is not live yet, while a live one
    // survives it and is SIGKILLed when the write-out overruns. Only the
    // first proves that the canary never completed.
    if !failure_present && service_result == "timeout" && exit_status == "TERM" {
        // systemd's own verdict proves the unit's bound expired; the
        // t0 stamp measures the elapsed exactly when it survived.
        // Without a t0 the duration is unknown — the bound may be a
        // drop-in override (a 100 ms bound, say), so no stock number may
        // stand in for the measurement.
        match started_ns {
            Some(t0) => {
                let elapsed_ms = now_ns.saturating_sub(t0) / 1_000_000;
                return format!("canary_timeout:seen=0,elapsed_ms={elapsed_ms}");
            }
            None => return "canary_timeout:seen=0,elapsed_ms=unknown".to_owned(),
        }
    }
    BOOT_SYNTH_UNOBSERVED.to_owned()
}

/// Recovers the session-declared `live_since` from a retained
/// session for the finalize timing backstop, through a
/// link-refusing open: `Ok(Some)` iff the session parses as
/// session/v1 with a live declaration (evidence, not clock — safe to
/// recover even without a t0). A refusal, absent, or unparsable
/// session yields `Ok(None)`; a symlinked or hard-linked session
/// yields `Err` (loud, at the caller — a link must never feed foreign
/// `live_since` into the backstopped timing). The execution total is
/// NOT recovered here: the caller measures it only from a genuine t0.
fn recover_live_since(session_path: &Path) -> Result<Option<u64>, String> {
    let Some(bytes) = read_retained_session(session_path)? else {
        return Ok(None);
    };
    let Ok(session) = ApiReturnSession::from_bytes(&bytes) else {
        return Ok(None);
    };
    Ok(session.readiness.live_since_ns)
}

/// The retained session's bytes through a link-refusing open:
/// `Ok(None)` when absent or unreadable, `Err` for a link.
fn read_retained_session(session_path: &Path) -> Result<Option<Vec<u8>>, String> {
    let mut file = match kryprobe_privilege::nofollow::open_read_nofollow(session_path) {
        Ok(file) => file,
        Err(err) if kryprobe_privilege::nofollow::is_symlink_refusal(&err) => {
            return Err(format!(
                "{BOOT_FILE_SESSION} is a symlink; refusing to read through it"
            ));
        }
        Err(err) if kryprobe_privilege::nofollow::is_hardlink_refusal(&err) => {
            return Err(format!(
                "{BOOT_FILE_SESSION} is a hard-link alias; refusing to read through it"
            ));
        }
        Err(_) => return Ok(None),
    };
    let mut bytes = Vec::new();
    use std::io::Read as _;
    if file.read_to_end(&mut bytes).is_err() {
        return Ok(None);
    }
    Ok(Some(bytes))
}

/// Runs the finalize leg (the unit's owned failure handler): ensures
/// the rundir, persists the service result, and synthesizes the boot
/// failure receipt when the capture left none. ALWAYS exits 0 — boot
/// MUST continue; every failure inside notes loudly to `stderr` (the
/// journal) instead of failing the ordering.
///
/// `session_id` is `Some` exactly when the id minted (a mint failure
/// skips synthesis loudly — a receipt with a fabricated id would be
/// worse than none).
pub fn run_boot_finalize(
    layout: &BootLayout,
    service: &ServiceResult,
    now_ns: u64,
    kernel_identity: &str,
    session_id: Option<&str>,
    stderr: &mut dyn Write,
) -> i32 {
    let rundir = &layout.rundir;
    // Owned private dir BEFORE any write (the mkdir used to carry no
    // 0700 at all): a confinement failure notes loudly and writes
    // nothing — exit stays 0 (boot MUST continue) but the receipt is
    // then lost loudly, never written half-confined.
    if let Err(detail) = ensure_owned_private_dir(rundir, "rundir") {
        let _ = writeln!(stderr, "boot finalize: {detail} (receipt lost)");
        return 0;
    }
    // Retry preservation: a capture that refused on a prior
    // invocation's artifacts (the distinct retry exit) leaves this
    // invocation with nothing of its own — the rundir still belongs
    // to the earlier invocation. Overwriting `service-result.txt`
    // here would rebind the old session under the retry's verdict
    // (old live session + new failure), which persist would then hash
    // as one bundle. Preserve byte-identically instead: note loudly,
    // write nothing, exit 0 (boot MUST continue). A later persist
    // re-copies the unchanged bundle — idempotent, never a mix.
    //
    // Why the exit, not a marker or persist-side refusal: a marker
    // would write INTO the refused directory (mix by construction)
    // and need a new layout name plus persist exclusions; refusing
    // already-persisted bytes only protects bundles persisted before
    // the retry (a retry before first persist still mixes) and breaks
    // idempotent re-persist. The distinct exit keeps the refused
    // rundir untouched with no new names and one branch.
    if service.result == "exit-code"
        && service.code == "exited"
        && service.status == BOOT_RETRY_REFUSAL_EXIT.to_string()
    {
        let _ = writeln!(
            stderr,
            "boot finalize: capture refused a same-boot retry (exit {}); \
             preserving the prior invocation's evidence byte-identically",
            BOOT_RETRY_REFUSAL_EXIT,
        );
        return 0;
    }
    let session_path = rundir.join(BOOT_FILE_SESSION);
    // Killed-retry preservation (fix 2''): a same-boot retry SIGKILLed
    // before the exit-5 return (realistic under a tight drop-in bound
    // + slow start) runs finalize with a NON-5 result — while the
    // rundir still belongs to the earlier invocation (the retry writes
    // nothing before refusing). Distinguish via the pre-existing
    // `service-result.txt`: PRESENT + non-5 ⇒ a prior finalize already
    // recorded this session's verdict, so this verdict belongs to a
    // killed retry ⇒ preserve byte-identically, exit 0 (the same
    // preserve branch as exit 5). ABSENT + session present ⇒ the
    // original run ⇒ the current path below (write the result, no
    // synthesis). A manual double-finalize then preserves idempotently
    // (harmless: re-recording a second verdict would only rebind it).
    //
    // Residual: when the FIRST finalize never completed (no marker)
    // AND the retry died before exit 5, the rundir is indistinguishable
    // from an original run killed after emitting — the current path
    // rebinds there. Two kills are required to reach it, and no rundir
    // state separates the shapes.
    let result_present = std::fs::symlink_metadata(rundir.join(BOOT_FILE_SERVICE_RESULT)).is_ok();
    if session_path.is_file() && result_present {
        let _ = writeln!(
            stderr,
            "boot finalize: the rundir already holds a recorded verdict for this session, \
             so this verdict belongs to a killed same-boot retry — preserving the prior \
             invocation's evidence byte-identically",
        );
        return 0;
    }
    let mut synthesized = false;
    if session_path.is_file() {
        let _ = writeln!(
            stderr,
            "boot finalize: session present (capture emitted); no synthesis"
        );
    } else {
        let started_ns = match read_started_ns(rundir) {
            Ok(stamp) => stamp,
            Err(detail) => {
                let _ = writeln!(stderr, "boot finalize: {detail}");
                None
            }
        };
        if started_ns.is_none() {
            let _ = writeln!(
                stderr,
                "boot finalize: no t0 stamp; timeout elapsed is unknown"
            );
        }
        let failure_path = rundir.join(BOOT_FILE_FAILURE);
        // Fix 6'': classify via `symlink_metadata`, never `is_file`
        // (which follows links — a dangling or dir-pointing link read
        // as ABSENT and synthesized R3). ABSENT keeps absent handling;
        // present-but-unopenable (symlink incl. dangling, dir, other
        // non-file, unstatable) takes the loud-refusal path (R7 +
        // journal note, like ELOOP); only a regular file reads as a
        // typed handoff.
        enum FailureShape {
            Absent,
            Regular,
            Unopenable(String),
        }
        let failure_shape = match std::fs::symlink_metadata(&failure_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => FailureShape::Absent,
            Err(err) => FailureShape::Unopenable(format!("cannot be statted ({err})")),
            Ok(meta) if meta.file_type().is_symlink() => {
                FailureShape::Unopenable("is a symlink".to_owned())
            }
            Ok(meta) if meta.is_file() => FailureShape::Regular,
            Ok(_) => FailureShape::Unopenable("is not a regular file".to_owned()),
        };
        let failure_present = !matches!(failure_shape, FailureShape::Absent);
        match failure_shape {
            FailureShape::Absent => {}
            FailureShape::Unopenable(detail) => {
                let _ = writeln!(
                    stderr,
                    "boot finalize: {BOOT_FILE_FAILURE} {detail}; refusing to read \
                     through it — synthesizing anyway"
                );
            }
            FailureShape::Regular => {
                // The handoff read refuses links: a symlinked or
                // hard-linked note must neither launder foreign bytes
                // into the journal nor pass as a typed error. A
                // refused/unreadable note still synthesizes (its
                // absence proves nothing either way).
                let note = match kryprobe_privilege::nofollow::open_read_nofollow(&failure_path) {
                    Err(err) if kryprobe_privilege::nofollow::is_symlink_refusal(&err) => {
                        let _ = writeln!(
                            stderr,
                            "boot finalize: {BOOT_FILE_FAILURE} is a symlink; refusing to read \
                             through it — synthesizing anyway"
                        );
                        None
                    }
                    Err(err) if kryprobe_privilege::nofollow::is_hardlink_refusal(&err) => {
                        let _ = writeln!(
                            stderr,
                            "boot finalize: {BOOT_FILE_FAILURE} is a hard-link alias; refusing \
                             to read through it — synthesizing anyway"
                        );
                        None
                    }
                    Err(_) => None,
                    Ok(mut file) => {
                        let mut text = String::new();
                        use std::io::Read as _;
                        file.read_to_string(&mut text)
                            .ok()
                            .and_then(|_| parse_failure_note(&text))
                    }
                };
                match note {
                    Some(note) => {
                        let _ = writeln!(
                            stderr,
                            "boot finalize: typed capture error (exit={}): {}",
                            note.exit,
                            sanitize_single_line(&note.detail),
                        );
                    }
                    None => {
                        let _ = writeln!(
                            stderr,
                            "boot finalize: failure.txt present but unparsable; synthesizing anyway"
                        );
                    }
                }
            }
        }
        let reason = synthesize_reason(
            failure_present,
            &service.result,
            &service.status,
            started_ns,
            now_ns,
        );
        match session_id {
            None => {
                let _ = writeln!(
                    stderr,
                    "boot finalize: session id mint failed; no receipt synthesized"
                );
            }
            Some(id) => {
                let inputs = SynthesizeInputs {
                    reason,
                    started_ns,
                    now_ns,
                    kernel_identity: kernel_identity.to_owned(),
                    session_id: id.to_owned(),
                };
                match synthesize_failure_session(&inputs).and_then(|session| {
                    session.to_json_bytes().and_then(|bytes| {
                        let text = String::from_utf8(bytes)
                            .map_err(|_| "synthesized bytes are not UTF-8".to_owned())?;
                        let readiness = extract_readiness_json(text.as_bytes())?;
                        Ok((text, readiness))
                    })
                }) {
                    Ok((text, readiness)) => {
                        let mut ok = true;
                        if let Err(err) = write_rundir_file(rundir, BOOT_FILE_SESSION, &text) {
                            let _ = writeln!(
                                stderr,
                                "boot finalize: cannot write {BOOT_FILE_SESSION}: {err}"
                            );
                            ok = false;
                        }
                        if ok
                            && let Err(err) =
                                write_rundir_file(rundir, BOOT_FILE_READINESS, &readiness)
                        {
                            let _ = writeln!(
                                stderr,
                                "boot finalize: cannot write {BOOT_FILE_READINESS}: {err}"
                            );
                            ok = false;
                        }
                        synthesized = ok;
                        if ok {
                            let _ =
                                writeln!(stderr, "boot finalize: synthesized boot failure receipt");
                        }
                    }
                    Err(detail) => {
                        let _ = writeln!(
                            stderr,
                            "boot finalize: synthesis refused ({detail}); no receipt written"
                        );
                    }
                }
            }
        }
    }
    // Timing backstop (outside the synthesis branch): a SIGKILL
    // between the session and timing writes leaves `timing.json`
    // absent with a session present — finalize restores it (never
    // overwriting a capture-written record) so the receipt always
    // carries its duration record. When the retained session proves
    // `live_since`, the backstop recovers that session-declared stamp
    // (evidence, not clock); a missing t0 renders honestly as
    // `"unknown"` with a null total (unmeasurable without a genuine
    // start — never a substituted clock and a fake `0`).
    let timing_path = rundir.join(BOOT_FILE_TIMING);
    if !timing_path.is_file() {
        let started_ns = match read_started_ns(rundir) {
            Ok(stamp) => stamp,
            Err(detail) => {
                let _ = writeln!(stderr, "boot finalize: {detail}; t0 is unknown");
                None
            }
        };
        let live_since_ns = match recover_live_since(&session_path) {
            Ok(live) => {
                if live.is_some() {
                    let _ = writeln!(
                        stderr,
                        "boot finalize: recovered live timing from the retained session"
                    );
                }
                live
            }
            Err(detail) => {
                let _ = writeln!(stderr, "boot finalize: {detail}; live fields are null");
                None
            }
        };
        // The total is measurable only from a genuine t0 with a
        // non-inverted clock: without one it stays null even beside a
        // recovered `live_since` (an inverted clock proves nothing —
        // never a fabricated `0`).
        let exec_to_live_ms = exec_total_ms(started_ns, live_since_ns);
        let timing = render_timing(&BootTiming {
            started_ns,
            live_since_ns,
            exec_to_live_ms,
        });
        if let Err(err) = write_rundir_file(rundir, BOOT_FILE_TIMING, &timing) {
            let _ = writeln!(
                stderr,
                "boot finalize: cannot write {BOOT_FILE_TIMING}: {err}"
            );
        }
    }
    // Readiness backstop: the same kill window one write earlier. The
    // file is a pure projection of the session, and persist refuses a
    // bundle without it. A link or an unreadable session restores
    // nothing here; persist names that refusal.
    let readiness_path = rundir.join(BOOT_FILE_READINESS);
    let readiness_absent = std::fs::symlink_metadata(&readiness_path)
        .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound);
    if readiness_absent
        && let Ok(Some(bytes)) = read_retained_session(&session_path)
        && let Ok(readiness) = extract_readiness_json(&bytes)
    {
        let _ = match write_rundir_file(rundir, BOOT_FILE_READINESS, &readiness) {
            Ok(()) => writeln!(
                stderr,
                "boot finalize: restored {BOOT_FILE_READINESS} from the retained session"
            ),
            Err(err) => writeln!(
                stderr,
                "boot finalize: cannot write {BOOT_FILE_READINESS}: {err}"
            ),
        };
    }
    if let Err(err) = write_rundir_file(
        rundir,
        BOOT_FILE_SERVICE_RESULT,
        &render_service_result(service, synthesized),
    ) {
        let _ = writeln!(
            stderr,
            "boot finalize: cannot write {BOOT_FILE_SERVICE_RESULT}: {err}"
        );
    }
    0
}

/// Writes held gate-time bytes into the storedir through a
/// symlink-refusing open, enforces `0600` on the destination handle
/// BEFORE any byte lands, then verifies the copy by reading it back
/// THROUGH THE HANDLE: the returned hash covers the STORED bytes, and
/// a read-back mismatch (a torn copy, or a capture still writing under
/// a misordered persist) refuses loudly. The source bytes arrive
/// already-held (no pathname re-open), so a link swapped mid-copy
/// cannot redirect either side. Returns `(bytes, hex)` over the
/// stored bytes.
fn write_verified(dst: &Path, name: &str, want: &[u8]) -> Result<(u64, String), String> {
    use std::io::{Read, Seek, SeekFrom, Write};
    if let Some(stored) = keep_stored(dst, want) {
        return Ok(stored);
    }
    // The dest handle arrives validated (regular, exactly one hard
    // link), mode-set 0600, and truncated — all inside the open, so
    // validation and modes precede any truncate and a perms failure
    // never leaves a truncated dest.
    let mut dst_file = kryprobe_privilege::nofollow::open_write_nofollow(dst).map_err(|err| {
        if kryprobe_privilege::nofollow::is_symlink_refusal(&err) {
            format!("{name}: storedir entry is a symlink; refusing to write through it")
        } else {
            format!("cannot write {name}: {err}")
        }
    })?;
    dst_file
        .write_all(want)
        .map_err(|err| format!("cannot write {name}: {err}"))?;
    dst_file
        .seek(SeekFrom::Start(0))
        .map_err(|err| format!("cannot re-read {name}: {err}"))?;
    let mut back = Vec::new();
    dst_file
        .read_to_end(&mut back)
        .map_err(|err| format!("cannot re-read {name}: {err}"))?;
    if back != want {
        return Err(format!(
            "{name}: stored bytes differ from the validated bytes"
        ));
    }
    // Read-back only proves the page cache. The manifest and exit 0
    // promise stored evidence, so it must survive a power loss too.
    dst_file
        .sync_all()
        .map_err(|err| format!("cannot sync {name}: {err}"))?;
    let bytes = u64::try_from(back.len()).unwrap_or(u64::MAX);
    Ok((bytes, kryprobe_privilege::sha256_hex(&back)))
}

/// A repeated persist finds its own earlier copy. Rewriting it would
/// truncate good evidence first, and an interruption would then lose
/// it: keep a regular file that already holds exactly the validated
/// bytes (still `0600` and synced). `None` sends every other shape,
/// including links and any failure here, through the full write.
fn keep_stored(dst: &Path, want: &[u8]) -> Option<(u64, String)> {
    use std::io::Read as _;
    let mut file = kryprobe_privilege::nofollow::open_read_nofollow(dst).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut stored = Vec::new();
    file.read_to_end(&mut stored).ok()?;
    if stored != want {
        return None;
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .ok()?;
    file.sync_all().ok()?;
    let bytes = u64::try_from(stored.len()).unwrap_or(u64::MAX);
    Some((bytes, kryprobe_privilege::sha256_hex(&stored)))
}

/// The rundir files persist requires on EVERY verdict: the session
/// contract plus the readiness projection, the duration record, and
/// the systemd verdict. A bundle missing any of these is incomplete —
/// capture-plus-finalize always produce all four.
const BOOT_PERSIST_REQUIRED_ALWAYS: &[&str] = &[
    BOOT_FILE_SESSION,
    BOOT_FILE_READINESS,
    BOOT_FILE_TIMING,
    BOOT_FILE_SERVICE_RESULT,
];

/// The renders persist additionally requires on a LIVE verdict only.
/// Refusals and synthesized receipts legitimately omit the normal
/// report (gated parity — there is no measured session to render), so
/// requiring renders unconditionally would refuse honest bundles.
const BOOT_PERSIST_REQUIRED_LIVE: &[&str] = &[
    BOOT_FILE_REPORT_TXT,
    BOOT_FILE_REPORT_JSON,
    BOOT_FILE_EVENTS_JSONL,
];

/// The rundir files one verdict REQUIRES: the always-set plus the
/// renders iff live. Single source for the gate (presence at entry)
/// and the copy loop (a required file absent at copy time vanished
/// after the gate — a loud failure, never a silent skip).
fn required_bundle_files(live: bool) -> Vec<&'static str> {
    let mut required = BOOT_PERSIST_REQUIRED_ALWAYS.to_vec();
    if live {
        required.extend(BOOT_PERSIST_REQUIRED_LIVE.iter().copied());
    }
    required
}

/// One rundir input held open from gate through copy: the nofollow
/// handle pins the inode, and `bytes` is the single gate-time read
/// every later step reuses — validation and copy share these held
/// handles, so no pathname re-open between the gate and the hash can
/// redirect the copy onto swapped bytes.
struct HeldInput {
    /// [`BOOT_PERSISTED_FILES`] entry name.
    name: &'static str,
    /// The pinned nofollow handle (re-read at copy time to detect a
    /// same-inode rewrite).
    file: std::fs::File,
    /// The gate-time bytes (what the gate validated).
    bytes: Vec<u8>,
}

/// Collects every present [`BOOT_PERSISTED_FILES`] entry into held
/// inputs: one symlink-refusing open per name, regular-file check on
/// the handle, single read. Absent (`NotFound`) entries stay absent;
/// every other failure on a PRESENT entry refuses loudly — a dangling
/// link, a dir, an alias, an unreadable file: present-but-unopenable
/// is never silently skipped, not even for the optional
/// `failure.txt` (fix 6'').
fn collect_bundle_inputs(rundir: &Path) -> Result<Vec<HeldInput>, String> {
    let mut held = Vec::new();
    for name in BOOT_PERSISTED_FILES {
        let path = rundir.join(name);
        let mut file = match kryprobe_privilege::nofollow::open_read_nofollow(&path) {
            Ok(file) => file,
            Err(err) => match std::fs::symlink_metadata(&path) {
                Err(stat) if stat.kind() == std::io::ErrorKind::NotFound => continue,
                _ => {
                    if kryprobe_privilege::nofollow::is_symlink_refusal(&err) {
                        return Err(format!("{name} is a symlink; refusing to read through it"));
                    }
                    if kryprobe_privilege::nofollow::is_hardlink_refusal(&err) {
                        return Err(format!(
                            "{name} is a hard-link alias; refusing to read through it"
                        ));
                    }
                    return Err(format!("{name} present but unreadable: {err}"));
                }
            },
        };
        let is_file = file.metadata().map(|meta| meta.is_file()).unwrap_or(false);
        if !is_file {
            return Err(format!(
                "{name} is not a regular file; refusing to read through it"
            ));
        }
        let mut bytes = Vec::new();
        use std::io::Read as _;
        file.read_to_end(&mut bytes)
            .map_err(|err| format!("cannot read {name}: {err}"))?;
        held.push(HeldInput { name, file, bytes });
    }
    Ok(held)
}

/// Looks up one held companion's gate-time bytes (`None` when the
/// entry was absent at collection).
fn held_bytes<'a>(inputs: &'a [HeldInput], name: &str) -> Option<&'a [u8]> {
    inputs
        .iter()
        .find(|input| input.name == name)
        .map(|input| input.bytes.as_slice())
}

/// Binds `readiness.json` to the session: the projection must
/// VALUE-equal the session's embedded readiness object (a stale
/// refusal readiness beside a live session refuses — filenames alone
/// cannot prove the companions belong together). Both sides arrive
/// held (gate-time bytes, no re-open).
fn check_readiness_binding(readiness_bytes: &[u8], session_bytes: &[u8]) -> Result<(), String> {
    let companion: serde_json::Value = serde_json::from_slice(readiness_bytes).map_err(|_| {
        format!("{BOOT_FILE_READINESS} is not JSON (refusing to persist a corrupt companion)")
    })?;
    if !companion.is_object() {
        return Err(format!(
            "{BOOT_FILE_READINESS} is not an object (refusing to persist a corrupt companion)"
        ));
    }
    let full: serde_json::Value = serde_json::from_slice(session_bytes)
        .map_err(|detail| format!("session.json is not a valid session: {detail}"))?;
    if full.get("readiness") != Some(&companion) {
        return Err(format!(
            "{BOOT_FILE_READINESS} does not match the session's readiness \
             (stale or foreign companion; refusing to persist a mixed bundle)"
        ));
    }
    Ok(())
}

/// Parses one digit-string ns value (`Some` number, or `None` for
/// JSON null — anything else is malformed).
fn parse_ns_value(value: &serde_json::Value) -> Option<Option<u64>> {
    match value {
        serde_json::Value::Null => Some(None),
        serde_json::Value::String(text)
            if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) =>
        {
            // An overflowing digit string is malformed (outer `None`),
            // never a silent null.
            text.parse::<u64>().ok().map(Some)
        }
        _ => None,
    }
}

/// Binds `timing.json` to the session: the record must parse with its
/// three keys honestly shaped, and its `live_since` must equal the
/// session's declaration (both absent, or the same instant — a live
/// session beside refusal timing refuses). The start binds to nothing
/// (no session counterpart carries the capture t0), but its shape is
/// still validated: digits or the honest `"unknown"`. Fix 3: the
/// parsed total must EQUAL `exec_total_ms(start, live)` — exact
/// equality, no tolerance (both producers — capture's finish leg and
/// finalize's backstop — compute through that same helper, so two
/// honest producers cannot differ; a planted total beside honest
/// stamps refuses). The equality subsumes every fix-4'' row:
/// unknown-start+total, total-without-live, and inverted+total refuse
/// (`None` expected, `Some` claimed), measurable-but-missing refuses
/// (`Some` expected, `None` claimed), and the honest inverted record
/// (start > live, total null — the inversion voids the measurement,
/// not the bundle) passes (`None` equals `None`).
fn check_timing_binding(
    timing_bytes: &[u8],
    session_live_since_ns: Option<u64>,
) -> Result<(), String> {
    let timing: serde_json::Value = serde_json::from_slice(timing_bytes).map_err(|_| {
        format!("{BOOT_FILE_TIMING} is not JSON (refusing to persist a corrupt companion)")
    })?;
    let record = timing.as_object().ok_or_else(|| {
        format!("{BOOT_FILE_TIMING} is not an object (refusing to persist a corrupt companion)")
    })?;
    let started = record.get("started_monotonic_ns").ok_or_else(|| {
        format!("{BOOT_FILE_TIMING} has no started_monotonic_ns (refusing to persist a corrupt companion)")
    })?;
    let started_num: Option<u64> = match started {
        serde_json::Value::String(text) if text == "unknown" => None,
        serde_json::Value::String(text)
            if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) =>
        {
            Some(text.parse::<u64>().map_err(|_| {
                format!("{BOOT_FILE_TIMING} has a dishonest start (refusing to persist a corrupt companion)")
            })?)
        }
        _ => {
            return Err(format!(
                "{BOOT_FILE_TIMING} has a dishonest start (refusing to persist a corrupt companion)"
            ));
        }
    };
    let live = record.get("live_since_ns").ok_or_else(|| {
        format!("{BOOT_FILE_TIMING} has no live_since_ns (refusing to persist a corrupt companion)")
    })?;
    let timing_live = parse_ns_value(live).ok_or_else(|| {
        format!("{BOOT_FILE_TIMING} has a malformed live_since_ns (refusing to persist a corrupt companion)")
    })?;
    if timing_live != session_live_since_ns {
        return Err(format!(
            "{BOOT_FILE_TIMING} disagrees with the session (live_since {timing_live:?} vs \
             {session_live_since_ns:?}; stale or foreign companion — refusing to persist a mixed bundle)"
        ));
    }
    let exec = record.get("exec_to_live_ms").ok_or_else(|| {
        format!(
            "{BOOT_FILE_TIMING} has no exec_to_live_ms (refusing to persist a corrupt companion)"
        )
    })?;
    let timing_total = parse_ns_value(exec).ok_or_else(|| {
        format!("{BOOT_FILE_TIMING} has a malformed exec_to_live_ms (refusing to persist a corrupt companion)")
    })?;
    if timing_total != exec_total_ms(started_num, timing_live) {
        return Err(format!(
            "{BOOT_FILE_TIMING} claims total {timing_total:?} but start {started_num:?} and live \
             {timing_live:?} measure {:?} (refusing to persist a contradictory companion)",
            exec_total_ms(started_num, timing_live),
        ));
    }
    Ok(())
}

/// One parsed `service-result.txt`: the result the consistency
/// table binds, the exit code + status that disambiguate the honest
/// `success` stop (RR4 F2), plus the synthesis flag.
struct ServiceResultText {
    /// `$SERVICE_RESULT` value (non-empty).
    result: String,
    /// `$EXIT_CODE` value (`exited`, `killed`, … — non-empty).
    code: String,
    /// `$EXIT_STATUS` value (numeric exit or signal name — non-empty).
    status: String,
    /// The `SYNTHESIZED=0|1` flag.
    synthesized: bool,
}

/// Parses `service-result.txt` strictly (exactly the four rendered
/// keys, `SYNTHESIZED=0|1`, every value non-empty — empty lines
/// tolerated). `None` on any shape break, including an empty
/// result/code/status (an empty verdict proves nothing).
fn parse_service_result_text(text: &str) -> Option<ServiceResultText> {
    let mut result = None;
    let mut code = None;
    let mut status = None;
    let mut synthesized = None;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_once('=')?;
        if value.is_empty() {
            return None;
        }
        match key {
            "SERVICE_RESULT" if result.is_none() => result = Some(value.to_owned()),
            "EXIT_CODE" if code.is_none() => code = Some(value.to_owned()),
            "EXIT_STATUS" if status.is_none() => status = Some(value.to_owned()),
            "SYNTHESIZED" if synthesized.is_none() => {
                synthesized = Some(match value {
                    "0" => false,
                    "1" => true,
                    _ => return None,
                });
            }
            _ => return None,
        }
    }
    Some(ServiceResultText {
        result: result?,
        code: code?,
        status: status?,
        synthesized: synthesized?,
    })
}

/// A session's reason class for the verdict-consistency table: live,
/// an R3 timeout, the exact R7 stopped/synthesized shape, or any
/// other (gate-decided) refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionReasonClass {
    /// Declares `live_since`.
    Live,
    /// `canary_timeout:*` (gate silence/post-deadline or synthesis).
    TimeoutR3,
    /// Exactly `canary_attach_shortfall:hook=unknown,bucket=unobserved`
    /// (stopped-before-decision synthesis, or gate-decided incoherent
    /// coverage — the SYNTHESIZED flag disambiguates).
    StoppedR7,
    /// Any other non-live reason (R1/R6/R7-gate/R10/…).
    OtherRefusal,
}

/// Classifies one session for the verdict-consistency table.
fn classify_session_reason(live: bool, failure_reason: Option<&str>) -> SessionReasonClass {
    if live {
        return SessionReasonClass::Live;
    }
    match failure_reason {
        Some(reason) if reason.starts_with("canary_timeout:") => SessionReasonClass::TimeoutR3,
        Some(reason) if reason == BOOT_SYNTH_UNOBSERVED => SessionReasonClass::StoppedR7,
        _ => SessionReasonClass::OtherRefusal,
    }
}

/// Binds `service-result.txt` to the session: the verdict must parse,
/// and the reason↔result↔provenance table must hold — every row pinned.
/// Provenance is the session bytes' own `capture_tgid`: the gate
/// records the real capture TGID (always nonzero — `std::process::id`
/// of a live process), synthesis records 0.
///
/// | session class | SYNTH | result | provenance | verdict |
/// |---|---|---|---|---|
/// | live | 1 | any | any | REFUSE (synthesis never declares live) |
/// | live | 0 | any | any | pass (a timeout kill can land beside a live session — slow exit after complete evidence) |
/// | R3 | 1 | `timeout` | synth (0) | pass (the systemd-kill row) |
/// | R3 | 1 | non-`timeout` | any | REFUSE (finalize emits synth R3 only for `timeout`) |
/// | R3 | 1 | any | gate (≠0) | REFUSE (an emitted session always pairs with `SYNTHESIZED=0`) |
/// | R3 | 0 | any | any | pass (the gate itself decides R3 — silence, post-deadline 32) |
/// | exact-R7 | 1 | non-`success` | synth (0) | pass (typed-error/retention synthesis) |
/// | exact-R7 | 1 | `success` + `killed`/`HUP|INT|TERM|PIPE` | synth (0) | pass (the honest requested-stop rows — RR5 F2: systemd.exec Table 7) |
/// | exact-R7 | 1 | `success` + any other code/status | synth (0) | REFUSE (boot capture never exits 0 sessionless, so finalize never synthesizes under `success` except via the honest-stop tuples) |
/// | exact-R7 | 1 | any | gate (≠0) | REFUSE (emitted ⇒ `SYNTHESIZED=0`) |
/// | exact-R7 | 0 | any | any | pass (gate-decided incoherent coverage) |
/// | other refusal | 1 | any | any | REFUSE (finalize only synthesizes R3/R7 shapes) |
/// | other refusal | 0 | any | any | pass |
///
/// Two net invariants: `SYNTHESIZED=1` beside `success` refuses on
/// every row EXCEPT the honest-stop tuples (exact-R7 + tgid 0 +
/// `success`/`killed`/`HUP|INT|TERM|PIPE` — systemd.exec Table 7
/// documents all four as clean `success`+`killed` statuses, and its
/// note states signals may come from outside systemd, so an external
/// SIGHUP/SIGINT/SIGPIPE bypassing the `KillSignal=` SIGTERM default
/// still rides an honest `success`; the unit carries no
/// `SuccessExitStatus=` override, so no exit status can ride one);
/// gate-decided bytes (`capture_tgid` ≠ 0) beside
/// `SYNTHESIZED=1` refuse on every row (finalize writes the flag only
/// beside bytes it synthesized this invocation, and the preserve paths
/// inherit the pair untouched).
fn check_service_result_binding(
    service_bytes: &[u8],
    live: bool,
    failure_reason: Option<&str>,
    capture_tgid: u32,
) -> Result<(), String> {
    let text = String::from_utf8(service_bytes.to_vec()).map_err(|_| {
        format!("{BOOT_FILE_SERVICE_RESULT} is not UTF-8 (refusing to persist a corrupt companion)")
    })?;
    let verdict = parse_service_result_text(&text).ok_or_else(|| {
        format!("{BOOT_FILE_SERVICE_RESULT} is malformed (refusing to persist a corrupt companion)")
    })?;
    let class = classify_session_reason(live, failure_reason);
    if verdict.synthesized && class == SessionReasonClass::Live {
        return Err(format!(
            "{BOOT_FILE_SERVICE_RESULT} claims SYNTHESIZED=1 beside a live session \
             (synthesis never declares live; refusing to persist a mixed bundle)"
        ));
    }
    // Fix 2: gate-decided bytes never pair with the synthesis flag —
    // finalize writes `SYNTHESIZED=0` beside every emitted session, so
    // a nonzero `capture_tgid` beside the flag proves mixing on every
    // reason class.
    if verdict.synthesized && capture_tgid != 0 {
        return Err(format!(
            "{BOOT_FILE_SERVICE_RESULT} claims SYNTHESIZED=1 beside a gate-decided session \
             (capture_tgid {capture_tgid}; an emitted session always pairs with SYNTHESIZED=0; \
             refusing to persist a mixed bundle)"
        ));
    }
    // Fix 2(a): a synthesized R3 requires the `timeout` verdict —
    // `synthesize_reason` emits the R3 shape only for it.
    if verdict.synthesized && class == SessionReasonClass::TimeoutR3 && verdict.result != "timeout"
    {
        return Err(format!(
            "{BOOT_FILE_SERVICE_RESULT} claims SYNTHESIZED=1 beside a synthesized R3 session \
             with result {} (a synthesized R3 requires the timeout verdict; \
             refusing to persist a mixed bundle)",
            verdict.result,
        ));
    }
    // Fix 2(b) + RR4 F2 + RR5 F2: a synthesized session beside
    // `success` + synth — capture never exits 0 sessionless in
    // production boot (only the Stopped outcome leaves no session, and
    // the stop source exists solely for unbounded runs while boot
    // capture is always bounded), so finalize never synthesizes under
    // a `success` verdict — EXCEPT an honest requested stop: a clean
    // kill after READY but before the session exists runs finalize
    // with `success`/`killed`/`HUP|INT|TERM|PIPE` (systemd.exec Table 7
    // — and signals may come from outside systemd, so the `KillSignal=`
    // SIGTERM default does not narrow the set) beside an exact-R7
    // synthesis. Those exact tuples pass; every other success+synth
    // shape refuses. (Gate provenance beside success+synth refused
    // above.)
    let honest_stop = class == SessionReasonClass::StoppedR7
        && capture_tgid == 0
        && verdict.result == "success"
        && verdict.code == "killed"
        && matches!(verdict.status.as_str(), "HUP" | "INT" | "TERM" | "PIPE");
    if verdict.synthesized && verdict.result == "success" && !honest_stop {
        return Err(format!(
            "{BOOT_FILE_SERVICE_RESULT} claims success+SYNTHESIZED=1 beside a {class:?} session \
             (code {} status {}; only an honest requested stop — exact-R7 + tgid 0 + \
             success/killed/HUP|INT|TERM|PIPE (systemd.exec Table 7) — synthesizes under a \
             success verdict; refusing to persist a mixed bundle)",
            verdict.code, verdict.status,
        ));
    }
    if verdict.synthesized
        && class != SessionReasonClass::Live
        && class != SessionReasonClass::TimeoutR3
        && class != SessionReasonClass::StoppedR7
    {
        return Err(format!(
            "{BOOT_FILE_SERVICE_RESULT} claims SYNTHESIZED=1 beside a gate-shaped refusal session \
             (finalize only synthesizes R3/R7 shapes; refusing to persist a mixed bundle)"
        ));
    }
    Ok(())
}

/// Validates bundle completeness over HELD inputs before anything is
/// copied: reads the session verdict (live iff session/v1 declares
/// `live_since`), requires the artifacts appropriate to it, and BINDS
/// the companions to the verdict by content — the readiness
/// projection must equal the session's embedded object, timing's
/// `live_since` must match the declaration, timing's total must equal
/// the stamps' measure, and the service verdict must satisfy the
/// reason↔result↔provenance table. (`failure.txt` stays optional: only
/// typed-error paths write it. The renders stay presence-checked:
/// re-render-compare cannot ship — renders are a function of the
/// LiveOutcome, not of the session bytes (pinned) — and within one
/// invocation they cannot go stale — a single writer, no deletes —
/// while cross-invocation staleness is refused at capture plus
/// finalize-preserve.) Every check reads gate-time bytes from the
/// held handles — no pathname re-open. Returns the live flag. Any
/// gap — a missing or invalid session, a missing required file, a
/// disagreeing companion — refuses with the loud reason, before the
/// storedir is touched, so an incomplete or mixed bundle is never
/// half-persisted.
fn check_bundle_held(inputs: &[HeldInput]) -> Result<bool, String> {
    let bytes = held_bytes(inputs, BOOT_FILE_SESSION)
        .ok_or_else(|| "session.json missing: the boot leg left no receipt".to_owned())?;
    let session = ApiReturnSession::from_bytes(bytes)
        .map_err(|detail| format!("session.json is not a valid session: {detail}"))?;
    let live = session.readiness.live_since_ns.is_some();
    let required = required_bundle_files(live);
    let missing: Vec<&str> = required
        .iter()
        .copied()
        .filter(|name| held_bytes(inputs, name).is_none())
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "incomplete {} bundle: missing {} (refusing to persist a partial bundle)",
            if live { "live" } else { "refusal" },
            missing.join(", "),
        ));
    }
    // The always-required companions passed the missing check
    // above, so these lookups cannot miss — the `expect` documents
    // that invariant (same style as `render_timing`).
    let readiness = held_bytes(inputs, BOOT_FILE_READINESS).expect("readiness is required");
    let timing = held_bytes(inputs, BOOT_FILE_TIMING).expect("timing is required");
    let service = held_bytes(inputs, BOOT_FILE_SERVICE_RESULT).expect("verdict is required");
    check_readiness_binding(readiness, bytes)?;
    check_timing_binding(timing, session.readiness.live_since_ns)?;
    check_service_result_binding(
        service,
        live,
        session.readiness.failure_reason.as_deref(),
        session.readiness.capture_tgid,
    )?;
    Ok(live)
}

/// One mount-table row: where something is mounted, what it is,
/// which device it is, and where it sits in the mount tree (RR4 F3:
/// the landing note binds by device identity; RR5 F1: `major:minor`
/// is `st_dev`, not a mount identity — same-device overmounts need
/// ancestry to name the visible mount; RR10 F1: the held root is the
/// row named by the process's own root `mnt_id`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct MountEntry {
    /// The mount ID (mountinfo field 1 — documented unique).
    id: u32,
    /// The parent mount ID (mountinfo field 2).
    parent: u32,
    /// The mountpoint path.
    mountpoint: PathBuf,
    /// The filesystem type (`ext4`, `autofs`, …).
    fstype: String,
    /// The `major:minor` device identity (mountinfo field 3, verbatim).
    device: String,
    /// The root path within the filesystem (mountinfo field 4): the
    /// subtree this mount exposes — `/` for a whole-filesystem mount,
    /// a subdir for a bind of part of one. Carried for mountinfo
    /// fidelity only: RR10 F1 proved field 4 is DEAD as an R
    /// discriminator (a whole-filesystem bind renders `/` for a row
    /// the process does not hold, and a healthy btrfs root renders a
    /// subvolume path), so no production verdict reads it.
    #[allow(dead_code)]
    root: PathBuf,
}

/// Decodes one mountinfo path field's octal escapes (`\040` space,
/// `\011` tab, `\012` newline, `\134` backslash); every other byte
/// passes through literally (a mount path need not be UTF-8).
fn unescape_mountinfo_path(field: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStringExt as _;
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&byte, tail)) = rest.split_first() {
        let decoded = match rest.get(..4) {
            Some(b"\\040") => Some(b' '),
            Some(b"\\011") => Some(b'\t'),
            Some(b"\\012") => Some(b'\n'),
            Some(b"\\134") => Some(b'\\'),
            _ => None,
        };
        out.push(decoded.unwrap_or(byte));
        rest = if decoded.is_some() { &rest[4..] } else { tail };
    }
    PathBuf::from(std::ffi::OsString::from_vec(out))
}

/// Parses `/proc/self/mountinfo` bytes into (mount ID, parent ID,
/// mountpoint, fstype, device, root) rows. Malformed lines are skipped
/// (the empty-table refusal covers a wholly unparseable table). A
/// malformed device field never matches a real `major:minor`, so it
/// degrades to nomatch rather than misattributing; a malformed ID
/// field drops the row for the same reason (ancestry over a
/// half-parsed row could misattribute).
fn parse_mountinfo(table: impl AsRef<[u8]>) -> Vec<MountEntry> {
    let text = |field: &[u8]| String::from_utf8_lossy(field).into_owned();
    let mut mounts = Vec::new();
    for line in table.as_ref().split(|&byte| byte == b'\n') {
        let fields: Vec<&[u8]> = line
            .split(|&byte| byte == b' ')
            .filter(|field| !field.is_empty())
            .collect();
        // Spaces inside a field are escaped, so a lone `-` is always
        // the separator before the filesystem type.
        let Some(separator) = fields.iter().position(|field| *field == b"-") else {
            continue;
        };
        let (pre, post) = (&fields[..separator], &fields[separator + 1..]);
        if pre.len() < 5 || post.is_empty() {
            continue;
        }
        let (Ok(id), Ok(parent)) = (text(pre[0]).parse(), text(pre[1]).parse()) else {
            continue;
        };
        mounts.push(MountEntry {
            id,
            parent,
            mountpoint: unescape_mountinfo_path(pre[4]),
            fstype: text(post[0]),
            device: text(pre[2]),
            root: unescape_mountinfo_path(pre[3]),
        });
    }
    mounts
}

/// Reads + parses one mount table (`/proc/self/mountinfo` in
/// production, a synthetic fixture in tests). Fail-closed: an
/// unreadable or empty table refuses — the no-activation promise
/// needs the data.
fn read_mount_table(mountinfo_path: &Path) -> Result<Vec<MountEntry>, String> {
    let table = std::fs::read(mountinfo_path).map_err(|err| {
        format!(
            "cannot read mount table {}: {err} (refusing without automount evidence)",
            mountinfo_path.display()
        )
    })?;
    let mounts = parse_mountinfo(&table);
    if mounts.is_empty() {
        return Err(format!(
            "mount table {} parsed empty (refusing without automount evidence)",
            mountinfo_path.display()
        ));
    }
    Ok(mounts)
}

/// The mount covering `path`: the longest mountpoint at-or-above it
/// (`None` when the table names no covering mount — e.g. a fixture
/// without `/`). Test-only: production picks through the visibility
/// filter (same-path ties are order-dependent here — `max_by_key`
/// keeps the last row — so neither the autofs gate nor the landing
/// note may use it).
#[cfg(test)]
fn covering_mount<'a>(mounts: &'a [MountEntry], path: &Path) -> Option<&'a MountEntry> {
    mounts
        .iter()
        .filter(|mount| path.starts_with(&mount.mountpoint))
        .max_by_key(|mount| mount.mountpoint.components().count())
}

/// One parent-chain verdict: walking `from`'s ancestors for
/// `target` either finds it (proven ancestry), completes to the
/// self-parented namespace root without it (proven non-ancestry), or
/// leaves the table / cycles (unproven — the documented chroot case
/// hides a mount's parent record, so an incomplete chain proves
/// nothing either way and the caller must not guess).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AncestorVerdict {
    Found,
    Absent,
    Unproven,
}

/// Whether `target`'s own parent chain is acyclic (RR7 minor — a
/// `Found` verdict must not rest on a cyclic chain). Ancestry is
/// meaningless on cyclic links, and `Unproven` fails closed in both
/// consumers (landing retains for the tie scan; autofs keeps the row
/// counted). A missing record or the self-parented namespace root
/// ends a chain cleanly — only a revisited row proves a cycle — and
/// a missing target row carries no cycle evidence either. A
/// self-parent link off `/` is malformed (RR8 minor — only the
/// namespace root is self-parented), so it ends the chain UNCLEAN.
fn target_chain_acyclic(mounts: &[MountEntry], target: u32) -> bool {
    let mut current = match mounts.iter().find(|mount| mount.id == target) {
        Some(row) => row,
        None => return true,
    };
    let mut seen = vec![target];
    loop {
        let parent = current.parent;
        if parent == current.id {
            // RR8 minor: only `/` is legitimately self-parented
            // (mountinfo(5): the namespace root's parent is itself);
            // a self-parent link anywhere else is malformed —
            // ancestry over it is meaningless, so the chain is not
            // clean and the verdict degrades to `Unproven`.
            return current.mountpoint.as_path() == Path::new("/");
        }
        if seen.contains(&parent) {
            return false;
        }
        match mounts.iter().find(|mount| mount.id == parent) {
            Some(next) => {
                seen.push(parent);
                current = next;
            }
            None => return true,
        }
    }
}

/// The stall verdict (RR7 F1 transitive arm): the upward walk from
/// `from` stalled at a row whose parent record is missing (the
/// documented chroot shape, where `/` carries an out-of-view
/// parent), with `seen` holding exactly the visited row IDs. Walks
/// the TARGET's own ancestors: reaching any VISITED row proves the
/// target off-chain ⇒ `Absent` — tree argument (extended from the
/// RR6 immediate-parent arm): suppose the target sat above the stall
/// point on `from`'s chain; the chain would then run from → … →
/// stall → … → target → … → visited row — revisiting a row it
/// passed: a cycle — and the kernel never emits mount cycles. (The
/// target cannot sit at-or-below the stall point either: the walk
/// would have returned `Found` passing through.) Stalling at a row
/// whose parent is missing and unvisited proves nothing
/// (`Unproven`), as does a chain completing to the root disjoint
/// from the walk (a target above the stall point stays consistent
/// there) or any cycle in the target's own chain.
fn stall_verdict(mounts: &[MountEntry], target: u32, seen: &[u32]) -> AncestorVerdict {
    let mut current = match mounts.iter().find(|mount| mount.id == target) {
        Some(row) => row,
        None => return AncestorVerdict::Unproven,
    };
    let mut target_seen = vec![target];
    loop {
        let parent = current.parent;
        if seen.contains(&parent) {
            return AncestorVerdict::Absent;
        }
        if parent == current.id {
            return AncestorVerdict::Unproven;
        }
        if target_seen.contains(&parent) {
            return AncestorVerdict::Unproven;
        }
        match mounts.iter().find(|mount| mount.id == parent) {
            Some(next) => {
                target_seen.push(parent);
                current = next;
            }
            None => return AncestorVerdict::Unproven,
        }
    }
}

/// Whether any mount ID repeats anywhere in the table (RR7 minor).
/// IDs are documented unique, so any dup proves corruption — and
/// chain lookup is first-match over ALL rows, so a dup non-covering
/// row flips stall verdicts by row order. Both consumers fail closed
/// on it (landing refuses; the autofs gate counts every covering
/// autofs row).
fn has_duplicate_ids(mounts: &[MountEntry]) -> bool {
    let mut seen_ids = Vec::with_capacity(mounts.len());
    for mount in mounts {
        if seen_ids.contains(&mount.id) {
            return true;
        }
        seen_ids.push(mount.id);
    }
    false
}

/// Whether row `id`'s parent chain reaches row `root` (RR8 F1 —
/// first-match over the table, like every other chain walk here).
/// Reflexive (`id == root` counts — callers exclude the root itself
/// separately). Missing records, cycles, and self-parented non-`root`
/// rows end the walk WITHOUT descent: nothing is proven invisible
/// over a broken link. RR9 minor: reachability also requires the
/// TARGET's own chain acyclic (mirroring the `Found` fix — the walk
/// used to return TRUE the moment it reached the target, letting a
/// cyclic `//`-pair exclude the lone autofs from every candidate's
/// run); from-path cycles already fail via the seen-set below.
fn mount_descends_from(mounts: &[MountEntry], id: u32, root: u32) -> bool {
    if !target_chain_acyclic(mounts, root) {
        return false;
    }
    if id == root {
        return true;
    }
    let mut current_id = id;
    let mut seen = vec![id];
    loop {
        let current = match mounts.iter().find(|mount| mount.id == current_id) {
            Some(row) => row,
            None => return false,
        };
        let parent = current.parent;
        if parent == root {
            return true;
        }
        if parent == current.id {
            return false;
        }
        if seen.contains(&parent) {
            return false;
        }
        seen.push(parent);
        current_id = parent;
    }
}

/// The process's held root (RR10 F1): the table row whose mount ID
/// equals the `mnt_id` of an `O_PATH` open of `/` (read from
/// `/proc/thread-self/fdinfo` — the same /proc dependency as mountinfo,
/// no new trust; `thread-self` names the calling thread's own table so
/// a `CLONE_FILES` split cannot misresolve the fd — RR11 F1). A match
/// names R EXACTLY — mount IDs are documented
/// unique, so there are no candidates and no unanimity vote (the RR8
/// per-candidate machinery is gone: nothing here may contradict the
/// named row). `None` (or an ID no row carries — the held mount is
/// omitted from the view, the documented chroot shape) leaves the
/// root unidentified and both consumers fail closed on it.
///
/// Why the predecessors died. Field 4 is wrong BOTH directions: a
/// whole-filesystem bind over the held subdir renders `3→1 / /`
/// (field 4 is FS-relative — the bind's root IS tmpfs-/) while lookup
/// stays on omitted mount 1 (false CONFIRM), and a healthy btrfs root
/// renders `/root` (false UNCONFIRM). `fstat` device is
/// non-identifying too (observed `0:39` vs row `0:37` with MATCHING
/// mount IDs — a btrfs anon-dev quirk), so devices prove nothing
/// about R either. The `mnt_id`, by contrast, IS the held mount's
/// identity: binds stacked over the held location never change the
/// held `(vfsmount, dentry)` pair, so the ID still names the held
/// mount (or nothing, when it is omitted) whatever the table prints.
///
/// Trigger-free within the proven topologies: automounts on `/`,
/// standard proc layout. The `O_PATH` open of `/` names no child (the
/// root dentry is the starting point of path resolution, not a
/// lookup); the thread-self fdinfo read walks procfs components
/// (`thread-self/fdinfo/<fd>`) but meets no automount dentry under
/// the standard layout, so no automount map is consulted and no mount
/// under `/` can activate. Same safety class as the `fstat` it
/// replaces (an automount triggers when resolution reaches one of its
/// dentries, which can be the final component; no component here is
/// one). Out of scope: a mount placed over the fdinfo directory
/// itself would be crossed while resolving the fdinfo pathname,
/// before the mount-table gate runs (procfs offers no
/// traversal-free fdinfo access, and that topology needs a
/// privileged mount inside `/proc` itself).
fn held_root(mounts: &[MountEntry], root_mnt_id: Option<u32>) -> Option<&MountEntry> {
    let want = root_mnt_id?;
    mounts.iter().find(|mount| mount.id == want)
}

/// Whether the table's root identification is UNCONFIRMED (RR10 F1):
/// the `mnt_id` names no table row (the held mount is omitted, or the
/// ID itself was unreadable). Both consumers fail closed on it:
/// landing refuses attribution and the autofs gate counts every
/// covering autofs with NO suppression (neither exclusion nor
/// shadowing may hide a row the invisible set cannot be proven
/// against).
fn roots_unconfirmed(mounts: &[MountEntry], root_mnt_id: Option<u32>) -> bool {
    held_root(mounts, root_mnt_id).is_none()
}

/// Rows invisible to a process holding `root` as its root (RR8 F1):
/// every `/-row` stacked over `root` (`/-rows` descending from `root`
/// except `root` itself — overmounts above the held root never
/// intercept its resolution) plus every row descending from an
/// excluded row (out-of-view propagates down — resolution never
/// enters invisible subtrees). Callers drop these from the covering
/// set BEFORE the shadow fixpoint, so no excluded row may shadow, be
/// attributed, or (as autofs) count. Rows BELOW `root` need no
/// exclusion: the existing same-location shadowing already hides
/// them behind it. Ancestry walks need no filtering either: a
/// non-excluded row's chain stays non-excluded (a step into the
/// invisible set would make the row itself excluded), so the walks
/// never cross it.
fn invisible_for_root(mounts: &[MountEntry], root: u32) -> Vec<u32> {
    let above: Vec<u32> = mounts
        .iter()
        .filter(|mount| {
            mount.mountpoint.as_path() == Path::new("/")
                && mount.id != root
                && mount_descends_from(mounts, mount.id, root)
        })
        .map(|mount| mount.id)
        .collect();
    if above.is_empty() {
        return Vec::new();
    }
    mounts
        .iter()
        .filter(|mount| {
            mount.id != root
                && above
                    .iter()
                    .any(|excluded| mount_descends_from(mounts, mount.id, *excluded))
        })
        .map(|mount| mount.id)
        .collect()
}

/// Walks `from`'s parent chain for `target` (proper ancestry —
/// callers pass distinct mounts). `seen` holds exactly the visited
/// row IDs (pushed only once a row's record resolves), so the stall
/// arm below can test visited-ness directly.
fn ancestor_verdict(mounts: &[MountEntry], from: &MountEntry, target: u32) -> AncestorVerdict {
    let mut current = from;
    let mut seen = vec![from.id];
    loop {
        let parent = current.parent;
        if parent == target {
            // RR7 minor: the from-side revisit check below never fires
            // when `Found` returns on the first hop while the TARGET's
            // own chain cycles (`2→3→2` + `4→2` let row 4 remove a lone
            // autofs), so the verdict also verifies the target chain is
            // acyclic — ancestry is meaningless on cyclic links, and
            // `Unproven` fails closed in both consumers (landing
            // retains for the tie scan; autofs keeps the row counted).
            return if target_chain_acyclic(mounts, target) {
                AncestorVerdict::Found
            } else {
                AncestorVerdict::Unproven
            };
        }
        if parent == current.id {
            // RR8 minor: a self-parent link terminates the walk ONLY
            // at `/` (anywhere else it is malformed ⇒ `Unproven`),
            // and — like `Found` — a root-`Absent` also verifies the
            // TARGET's own chain is acyclic first (a cyclic target's
            // ancestry is meaningless: `2↔3` rows used to return
            // root-`Absent` here and suppress a lone autofs).
            if current.mountpoint.as_path() != Path::new("/") {
                return AncestorVerdict::Unproven;
            }
            return if target_chain_acyclic(mounts, target) {
                AncestorVerdict::Absent
            } else {
                AncestorVerdict::Unproven
            };
        }
        if seen.contains(&parent) {
            return AncestorVerdict::Unproven;
        }
        match mounts.iter().find(|mount| mount.id == parent) {
            Some(next) => {
                seen.push(parent);
                current = next;
            }
            // Transitive arm (RR7 F1 — extends the RR6 immediate-parent
            // arm): the walk stalled at a missing parent record, so the
            // TARGET's own ancestors decide (any visited row ⇒ `Absent`;
            // missing/unvisited, disjoint, or cyclic ⇒ `Unproven` —
            // see [`stall_verdict`]).
            None => return stall_verdict(mounts, target, &seen),
        }
    }
}

/// Whether `shadow` hides `mount` for path attribution (both cover
/// the attributed path). Two documented rules, no table-order
/// assumption (neither mount IDs — documented unique only — nor row
/// order carry kernel ordering semantics, so order never breaks a
/// tie; unprovable ancestry degrades to [`LandingAttribution::Ambiguous`]
/// instead of guessing):
///
/// (a) Same-location stacking: mountinfo(5) — "the parent of the new
/// mount is the previous mount at that location" and "the top-most
/// mount is the one that is not the parent of any other mount at the
/// same location" — so a same-mountpoint row shadows exactly the rows
/// it provably descends from.
///
/// (b) Ancestor overmount: mounting over an ancestor of `mount`'s
/// mountpoint redirects path resolution into the upper mount's tree,
/// which can only reach the upper mount's own subtree — so an upper
/// row shadows `mount` exactly when it is PROVEN absent from `mount`'s
/// ancestor chain (a child mounted into the upper tree keeps its
/// parent link and stays visible). This is the same-location note's
/// contrapositive — mountinfo(5): a stacked mount "will be accessible
/// only if" its longest covering mountpoint is not itself hidden.
///
/// Pairwise only: callers reach it through [`visible_covering_mounts`]
/// (a hidden row's shadow verdict must not suppress a reachable
/// mount).
fn mount_shadows(mounts: &[MountEntry], shadow: &MountEntry, mount: &MountEntry) -> bool {
    if shadow.id == mount.id {
        return false;
    }
    if shadow.mountpoint == mount.mountpoint {
        return ancestor_verdict(mounts, shadow, mount.id) == AncestorVerdict::Found;
    }
    if mount.mountpoint.starts_with(&shadow.mountpoint) {
        return ancestor_verdict(mounts, mount, shadow.id) == AncestorVerdict::Absent;
    }
    false
}

/// The covering mounts that survive shadowing, iterated to fixpoint:
/// a mount counts as shadowing only while it is itself unshadowed
/// (RR6 F1 — a hidden prefix must not suppress a reachable mount:
/// dropping a shadow can un-shadow, so a single pass over-removes).
/// Each round drops exactly the mounts a CURRENTLY-unshadowed mount
/// shadows; the loop stops when a round drops nothing. Order-free
/// (every round is a set computation — row order never decides) and
/// shared by the landing note and the autofs gate, so both see the
/// same visible set.
fn visible_covering_mounts<'a>(
    mounts: &[MountEntry],
    covering: &[&'a MountEntry],
) -> Vec<&'a MountEntry> {
    let mut remaining: Vec<&'a MountEntry> = covering.to_vec();
    loop {
        let unshadowed: Vec<&'a MountEntry> = remaining
            .iter()
            .copied()
            .filter(|mount| {
                !remaining
                    .iter()
                    .any(|shadow| mount_shadows(mounts, shadow, mount))
            })
            .collect();
        let before = remaining.len();
        remaining.retain(|mount| {
            !unshadowed
                .iter()
                .any(|shadow| mount_shadows(mounts, shadow, mount))
        });
        if remaining.len() == before {
            return remaining;
        }
    }
}

/// What the landing note may attribute: one visible mount, no
/// device-matching visible mount, several (ancestry could not single
/// one out over a chroot-truncated table), a corrupt table (duplicate
/// mount IDs — documented unique — anywhere in the table), or an
/// unidentified held root. All negative variants degrade loudly and
/// print no mount pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LandingAttribution<'a> {
    Attributed(&'a MountEntry),
    NoDeviceMatch,
    Ambiguous,
    CorruptTable,
    UnconfirmedRoot,
}

/// The mount the landing note attributes: visibility first (the
/// [`visible_covering_mounts`] fixpoint — only unshadowed mounts
/// shadow), then the device cross-check (the storedir's `st_dev` as
/// `major:minor`) over the VISIBLE covering mounts only, deepest
/// first. `major:minor` is `st_dev`, not a mount identity
/// (mountinfo(5)), so a same-device overmount leaves
/// device-plus-longest-prefix naming the hidden child — ancestry
/// names the upper. Mount IDs are documented unique: any duplicate ID
/// anywhere in the table proves a corrupt table and refuses attribution
/// outright (RR7 minor — chain lookup is first-match over ALL rows, so
/// a dup non-covering row would flip stall verdicts by row order).
/// `root_mnt_id` is the process's own root mount ID (RR10 F1 seam —
/// production reads the `O_PATH`-opened `/` fdinfo live; tests pin
/// the fixture's held row, an omitted ID, or `None`).
fn attribute_landing_mount<'a>(
    mounts: &'a [MountEntry],
    path: &Path,
    want_device: &str,
    root_mnt_id: Option<u32>,
) -> LandingAttribution<'a> {
    // RR10 minor: dup IDs anywhere name a corrupt table, never "several
    // mounts" — the old `Ambiguous` overstated a single on-device row
    // (refusal was correct, the message false), so corruption gets its
    // own variant and an honest duplicate-IDs note.
    if has_duplicate_ids(mounts) {
        return LandingAttribution::CorruptTable;
    }
    // RR10 F1: an unconfirmed root identification (the `mnt_id` names no
    // table row) refuses attribution outright — the held root may be a
    // subdir whose omitted mount the table cannot describe, so any
    // attributed row could be invisible. Its own variant: the note must
    // not claim "several mounts" for what may be a single row.
    if roots_unconfirmed(mounts, root_mnt_id) {
        return LandingAttribution::UnconfirmedRoot;
    }
    // A matched `mnt_id` names R EXACTLY (RR10 F1) — one visibility run
    // over the table minus the rows invisible from R. The RR8
    // per-candidate enumeration and the RR9 unanimity vote are gone
    // with the candidates: nothing here may contradict the named row.
    let Some(held) = held_root(mounts, root_mnt_id) else {
        // Unreachable (the unconfirmed arm above returns) — classified
        // with the unidentified root, never as a multi-match.
        return LandingAttribution::UnconfirmedRoot;
    };
    let invisible = invisible_for_root(mounts, held.id);
    attribute_visible_landing_mount(mounts, path, want_device, &invisible)
}

/// One landing run over the table minus `invisible` (RR8 F1): the
/// [`visible_covering_mounts`] fixpoint over the non-excluded
/// covering mounts, then the device cross-check, deepest first.
fn attribute_visible_landing_mount<'a>(
    mounts: &'a [MountEntry],
    path: &Path,
    want_device: &str,
    invisible: &[u32],
) -> LandingAttribution<'a> {
    let covering: Vec<&'a MountEntry> = mounts
        .iter()
        .filter(|mount| !invisible.contains(&mount.id) && path.starts_with(&mount.mountpoint))
        .collect();
    let visible = visible_covering_mounts(mounts, &covering);
    let matching: Vec<&'a MountEntry> = visible
        .into_iter()
        .filter(|mount| mount.device == want_device)
        .collect();
    // Same-length covering mountpoints of one path are the same path:
    // an unresolved same-location tie over unprovable ancestry names
    // no mount. Scanned FIRST (all pairs, order-independent) so row
    // order can never hide a tie behind a deeper pick — the scan used
    // to ride the deepest-wins loop, where a deeper row sorted first
    // swallowed the tie.
    for (i, first) in matching.iter().enumerate() {
        for other in &matching[i + 1..] {
            if first.mountpoint.components().count() == other.mountpoint.components().count() {
                return LandingAttribution::Ambiguous;
            }
        }
    }
    match matching
        .into_iter()
        .max_by_key(|mount| mount.mountpoint.components().count())
    {
        Some(mount) => LandingAttribution::Attributed(mount),
        None => LandingAttribution::NoDeviceMatch,
    }
}

/// The mount the landing note attributes (the [`attribute_landing_mount`]
/// verdict collapsed: `None` on no device match, ambiguity, corruption,
/// OR an unidentified root — the caller degrades loudly instead of
/// pairing a mismatched mount). Test-only: production matches on the
/// full verdict (distinct loud notes), so the collapse exists for the
/// unit pins.
#[cfg(test)]
fn device_covering_mount<'a>(
    mounts: &'a [MountEntry],
    path: &Path,
    want_device: &str,
    root_mnt_id: Option<u32>,
) -> Option<&'a MountEntry> {
    match attribute_landing_mount(mounts, path, want_device, root_mnt_id) {
        LandingAttribution::Attributed(mount) => Some(mount),
        LandingAttribution::NoDeviceMatch
        | LandingAttribution::Ambiguous
        | LandingAttribution::CorruptTable
        | LandingAttribution::UnconfirmedRoot => None,
    }
}

/// Whether any autofs mount covers any prefix of the store dir: every
/// lexical ancestor (the dir itself up to `/`) resolves its covering
/// mount, and any autofs cover refuses. Returns the (mountpoint,
/// covered prefix) for the loud note. Lexical only — no filesystem
/// access, so the check itself never activates anything.
/// `root_mnt_id` is the process's own root mount ID (RR10 F1 seam —
/// production reads the `O_PATH`-opened `/` fdinfo live; tests pin
/// the fixture's held row, an omitted ID, or `None`).
fn autofs_prefix_violation(
    mounts: &[MountEntry],
    storedir: &Path,
    root_mnt_id: Option<u32>,
) -> Option<(PathBuf, PathBuf)> {
    // RR7 minor: the gate has no CorruptTable arm, so any duplicate ID
    // anywhere disables shadow-suppression for the run — every
    // covering autofs row counts unconditionally (fail closed: a
    // corrupt table must not suppress an automount that could
    // trigger; with no covering autofs the gate still stays silent).
    // RR10 F1: an unconfirmed root identification disables suppression
    // the same way (NO exclusion, NO shadowing — the invisible set
    // cannot be proven against a held subdir, so every covering
    // autofs counts).
    let dup_poisoned = has_duplicate_ids(mounts);
    let unconfirmed = roots_unconfirmed(mounts, root_mnt_id);
    // A matched `mnt_id` names R EXACTLY (RR10 F1) — one visibility run
    // per prefix over the table minus the rows invisible from R. The
    // RR8 per-candidate union is gone with the candidates: nothing here
    // may contradict the named row.
    let invisible = if dup_poisoned || unconfirmed {
        Vec::new()
    } else {
        match held_root(mounts, root_mnt_id) {
            // Unreachable (the unconfirmed arm above degrades) — an
            // empty invisible set keeps every row counted (fail closed).
            None => Vec::new(),
            Some(held) => invisible_for_root(mounts, held.id),
        }
    };
    for prefix in storedir.ancestors() {
        let covering: Vec<&MountEntry> = mounts
            .iter()
            .filter(|mount| prefix.starts_with(&mount.mountpoint))
            .collect();
        // Visibility-aware, fail closed: an autofs row counts unless
        // the shared fixpoint PROVABLY shadows it (unprovable ancestry
        // keeps it counted — refusing is the safe direction for a
        // pre-persist gate — while a provably stacked-over automount
        // cannot trigger on lookup). Row order never decides: the
        // longest-prefix single pick used to miss a stacked automount
        // when the hidden row sorted last, and the reported mount is
        // the deepest visible automount (equal-depth covering
        // mountpoints of one prefix are the same path, so the ID
        // tie-break only orders identical reports deterministically).
        // Each run first drops the rows invisible from the held root
        // (overmounts above the held root plus their descendants —
        // they can neither shadow nor count).
        let visible: Vec<&MountEntry> = if dup_poisoned || unconfirmed {
            covering.clone()
        } else {
            let filtered: Vec<&MountEntry> = covering
                .iter()
                .copied()
                .filter(|mount| !invisible.contains(&mount.id))
                .collect();
            visible_covering_mounts(mounts, &filtered)
        };
        if let Some(mount) = visible
            .iter()
            .filter(|mount| mount.fstype == "autofs")
            .max_by_key(|mount| (mount.mountpoint.components().count(), mount.id))
        {
            return Some((mount.mountpoint.clone(), prefix.to_path_buf()));
        }
    }
    None
}

/// One purely lexical traversal of an absolute store path: the
/// collapsed spelling plus the exact prefix sequence a component walk
/// stats. PURE — zero filesystem access — so the leg runs every autofs
/// check over the traversal BEFORE the walk's first stat (RR4 F1: the
/// walk used to stat through an automount before the normalized check
/// ran).
struct LexicalWalk {
    /// The collapsed absolute spelling (`.` dropped, `..` popped
    /// textually; `..` at the root stays, like the kernel).
    normalized: PathBuf,
    /// Every intermediate the walk stats, shallowest-first (each
    /// `Normal` push — including transient post-`..`-pop prefixes that
    /// are neither raw ancestors nor normalized prefixes).
    stat_prefixes: Vec<PathBuf>,
}

/// Traverses one absolute store path purely lexically (no filesystem
/// access): `.` drops and textual `..` pops. The single source of
/// traversal logic — the normalized spelling feeds the pre-stat autofs
/// checks, and [`normalize_store_path`] stats exactly
/// [`LexicalWalk::stat_prefixes`].
fn lexical_walk_store_path(absolute: &Path) -> LexicalWalk {
    use std::path::Component;
    debug_assert!(absolute.is_absolute());
    let mut out = PathBuf::new();
    let mut stat_prefixes = Vec::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => {
                out.push(name);
                stat_prefixes.push(out.clone());
            }
        }
    }
    LexicalWalk {
        normalized: out,
        stat_prefixes,
    }
}

/// Normalizes one store path for the automount preflight: absolutizes
/// relative spellings lexically against `cwd`, then walks the
/// lexical prefixes shallowest-first with `symlink_metadata`
/// (lstat-only — triggers nothing). Any symlink component refuses: a
/// symlinked root could redirect under an automount that no lexical
/// ancestor names, and the alias checks below would then trigger it
/// via `canonicalize`. `.` drops; `..` pops the walked stack (sound:
/// no symlink precedes — the walk refuses at the first — so the pop
/// matches kernel resolution; `..` at the root stays, like the
/// kernel). Missing prefixes push literally (they cannot be symlinks
/// now; a link planted between this check and the create is caught by
/// the post-create re-check of the canonical path). Any lstat failure
/// other than absence refuses fail-closed (an unverifiable prefix
/// proves nothing).
///
/// Contract change (fix 1): store paths must be symlink-free — the
/// old "a symlinked root is the operator's own spelling" rule now
/// covers run roots only (see `ensure_owned_private_dir`).
fn normalize_store_path(storedir: &Path, cwd: &Path) -> Result<PathBuf, String> {
    let absolute = if storedir.is_absolute() {
        storedir.to_path_buf()
    } else {
        cwd.join(storedir)
    };
    let walk = lexical_walk_store_path(&absolute);
    for prefix in &walk.stat_prefixes {
        match std::fs::symlink_metadata(prefix) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "store path {} crosses a symlink at {} (a symlinked store component \
                     could redirect under an automount; refusing without resolving)",
                    storedir.display(),
                    prefix.display(),
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "cannot verify store path {} at {}: {err} \
                     (refusing an unverifiable prefix)",
                    storedir.display(),
                    prefix.display(),
                ));
            }
        }
    }
    Ok(walk.normalized)
}

/// Runs the persist leg: validates bundle completeness from the
/// rundir, copies the present [`BOOT_PERSISTED_FILES`] into the
/// boot-ID-scoped storedir, verifies each copy by read-back, and
/// writes `SHA256SUMS` over the verified stored bytes (`sha256sum -c`
/// compatible inside the storedir).
///
/// Exit 0 persists a COMPLETE verdict-appropriate bundle (the
/// always-set, plus the renders iff live — a refusal legitimately
/// omits them); exit 1 means the bundle is incomplete (refused before
/// anything is copied — no partial store, no partial manifest) or
/// persistence itself failed (an I/O, verification, or confinement
/// error). Touches ONLY the unit's owned rundir and storedir — no
/// kills, unmounts, or policy.
pub fn run_boot_persist(layout: &BootLayout, stderr: &mut dyn Write) -> i32 {
    let root_mnt_id = kryprobe_privilege::host::process_root_mnt_id();
    run_boot_persist_with_mountinfo(
        layout,
        stderr,
        Path::new("/proc/self/mountinfo"),
        root_mnt_id,
    )
}

/// Runs the persist leg against one mount table (production passes
/// `/proc/self/mountinfo`; tests pass synthetic fixtures).
/// `root_mnt_id` is the process's own root mount ID (RR10 F1 seam —
/// production reads the `O_PATH`-opened `/` fdinfo live; tests pin
/// the fixture's held row, an omitted ID, or `None`).
pub fn run_boot_persist_with_mountinfo(
    layout: &BootLayout,
    stderr: &mut dyn Write,
    mountinfo_path: &Path,
    root_mnt_id: Option<u32>,
) -> i32 {
    // Absolute store paths never consult the working directory; a
    // relative store path without a readable CWD refuses fail-closed
    // (it cannot meet the absolute mountpoints).
    if layout.storedir.is_absolute() {
        run_boot_persist_with_mountinfo_and_cwd(
            layout,
            stderr,
            mountinfo_path,
            Path::new("/"),
            root_mnt_id,
        )
    } else {
        match std::env::current_dir() {
            Ok(cwd) => run_boot_persist_with_mountinfo_and_cwd(
                layout,
                stderr,
                mountinfo_path,
                &cwd,
                root_mnt_id,
            ),
            Err(err) => {
                let _ = writeln!(
                    stderr,
                    "boot persist: cannot resolve the relative store path {} without the working \
                     directory: {err}",
                    layout.storedir.display(),
                );
                1
            }
        }
    }
}

/// Runs the persist leg against one mount table plus one working
/// directory (production passes `/proc/self/mountinfo` and the
/// process CWD; tests pass synthetic fixtures and a scratch CWD —
/// the rundir stays spelled, so seam tests keep it absolute). The
/// normalized ABSOLUTE store path threads the whole leg, so the
/// preflight, alias checks, creation, landing note, copy, and manifest
/// agree on one spelling.
pub fn run_boot_persist_with_mountinfo_and_cwd(
    layout: &BootLayout,
    stderr: &mut dyn Write,
    mountinfo_path: &Path,
    cwd: &Path,
    root_mnt_id: Option<u32>,
) -> i32 {
    let rundir = &layout.rundir;
    // Fix 1''(a): refuse automount traversal BEFORE resolving or
    // creating anything — even the alias checks below resolve paths,
    // which would activate a configured automount. When any autofs
    // mount covers any store-path prefix, resolving the store path
    // would pull the mount: refuse loudly instead (never activate
    // mounts). Fail-closed without the table.
    let mounts = match read_mount_table(mountinfo_path) {
        Ok(mounts) => mounts,
        Err(detail) => {
            let _ = writeln!(stderr, "boot persist: {detail}");
            return 1;
        }
    };
    // RR10 F1 + RR10 minor (confirm-before-corrupt): root determination
    // runs FIRST — the `mnt_id` must name a table row before any gate
    // or landing runs. No match (the held mount is omitted from the
    // view — the documented chroot shape, e.g. a held subdir with no
    // overmount, a valid but rootless table — or the ID itself was
    // unreadable) keeps exit 1 with an honest "root unidentifiable"
    // diagnosis, never "corrupt": a mismatch against an UNCONFIRMED
    // root is expected, never corruption. Only a table that names the
    // held root reaches the consumers below, and only corruption with R
    // known (duplicate mount IDs — the landing `CorruptTable` note) may
    // say "corrupt".
    if held_root(&mounts, root_mnt_id).is_none() {
        let have = root_mnt_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| "unknown".to_owned());
        let _ = writeln!(
            stderr,
            "boot persist: mount table {} does not name the held root mount (mnt_id {have} \
             matches no row; root unidentifiable from the table); refusing without trustworthy \
             automount evidence",
            mountinfo_path.display(),
        );
        return 1;
    }
    let absolute = if layout.storedir.is_absolute() {
        layout.storedir.clone()
    } else {
        cwd.join(&layout.storedir)
    };
    // The raw lexical check runs FIRST — zero filesystem access — so
    // a direct-under-autofs spelling refuses before any lstat below
    // could touch the mount.
    if let Some((mountpoint, prefix)) = autofs_prefix_violation(&mounts, &absolute, root_mnt_id) {
        let _ = writeln!(
            stderr,
            "boot persist: store path {} crosses automount at {} (prefix {}); refusing to \
             activate mounts — provision the store mount first",
            absolute.display(),
            mountpoint.display(),
            prefix.display(),
        );
        return 1;
    }
    // RR4 F1: the traversal normalizes PURELY lexically first (zero
    // filesystem access), and the NORMALIZED spelling checks for
    // automounts BEFORE the component walk's first stat — the walk
    // used to stat through an automount (`/srv/hop/../auto/<id>`
    // lstats `/srv/auto/<id>`) before the normalized check ran. A `..`
    // spelling may have collapsed onto a mountpoint no raw ancestor
    // named. Every walk prefix checks against the mount table here
    // too: transient post-`..`-pop intermediates are neither raw
    // ancestors nor normalized prefixes, yet the walk stats them.
    let walk = lexical_walk_store_path(&absolute);
    if let Some((mountpoint, prefix)) =
        autofs_prefix_violation(&mounts, &walk.normalized, root_mnt_id)
    {
        let _ = writeln!(
            stderr,
            "boot persist: store path {} (normalized {}) crosses automount at {} (prefix {}); \
             refusing to activate mounts — provision the store mount first",
            absolute.display(),
            walk.normalized.display(),
            mountpoint.display(),
            prefix.display(),
        );
        return 1;
    }
    let mut transient = None;
    for stat_prefix in &walk.stat_prefixes {
        if let Some((mountpoint, covered)) =
            autofs_prefix_violation(&mounts, stat_prefix, root_mnt_id)
        {
            transient = Some((stat_prefix.clone(), mountpoint, covered));
            break;
        }
    }
    if let Some((stat_prefix, mountpoint, covered)) = transient {
        let _ = writeln!(
            stderr,
            "boot persist: store path {} walks prefix {} crossing automount at {} (prefix {}); \
             refusing to activate mounts — provision the store mount first",
            absolute.display(),
            stat_prefix.display(),
            mountpoint.display(),
            covered.display(),
        );
        return 1;
    }
    // Fix 1(a): the symlink walk — lexical ancestors miss symlinked
    // roots and `..` spellings, so refuse symlink components (lstat
    // only — and now provably off-autofs: every prefix it stats passed
    // the checks above) and collapse onto the normalized path.
    let store = match normalize_store_path(&absolute, cwd) {
        Ok(store) => store,
        Err(detail) => {
            let _ = writeln!(stderr, "boot persist: {detail}");
            return 1;
        }
    };
    debug_assert_eq!(store, walk.normalized);
    let storedir = &store;
    if crate::args_sub::same_output_file(rundir, storedir) {
        let _ = writeln!(
            stderr,
            "boot persist: rundir and storedir are the same directory; refusing"
        );
        return 1;
    }
    // Alias completeness: equality alone misses nesting (one dir
    // inside/through the other — a copy into its own tree), so the
    // same traversal guard as the report outputs applies here.
    if crate::args_sub::output_paths_dependent(rundir, storedir) {
        let _ = writeln!(
            stderr,
            "boot persist: rundir and storedir nest inside each other; refusing"
        );
        return 1;
    }
    if let Err(detail) = check_readable_dir(rundir, "rundir") {
        let _ = writeln!(stderr, "boot persist: {detail}");
        return 1;
    }
    // ONE collection for the whole leg: the gate and the copy share
    // these held handles, so no pathname re-open between validation
    // and hash can redirect the copy onto swapped bytes. Completeness
    // BEFORE anything is copied: an incomplete bundle refuses here,
    // leaving no partial store behind.
    let mut inputs = match collect_bundle_inputs(rundir) {
        Ok(inputs) => inputs,
        Err(detail) => {
            let _ = writeln!(stderr, "boot persist: {detail}");
            return 1;
        }
    };
    let live = match check_bundle_held(&inputs) {
        Ok(live) => live,
        Err(detail) => {
            let _ = writeln!(stderr, "boot persist: {detail}");
            return 1;
        }
    };
    // Owned private storedir BEFORE any write: a perms failure fails
    // the leg loudly (exit 1) — no continue-after-error.
    if let Err(detail) = ensure_owned_private_dir(storedir, "storedir") {
        let _ = writeln!(stderr, "boot persist: {detail}");
        return 1;
    }
    // Fix 1(b)+(c): resolve the created dir, then re-check. The dir
    // EXISTS (just ensured), so `canonicalize` serves from the
    // traveled path — no automount trigger — and reveals the true
    // landing: the note attributes the mount containing the RESOLVED
    // destination (a `..`/relative spelling must not pair the real
    // device with the mount covering the alias spelling), and the
    // re-check refuses fail-closed when the canonical path crosses
    // autofs (a link planted between the pre-check and the create
    // would redirect the creation — the canonical path exposes it).
    // No cleanup on refusal: like any failed persist, the storedir
    // stays (empty, owned, 0700) with no manifest published.
    let canonical = match std::fs::canonicalize(storedir) {
        Ok(canonical) => canonical,
        Err(err) => {
            let _ = writeln!(
                stderr,
                "boot persist: cannot resolve created storedir {}: {err} \
                 (refusing without landing evidence)",
                storedir.display(),
            );
            return 1;
        }
    };
    if let Some((mountpoint, prefix)) = autofs_prefix_violation(&mounts, &canonical, root_mnt_id) {
        let _ = writeln!(
            stderr,
            "boot persist: created store {} resolves to {} crossing automount at {} (prefix {}); \
             refusing — a mid-leg redirect landed outside the checked path",
            storedir.display(),
            canonical.display(),
            mountpoint.display(),
            prefix.display(),
        );
        return 1;
    }
    // Fix 1''(b) + RR4 F3 + RR5 F1: record the landing filesystem
    // — the store dir's device identity (st_dev + the covering
    // mountpoint whose device EQUALS it) rides the journal/output on
    // every run, so an absent separate mount (bytes landing on the
    // underlying dir's filesystem instead) is always visible evidence,
    // never a silent wrong-filesystem success. The mount binds by
    // device identity over the VISIBLE covering mounts (mount
    // ancestry — an overmount hides the longest-prefix child while
    // `st_dev` comes from the upper fs, and same-device rows share
    // `major:minor`); on no match — or on ambiguous ancestry — the
    // note says so loudly and prints no mount pair.
    match std::fs::metadata(&canonical) {
        Ok(meta) => {
            let (major, minor) = kryprobe_privilege::host::device_major_minor(meta.dev());
            let want = format!("{major}:{minor}");
            match attribute_landing_mount(&mounts, &canonical, &want, root_mnt_id) {
                LandingAttribution::Attributed(mount) => {
                    let _ = writeln!(
                        stderr,
                        "boot persist: store {} on device {} ({want}) at mount {} ({})",
                        canonical.display(),
                        meta.dev(),
                        mount.mountpoint.display(),
                        mount.fstype,
                    );
                }
                LandingAttribution::NoDeviceMatch => {
                    // A btrfs subvolume always lands here: `stat`
                    // reports its own device number, never the
                    // mount's. No reason to doubt the storage.
                    let on_btrfs = mounts
                        .iter()
                        .filter(|mount| canonical.starts_with(&mount.mountpoint))
                        .max_by_key(|mount| mount.mountpoint.components().count())
                        .is_some_and(|mount| mount.fstype == "btrfs");
                    let _ = writeln!(
                        stderr,
                        "boot persist: store {} on device {} ({want}) matches no mount in the \
                         table — refusing to attribute a mount ({})",
                        canonical.display(),
                        meta.dev(),
                        if on_btrfs {
                            "expected on btrfs: subvolumes have their own device numbers"
                        } else {
                            "the mount is unidentified; verify the store filesystem"
                        },
                    );
                }
                LandingAttribution::Ambiguous => {
                    let _ = writeln!(
                        stderr,
                        "boot persist: store {} on device {} ({want}) matches several mounts \
                         no ancestry singles out — refusing to attribute a mount (the mount is \
                         unidentified; verify the store filesystem)",
                        canonical.display(),
                        meta.dev(),
                    );
                }
                LandingAttribution::CorruptTable => {
                    let _ = writeln!(
                        stderr,
                        "boot persist: store {} on device {} ({want}) matches no single mount \
                         — the table names duplicate mount IDs (a corrupt table) — refusing \
                         to attribute a mount (the mount is unidentified; verify the store \
                         filesystem)",
                        canonical.display(),
                        meta.dev(),
                    );
                }
                LandingAttribution::UnconfirmedRoot => {
                    let _ = writeln!(
                        stderr,
                        "boot persist: store {} on device {} ({want}) has an unidentifiable \
                         process root — refusing to attribute a mount (the held root is \
                         unidentified; verify the store filesystem)",
                        canonical.display(),
                        meta.dev(),
                    );
                }
            }
        }
        Err(err) => {
            let _ = writeln!(
                stderr,
                "boot persist: cannot stat storedir {}: {err} (device identity unknown)",
                canonical.display()
            );
        }
    }
    let required = required_bundle_files(live);
    let (verified, failed) = copy_bundle_held(&mut inputs, storedir, &required, stderr);
    // The manifest covers ONLY this invocation's verified copies (the
    // hashes returned over the stored bytes): destination leftovers
    // from a prior copy are never hashed in, and a file that failed
    // to copy contributes nothing — its absence from the sums is the
    // honest record.
    let mut sums = String::new();
    for (name, hex) in &verified {
        sums.push_str(&format!("{hex}  {name}\n"));
    }
    // A storedir file this invocation did not verify is uncertified
    // leftovers — visible, never silent (the sums do not cover it).
    // RR4 F1: presence reads via `symlink_metadata` (never follows —
    // `is_file` would traverse a planted symlink into an automount),
    // so a symlink-shaped leftover flags without traversal.
    for name in BOOT_PERSISTED_FILES {
        if !verified.iter().any(|(seen, _)| seen == name)
            && std::fs::symlink_metadata(storedir.join(name)).is_ok()
        {
            let _ = writeln!(
                stderr,
                "boot persist: stored {name} is uncertified leftovers (not verified this invocation)"
            );
        }
    }
    // No manifest publication on failure: a subset manifest over what
    // landed would verify (`sha256sum -c` passes on the subset) and
    // certify a partial bundle — so a failed persist publishes
    // nothing, loudly.
    if failed {
        let _ = writeln!(
            stderr,
            "boot persist: persistence failed; no manifest published \
             (a subset manifest would certify a partial bundle)"
        );
        return 1;
    }
    if let Err(err) = kryprobe_report::write_str_atomic(&storedir.join(BOOT_FILE_SHA256SUMS), &sums)
        .map_err(std::io::Error::other)
    {
        let _ = writeln!(
            stderr,
            "boot persist: cannot write {BOOT_FILE_SHA256SUMS}: {err}"
        );
        return 1;
    }
    0
}

/// Copies the held [`BOOT_PERSISTED_FILES`] into the storedir,
/// verifying each copy by read-back. Returns the verified `(name,
/// hex)` pairs plus whether anything failed. Each entry re-reads
/// through its HELD handle first: a same-inode rewrite after the gate
/// fails loudly (the validated bytes no longer exist — copying either
/// version would be wrong), while a renamed entry leaves the pinned
/// inode untouched, so the copy still carries the gate-time bytes. A
/// REQUIRED name absent from the held set vanished after the
/// completeness gate (in production the gate and the copy share one
/// collection, so this fires only for direct callers): that is a loud
/// failure, never a silent skip; only the optional `failure.txt` may
/// legitimately stay absent.
fn copy_bundle_held(
    inputs: &mut [HeldInput],
    storedir: &Path,
    required: &[&str],
    stderr: &mut dyn Write,
) -> (Vec<(&'static str, String)>, bool) {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut failed = false;
    let mut verified: Vec<(&'static str, String)> = Vec::new();
    for name in BOOT_PERSISTED_FILES {
        let Some(input) = inputs.iter_mut().find(|input| input.name == *name) else {
            if required.contains(name) {
                let _ = writeln!(
                    stderr,
                    "boot persist: required {name} vanished after the completeness gate \
                     (refusing to persist a partial bundle)"
                );
                failed = true;
            } else {
                let _ = writeln!(stderr, "boot persist: missing {name} (left absent)");
            }
            continue;
        };
        let mut current = Vec::new();
        if input.file.seek(SeekFrom::Start(0)).is_err()
            || input.file.read_to_end(&mut current).is_err()
        {
            let _ = writeln!(
                stderr,
                "boot persist: cannot re-read {name} through its held handle"
            );
            failed = true;
            continue;
        }
        if current != input.bytes {
            let _ = writeln!(
                stderr,
                "boot persist: {name} changed after the completeness gate \
                 (refusing to persist swapped bytes)"
            );
            failed = true;
            continue;
        }
        match write_verified(&storedir.join(name), name, &input.bytes) {
            Ok((_, hex)) => verified.push((name, hex)),
            Err(detail) => {
                let _ = writeln!(stderr, "boot persist: {detail}");
                failed = true;
            }
        }
    }
    (verified, failed)
}

/// Collects held inputs, then copies: the fresh-collect entry the
/// vanish pin drives (test-only — production shares one collection
/// between gate and copy instead).
#[cfg(test)]
fn copy_bundle_files(
    rundir: &Path,
    storedir: &Path,
    required: &[&str],
    stderr: &mut dyn Write,
) -> (Vec<(&'static str, String)>, bool) {
    let mut inputs = match collect_bundle_inputs(rundir) {
        Ok(inputs) => inputs,
        Err(detail) => {
            let _ = writeln!(stderr, "boot persist: {detail}");
            return (Vec::new(), true);
        }
    };
    copy_bundle_held(&mut inputs, storedir, required, stderr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd_watch::fixtures::{json_fixture, who_obs};
    use kryprobe_core::workload::{ExecutionKind, SnapshotConsistency};
    use kryprobe_report::api_session::SessionTerminalRow;

    const TEST_BOOT_ID: &str = "11111111-2222-3333-4444-555555555555";
    const TEST_BOOT_ID_2: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const TEST_SESSION_ID: &str = "0123456789abcdef0123456789abcdef";

    /// Serializes the env-sensitive layout tests (process env is
    /// global; every other test injects explicit overrides).
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn test_layout(scratch: &Path, boot_id: &str) -> BootLayout {
        let run_root = scratch.join("run");
        let store_root = scratch.join("store");
        BootLayout {
            rundir: run_root.join(boot_id),
            storedir: store_root.join(boot_id),
            run_root,
            store_root,
            boot_id: boot_id.to_owned(),
        }
    }

    /// Seeds a COMPLETE live bundle (session + readiness + renders +
    /// timing + verdict): the shape `boot capture` + `boot finalize`
    /// leave behind on a live boot.
    fn seed_live_bundle(rundir: &Path) {
        std::fs::create_dir_all(rundir).expect("mkdir");
        let session = live_session_doc().to_json_bytes().expect("encodes");
        let readiness = extract_readiness_json(&session).expect("extracts");
        std::fs::write(rundir.join(BOOT_FILE_SESSION), &session).expect("write");
        std::fs::write(rundir.join(BOOT_FILE_READINESS), &readiness).expect("write");
        std::fs::write(rundir.join(BOOT_FILE_REPORT_TXT), b"report\n").expect("write");
        std::fs::write(rundir.join(BOOT_FILE_REPORT_JSON), b"{}").expect("write");
        std::fs::write(rundir.join(BOOT_FILE_EVENTS_JSONL), b"{}\n").expect("write");
        std::fs::write(
            rundir.join(BOOT_FILE_TIMING),
            render_timing(&BootTiming {
                started_ns: Some(1_000),
                live_since_ns: Some(5_000),
                exec_to_live_ms: Some(0),
            }),
        )
        .expect("write");
        std::fs::write(
            rundir.join(BOOT_FILE_SERVICE_RESULT),
            render_service_result(
                &ServiceResult {
                    result: "success".to_owned(),
                    code: "exited".to_owned(),
                    status: "0".to_owned(),
                },
                false,
            ),
        )
        .expect("write");
    }

    /// Seeds a COMPLETE refusal bundle (session + readiness + timing +
    /// verdict, no renders): the legitimate shape a decided refusal or
    /// a synthesis leaves behind — renders are honestly absent.
    fn seed_refusal_bundle(rundir: &Path) {
        std::fs::create_dir_all(rundir).expect("mkdir");
        let session = refused_session_doc().to_json_bytes().expect("encodes");
        let readiness = extract_readiness_json(&session).expect("extracts");
        std::fs::write(rundir.join(BOOT_FILE_SESSION), &session).expect("write");
        std::fs::write(rundir.join(BOOT_FILE_READINESS), &readiness).expect("write");
        std::fs::write(
            rundir.join(BOOT_FILE_TIMING),
            render_timing(&BootTiming {
                started_ns: Some(1_000),
                live_since_ns: None,
                exec_to_live_ms: None,
            }),
        )
        .expect("write");
        std::fs::write(
            rundir.join(BOOT_FILE_SERVICE_RESULT),
            render_service_result(
                &ServiceResult {
                    result: "exit-code".to_owned(),
                    code: "exited".to_owned(),
                    status: "4".to_owned(),
                },
                false,
            ),
        )
        .expect("write");
    }

    fn live_gate_receipt() -> crate::live::canary::CanaryReceipt {
        crate::live::canary::CanaryReceipt {
            seen: 32,
            expected: 32,
            family: "ahash",
            op: "digest",
            alg: "sha256",
            attached_points: 9,
            expected_points: 9,
            digest_link: true,
            gaps: Default::default(),
            // Realistic ordering vs the 1_000_000 capture t0 (live comes
            // 120 ms after leg entry). The receipt's own `exec_to_live_ms`
            // is deliberately WRONG (7): boot timing must recompute from
            // the leg-entry t0, never copy the library-origin total.
            live_since_ns: Some(121_000_000),
            failure_reason: None,
            foreign_error_rows: 0,
            driven_agg_calls: 32,
            driven_who_calls: 32,
            ktot_gap: Some(0),
            own_tgid: 4242,
            progress: Vec::new(),
            exec_to_live_ms: Some(7),
        }
    }

    fn refused_gate_receipt() -> crate::live::canary::CanaryReceipt {
        crate::live::canary::CanaryReceipt {
            seen: 31,
            expected: 32,
            family: "ahash",
            op: "digest",
            alg: "sha256",
            attached_points: 9,
            expected_points: 9,
            digest_link: true,
            gaps: Default::default(),
            live_since_ns: None,
            failure_reason: Some("canary_undercount:seen=31,expected=32".to_owned()),
            foreign_error_rows: 0,
            driven_agg_calls: 40,
            driven_who_calls: 40,
            ktot_gap: Some(0),
            own_tgid: 4242,
            progress: Vec::new(),
            exec_to_live_ms: None,
        }
    }

    fn terminal_row(kh: u64, tgid: u32, calls: u64) -> SessionTerminalRow {
        SessionTerminalRow {
            kh,
            family: 3,
            op: 5,
            result: 0,
            context: 0,
            algorithm: "sha256".to_string(),
            driver: None,
            cgroup_id: 42,
            tgid,
            uid: 1000,
            start_ns: 555,
            execution_kind: ExecutionKind::Proc,
            calls,
        }
    }

    fn live_session_doc() -> ApiReturnSession {
        assemble_api_session(ApiSessionAssembly {
            session_id: TEST_SESSION_ID.to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            readiness: ReadinessReceipt {
                canary_seen: 32,
                canary_expected: 32,
                counted_family: "ahash".to_string(),
                counted_op: "digest".to_string(),
                counted_algorithm: "sha256".to_string(),
                attach_coverage: AttachCoverage::Complete,
                live_since_ns: Some(5_000),
                failure_reason: None,
                foreign_error_rows: 0,
                driven_agg_calls: 32,
                driven_who_calls: 32,
                ktot_gap: Some(0),
                capture_tgid: 4242,
            },
            boundary: vec![kryprobe_report::api_session::SessionBoundaryRow {
                kh: 7,
                tgid: 4242,
                calls: 32,
            }],
            pre_stamp_ns: 4_000,
            terminal_rows: vec![terminal_row(7, 4242, 40)],
            terminal_ns: 9_000,
            started_ns: 1_000,
            consistency: SnapshotConsistency::Quiescent,
            terminal: ApiSessionTerminal {
                state: ApiTerminalState::Complete,
                stop_reason: None,
                ended_ns: 9_000,
            },
        })
        .expect("live session assembles")
    }

    fn refused_session_doc() -> ApiReturnSession {
        let reason = "canary_undercount:seen=31,expected=32".to_string();
        assemble_api_session(ApiSessionAssembly {
            session_id: TEST_SESSION_ID.to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            readiness: ReadinessReceipt {
                canary_seen: 31,
                canary_expected: 32,
                counted_family: "ahash".to_string(),
                counted_op: "digest".to_string(),
                counted_algorithm: "sha256".to_string(),
                attach_coverage: AttachCoverage::Complete,
                live_since_ns: None,
                failure_reason: Some(reason.clone()),
                foreign_error_rows: 0,
                driven_agg_calls: 40,
                driven_who_calls: 40,
                ktot_gap: Some(0),
                capture_tgid: 4242,
            },
            boundary: Vec::new(),
            pre_stamp_ns: 9_000,
            terminal_rows: vec![terminal_row(7, 4242, 31)],
            terminal_ns: 9_000,
            started_ns: 1_000,
            consistency: SnapshotConsistency::Unproven,
            terminal: ApiSessionTerminal {
                state: ApiTerminalState::Failed,
                stop_reason: Some(reason),
                ended_ns: 9_000,
            },
        })
        .expect("refused session assembles")
    }

    fn live_outcome() -> LiveOutcome {
        let mut outcome = json_fixture();
        outcome
            .observations
            .push(who_obs(3, 0xc1, 4242, "canaryx", 0, 32));
        outcome.api_session = Some(live_session_doc());
        outcome.canary_receipt = Some(live_gate_receipt());
        outcome.capture_window = Some(crate::live::LiveCaptureWindow {
            requested_duration_ns: Some(30_000_000_000),
            actual_duration_ns: Some(8_000),
            stop_reason: None,
        });
        outcome
    }

    #[test]
    fn boot_id_validation_table() {
        assert!(validate_boot_id("11111111-2222-3333-4444-555555555555").is_ok());
        assert!(validate_boot_id("ABCDEF12-3456-7890-abcd-ef1234567890").is_ok());
        for bad in [
            "",
            "../escape",
            "boot/id",
            "boot\\id",
            "boot id",
            "boot.id",
            "g1111111-2222-3333-4444-555555555555",
            "11111111_2222_3333_4444_555555555555",
            "nul\0byte",
            "line\nbreak",
            &"a".repeat(129),
        ] {
            assert!(validate_boot_id(bad).is_err(), "{bad:?} must refuse");
        }
        assert!(validate_boot_id(&"a".repeat(128)).is_ok());
    }

    #[test]
    fn boot_id_reads_bounded_under_proc_root() {
        let scratch = kryprobe_testkit::TempDir::named("boot-id-read").expect("temp dir");
        let proc = scratch.path().join("proc");
        std::fs::create_dir_all(proc.join("sys/kernel/random")).expect("proc root");
        std::fs::write(
            proc.join("sys/kernel/random/boot_id"),
            format!("{TEST_BOOT_ID}\n"),
        )
        .expect("write");
        assert_eq!(read_boot_id_from(&proc).as_deref(), Ok(TEST_BOOT_ID));
        // Empty refuses (absent data, never a default).
        std::fs::write(proc.join("sys/kernel/random/boot_id"), "\n").expect("write");
        assert!(read_boot_id_from(&proc).is_err());
        // Missing refuses.
        std::fs::remove_file(proc.join("sys/kernel/random/boot_id")).expect("remove");
        assert!(read_boot_id_from(&proc).is_err());
    }

    #[test]
    fn layout_precedence_flag_over_env_over_default() {
        let _guard = ENV_LOCK.lock().expect("env lock");
        // SAFETY: the lock serializes every KRYPROBE_BOOT_* access in
        // this process's tests; production reads are one-shot.
        unsafe {
            std::env::set_var(BOOT_ENV_RUN_ROOT, "/env/run");
            std::env::set_var(BOOT_ENV_STORE_ROOT, "/env/store");
            std::env::set_var(BOOT_ENV_BOOT_ID, TEST_BOOT_ID_2);
        }
        // Flags beat env.
        let flagged = resolve_layout(&LayoutOverrides {
            run_root: Some(PathBuf::from("/flag/run")),
            store_root: Some(PathBuf::from("/flag/store")),
            boot_id: Some(TEST_BOOT_ID.to_owned()),
        })
        .expect("flagged layout resolves");
        assert_eq!(flagged.run_root, PathBuf::from("/flag/run"));
        assert_eq!(flagged.boot_id, TEST_BOOT_ID);
        assert_eq!(
            flagged.rundir,
            PathBuf::from("/flag/run").join(TEST_BOOT_ID)
        );
        // Env beats defaults.
        let env = resolve_layout(&LayoutOverrides::default()).expect("env layout resolves");
        assert_eq!(env.run_root, PathBuf::from("/env/run"));
        assert_eq!(env.store_root, PathBuf::from("/env/store"));
        assert_eq!(env.boot_id, TEST_BOOT_ID_2);
        // SAFETY: same lock.
        unsafe {
            std::env::remove_var(BOOT_ENV_RUN_ROOT);
            std::env::remove_var(BOOT_ENV_STORE_ROOT);
            std::env::remove_var(BOOT_ENV_BOOT_ID);
        }
        // A root that is not UTF-8 is still the operator's choice:
        // falling back would put evidence where nobody looks.
        use std::os::unix::ffi::OsStrExt as _;
        let odd = std::ffi::OsStr::from_bytes(b"/env/\xff");
        for name in [BOOT_ENV_RUN_ROOT, BOOT_ENV_STORE_ROOT, BOOT_ENV_BOOT_ID] {
            // SAFETY: same lock.
            unsafe { std::env::set_var(name, odd) };
        }
        let explicit_id = LayoutOverrides {
            boot_id: Some(TEST_BOOT_ID.to_owned()),
            ..LayoutOverrides::default()
        };
        let layout = resolve_layout(&explicit_id).expect("resolves");
        assert_eq!(layout.run_root.as_os_str(), odd);
        assert_eq!(layout.store_root.as_os_str(), odd);
        assert!(matches!(
            resolve_layout(&LayoutOverrides::default()),
            Err(LayoutError::InvalidBootId(_))
        ));
        for name in [BOOT_ENV_RUN_ROOT, BOOT_ENV_STORE_ROOT, BOOT_ENV_BOOT_ID] {
            // SAFETY: same lock.
            unsafe { std::env::remove_var(name) };
        }
        // Defaults (real /proc id — readable unprivileged).
        let default = resolve_layout(&LayoutOverrides::default()).expect("resolves");
        assert_eq!(default.run_root, PathBuf::from(BOOT_RUN_ROOT));
        assert_eq!(default.store_root, PathBuf::from(BOOT_STORE_ROOT));
        assert!(!default.boot_id.is_empty());
        // A malformed env id refuses (env truth belongs to the leg).
        // SAFETY: same lock.
        unsafe {
            std::env::set_var(BOOT_ENV_BOOT_ID, "../escape");
        }
        assert!(matches!(
            resolve_layout(&LayoutOverrides::default()),
            Err(LayoutError::InvalidBootId(_))
        ));
        // SAFETY: same lock.
        unsafe {
            std::env::remove_var(BOOT_ENV_BOOT_ID);
        }
    }

    #[test]
    fn sanitize_flattens_controls_and_truncates() {
        assert_eq!(sanitize_single_line("plain"), "plain");
        assert_eq!(
            sanitize_single_line("a\nb\rc\0d"),
            "a?b?c?d",
            "controls flatten (no STATUS injection)"
        );
        assert_eq!(sanitize_single_line("héllo"), "h?llo");
        let long = "x".repeat(BOOT_LINE_MAX_CHARS + 50);
        assert_eq!(sanitize_single_line(&long).len(), BOOT_LINE_MAX_CHARS);
        assert_eq!(sanitize_single_line(""), "");
    }

    #[test]
    fn notify_addr_maps_abstract_and_path() {
        use std::os::linux::net::SocketAddrExt;
        let abstract_addr = notify_addr("@kryprobe-test").expect("abstract resolves");
        assert_eq!(
            abstract_addr.as_abstract_name(),
            Some(b"kryprobe-test".as_slice())
        );
        let path_addr = notify_addr("/run/systemd/notify").expect("path resolves");
        assert_eq!(
            path_addr.as_pathname(),
            Some(Path::new("/run/systemd/notify"))
        );
    }

    #[test]
    fn notify_state_shapes() {
        let (summary, state) = notify_state(&GateSignal::Live {
            live_since_ns: 5_000,
        });
        assert_eq!(summary, "live live_since_ns=5000");
        assert_eq!(
            state,
            "READY=1\nSTATUS=kryprobe boot live live_since_ns=5000"
        );
        let (summary, state) = notify_state(&GateSignal::TerminalFailure {
            reason: "canary_undercount:seen=31,expected=32".to_owned(),
        });
        assert_eq!(summary, "not live: canary_undercount:seen=31,expected=32");
        assert_eq!(
            state,
            "READY=1\nSTATUS=kryprobe boot not live: canary_undercount:seen=31,expected=32"
        );
        // A hostile reason cannot inject a second line.
        let (_, state) = notify_state(&GateSignal::TerminalFailure {
            reason: "x\nREADY=0".to_owned(),
        });
        assert_eq!(state.lines().count(), 2);
        assert!(state.contains("x?READY=0"));
    }

    #[test]
    fn notifier_fires_exactly_once() {
        let notify = BootNotify::new(None);
        notify.fire(&GateSignal::Live { live_since_ns: 1 });
        notify.backstop_failure("late failure");
        notify.fire(&GateSignal::TerminalFailure {
            reason: "late".to_owned(),
        });
        assert!(notify.fired());
        let notes = notify.drain_notes();
        assert_eq!(notes.len(), 1, "exactly one firing: {notes:?}");
        assert!(notes[0].contains("live live_since_ns=1"));
    }

    #[test]
    fn sd_notify_sends_ready_datagram() {
        let scratch = kryprobe_testkit::TempDir::named("boot-notify").expect("temp dir");
        let path = scratch.path().join("notify.sock");
        let server = std::os::unix::net::UnixDatagram::bind(&path).expect("bind");
        server
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("timeout");
        let notify = BootNotify::new(Some(path.to_string_lossy().into_owned()));
        notify.fire(&GateSignal::Live { live_since_ns: 7 });
        let mut buf = [0u8; 512];
        let (len, _) = server.recv_from(&mut buf).expect("datagram arrives");
        assert_eq!(
            &buf[..len],
            b"READY=1\nSTATUS=kryprobe boot live live_since_ns=7"
        );
        let notes = notify.drain_notes();
        assert_eq!(notes.len(), 1);
        assert!(notes[0].starts_with("notified READY"));
        // A dead socket notes loudly instead of failing.
        let dead = BootNotify::new(Some(
            scratch
                .path()
                .join("absent.sock")
                .to_string_lossy()
                .into_owned(),
        ));
        dead.fire(&GateSignal::TerminalFailure {
            reason: "r".to_owned(),
        });
        let notes = dead.drain_notes();
        assert_eq!(notes.len(), 1);
        assert!(notes[0].starts_with("notify failed"));
    }

    #[test]
    fn units_pin_frozen_facts_and_shared_paths() {
        // Plan-frozen facts assert as LITERALS (a changed const must
        // break this test, not slide through); shared paths assert
        // through the consts (drift between template and const fails).
        let (capture, persist) = render_units(BOOT_DEFAULT_PREFIX);
        for line in [
            "Type=notify",
            "NotifyAccess=main",
            "TimeoutStartSec=30s",
            "Wants=cryptsetup-pre.target\n",
            "Before=cryptsetup-pre.target cryptsetup.target initrd-switch-root.target\n",
            "TimeoutStopSec=15s",
            "Restart=no",
            "ExecStart=/usr/local/bin/kryprobe boot capture --duration 30",
            "ExecStopPost=/usr/local/bin/kryprobe boot finalize",
            "ExecStopPost=-/usr/bin/systemctl start --no-block kryprobe-boot-persist.service",
            "WantedBy=multi-user.target",
            "DefaultDependencies=no",
        ] {
            assert!(capture.contains(line), "capture unit pins {line:?}");
        }
        // ExecStopPost runs in order: finalize first, then the persist
        // trigger (evidence complete before persistence starts).
        let finalize_at = capture
            .find("ExecStopPost=/usr/local/bin/kryprobe boot finalize")
            .expect("finalize line pinned above");
        let trigger_at = capture
            .find("ExecStopPost=-/usr/bin/systemctl start --no-block kryprobe-boot-persist.service")
            .expect("trigger line pinned above");
        assert!(
            finalize_at < trigger_at,
            "finalize precedes the persist trigger"
        );
        assert!(
            !capture.lines().any(|line| line.starts_with("Condition")),
            "no silent-skip Condition= directives: {capture}"
        );
        for line in [
            "Type=oneshot",
            "Restart=no",
            "ExecStart=/usr/local/bin/kryprobe boot persist",
        ] {
            assert!(persist.contains(line), "persist unit pins {line:?}");
        }
        // The After= line matches EXACTLY (a substring assert would
        // slide a regressed `kryprobe-boot.service` member through):
        // trigger-only persist orders after storage alone.
        assert!(
            persist.lines().any(|line| line == "After=local-fs.target"),
            "persist After= is storage-only: {persist}"
        );
        assert!(
            !persist.lines().any(|line| line == "[Install]"),
            "trigger-only persist carries no [Install]: {persist}"
        );
        assert!(
            !persist.contains("WantedBy="),
            "trigger-only persist is never boot-enabled: {persist}"
        );
        assert!(
            persist.contains(&format!("Evidence store: {BOOT_STORE_ROOT}")),
            "persist pins the shared store root: {persist}"
        );
        // No mount pull-in, ever: neither unit may carry a directive
        // that activates storage (`RequiresMountsFor=` creates effective
        // `Requires=`+`After=` and can pull an inactive `noauto` mount —
        // a literal `Requires=`/`Wants=` scan slides it through). The
        // scan is a substring over both units (stronger than directive
        // position: it also catches an indented directive); the units'
        // comments deliberately avoid these spellings so the scan stays
        // honest. The one allowed line names a passive target that
        // mounts nothing.
        let capture_rest = capture.replace("\nWants=cryptsetup-pre.target\n", "\n");
        for unit in [&capture_rest, &persist] {
            for directive in ["Requires=", "Wants=", "RequiresMountsFor="] {
                assert!(
                    !unit.contains(directive),
                    "no mount-pulling {directive:?}: {unit}"
                );
            }
        }
        // Prefix handling (incl. the root edge).
        let (capture, persist) = render_units("/opt/k");
        assert!(capture.contains("ExecStart=/opt/k/bin/kryprobe boot capture"));
        assert!(persist.contains("ExecStart=/opt/k/bin/kryprobe boot persist"));
        let (capture, _) = render_units("/");
        assert!(capture.contains("ExecStart=/bin/kryprobe boot capture"));
    }

    #[test]
    fn systemd_exe_quoting_table() {
        // Plain paths render bare (goldens stay literal).
        assert_eq!(
            systemd_quote_exe("/usr/local/bin/kryprobe"),
            "/usr/local/bin/kryprobe"
        );
        // Whitespace forces double quotes (systemd command-line syntax).
        assert_eq!(
            systemd_quote_exe("/opt/my dir/bin/kryprobe"),
            "\"/opt/my dir/bin/kryprobe\""
        );
        assert_eq!(
            systemd_quote_exe("/opt/my\tdir/bin/kryprobe"),
            "\"/opt/my\tdir/bin/kryprobe\""
        );
        // Quotes and backslashes escape inside the quotes.
        assert_eq!(
            systemd_quote_exe("/opt/a\"b/bin/kryprobe"),
            "\"/opt/a\\\"b/bin/kryprobe\""
        );
        assert_eq!(
            systemd_quote_exe("/opt/a\\b/bin/kryprobe"),
            "\"/opt/a\\\\b/bin/kryprobe\""
        );
        // `%` doubles EVERYWHERE (specifiers expand even inside
        // quotes — a bare `%` would rewrite the path at runtime).
        assert_eq!(
            systemd_quote_exe("/opt/a%b/bin/kryprobe"),
            "/opt/a%%b/bin/kryprobe"
        );
        // `'` forces double quotes (bare it parses as quoting
        // syntax; inside double quotes it is literal). Quoting is
        // still not enough to RUN — PID 1 rejects apostrophe
        // executable paths at load — so the parse layer refuses such
        // prefixes outright; the trigger only keeps a direct render
        // from corrupting the command line into the wrong binary.
        assert_eq!(
            systemd_quote_exe("/opt/o'brien/bin/kryprobe"),
            "\"/opt/o'brien/bin/kryprobe\""
        );
        // Combined: quoted AND specifier-escaped.
        assert_eq!(
            systemd_quote_exe("/opt/a%b'c d/bin/kryprobe"),
            "\"/opt/a%%b'c d/bin/kryprobe\""
        );
    }

    #[test]
    fn space_prefix_renders_quoted_command_lines() {
        // The installer accepts space-containing prefixes, so the
        // generator must emit runnable command lines for them — every
        // installed-exe word quoted, never a bare split path.
        let (capture, persist) = render_units("/opt/my dir");
        for line in [
            "ExecStart=\"/opt/my dir/bin/kryprobe\" boot capture --duration 30",
            "ExecStopPost=\"/opt/my dir/bin/kryprobe\" boot finalize",
        ] {
            assert!(capture.contains(line), "capture pins {line:?}:\n{capture}");
        }
        assert!(
            persist.contains("ExecStart=\"/opt/my dir/bin/kryprobe\" boot persist"),
            "persist quotes its exe:\n{persist}"
        );
        // The trigger line is a fixed path (no spaces) and stays literal.
        assert!(
            capture.contains(
                "ExecStopPost=-/usr/bin/systemctl start --no-block kryprobe-boot-persist.service"
            ),
            "trigger stays literal:\n{capture}"
        );
    }

    #[test]
    fn failure_note_round_trips_and_rejects_shapes() {
        let note = BootFailureNote {
            exit: 4,
            elapsed_ms: 502,
            detail: "live session unusable: object missing".to_owned(),
        };
        let text = render_failure_note(&note);
        assert_eq!(parse_failure_note(&text), Some(note));
        // Multiline detail flattens on render (the file stays parseable).
        let hostile = BootFailureNote {
            exit: 4,
            elapsed_ms: 1,
            detail: "a\nEXIT=0".to_owned(),
        };
        let text = render_failure_note(&hostile);
        let back = parse_failure_note(&text).expect("parses");
        assert_eq!(back.exit, 4);
        assert_eq!(back.detail, "a?EXIT=0");
        for bad in [
            "CAUSE=capture_error\nEXIT=4\n",
            "CAUSE=capture_error\nEXIT=x\nELAPSED_MS=1\nDETAIL=d\n",
            "CAUSE=capture_error\nEXIT=4\nELAPSED_MS=1\nDETAIL=d\nEXTRA=1\n",
            "garbage",
            "",
        ] {
            assert!(parse_failure_note(bad).is_none(), "{bad:?} must refuse");
        }
    }

    #[test]
    fn timing_renders_digit_strings_and_nulls() {
        let live = render_timing(&BootTiming {
            started_ns: Some(1_000),
            live_since_ns: Some(5_000),
            exec_to_live_ms: Some(120),
        });
        let doc: serde_json::Value = serde_json::from_str(&live).expect("parses");
        assert_eq!(doc["started_monotonic_ns"], "1000");
        assert_eq!(doc["live_since_ns"], "5000");
        assert_eq!(doc["exec_to_live_ms"], "120");
        let failed = render_timing(&BootTiming {
            started_ns: Some(1_000),
            live_since_ns: None,
            exec_to_live_ms: None,
        });
        let doc: serde_json::Value = serde_json::from_str(&failed).expect("parses");
        assert_eq!(doc["live_since_ns"], serde_json::Value::Null);
        assert_eq!(doc["exec_to_live_ms"], serde_json::Value::Null);
        // A missing t0 renders the honest string, never a number.
        let unknown = render_timing(&BootTiming {
            started_ns: None,
            live_since_ns: Some(5_000),
            exec_to_live_ms: None,
        });
        let doc: serde_json::Value = serde_json::from_str(&unknown).expect("parses");
        assert_eq!(doc["started_monotonic_ns"], "unknown");
        assert_eq!(doc["live_since_ns"], "5000");
        assert_eq!(doc["exec_to_live_ms"], serde_json::Value::Null);
    }

    #[test]
    fn readiness_extracts_or_refuses() {
        let bytes = live_session_doc().to_json_bytes().expect("encodes");
        let text = extract_readiness_json(&bytes).expect("extracts");
        let doc: serde_json::Value = serde_json::from_str(&text).expect("parses");
        assert_eq!(doc["canary_seen"], "32");
        assert_eq!(doc["live_since_ns"], "5000");
        assert_eq!(doc["attach_coverage"], "complete");
        // Value-equals the embedded object.
        let full: serde_json::Value = serde_json::from_slice(&bytes).expect("parses");
        assert_eq!(&full["readiness"], &doc);
        for bad in [
            b"{not json".as_slice(),
            b"{\"schema\":\"x\"}",
            b"{\"readiness\":42}",
        ] {
            assert!(extract_readiness_json(bad).is_err());
        }
    }

    #[test]
    fn synthesize_reason_table() {
        // Timeout without a typed error: measured elapsed.
        assert_eq!(
            synthesize_reason(false, "timeout", "TERM", Some(1_000), 31_001_000_000),
            "canary_timeout:seen=0,elapsed_ms=31000"
        );
        // Timeout without a t0 stamp: the duration is unknown (the
        // bound may be a drop-in override, so no stock number stands
        // in) — never a fabricated 30000.
        assert_eq!(
            synthesize_reason(false, "timeout", "TERM", None, 99_000_000_000),
            "canary_timeout:seen=0,elapsed_ms=unknown"
        );
        // A typed capture error always maps R7 (the true cause rides
        // failure.txt, never a new vocabulary word) — even under a
        // timeout verdict (the capture reached its typed path first).
        assert_eq!(
            synthesize_reason(true, "timeout", "TERM", Some(1_000), 31_001_000_000),
            BOOT_SYNTH_UNOBSERVED
        );
        assert_eq!(
            synthesize_reason(true, "exit-code", "TERM", Some(1_000), 2_000_000),
            BOOT_SYNTH_UNOBSERVED
        );
        // A live capture killed while writing out: what the canary saw
        // is unknown, never "0".
        assert_eq!(
            synthesize_reason(false, "timeout", "KILL", Some(1_000), 31_001_000_000),
            BOOT_SYNTH_UNOBSERVED
        );
        // Unknown kill without evidence: incoherent coverage.
        assert_eq!(
            synthesize_reason(false, "signal", "TERM", None, 2_000_000),
            BOOT_SYNTH_UNOBSERVED
        );
        assert_eq!(
            BOOT_SYNTH_UNOBSERVED,
            "canary_attach_shortfall:hook=unknown,bucket=unobserved"
        );
    }

    #[test]
    fn synthesized_session_is_valid_v1_and_bounded() {
        for reason in [
            synthesize_reason(false, "timeout", "TERM", Some(1_000), 31_001_000_000),
            BOOT_SYNTH_UNOBSERVED.to_owned(),
            // Worst-case elapsed still fits the 256-char bound.
            synthesize_reason(false, "timeout", "TERM", Some(0), u64::MAX),
        ] {
            assert!(reason.len() <= 256, "{reason:?} fits");
            let session = synthesize_failure_session(&SynthesizeInputs {
                reason: reason.clone(),
                started_ns: Some(1_000),
                now_ns: 31_001_000,
                kernel_identity: "6.12.0-test".to_string(),
                session_id: TEST_SESSION_ID.to_string(),
            })
            .expect("synthesizes");
            assert_eq!(session.readiness.live_since_ns, None);
            assert_eq!(
                session.readiness.failure_reason.as_deref(),
                Some(reason.as_str())
            );
            assert_eq!(
                session.readiness.attach_coverage,
                AttachCoverage::Unavailable
            );
            assert_eq!(session.readiness.canary_seen, 0);
            assert_eq!(session.readiness.canary_expected, 32);
            assert_eq!(session.terminal.state, ApiTerminalState::Failed);
            assert!(session.rows.is_empty());
            // The producer validates its own output; replay proves it.
            let bytes = session.to_json_bytes().expect("encodes");
            let replay = ApiReturnSession::from_bytes(&bytes).expect("replays");
            assert_eq!(replay, session);
        }
        // A future t0 clamps (the interval never inverts).
        let session = synthesize_failure_session(&SynthesizeInputs {
            reason: BOOT_SYNTH_UNOBSERVED.to_owned(),
            started_ns: Some(99_000_000_000),
            now_ns: 31_001_000,
            kernel_identity: "6.12.0-test".to_string(),
            session_id: TEST_SESSION_ID.to_string(),
        })
        .expect("synthesizes");
        assert_eq!(session.interval_start_ns, session.interval_end_ns);
    }

    #[test]
    fn started_stamp_parses_strictly() {
        let scratch = kryprobe_testkit::TempDir::named("boot-started").expect("temp dir");
        let rundir = scratch.path().join("rundir");
        std::fs::create_dir(&rundir).expect("mkdir");
        assert_eq!(read_started_ns(&rundir), Ok(None));
        std::fs::write(rundir.join(BOOT_FILE_STARTED), "12345\n").expect("write");
        assert_eq!(read_started_ns(&rundir), Ok(Some(12_345)));
        for bad in ["", "  \n", "12x45", "-5", "007", "1.5"] {
            std::fs::write(rundir.join(BOOT_FILE_STARTED), bad).expect("write");
            assert_eq!(read_started_ns(&rundir), Ok(None), "{bad:?} refuses");
        }
        // A symlinked stamp is not "absent" — it refuses loudly, so
        // the caller can say symlink instead of stamping unknown over
        // a plant.
        std::fs::remove_file(rundir.join(BOOT_FILE_STARTED)).expect("remove");
        let target = scratch.path().join("foreign-t0.txt");
        std::fs::write(&target, "12345\n").expect("write");
        std::os::unix::fs::symlink(&target, rundir.join(BOOT_FILE_STARTED)).expect("symlink");
        let err = read_started_ns(&rundir).expect_err("a linked stamp refuses");
        assert!(err.contains("symlink"), "{err}");
    }

    fn capture_cfg(scratch: &Path, boot_id: &str) -> BootCaptureConfig {
        BootCaptureConfig {
            layout: test_layout(scratch, boot_id),
            duration_secs: 30,
            started_ns: 1_000_000,
            notify_socket: None,
            induction_stall_ms: None,
        }
    }

    #[test]
    fn live_scripted_writes_all_artifacts_and_notifies_once() {
        let scratch = kryprobe_testkit::TempDir::named("boot-live").expect("temp dir");
        let cfg = capture_cfg(scratch.path(), TEST_BOOT_ID);
        let mut stderr = Vec::new();
        let code = run_boot_capture_with(
            &cfg,
            |notify| {
                // The scripted gate fires exactly like production.
                notify.fire(&GateSignal::Live {
                    live_since_ns: 121_000_000,
                });
                Ok((live_outcome(), Some(live_gate_receipt())))
            },
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let rundir = &cfg.layout.rundir;
        for name in [
            BOOT_FILE_SESSION,
            BOOT_FILE_READINESS,
            BOOT_FILE_REPORT_TXT,
            BOOT_FILE_REPORT_JSON,
            BOOT_FILE_EVENTS_JSONL,
            BOOT_FILE_TIMING,
            BOOT_FILE_STARTED,
        ] {
            assert!(rundir.join(name).is_file(), "{name} lands");
        }
        assert!(
            !rundir.join(BOOT_FILE_FAILURE).exists(),
            "no failure handoff on live"
        );
        // The persisted session is the live receipt, verbatim.
        let session = ApiReturnSession::from_bytes(
            &std::fs::read(rundir.join(BOOT_FILE_SESSION)).expect("read"),
        )
        .expect("session replays");
        assert_eq!(session.readiness.live_since_ns, Some(5_000));
        assert_eq!(session.readiness.canary_seen, 32);
        // Readiness projection equals the embedded object.
        let readiness: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(rundir.join(BOOT_FILE_READINESS)).expect("read"),
        )
        .expect("parses");
        assert_eq!(readiness["live_since_ns"], "5000");
        // Timing measures from the ONE boot t0 (leg entry): live comes
        // 120 ms after the 1_000_000 stamp — recomputed, never copied
        // from the receipt's (deliberately wrong) library-origin total.
        let timing: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(rundir.join(BOOT_FILE_TIMING)).expect("read"),
        )
        .expect("parses");
        assert_eq!(timing["started_monotonic_ns"], "1000000");
        assert_eq!(timing["live_since_ns"], "121000000");
        assert_eq!(timing["exec_to_live_ms"], "120");
        // Renders are non-empty shared bytes (human carries the WINDOW
        // + readiness lines; JSON carries the verdict).
        let txt = std::fs::read_to_string(rundir.join(BOOT_FILE_REPORT_TXT)).expect("read");
        assert!(txt.contains("readiness: live_since_ns=5000"), "{txt}");
        let json: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(rundir.join(BOOT_FILE_REPORT_JSON)).expect("read"),
        )
        .expect("parses");
        assert_eq!(json["verdict"]["status"], "complete");
        let jsonl = std::fs::read_to_string(rundir.join(BOOT_FILE_EVENTS_JSONL)).expect("read");
        assert!(!jsonl.is_empty());
        // Exactly one READY (the gate's — the backstop suppressed).
        let err = String::from_utf8_lossy(&stderr);
        assert_eq!(err.matches("notified READY").count(), 0);
        assert_eq!(err.matches("notify skipped").count(), 1, "{err}");
        assert!(err.contains("live live_since_ns=121000000"), "{err}");
    }

    #[test]
    fn refused_31_of_32_emits_receipt_and_notifies_failure() {
        let scratch = kryprobe_testkit::TempDir::named("boot-refused").expect("temp dir");
        let cfg = capture_cfg(scratch.path(), TEST_BOOT_ID);
        let mut stderr = Vec::new();
        let code = run_boot_capture_with(
            &cfg,
            |notify| {
                let reason = "canary_undercount:seen=31,expected=32".to_owned();
                notify.fire(&GateSignal::TerminalFailure {
                    reason: reason.clone(),
                });
                Err(LiveError::CanaryRefused {
                    reason,
                    receipt: Box::new(refused_gate_receipt()),
                    cleanup_error: None,
                    api_session: Some(Box::new(refused_session_doc())),
                })
            },
            &mut stderr,
        );
        assert_eq!(code, 4, "stderr: {}", String::from_utf8_lossy(&stderr));
        let rundir = &cfg.layout.rundir;
        // The emitted receipt is explicit and incomplete.
        let session = ApiReturnSession::from_bytes(
            &std::fs::read(rundir.join(BOOT_FILE_SESSION)).expect("read"),
        )
        .expect("session replays");
        assert_eq!(session.readiness.live_since_ns, None);
        assert_eq!(
            session.readiness.failure_reason.as_deref(),
            Some("canary_undercount:seen=31,expected=32")
        );
        assert_eq!(session.readiness.canary_seen, 31);
        assert_eq!(session.terminal.state, ApiTerminalState::Failed);
        assert!(rundir.join(BOOT_FILE_READINESS).is_file());
        assert!(rundir.join(BOOT_FILE_TIMING).is_file());
        assert!(
            !rundir.join(BOOT_FILE_FAILURE).exists(),
            "a decided refusal needs no synthesis handoff"
        );
        assert!(
            !rundir.join(BOOT_FILE_REPORT_TXT).exists(),
            "refusals omit the normal report (gated parity)"
        );
        let err = String::from_utf8_lossy(&stderr);
        assert!(
            err.contains("live session unusable: canary_undercount:seen=31"),
            "{err}"
        );
        assert_eq!(err.matches("notify skipped").count(), 1, "{err}");
        assert!(err.contains("not live: canary_undercount:seen=31"), "{err}");
    }

    #[test]
    fn missing_object_writes_failure_handoff_and_defers_session() {
        let scratch = kryprobe_testkit::TempDir::named("boot-missing").expect("temp dir");
        let cfg = capture_cfg(scratch.path(), TEST_BOOT_ID);
        let mut stderr = Vec::new();
        let code = run_boot_capture_with(
            &cfg,
            |notify| {
                assert!(!notify.fired(), "pre-gate errors never see the gate");
                Err(LiveError::Unusable(
                    "kcrypto object: object missing (tried /x/kcrypto.bpf.o)".to_owned(),
                ))
            },
            &mut stderr,
        );
        assert_eq!(code, 4, "stderr: {}", String::from_utf8_lossy(&stderr));
        let rundir = &cfg.layout.rundir;
        // NO session synthesizes here — finalize owns synthesis.
        assert!(!rundir.join(BOOT_FILE_SESSION).exists());
        assert!(!rundir.join(BOOT_FILE_READINESS).exists());
        let note = parse_failure_note(
            &std::fs::read_to_string(rundir.join(BOOT_FILE_FAILURE)).expect("handoff lands"),
        )
        .expect("handoff parses");
        assert_eq!(note.exit, 4);
        assert!(note.detail.contains("object missing"), "{}", note.detail);
        let timing: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(rundir.join(BOOT_FILE_TIMING)).expect("read"),
        )
        .expect("parses");
        assert_eq!(timing["live_since_ns"], serde_json::Value::Null);
        // The backstop released ordering exactly once.
        let err = String::from_utf8_lossy(&stderr);
        assert_eq!(err.matches("notify skipped").count(), 1, "{err}");
        assert!(
            err.contains("not live: live session unusable: kcrypto object"),
            "{err}"
        );
    }

    #[test]
    fn internal_capture_error_exits_1_with_handoff() {
        let scratch = kryprobe_testkit::TempDir::named("boot-internal").expect("temp dir");
        let cfg = capture_cfg(scratch.path(), TEST_BOOT_ID);
        let mut stderr = Vec::new();
        let code = run_boot_capture_with(
            &cfg,
            |_| Err(LiveError::Internal("attach-nonexistent probe".to_owned())),
            &mut stderr,
        );
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        let note = parse_failure_note(
            &std::fs::read_to_string(cfg.layout.rundir.join(BOOT_FILE_FAILURE)).expect("read"),
        )
        .expect("parses");
        assert_eq!(note.exit, 1);
    }

    /// A live capture that kept its session succeeds whether the window
    /// completed or a stop cut it short; a failed reconcile does not.
    #[test]
    fn live_session_exit_follows_the_evidence() {
        for (state, want) in [
            (ApiTerminalState::Complete, 0),
            (ApiTerminalState::Interrupted, 0),
            (ApiTerminalState::Failed, 3),
        ] {
            let scratch = kryprobe_testkit::TempDir::named("boot-exit").expect("temp dir");
            let cfg = capture_cfg(scratch.path(), TEST_BOOT_ID);
            let mut stderr = Vec::new();
            let code = run_boot_capture_with(
                &cfg,
                |_| {
                    let mut outcome = live_outcome();
                    // PARTIAL renders: the code a real system window gives.
                    outcome.interrupted = true;
                    let session = outcome.api_session.as_mut().expect("live session");
                    session.terminal.state = state;
                    session.terminal.stop_reason =
                        (state != ApiTerminalState::Complete).then(|| "sigterm".to_owned());
                    Ok((outcome, Some(live_gate_receipt())))
                },
                &mut stderr,
            );
            let err = String::from_utf8_lossy(&stderr);
            assert_eq!(code, want, "{state:?}: {err}");
            assert!(cfg.layout.rundir.join(BOOT_FILE_SESSION).is_file(), "{err}");
        }
    }

    #[test]
    fn stopped_before_decision_backstops_without_session() {
        let scratch = kryprobe_testkit::TempDir::named("boot-stopped").expect("temp dir");
        let cfg = capture_cfg(scratch.path(), TEST_BOOT_ID);
        let mut stderr = Vec::new();
        // A stop before any decision: no gate signal, no receipt, no
        // session — but the renders still land and ordering releases.
        let code = run_boot_capture_with(
            &cfg,
            |_| {
                let outcome = json_fixture();
                Ok((outcome, None))
            },
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(!cfg.layout.rundir.join(BOOT_FILE_SESSION).exists());
        assert!(cfg.layout.rundir.join(BOOT_FILE_REPORT_TXT).is_file());
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("gate stopped before decision"), "{err}");
        assert_eq!(err.matches("notify skipped").count(), 1, "{err}");
        assert!(err.contains("stopped before decision"), "{err}");
    }

    #[test]
    fn interrupted_backstops_with_r4_reason() {
        let scratch = kryprobe_testkit::TempDir::named("boot-intr").expect("temp dir");
        let cfg = capture_cfg(scratch.path(), TEST_BOOT_ID);
        let mut stderr = Vec::new();
        let code = run_boot_capture_with(
            &cfg,
            |notify| {
                // Production fires the hook on interruption; the
                // script mirrors it.
                notify.fire(&GateSignal::TerminalFailure {
                    reason: "canary_interrupted:seen=12".to_owned(),
                });
                let mut outcome = json_fixture();
                outcome.interrupted = true;
                let mut receipt = live_gate_receipt();
                receipt.live_since_ns = None;
                receipt.failure_reason = Some("canary_interrupted:seen=12".to_owned());
                receipt.exec_to_live_ms = None;
                outcome.canary_receipt = Some(receipt.clone());
                Ok((outcome, Some(receipt)))
            },
            &mut stderr,
        );
        assert_eq!(code, 3, "stderr: {}", String::from_utf8_lossy(&stderr));
        let err = String::from_utf8_lossy(&stderr);
        assert_eq!(err.matches("notify skipped").count(), 1, "{err}");
        assert!(err.contains("canary_interrupted:seen=12"), "{err}");
    }

    #[test]
    fn timing_ignores_the_library_origin_total() {
        // The gate receipt's `exec_to_live_ms` is measured from the
        // library's later session-entry clock; boot timing must
        // recompute from the leg-entry t0 instead of copying it. The
        // scripted receipt carries a wildly wrong total (999) that a
        // copy-through would surface verbatim.
        let scratch = kryprobe_testkit::TempDir::named("boot-t0one").expect("temp dir");
        let cfg = capture_cfg(scratch.path(), TEST_BOOT_ID);
        let mut stderr = Vec::new();
        let code = run_boot_capture_with(
            &cfg,
            |notify| {
                notify.fire(&GateSignal::Live {
                    live_since_ns: 2_001_000_000,
                });
                let mut receipt = live_gate_receipt();
                receipt.live_since_ns = Some(2_001_000_000);
                receipt.exec_to_live_ms = Some(999);
                let mut outcome = live_outcome();
                outcome.canary_receipt = Some(receipt.clone());
                Ok((outcome, Some(receipt)))
            },
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let timing: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(cfg.layout.rundir.join(BOOT_FILE_TIMING)).expect("read"),
        )
        .expect("parses");
        // (2_001_000_000 − 1_000_000) / 1e6 = 2000 — from the boot t0.
        assert_eq!(timing["started_monotonic_ns"], "1000000");
        assert_eq!(timing["live_since_ns"], "2001000000");
        assert_eq!(timing["exec_to_live_ms"], "2000");
    }

    #[test]
    fn retry_after_success_refuses_without_mixing() {
        // Same-boot retry after a success: the old `session.json` must
        // not survive under a new failure (pre-fix the retry exited 4
        // with the earlier LIVE session still in place — a mixed
        // bundle). The retry refuses loudly and writes nothing.
        let scratch = kryprobe_testkit::TempDir::named("boot-retry").expect("temp dir");
        let cfg = capture_cfg(scratch.path(), TEST_BOOT_ID);
        let mut stderr = Vec::new();
        let code = run_boot_capture_with(
            &cfg,
            |notify| {
                notify.fire(&GateSignal::Live {
                    live_since_ns: 121_000_000,
                });
                Ok((live_outcome(), Some(live_gate_receipt())))
            },
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let rundir = &cfg.layout.rundir;
        let session_before = std::fs::read(rundir.join(BOOT_FILE_SESSION)).expect("read");
        let timing_before = std::fs::read(rundir.join(BOOT_FILE_TIMING)).expect("read");
        let started_before = std::fs::read(rundir.join(BOOT_FILE_STARTED)).expect("read");
        // The failed retry: missing object, same boot dir.
        let mut retry_err = Vec::new();
        let retry = run_boot_capture_with(
            &cfg,
            |_| {
                Err(crate::live::LiveError::Unusable(
                    "kcrypto object: object missing (tried /x/kcrypto.bpf.o)".to_owned(),
                ))
            },
            &mut retry_err,
        );
        // The refusal value is load-bearing: finalize preserves
        // ONLY on this status, so it must stay distinct from the
        // rest of the capture exit family (0/1/2/3/4/10).
        assert_eq!(BOOT_RETRY_REFUSAL_EXIT, 5);
        for taken in [0, 1, 2, 3, 4, 10] {
            assert_ne!(BOOT_RETRY_REFUSAL_EXIT, taken);
        }
        assert_eq!(
            retry,
            BOOT_RETRY_REFUSAL_EXIT,
            "retry refuses with the distinct exit: {}",
            String::from_utf8_lossy(&retry_err)
        );
        let err = String::from_utf8_lossy(&retry_err);
        assert!(err.contains("prior invocation"), "{err}");
        assert_eq!(err.matches("notify skipped").count(), 1, "{err}");
        // Nothing mixed: every artifact is byte-identical, no failure
        // handoff appeared, and `started_ns` was not overwritten.
        assert_eq!(
            std::fs::read(rundir.join(BOOT_FILE_SESSION)).expect("read"),
            session_before,
            "no mixed bundle: the old session is untouched, the retry wrote nothing"
        );
        assert_eq!(
            std::fs::read(rundir.join(BOOT_FILE_TIMING)).expect("read"),
            timing_before
        );
        assert_eq!(
            std::fs::read(rundir.join(BOOT_FILE_STARTED)).expect("read"),
            started_before
        );
        assert!(!rundir.join(BOOT_FILE_FAILURE).exists());
    }

    #[test]
    fn capture_refuses_a_symlinked_rundir() {
        // A planted link at the rundir must refuse — capture must not
        // write evidence through it into a foreign tree.
        let scratch = kryprobe_testkit::TempDir::named("boot-caplink").expect("temp dir");
        let target = scratch.path().join("target");
        std::fs::create_dir(&target).expect("mkdir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.run_root).expect("mkdir");
        std::os::unix::fs::symlink(&target, &layout.rundir).expect("symlink");
        let cfg = BootCaptureConfig {
            layout,
            duration_secs: 30,
            started_ns: 1_000_000,
            notify_socket: None,
            induction_stall_ms: None,
        };
        let mut stderr = Vec::new();
        let code = run_boot_capture_with(
            &cfg,
            |_| panic!("capture must not run through a symlinked rundir"),
            &mut stderr,
        );
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(err.matches("notify skipped").count(), 1, "{err}");
        assert!(
            !target.join(BOOT_FILE_STARTED).exists(),
            "nothing was written through the link"
        );
    }

    #[test]
    fn capture_tightens_a_permissive_rundir() {
        // A pre-existing lax rundir is tightened to 0700 BEFORE any
        // write (enforced, not trusted).
        use std::os::unix::fs::PermissionsExt;
        let scratch = kryprobe_testkit::TempDir::named("boot-capmode").expect("temp dir");
        let cfg = capture_cfg(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&cfg.layout.rundir).expect("mkdir");
        std::fs::set_permissions(&cfg.layout.rundir, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        let mut stderr = Vec::new();
        let code = run_boot_capture_with(
            &cfg,
            |notify| {
                notify.fire(&GateSignal::Live {
                    live_since_ns: 121_000_000,
                });
                Ok((live_outcome(), Some(live_gate_receipt())))
            },
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let mode = std::fs::metadata(&cfg.layout.rundir)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn unwritable_rundir_fails_closed_after_backstop() {
        let scratch = kryprobe_testkit::TempDir::named("boot-norun").expect("temp dir");
        // The run root is a FILE: rundir creation fails deterministically.
        let blocker = scratch.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("write");
        let layout = BootLayout {
            rundir: blocker.join(TEST_BOOT_ID),
            storedir: scratch.path().join("store").join(TEST_BOOT_ID),
            run_root: blocker.clone(),
            store_root: scratch.path().join("store"),
            boot_id: TEST_BOOT_ID.to_owned(),
        };
        let cfg = BootCaptureConfig {
            layout,
            duration_secs: 30,
            started_ns: 1_000_000,
            notify_socket: None,
            induction_stall_ms: None,
        };
        let mut stderr = Vec::new();
        let code = run_boot_capture_with(
            &cfg,
            |_| panic!("capture must not run without a rundir"),
            &mut stderr,
        );
        assert_eq!(code, 1);
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("cannot create"), "{err}");
        assert_eq!(err.matches("notify skipped").count(), 1, "{err}");
    }

    fn timeout_service() -> ServiceResult {
        ServiceResult {
            result: "timeout".to_owned(),
            code: "killed".to_owned(),
            status: "TERM".to_owned(),
        }
    }

    fn exit_service(status: &str) -> ServiceResult {
        ServiceResult {
            result: "exit-code".to_owned(),
            code: "exited".to_owned(),
            status: status.to_owned(),
        }
    }

    #[test]
    fn timeout_kill_finalize_synthesizes_measured_r3() {
        let scratch = kryprobe_testkit::TempDir::named("boot-tmo").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        // systemd killed the capture: only the t0 stamp survives.
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        std::fs::write(layout.rundir.join(BOOT_FILE_STARTED), "1000000\n").expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_finalize(
            &layout,
            &timeout_service(),
            31_001_000_000,
            "6.12.0-test",
            Some(TEST_SESSION_ID),
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let session = ApiReturnSession::from_bytes(
            &std::fs::read(layout.rundir.join(BOOT_FILE_SESSION)).expect("read"),
        )
        .expect("synthesized session replays");
        assert_eq!(session.readiness.live_since_ns, None);
        assert_eq!(
            session.readiness.failure_reason.as_deref(),
            Some("canary_timeout:seen=0,elapsed_ms=31000"),
            "elapsed measured from the t0 stamp"
        );
        assert_eq!(session.terminal.state, ApiTerminalState::Failed);
        assert_eq!(session.session_id, TEST_SESSION_ID);
        assert!(layout.rundir.join(BOOT_FILE_READINESS).is_file());
        assert!(layout.rundir.join(BOOT_FILE_TIMING).is_file());
        let service =
            std::fs::read_to_string(layout.rundir.join(BOOT_FILE_SERVICE_RESULT)).expect("read");
        assert!(service.contains("SERVICE_RESULT=timeout"), "{service}");
        assert!(service.contains("SYNTHESIZED=1"), "{service}");
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("synthesized boot failure receipt"), "{err}");
    }

    #[test]
    fn timeout_without_t0_is_unknown_not_fabricated() {
        let scratch = kryprobe_testkit::TempDir::named("boot-tmo2").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        let mut stderr = Vec::new();
        let code = run_boot_finalize(
            &layout,
            &timeout_service(),
            99_000_000_000,
            "6.12.0-test",
            Some(TEST_SESSION_ID),
            &mut stderr,
        );
        assert_eq!(code, 0);
        let session = ApiReturnSession::from_bytes(
            &std::fs::read(layout.rundir.join(BOOT_FILE_SESSION)).expect("read"),
        )
        .expect("replays");
        // Unknown, not 30000: under a 100 ms drop-in the stock
        // bound never expired, so claiming it would fabricate evidence.
        assert_eq!(
            session.readiness.failure_reason.as_deref(),
            Some("canary_timeout:seen=0,elapsed_ms=unknown")
        );
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("no t0 stamp"), "{err}");
        assert!(err.contains("unknown"), "{err}");
    }

    #[test]
    fn typed_error_finalize_synthesizes_r7() {
        let scratch = kryprobe_testkit::TempDir::named("boot-r7").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        std::fs::write(layout.rundir.join(BOOT_FILE_STARTED), "1000000\n").expect("write");
        std::fs::write(
            layout.rundir.join(BOOT_FILE_FAILURE),
            render_failure_note(&BootFailureNote {
                exit: 4,
                elapsed_ms: 502,
                detail: "live session unusable: kcrypto object missing".to_owned(),
            }),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_finalize(
            &layout,
            &exit_service("4"),
            2_000_000_000,
            "6.12.0-test",
            Some(TEST_SESSION_ID),
            &mut stderr,
        );
        assert_eq!(code, 0);
        let session = ApiReturnSession::from_bytes(
            &std::fs::read(layout.rundir.join(BOOT_FILE_SESSION)).expect("read"),
        )
        .expect("replays");
        assert_eq!(
            session.readiness.failure_reason.as_deref(),
            Some(BOOT_SYNTH_UNOBSERVED)
        );
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("typed capture error (exit=4)"), "{err}");
    }

    #[test]
    fn finalize_never_masks_an_emitted_session() {
        let scratch = kryprobe_testkit::TempDir::named("boot-nomask").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        let live = live_session_doc().to_json_bytes().expect("encodes");
        std::fs::write(layout.rundir.join(BOOT_FILE_SESSION), &live).expect("write");
        let mut stderr = Vec::new();
        // Even a timeout verdict must not touch an emitted session.
        let code = run_boot_finalize(
            &layout,
            &timeout_service(),
            99_000_000_000,
            "6.12.0-test",
            Some(TEST_SESSION_ID),
            &mut stderr,
        );
        assert_eq!(code, 0);
        assert_eq!(
            std::fs::read(layout.rundir.join(BOOT_FILE_SESSION)).expect("read"),
            live,
            "emitted bytes are byte-identical after finalize"
        );
        let service =
            std::fs::read_to_string(layout.rundir.join(BOOT_FILE_SERVICE_RESULT)).expect("read");
        assert!(service.contains("SYNTHESIZED=0"), "{service}");
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("no synthesis"), "{err}");
    }

    #[test]
    fn finalize_backstops_timing_beside_an_emitted_session() {
        // SIGKILL between the session and timing writes leaves
        // `timing.json` absent with a session present: finalize must
        // backstop the file (the backstop used to live inside the
        // synthesis branch only, so this shape kept the gap) — and
        // when the retained session proves `live_since`, the backstop
        // recovers that known timing instead of nulling it.
        let scratch = kryprobe_testkit::TempDir::named("boot-tback").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        let live = live_session_doc().to_json_bytes().expect("encodes");
        std::fs::write(layout.rundir.join(BOOT_FILE_SESSION), &live).expect("write");
        std::fs::write(layout.rundir.join(BOOT_FILE_STARTED), "1000\n").expect("write");
        assert!(!layout.rundir.join(BOOT_FILE_TIMING).exists());
        let mut stderr = Vec::new();
        let code = run_boot_finalize(
            &layout,
            &exit_service("0"),
            2_000_000_000,
            "6.12.0-test",
            Some(TEST_SESSION_ID),
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        // The emitted session is untouched (no synthesis) …
        assert_eq!(
            std::fs::read(layout.rundir.join(BOOT_FILE_SESSION)).expect("read"),
            live,
            "emitted bytes are byte-identical after finalize"
        );
        let service =
            std::fs::read_to_string(layout.rundir.join(BOOT_FILE_SERVICE_RESULT)).expect("read");
        assert!(service.contains("SYNTHESIZED=0"), "{service}");
        // … and the missing timing record is backstopped with the
        // recovered live fields (live 5000 over t0 1000; the 4 µs
        // total truncates to 0 ms — honest sub-ms measurement).
        let timing: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(layout.rundir.join(BOOT_FILE_TIMING)).expect("backstopped"),
        )
        .expect("parses");
        assert_eq!(timing["started_monotonic_ns"], "1000");
        assert_eq!(timing["live_since_ns"], "5000");
        assert_eq!(timing["exec_to_live_ms"], "0");
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("recovered live timing"), "{err}");
    }

    #[test]
    fn finalize_backstop_nulls_for_a_refusal_session() {
        // The recovery only fires on a LIVE declaration: a retained
        // refusal session backstops nulls, exactly as before.
        let scratch = kryprobe_testkit::TempDir::named("boot-tback-r").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        let refused = refused_session_doc().to_json_bytes().expect("encodes");
        std::fs::write(layout.rundir.join(BOOT_FILE_SESSION), &refused).expect("write");
        std::fs::write(layout.rundir.join(BOOT_FILE_STARTED), "1000\n").expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_finalize(
            &layout,
            &exit_service("4"),
            2_000_000_000,
            "6.12.0-test",
            Some(TEST_SESSION_ID),
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let timing: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(layout.rundir.join(BOOT_FILE_TIMING)).expect("backstopped"),
        )
        .expect("parses");
        assert_eq!(timing["started_monotonic_ns"], "1000");
        assert_eq!(timing["live_since_ns"], serde_json::Value::Null);
        assert_eq!(timing["exec_to_live_ms"], serde_json::Value::Null);
    }

    #[test]
    fn finalize_restores_readiness_so_the_session_persists() {
        // Killed between the session and readiness writes: the
        // projection is a pure function of the session, and without it
        // persist refuses the bundle and the evidence dies with /run.
        let scratch = kryprobe_testkit::TempDir::named("boot-rback").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        let refused = refused_session_doc().to_json_bytes().expect("encodes");
        std::fs::write(layout.rundir.join(BOOT_FILE_SESSION), &refused).expect("write");
        std::fs::write(layout.rundir.join(BOOT_FILE_STARTED), "1000\n").expect("write");
        let finalize = || {
            let mut stderr = Vec::new();
            run_boot_finalize(
                &layout,
                &timeout_service(),
                2_000_000_000,
                "6.12.0-test",
                Some(TEST_SESSION_ID),
                &mut stderr,
            );
            String::from_utf8(stderr).expect("utf-8")
        };
        let err = finalize();
        assert_eq!(
            std::fs::read_to_string(layout.rundir.join(BOOT_FILE_READINESS)).expect("restored"),
            extract_readiness_json(&refused).expect("extracts"),
            "{err}"
        );
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&stderr));

        // Only an absent file is filled in: a planted companion stays
        // for persist to refuse.
        std::fs::write(layout.rundir.join(BOOT_FILE_READINESS), "{}").expect("write");
        std::fs::remove_file(layout.rundir.join(BOOT_FILE_SERVICE_RESULT)).expect("reset");
        finalize();
        assert_eq!(
            std::fs::read(layout.rundir.join(BOOT_FILE_READINESS)).expect("read"),
            b"{}"
        );
    }

    #[test]
    fn finalize_never_overwrites_capture_timing() {
        // The backstop only fills an ABSENT record: a capture-written
        // timing file survives finalize byte-identically.
        let scratch = kryprobe_testkit::TempDir::named("boot-tkeep").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        let live = live_session_doc().to_json_bytes().expect("encodes");
        std::fs::write(layout.rundir.join(BOOT_FILE_SESSION), &live).expect("write");
        let written = render_timing(&BootTiming {
            started_ns: Some(1_000_000),
            live_since_ns: Some(5_000),
            exec_to_live_ms: Some(120),
        });
        std::fs::write(layout.rundir.join(BOOT_FILE_TIMING), &written).expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_finalize(
            &layout,
            &exit_service("0"),
            2_000_000_000,
            "6.12.0-test",
            Some(TEST_SESSION_ID),
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert_eq!(
            std::fs::read_to_string(layout.rundir.join(BOOT_FILE_TIMING)).expect("read"),
            written,
            "capture-written timing survives finalize"
        );
    }

    #[test]
    fn finalize_enforces_rundir_0700_before_writing() {
        // The finalize mkdir used to carry no 0700 at all: a lax
        // rundir keeps its modes pre-fix. Post-fix the leg tightens
        // it before any write.
        use std::os::unix::fs::PermissionsExt;
        let scratch = kryprobe_testkit::TempDir::named("boot-finmode").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        std::fs::set_permissions(&layout.rundir, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        let live = live_session_doc().to_json_bytes().expect("encodes");
        std::fs::write(layout.rundir.join(BOOT_FILE_SESSION), &live).expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_finalize(
            &layout,
            &exit_service("0"),
            2_000_000_000,
            "6.12.0-test",
            Some(TEST_SESSION_ID),
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let mode = std::fs::metadata(&layout.rundir)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        assert!(layout.rundir.join(BOOT_FILE_SERVICE_RESULT).is_file());
    }

    #[test]
    fn finalize_always_exits_zero() {
        // Uncreatable rundir (a FILE blocks it): loud, exit 0.
        let scratch = kryprobe_testkit::TempDir::named("boot-f0").expect("temp dir");
        let blocker = scratch.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("write");
        let layout = BootLayout {
            rundir: blocker.join(TEST_BOOT_ID),
            storedir: scratch.path().join("store").join(TEST_BOOT_ID),
            run_root: blocker,
            store_root: scratch.path().join("store"),
            boot_id: TEST_BOOT_ID.to_owned(),
        };
        let mut stderr = Vec::new();
        let code = run_boot_finalize(
            &layout,
            &timeout_service(),
            1_000,
            "6.12.0-test",
            Some(TEST_SESSION_ID),
            &mut stderr,
        );
        assert_eq!(code, 0);
        assert!(String::from_utf8_lossy(&stderr).contains("cannot create"));
        // Mint failure: no receipt, still exit 0.
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        let mut stderr = Vec::new();
        let code = run_boot_finalize(
            &layout,
            &timeout_service(),
            31_001_000_000,
            "6.12.0-test",
            None,
            &mut stderr,
        );
        assert_eq!(code, 0);
        assert!(!layout.rundir.join(BOOT_FILE_SESSION).exists());
        assert!(layout.rundir.join(BOOT_FILE_SERVICE_RESULT).is_file());
        assert!(
            String::from_utf8_lossy(&stderr).contains("mint failed"),
            "{}",
            String::from_utf8_lossy(&stderr)
        );
    }

    #[test]
    fn persist_copies_verifies_hashes_and_scopes() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = kryprobe_testkit::TempDir::named("boot-persist").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        // A complete live bundle, plus scope canaries OUTSIDE the owned
        // dirs (a sibling boot dir, a foreign file).
        seed_live_bundle(&layout.rundir);
        let sibling = layout.run_root.join(TEST_BOOT_ID_2);
        std::fs::create_dir_all(&sibling).expect("mkdir");
        std::fs::write(sibling.join("keep.txt"), b"sibling\n").expect("write");
        let foreign = scratch.path().join("foreign.txt");
        std::fs::write(&foreign, b"foreign\n").expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        // Byte-identical copies, hashed over the STORED bytes.
        for name in BOOT_PERSISTED_FILES {
            if *name == BOOT_FILE_FAILURE {
                continue;
            }
            assert_eq!(
                std::fs::read(layout.storedir.join(name)).expect("read"),
                std::fs::read(layout.rundir.join(name)).expect("read"),
                "{name} copies byte-identically"
            );
            let mode = std::fs::metadata(layout.storedir.join(name))
                .expect("stat")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{name} stays private");
        }
        assert!(!layout.storedir.join(BOOT_FILE_FAILURE).exists());
        assert!(
            !layout.storedir.join(BOOT_FILE_STARTED).exists(),
            "started_ns never persists"
        );
        let sums =
            std::fs::read_to_string(layout.storedir.join(BOOT_FILE_SHA256SUMS)).expect("read");
        for name in BOOT_PERSISTED_FILES {
            if *name == BOOT_FILE_FAILURE {
                assert!(!sums.contains(name), "absent files leave no sum");
                continue;
            }
            let bytes = std::fs::read(layout.storedir.join(name)).expect("read");
            let want = format!("{}  {name}\n", kryprobe_privilege::sha256_hex(&bytes));
            assert!(sums.contains(&want), "sums cover {name}");
        }
        let dir_mode = std::fs::metadata(&layout.storedir)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        // Scope: nothing outside the owned dirs changed.
        assert_eq!(
            std::fs::read(sibling.join("keep.txt")).expect("read"),
            b"sibling\n"
        );
        assert_eq!(std::fs::read(&foreign).expect("read"), b"foreign\n");
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("missing failure.txt (left absent)"), "{err}");
    }

    #[test]
    fn persist_second_boot_preserves_first() {
        let scratch = kryprobe_testkit::TempDir::named("boot-2boot").expect("temp dir");
        let first = test_layout(scratch.path(), TEST_BOOT_ID);
        let second = test_layout(scratch.path(), TEST_BOOT_ID_2);
        // Complete bundles per boot (a session alone no longer
        // persists — the completeness gate owns that refusal now).
        seed_live_bundle(&first.rundir);
        seed_refusal_bundle(&second.rundir);
        for layout in [&first, &second] {
            let mut stderr = Vec::new();
            assert_eq!(
                run_boot_persist(layout, &mut stderr),
                0,
                "stderr: {}",
                String::from_utf8_lossy(&stderr)
            );
        }
        assert_ne!(first.storedir, second.storedir);
        assert_eq!(
            std::fs::read(first.storedir.join(BOOT_FILE_SESSION)).expect("read"),
            std::fs::read(first.rundir.join(BOOT_FILE_SESSION)).expect("read"),
            "the first boot's files survive the second boot"
        );
        assert_eq!(
            std::fs::read(second.storedir.join(BOOT_FILE_SESSION)).expect("read"),
            std::fs::read(second.rundir.join(BOOT_FILE_SESSION)).expect("read")
        );
    }

    #[test]
    fn persist_missing_session_is_a_failure() {
        let scratch = kryprobe_testkit::TempDir::named("boot-nosess").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        std::fs::write(layout.rundir.join(BOOT_FILE_TIMING), b"{}").expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "a leg without a receipt fails persistence");
        // The refusal lands BEFORE anything is copied: no partial
        // store, no partial manifest behind the failure.
        assert!(!layout.storedir.join(BOOT_FILE_TIMING).exists());
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
        assert!(
            String::from_utf8_lossy(&stderr).contains("left no receipt"),
            "{}",
            String::from_utf8_lossy(&stderr)
        );
    }

    #[test]
    fn persist_session_alone_refuses_loudly() {
        // A valid `session.json` with nothing else (the kill-between-
        // writes shape) must fail loudly — pre-fix it exited 0 with a
        // verifying SHA256SUMS over a bundle missing readiness,
        // timing, and the verdict.
        let scratch = kryprobe_testkit::TempDir::named("boot-sessonly").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        let live = live_session_doc().to_json_bytes().expect("encodes");
        std::fs::write(layout.rundir.join(BOOT_FILE_SESSION), &live).expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "a session alone is an incomplete bundle");
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
        assert!(!layout.storedir.join(BOOT_FILE_SESSION).exists());
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("incomplete live bundle"), "{err}");
        assert!(err.contains(BOOT_FILE_READINESS), "{err}");
        assert!(err.contains(BOOT_FILE_TIMING), "{err}");
        assert!(err.contains(BOOT_FILE_SERVICE_RESULT), "{err}");
    }

    #[test]
    fn persist_live_without_renders_refuses() {
        // A live verdict without its renders is incomplete (the always-
        // set alone does not make a live bundle).
        let scratch = kryprobe_testkit::TempDir::named("boot-norender").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        let session = live_session_doc().to_json_bytes().expect("encodes");
        let readiness = extract_readiness_json(&session).expect("extracts");
        std::fs::write(layout.rundir.join(BOOT_FILE_SESSION), &session).expect("write");
        std::fs::write(layout.rundir.join(BOOT_FILE_READINESS), &readiness).expect("write");
        std::fs::write(layout.rundir.join(BOOT_FILE_TIMING), b"{}").expect("write");
        std::fs::write(
            layout.rundir.join(BOOT_FILE_SERVICE_RESULT),
            b"SERVICE_RESULT=success\n",
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "live without renders is incomplete");
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains(BOOT_FILE_REPORT_TXT), "{err}");
    }

    #[test]
    fn persist_refusal_bundle_without_renders_passes() {
        // The legitimate refusal shape (decided refusal or synthesis:
        // session + readiness + timing + verdict, renders honestly
        // absent) persists cleanly.
        let scratch = kryprobe_testkit::TempDir::named("boot-refok").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(layout.storedir.join(BOOT_FILE_SESSION).is_file());
        assert!(layout.storedir.join(BOOT_FILE_SHA256SUMS).is_file());
        assert!(!layout.storedir.join(BOOT_FILE_REPORT_TXT).exists());
    }

    #[test]
    fn persist_manifest_covers_only_verified_copies() {
        // Destination leftovers (a prior copy's files the current
        // rundir no longer holds) must never be hashed into the
        // manifest — pre-fix the sums were built by re-reading the
        // storedir, so leftovers were certified.
        let scratch = kryprobe_testkit::TempDir::named("boot-leftover").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        // A leftover render from a prior copy sits in the storedir.
        std::fs::create_dir_all(&layout.storedir).expect("mkdir");
        std::fs::write(
            layout.storedir.join(BOOT_FILE_REPORT_TXT),
            b"stale prior bytes\n",
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let sums =
            std::fs::read_to_string(layout.storedir.join(BOOT_FILE_SHA256SUMS)).expect("read");
        assert!(
            !sums.contains(BOOT_FILE_REPORT_TXT),
            "leftovers are never hashed in: {sums}"
        );
        assert!(sums.contains(BOOT_FILE_SESSION), "{sums}");
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("uncertified leftovers"), "{err}");
    }

    #[test]
    fn persist_invalid_session_refuses() {
        // A session that is not session/v1 cannot establish a verdict,
        // so completeness is unknowable — refuse, never guess.
        let scratch = kryprobe_testkit::TempDir::named("boot-badsess").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        std::fs::write(layout.rundir.join(BOOT_FILE_SESSION), b"{}").expect("write");
        std::fs::write(layout.rundir.join(BOOT_FILE_READINESS), b"{}").expect("write");
        std::fs::write(layout.rundir.join(BOOT_FILE_TIMING), b"{}").expect("write");
        std::fs::write(
            layout.rundir.join(BOOT_FILE_SERVICE_RESULT),
            b"SERVICE_RESULT=success\n",
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "an invalid session refuses");
        assert!(
            String::from_utf8_lossy(&stderr).contains("not a valid session"),
            "{}",
            String::from_utf8_lossy(&stderr)
        );
    }

    #[test]
    fn persist_refuses_same_and_missing_dirs() {
        let scratch = kryprobe_testkit::TempDir::named("boot-pdir").expect("temp dir");
        // Same dir (identical spelling): refuse before writing.
        let same = BootLayout {
            rundir: scratch.path().join("same"),
            storedir: scratch.path().join("same"),
            run_root: scratch.path().join("run"),
            store_root: scratch.path().join("store"),
            boot_id: TEST_BOOT_ID.to_owned(),
        };
        std::fs::create_dir_all(&same.rundir).expect("mkdir");
        let mut stderr = Vec::new();
        assert_eq!(run_boot_persist(&same, &mut stderr), 1);
        assert!(!same.rundir.join(BOOT_FILE_SHA256SUMS).exists());
        assert!(
            String::from_utf8_lossy(&stderr).contains("same directory"),
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        // Same dir through a true alias spelling (`sub/..`): the
        // refusal canonicalizes, so a spelling-only comparison would
        // slide this pair through and write SHA256SUMS.
        std::fs::create_dir_all(scratch.path().join("same/sub")).expect("mkdir");
        let aliased = BootLayout {
            rundir: scratch.path().join("same"),
            storedir: scratch.path().join("same/sub/.."),
            run_root: scratch.path().join("run"),
            store_root: scratch.path().join("store"),
            boot_id: TEST_BOOT_ID.to_owned(),
        };
        assert_ne!(
            aliased.rundir, aliased.storedir,
            "the alias must actually differ lexically"
        );
        let mut stderr = Vec::new();
        assert_eq!(run_boot_persist(&aliased, &mut stderr), 1);
        assert!(!aliased.rundir.join(BOOT_FILE_SHA256SUMS).exists());
        assert!(
            String::from_utf8_lossy(&stderr).contains("same directory"),
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        // Missing rundir: refuse.
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        let mut stderr = Vec::new();
        assert_eq!(run_boot_persist(&layout, &mut stderr), 1);
        assert!(
            String::from_utf8_lossy(&stderr).contains("missing"),
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        // Rundir is a file: refuse.
        std::fs::create_dir_all(&layout.run_root).expect("mkdir");
        std::fs::write(&layout.rundir, b"x").expect("write");
        let mut stderr = Vec::new();
        assert_eq!(run_boot_persist(&layout, &mut stderr), 1);
        // Nested dirs (storedir inside the rundir): the equality check
        // alone misses this — the traversal guard refuses the copy
        // into its own tree.
        let nested = BootLayout {
            rundir: scratch.path().join("nest"),
            storedir: scratch.path().join("nest/sub"),
            run_root: scratch.path().join("run"),
            store_root: scratch.path().join("store"),
            boot_id: TEST_BOOT_ID.to_owned(),
        };
        std::fs::create_dir_all(&nested.rundir).expect("mkdir");
        let mut stderr = Vec::new();
        assert_eq!(run_boot_persist(&nested, &mut stderr), 1);
        assert!(
            String::from_utf8_lossy(&stderr).contains("nest inside"),
            "{}",
            String::from_utf8_lossy(&stderr)
        );
    }

    #[test]
    fn persist_refuses_symlinked_dirs() {
        // A planted link at either owned dir refuses — persist must
        // neither read through a rundir link nor write through a
        // storedir link.
        let scratch = kryprobe_testkit::TempDir::named("boot-plink").expect("temp dir");
        let target = scratch.path().join("target");
        std::fs::create_dir(&target).expect("mkdir");
        // Symlinked rundir.
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.run_root).expect("mkdir");
        std::os::unix::fs::symlink(&target, &layout.rundir).expect("symlink");
        let mut stderr = Vec::new();
        assert_eq!(run_boot_persist(&layout, &mut stderr), 1);
        assert!(
            String::from_utf8_lossy(&stderr).contains("symlink"),
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        // Symlinked storedir (behind a complete bundle, so only the
        // link stands between persist and success).
        let layout = test_layout(scratch.path(), TEST_BOOT_ID_2);
        seed_refusal_bundle(&layout.rundir);
        std::fs::create_dir_all(&layout.store_root).expect("mkdir");
        std::os::unix::fs::symlink(&target, &layout.storedir).expect("symlink");
        let mut stderr = Vec::new();
        assert_eq!(run_boot_persist(&layout, &mut stderr), 1);
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("symlink"), "{err}");
        assert!(
            !target.join(BOOT_FILE_SESSION).exists(),
            "nothing was written through the link"
        );
    }

    #[test]
    fn persist_refuses_symlink_plants_on_both_sides() {
        // A symlink planted under an artifact name refuses on the read
        // side (rundir) and on the write side (storedir) — pre-fix
        // both copies followed the link.
        let scratch = kryprobe_testkit::TempDir::named("boot-pplant").expect("temp dir");
        let outside = scratch.path().join("outside.txt");
        std::fs::write(&outside, b"foreign\n").expect("write");
        // Read side: the session verdict itself is a link.
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        std::fs::remove_file(layout.rundir.join(BOOT_FILE_SESSION)).expect("remove");
        std::os::unix::fs::symlink(&outside, layout.rundir.join(BOOT_FILE_SESSION))
            .expect("symlink");
        let mut stderr = Vec::new();
        assert_eq!(run_boot_persist(&layout, &mut stderr), 1);
        assert!(
            String::from_utf8_lossy(&stderr).contains("symlink"),
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        // Write side: a link waits in the storedir under a copied name.
        let layout = test_layout(scratch.path(), TEST_BOOT_ID_2);
        seed_refusal_bundle(&layout.rundir);
        std::fs::create_dir_all(&layout.storedir).expect("mkdir");
        std::os::unix::fs::symlink(&outside, layout.storedir.join(BOOT_FILE_TIMING))
            .expect("symlink");
        let mut stderr = Vec::new();
        assert_eq!(run_boot_persist(&layout, &mut stderr), 1);
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(
            std::fs::read(&outside).expect("read"),
            b"foreign\n",
            "no write went through the link"
        );
    }

    #[test]
    fn persist_perms_failure_fails_loudly_without_writing() {
        // An uncreatable storedir (a read-only parent) fails loudly
        // before any copy — no continue-after-error, no partial store.
        // DAC perms do not bind root, so this runs only unprivileged
        // (the foreign-owner test covers the privileged side).
        if kryprobe_privilege::host::effective_uid() == 0 {
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let scratch = kryprobe_testkit::TempDir::named("boot-pperms").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        std::fs::create_dir_all(&layout.store_root).expect("mkdir");
        std::fs::set_permissions(&layout.store_root, std::fs::Permissions::from_mode(0o555))
            .expect("chmod");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        std::fs::set_permissions(&layout.store_root, std::fs::Permissions::from_mode(0o755))
            .expect("chmod back");
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(
            String::from_utf8_lossy(&stderr).contains("cannot create storedir"),
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        assert!(!layout.storedir.exists());
    }

    #[test]
    fn persist_refuses_a_foreign_owned_storedir() {
        // Ownership enforcement, provable only as root (only root can
        // alienate a directory): a storedir owned by another uid
        // refuses before any write. Pre-fix there was no ownership
        // check, so this leg exited 0 into the foreign tree. The
        // alienation runs through the `chown` binary (the seam gate
        // forbids raw `libc::chown` outside the privilege crate, even
        // in tests — and the CLI owns no chown wrapper).
        if kryprobe_privilege::host::effective_uid() != 0 {
            return;
        }
        let scratch = kryprobe_testkit::TempDir::named("boot-pown").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        std::fs::create_dir_all(&layout.storedir).expect("mkdir");
        let status = std::process::Command::new("chown")
            .arg("60001")
            .arg(&layout.storedir)
            .status()
            .expect("spawn chown");
        assert!(status.success(), "root chown must succeed");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(
            code,
            1,
            "foreign-owned storedir refuses: {}",
            String::from_utf8_lossy(&stderr)
        );
        assert!(
            String::from_utf8_lossy(&stderr).contains("not owned by the caller"),
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        assert!(!layout.storedir.join(BOOT_FILE_SESSION).exists());
    }

    #[test]
    fn retry_after_live_leaves_no_persisted_mix() {
        // End-to-end retry chain: live capture → finalize → persist,
        // then a same-boot retry (capture refuses) → finalize →
        // persist. Pre-fix the capture refused but systemd still ran
        // finalize, which kept the old live session and overwrote
        // `service-result.txt` — persist then hashed old-session +
        // new-result. Post-fix the retry carries the distinct exit,
        // finalize preserves the prior invocation's rundir
        // byte-identically, and the store keeps the first bundle.
        let scratch = kryprobe_testkit::TempDir::named("boot-retry-chain").expect("temp dir");
        let mut cfg = capture_cfg(scratch.path(), TEST_BOOT_ID);
        // Coherent clocks: the scripted declaration (5000) must come
        // AFTER the leg-entry t0 (fix 4'' voids inverted totals).
        cfg.started_ns = 1_000;
        let mut stderr = Vec::new();
        let code = run_boot_capture_with(
            &cfg,
            |notify| {
                // The scripted declaration matches the fixture
                // session's own `live_since` (5000): production
                // coherence — the binding gate refuses a timing
                // record that disagrees with its session.
                notify.fire(&GateSignal::Live {
                    live_since_ns: 5_000,
                });
                let mut receipt = live_gate_receipt();
                receipt.live_since_ns = Some(5_000);
                let mut outcome = live_outcome();
                outcome.canary_receipt = Some(receipt.clone());
                Ok((outcome, Some(receipt)))
            },
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let rundir = &cfg.layout.rundir;
        let mut fin_err = Vec::new();
        assert_eq!(
            run_boot_finalize(
                &cfg.layout,
                &ServiceResult {
                    result: "success".to_owned(),
                    code: "exited".to_owned(),
                    status: "0".to_owned(),
                },
                2_000_000_000,
                "6.12.0-test",
                Some(TEST_SESSION_ID),
                &mut fin_err,
            ),
            0
        );
        let mut per_err = Vec::new();
        assert_eq!(
            run_boot_persist(&cfg.layout, &mut per_err),
            0,
            "first persist: {}",
            String::from_utf8_lossy(&per_err)
        );
        let snap = |dir: &Path, name: &str| std::fs::read(dir.join(name)).expect("read");
        let run_before: Vec<Vec<u8>> = BOOT_PERSISTED_FILES
            .iter()
            .filter(|name| rundir.join(name).is_file())
            .map(|name| snap(rundir, name))
            .collect();
        let store_before: Vec<Vec<u8>> = BOOT_PERSISTED_FILES
            .iter()
            .filter(|name| cfg.layout.storedir.join(name).is_file())
            .map(|name| snap(&cfg.layout.storedir, name))
            .collect();
        let sums_before = snap(&cfg.layout.storedir, BOOT_FILE_SHA256SUMS);
        // The failed retry: missing object, same boot dir.
        let mut retry_err = Vec::new();
        let retry = run_boot_capture_with(
            &cfg,
            |_| {
                Err(crate::live::LiveError::Unusable(
                    "kcrypto object: object missing (tried /x/krypto.bpf.o)".to_owned(),
                ))
            },
            &mut retry_err,
        );
        assert_eq!(
            retry,
            BOOT_RETRY_REFUSAL_EXIT,
            "retry refuses distinctly: {}",
            String::from_utf8_lossy(&retry_err)
        );
        // systemd still runs finalize with the retry verdict: it must
        // preserve the prior invocation, not rebind its result.
        let mut fin2_err = Vec::new();
        assert_eq!(
            run_boot_finalize(
                &cfg.layout,
                &ServiceResult {
                    result: "exit-code".to_owned(),
                    code: "exited".to_owned(),
                    status: BOOT_RETRY_REFUSAL_EXIT.to_string(),
                },
                3_000_000_000,
                "6.12.0-test",
                Some(TEST_SESSION_ID),
                &mut fin2_err,
            ),
            0
        );
        let run_after: Vec<Vec<u8>> = BOOT_PERSISTED_FILES
            .iter()
            .filter(|name| rundir.join(name).is_file())
            .map(|name| snap(rundir, name))
            .collect();
        assert_eq!(
            run_after, run_before,
            "finalize preserved the prior invocation's rundir"
        );
        assert!(
            String::from_utf8_lossy(&fin2_err).contains("preserv"),
            "preserve is loud: {}",
            String::from_utf8_lossy(&fin2_err)
        );
        // Persist again: the store keeps the first bundle — no mix.
        let mut per2_err = Vec::new();
        assert_eq!(
            run_boot_persist(&cfg.layout, &mut per2_err),
            0,
            "re-persist stays faithful: {}",
            String::from_utf8_lossy(&per2_err)
        );
        let store_after: Vec<Vec<u8>> = BOOT_PERSISTED_FILES
            .iter()
            .filter(|name| cfg.layout.storedir.join(name).is_file())
            .map(|name| snap(&cfg.layout.storedir, name))
            .collect();
        assert_eq!(store_after, store_before, "no persisted mix");
        assert_eq!(
            snap(&cfg.layout.storedir, BOOT_FILE_SHA256SUMS),
            sums_before,
            "the manifest still covers the first bundle"
        );
        let service = std::fs::read_to_string(cfg.layout.storedir.join(BOOT_FILE_SERVICE_RESULT))
            .expect("read");
        assert!(service.contains("SERVICE_RESULT=success"), "{service}");
        assert!(service.contains("SYNTHESIZED=0"), "{service}");
    }

    #[test]
    fn percent_prefix_renders_runnable_lines() {
        // `%` in an install.sh-accepted prefix renders runnable
        // command lines: `%%`-escaped (specifiers expand even inside
        // quotes) — verify-clean and proven runnable on a live
        // manager. (An apostrophe quotes at this layer but PID 1
        // rejects the unit at load, so the parse layer refuses it —
        // pinned at the CLI, not rendered here.)
        let (capture, persist) = render_units("/opt/a%b dir");
        for line in [
            "ExecStart=\"/opt/a%%b dir/bin/kryprobe\" boot capture --duration 30",
            "ExecStopPost=\"/opt/a%%b dir/bin/kryprobe\" boot finalize",
        ] {
            assert!(capture.contains(line), "capture pins {line:?}:\n{capture}");
        }
        assert!(
            persist.contains("ExecStart=\"/opt/a%%b dir/bin/kryprobe\" boot persist"),
            "persist escapes its exe:\n{persist}"
        );
    }

    #[test]
    fn persist_stale_readiness_beside_live_session_refuses() {
        // The gate bound filenames only: a valid live session with a
        // STALE refusal `readiness.json` beside it exited 0 with
        // verifying hashes. Post-fix the companions bind to the
        // verdict — the readiness projection must equal the session's
        // embedded object.
        let scratch = kryprobe_testkit::TempDir::named("boot-staleready").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_live_bundle(&layout.rundir);
        let refused = refused_session_doc().to_json_bytes().expect("encodes");
        let stale = extract_readiness_json(&refused).expect("extracts");
        std::fs::write(layout.rundir.join(BOOT_FILE_READINESS), &stale).expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "stale companions refuse");
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
        assert!(!layout.storedir.join(BOOT_FILE_SESSION).exists());
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains(BOOT_FILE_READINESS), "{err}");
    }

    #[test]
    fn persist_timing_disagreeing_with_session_refuses() {
        // Same binding, timing side: a live session beside a refusal
        // (null-live) `timing.json` is a mixed bundle, not a live one.
        let scratch = kryprobe_testkit::TempDir::named("boot-badtime").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_live_bundle(&layout.rundir);
        std::fs::write(
            layout.rundir.join(BOOT_FILE_TIMING),
            render_timing(&BootTiming {
                started_ns: Some(1_000),
                live_since_ns: None,
                exec_to_live_ms: None,
            }),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "disagreeing timing refuses");
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains(BOOT_FILE_TIMING), "{err}");
    }

    #[test]
    fn persist_unparseable_companion_refuses() {
        // Binding parses, not just names: garbage `readiness.json`
        // beside a live session refuses instead of persisting beside
        // it with a verifying hash.
        let scratch = kryprobe_testkit::TempDir::named("boot-garbready").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_live_bundle(&layout.rundir);
        std::fs::write(layout.rundir.join(BOOT_FILE_READINESS), b"not json\n").expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "garbage companions refuse");
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
    }

    #[test]
    fn persist_synthesized_flag_beside_live_session_refuses() {
        // Synthesis never declares live: a live session beside
        // `SYNTHESIZED=1` proves post-synthesis mixing or planting.
        let scratch = kryprobe_testkit::TempDir::named("boot-synmix").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_live_bundle(&layout.rundir);
        std::fs::write(
            layout.rundir.join(BOOT_FILE_SERVICE_RESULT),
            render_service_result(
                &ServiceResult {
                    result: "timeout".to_owned(),
                    code: "killed".to_owned(),
                    status: "15".to_owned(),
                },
                true,
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "a synthesized flag never rides a live session");
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains(BOOT_FILE_SERVICE_RESULT), "{err}");
    }

    #[test]
    fn persist_failure_publishes_no_manifest() {
        // A failed copy published a verifying SUBSET manifest (the
        // sums covered only what landed, and `sha256sum -c` passed on
        // the subset). Post-fix a failed persist publishes no manifest
        // at all — the failure is loud, never a certifying subset.
        let scratch = kryprobe_testkit::TempDir::named("boot-nosubset").expect("temp dir");
        let outside = scratch.path().join("outside.txt");
        std::fs::write(&outside, b"foreign\n").expect("write");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        // A planted link waits in the storedir: the gate passes (the
        // rundir is complete) and the copy fails loudly mid-loop.
        std::fs::create_dir_all(&layout.storedir).expect("mkdir");
        std::os::unix::fs::symlink(&outside, layout.storedir.join(BOOT_FILE_TIMING))
            .expect("symlink");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(
            !layout.storedir.join(BOOT_FILE_SHA256SUMS).exists(),
            "no manifest behind a failure"
        );
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("no manifest"), "{err}");
    }

    #[test]
    fn finalize_backstop_without_t0_is_unknown_not_zero() {
        // Missing t0 beside a retained live session: pre-fix the
        // backstop substituted its own clock for the missing stamp (a
        // start later than `live_since`) and recorded a purported
        // measured `0` ms. Post-fix the start is honestly unknown, the
        // total unmeasurable — only the session-declared `live_since`
        // (evidence, not clock) is recovered.
        let scratch = kryprobe_testkit::TempDir::named("boot-tunknown").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        let live = live_session_doc().to_json_bytes().expect("encodes");
        std::fs::write(layout.rundir.join(BOOT_FILE_SESSION), &live).expect("write");
        assert!(!layout.rundir.join(BOOT_FILE_STARTED).exists());
        assert!(!layout.rundir.join(BOOT_FILE_TIMING).exists());
        let mut stderr = Vec::new();
        let code = run_boot_finalize(
            &layout,
            &exit_service("0"),
            2_000_000_000,
            "6.12.0-test",
            Some(TEST_SESSION_ID),
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let timing: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(layout.rundir.join(BOOT_FILE_TIMING)).expect("backstopped"),
        )
        .expect("parses");
        assert_eq!(timing["started_monotonic_ns"], "unknown");
        assert_eq!(timing["live_since_ns"], "5000");
        assert_eq!(timing["exec_to_live_ms"], serde_json::Value::Null);
    }

    #[test]
    fn finalize_refuses_a_symlinked_t0_stamp() {
        // The t0 read followed links: a symlinked stamp measured a
        // foreign clock into the receipt. Post-fix the read refuses
        // with a loud ELOOP note and the elapsed stays unknown.
        let scratch = kryprobe_testkit::TempDir::named("boot-t0link").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        let target = scratch.path().join("foreign-t0.txt");
        std::fs::write(&target, "1000000\n").expect("write");
        std::os::unix::fs::symlink(&target, layout.rundir.join(BOOT_FILE_STARTED))
            .expect("symlink");
        let mut stderr = Vec::new();
        let code = run_boot_finalize(
            &layout,
            &timeout_service(),
            31_001_000_000,
            "6.12.0-test",
            Some(TEST_SESSION_ID),
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let session = ApiReturnSession::from_bytes(
            &std::fs::read(layout.rundir.join(BOOT_FILE_SESSION)).expect("read"),
        )
        .expect("replays");
        assert_eq!(
            session.readiness.failure_reason.as_deref(),
            Some("canary_timeout:seen=0,elapsed_ms=unknown"),
            "a linked stamp measures nothing"
        );
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("symlink"), "{err}");
    }

    #[test]
    fn finalize_refuses_a_symlinked_failure_note() {
        // The failure-note read followed links: a symlinked handoff
        // laundered foreign bytes into the journal. Post-fix the read
        // refuses loudly (and still synthesizes — the note's absence
        // proves nothing either way).
        let scratch = kryprobe_testkit::TempDir::named("boot-fnotelink").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        std::fs::write(layout.rundir.join(BOOT_FILE_STARTED), "1000000\n").expect("write");
        let target = scratch.path().join("foreign-note.txt");
        std::fs::write(
            &target,
            render_failure_note(&BootFailureNote {
                exit: 4,
                elapsed_ms: 502,
                detail: "foreign bytes".to_owned(),
            }),
        )
        .expect("write");
        std::os::unix::fs::symlink(&target, layout.rundir.join(BOOT_FILE_FAILURE))
            .expect("symlink");
        let mut stderr = Vec::new();
        let code = run_boot_finalize(
            &layout,
            &exit_service("4"),
            2_000_000_000,
            "6.12.0-test",
            Some(TEST_SESSION_ID),
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(layout.rundir.join(BOOT_FILE_SESSION).is_file());
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("symlink"), "{err}");
        assert!(
            !err.contains("foreign bytes"),
            "foreign bytes never reach the journal: {err}"
        );
    }

    #[test]
    fn finalize_refuses_a_symlinked_session_for_recovery() {
        // The recovery read followed links: a symlinked session fed
        // foreign `live_since` into the backstopped timing. Post-fix
        // the read refuses loudly and the backstop records nulls.
        let scratch = kryprobe_testkit::TempDir::named("boot-sesslink").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        let target = scratch.path().join("foreign-session.json");
        std::fs::write(
            &target,
            live_session_doc().to_json_bytes().expect("encodes"),
        )
        .expect("write");
        std::os::unix::fs::symlink(&target, layout.rundir.join(BOOT_FILE_SESSION))
            .expect("symlink");
        std::fs::write(layout.rundir.join(BOOT_FILE_STARTED), "1000\n").expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_finalize(
            &layout,
            &exit_service("0"),
            2_000_000_000,
            "6.12.0-test",
            Some(TEST_SESSION_ID),
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let timing: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(layout.rundir.join(BOOT_FILE_TIMING)).expect("backstopped"),
        )
        .expect("parses");
        assert_eq!(timing["live_since_ns"], serde_json::Value::Null);
        assert_eq!(timing["exec_to_live_ms"], serde_json::Value::Null);
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("symlink"), "{err}");
    }

    #[test]
    fn persist_hardlinked_dest_is_left_untouched() {
        // The dest open truncated before validation: a hard-link alias
        // in the storedir wrote OUTSIDE the bundle (truncated the
        // foreign inode, chmodded it 0600, overwrote it) and still
        // exited 0. Post-fix validation (regular, `nlink==1`) and the
        // 0600 precede any truncate — the alias refuses with the
        // foreign bytes AND mode untouched, and no manifest publishes.
        use std::os::unix::fs::PermissionsExt;
        let scratch = kryprobe_testkit::TempDir::named("boot-hardlink").expect("temp dir");
        let outside = scratch.path().join("outside.txt");
        std::fs::write(&outside, b"precious\n").expect("write");
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        std::fs::create_dir_all(&layout.storedir).expect("mkdir");
        std::fs::hard_link(&outside, layout.storedir.join(BOOT_FILE_TIMING)).expect("link");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert_eq!(
            std::fs::read(&outside).expect("read"),
            b"precious\n",
            "no truncate went through the alias"
        );
        let mode = std::fs::metadata(&outside)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644, "no mode change went through the alias");
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("link"), "{err}");
    }

    /// Renders one outcome through the shared live renderer (the exact
    /// call shape `finish_boot_session` uses, captured to a buffer).
    fn render_probe(outcome: &LiveOutcome, format: crate::args::ReportFormat) -> (i32, Vec<u8>) {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = crate::cmd_report::finish_report_live_with_privacy(
            Ok(outcome.clone()),
            format,
            None,
            &crate::args::FilterArgs::default(),
            None,
            false,
            false,
            &mut stdout,
            &mut stderr,
        );
        (code, stdout)
    }

    #[test]
    fn boot_renders_are_deterministic() {
        // Fix 3''(c) gate: one outcome renders twice, byte-identically,
        // in all three formats (the boot path is aggregate-profile, so
        // the lifecycle-JSONL random mint never fires here).
        use crate::args::ReportFormat;
        let outcome = live_outcome();
        for format in [ReportFormat::Human, ReportFormat::Json, ReportFormat::Jsonl] {
            let (code_a, bytes_a) = render_probe(&outcome, format);
            let (code_b, bytes_b) = render_probe(&outcome, format);
            assert_eq!(
                (code_a, bytes_a),
                (code_b, bytes_b),
                "{format:?} renders twice"
            );
        }
    }

    #[test]
    fn boot_renders_are_not_session_determined() {
        // Fix 3''(c) STOP condition, pinned: determinism holds (above),
        // but renders are a function of the LiveOutcome, NOT of the
        // session bytes — two outcomes with byte-identical sessions
        // render different humans (fence, observations, coverage, and
        // window lines have no session counterpart; file replay is
        // byte-replay, not a render). Re-render-compare from session
        // bytes therefore cannot ship; renders stay presence-checked.
        // If this pin ever FAILS (renders equal), revisit (c).
        use crate::args::ReportFormat;
        let plain = live_outcome();
        let mut fenced = live_outcome();
        fenced.fence = Some(crate::live::FenceState::Pending);
        let a_session = plain
            .api_session
            .as_ref()
            .expect("session")
            .to_json_bytes()
            .expect("encodes");
        let b_session = fenced
            .api_session
            .as_ref()
            .expect("session")
            .to_json_bytes()
            .expect("encodes");
        assert_eq!(a_session, b_session, "the sessions are byte-identical");
        let (_, bytes_a) = render_probe(&plain, ReportFormat::Human);
        let (_, bytes_b) = render_probe(&fenced, ReportFormat::Human);
        assert_ne!(
            bytes_a, bytes_b,
            "same session, different fence: the human render follows the outcome"
        );
        assert!(
            String::from_utf8_lossy(&bytes_b).contains("FENCE pending"),
            "the fence line is the witness"
        );
    }

    /// Seeds a synthesized bundle through the REAL producer: finalize
    /// with `verdict` over a t0-only rundir (timeout ⇒ R3, anything
    /// else ⇒ R7), returning the layout.
    fn seed_synthesized_bundle(scratch: &Path, tag: &str, verdict: &ServiceResult) -> BootLayout {
        let dir = scratch.join(tag);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let layout = test_layout(&dir, TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        std::fs::write(layout.rundir.join(BOOT_FILE_STARTED), "1000000\n").expect("write");
        let mut stderr = Vec::new();
        assert_eq!(
            run_boot_finalize(
                &layout,
                verdict,
                31_001_000_000,
                "6.12.0-test",
                Some(TEST_SESSION_ID),
                &mut stderr,
            ),
            0
        );
        layout
    }

    #[test]
    fn finalize_dangling_failure_note_is_unopenable_not_absent() {
        // Fix 6'': a DANGLING `failure.txt` link fails `is_file`, so
        // finalize mistook it for ABSENT and synthesized R3 under a
        // timeout. Post-fix the symlink_metadata classification takes
        // the loud-refusal path (R7 + journal note, like ELOOP).
        let scratch = kryprobe_testkit::TempDir::named("boot-fdangle").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        std::fs::write(layout.rundir.join(BOOT_FILE_STARTED), "1000000\n").expect("write");
        std::os::unix::fs::symlink(
            scratch.path().join("no-such-note.txt"),
            layout.rundir.join(BOOT_FILE_FAILURE),
        )
        .expect("symlink");
        let mut stderr = Vec::new();
        let code = run_boot_finalize(
            &layout,
            &timeout_service(),
            31_001_000_000,
            "6.12.0-test",
            Some(TEST_SESSION_ID),
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let session = ApiReturnSession::from_bytes(
            &std::fs::read(layout.rundir.join(BOOT_FILE_SESSION)).expect("read"),
        )
        .expect("replays");
        assert_eq!(
            session.readiness.failure_reason.as_deref(),
            Some(BOOT_SYNTH_UNOBSERVED),
            "present-but-unopenable synthesizes R7, never R3"
        );
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("symlink"), "{err}");
    }

    #[test]
    fn finalize_dir_shaped_failure_note_is_unopenable_not_absent() {
        // Fix 6'': same classification, dir shapes — a link to a
        // directory and a REAL directory at `failure.txt` both refuse
        // loudly (R7) instead of synthesizing R3 as "absent".
        let scratch = kryprobe_testkit::TempDir::named("boot-fdir").expect("temp dir");
        for (tag, plant) in [("link", true), ("dir", false)] {
            let dir = scratch.path().join(tag);
            std::fs::create_dir_all(&dir).expect("mkdir");
            let layout = test_layout(&dir, TEST_BOOT_ID);
            std::fs::create_dir_all(&layout.rundir).expect("mkdir");
            std::fs::write(layout.rundir.join(BOOT_FILE_STARTED), "1000000\n").expect("write");
            let target = dir.join("target-dir");
            std::fs::create_dir(&target).expect("mkdir");
            if plant {
                std::os::unix::fs::symlink(&target, layout.rundir.join(BOOT_FILE_FAILURE))
                    .expect("symlink");
            } else {
                std::fs::create_dir(layout.rundir.join(BOOT_FILE_FAILURE)).expect("mkdir");
            }
            let mut stderr = Vec::new();
            let code = run_boot_finalize(
                &layout,
                &timeout_service(),
                31_001_000_000,
                "6.12.0-test",
                Some(TEST_SESSION_ID),
                &mut stderr,
            );
            assert_eq!(code, 0, "{tag}: {}", String::from_utf8_lossy(&stderr));
            let session = ApiReturnSession::from_bytes(
                &std::fs::read(layout.rundir.join(BOOT_FILE_SESSION)).expect("read"),
            )
            .expect("replays");
            assert_eq!(
                session.readiness.failure_reason.as_deref(),
                Some(BOOT_SYNTH_UNOBSERVED),
                "{tag}: present-but-unopenable synthesizes R7, never R3"
            );
            assert!(
                String::from_utf8_lossy(&stderr).contains(BOOT_FILE_FAILURE),
                "{tag}: loud: {}",
                String::from_utf8_lossy(&stderr)
            );
        }
    }

    #[test]
    fn persist_unopenable_failure_note_refuses() {
        // Fix 6'': persist skipped a dangling `failure.txt` as optional
        // ("left absent") and exited 0. Post-fix present-but-unopenable
        // takes the loud-refusal path here too — no optional-skip.
        let scratch = kryprobe_testkit::TempDir::named("boot-pfdangle").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        std::os::unix::fs::symlink(
            scratch.path().join("no-such-note.txt"),
            layout.rundir.join(BOOT_FILE_FAILURE),
        )
        .expect("symlink");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains(BOOT_FILE_FAILURE), "{err}");
    }

    #[test]
    fn persist_empty_service_result_values_refuse() {
        // Fix 3''(a): the parser accepted EMPTY result/code/status
        // values. Post-fix every value must be non-empty.
        let scratch = kryprobe_testkit::TempDir::named("boot-emptyverdict").expect("temp dir");
        for (tag, text) in [
            (
                "result",
                "SERVICE_RESULT=\nEXIT_CODE=exited\nEXIT_STATUS=0\nSYNTHESIZED=0\n",
            ),
            (
                "code",
                "SERVICE_RESULT=success\nEXIT_CODE=\nEXIT_STATUS=0\nSYNTHESIZED=0\n",
            ),
            (
                "status",
                "SERVICE_RESULT=success\nEXIT_CODE=exited\nEXIT_STATUS=\nSYNTHESIZED=0\n",
            ),
        ] {
            let dir = scratch.path().join(tag);
            std::fs::create_dir_all(&dir).expect("mkdir");
            let layout = test_layout(&dir, TEST_BOOT_ID);
            seed_refusal_bundle(&layout.rundir);
            std::fs::write(layout.rundir.join(BOOT_FILE_SERVICE_RESULT), text).expect("write");
            let mut stderr = Vec::new();
            let code = run_boot_persist(&layout, &mut stderr);
            assert_eq!(code, 1, "{tag}: empty values refuse");
            assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
            assert!(
                String::from_utf8_lossy(&stderr).contains(BOOT_FILE_SERVICE_RESULT),
                "{tag}: {}",
                String::from_utf8_lossy(&stderr)
            );
        }
    }

    #[test]
    fn persist_success_synth_beside_r3_refuses() {
        // Fix 3''(a): a valid `success` result with `SYNTHESIZED=1`
        // passed beside a synthesized R3 timeout session. Post-fix an
        // R3/timeout synthesis requires a non-success result.
        let scratch = kryprobe_testkit::TempDir::named("boot-r3success").expect("temp dir");
        let layout = seed_synthesized_bundle(scratch.path(), "r3", &timeout_service());
        std::fs::write(
            layout.rundir.join(BOOT_FILE_SERVICE_RESULT),
            render_service_result(
                &ServiceResult {
                    result: "success".to_owned(),
                    code: "exited".to_owned(),
                    status: "0".to_owned(),
                },
                true,
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains(BOOT_FILE_SERVICE_RESULT), "{err}");
    }

    #[test]
    fn persist_success_synth_beside_gate_refusal_refuses() {
        // Fix 3''(a): success+synth is legitimate ONLY with an
        // R7/stopped-shape session — a gate-decided refusal (R1 here)
        // beside it proves mixing.
        let scratch = kryprobe_testkit::TempDir::named("boot-r1success").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        std::fs::write(
            layout.rundir.join(BOOT_FILE_SERVICE_RESULT),
            render_service_result(
                &ServiceResult {
                    result: "success".to_owned(),
                    code: "exited".to_owned(),
                    status: "0".to_owned(),
                },
                true,
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
    }

    #[test]
    fn persist_synth_beside_gate_refusal_with_timeout_refuses() {
        // Fix 3''(a): finalize only synthesizes R3/R7 shapes, so a
        // gate-shaped (R1) session beside `SYNTHESIZED=1` proves mixing
        // under ANY result — including a non-success one.
        let scratch = kryprobe_testkit::TempDir::named("boot-r1timeout").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        std::fs::write(
            layout.rundir.join(BOOT_FILE_SERVICE_RESULT),
            render_service_result(&timeout_service(), true),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
    }

    #[test]
    fn persist_r3_timeout_synth_passes() {
        // Fix 3''(a) preservation: the legitimate R3 row — timeout
        // verdict + `SYNTHESIZED=1` beside the R3 session (real
        // producer: finalize with the systemd-kill verdict).
        let scratch = kryprobe_testkit::TempDir::named("boot-r3ok").expect("temp dir");
        let layout = seed_synthesized_bundle(scratch.path(), "r3", &timeout_service());
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    }

    #[test]
    fn persist_gate_r3_without_synth_passes() {
        // Fix 3''(a) preservation: the R3 reason alone never refuses —
        // the gate itself decides R3 (silence, post-deadline 32) with
        // `SYNTHESIZED=0`. Only R3+synth+success is contradictory.
        let scratch = kryprobe_testkit::TempDir::named("boot-gater3ok").expect("temp dir");
        let layout = seed_synthesized_bundle(scratch.path(), "r3", &timeout_service());
        // Rewrite the verdict to the gate-decided shape (exit 4, no
        // synthesis flag) beside the same R3 session bytes.
        std::fs::write(
            layout.rundir.join(BOOT_FILE_SERVICE_RESULT),
            render_service_result(&exit_service("4"), false),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    }

    #[test]
    fn persist_synth_beside_live_with_success_refuses() {
        // Fix 3''(a): the live+synth row is result-independent —
        // synthesis never declares live, under `success` too.
        let scratch = kryprobe_testkit::TempDir::named("boot-livesuccess").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_live_bundle(&layout.rundir);
        std::fs::write(
            layout.rundir.join(BOOT_FILE_SERVICE_RESULT),
            render_service_result(
                &ServiceResult {
                    result: "success".to_owned(),
                    code: "exited".to_owned(),
                    status: "0".to_owned(),
                },
                true,
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
    }

    #[test]
    fn persist_swap_after_gate_fails_loudly() {
        // Fix 3''(b): the copy re-opened inputs by pathname after
        // validation, so a regular file overwritten between the gate
        // and the copy was hashed as-copied. Post-fix validation and
        // copy share held handles: an in-place rewrite fails loudly
        // instead of certifying swapped bytes.
        let scratch = kryprobe_testkit::TempDir::named("boot-swap").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_live_bundle(&layout.rundir);
        let mut inputs = collect_bundle_inputs(&layout.rundir).expect("collects");
        assert!(check_bundle_held(&inputs).expect("gate passes"));
        std::fs::write(
            layout.rundir.join(BOOT_FILE_READINESS),
            b"{\"swapped\":true}\n",
        )
        .expect("swap");
        std::fs::create_dir_all(&layout.storedir).expect("mkdir");
        let mut stderr = Vec::new();
        let (verified, failed) = copy_bundle_held(
            &mut inputs,
            &layout.storedir,
            &required_bundle_files(true),
            &mut stderr,
        );
        assert!(failed, "a post-gate rewrite fails the copy");
        assert!(
            !verified
                .iter()
                .any(|(name, _)| *name == BOOT_FILE_READINESS),
            "nothing verifies for the rewritten file"
        );
        assert!(
            !layout.storedir.join(BOOT_FILE_READINESS).exists()
                || std::fs::read(layout.storedir.join(BOOT_FILE_READINESS)).expect("read")
                    != b"{\"swapped\":true}\n",
            "swapped bytes are never certified: {}",
            String::from_utf8_lossy(&stderr)
        );
    }

    #[test]
    fn persist_rename_after_gate_copies_validated_bytes() {
        // Fix 3''(b), rename variant: the entry is replaced (new inode)
        // after the gate. Post-fix the held handles still pin the
        // validated inode, so the copy carries the gate-time bytes.
        let scratch = kryprobe_testkit::TempDir::named("boot-rename").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_live_bundle(&layout.rundir);
        let gate_bytes = std::fs::read(layout.rundir.join(BOOT_FILE_READINESS)).expect("read");
        let mut inputs = collect_bundle_inputs(&layout.rundir).expect("collects");
        assert!(check_bundle_held(&inputs).expect("gate passes"));
        let plant = scratch.path().join("plant.json");
        std::fs::write(&plant, b"{\"swapped\":true}\n").expect("write");
        std::fs::rename(&plant, layout.rundir.join(BOOT_FILE_READINESS)).expect("rename");
        std::fs::create_dir_all(&layout.storedir).expect("mkdir");
        let mut stderr = Vec::new();
        let (_, failed) = copy_bundle_held(
            &mut inputs,
            &layout.storedir,
            &required_bundle_files(true),
            &mut stderr,
        );
        assert!(!failed, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert_eq!(
            std::fs::read(layout.storedir.join(BOOT_FILE_READINESS)).expect("read"),
            gate_bytes,
            "the copy carries the validated bytes, not the swapped entry"
        );
    }

    #[test]
    fn finalize_inverted_clock_backstops_unknown_total() {
        // Fix 4'': a numeric t0 LATER than `live_since` (inverted clock)
        // saturated to a fabricated `0`. Post-fix the total is unknown
        // (null) — the inversion stays visible in the record (numeric
        // start, live, null total), never papered with a measured 0.
        let scratch = kryprobe_testkit::TempDir::named("boot-tinvert").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        std::fs::create_dir_all(&layout.rundir).expect("mkdir");
        let live = live_session_doc().to_json_bytes().expect("encodes");
        std::fs::write(layout.rundir.join(BOOT_FILE_SESSION), &live).expect("write");
        std::fs::write(layout.rundir.join(BOOT_FILE_STARTED), "99999\n").expect("write");
        assert!(!layout.rundir.join(BOOT_FILE_TIMING).exists());
        let mut stderr = Vec::new();
        let code = run_boot_finalize(
            &layout,
            &exit_service("0"),
            2_000_000_000,
            "6.12.0-test",
            Some(TEST_SESSION_ID),
            &mut stderr,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let timing: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(layout.rundir.join(BOOT_FILE_TIMING)).expect("backstopped"),
        )
        .expect("parses");
        assert_eq!(timing["started_monotonic_ns"], "99999");
        assert_eq!(timing["live_since_ns"], "5000");
        assert_eq!(
            timing["exec_to_live_ms"],
            serde_json::Value::Null,
            "an inverted clock proves nothing — never a fabricated 0"
        );
    }

    #[test]
    fn persist_contradictory_timing_refuses() {
        // Fix 4'': the gate accepted unknown-start + numeric total (and
        // every other total/start/live contradiction). Post-fix a
        // present total requires numeric start AND live with
        // start ≤ live — and a measurable-but-missing total refuses.
        let scratch = kryprobe_testkit::TempDir::named("boot-badtime2").expect("temp dir");
        let cases: Vec<(&str, BootTiming)> = vec![
            // Unknown start + numeric total: nothing genuine to
            // measure from.
            (
                "unknown-start",
                BootTiming {
                    started_ns: None,
                    live_since_ns: Some(5_000),
                    exec_to_live_ms: Some(0),
                },
            ),
            // Numeric start + live + MISSING total: measurable but
            // unmeasured — no honest producer emits this shape.
            (
                "missing-total",
                BootTiming {
                    started_ns: Some(1_000),
                    live_since_ns: Some(5_000),
                    exec_to_live_ms: None,
                },
            ),
            // Inverted start + present total: contradicts the stamps.
            (
                "inverted-total",
                BootTiming {
                    started_ns: Some(99_999),
                    live_since_ns: Some(5_000),
                    exec_to_live_ms: Some(0),
                },
            ),
        ];
        for (tag, timing) in cases {
            let dir = scratch.path().join(tag);
            std::fs::create_dir_all(&dir).expect("mkdir");
            let layout = test_layout(&dir, TEST_BOOT_ID);
            seed_live_bundle(&layout.rundir);
            std::fs::write(layout.rundir.join(BOOT_FILE_TIMING), render_timing(&timing))
                .expect("write");
            let mut stderr = Vec::new();
            let code = run_boot_persist(&layout, &mut stderr);
            assert_eq!(code, 1, "{tag}: contradictory timing refuses");
            assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
            assert!(
                String::from_utf8_lossy(&stderr).contains(BOOT_FILE_TIMING),
                "{tag}: {}",
                String::from_utf8_lossy(&stderr)
            );
        }
        // Total without live beside a refusal session: nothing to
        // measure to.
        let dir = scratch.path().join("total-without-live");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let layout = test_layout(&dir, TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        std::fs::write(
            layout.rundir.join(BOOT_FILE_TIMING),
            render_timing(&BootTiming {
                started_ns: Some(1_000),
                live_since_ns: None,
                exec_to_live_ms: Some(5),
            }),
        )
        .expect("write");
        let mut stderr = Vec::new();
        assert_eq!(run_boot_persist(&layout, &mut stderr), 1);
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
    }

    #[test]
    fn persist_honest_inverted_timing_passes() {
        // Fix 4'' preservation: the backstop's honest inverted record
        // (numeric start, live, NULL total) persists — the inversion
        // voids the measurement, not the bundle.
        let scratch = kryprobe_testkit::TempDir::named("boot-tinvert-ok").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_live_bundle(&layout.rundir);
        std::fs::write(
            layout.rundir.join(BOOT_FILE_TIMING),
            render_timing(&BootTiming {
                started_ns: Some(99_999),
                live_since_ns: Some(5_000),
                exec_to_live_ms: None,
            }),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    }

    #[test]
    fn killed_retry_before_exit_5_preserves_prior_bundle() {
        // Fix 2'': a same-boot retry SIGKILLed before the exit-5 return
        // (tight drop-in bound + slow start) ran finalize with a non-5
        // result: the old session was kept and its result overwritten —
        // a mix. Post-fix finalize distinguishes via the pre-existing
        // `service-result.txt` (present + non-5 ⇒ killed retry ⇒
        // preserve byte-identically, exit 0).
        let scratch = kryprobe_testkit::TempDir::named("boot-killed-retry").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        // The seeded prior bundle: live capture evidence + a completed
        // first finalize (the marker `service-result.txt` exists).
        seed_live_bundle(&layout.rundir);
        let mut fin_err = Vec::new();
        assert_eq!(
            run_boot_finalize(
                &layout,
                &ServiceResult {
                    result: "success".to_owned(),
                    code: "exited".to_owned(),
                    status: "0".to_owned(),
                },
                2_000_000_000,
                "6.12.0-test",
                Some(TEST_SESSION_ID),
                &mut fin_err,
            ),
            0
        );
        let snap = |name: &str| std::fs::read(layout.rundir.join(name)).expect("read");
        let run_before: Vec<Vec<u8>> = BOOT_PERSISTED_FILES
            .iter()
            .filter(|name| layout.rundir.join(name).is_file())
            .map(|name| snap(name))
            .collect();
        // The killed retry: systemd's timeout verdict, NOT exit 5 (the
        // retry died before refusing). No exit 5 anywhere on this path.
        let mut kill_err = Vec::new();
        assert_eq!(
            run_boot_finalize(
                &layout,
                &timeout_service(),
                3_000_000_000,
                "6.12.0-test",
                None,
                &mut kill_err
            ),
            0
        );
        let run_after: Vec<Vec<u8>> = BOOT_PERSISTED_FILES
            .iter()
            .filter(|name| layout.rundir.join(name).is_file())
            .map(|name| snap(name))
            .collect();
        assert_eq!(
            run_after, run_before,
            "finalize preserved the prior invocation's rundir byte-identically"
        );
        let result =
            std::fs::read_to_string(layout.rundir.join(BOOT_FILE_SERVICE_RESULT)).expect("read");
        assert!(result.contains("SERVICE_RESULT=success"), "{result}");
        assert!(result.contains("SYNTHESIZED=0"), "{result}");
        assert!(
            String::from_utf8_lossy(&kill_err).contains("preserv"),
            "preserve is loud: {}",
            String::from_utf8_lossy(&kill_err)
        );
        // The store stays unmixed: re-persist keeps the first verdict.
        let mut per_err = Vec::new();
        assert_eq!(
            run_boot_persist(&layout, &mut per_err),
            0,
            "persist: {}",
            String::from_utf8_lossy(&per_err)
        );
        let stored =
            std::fs::read_to_string(layout.storedir.join(BOOT_FILE_SERVICE_RESULT)).expect("read");
        assert!(stored.contains("SERVICE_RESULT=success"), "{stored}");
        assert!(stored.contains("SYNTHESIZED=0"), "{stored}");
    }

    #[test]
    fn persist_refuses_a_store_path_under_autofs() {
        // Fix 1''(a): resolving/creating the store path can trigger a
        // configured automount (= mount activation). Post-fix persist
        // refuses loudly BEFORE resolving/creating anything when any
        // autofs mount covers any store-path prefix — the storedir is
        // never even created. (New-seam pin: pre-fix behavior is the
        // mutant — without the check this exits 0 over a created
        // storedir.)
        let scratch = kryprobe_testkit::TempDir::named("boot-autofs").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        // Synthetic mount table: the scratch tree sits under an
        // automount (plus `/`, plus a malformed line the parser
        // skips, plus an escaped-space mountpoint the parser decodes).
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                 not-a-mountinfo-line\n\
                 2 1 0:44 / {} rw - autofs systemd-1 rw\n\
                 3 1 8:2 / /mnt/with\\040space rw - ext4 /dev/sda2 rw\n",
                scratch.path().display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(
            !layout.storedir.exists(),
            "refusal precedes any store resolution/creation"
        );
        assert!(!layout.store_root.exists(), "no parent created either");
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("automount"), "{err}");
        // Fail-closed without the table: an unreadable mount table
        // refuses (the no-activation promise needs the data).
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(
            &layout,
            &mut stderr,
            &scratch.path().join("no-such-mountinfo"),
            Some(1),
        );
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(
            String::from_utf8_lossy(&stderr).contains("mount table"),
            "{}",
            String::from_utf8_lossy(&stderr)
        );
    }

    #[test]
    fn mountinfo_parser_decodes_and_covers() {
        // The mountinfo seam: octal escapes decode, malformed lines
        // skip, and covering resolution is longest-prefix (component,
        // not string, comparison — `/mnt/auto2` is NOT under
        // `/mnt/auto`).
        let mounts = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             garbage\n\
             2 1 0:44 / /mnt/auto rw - autofs systemd-1 rw\n\
             3 1 8:2 / /mnt/with\\040space rw - ext4 /dev/sda2 rw\n\
             4 1 8:3 / /mnt/auto/sub rw - ext4 /dev/sda3 rw\n",
        );
        assert_eq!(mounts.len(), 4);
        assert_eq!(mounts[2].mountpoint, PathBuf::from("/mnt/with space"));
        assert_eq!(
            covering_mount(&mounts, Path::new("/mnt/auto/sub/deep"))
                .expect("covered")
                .mountpoint,
            PathBuf::from("/mnt/auto/sub")
        );
        assert_eq!(
            covering_mount(&mounts, Path::new("/mnt/auto2/x"))
                .expect("covered")
                .mountpoint,
            PathBuf::from("/")
        );
        assert!(
            autofs_prefix_violation(&mounts, Path::new("/mnt/auto/sub/deep"), Some(1)).is_some(),
            "a prefix under the automount refuses even with a triggered submount"
        );
        assert!(
            autofs_prefix_violation(&mounts, Path::new("/mnt/auto2/x"), Some(1)).is_none(),
            "a sibling spelling is not covered"
        );
        assert!(
            autofs_prefix_violation(&mounts, Path::new("/var/lib/kryprobe/boot"), Some(1))
                .is_none()
        );
    }

    #[test]
    fn autofs_check_sees_stacked_automount_in_both_row_orders() {
        // Tier-1 fix7 finding 2: a visible autofs stacked over a hidden
        // row at the same mountpoint must refuse in BOTH row orders
        // (pre-fix longest-prefix ties picked the last row, so
        // hidden-sorts-last missed a live automount). The stack proves
        // itself: the upper row's parent is the row it hides. And a
        // PROVABLY hidden autofs (an upper stacked over it) stays
        // silent — it cannot trigger on lookup.
        let autofs_last = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 8:2 / /srv rw - ext4 /dev/sda2 rw\n\
             5 2 0:44 / /srv rw - autofs systemd-1 rw\n",
        );
        let autofs_first = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             5 2 0:44 / /srv rw - autofs systemd-1 rw\n\
             2 1 8:2 / /srv rw - ext4 /dev/sda2 rw\n",
        );
        for (order, mounts) in [
            ("autofs-last", &autofs_last),
            ("autofs-first", &autofs_first),
        ] {
            assert!(
                autofs_prefix_violation(mounts, Path::new("/srv/store/x"), Some(1)).is_some(),
                "{order}: the stacked automount must refuse"
            );
        }
        let hidden = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 0:44 / /srv rw - autofs systemd-1 rw\n\
             5 2 8:2 / /srv rw - ext4 /dev/sda2 rw\n",
        );
        assert!(
            autofs_prefix_violation(&hidden, Path::new("/srv/store/x"), Some(1)).is_none(),
            "a provably shadowed automount cannot trigger"
        );
    }

    #[test]
    fn persist_note_explains_btrfs_device_numbers() {
        // A btrfs subvolume reports a device number that no mount row
        // has, so every healthy btrfs boot takes the no-match note: it
        // must not read as a storage problem there, and still must
        // elsewhere.
        let scratch = kryprobe_testkit::TempDir::named("boot-btrfs").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        let fixture = scratch.path().join("mountinfo");
        for (fstype, expected) in [("btrfs", true), ("ext4", false)] {
            let table = format!("1 1 999:7 / / rw - {fstype} /dev/sda1 rw\n");
            std::fs::write(&fixture, table).expect("write");
            let mut stderr = Vec::new();
            let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
            let err = String::from_utf8_lossy(&stderr);
            assert_eq!(code, 0, "{err}");
            assert!(err.contains("matches no mount in the table"), "{err}");
            assert_eq!(err.contains("expected on btrfs"), expected, "{err}");
            assert_eq!(
                err.contains("verify the store filesystem"),
                !expected,
                "{err}"
            );
        }
    }

    #[test]
    fn persist_reads_mount_paths_that_are_not_utf8() {
        // Mount paths are bytes. One odd mountpoint anywhere used to
        // make the table unreadable, so no evidence was persisted.
        use std::os::unix::ffi::OsStrExt as _;
        let scratch = kryprobe_testkit::TempDir::named("boot-bytes").expect("temp dir");
        let odd = scratch.path().join(std::ffi::OsStr::from_bytes(b"\xff"));
        let mut table = b"1 1 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 0:40 / ".to_vec();
        table.extend(odd.as_os_str().as_bytes());
        table.extend(b" rw - autofs systemd-1 rw\n");
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(&fixture, table).expect("write");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        // The odd row still counts: a store below it is refused.
        let below = BootLayout {
            storedir: odd.join(TEST_BOOT_ID),
            store_root: odd,
            ..layout
        };
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&below, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 1);
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("crosses automount"), "{err}");
    }

    #[test]
    fn persist_records_the_landing_device() {
        // Fix 1''(b): the store dir's device identity (st_dev +
        // covering mountpoint) rides the persist journal/output, so the
        // landing filesystem is always visible evidence. RR4 F3: the
        // mount binds by device identity, so the fixture stamps the
        // scratch device onto the store row (the live table is
        // host-dependent — on an overmounted host no row matches —
        // while the stamped row deterministically matches).
        let scratch = kryprobe_testkit::TempDir::named("boot-device").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        let real = scratch_device(scratch.path());
        let root_dev = if real == "8:1" { "8:7" } else { "8:1" };
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 {root_dev} / / rw - ext4 /dev/sda1 rw\n\
                 2 1 {real} / {} rw - ext4 /dev/sda2 rw\n",
                scratch.path().join("store").display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("on device"), "{err}");
        assert!(
            err.contains(&format!(
                "at mount {} (ext4)",
                scratch.path().join("store").display()
            )),
            "{err}"
        );
    }

    #[test]
    fn copy_vanished_required_file_fails_loudly() {
        // Post-gate disappearance is a TOCTOU no end-to-end test can
        // stage deterministically (the gate and the copy run back to
        // back in one call), so the pin drives the extracted copy loop
        // directly with a required file absent — the shape a vanish
        // leaves behind. The loop must fail loudly on the missing
        // REQUIRED file, while the absent OPTIONAL file still stays
        // legitimately absent.
        let scratch = kryprobe_testkit::TempDir::named("boot-vanish").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        // Simulate the vanish: the gate saw `timing.json`; it is gone
        // at copy time.
        std::fs::remove_file(layout.rundir.join(BOOT_FILE_TIMING)).expect("remove");
        std::fs::create_dir_all(&layout.storedir).expect("mkdir");
        let mut stderr = Vec::new();
        let required = required_bundle_files(false);
        assert!(required.contains(&BOOT_FILE_TIMING));
        assert!(!required.contains(&BOOT_FILE_FAILURE));
        let (verified, failed) =
            copy_bundle_files(&layout.rundir, &layout.storedir, &required, &mut stderr);
        assert!(failed, "a vanished required file fails the copy");
        assert!(
            !verified.iter().any(|(name, _)| *name == BOOT_FILE_TIMING),
            "nothing verifies for the vanished file"
        );
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("vanished"), "{err}");
        assert!(err.contains(BOOT_FILE_TIMING), "{err}");
        assert!(
            err.contains("missing failure.txt (left absent)"),
            "optional files still skip quietly: {err}"
        );
    }

    /// A GATE-decided exact-R7 session: the incoherent-coverage shape
    /// (canary.rs `coverage_shortfall_reason` fallthrough) with the
    /// gate's real capture TGID — byte-distinct from a synthesis only
    /// by provenance (`capture_tgid` 4242 vs 0).
    fn gate_r7_session_doc() -> ApiReturnSession {
        let reason = BOOT_SYNTH_UNOBSERVED.to_string();
        assemble_api_session(ApiSessionAssembly {
            session_id: TEST_SESSION_ID.to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            readiness: ReadinessReceipt {
                canary_seen: 31,
                canary_expected: 32,
                counted_family: "ahash".to_string(),
                counted_op: "digest".to_string(),
                counted_algorithm: "sha256".to_string(),
                attach_coverage: AttachCoverage::Complete,
                live_since_ns: None,
                failure_reason: Some(reason.clone()),
                foreign_error_rows: 0,
                driven_agg_calls: 40,
                driven_who_calls: 40,
                ktot_gap: Some(0),
                capture_tgid: 4242,
            },
            boundary: Vec::new(),
            pre_stamp_ns: 9_000,
            terminal_rows: vec![terminal_row(7, 4242, 31)],
            terminal_ns: 9_000,
            started_ns: 1_000,
            consistency: SnapshotConsistency::Unproven,
            terminal: ApiSessionTerminal {
                state: ApiTerminalState::Failed,
                stop_reason: Some(reason),
                ended_ns: 9_000,
            },
        })
        .expect("gate R7 session assembles")
    }

    /// A GATE-decided R3 session: the post-deadline shape (a 32 that
    /// completed at/after the canary deadline) with the gate's real
    /// capture TGID — reason-identical family to a synthesis, but
    /// gate-decided (`SYNTHESIZED=0`) bytes.
    fn gate_r3_session_doc() -> ApiReturnSession {
        let reason = "canary_timeout:seen=32,elapsed_ms=30000".to_string();
        assemble_api_session(ApiSessionAssembly {
            session_id: TEST_SESSION_ID.to_string(),
            kernel_identity: "6.12.0-test".to_string(),
            readiness: ReadinessReceipt {
                canary_seen: 32,
                canary_expected: 32,
                counted_family: "ahash".to_string(),
                counted_op: "digest".to_string(),
                counted_algorithm: "sha256".to_string(),
                attach_coverage: AttachCoverage::Complete,
                live_since_ns: None,
                failure_reason: Some(reason.clone()),
                foreign_error_rows: 0,
                driven_agg_calls: 40,
                driven_who_calls: 40,
                ktot_gap: Some(0),
                capture_tgid: 4242,
            },
            boundary: Vec::new(),
            pre_stamp_ns: 9_000,
            terminal_rows: vec![terminal_row(7, 4242, 32)],
            terminal_ns: 9_000,
            started_ns: 1_000,
            consistency: SnapshotConsistency::Unproven,
            terminal: ApiSessionTerminal {
                state: ApiTerminalState::Failed,
                stop_reason: Some(reason),
                ended_ns: 9_000,
            },
        })
        .expect("gate R3 session assembles")
    }

    /// Seeds a refusal-shaped bundle (session + readiness + timing +
    /// verdict, no renders) around one caller-chosen session, timing
    /// record, and verdict text.
    fn seed_bundle_with_session(
        rundir: &Path,
        session: &ApiReturnSession,
        timing: &BootTiming,
        service_text: &str,
    ) {
        std::fs::create_dir_all(rundir).expect("mkdir");
        let bytes = session.to_json_bytes().expect("encodes");
        let readiness = extract_readiness_json(&bytes).expect("extracts");
        std::fs::write(rundir.join(BOOT_FILE_SESSION), &bytes).expect("write");
        std::fs::write(rundir.join(BOOT_FILE_READINESS), &readiness).expect("write");
        std::fs::write(rundir.join(BOOT_FILE_TIMING), render_timing(timing)).expect("write");
        std::fs::write(rundir.join(BOOT_FILE_SERVICE_RESULT), service_text).expect("write");
    }

    /// The honest null-total timing beside a refusal session (gate
    /// never declared live): satisfies the total-equality gate.
    fn refusal_timing() -> BootTiming {
        BootTiming {
            started_ns: Some(1_000),
            live_since_ns: None,
            exec_to_live_ms: None,
        }
    }

    #[test]
    fn persist_refuses_symlinked_store_root_before_resolution() {
        // Fix 1(a): the autofs preflight is lexical-only, while the
        // trust boundary supports symlinked roots — a symlinked store
        // root under autofs bypasses the prefix check, then the alias
        // check's `canonicalize` triggers the mount. Post-fix persist
        // refuses symlink components in the store path BEFORE any
        // resolution (lstat-only walk — triggers nothing).
        let scratch = kryprobe_testkit::TempDir::named("boot-autolink").expect("temp dir");
        let real = scratch.path().join("real");
        std::fs::create_dir(&real).expect("mkdir");
        std::os::unix::fs::symlink(&real, scratch.path().join("link")).expect("symlink");
        let layout = BootLayout {
            rundir: scratch.path().join("run").join(TEST_BOOT_ID),
            storedir: scratch.path().join("link").join(TEST_BOOT_ID),
            run_root: scratch.path().join("run"),
            store_root: scratch.path().join("link"),
            boot_id: TEST_BOOT_ID.to_owned(),
        };
        seed_refusal_bundle(&layout.rundir);
        // The RESOLVED store sits under an automount; the spelling
        // does not name it.
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                 2 1 0:44 / {} rw - autofs systemd-1 rw\n",
                real.display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(
            !layout.storedir.exists(),
            "refusal precedes any store resolution/creation"
        );
        assert!(
            !real.join(TEST_BOOT_ID).exists(),
            "nothing was created through the link"
        );
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("symlink"), "{err}");
    }

    #[test]
    fn persist_dotdot_store_path_under_autofs_refuses() {
        // Fix 1(a): a `..` spelling resolves under an automount while
        // no lexical ancestor names the mountpoint. Post-fix the
        // preflight walks the path (collapsing `..` against
        // verified-real components) and refuses.
        let scratch = kryprobe_testkit::TempDir::named("boot-autodot").expect("temp dir");
        std::fs::create_dir_all(scratch.path().join("sub")).expect("mkdir");
        let layout = BootLayout {
            rundir: scratch.path().join("run").join(TEST_BOOT_ID),
            storedir: scratch.path().join("sub/../store").join(TEST_BOOT_ID),
            run_root: scratch.path().join("run"),
            store_root: scratch.path().join("sub/../store"),
            boot_id: TEST_BOOT_ID.to_owned(),
        };
        seed_refusal_bundle(&layout.rundir);
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                 2 1 0:44 / {} rw - autofs systemd-1 rw\n",
                scratch.path().join("store").display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(
            !scratch.path().join("store").exists(),
            "refusal precedes any store creation"
        );
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("automount"), "{err}");
    }

    #[test]
    fn persist_landing_note_reports_resolved_mount() {
        // Fix 1(b): the landing note attributed the SPELLED path, so a
        // `..` spelling reported the wrong mount (here `/`) beside the
        // real device. Post-fix the note reports the mount containing
        // the RESOLVED destination.
        let scratch = kryprobe_testkit::TempDir::named("boot-landres").expect("temp dir");
        std::fs::create_dir_all(scratch.path().join("sub")).expect("mkdir");
        let layout = BootLayout {
            rundir: scratch.path().join("run").join(TEST_BOOT_ID),
            storedir: scratch.path().join("sub/../store").join(TEST_BOOT_ID),
            run_root: scratch.path().join("run"),
            store_root: scratch.path().join("sub/../store"),
            boot_id: TEST_BOOT_ID.to_owned(),
        };
        seed_refusal_bundle(&layout.rundir);
        let store_mnt = scratch.path().join("store");
        // RR4 F3: the note binds by device identity — the store row
        // carries the scratch device.
        let real = scratch_device(scratch.path());
        let root_dev = if real == "8:1" { "8:7" } else { "8:1" };
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 {root_dev} / / rw - ext4 /dev/sda1 rw\n\
                 2 1 {real} / {} rw - ext4 /dev/sda2 rw\n",
                store_mnt.display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let err = String::from_utf8_lossy(&stderr);
        assert!(
            err.contains(&format!("at mount {} (ext4)", store_mnt.display())),
            "the note names the mount containing the resolved destination: {err}"
        );
    }

    #[test]
    fn persist_synth_r3_with_non_timeout_result_refuses() {
        // Fix 2(a): a synthesized R3 receipt paired with
        // `SERVICE_RESULT=exit-code` and `SYNTHESIZED=1` passed,
        // though finalize emits synthesized R3 only for `timeout`
        // (`synthesize_reason` gates on it). Post-fix synth=1 + R3 +
        // non-`timeout` refuses.
        let scratch = kryprobe_testkit::TempDir::named("boot-r3exit").expect("temp dir");
        let layout = seed_synthesized_bundle(scratch.path(), "r3", &timeout_service());
        std::fs::write(
            layout.rundir.join(BOOT_FILE_SERVICE_RESULT),
            render_service_result(&exit_service("1"), true),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains(BOOT_FILE_SERVICE_RESULT), "{err}");
    }

    #[test]
    fn persist_synth_r7_success_shape_refuses() {
        // Fix 2(b): the fix-4 "stopped" row (success + `SYNTHESIZED=1`
        // beside a synthesized exact-R7) was seeded finalize-only —
        // but capture can never exit 0 sessionless in production boot
        // (the stop source exists only for unbounded runs, and boot
        // capture is always bounded), so finalize never synthesizes
        // under a `success` verdict. Post-fix synth=1 + success
        // refuses on every row, including synthesized exact-R7 —
        // EXCEPT an honest requested stop (`success`/`killed`/
        // `HUP|INT|TERM|PIPE` + exact-R7 + tgid 0, pinned separately —
        // RR4 F2, widened to the Table 7 set by RR5 F2). The upheld
        // `success`/`exited`/`0` flip refuses here.
        let scratch = kryprobe_testkit::TempDir::named("boot-r7success2").expect("temp dir");
        let layout = seed_synthesized_bundle(
            scratch.path(),
            "stopped",
            &ServiceResult {
                result: "success".to_owned(),
                code: "exited".to_owned(),
                status: "0".to_owned(),
            },
        );
        let service =
            std::fs::read_to_string(layout.rundir.join(BOOT_FILE_SERVICE_RESULT)).expect("read");
        assert!(service.contains("SYNTHESIZED=1"), "{service}");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains(BOOT_FILE_SERVICE_RESULT), "{err}");
    }

    #[test]
    fn persist_gate_r7_success_synth_refuses() {
        // Fix 2(b): a GATE-decided exact-R7 (real capture TGID in the
        // session bytes) passed beside `success` + `SYNTHESIZED=1`,
        // though finalize writes `SYNTHESIZED=0` beside every emitted
        // session. Post-fix gate provenance + synth=1 refuses.
        let scratch = kryprobe_testkit::TempDir::named("boot-gater7").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_bundle_with_session(
            &layout.rundir,
            &gate_r7_session_doc(),
            &refusal_timing(),
            &render_service_result(
                &ServiceResult {
                    result: "success".to_owned(),
                    code: "exited".to_owned(),
                    status: "0".to_owned(),
                },
                true,
            ),
        );
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
    }

    #[test]
    fn persist_gate_r7_timeout_synth_refuses() {
        // Fix 2(b) tightening: gate provenance + `SYNTHESIZED=1`
        // refuses under EVERY result (an emitted session always pairs
        // with `SYNTHESIZED=0`) — including `timeout`.
        let scratch = kryprobe_testkit::TempDir::named("boot-gater7t").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_bundle_with_session(
            &layout.rundir,
            &gate_r7_session_doc(),
            &refusal_timing(),
            &render_service_result(&timeout_service(), true),
        );
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
    }

    #[test]
    fn persist_genuine_gate_r3_without_synth_passes() {
        // Fix 2(c) preservation: a genuine gate-decided R3 (real
        // capture TGID) with `SYNTHESIZED=0` persists — the gate
        // itself decides R3 (silence, post-deadline 32).
        let scratch = kryprobe_testkit::TempDir::named("boot-gater3ok").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_bundle_with_session(
            &layout.rundir,
            &gate_r3_session_doc(),
            &refusal_timing(),
            &render_service_result(&exit_service("4"), false),
        );
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    }

    #[test]
    fn persist_genuine_gate_r7_without_synth_passes() {
        // Fix 2(c) preservation: a genuine gate-decided exact-R7
        // (incoherent coverage, real capture TGID) with
        // `SYNTHESIZED=0` persists.
        let scratch = kryprobe_testkit::TempDir::named("boot-gater7ok").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_bundle_with_session(
            &layout.rundir,
            &gate_r7_session_doc(),
            &refusal_timing(),
            &render_service_result(&exit_service("4"), false),
        );
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    }

    #[test]
    fn persist_synth_r7_typed_shape_passes() {
        // Fix 2 preservation: the legitimate synthesized-R7 row — a
        // typed pre-gate error (real producer: finalize with an
        // `exit-code` verdict over a sessionless rundir) pairs
        // synthesis provenance with `SYNTHESIZED=1` under a
        // non-`success` result.
        let scratch = kryprobe_testkit::TempDir::named("boot-r7typed").expect("temp dir");
        let layout = seed_synthesized_bundle(scratch.path(), "typed", &exit_service("4"));
        let service =
            std::fs::read_to_string(layout.rundir.join(BOOT_FILE_SERVICE_RESULT)).expect("read");
        assert!(service.contains("SYNTHESIZED=1"), "{service}");
        let session = ApiReturnSession::from_bytes(
            &std::fs::read(layout.rundir.join(BOOT_FILE_SESSION)).expect("read"),
        )
        .expect("replays");
        assert_eq!(
            session.readiness.failure_reason.as_deref(),
            Some(BOOT_SYNTH_UNOBSERVED)
        );
        assert_eq!(session.readiness.capture_tgid, 0);
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    }

    #[test]
    fn persist_mismatched_total_refuses() {
        // Fix 3: the gate checked measurability, not value — a
        // `1_000`/`5_000` stamp pair (implying `0` ms) beside a
        // claimed `30001` ms passed and got hashed. Post-fix the
        // parsed total must EQUAL `exec_total_ms(start, live)` —
        // exact equality (both producers share the helper, so honest
        // records agree by construction).
        let scratch = kryprobe_testkit::TempDir::named("boot-badtotal").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_live_bundle(&layout.rundir);
        std::fs::write(
            layout.rundir.join(BOOT_FILE_TIMING),
            render_timing(&BootTiming {
                started_ns: Some(1_000),
                live_since_ns: Some(5_000),
                exec_to_live_ms: Some(30_001),
            }),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains(BOOT_FILE_TIMING), "{err}");
    }

    #[test]
    fn capture_honors_induction_stall() {
        // Fix 4(a): the induction-only pre-READY stall fires after the
        // t0 stamp write and before the gate wait, loudly. (The
        // 50 ms value keeps the suite fast; the recipe's 30 s value
        // rides the handoff pin.)
        let scratch = kryprobe_testkit::TempDir::named("boot-stall").expect("temp dir");
        let mut cfg = capture_cfg(scratch.path(), TEST_BOOT_ID);
        cfg.started_ns = 1_000;
        cfg.induction_stall_ms = Some(50);
        let mut stderr = Vec::new();
        let mut receipt = live_gate_receipt();
        receipt.live_since_ns = Some(5_000);
        let mut outcome = live_outcome();
        outcome.canary_receipt = Some(receipt.clone());
        let start = std::time::Instant::now();
        let code = run_boot_capture_with(&cfg, |_| Ok((outcome, Some(receipt))), &mut stderr);
        let elapsed = start.elapsed();
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(
            elapsed >= std::time::Duration::from_millis(50),
            "the stall actually stalls: {elapsed:?}"
        );
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("induction stall"), "{err}");
        assert!(
            cfg.layout.rundir.join(BOOT_FILE_SESSION).is_file(),
            "capture runs after the stall"
        );
        assert!(
            cfg.layout.rundir.join(BOOT_FILE_STARTED).is_file(),
            "the t0 stamp precedes the stall"
        );
    }

    #[test]
    fn persist_relative_store_root_under_autofs_refuses() {
        // Fix 1(a): a RELATIVE store root never meets the absolute
        // mountpoints, so an automount at the resolved location is
        // missed. Post-fix the preflight absolutizes against the
        // working directory first (the injected-CWD seam keeps the
        // test parallel-safe — no process-CWD games).
        let scratch = kryprobe_testkit::TempDir::named("boot-autorel").expect("temp dir");
        let layout = BootLayout {
            rundir: scratch.path().join("run").join(TEST_BOOT_ID),
            storedir: PathBuf::from("rel-store").join(TEST_BOOT_ID),
            run_root: scratch.path().join("run"),
            store_root: PathBuf::from("rel-store"),
            boot_id: TEST_BOOT_ID.to_owned(),
        };
        seed_refusal_bundle(&layout.rundir);
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                 2 1 0:44 / {} rw - autofs systemd-1 rw\n",
                scratch.path().join("rel-store").display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo_and_cwd(
            &layout,
            &mut stderr,
            &fixture,
            scratch.path(),
            Some(1),
        );
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(
            !scratch.path().join("rel-store").exists(),
            "refusal precedes any store creation"
        );
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("automount"), "{err}");
    }

    #[test]
    fn persist_relative_landing_note_reports_resolved_mount() {
        // Fix 1(b): the relative-spelling half — a relative store
        // resolves under a staged mount, and the note must name that
        // mount (pre-fix the spelled-relative path matched nothing).
        let scratch = kryprobe_testkit::TempDir::named("boot-landrel").expect("temp dir");
        let layout = BootLayout {
            rundir: scratch.path().join("run").join(TEST_BOOT_ID),
            storedir: PathBuf::from("rel-store").join(TEST_BOOT_ID),
            run_root: scratch.path().join("run"),
            store_root: PathBuf::from("rel-store"),
            boot_id: TEST_BOOT_ID.to_owned(),
        };
        seed_refusal_bundle(&layout.rundir);
        let store_mnt = scratch.path().join("rel-store");
        // RR4 F3: the note binds by device identity — the store row
        // carries the scratch device.
        let real = scratch_device(scratch.path());
        let root_dev = if real == "8:1" { "8:7" } else { "8:1" };
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 {root_dev} / / rw - ext4 /dev/sda1 rw\n\
                 2 1 {real} / {} rw - ext4 /dev/sda2 rw\n",
                store_mnt.display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo_and_cwd(
            &layout,
            &mut stderr,
            &fixture,
            scratch.path(),
            Some(1),
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let err = String::from_utf8_lossy(&stderr);
        assert!(
            err.contains(&format!("at mount {} (ext4)", store_mnt.display())),
            "the note names the mount containing the resolved destination: {err}"
        );
    }

    #[test]
    fn normalize_store_path_walks_without_resolving() {
        // Fix 1(a) units: relative absolutizes against the CWD, `.`
        // drops, `..` collapses against verified-real components, a
        // missing tail stays literal, and any symlink — root, middle,
        // or leaf — refuses. (Arrives with the implementation — the
        // seam is new — and is mutant-demonstrated, fix-4 precedent.)
        let scratch = kryprobe_testkit::TempDir::named("boot-norm").expect("temp dir");
        let base = scratch.path();
        std::fs::create_dir_all(base.join("sub")).expect("mkdir");
        std::os::unix::fs::symlink(base.join("sub"), base.join("link")).expect("symlink");
        // Relative absolutizes; missing tail stays literal.
        assert_eq!(
            normalize_store_path(Path::new("rel/store/x"), base).expect("normalizes"),
            base.join("rel/store/x"),
        );
        // `.` drops, `..` collapses.
        assert_eq!(
            normalize_store_path(&base.join("sub/./../store/x"), base).expect("normalizes"),
            base.join("store/x"),
        );
        // `..` past a symlink still refuses (the walk meets the link
        // before any collapse question).
        assert!(
            normalize_store_path(&base.join("link/../store/x"), base)
                .expect_err("symlink refuses")
                .contains("symlink"),
        );
        // A symlinked leaf refuses too.
        assert!(
            normalize_store_path(&base.join("link"), base)
                .expect_err("leaf symlink refuses")
                .contains("symlink"),
        );
        // A clean absolute path round-trips.
        assert_eq!(
            normalize_store_path(&base.join("sub/x"), base).expect("normalizes"),
            base.join("sub/x"),
        );
    }

    #[test]
    fn canonical_store_path_under_autofs_is_a_violation() {
        // Fix 1(c) structural pin: the post-create re-check is
        // `autofs_prefix_violation` over the CANONICAL path — a
        // mid-leg redirect landing under an automount refuses. (A
        // mid-leg swap is unstageable deterministically end-to-end, so
        // the pin holds the helper's verdict fixed; the leg calls it
        // over the canonicalized storedir after every create.)
        let mounts = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 0:44 / /mnt/auto rw - autofs systemd-1 rw\n",
        );
        assert!(
            autofs_prefix_violation(&mounts, Path::new("/mnt/auto/redirected"), Some(1)).is_some(),
            "a canonical path under autofs refuses"
        );
        assert!(
            autofs_prefix_violation(&mounts, Path::new("/var/lib/kryprobe/boot"), Some(1))
                .is_none(),
            "a clean canonical path passes"
        );
    }

    #[test]
    fn induction_stall_value_table() {
        // Fix 4(a): strict digits, 1..=BOOT_STALL_MAX_MS — zero,
        // blanks, signs, over-cap, and overflow all refuse (a
        // malformed stall must fail the leg, never silently unstall
        // it). Pure-fn table — arrives with the implementation.
        assert_eq!(parse_induction_stall_ms("50"), Some(50));
        assert_eq!(parse_induction_stall_ms("30000"), Some(30_000));
        assert_eq!(
            parse_induction_stall_ms(&BOOT_STALL_MAX_MS.to_string()),
            Some(BOOT_STALL_MAX_MS)
        );
        for bad in [
            "",
            "0",
            "-5",
            "+50",
            "50 ",
            " 50",
            "5x",
            "0x32",
            "3600001",
            "99999999999999999999999",
        ] {
            assert_eq!(parse_induction_stall_ms(bad), None, "{bad:?} refuses");
        }
    }

    /// The scratch filesystem's real `major:minor` device identity,
    /// via the production splitter (pinned by its own known-vector
    /// test in the privilege crate), so fixtures can carry the true
    /// device.
    fn scratch_device(scratch: &Path) -> String {
        let dev = std::fs::metadata(scratch).expect("stat").dev();
        let (major, minor) = kryprobe_privilege::host::device_major_minor(dev);
        format!("{major}:{minor}")
    }

    #[test]
    fn persist_dotdot_over_automount_checks_normalized_before_first_stat() {
        // RR4 F1 (order): `/srv/hop/../auto/<boot-id>` — the raw check
        // misses the spelling, then the component walk stats THROUGH
        // the automount before the normalized check runs. Order pin:
        // `hop` is a SYMLINK here — if the walk ran first, its symlink
        // error would win; post-fix the NORMALIZED autofs check fires
        // before any stat, so the refusal names the automount.
        let scratch = kryprobe_testkit::TempDir::named("boot-autoord").expect("temp dir");
        let real = scratch.path().join("real");
        std::fs::create_dir(&real).expect("mkdir");
        std::os::unix::fs::symlink(&real, scratch.path().join("hop")).expect("symlink");
        let layout = BootLayout {
            rundir: scratch.path().join("run").join(TEST_BOOT_ID),
            storedir: scratch.path().join("hop/../auto").join(TEST_BOOT_ID),
            run_root: scratch.path().join("run"),
            store_root: scratch.path().join("hop/../auto"),
            boot_id: TEST_BOOT_ID.to_owned(),
        };
        seed_refusal_bundle(&layout.rundir);
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                 2 1 0:44 / {} rw - autofs systemd-1 rw\n",
                scratch.path().join("auto").display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(
            !scratch.path().join("auto").exists(),
            "refusal precedes any store creation"
        );
        let err = String::from_utf8_lossy(&stderr);
        assert!(
            err.contains("crosses automount at"),
            "the normalized check fires before the walk's first stat: {err}"
        );
        assert!(
            !err.contains("symlink"),
            "the walk never runs, so its symlink error cannot win: {err}"
        );
    }

    #[test]
    fn persist_transient_walk_prefix_under_autofs_refuses() {
        // RR4 F1 (transient): a mid-walk-only prefix under a DIFFERENT
        // autofs (`<s>/x/../c/../store/<id>` normalizes to
        // `<s>/store/<id>` — neither the raw ancestors nor the
        // normalized spelling name `<s>/c`, but the walk stats it).
        // Post-fix every lexical walk prefix checks before the first
        // stat, so this refuses; pre-fix the walk stats through the
        // mount and persist succeeds.
        let scratch = kryprobe_testkit::TempDir::named("boot-autotrans").expect("temp dir");
        std::fs::create_dir_all(scratch.path().join("x")).expect("mkdir");
        let layout = BootLayout {
            rundir: scratch.path().join("run").join(TEST_BOOT_ID),
            storedir: scratch.path().join("x/../c/../store").join(TEST_BOOT_ID),
            run_root: scratch.path().join("run"),
            store_root: scratch.path().join("x/../c/../store"),
            boot_id: TEST_BOOT_ID.to_owned(),
        };
        seed_refusal_bundle(&layout.rundir);
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                 2 1 0:44 / {} rw - autofs systemd-1 rw\n",
                scratch.path().join("c").display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(
            !scratch.path().join("store").exists(),
            "refusal precedes any store creation"
        );
        let err = String::from_utf8_lossy(&stderr);
        assert!(err.contains("automount"), "{err}");
    }

    #[test]
    fn persist_symlink_leftover_is_flagged_without_traversal() {
        // RR4 F1 (leftovers): the leftovers check's `is_file()` FOLLOWS
        // a planted symlink into an automount. Post-fix the check uses
        // `symlink_metadata` (never follows): a DANGLING symlink
        // leftover is still flagged (following it would read absent),
        // without touching its target.
        let scratch = kryprobe_testkit::TempDir::named("boot-leftlink").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        std::fs::create_dir_all(&layout.storedir).expect("mkdir");
        let target = scratch.path().join("auto-shadow").join("victim");
        std::os::unix::fs::symlink(&target, layout.storedir.join(BOOT_FILE_REPORT_TXT))
            .expect("symlink");
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                 2 1 0:44 / {} rw - autofs systemd-1 rw\n",
                scratch.path().join("auto-shadow").display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        assert!(!target.exists(), "the leftover target is never traversed");
        let err = String::from_utf8_lossy(&stderr);
        assert!(
            err.contains("uncertified leftovers") && err.contains(BOOT_FILE_REPORT_TXT),
            "a symlink leftover is flagged without traversal: {err}"
        );
    }

    #[test]
    fn persist_honest_killed_term_synth_r7_passes() {
        // RR4 F2: a clean requested stop (SIGTERM — the `KillSignal=`
        // default) after READY but before `session.json` exists runs
        // finalize with `success/killed/TERM` (systemd.exec Table 7)
        // beside an exact-R7 synthesis (tgid 0, `SYNTHESIZED=1`) — the
        // bundle is seeded through the real finalize leg, end to end.
        // Post-fix that honest receipt persists; the blanket success
        // arm refused it.
        let scratch = kryprobe_testkit::TempDir::named("boot-r7kill").expect("temp dir");
        let layout = seed_synthesized_bundle(
            scratch.path(),
            "stopped",
            &ServiceResult {
                result: "success".to_owned(),
                code: "killed".to_owned(),
                status: "TERM".to_owned(),
            },
        );
        let service =
            std::fs::read_to_string(layout.rundir.join(BOOT_FILE_SERVICE_RESULT)).expect("read");
        assert!(service.contains("SYNTHESIZED=1"), "{service}");
        let session = ApiReturnSession::from_bytes(
            &std::fs::read(layout.rundir.join(BOOT_FILE_SESSION)).expect("read"),
        )
        .expect("replays");
        assert_eq!(
            session.readiness.failure_reason.as_deref(),
            Some(BOOT_SYNTH_UNOBSERVED)
        );
        assert_eq!(session.readiness.capture_tgid, 0);
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    }

    /// Seeds an honest requested-stop bundle through the real finalize
    /// leg with `success`/`killed`/`status` and asserts it persists
    /// (RR5 F2: systemd.exec Table 7 admits HUP/INT/TERM/PIPE as clean
    /// `success`+`killed` statuses, and signals may come from outside
    /// systemd — an external SIGHUP bypasses the `KillSignal=` SIGTERM
    /// default yet still rides an honest `success`).
    fn persist_honest_killed_signal(tag: &str, dir: &str, status: &str) {
        let scratch = kryprobe_testkit::TempDir::named(tag).expect("temp dir");
        let layout = seed_synthesized_bundle(
            scratch.path(),
            dir,
            &ServiceResult {
                result: "success".to_owned(),
                code: "killed".to_owned(),
                status: status.to_owned(),
            },
        );
        let service =
            std::fs::read_to_string(layout.rundir.join(BOOT_FILE_SERVICE_RESULT)).expect("read");
        assert!(service.contains("SYNTHESIZED=1"), "{service}");
        let session = ApiReturnSession::from_bytes(
            &std::fs::read(layout.rundir.join(BOOT_FILE_SESSION)).expect("read"),
        )
        .expect("replays");
        assert_eq!(
            session.readiness.failure_reason.as_deref(),
            Some(BOOT_SYNTH_UNOBSERVED)
        );
        assert_eq!(session.readiness.capture_tgid, 0);
        let mut stderr = Vec::new();
        let code = run_boot_persist(&layout, &mut stderr);
        assert_eq!(
            code,
            0,
            "success/killed/{status} + exact-R7 + tgid 0 persists: {}",
            String::from_utf8_lossy(&stderr)
        );
    }

    #[test]
    fn persist_honest_killed_hup_synth_r7_passes() {
        // RR5 F2 row: an honest `success`/`killed`/`HUP` receipt (e.g.
        // an external SIGHUP after READY, before the session exists)
        // persists; the TERM-only admission refused it.
        persist_honest_killed_signal("boot-r7hup", "stopped", "HUP");
    }

    #[test]
    fn persist_honest_killed_int_synth_r7_passes() {
        // RR5 F2 row: `success`/`killed`/`INT` persists.
        persist_honest_killed_signal("boot-r7int", "stopped", "INT");
    }

    #[test]
    fn persist_honest_killed_pipe_synth_r7_passes() {
        // RR5 F2 row: `success`/`killed`/`PIPE` persists.
        persist_honest_killed_signal("boot-r7pipe", "stopped", "PIPE");
    }

    #[test]
    fn persist_success_synth_neighbor_tuples_refuse() {
        // RR4 F2 + RR5 F2 tightening: the honest-stop admission is
        // EXACTLY the Table 7 tuples `success/killed/HUP|INT|TERM|PIPE`
        // beside exact-R7 + tgid 0 — every neighbor (each tuple field
        // varied, each session class varied) still refuses. HUP/INT/
        // PIPE moved to the pass pins (they are honest rows now); KILL
        // + SEGV refuse here (Table 7 never pairs them with `success`).
        // (All refuse pre-fix too via the blanket arm — the M2 mutant
        // demonstrates these pins.)
        let scratch = kryprobe_testkit::TempDir::named("boot-r7neigh").expect("temp dir");
        // Tuple neighbors over the honest synth-R7 session.
        for (index, (code, status)) in [
            ("killed", "KILL"),
            ("killed", "SEGV"),
            ("killed", "15"),
            ("killed", "term"),
            ("dumped", "TERM"),
            ("exited", "TERM"),
        ]
        .iter()
        .enumerate()
        {
            let layout = seed_synthesized_bundle(
                scratch.path(),
                &format!("tuple{index}"),
                &ServiceResult {
                    result: "success".to_owned(),
                    code: code.to_string(),
                    status: status.to_string(),
                },
            );
            let mut stderr = Vec::new();
            let exit = run_boot_persist(&layout, &mut stderr);
            assert_eq!(
                exit,
                1,
                "success/{code}/{status} + synth refuses: {}",
                String::from_utf8_lossy(&stderr)
            );
            assert!(!layout.storedir.join(BOOT_FILE_SHA256SUMS).exists());
        }
        let honest = || ServiceResult {
            result: "success".to_owned(),
            code: "killed".to_owned(),
            status: "TERM".to_owned(),
        };
        // Session neighbors under the honest tuple: gate provenance,
        // an R3 synthesis, and a live session all refuse.
        let gate = test_layout(&scratch.path().join("gate"), TEST_BOOT_ID);
        seed_bundle_with_session(
            &gate.rundir,
            &gate_r7_session_doc(),
            &refusal_timing(),
            &render_service_result(&honest(), true),
        );
        let mut stderr = Vec::new();
        assert_eq!(
            run_boot_persist(&gate, &mut stderr),
            1,
            "gate tgid + honest tuple refuses: {}",
            String::from_utf8_lossy(&stderr)
        );
        let r3 = seed_synthesized_bundle(scratch.path(), "r3n", &timeout_service());
        std::fs::write(
            r3.rundir.join(BOOT_FILE_SERVICE_RESULT),
            render_service_result(&honest(), true),
        )
        .expect("write");
        let mut stderr = Vec::new();
        assert_eq!(
            run_boot_persist(&r3, &mut stderr),
            1,
            "synth R3 + honest tuple refuses: {}",
            String::from_utf8_lossy(&stderr)
        );
        let live = test_layout(&scratch.path().join("live"), TEST_BOOT_ID);
        seed_live_bundle(&live.rundir);
        std::fs::write(
            live.rundir.join(BOOT_FILE_SERVICE_RESULT),
            render_service_result(&honest(), true),
        )
        .expect("write");
        let mut stderr = Vec::new();
        assert_eq!(
            run_boot_persist(&live, &mut stderr),
            1,
            "live + honest tuple + synth refuses: {}",
            String::from_utf8_lossy(&stderr)
        );
    }

    #[test]
    fn persist_landing_note_selects_device_matching_mount() {
        // RR4 F3: with the lower filesystem's child mount HIDDEN by an
        // upper overmount, longest-prefix picks the hidden child while
        // `st_dev` comes from the upper fs. Post-fix the note binds by
        // DEVICE IDENTITY: the upper row carries the scratch device, so
        // the note names the upper — never the hidden child.
        let scratch = kryprobe_testkit::TempDir::named("boot-devbind").expect("temp dir");
        let store = scratch.path().join("store");
        let layout = BootLayout {
            rundir: scratch.path().join("run").join(TEST_BOOT_ID),
            storedir: store.join("boot").join(TEST_BOOT_ID),
            run_root: scratch.path().join("run"),
            store_root: store.join("boot"),
            boot_id: TEST_BOOT_ID.to_owned(),
        };
        seed_refusal_bundle(&layout.rundir);
        let real = scratch_device(scratch.path());
        let hidden_dev = if real == "8:99" { "8:98" } else { "8:99" };
        let root_dev = if real == "8:1" { "8:7" } else { "8:1" };
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 {root_dev} / / rw - ext4 /dev/sda1 rw\n\
                 2 1 {hidden_dev} / {} rw - ext4 /dev/sda9 rw\n\
                 3 1 {real} / {} rw - ext4 /dev/sda2 rw\n",
                store.join("boot").display(),
                store.display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let err = String::from_utf8_lossy(&stderr);
        assert!(
            err.contains(&format!("at mount {} (ext4)", store.display())),
            "the note names the device-matching upper mount: {err}"
        );
        assert!(
            !err.contains(&format!("at mount {}", store.join("boot").display())),
            "the hidden child is never named: {err}"
        );
    }

    #[test]
    fn persist_landing_note_degrades_loudly_without_device_match() {
        // RR4 F3 (nomatch): when NO table mount's device equals the
        // storedir's `st_dev`, post-fix the note says so loudly and
        // prints no mount pair (longest-prefix would certify a mount
        // the bytes never touched).
        let scratch = kryprobe_testkit::TempDir::named("boot-devnone").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        let real = scratch_device(scratch.path());
        let root_dev = if real == "8:1" { "8:7" } else { "8:1" };
        let store_dev = if real == "8:2" { "8:8" } else { "8:2" };
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 {root_dev} / / rw - ext4 /dev/sda1 rw\n\
                 2 1 {store_dev} / {} rw - ext4 /dev/sda2 rw\n",
                scratch.path().join("store").display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let err = String::from_utf8_lossy(&stderr);
        assert!(
            err.contains("matches no mount in the table"),
            "the note degrades loudly: {err}"
        );
        assert!(
            !err.contains("at mount"),
            "no mismatched pair is printed: {err}"
        );
    }

    #[test]
    fn persist_landing_note_names_corrupt_table_on_duplicate_ids() {
        // Tier-1 fix7 finding 3 (coverage), RR10 minor message: the
        // corruption stderr note executes at persist level — a
        // duplicate-ID table degrades loudly with an honest
        // duplicate-IDs message (never "several mounts") and no mount
        // pair, mirroring the nomatch pin above.
        let scratch = kryprobe_testkit::TempDir::named("boot-devamb").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        let real = scratch_device(scratch.path());
        let root_dev = if real == "8:1" { "8:7" } else { "8:1" };
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 {root_dev} / / rw - ext4 /dev/sda1 rw\n\
                 2 1 {real} / {} rw - ext4 /dev/sda2 rw\n\
                 2 1 {real} / {} rw - ext4 /dev/sda2 rw\n",
                scratch.path().join("store").display(),
                scratch.path().join("store").display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let err = String::from_utf8_lossy(&stderr);
        assert!(
            err.contains("duplicate mount IDs"),
            "the note names the corruption honestly: {err}"
        );
        assert!(
            !err.contains("several mounts"),
            "a duplicate-ID table is never several mounts: {err}"
        );
        assert!(!err.contains("at mount"), "no mount pair is printed: {err}");
    }

    #[test]
    fn persist_landing_note_selects_visible_mount_under_same_device_overmount() {
        // RR5 F1: a child mount at `<store>/boot` plus a SAME-filesystem
        // bind over `<store>` — both rows share the scratch device, and
        // the storedir's `st_dev` matches both, so device identity
        // alone cannot tell them apart. Post-fix the note resolves by
        // mount ancestry and names the VISIBLE upper; device-only
        // longest-prefix names the hidden child. Both rows are children
        // of `/` (id 1): the child was attached while `<store>` was a
        // plain dir on `/`, and the overmount attached beside it.
        let scratch = kryprobe_testkit::TempDir::named("boot-samedev").expect("temp dir");
        let store = scratch.path().join("store");
        let layout = BootLayout {
            rundir: scratch.path().join("run").join(TEST_BOOT_ID),
            storedir: store.join("boot").join(TEST_BOOT_ID),
            run_root: scratch.path().join("run"),
            store_root: store.join("boot"),
            boot_id: TEST_BOOT_ID.to_owned(),
        };
        seed_refusal_bundle(&layout.rundir);
        let real = scratch_device(scratch.path());
        let root_dev = if real == "8:1" { "8:7" } else { "8:1" };
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 {root_dev} / / rw - ext4 /dev/sda1 rw\n\
                 2 1 {real} / {} rw - ext4 /dev/sda2 rw\n\
                 3 1 {real} / {} rw - ext4 /dev/sda2 rw\n",
                store.join("boot").display(),
                store.display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let err = String::from_utf8_lossy(&stderr);
        assert!(
            err.contains(&format!("at mount {} (ext4)", store.display())),
            "the note names the visible upper mount: {err}"
        );
        assert!(
            !err.contains(&format!("at mount {}", store.join("boot").display())),
            "the hidden same-device child is never named: {err}"
        );
    }

    #[test]
    fn mount_ancestry_resolves_same_device_overmount() {
        // RR5 F1 unit: both covering rows share the device, so the
        // longest covering mountpoint is the HIDDEN child — ancestry
        // (the upper is no ancestor of the child, so the child belongs
        // to the hidden tree) names the upper.
        let mounts = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 8:2 / /srv/store/boot rw - ext4 /dev/sda2 rw\n\
             3 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n",
        );
        assert_eq!(
            device_covering_mount(&mounts, Path::new("/srv/store/boot/x"), "8:2", Some(1))
                .expect("device match")
                .mountpoint,
            PathBuf::from("/srv/store"),
            "the visible upper wins over the hidden same-device child"
        );
    }

    #[test]
    fn stacked_mount_names_topmost_regardless_of_table_order() {
        // RR5 F1 unit: same-location stacking resolves by ancestry (the
        // new mount's parent is the previous mount at that location —
        // mountinfo(5)), never by table order: the top-most row sorts
        // FIRST here, so longest-prefix-plus-order would name the
        // hidden lower row.
        let mounts = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             4 2 8:2 / /srv/store rw - xfs /dev/sda2 rw\n\
             2 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n",
        );
        assert_eq!(
            device_covering_mount(&mounts, Path::new("/srv/store/x"), "8:2", Some(1))
                .expect("device match")
                .fstype,
            "xfs",
            "the top-most stacked mount wins whatever the table order"
        );
    }

    #[test]
    fn visible_child_is_not_shadowed_by_its_parent() {
        // RR5 F1 guard: a child mounted AFTER (hence INTO) the upper —
        // the upper IS the child's parent — stays visible, so the note
        // keeps naming the deeper child. Green before and after (a
        // longest-prefix accident pre-fix); it pins rule (b) against a
        // naive always-prefer-the-ancestor implementation.
        let mounts = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             3 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n\
             4 3 8:2 /sub /srv/store/boot rw - ext4 /dev/sda2 rw\n",
        );
        assert_eq!(
            device_covering_mount(&mounts, Path::new("/srv/store/boot/x"), "8:2", Some(1))
                .expect("device match")
                .mountpoint,
            PathBuf::from("/srv/store/boot"),
            "a child of the upper stays visible"
        );
    }

    #[test]
    fn mountinfo_parser_carries_mount_and_parent_ids() {
        // RR5 F1 seam: the parser carries mount ID + parent ID per row
        // (fields 1–2), and drops rows with malformed IDs — ancestry
        // over a half-parsed row could misattribute. Arrives with the
        // seam (the fields do not exist pre-fix, so the test cannot
        // compile there); the M1 mutant keeps the parser and is caught
        // by the ancestry pins instead.
        let mounts = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             xx 1 8:2 / /bad-id rw - ext4 /dev/sda2 rw\n\
             4 2 8:2 / /srv/store rw - xfs /dev/sda2 rw\n",
        );
        assert_eq!(mounts.len(), 2);
        assert_eq!((mounts[0].id, mounts[0].parent), (1, 1));
        assert_eq!((mounts[1].id, mounts[1].parent), (4, 2));
    }

    #[test]
    fn landing_attribution_refuses_ambiguous_tables() {
        // RR5 F1 fail-safe: duplicate mount IDs (documented unique —
        // duplicates prove a corrupt table — RR10 minor: its own
        // `CorruptTable` variant, never "several mounts") and stacking
        // the table cannot order (a row whose parent record is missing,
        // so neither same-location row provably descends from the
        // other — still `Ambiguous`) both refuse attribution instead of
        // guessing a mount.
        let dup = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n\
             2 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n",
        );
        assert_eq!(
            attribute_landing_mount(&dup, Path::new("/srv/store/x"), "8:2", Some(1)),
            LandingAttribution::CorruptTable,
        );
        assert!(
            device_covering_mount(&dup, Path::new("/srv/store/x"), "8:2", Some(1)).is_none(),
            "ambiguity collapses to no attribution"
        );
        let truncated = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             4 2 8:2 / /srv/store rw - xfs /dev/sda2 rw\n\
             5 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n",
        );
        assert_eq!(
            attribute_landing_mount(&truncated, Path::new("/srv/store/x"), "8:2", Some(1)),
            LandingAttribution::Ambiguous,
            "stacking with a missing parent record refuses the tie"
        );
    }

    #[test]
    fn landing_attribution_tie_degrades_regardless_of_row_order() {
        // Tier-1 fix7 finding 1: a deeper visible child plus an
        // unresolvable same-path pair must degrade in BOTH row orders
        // (pre-fix the child-first order attributed the child — a
        // child of a possibly-hidden mount — while pair-first
        // degraded). The child's parent record is missing
        // (chroot-truncated table), so no upper provably shadows it
        // and it stays visible; the pair shares a mountpoint with
        // mutually unprovable ancestry.
        let child_first = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             6 97 8:2 / /srv/store/boot rw - ext4 /dev/sda2 rw\n\
             7 98 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n\
             8 99 8:2 / /srv/store rw - xfs /dev/sda2 rw\n",
        );
        let pair_first = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             7 98 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n\
             8 99 8:2 / /srv/store rw - xfs /dev/sda2 rw\n\
             6 97 8:2 / /srv/store/boot rw - ext4 /dev/sda2 rw\n",
        );
        for (order, mounts) in [("child-first", &child_first), ("pair-first", &pair_first)] {
            assert_eq!(
                attribute_landing_mount(mounts, Path::new("/srv/store/boot/x"), "8:2", Some(1)),
                LandingAttribution::Ambiguous,
                "{order}: the unresolvable same-path tie must degrade"
            );
        }
    }

    #[test]
    fn reachable_mount_survives_hidden_prefix_shadow() {
        // RR6 F1: only VISIBLE mounts shadow. Mount 4 (upper, at /srv)
        // ancestor-hides mount 3 (at /srv/store), but 3's path still
        // prefixes mount 5's and 5's chain omits 3 — so a single-pass
        // filter lets the HIDDEN 3 shadow the reachable 5 and the
        // same-device note attributes `/srv` instead of mount 5. The
        // visibility fixpoint drops 3 (shadowed by the unshadowed 4)
        // while 5 — shadowed only by hidden 3 — survives. Both row
        // orders (the fixpoint is a set computation).
        let listed = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 8:1 / /srv rw - ext4 /dev/sda1 rw\n\
             3 2 8:1 / /srv/store rw - ext4 /dev/sda1 rw\n\
             4 2 8:2 / /srv rw - ext4 /dev/sda2 rw\n\
             5 4 8:2 / /srv/store/boot rw - ext4 /dev/sda2 rw\n",
        );
        let reversed = parse_mountinfo(
            "5 4 8:2 / /srv/store/boot rw - ext4 /dev/sda2 rw\n\
             4 2 8:2 / /srv rw - ext4 /dev/sda2 rw\n\
             3 2 8:1 / /srv/store rw - ext4 /dev/sda1 rw\n\
             2 1 8:1 / /srv rw - ext4 /dev/sda1 rw\n\
             1 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
        );
        for (order, mounts) in [("listed", &listed), ("reversed", &reversed)] {
            let mount =
                device_covering_mount(mounts, Path::new("/srv/store/boot/x"), "8:2", Some(1))
                    .unwrap_or_else(|| panic!("{order}: device match"));
            assert_eq!(mount.id, 5, "{order}: the reachable mount wins");
            assert_eq!(
                mount.mountpoint,
                PathBuf::from("/srv/store/boot"),
                "{order}: never the upper's /srv"
            );
        }
    }

    #[test]
    fn stacked_automount_survives_hidden_prefix_shadow() {
        // RR6 F1 + minor (b): the same predicate feeds the autofs gate
        // — with the automount AT mount 5, the hidden prefix 3 must not
        // suppress it at any prefix (else the stat walk could trigger
        // it). Both row orders.
        let listed = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 8:1 / /srv rw - ext4 /dev/sda1 rw\n\
             3 2 8:1 / /srv/store rw - ext4 /dev/sda1 rw\n\
             4 2 8:2 / /srv rw - ext4 /dev/sda2 rw\n\
             5 4 8:2 / /srv/store/boot rw - autofs systemd-1 rw\n",
        );
        let reversed = parse_mountinfo(
            "5 4 8:2 / /srv/store/boot rw - autofs systemd-1 rw\n\
             4 2 8:2 / /srv rw - ext4 /dev/sda2 rw\n\
             3 2 8:1 / /srv/store rw - ext4 /dev/sda1 rw\n\
             2 1 8:1 / /srv rw - ext4 /dev/sda1 rw\n\
             1 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
        );
        for (order, mounts) in [("listed", &listed), ("reversed", &reversed)] {
            assert!(
                autofs_prefix_violation(mounts, Path::new("/srv/store/boot/x"), Some(1)).is_some(),
                "{order}: the reachable automount must refuse"
            );
        }
    }

    #[test]
    fn out_of_view_root_parent_keeps_visible_attribution() {
        // RR6 F2: the same-device overmount with `/` carrying an
        // out-of-view parent (mountinfo(5) documents the shape for the
        // process root). The hidden child's chain stalls at the missing
        // record — but the target upper's parent (row 1) is VISITED, so
        // the upper provably lies off-chain and shadows the child. Both
        // row orders.
        let listed = parse_mountinfo(
            "1 97 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 8:2 / /srv/store/boot rw - ext4 /dev/sda2 rw\n\
             3 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n",
        );
        let reversed = parse_mountinfo(
            "3 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n\
             2 1 8:2 / /srv/store/boot rw - ext4 /dev/sda2 rw\n\
             1 97 8:1 / / rw - ext4 /dev/sda1 rw\n",
        );
        for (order, mounts) in [("listed", &listed), ("reversed", &reversed)] {
            let mount =
                device_covering_mount(mounts, Path::new("/srv/store/boot/x"), "8:2", Some(1))
                    .unwrap_or_else(|| panic!("{order}: device match"));
            assert_eq!(mount.id, 3, "{order}: the visible upper wins");
            assert_eq!(
                mount.mountpoint,
                PathBuf::from("/srv/store"),
                "{order}: never the hidden child"
            );
        }
    }

    #[test]
    fn persist_landing_note_selects_visible_mount_with_out_of_view_root_parent() {
        // RR6 F2 e2e: the Finding-2 shape through the production note —
        // same-device overmount, `/` with an out-of-view parent. The
        // note names the visible upper, never the hidden child.
        let scratch = kryprobe_testkit::TempDir::named("boot-chrootdev").expect("temp dir");
        let store = scratch.path().join("store");
        let layout = BootLayout {
            rundir: scratch.path().join("run").join(TEST_BOOT_ID),
            storedir: store.join("boot").join(TEST_BOOT_ID),
            run_root: scratch.path().join("run"),
            store_root: store.join("boot"),
            boot_id: TEST_BOOT_ID.to_owned(),
        };
        seed_refusal_bundle(&layout.rundir);
        let real = scratch_device(scratch.path());
        let root_dev = if real == "8:1" { "8:7" } else { "8:1" };
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 97 {root_dev} / / rw - ext4 /dev/sda1 rw\n\
                 2 1 {real} / {} rw - ext4 /dev/sda2 rw\n\
                 3 1 {real} / {} rw - ext4 /dev/sda2 rw\n",
                store.join("boot").display(),
                store.display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let err = String::from_utf8_lossy(&stderr);
        assert!(
            err.contains(&format!("at mount {} (ext4)", store.display())),
            "the note names the visible upper mount: {err}"
        );
        assert!(
            !err.contains(&format!("at mount {}", store.join("boot").display())),
            "the hidden same-device child is never named: {err}"
        );
    }

    #[test]
    fn doubly_missing_ancestry_stays_ambiguous() {
        // RR6 F2 guard (green pre/post): when the TARGET's parent is
        // ALSO missing, the bidirectional arm cannot fire and the
        // unresolvable same-location tie keeps the loud-degrade path —
        // the arm must not turn genuine ambiguity into attribution.
        let mounts = parse_mountinfo(
            "1 97 8:1 / / rw - ext4 /dev/sda1 rw\n\
             4 98 8:2 / /srv/store rw - xfs /dev/sda2 rw\n\
             5 99 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n",
        );
        assert_eq!(
            attribute_landing_mount(&mounts, Path::new("/srv/store/x"), "8:2", Some(1)),
            LandingAttribution::Ambiguous,
            "a tie with doubly-missing ancestry refuses attribution"
        );
    }

    #[test]
    fn degrade_notes_claim_no_landing_before_copy() {
        // RR6 minor: both degrade arms describe without claiming — the
        // required copy runs AFTER the note and can still fail with no
        // manifest, so neither arm may say the bytes landed. Drives
        // both production notes (nomatch + ambiguity) through real
        // persist runs.
        for arm in ["nomatch", "ambiguous"] {
            let scratch =
                kryprobe_testkit::TempDir::named(&format!("boot-noclaim-{arm}")).expect("temp dir");
            let layout = test_layout(scratch.path(), TEST_BOOT_ID);
            seed_refusal_bundle(&layout.rundir);
            let real = scratch_device(scratch.path());
            let root_dev = if real == "8:1" { "8:7" } else { "8:1" };
            let rows = if arm == "nomatch" {
                let store_dev = if real == "8:2" { "8:8" } else { "8:2" };
                format!(
                    "1 1 {root_dev} / / rw - ext4 /dev/sda1 rw\n\
                     2 1 {store_dev} / {} rw - ext4 /dev/sda2 rw\n",
                    scratch.path().join("store").display(),
                )
            } else {
                format!(
                    "1 1 {root_dev} / / rw - ext4 /dev/sda1 rw\n\
                     2 1 {real} / {} rw - ext4 /dev/sda2 rw\n\
                     2 1 {real} / {} rw - ext4 /dev/sda2 rw\n",
                    scratch.path().join("store").display(),
                    scratch.path().join("store").display(),
                )
            };
            let fixture = scratch.path().join("mountinfo");
            std::fs::write(&fixture, rows).expect("write");
            let mut stderr = Vec::new();
            let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
            assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
            let err = String::from_utf8_lossy(&stderr);
            assert!(
                err.contains("(the mount is unidentified;"),
                "{arm}: the note describes without claiming: {err}"
            );
            assert!(
                !err.contains("landed"),
                "{arm}: no landing claim before the copy: {err}"
            );
        }
    }

    #[test]
    fn transitive_ancestry_at_missing_parent_attributes_reachable_mount() {
        // RR7 F1: the immediate-parent arm stalls one hop short — the
        // walk from 2 visits 2→1 and stops (97 missing), and 4's parent
        // (3, unvisited) answers `Unproven`, so 2 survives round 1 and
        // then wrongly removes the reachable 5 (attributing hidden 2).
        // The transitive arm walks the TARGET's own ancestors (4→3→1
        // reaches visited 1), proves 4 off-chain, and 4 removes hidden
        // 2 instead. Both row orders.
        let listed = parse_mountinfo(
            "1 97 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n\
             3 1 8:3 / /srv rw - ext4 /dev/sda3 rw\n\
             4 3 8:3 / /srv rw - ext4 /dev/sda3 rw\n\
             5 4 8:2 / /srv/store/boot rw - ext4 /dev/sda2 rw\n",
        );
        let reversed = parse_mountinfo(
            "5 4 8:2 / /srv/store/boot rw - ext4 /dev/sda2 rw\n\
             4 3 8:3 / /srv rw - ext4 /dev/sda3 rw\n\
             3 1 8:3 / /srv rw - ext4 /dev/sda3 rw\n\
             2 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n\
             1 97 8:1 / / rw - ext4 /dev/sda1 rw\n",
        );
        for (order, mounts) in [("listed", &listed), ("reversed", &reversed)] {
            let mount =
                device_covering_mount(mounts, Path::new("/srv/store/boot/x"), "8:2", Some(1))
                    .unwrap_or_else(|| panic!("{order}: device match"));
            assert_eq!(mount.id, 5, "{order}: the reachable mount wins");
            assert_eq!(
                mount.mountpoint,
                PathBuf::from("/srv/store/boot"),
                "{order}: never the hidden prefix"
            );
        }
    }

    #[test]
    fn transitive_ancestry_keeps_stacked_automount_refusing() {
        // RR7 F1 autofs half: the same tree with the automount AT mount
        // 5 — the hidden prefix 2 must not suppress it at any prefix
        // (pre-fix the gate missed it in both row orders). Both row
        // orders.
        let listed = parse_mountinfo(
            "1 97 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n\
             3 1 8:3 / /srv rw - ext4 /dev/sda3 rw\n\
             4 3 8:3 / /srv rw - ext4 /dev/sda3 rw\n\
             5 4 8:2 / /srv/store/boot rw - autofs systemd-1 rw\n",
        );
        let reversed = parse_mountinfo(
            "5 4 8:2 / /srv/store/boot rw - autofs systemd-1 rw\n\
             4 3 8:3 / /srv rw - ext4 /dev/sda3 rw\n\
             3 1 8:3 / /srv rw - ext4 /dev/sda3 rw\n\
             2 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n\
             1 97 8:1 / / rw - ext4 /dev/sda1 rw\n",
        );
        for (order, mounts) in [("listed", &listed), ("reversed", &reversed)] {
            assert!(
                autofs_prefix_violation(mounts, Path::new("/srv/store/boot/x"), Some(1)).is_some(),
                "{order}: the reachable automount must refuse"
            );
        }
    }

    #[test]
    fn cyclic_chains_yield_no_definitive_shadow_verdict() {
        // RR7 minor: `Found` returned before cycle detection — in
        // `2→3→2` + `4→2` row 4 got `Found` for both cyclic rows and
        // removed a lone autofs. Ancestry is meaningless on cyclic
        // links, so a `Found` verdict also verifies the target's own
        // chain is acyclic (any revisit ⇒ `Unproven`, which fails
        // closed in both consumers).
        let mounts = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 3 0:44 / /srv/store rw - autofs systemd-1 rw\n\
             3 2 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n\
             4 2 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n",
        );
        let row4 = mounts.iter().find(|mount| mount.id == 4).expect("row 4");
        assert_eq!(
            ancestor_verdict(&mounts, row4, 2),
            AncestorVerdict::Unproven,
            "a cyclic target chain is never Found"
        );
        assert_eq!(
            ancestor_verdict(&mounts, row4, 3),
            AncestorVerdict::Unproven,
            "reaching a cyclic row is never Found either"
        );
        assert!(
            autofs_prefix_violation(&mounts, Path::new("/srv/store/x"), Some(1)).is_some(),
            "the lone automount survives cyclic removal"
        );
    }

    #[test]
    fn duplicate_non_covering_id_refuses_landing_attribution() {
        // RR7 minor: the dup guard covered only covering rows, but
        // chain lookup is first-match over ALL rows — the dup
        // non-covering row flipped stall verdicts by row order (listed
        // attributed 3, reversed the hidden child 2). IDs are
        // documented unique, so any dup anywhere proves corruption and
        // the whole table refuses (RR10 minor: `CorruptTable`, never
        // "several mounts"). Both row orders.
        let listed = parse_mountinfo(
            "1 97 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n\
             3 1 8:2 / /srv rw - ext4 /dev/sda2 rw\n\
             3 98 8:9 / /other rw - ext4 /dev/sda9 rw\n",
        );
        let reversed = parse_mountinfo(
            "3 98 8:9 / /other rw - ext4 /dev/sda9 rw\n\
             3 1 8:2 / /srv rw - ext4 /dev/sda2 rw\n\
             2 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n\
             1 97 8:1 / / rw - ext4 /dev/sda1 rw\n",
        );
        for (order, mounts) in [("listed", &listed), ("reversed", &reversed)] {
            assert_eq!(
                attribute_landing_mount(mounts, Path::new("/srv/store/x"), "8:2", Some(1)),
                LandingAttribution::CorruptTable,
                "{order}: any dup ID poisons the whole table"
            );
        }
    }

    #[test]
    fn duplicate_non_covering_id_disables_autofs_suppression() {
        // RR7 minor (autofs half): the gate has no Ambiguous arm, so a
        // dup ID anywhere disables shadow-suppression for the run —
        // every covering autofs row counts unconditionally (fail
        // closed). Without a covering autofs the gate stays silent (no
        // false note). Both row orders.
        let listed = parse_mountinfo(
            "1 97 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 0:44 / /srv/store rw - autofs systemd-1 rw\n\
             3 1 8:2 / /srv rw - ext4 /dev/sda2 rw\n\
             3 98 8:9 / /other rw - ext4 /dev/sda9 rw\n",
        );
        let reversed = parse_mountinfo(
            "3 98 8:9 / /other rw - ext4 /dev/sda9 rw\n\
             3 1 8:2 / /srv rw - ext4 /dev/sda2 rw\n\
             2 1 0:44 / /srv/store rw - autofs systemd-1 rw\n\
             1 97 8:1 / / rw - ext4 /dev/sda1 rw\n",
        );
        for (order, mounts) in [("listed", &listed), ("reversed", &reversed)] {
            assert!(
                autofs_prefix_violation(mounts, Path::new("/srv/store/x"), Some(1)).is_some(),
                "{order}: the covered automount counts despite the dup"
            );
        }
        // No-autofs variant (green pre/post): the dup alone refuses
        // nothing in the gate — it only disables suppression.
        let clean_listed = parse_mountinfo(
            "1 97 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n\
             3 1 8:2 / /srv rw - ext4 /dev/sda2 rw\n\
             3 98 8:9 / /other rw - ext4 /dev/sda9 rw\n",
        );
        let clean_reversed = parse_mountinfo(
            "3 98 8:9 / /other rw - ext4 /dev/sda9 rw\n\
             3 1 8:2 / /srv rw - ext4 /dev/sda2 rw\n\
             2 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n\
             1 97 8:1 / / rw - ext4 /dev/sda1 rw\n",
        );
        for (order, mounts) in [
            ("clean-listed", &clean_listed),
            ("clean-reversed", &clean_reversed),
        ] {
            assert!(
                autofs_prefix_violation(mounts, Path::new("/srv/store/x"), Some(1)).is_none(),
                "{order}: no covering autofs means no refusal"
            );
        }
    }

    #[test]
    fn overmounted_process_root_keeps_reachable_automount_refusing() {
        // RR8 F1: the process holds its root on mount 1 (absolute
        // lookup starts there — the held (vfsmount,dentry) is never
        // re-resolved), so rows 3/4 stacked over / AFTER the pin are
        // INVISIBLE to it while 5 stays reachable — but the
        // global-tree analysis lets 4 shadow 5 (the walk from 5
        // stalls after 5→1; the target chain 4→3→1 reaches visited 1
        // ⇒ `Absent`) and the gate misses the automount in BOTH row
        // orders. Post-fix the covering set drops every row stacked
        // over the effective root plus their descendants, and 5
        // counts. Both row orders.
        let listed = parse_mountinfo(
            "1 97 8:1 / / rw - ext4 /dev/sda1 rw\n\
             3 1 8:3 / / rw - ext4 /dev/sda3 rw\n\
             4 3 8:4 / / rw - ext4 /dev/sda4 rw\n\
             5 1 0:44 / /srv/store rw - autofs systemd-1 rw\n",
        );
        let reversed = parse_mountinfo(
            "5 1 0:44 / /srv/store rw - autofs systemd-1 rw\n\
             4 3 8:4 / / rw - ext4 /dev/sda4 rw\n\
             3 1 8:3 / / rw - ext4 /dev/sda3 rw\n\
             1 97 8:1 / / rw - ext4 /dev/sda1 rw\n",
        );
        for (order, mounts) in [("listed", &listed), ("reversed", &reversed)] {
            assert!(
                autofs_prefix_violation(mounts, Path::new("/srv/store/boot/x"), Some(1)).is_some(),
                "{order}: the reachable automount must refuse"
            );
        }
    }

    #[test]
    fn overmounted_process_root_attributes_reachable_mount() {
        // RR8 F1 landing half: the same topology with an ORDINARY
        // mount at 5 sharing mount 4's device — pre-fix the
        // global-tree analysis names invisible 4 (it shadows 5 and
        // carries the wanted device); post-fix the invisible rows
        // cannot be attributed and the reachable 5 wins. Both row
        // orders.
        let listed = parse_mountinfo(
            "1 97 8:1 / / rw - ext4 /dev/sda1 rw\n\
             3 1 8:3 / / rw - ext4 /dev/sda3 rw\n\
             4 3 8:4 / / rw - ext4 /dev/sda4 rw\n\
             5 1 8:4 / /srv/store rw - ext4 /dev/sda4 rw\n",
        );
        let reversed = parse_mountinfo(
            "5 1 8:4 / /srv/store rw - ext4 /dev/sda4 rw\n\
             4 3 8:4 / / rw - ext4 /dev/sda4 rw\n\
             3 1 8:3 / / rw - ext4 /dev/sda3 rw\n\
             1 97 8:1 / / rw - ext4 /dev/sda1 rw\n",
        );
        for (order, mounts) in [("listed", &listed), ("reversed", &reversed)] {
            let mount =
                device_covering_mount(mounts, Path::new("/srv/store/boot/x"), "8:4", Some(1))
                    .unwrap_or_else(|| panic!("{order}: device match"));
            assert_eq!(mount.id, 5, "{order}: the reachable mount wins");
            assert_eq!(
                mount.mountpoint,
                PathBuf::from("/srv/store"),
                "{order}: never the invisible overmount"
            );
        }
    }

    #[test]
    fn held_layer_decides_landing_exactly() {
        // RR10 F1 (replaces the RR8 per-candidate vote — candidates are
        // gone): a self-parented / WITH in-view stacks no longer votes
        // — the `mnt_id` names the held layer EXACTLY and each layer
        // gets its own correct answer. Here R=1 attributes 5 (row 3 is
        // invisible from 1) while R=3 leaves no device match (row 3
        // shadows 5 from layer 3). Both row orders × both held layers.
        let listed = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             3 1 8:3 / / rw - ext4 /dev/sda3 rw\n\
             5 1 8:5 / /srv/store rw - ext4 /dev/sda5 rw\n",
        );
        let reversed = parse_mountinfo(
            "5 1 8:5 / /srv/store rw - ext4 /dev/sda5 rw\n\
             3 1 8:3 / / rw - ext4 /dev/sda3 rw\n\
             1 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
        );
        for (order, mounts) in [("listed", &listed), ("reversed", &reversed)] {
            assert_eq!(
                attribute_landing_mount(mounts, Path::new("/srv/store/boot/x"), "8:5", Some(1)),
                LandingAttribution::Attributed(
                    mounts.iter().find(|mount| mount.id == 5).expect("row 5")
                ),
                "{order}: the held layer 1 attributes the reachable mount"
            );
            assert_eq!(
                attribute_landing_mount(mounts, Path::new("/srv/store/boot/x"), "8:5", Some(3)),
                LandingAttribution::NoDeviceMatch,
                "{order}: the held layer 3 shadows the store row away"
            );
        }
    }

    #[test]
    fn held_layer_decides_autofs_exactly() {
        // RR10 F1 (autofs half; replaces the RR8 per-candidate union):
        // the same stacked table with the automount at 5 — the R=1 run
        // keeps it visible (row 3 is invisible from 1) and refuses,
        // while the R=3 run provably shadows it (row 3 covers / above
        // 5's mountpoint and lies off 5's chain) and stays silent. No
        // union: each held layer gets its own correct answer. Both row
        // orders × both held layers.
        let listed = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             3 1 8:3 / / rw - ext4 /dev/sda3 rw\n\
             5 1 0:44 / /srv/store rw - autofs systemd-1 rw\n",
        );
        let reversed = parse_mountinfo(
            "5 1 0:44 / /srv/store rw - autofs systemd-1 rw\n\
             3 1 8:3 / / rw - ext4 /dev/sda3 rw\n\
             1 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
        );
        for (order, mounts) in [("listed", &listed), ("reversed", &reversed)] {
            assert!(
                autofs_prefix_violation(mounts, Path::new("/srv/store/boot/x"), Some(1)).is_some(),
                "{order}: the held layer 1 keeps the automount refusing"
            );
            assert!(
                autofs_prefix_violation(mounts, Path::new("/srv/store/boot/x"), Some(3)).is_none(),
                "{order}: the held layer 3 provably shadows the automount"
            );
        }
    }

    #[test]
    fn self_parented_nonroot_never_terminates_shadow_chain() {
        // RR8 minor: a self-parent link terminates a chain ONLY at /
        // (mountinfo(5): only the namespace root is self-parented) —
        // `2→2 /srv/store` is malformed, so the helper must not call
        // it clean (pre-fix it returned `Found` and 3 suppressed the
        // sole autofs) and the main walk must not treat it as a root
        // terminator either (pre-fix `Absent`).
        let mounts = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 2 0:44 / /srv/store rw - autofs systemd-1 rw\n\
             3 2 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n",
        );
        let row2 = mounts.iter().find(|mount| mount.id == 2).expect("row 2");
        let row3 = mounts.iter().find(|mount| mount.id == 3).expect("row 3");
        assert_eq!(
            ancestor_verdict(&mounts, row3, 2),
            AncestorVerdict::Unproven,
            "a malformed self-parented target chain is never Found"
        );
        assert_eq!(
            ancestor_verdict(&mounts, row2, 3),
            AncestorVerdict::Unproven,
            "a self-parent link off / never terminates the walk"
        );
        assert!(
            autofs_prefix_violation(&mounts, Path::new("/srv/store/x"), Some(1)).is_some(),
            "the sole automount survives malformed removal"
        );
    }

    #[test]
    fn cyclic_suppressor_cannot_hide_reachable_automount() {
        // RR8 minor: EVERY definitive verdict verifies target-chain
        // acyclicity — the root-`Absent` arm skipped it, so cyclic
        // `2↔3` rows returned root-`Absent` and suppressed the lone
        // autofs at 4 (pre-fix the gate missed it).
        let mounts = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 3 8:2 / /srv rw - ext4 /dev/sda2 rw\n\
             3 2 8:3 / /srv rw - ext4 /dev/sda3 rw\n\
             4 1 0:44 / /srv/store rw - autofs systemd-1 rw\n",
        );
        let row4 = mounts.iter().find(|mount| mount.id == 4).expect("row 4");
        assert_eq!(
            ancestor_verdict(&mounts, row4, 2),
            AncestorVerdict::Unproven,
            "a cyclic target chain never proves absence"
        );
        assert_eq!(
            ancestor_verdict(&mounts, row4, 3),
            AncestorVerdict::Unproven,
            "reaching root past a cyclic row proves nothing either"
        );
        assert!(
            autofs_prefix_violation(&mounts, Path::new("/srv/store/x"), Some(1)).is_some(),
            "the lone automount survives cyclic removal"
        );
    }

    #[test]
    fn held_root_mnt_id_fails_closed_on_no_match() {
        // RR10 F1 (replaces the RR8 device tripwire — devices are
        // non-identifying, so the tripwire is gone): the process's own
        // root `mnt_id` must name a table row — an omitted ID or an
        // unreadable ID (`None`) fails closed (landing
        // `UnconfirmedRoot`; the gate drops all suppression, so a
        // covered automount counts). The tier-2 topology (R=1 over
        // several `/-rows`) discriminates the arms: the matched run
        // attributes 5 and stays silent (no automount anywhere), so
        // `UnconfirmedRoot`/refusal come only from the no-match. The
        // single-/ arm pins the scoping DELETION: even one `/-row`
        // needs its row named (the fix10 passthrough is gone — no
        // match means no R, whatever the table prints).
        let mounts = parse_mountinfo(
            "1 97 8:1 / / rw - ext4 /dev/sda1 rw\n\
             3 1 8:3 / / rw - ext4 /dev/sda3 rw\n\
             4 3 8:4 / / rw - ext4 /dev/sda4 rw\n\
             5 1 8:4 / /srv/store rw - ext4 /dev/sda4 rw\n",
        );
        let path = Path::new("/srv/store/boot/x");
        assert_eq!(
            device_covering_mount(&mounts, path, "8:4", Some(1))
                .expect("matched run attributes")
                .id,
            5,
            "the matched mnt_id attributes the reachable mount"
        );
        assert!(
            autofs_prefix_violation(&mounts, path, Some(1)).is_none(),
            "a matched mnt_id stays silent without a covering autofs"
        );
        for (tag, root_mnt_id) in [("omitted", Some(97)), ("unreadable", None)] {
            assert_eq!(
                attribute_landing_mount(&mounts, path, "8:4", root_mnt_id),
                LandingAttribution::UnconfirmedRoot,
                "{tag}: landing refuses attribution"
            );
        }
        // Gate no-suppression under an unconfirmed R (the shadowed
        // automount shape: row 6 provably stacks over autofs 5, so the
        // matched run stays silent while every no-match run refuses).
        let shadowed = parse_mountinfo(
            "1 97 8:1 / / rw - ext4 /dev/sda1 rw\n\
             5 1 0:44 / /srv/store rw - autofs systemd-1 rw\n\
             6 5 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n",
        );
        let shadowed_path = Path::new("/srv/store/x");
        assert!(
            autofs_prefix_violation(&shadowed, shadowed_path, Some(1)).is_none(),
            "matched: the provably stacked-over automount stays silent"
        );
        for (tag, root_mnt_id) in [("omitted", Some(97)), ("unreadable", None)] {
            assert!(
                autofs_prefix_violation(&shadowed, shadowed_path, root_mnt_id).is_some(),
                "{tag}: the gate refuses without suppression"
            );
        }
        // Single-/: no match STILL fails closed (the old tripwire
        // passed single-`/` tables through — that scoping is deleted).
        let single = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n",
        );
        let single_path = Path::new("/srv/store/x");
        assert_eq!(
            attribute_landing_mount(&single, single_path, "8:2", Some(9)),
            LandingAttribution::UnconfirmedRoot,
            "single-/: an omitted mnt_id refuses attribution"
        );
        assert_eq!(
            attribute_landing_mount(&single, single_path, "8:2", None),
            LandingAttribution::UnconfirmedRoot,
            "single-/: an unreadable mnt_id refuses attribution"
        );
    }

    #[test]
    fn persist_refuses_on_unidentified_held_root() {
        // RR10 F1 + confirm-before-corrupt (leg level; replaces the RR8
        // tripwire leg pin): over several `/-rows` (unambiguous R=1
        // here) a seamed `mnt_id` naming no row refuses the whole leg
        // before anything is created, with the honest unidentifiable-root
        // diagnosis — never "corrupt" — and an unreadable ID (`None`)
        // refuses the same way, while the matching ID proceeds to a
        // normal persist with attribution.
        for (tag, root_mnt_id, want_code) in [
            ("match", Some(1), 0),
            ("omitted", Some(97), 1),
            ("unreadable", None, 1),
        ] {
            let scratch = kryprobe_testkit::TempDir::named(&format!("boot-root-mnt-{tag}"))
                .expect("temp dir");
            let layout = test_layout(scratch.path(), TEST_BOOT_ID);
            seed_refusal_bundle(&layout.rundir);
            let real = scratch_device(scratch.path());
            let fixture = scratch.path().join("mountinfo");
            std::fs::write(
                &fixture,
                format!(
                    "1 97 8:1 / / rw - ext4 /dev/sda1 rw\n\
                     3 1 8:3 / / rw - ext4 /dev/sda3 rw\n\
                     2 1 {real} / {} rw - ext4 /dev/sda2 rw\n",
                    scratch.path().join("store").display(),
                ),
            )
            .expect("write");
            let mut stderr = Vec::new();
            let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, root_mnt_id);
            assert_eq!(
                code,
                want_code,
                "{tag}: stderr: {}",
                String::from_utf8_lossy(&stderr)
            );
            if want_code == 0 {
                assert!(
                    String::from_utf8_lossy(&stderr).contains("at mount"),
                    "{tag}: the matching mnt_id persists with attribution: {}",
                    String::from_utf8_lossy(&stderr)
                );
                continue;
            }
            assert!(
                !layout.storedir.exists(),
                "{tag}: refusal precedes any store creation"
            );
            let err = String::from_utf8_lossy(&stderr);
            assert!(
                err.contains("unidentifiable"),
                "{tag}: the note names the unidentifiable root: {err}"
            );
            assert!(
                !err.contains("corrupt"),
                "{tag}: never misdiagnosed corrupt: {err}"
            );
        }
    }

    #[test]
    fn lexical_walk_stages_are_pure_and_feed_pre_stat_checks() {
        // RR4 F1 structural: the traversal is purely lexical (it
        // collapses nonexistent paths — zero filesystem access), the
        // normalized spelling feeds the pre-stat autofs check, and the
        // walk stats exactly the pinned prefix sequence (the transient
        // `<s>/c` included — it is neither a raw ancestor nor a
        // normalized prefix). Arrives with the seam (fix-4 precedent);
        // the M1 mutant demonstrates it.
        let absolute = Path::new("/srv/hop/../auto/boot-id");
        let walk = lexical_walk_store_path(absolute);
        assert_eq!(walk.normalized, PathBuf::from("/srv/auto/boot-id"));
        assert_eq!(
            walk.stat_prefixes,
            vec![
                PathBuf::from("/srv"),
                PathBuf::from("/srv/hop"),
                PathBuf::from("/srv/auto"),
                PathBuf::from("/srv/auto/boot-id"),
            ]
        );
        let mounts = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 0:44 / /srv/auto rw - autofs systemd-1 rw\n",
        );
        assert!(
            autofs_prefix_violation(&mounts, &walk.normalized, Some(1)).is_some(),
            "the normalized spelling refuses before any stat"
        );
        let transient = lexical_walk_store_path(Path::new("/a/b/../c/../d/boot-id"));
        assert_eq!(transient.normalized, PathBuf::from("/a/d/boot-id"));
        assert!(
            transient.stat_prefixes.contains(&PathBuf::from("/a/c")),
            "the transient prefix is a pinned stat target: {:?}",
            transient.stat_prefixes
        );
        // The normalized path is absolute and `..`-free, so every walk
        // stat lands under it or under a pinned transient prefix.
        assert!(walk.normalized.is_absolute());
    }

    #[test]
    fn mountinfo_parser_carries_device_identity() {
        // RR4 F3 units: the parser carries `major:minor` per row, and
        // the landing-note matcher binds by it — the hidden child
        // loses to the device-matching upper, and a table without the
        // device yields no attribution. Arrives with the seam; the M3
        // mutant demonstrates it.
        let mounts = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 8:99 / /srv/store/boot rw - ext4 /dev/sda9 rw\n\
             3 1 8:2 / /srv/store rw - ext4 /dev/sda2 rw\n",
        );
        assert_eq!(mounts.len(), 3);
        assert_eq!(mounts[1].device, "8:99");
        assert_eq!(mounts[2].device, "8:2");
        assert_eq!(
            device_covering_mount(&mounts, Path::new("/srv/store/boot/x"), "8:2", Some(1))
                .expect("device match")
                .mountpoint,
            PathBuf::from("/srv/store"),
            "the device-matching upper wins over the hidden child"
        );
        assert!(
            device_covering_mount(&mounts, Path::new("/srv/store/boot/x"), "0:39", Some(1))
                .is_none(),
            "no device match means no attribution"
        );
    }

    #[test]
    fn mountinfo_parser_carries_root_field() {
        // RR9 F1 seam, RR10 F1 retention: the parser carries mountinfo
        // field 4 (root) per row for mountinfo fidelity — but RR10
        // proved field 4 DEAD as an R discriminator (a whole-filesystem
        // bind renders `/` for an unheld row; a healthy btrfs root
        // renders a subvolume path), so no verdict reads it anymore
        // and the old confirmation assertions are deleted with the
        // discriminator. The M1 mutant (field-4 rule restored) is
        // caught by the `mnt_id` pins instead.
        let mounts = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             3 1 8:1 /jail / rw - ext4 /dev/sda1 rw\n",
        );
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].root, PathBuf::from("/"));
        assert_eq!(mounts[1].root, PathBuf::from("/jail"));
    }

    #[test]
    fn service_result_text_carries_code_and_status() {
        // RR4 F2 units: the verdict parser carries `EXIT_CODE` +
        // `EXIT_STATUS` (still strict — duplicates and empties refuse),
        // so the table can admit the honest-stop tuple narrowly.
        // Arrives with the seam; the M2 mutant demonstrates it.
        let verdict = parse_service_result_text(
            "SERVICE_RESULT=success\nEXIT_CODE=killed\nEXIT_STATUS=TERM\nSYNTHESIZED=1\n",
        )
        .expect("parses");
        assert_eq!(verdict.result, "success");
        assert_eq!(verdict.code, "killed");
        assert_eq!(verdict.status, "TERM");
        assert!(verdict.synthesized);
        for bad in [
            "SERVICE_RESULT=success\nEXIT_CODE=killed\nEXIT_CODE=killed\nEXIT_STATUS=TERM\nSYNTHESIZED=1\n",
            "SERVICE_RESULT=success\nEXIT_CODE=killed\nEXIT_STATUS=TERM\nEXIT_STATUS=TERM\nSYNTHESIZED=1\n",
            "SERVICE_RESULT=success\nEXIT_CODE=\nEXIT_STATUS=TERM\nSYNTHESIZED=1\n",
            "SERVICE_RESULT=success\nEXIT_STATUS=TERM\nSYNTHESIZED=1\n",
        ] {
            assert!(
                parse_service_result_text(bad).is_none(),
                "strict shape still refuses: {bad:?}"
            );
        }
    }

    #[test]
    fn generated_units_carry_no_induction_stall() {
        // Fix 4(a) regression pin: the stall is induction-only — the
        // packaged units must never bake it in (it rides a test
        // drop-in, never the generator).
        for prefix in ["/usr/local", "/opt/k"] {
            let (capture, persist) = render_units(prefix);
            for (tag, unit) in [("capture", capture), ("persist", persist)] {
                assert!(
                    !unit.contains("KRYPROBE_BOOT_INDUCTION_STALL_MS"),
                    "{tag} unit bakes in the induction stall: {unit}"
                );
            }
        }
    }

    #[test]
    fn held_subdir_omitted_mount_refuses_landing_attribution() {
        // RR9 F1 shape, RR10 F1 rule: the process holds the `/jail`
        // subdir inside the omitted mount 1 while same-device binds 3/5
        // sit on `8:1` — the `mnt_id` (1) names no table row, so the
        // root is unidentified and landing must refuse
        // (`UnconfirmedRoot`), never attribute invisible row 5.
        // Live-proven (`unshare -Urm` + chroot + binds): held `mnt_id`
        // 1 is omitted from the child view while lookup stays on mount
        // 1. Both row orders.
        let listed = parse_mountinfo(
            "3 1 8:1 /jail / rw - ext4 /dev/sda1 rw\n\
             4 3 8:4 /u4 / rw - ext4 /dev/sda4 rw\n\
             5 3 8:1 /s5 /srv/store rw - ext4 /dev/sda1 rw\n\
             9 1 0:27 / /proc rw - proc proc rw\n",
        );
        let reversed = parse_mountinfo(
            "9 1 0:27 / /proc rw - proc proc rw\n\
             5 3 8:1 /s5 /srv/store rw - ext4 /dev/sda1 rw\n\
             4 3 8:4 /u4 / rw - ext4 /dev/sda4 rw\n\
             3 1 8:1 /jail / rw - ext4 /dev/sda1 rw\n",
        );
        for (order, mounts) in [("listed", &listed), ("reversed", &reversed)] {
            assert_eq!(
                attribute_landing_mount(mounts, Path::new("/srv/store/boot/x"), "8:1", Some(1)),
                LandingAttribution::UnconfirmedRoot,
                "{order}: an unconfirmed R refuses attribution"
            );
        }
    }

    #[test]
    fn held_subdir_omitted_mount_keeps_autofs_refusing() {
        // RR9 F1 shape, RR10 F1 rule (autofs half): the same held-subdir
        // topology with the automount at 5 — the `mnt_id` (1) is omitted
        // so the gate refuses fail-closed (every covering autofs counts
        // under an unconfirmed R, with NO suppression). Both row orders.
        let listed = parse_mountinfo(
            "3 1 8:1 /jail / rw - ext4 /dev/sda1 rw\n\
             4 3 8:4 /u4 / rw - ext4 /dev/sda4 rw\n\
             5 3 0:44 /s5 /srv/store rw - autofs systemd-1 rw\n\
             9 1 0:27 / /proc rw - proc proc rw\n",
        );
        let reversed = parse_mountinfo(
            "9 1 0:27 / /proc rw - proc proc rw\n\
             5 3 0:44 /s5 /srv/store rw - autofs systemd-1 rw\n\
             4 3 8:4 /u4 / rw - ext4 /dev/sda4 rw\n\
             3 1 8:1 /jail / rw - ext4 /dev/sda1 rw\n",
        );
        for (order, mounts) in [("listed", &listed), ("reversed", &reversed)] {
            assert!(
                autofs_prefix_violation(mounts, Path::new("/srv/store/boot/x"), Some(1)).is_some(),
                "{order}: the covering automount counts under an unconfirmed R"
            );
        }
    }

    #[test]
    fn zero_slash_table_exits_honestly_unidentifiable() {
        // RR9 F1 shape, RR10 F1 rule: a valid truncated table with zero
        // `/-rows` (live-proven: a held subdir with no overmount renders
        // one `/sub` row, zero `/`) keeps exit 1 (fail-closed) — the
        // held `mnt_id` (1) is omitted — with an honest "root
        // unidentifiable" diagnosis, never "corrupt".
        let scratch = kryprobe_testkit::TempDir::named("boot-noroot").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        let real = scratch_device(scratch.path());
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!("2 1 {real} /jail/sub /sub rw - tmpfs tmpfs rw\n"),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        let err = String::from_utf8_lossy(&stderr);
        assert!(
            err.contains("unidentifiable"),
            "the note names the unidentifiable root: {err}"
        );
        assert!(
            !err.contains("corrupt"),
            "never misdiagnosed corrupt: {err}"
        );
        assert!(
            !layout.storedir.exists(),
            "refusal precedes any store creation"
        );
    }

    #[test]
    fn cyclic_slash_pair_cannot_hide_reachable_automount() {
        // RR9 minor: a cycle between `/` rows (`1→3 /` + `3→1 /`) must not
        // let the exclusion filter hide the lone autofs at 5 — pre-fix both
        // candidates exclude 5 and the gate clears. Post-fix reachability
        // requires the target's own chain acyclic, so NEITHER held layer
        // excludes 5 and the gate refuses under both. Both row orders ×
        // both held layers.
        let listed = parse_mountinfo(
            "1 3 8:1 / / rw - ext4 /dev/sda1 rw\n\
             3 1 8:3 / / rw - ext4 /dev/sda3 rw\n\
             5 3 0:44 / /srv/store rw - autofs systemd-1 rw\n",
        );
        let reversed = parse_mountinfo(
            "5 3 0:44 / /srv/store rw - autofs systemd-1 rw\n\
             3 1 8:3 / / rw - ext4 /dev/sda3 rw\n\
             1 3 8:1 / / rw - ext4 /dev/sda1 rw\n",
        );
        for (order, mounts) in [("listed", &listed), ("reversed", &reversed)] {
            for held in [1, 3] {
                assert!(
                    autofs_prefix_violation(mounts, Path::new("/srv/store/x"), Some(held))
                        .is_some(),
                    "{order}: the lone automount survives cyclic exclusion (held {held})"
                );
            }
        }
    }

    #[test]
    fn held_layer_decides_landing_note_exactly() {
        // RR10 F1 e2e (replaces the RR9 disagreement e2e — candidates and
        // their vote are gone): the same stacked table resolves per held
        // layer — layer 1 attributes the store mount with a pair, layer 3
        // (whose row shadows the store row away) degrades loudly with no
        // pair. Both persist exit 0.
        let scratch = kryprobe_testkit::TempDir::named("boot-layer").expect("temp dir");
        seed_refusal_bundle(&test_layout(scratch.path(), TEST_BOOT_ID).rundir);
        let real = scratch_device(scratch.path());
        let root_dev = if real == "8:1" { "8:7" } else { "8:1" };
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 {root_dev} / / rw - ext4 /dev/sda1 rw\n\
                 3 1 8:3 / / rw - ext4 /dev/sda3 rw\n\
                 5 1 {real} / {} rw - ext4 /dev/sda2 rw\n",
                scratch.path().join("store").display(),
            ),
        )
        .expect("write");
        for (tag, held, want_pair) in [("layer-1", Some(1), true), ("layer-3", Some(3), false)] {
            let layout = test_layout(scratch.path(), TEST_BOOT_ID);
            let mut stderr = Vec::new();
            let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, held);
            assert_eq!(
                code,
                0,
                "{tag}: stderr: {}",
                String::from_utf8_lossy(&stderr)
            );
            let err = String::from_utf8_lossy(&stderr);
            if want_pair {
                assert!(
                    err.contains(&format!(
                        "at mount {} (ext4)",
                        scratch.path().join("store").display()
                    )),
                    "{tag}: the note names the reachable store mount: {err}"
                );
            } else {
                assert!(
                    err.contains("matches no mount in the table"),
                    "{tag}: the note degrades loudly: {err}"
                );
                assert!(
                    !err.contains("at mount"),
                    "{tag}: no mount pair is printed: {err}"
                );
            }
        }
    }

    #[test]
    fn multi_match_note_keeps_several_mounts() {
        // RR9 minor: a true multi-match (an unresolvable same-path tie over
        // two on-device rows) keeps "several mounts" with no mount pair.
        // Characterization pre-fix (the message is unchanged) — the swapped
        // mutant kills it alongside the disagreement pin.
        let scratch = kryprobe_testkit::TempDir::named("boot-multimatch").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        let real = scratch_device(scratch.path());
        let root_dev = if real == "8:1" { "8:7" } else { "8:1" };
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 {root_dev} / / rw - ext4 /dev/sda1 rw\n\
                 7 98 {real} / {} rw - ext4 /dev/sda2 rw\n\
                 8 99 {real} / {} rw - xfs /dev/sda2 rw\n",
                scratch.path().join("store").display(),
                scratch.path().join("store").display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let err = String::from_utf8_lossy(&stderr);
        assert!(
            err.contains("several mounts"),
            "a true tie keeps the several-mounts note: {err}"
        );
        assert!(!err.contains("at mount"), "no mount pair is printed: {err}");
    }

    #[test]
    fn unconfirmed_root_note_names_no_mount_honestly() {
        // Tier-1 fix11 finding (minor, same class as RR9 F3), RR10 F1 +
        // confirm-before-corrupt rule: with a single on-device row but
        // the held `mnt_id` (856) naming no table row, the leg refuses
        // at the root-determination precheck — exit 1 with the honest
        // unidentifiable-root diagnosis, never "several mounts", never
        // "corrupt", before anything is created. (The landing
        // `UnconfirmedRoot` note survives for direct unit callers; the
        // leg never reaches landing unconfirmed.)
        let scratch = kryprobe_testkit::TempDir::named("boot-unconf").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        let real = scratch_device(scratch.path());
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "857 856 8:9 /u3 / rw - tmpfs tmpfs rw\n\
                 858 857 {real} /s5 {} rw - tmpfs tmpfs rw\n",
                scratch.path().join("store").display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(856));
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        let err = String::from_utf8_lossy(&stderr);
        assert!(
            err.contains("unidentifiable"),
            "the note is honest about the root: {err}"
        );
        assert!(
            !err.contains("several mounts"),
            "a single on-device row is never several: {err}"
        );
        assert!(
            !err.contains("corrupt"),
            "an unconfirmed root is never corruption: {err}"
        );
        assert!(
            !layout.storedir.exists(),
            "refusal precedes any store creation"
        );
    }

    #[test]
    fn whole_filesystem_bind_over_held_subdir_refuses() {
        // RR10 F1 (the load-bearing shape): the process holds the `/jail`
        // subdir of tmpfs mount 1 while a WHOLE-FILESYSTEM bind of that
        // tmpfs sits over `/jail — the visible table prints `3→1 / /`
        // (field 4 is FS-relative: the bind's root IS tmpfs-/) with
        // `4→3 /u4 /` and `5→3 /s5 /srv/store` stacked above, all on
        // `0:87` — but lookup stays on omitted mount 1 and the held
        // `mnt_id` (1) names no row, so landing must refuse
        // (`UnconfirmedRoot`), never attribute invisible row 5 (the
        // field-4 rule names 5 — false CONFIRM). The autofs twin (row 5
        // an automount) refuses fail-closed. Live-proven (`unshare -Urm`
        // + chroot + whole-fs bind): child `mnt_id` STAYS 1 across the
        // bind-over while the table shows `3→1 / /`. Both row orders.
        let listed = parse_mountinfo(
            "3 1 0:87 / / rw - tmpfs tmpfs rw\n\
             4 3 0:87 /u4 / rw - tmpfs tmpfs rw\n\
             5 3 0:87 /s5 /srv/store rw - tmpfs tmpfs rw\n",
        );
        let reversed = parse_mountinfo(
            "5 3 0:87 /s5 /srv/store rw - tmpfs tmpfs rw\n\
             4 3 0:87 /u4 / rw - tmpfs tmpfs rw\n\
             3 1 0:87 / / rw - tmpfs tmpfs rw\n",
        );
        for (order, mounts) in [("listed", &listed), ("reversed", &reversed)] {
            assert_eq!(
                attribute_landing_mount(mounts, Path::new("/srv/store/boot/x"), "0:87", Some(1)),
                LandingAttribution::UnconfirmedRoot,
                "{order}: the bind-over row is never the held root"
            );
        }
        let auto_listed = parse_mountinfo(
            "3 1 0:87 / / rw - tmpfs tmpfs rw\n\
             4 3 0:87 /u4 / rw - tmpfs tmpfs rw\n\
             5 3 0:44 /s5 /srv/store rw - autofs systemd-1 rw\n",
        );
        let auto_reversed = parse_mountinfo(
            "5 3 0:44 /s5 /srv/store rw - autofs systemd-1 rw\n\
             4 3 0:87 /u4 / rw - tmpfs tmpfs rw\n\
             3 1 0:87 / / rw - tmpfs tmpfs rw\n",
        );
        for (order, mounts) in [("listed", &auto_listed), ("reversed", &auto_reversed)] {
            assert!(
                autofs_prefix_violation(mounts, Path::new("/srv/store/boot/x"), Some(1)).is_some(),
                "{order}: the covering automount counts under the bind-over"
            );
        }
    }

    #[test]
    fn btrfs_subvolume_root_confirms_by_mount_id() {
        // RR10 F1 (the converse): a healthy btrfs-subvolume root renders
        // `45 1 0:37 /root /` — field 4 off `/`, and `fstat` even
        // disagrees with the row device (`0:39` vs `0:37`) — yet the held
        // `mnt_id` (45) names the row EXACTLY, so the root confirms and
        // landing attributes the store row precisely (no degradation).
        // Mirrors the live host rows. Both row orders.
        let listed = parse_mountinfo(
            "45 1 0:37 /root / rw - btrfs /dev/sda3 rw\n\
             50 45 0:39 /sub /srv/store rw - btrfs /dev/sda3 rw\n",
        );
        let reversed = parse_mountinfo(
            "50 45 0:39 /sub /srv/store rw - btrfs /dev/sda3 rw\n\
             45 1 0:37 /root / rw - btrfs /dev/sda3 rw\n",
        );
        for (order, mounts) in [("listed", &listed), ("reversed", &reversed)] {
            let mount = device_covering_mount(mounts, Path::new("/srv/store/x"), "0:39", Some(45))
                .unwrap_or_else(|| panic!("{order}: device match"));
            assert_eq!(mount.id, 50, "{order}: the store row attributes");
            assert_eq!(
                mount.mountpoint,
                PathBuf::from("/srv/store"),
                "{order}: precisely, with no degradation"
            );
        }
    }

    #[test]
    fn held_root_names_row_by_mount_id_exactly() {
        // RR10 F1 seam unit: the held root is the row whose mount ID
        // equals the `mnt_id` — exactly that row (here row 3, NOT the
        // first `/-row`), and nothing when the ID is omitted or
        // unreadable. No candidates, no vote, no field-4 read.
        let mounts = parse_mountinfo(
            "1 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
             3 1 8:3 / / rw - ext4 /dev/sda3 rw\n\
             5 1 8:5 / /srv/store rw - ext4 /dev/sda5 rw\n",
        );
        assert_eq!(
            held_root(&mounts, Some(3)).expect("row 3 is named").id,
            3,
            "the mnt_id names its row exactly"
        );
        assert_eq!(
            held_root(&mounts, Some(1)).expect("row 1 is named").id,
            1,
            "either layer names directly"
        );
        assert!(
            held_root(&mounts, Some(9)).is_none(),
            "an omitted ID names nothing"
        );
        assert!(held_root(&mounts, None).is_none(), "`None` names nothing");
    }

    #[test]
    fn corrupt_table_note_names_duplicate_ids_honestly() {
        // RR10 minor e2e: duplicate IDs on NON-covering rows (row 3 twice)
        // with a single on-device row covering the store — the held root
        // (1) is known, so the leg reaches landing and renders the honest
        // duplicate-IDs message — never "several mounts" — with no mount
        // pair. Exit 0 (refusal of attribution, not of the leg).
        let scratch = kryprobe_testkit::TempDir::named("boot-corrupt").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        let real = scratch_device(scratch.path());
        let root_dev = if real == "8:1" { "8:7" } else { "8:1" };
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "1 1 {root_dev} / / rw - ext4 /dev/sda1 rw\n\
                 2 1 {real} / {} rw - ext4 /dev/sda2 rw\n\
                 3 1 8:2 / /srv rw - ext4 /dev/sda2 rw\n\
                 3 98 8:9 / /other rw - ext4 /dev/sda9 rw\n",
                scratch.path().join("store").display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(1));
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let err = String::from_utf8_lossy(&stderr);
        assert!(
            err.contains("duplicate mount IDs"),
            "the note names the corruption honestly: {err}"
        );
        assert!(
            !err.contains("several mounts"),
            "a single on-device row is never several: {err}"
        );
        assert!(!err.contains("at mount"), "no mount pair is printed: {err}");
    }

    #[test]
    fn mixed_device_table_with_omitted_root_exits_unidentifiable() {
        // RR10 minor e2e (confirm-before-corrupt): tier-1's valid
        // mixed-device table — two `/-rows` on `0:37` while the held root
        // (tmpfs `0:87`) is omitted — with the seamed `mnt_id` (856)
        // naming no row. Root determination runs FIRST: exit 1 with the
        // honest unidentifiable-root diagnosis, never "corrupt" (the old
        // device precheck cried corrupt here before the diagnosis could
        // run). The store row carries the scratch device, so the refusal
        // comes from the root determination, not from a device nomatch.
        let scratch = kryprobe_testkit::TempDir::named("boot-mixeddev").expect("temp dir");
        let layout = test_layout(scratch.path(), TEST_BOOT_ID);
        seed_refusal_bundle(&layout.rundir);
        let real = scratch_device(scratch.path());
        let fixture = scratch.path().join("mountinfo");
        std::fs::write(
            &fixture,
            format!(
                "857 856 0:37 /outA / rw - btrfs /dev/sda3 rw\n\
                 858 857 {real} /st {} rw - tmpfs tmpfs rw\n\
                 860 857 0:37 /outB / rw - btrfs /dev/sda3 rw\n",
                scratch.path().join("store").display(),
            ),
        )
        .expect("write");
        let mut stderr = Vec::new();
        let code = run_boot_persist_with_mountinfo(&layout, &mut stderr, &fixture, Some(856));
        assert_eq!(code, 1, "stderr: {}", String::from_utf8_lossy(&stderr));
        let err = String::from_utf8_lossy(&stderr);
        assert!(
            err.contains("unidentifiable"),
            "the note names the unidentifiable root: {err}"
        );
        assert!(
            !err.contains("corrupt"),
            "a mismatch against an unconfirmed root is never corruption: {err}"
        );
        assert!(
            !layout.storedir.exists(),
            "refusal precedes any store creation"
        );
    }
}
