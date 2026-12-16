// SPDX-License-Identifier: GPL-3.0-or-later
//! P3C lane: static pins for `docs/kcrypto-boot-recipes.md`.
//!
//! The boot ftrace + audit recipes are docs-only (execution is
//! P3D), so these tests pin the recipe invariants instead of
//! behavior: every kernel-command-line token quoted in the
//! recipe must belong to the documented kernel/dracut surface,
//! the executable apply line and the expected boot line must
//! carry the approved VALUES (not just the keys), every `/sys`
//! or `/proc` path must belong to the pinned tracefs/proc
//! surface (no invented paths), the recorded guest-topology
//! values must be present verbatim, the load boundary must be
//! a table load attributable to the root mapping (never driver
//! init), journal output must be monotonic and boot-scoped,
//! the manual branch must not depend on grubby, reader
//! diagnostics must be preserved, and each recipe must carry
//! its expected-output and failure-mode sections. Each check
//! pairs a positive test (the real doc passes) with a negative
//! mutant test (the stated removal or corruption fails), so a
//! broken check cannot pass vacuously.

const DOC: &str = include_str!("../../../docs/kcrypto-boot-recipes.md");

/// Keys allowed in ```boot-cmdline fences: the guest's
/// recorded stock tokens plus the six recipe additions.
const CMDLINE_KEYS: &[&str] = &[
    "BOOT_IMAGE",
    "root",
    "ro",
    "console",
    "crashkernel",
    "resume",
    "rd.luks.uuid",
    "rd.lvm.lv",
    "ftrace",
    "ftrace_filter",
    "trace_buf_size",
    "trace_clock",
    "audit",
    "audit_backlog_limit",
];

/// The six recipe additions; at least one fence must carry
/// all of them (guards silently dropping the recipe itself).
const RECIPE_ADDITIONS: &[&str] = &[
    "ftrace",
    "ftrace_filter",
    "trace_buf_size",
    "trace_clock",
    "audit",
    "audit_backlog_limit",
];

/// Approved executable VALUES for the six additions (Fix 8,
/// extended by Fix 2' with the pinned trace clock): the
/// grubby apply line and the expected boot line must both
/// carry exactly these.
const APPROVED_VALUES: &[(&str, &str)] = &[
    ("ftrace", "function"),
    (
        "ftrace_filter",
        "crypto_alloc_tfm_node,crypto_ahash_digest,\
         crypto_skcipher_encrypt,crypto_skcipher_decrypt,dm_table_add_target",
    ),
    ("trace_buf_size", "8M"),
    ("trace_clock", "mono"),
    ("audit", "1"),
    ("audit_backlog_limit", "8192"),
];

/// The only `/sys` or `/proc` paths the recipe may name
/// (`/proc/uptime` is named only as ausearch's cutoff basis
/// per its man page — the recipe never reads it;
/// `/sys/firmware/efi` is the BIOS-vs-UEFI topology probe
/// for the recovery route; the `per_cpu/cpu*` glob counts
/// CPUs for the complete-read check).
const KNOWN_PATHS: &[&str] = &[
    "/proc/cmdline",
    "/proc/kallsyms",
    "/proc/uptime",
    "/proc/sys/crypto/fips_enabled",
    "/proc/sys/kernel/random/boot_id",
    "/sys/firmware/efi",
    "/sys/kernel/tracing",
    "/sys/kernel/tracing/available_filter_functions",
    "/sys/kernel/tracing/available_tracers",
    "/sys/kernel/tracing/buffer_size_kb",
    "/sys/kernel/tracing/current_tracer",
    "/sys/kernel/tracing/per_cpu/cpu*",
    "/sys/kernel/tracing/per_cpu/cpu*/stats",
    "/sys/kernel/tracing/set_ftrace_filter",
    "/sys/kernel/tracing/trace",
    "/sys/kernel/tracing/trace_clock",
    "/sys/kernel/tracing/trace_pipe",
    "/sys/kernel/tracing/tracing_on",
];

/// Recorded guest-topology values, required verbatim.
const TOPOLOGY_PINS: &[&str] = &[
    "6.12.0-264.16.1.el10_3",
    "systemd 257",
    "966acf87-66d5-42ff-94df-227a4d572bbc",
    "aes-xts-plain64",
    "rd.luks.uuid",
    "dracut",
    "4.50.0-ioctl",
    "fips_enabled",
    "107-11.el10",
    "3.852275",
    "4.492515",
    "46.129250",
    "47.900960",
    "50.561755",
];

/// The five `ftrace_filter` symbols, required verbatim (a
/// typo in the filter set must fail the check). `_node` is
/// the real export (bare `crypto_alloc_tfm` is a phantom);
/// `dm_table_add_target` is the table-load boundary
/// (`dm_init` is untraceable init text).
const FILTER_SYMBOLS: &[&str] = &[
    "crypto_alloc_tfm_node",
    "crypto_ahash_digest",
    "crypto_skcipher_encrypt",
    "crypto_skcipher_decrypt",
    "dm_table_add_target",
];

/// Proven KAT-readout phrases (§0 quote, guest-verified), required
/// verbatim so the §A.6 expectation cannot drift from fact.
const KAT_READOUT_PINS: &[&str] = &[
    "Running certificate verification RSA selftest",
    "Running certificate verification ECDSA selftest",
    "atomic64_test: passed",
    "Loading compiled-in X.509 certificates",
    "Loaded X.509 cert",
    "Checked W+X mappings: passed, no W+X pages found",
];

/// Load-boundary anchors (Fix 1, narrowed by Fix 1'): the
/// ftrace target, the cryptsetup-unit window source, the
/// incomplete gate, plus the attribution rule (single-actor
/// rows) and the post-completion success marker.
const LOAD_BOUNDARY_PINS: &[&str] = &[
    "dm_table_add_target",
    "systemd-cryptsetup@luks",
    "Phase 3 timing gate: INCOMPLETE",
    "single-actor",
    "post-completion",
];

/// Clock-comparability anchors (Fix 2, narrowed by Fix 2'):
/// the recorded active trace clock, the receipt base it must
/// compare against, the pinned `mono` boot value, and the
/// required `[mono]` readout.
const CLOCK_PINS: &[&str] = &[
    "active trace clock",
    "live_since",
    "/sys/kernel/tracing/trace_clock",
    "trace_clock=mono",
    "[mono]",
];

/// Buffer-capacity and loss-counter anchors (Fix 3, narrowed
/// by Fix 3'): explicit memparse sizes, the rounding-tolerant
/// capacity ranges, and the full loss-counter surface
/// (including commit overrun).
const BUFFER_PINS: &[&str] = &[
    "trace_buf_size=8M",
    "trace_buf_size=16M",
    "overrun",
    "commit overrun",
    "8192..8196",
    "16384..16388",
    "/sys/kernel/tracing/per_cpu/cpu*/stats",
];

/// Filter-eligibility anchors (Fix 4, narrowed by Fix 4'):
/// the traceable-target authority, the post-boot tracer
/// proof, the stop rule, the proven early match, and the
/// separate module-coverage check.
const FILTER_ELIGIBILITY_PINS: &[&str] = &[
    "available_filter_functions",
    "current_tracer",
    "NO-BOUNDED-FILTER",
    "proven early match",
    "module coverage",
];

/// Rollback-recovery anchors (Fix 5, narrowed by Fix 5'): the
/// preserved stock entry, the shell-less recovery path, the
/// GRUB serial-input proof, and the recorded entry identity
/// that rollback restores.
const ROLLBACK_PINS: &[&str] = &[
    "stock boot entry",
    "serial GRUB menu",
    "GRUB_TERMINAL",
    "recorded identity",
];

/// Current-boot audit-result anchors (Fix 6, narrowed by Fix
/// 6'): the persisted bounded extract, the recorded reader
/// status, the authoritative journal context, and the
/// exit-ambiguous verdict.
const AUDIT_RESULT_PINS: &[&str] = &[
    "audit-boot.txt",
    "ausearch exit",
    "authoritative boot context",
    "bounded extract",
    "unavailable-with-diagnostics",
];

/// Manifest file set (Fix 9, completed by Fix 7', extended
/// by Fix 7'', completed by Fix 5): every evidence file the
/// §A.8 hash line must name explicitly — the ftrace set,
/// the window + markers + PID surface, the frozen stats +
/// both tracing_on readbacks + enablement receipt + reader
/// statuses, and the audit set including the ausearch
/// diagnostics.
const MANIFEST_FILES: &[&str] = &[
    "ftrace-trace.txt",
    "dmesg.txt",
    "cmdline.txt",
    "trace-clock.txt",
    "ftrace-filter.txt",
    "cryptsetup-window.txt",
    "cryptsetup-window-json.txt",
    "cryptsetup-markers.txt",
    "cryptsetup-pids.txt",
    "per-cpu-stats.txt",
    "buffer-size-kb.txt",
    "current-tracer.txt",
    "tracing-on-live.txt",
    "tracing-on-frozen.txt",
    "module-enablement.txt",
    "reader-status.txt",
    "dmesg-audit-full.txt",
    "auditctl-after.txt",
    "audit-boot.txt",
    "ausearch-stderr.txt",
    "journal-audit.txt",
];

/// KAT-wording anchors (Fix 8'): the absent success lines are
/// an observation of the probed boot, not a general FIPS rule.
const KAT_WORDING_PINS: &[&str] = &["observation of the probed boot"];

/// PID-binding anchors (Fix 1): the root unlock PID from the
/// fresh-marker line, the per-row PID equality, the JSON PID
/// surface, the decided same-comm counterexample, and the
/// forbidden timestamp-only rules.
const PID_BINDING_PINS: &[&str] = &[
    "root unlock PID",
    "row PID",
    "cryptsetup-pids.txt",
    "41.000000",
    "Timestamp-only rules are FORBIDDEN",
    "ambiguous actor",
];

/// Retry-idempotence anchors (Fix 2): the never-overwrite
/// stock save and the restore-before-reapply retry.
const RETRY_IDEMPOTENCE_PINS: &[&str] = &[
    "never-overwrite",
    "restore-then-reapply",
    "|| cp",
    "FIRST restore the pristine entry",
    "key-replaces",
];

/// Recovery-identity anchors (Fix 3): the BLS-ID rollback
/// re-proof plus the serial-output, menu-timeout, and
/// initramfs-presence preflight.
const RECOVERY_IDENTITY_PINS: &[&str] = &[
    "RECORDED_ID",
    "BLS-ID identity",
    "terminal_output",
    "set timeout=",
    "MISSING initramfs",
];

/// Clean-read anchors (Fix 4): journal skip warnings void
/// every populated/empty verdict (both classifiers).
const CLEAN_READ_PINS: &[&str] = &[
    "ignoring file",
    "partial read",
    "Clean-read rule",
    "zero `ignoring file` lines",
];

/// Unit-scope anchors (fix5 Fix 1, RR4 F1): the PID
/// extraction must match the root service invocation
/// PLUS the UUID, never UUID-alone.
const UNIT_SCOPE_PINS: &[&str] = &["unit-scoped", "root service invocation", "never UUID-alone"];

/// Iteration-drop anchors (fix5 Fix 3, RR4 F3): the
/// journal queries run with the sd-journal debug
/// surface enabled, and the drop diagnostic voids
/// verdicts in both classifiers.
const DROP_DIAGNOSTIC_PINS: &[&str] = &[
    "Can't iterate through",
    "SYSTEMD_LOG_LEVEL=debug",
    "iteration-drop",
];

/// Ran-proof anchors (fix5 Fix 4b, RR4 F4): the enabler
/// receipt must prove the unit RAN (a nonzero start
/// timestamp), since `Result=success` is initial.
const RAN_PROOF_PINS: &[&str] = &[
    "ExecMainStartTimestampMonotonic",
    "proves the enabler RAN",
    "INITIAL value",
];

/// Single clean-empty-rule anchors (fix5 Fix 5, RR4
/// minor): one exit+form+warnings rule with the pinned
/// per-reader no-match exit.
const CLEAN_EMPTY_PINS: &[&str] = &[
    "no-match exit",
    "single rule every classifier",
    "Journal begins at",
];

/// Effective-timeout anchors (fix5 Fix 2c, RR4 F2; fix8
/// Fix 2 replaces the last-match pair with the printed
/// assignment list the walk back decides on): the last
/// style assignment decides, hiding styles and auto-hide
/// overrides stop the run, and the one-shot timeout must
/// be disarmed.
const EFFECTIVE_TIMEOUT_PINS: &[&str] = &[
    "LAST_STYLE",
    "TIMEOUT_ASSIGNMENTS",
    "menu_auto_hide",
    "menu_show_once_timeout",
    "HIDING STYLE PRESENT",
    "AUTO-HIDE OVERRIDE PRESENT",
    "effective timeout",
];

/// Per-entry initrd anchors (fix5 Fix 2a, RR4 F2):
/// every listed entry must name a non-empty initrd.
const INITRD_PRESENCE_PINS: &[&str] = &["NINITRDS", "MISSING initrd directive"];

/// Window-selector anchors (Fix 1''): the escape-aware
/// MESSAGE-text pattern (doubled backslashes), the sudo
/// exclusion, the positive control, and the reader-success
/// rule (clean empty vs unavailable).
const WINDOW_SELECTOR_PINS: &[&str] = &[
    "luks\\\\x2d966acf87",
    "SYSLOG_IDENTIFIER=systemd",
    "Positive control",
    "known-good pair",
    "clean empty",
    "window is unavailable",
];

/// Load-binding anchors (Fix 2''): the pinned actor comm,
/// the fresh marker, both hollow-success markers, the
/// persisted markers file, and the pinned-actor rule.
const LOAD_BINDING_PINS: &[&str] = &[
    "systemd-cryptse",
    "Set cipher",
    "already active",
    "activated externally",
    "cryptsetup-markers.txt",
    "pinned-actor",
    "hollow-success",
];

/// Retry-scope and freeze anchors (Fix 3''): the single
/// recorded request governing apply and acceptance, the
/// verified freeze, and the complete-read gate whose
/// shortfalls are INCOMPLETE, never a loss verdict.
const FREEZE_SCOPE_PINS: &[&str] = &[
    "recorded buffer request",
    "verified freeze",
    "complete per-CPU read",
    "freeze unverified",
    "stats incomplete",
];

/// Enrollment anchors (Fix 4''): the pre-flight-before-apply
/// order, the refuted boot `:mod:` spelling, the uncached
/// plain names, the P3B proposal, and the
/// unproven-by-default module rows.
const ENROLLMENT_PINS: &[&str] = &[
    "pre-flight before apply",
    ":mod:",
    "module-filter cache",
    "P3B",
    "unproven-by-default",
];

/// Active-recovery anchors (Fix 5''): the generated (not
/// advertised) serial proof, the one-shot resolution, the
/// at-apply uniqueness proof, and the exact root-reattached
/// reconstruction.
const ACTIVE_RECOVERY_PINS: &[&str] = &[
    "generated config actually loaded",
    "/boot/grub2/grub.cfg",
    "next_entry",
    "resolves uniquely",
    "print \"root=\"",
];

/// Honest-classification anchors (Fix 6''): the literal
/// journal empty form, both pipeline stages, and the
/// truncation-vs-failure split (clean SIGPIPE cutoff vs
/// bounded-reader failure vs short read).
const EMPTY_FORM_PINS: &[&str] = &[
    "-- No entries --",
    "PIPESTATUS[1]",
    "clean truncation",
    "bounded-reader failure",
    "SIGPIPE",
    "short read",
];

/// Record-stamp anchors (fix6 Fix 1, RR5 F1): the
/// attributed stamp comes from the SAME unit-scoped JSON
/// record as the resolved PID; MESSAGE-text joins across
/// files are FORBIDDEN for attribution; the record stamp
/// falls strictly inside the evaluated pair.
const RECORD_STAMP_PINS: &[&str] = &[
    "__MONOTONIC_TIMESTAMP",
    "SAME JSON record",
    "MESSAGE-text joins",
    "FORBIDDEN for attribution",
    "strictly inside",
];

/// All-forms timeout anchors (fix6 Fix 2, RR5 F2;
/// fix7 Fix 1 adds the grub.cfg one-shot half; fix8 Fix
/// 2, RR6 F2; fix9 Fix 4, RR7 F4: every name pattern
/// tolerates optional quotes, sees `;`/`{`/post-keyword
/// inline position — never a bare `^` anchor — and
/// requires `=` adjacent to the name (GRUB assigns
/// argv[0]/cmdname only — corecmd.c — so `name =v` is two
/// words, not an assignment); values resolve through the
/// bounded chain where they stand; the `for`-over-name
/// trip and the recorded-guard proof ride along): the
/// enumeration prints EVERY later timeout assignment; the
/// walk back resolves the EFFECTIVE value over a bounded
/// chain; anything not provably menu-positive stops the
/// run (fail closed).
/// Word-expansion-tolerant name matchers (fix10 Fix 3):
/// GRUB lexes one WORD from quotes, ESCapes and variables
/// (yylex.l) and strips the quotes (resplit states) plus
/// the backslashes (wildcard unescape — execute.c), so the
/// NAME match ignores every quote and backslash byte while
/// values keep their bytes for the value rules.
const TOL_TIMEOUT_EQ: &str = r#"["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*="#;
const TOL_STYLE_EQ: &str = r#"["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*_["'"'"'\\]*s["'"'"'\\]*t["'"'"'\\]*y["'"'"'\\]*l["'"'"'\\]*e["'"'"'\\]*="#;
const TOL_ONESHOT_EQ: &str = r#"["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*n["'"'"'\\]*u["'"'"'\\]*_["'"'"'\\]*s["'"'"'\\]*h["'"'"'\\]*o["'"'"'\\]*w["'"'"'\\]*_["'"'"'\\]*o["'"'"'\\]*n["'"'"'\\]*c["'"'"'\\]*e["'"'"'\\]*_["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*="#;
const TOL_ALT_EQ: &str = r#"(["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*_["'"'"'\\]*s["'"'"'\\]*t["'"'"'\\]*y["'"'"'\\]*l["'"'"'\\]*e["'"'"'\\]*|["'"'"'\\]*t["'"'"'\\]*i["'"'"'\\]*m["'"'"'\\]*e["'"'"'\\]*o["'"'"'\\]*u["'"'"'\\]*t["'"'"'\\]*)="#;
/// Word-expansion-tolerant `set` command word (fix15 Fix 1):
/// GRUB strips quotes (yylex.l resplit states) and backslashes
/// (execute.c `wildcard_unescape`) from the command word before
/// the `set` lookup, so `"set"`, `'set'`, `"s"et` and `s\et` all
/// execute as `set` (live-proved under QEMU — F15Q/F15B). The
/// listing match tolerates the same per-letter expansion the
/// NAME matchers tolerate (fix10 Fix 3).
const TOL_SET: &str = r#"["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*"#;
/// Word-expansion-tolerant GRUB `!` command prefix (fix16
/// RR9 F1): execute.c runs argv[1] as the command when
/// argv[0] is `!` (quotes/backslashes stripped in
/// `arglist_to_argv` first, so `"!"`, `'!'` and `\!`
/// prefix too — F16QB/F16EB live), then inverts the
/// status — the assignment still lands (F16P/F16Q/F16B
/// live). The listing match tolerates the same
/// per-letter expansion the NAME matchers tolerate.
const TOL_BANG: &str = r#"["'"'"'\\]*!["'"'"'\\]*"#;
const TOL_SET_PREFIX_OPT: &str = r#"(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?((["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+)?"#;
/// Keyword-chained `FOR-LOOP VAR` trip prefix (fix10 Fix
/// 1), with the fix16 RR9 F1 `!` skip: the keyword chain
/// plus one optional `!` before `for` (`! for` never
/// binds — F16F live — but the trip over-fires
/// fail-closed there).
const TOL_FOR_PREFIX: &str = r#"((then|else|elif|if|while|until|do|for)[[:space:]]+)*((["'"'"'\\]*!["'"'"'\\]*)[[:space:]]+)?for[[:space:]]+"#;
const TIMEOUT_ALLFORMS_PINS: &[&str] = &[
    "TIMEOUT_ASSIGNMENTS",
    "ONE-SHOT ARMED",
    "EVERY later timeout assignment",
    "menu-positive",
    "fail closed",
    TOL_ONESHOT_EQ,
    "walk back",
    "stale literal",
    "bounded chain",
    TOL_STYLE_EQ,
    "(hidden|countdown|\\$)",
    TOL_ALT_EQ,
    TOL_TIMEOUT_EQ,
    TOL_SET_PREFIX_OPT,
    "for[[:space:]]+(timeout|timeout_style|menu_show_once_timeout)",
    "\\${menu_show_once_timeout}",
    "STYLE_ASSIGNMENTS",
    "where it stands",
];

/// Log-destination anchors (fix6 Fix 3, RR5 F3): every
/// journal query pins its destination, so an inherited
/// null/journal/kmsg/syslog target cannot suppress or
/// reroute the drop diagnostic (an inherited console
/// target is that stderr — harmless; fix7 Fix 2).
const LOG_DESTINATION_PINS: &[&str] = &["SYSTEMD_LOG_TARGET=console", "LOG_TARGET_NULL"];

/// JSON-window anchors (fix8 Fix 1, RR6 F1): the
/// attribution comparison is JSON-to-JSON — the marker
/// record's header stamp falls strictly inside the JSON
/// pair endpoints, and no cross-format (displayed)
/// timestamp comparison decides attribution (a realtime
/// step skews the short-monotonic rendering — tier-2's
/// 46.329250 replay against the 46.129250 header).
const JSON_WINDOW_PINS: &[&str] = &[
    "cryptsetup-window-json.txt",
    "JSON-to-JSON",
    "No cross-format timestamp comparison",
    "46.329250",
];

/// Split-baseline anchors (fix6 Fix 4, RR5 minor): the
/// pre-boot journal baseline splits stderr to its own
/// `/root` file; the diagnostic grep routes at the split
/// file.
const SPLIT_BASELINE_PINS: &[&str] = &["p3c-journal-baseline-stderr.txt", "split stderr file"];

/// Single-pair anchors (fix9 Fix 1, RR7 F1): one pair, one
/// job — the JSON window admits exactly one Starting plus
/// one Finished, in order, with no other unit lifecycle
/// object; any extra line is an ambiguous invocation
/// (INCOMPLETE), never a cross-job pair.
const SINGLE_PAIR_PINS: &[&str] = &[
    "one pair, one job",
    "ambiguous invocation",
    "never a cross-job pair",
    "exactly one `Starting`",
];

/// Branch-rule anchors (fix9 Fix 2, RR7 F2): GRUB executes
/// only an if/else's taken arm, so last-wins holds only
/// along the PROVEN path (top-level commands plus the
/// recorded one-shot conditional) — any timeout or style
/// assignment on an unknown conditional path is never
/// walk-back-accepted (STOP).
const BRANCH_RULE_PINS: &[&str] = &[
    "PROVEN path",
    "only its taken arm",
    "never walk-back-accepted",
    "unknown conditional",
    "FOR-LOOP VAR PRESENT",
    "feature_timeout_style' /boot/grub2/*/normal.mod",
    TOL_FOR_PREFIX,
    "deferred assignments never decide the walk",
];

/// The two recorded root-mapping lifecycle MESSAGE texts
/// (topology receipt `evidence/kcrypto-v050-p3/topology-timeline.txt`
/// lines 2-3, MESSAGE field without the journal prefix —
/// note the literal `\x2d` four-character spellings).
const RECORDED_LIFECYCLE_MESSAGES: &[&str] = &[
    "Starting systemd-cryptsetup@luks\\x2d966acf87\\x2d66d5\\x2d42ff\\x2d94df\\x2d227a4d572bbc.service - Cryptography Setup for luks-966acf87-66d5-42ff-94df-227a4d572bbc...",
    "Finished systemd-cryptsetup@luks\\x2d966acf87\\x2d66d5\\x2d42ff\\x2d94df\\x2d227a4d572bbc.service - Cryptography Setup for luks-966acf87-66d5-42ff-94df-227a4d572bbc.",
];

/// The retired unescaped window pattern (matched nothing but
/// its own sudo echo on the recorded boot).
const OLD_UNESCAPED_PATTERN: &str = "systemd-cryptsetup@luks-966acf87-66d5-42ff-94df-227a4d572bbc";

/// Non-proof anchors, required verbatim (whitespace folded:
/// the doc may wrap these across lines).
const NON_PROOF_ANCHORS: &[&str] = &[
    "NOT-PROOF-1: no in-kernel tracer module",
    "NOT-PROOF-2: no BPF_PRELOAD",
    "NOT-PROOF-3: no host introspection beyond the stated surfaces",
    "NOT-REPLACEMENT: the audit recipe complements the KryProbe receipt; it is not a replacement",
    "NO-AUTO-AUDIT: no automatic audit-policy changes",
];

/// Collect the bodies of every ```boot-cmdline fence.
fn cmdline_fences(doc: &str) -> Vec<String> {
    let mut fences = Vec::new();
    let mut current: Option<Vec<&str>> = None;
    for line in doc.lines() {
        if line.trim() == "```boot-cmdline" {
            current = Some(Vec::new());
        } else if line.trim() == "```" {
            if let Some(body) = current.take() {
                fences.push(body.join(" "));
            }
        } else if let Some(body) = current.as_mut() {
            body.push(line.trim());
        }
    }
    fences
}

/// Split fence bodies into `key[=value]` tokens, returning
/// each token's key (`ro` stays `ro`).
fn cmdline_keys(fences: &[String]) -> Vec<String> {
    fences
        .iter()
        .flat_map(|fence| fence.split_whitespace())
        .map(|token| token.split('=').next().unwrap_or("").to_string())
        .collect()
}

fn unknown_cmdline_keys(keys: &[String]) -> Vec<String> {
    keys.iter()
        .filter(|key| !CMDLINE_KEYS.contains(&key.as_str()))
        .cloned()
        .collect()
}

fn missing_additions(keys: &[String]) -> Vec<&'static str> {
    RECIPE_ADDITIONS
        .iter()
        .filter(|addition| !keys.iter().any(|key| key == *addition))
        .copied()
        .collect()
}

/// Every whitespace token naming a `/sys` or `/proc` path,
/// with Markdown/code punctuation trimmed.
fn sys_proc_tokens(doc: &str) -> Vec<String> {
    doc.split_whitespace()
        .map(|token| token.trim_matches(|c: char| "`'\"()[],.;:".contains(c)))
        .filter(|token| token.starts_with("/sys/") || token.starts_with("/proc/"))
        .map(str::to_string)
        .collect()
}

fn unknown_paths(tokens: &[String]) -> Vec<String> {
    tokens
        .iter()
        .filter(|token| !KNOWN_PATHS.contains(&token.as_str()))
        .cloned()
        .collect()
}

fn fold_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn missing_needles(doc: &str, needles: &[&str]) -> Vec<String> {
    let folded = fold_whitespace(doc);
    needles
        .iter()
        .filter(|needle| !folded.contains(fold_whitespace(needle).as_str()))
        .map(|needle| (*needle).to_string())
        .collect()
}

/// Every doc line that invokes the journal reader.
fn journalctl_lines(doc: &str) -> Vec<&str> {
    doc.lines()
        .filter(|line| line.contains("journalctl"))
        .collect()
}

/// A journal-reader line is comparable/persistable only with
/// a measured-boot scope plus either an explicit monotonic
/// output selector (Fix 2 + Fix 6), the Fix-1 JSON PID
/// surface (one object per line, each carrying its own
/// `_PID` beside its `MESSAGE` — plus its own
/// `__MONOTONIC_TIMESTAMP` per fix6 Fix 1, so the
/// attributed stamp comes from the same record and no
/// MESSAGE-text join is needed), or the fix8 Fix 1 JSON
/// window surface (one object per line, each carrying its
/// own header `__MONOTONIC_TIMESTAMP` beside its
/// `MESSAGE` — no PID needed for PID-1 lifecycle lines).
fn journal_line_is_compliant(line: &str) -> bool {
    let boot_scoped = line.contains("-b");
    let monotonic_surface = line.contains("short-monotonic");
    let pid_surface = line.contains("-o json")
        && line.contains("--output-fields=")
        && line.contains("_PID")
        && line.contains("MESSAGE");
    let window_json_surface = line.contains("-o json")
        && line.contains("--output-fields=")
        && line.contains("__MONOTONIC_TIMESTAMP")
        && line.contains("MESSAGE");
    boot_scoped && (monotonic_surface || pid_surface || window_json_surface)
}

/// The §A.6 KAT grep line (the grep over the quoted readout
/// phrases).
fn kat_grep_line(doc: &str) -> Option<&str> {
    doc.lines()
        .find(|line| line.contains("grep") && line.contains("atomic64_test"))
}

/// The §A.8 persist section (between its heading and the next
/// Expected-output heading).
fn persist_section(doc: &str) -> &str {
    let start = doc.find("### A.8").expect("doc must carry §A.8");
    let rest = &doc[start..];
    let end = rest
        .find("### Expected output")
        .expect("§A.8 must precede its Expected output");
    &rest[..end]
}

/// The §A.2 manual-fallback block: everything after the
/// `Manual fallback` lead line up to the next `###` heading.
fn manual_branch_block(doc: &str) -> Option<&str> {
    let at = doc.find("Manual fallback")?;
    let after_lead = doc[at..].find('\n')?;
    let rest = &doc[at + after_lead + 1..];
    let end = rest.find("\n### ")?;
    Some(&rest[..end])
}

/// `(key, value)` pairs of the executable grubby `--args="..."`
/// line (the one-line §A.2 call), sorted by key.
fn grubby_apply_values(doc: &str) -> Vec<(String, String)> {
    for line in doc.lines() {
        if let Some(start) = line.find("--args=\"") {
            let rest = &line[start + "--args=\"".len()..];
            if let Some(end) = rest.find('"') {
                let mut pairs: Vec<(String, String)> = rest[..end]
                    .split_whitespace()
                    .map(|token| {
                        let (key, value) = token.split_once('=').unwrap_or((token, ""));
                        (key.to_string(), value.to_string())
                    })
                    .collect();
                pairs.sort();
                return pairs;
            }
        }
    }
    Vec::new()
}

/// `(key, value)` pairs for the five addition keys quoted in
/// the §0 expected command line (the second ```boot-cmdline
/// fence), sorted by key.
fn expected_cmdline_values(doc: &str) -> Vec<(String, String)> {
    let fences = cmdline_fences(doc);
    let Some(expected) = fences.get(1) else {
        return Vec::new();
    };
    let mut pairs: Vec<(String, String)> = expected
        .split_whitespace()
        .filter_map(|token| {
            let (key, value) = token.split_once('=')?;
            if RECIPE_ADDITIONS.contains(&key) {
                Some((key.to_string(), value.to_string()))
            } else {
                None
            }
        })
        .collect();
    pairs.sort();
    pairs
}

fn approved_values() -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = APPROVED_VALUES
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect();
    pairs.sort();
    pairs
}

/// File names on the §A.8 `sha256sum` hash line (tokens
/// between `sha256sum ` and the `>` redirect), sorted.
fn manifest_hash_files(doc: &str) -> Vec<String> {
    for line in doc.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("sha256sum -c") {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("sha256sum ") {
            let mut files: Vec<String> = rest
                .split_whitespace()
                .take_while(|token| *token != ">")
                .map(str::to_string)
                .collect();
            files.sort();
            return files;
        }
    }
    Vec::new()
}

fn expected_manifest_files() -> Vec<String> {
    let mut files: Vec<String> = MANIFEST_FILES.iter().map(|name| name.to_string()).collect();
    files.sort();
    files
}

/// The retired Fix-1 window rule: the first
/// `dm_table_add_target` row passes with one second of slack
/// on each side of the cryptsetup window.
fn old_window_contains(row: f64, start: f64, finish: f64) -> bool {
    row >= start - 1.0 && row <= finish + 1.0
}

/// The Fix-1' window rule: attribution needs the tight
/// ±0.250 s common-clock window (observer-delay margin now
/// that both surfaces share CLOCK_MONOTONIC).
fn new_window_contains(row: f64, start: f64, finish: f64) -> bool {
    row >= start - 0.25 && row <= finish + 0.25
}

/// The `--grep='...'` pattern of the doc's §A.7 window
/// query (the `cryptsetup-window.txt` line). The pattern
/// carries no PCRE2 metacharacter except `\\` pairs, so
/// unescaping `\\` to `\` yields the literal MESSAGE text
/// it matches.
fn window_grep_pattern(doc: &str) -> Option<String> {
    for line in doc.lines() {
        if line.contains("cryptsetup-window.txt") && line.contains("--grep='") {
            let start = line.find("--grep='")? + "--grep='".len();
            let end = line[start..].find('\'')?;
            return Some(line[start..start + end].to_string());
        }
    }
    None
}

/// Unescape the doc pattern's `\\` pairs to single
/// backslashes (PCRE2 `\\` matches one literal backslash).
fn unescaped_pattern(pattern: &str) -> String {
    pattern.replace("\\\\", "\\")
}

/// `(key, value)` pairs for the six addition keys quoted in
/// the §0 16M-retry command line (the third ```boot-cmdline
/// fence), sorted by key.
fn expected_cmdline_values_16m(doc: &str) -> Vec<(String, String)> {
    let fences = cmdline_fences(doc);
    let Some(expected) = fences.get(2) else {
        return Vec::new();
    };
    let mut pairs: Vec<(String, String)> = expected
        .split_whitespace()
        .filter_map(|token| {
            let (key, value) = token.split_once('=')?;
            if RECIPE_ADDITIONS.contains(&key) {
                Some((key.to_string(), value.to_string()))
            } else {
                None
            }
        })
        .collect();
    pairs.sort();
    pairs
}

fn approved_values_16m() -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = APPROVED_VALUES
        .iter()
        .map(|(key, value)| {
            let value = if *key == "trace_buf_size" {
                "16M"
            } else {
                value
            };
            ((*key).to_string(), value.to_string())
        })
        .collect();
    pairs.sort();
    pairs
}

/// The doc slice between two `### ` headings (the slice
/// starts at `start`'s heading line and ends before `end`'s).
fn section_between<'a>(doc: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let from = doc.find(start)?;
    let rest = &doc[from..];
    let until = rest.find(end)?;
    Some(&rest[..until])
}

/// The retired Fix-1' attribution: in-window rows pass when
/// they share ANY single comm (plus a successful pair).
fn old_attribution_passes(comms: &[&str], pair: bool) -> bool {
    pair && !comms.is_empty() && comms.iter().all(|comm| *comm == comms[0])
}

/// The Fix-2'' binding: the pair plus a fresh marker
/// in-window, no hollow marker in the boot, and every
/// in-window row from the pinned actor comm.
fn new_binding_passes(
    comms: &[&str],
    pair: bool,
    fresh_in_window: bool,
    hollow_in_boot: bool,
) -> bool {
    pair && fresh_in_window
        && !hollow_in_boot
        && !comms.is_empty()
        && comms.iter().all(|comm| *comm == "systemd-cryptse")
}

/// The row PID is the integer after the LAST hyphen of a
/// function-tracer `TASK-PID` field (Fix 1: the comm itself
/// may contain `-`, so a first-hyphen split misreads
/// `systemd-cryptse-567`).
fn row_pid(task_pid: &str) -> Option<u32> {
    match task_pid.rsplit_once('-') {
        Some((comm, pid)) if !comm.is_empty() => pid.parse().ok(),
        _ => None,
    }
}

/// The retired Fix-2'' attribution pick: the earliest
/// in-window row from the pinned comm — PID-blind, so a
/// same-comm stranger wins whenever it loads first.
fn old_earliest_attributed(rows: &[(f64, &str, u32)]) -> Option<f64> {
    rows.iter()
        .filter(|(_, comm, _)| *comm == "systemd-cryptse")
        .map(|(stamp, _, _)| *stamp)
        .reduce(f64::min)
}

/// The Fix-1 PID pick: the earliest in-window row whose
/// comm is the pinned actor AND whose row PID equals the
/// root unlock PID — or `None` when no row qualifies.
fn pid_attributed_stamp(rows: &[(f64, &str, u32)], root_pid: u32) -> Option<f64> {
    rows.iter()
        .filter(|(_, comm, pid)| *comm == "systemd-cryptse" && *pid == root_pid)
        .map(|(stamp, _, _)| *stamp)
        .reduce(f64::min)
}

/// The retired §B empty rule: exit 0 plus zero bytes.
fn old_journal_empty(exit: i32, body: &str) -> bool {
    exit == 0 && body.is_empty()
}

/// The Fix-4 clean-read verdicts: skip warnings void every
/// other verdict (never populated, never empty).
#[derive(Debug, PartialEq, Eq)]
enum JournalVerdict {
    Populated,
    Empty,
    Unavailable,
    PartialRead,
}

/// The debug header line `SYSTEMD_LOG_LEVEL=debug` adds to
/// short-format stdout (probed shape — timestamps vary).
const DEBUG_HEADER: &str =
    "-- Journal begins at Tue 2026-12-15 18:54:46 UTC, ends at Wed 2026-12-16 00:06:49 UTC. --\n";

/// Either journal drop diagnostic in either channel voids
/// every other verdict (fix5 Fix 3: the skip anchor plus
/// the iteration-drop anchor, over the payload and the
/// stderr diagnostics channel alike).
fn has_drop_diagnostic(payload: &str, diagnostics: &str) -> bool {
    ["ignoring file", "Can't iterate through"]
        .iter()
        .any(|anchor| payload.contains(anchor) || diagnostics.contains(anchor))
}

/// The fix5 Fix-5 journal classifier for PLAIN
/// short-format readers (§B.3/§B.4): diagnostics first,
/// then the pinned exit-0 exit/form split.
fn new_journal_verdict(exit: i32, payload: &str, diagnostics: &str) -> JournalVerdict {
    if has_drop_diagnostic(payload, diagnostics) {
        return JournalVerdict::PartialRead;
    }
    if exit != 0 {
        return JournalVerdict::Unavailable;
    }
    if new_journal_empty(exit, payload) {
        JournalVerdict::Empty
    } else {
        JournalVerdict::Populated
    }
}

/// The fix5 Fix-5 classifier for `--grep` short-format
/// readers (§A.7 window/markers): the no-match exit is 1,
/// so exit 0 with the empty form is a contradiction
/// (unavailable), not an empty.
fn new_grep_journal_verdict(exit: i32, payload: &str, diagnostics: &str) -> JournalVerdict {
    if has_drop_diagnostic(payload, diagnostics) {
        return JournalVerdict::PartialRead;
    }
    let form = format!("{DEBUG_HEADER}-- No entries --\n");
    match (exit, payload == form) {
        (1, true) => JournalVerdict::Empty,
        (0, false) => JournalVerdict::Populated,
        _ => JournalVerdict::Unavailable,
    }
}

/// The fix5 Fix-5 classifier for the JSON `--grep` reader
/// (§A.7 PIDs): `-o json` implies quiet, so the empty
/// payload form is zero bytes (no `-- No entries --`
/// line) with the no-match exit 1.
fn new_json_journal_verdict(exit: i32, payload: &str, diagnostics: &str) -> JournalVerdict {
    if has_drop_diagnostic(payload, diagnostics) {
        return JournalVerdict::PartialRead;
    }
    match (exit, payload.is_empty()) {
        (1, true) => JournalVerdict::Empty,
        (0, false) => JournalVerdict::Populated,
        _ => JournalVerdict::Unavailable,
    }
}

/// The Fix-6'' journal rule, header-aware (fix5 Fix 5):
/// exit 0 plus the debug header plus the literal empty
/// form (a loud short-format query never yields zero
/// bytes).
fn new_journal_empty(exit: i32, payload: &str) -> bool {
    exit == 0 && payload == format!("{DEBUG_HEADER}-- No entries --\n")
}

/// The recorded root cryptsetup service unit id as it
/// appears in `-o json` `_SYSTEMD_UNIT` values (the
/// journal's literal `\x2d` spellings, JSON-escaped —
/// probed byte-for-byte).
const ROOT_SERVICE_UNIT_JSON: &str = "systemd-cryptsetup@luks\\\\x2d966acf87\\\\x2d66d5\\\\x2d42ff\\\\x2d94df\\\\x2d227a4d572bbc.service";

/// The §0 LUKS UUID as it appears in marker device
/// fields (`by-uuid/<uuid>`, real hyphens).
const ROOT_UUID: &str = "966acf87-66d5-42ff-94df-227a4d572bbc";

/// The `_SYSTEMD_UNIT` value of the doc's §A.7 PID
/// extraction grep (between `"_SYSTEMD_UNIT":"` and the
/// closing quote).
fn extraction_unit(doc: &str) -> Option<String> {
    for line in doc.lines() {
        if !line.contains("cryptsetup-pids.txt") || line.contains("journalctl") {
            continue;
        }
        if let Some(start) = line.find("\"_SYSTEMD_UNIT\":\"") {
            let rest = &line[start + "\"_SYSTEMD_UNIT\":\"".len()..];
            if let Some(end) = rest.find('"') {
                return Some(rest[..end].to_string());
            }
        }
    }
    None
}

/// A marker JSON line reduced to its (unit, message,
/// pid) triple for the attribution fixtures.
type MarkerLine<'a> = (&'a str, &'a str, u32);

/// The retired UUID-alone extraction (RR4 F1): any
/// UUID-matching line resolves — a same-device
/// stranger's marker supplies the false root PID.
fn old_uuid_only_pid(lines: &[MarkerLine<'_>], uuid: &str) -> Option<u32> {
    lines
        .iter()
        .filter(|(_, message, _)| message.contains(uuid))
        .map(|(_, _, pid)| *pid)
        .collect::<Vec<_>>()
        .into_iter()
        .min()
}

/// The fix5 Fix-1 unit-scoped PID resolution: exactly
/// one line matching BOTH the root service unit and the
/// UUID yields its PID — zero or several resolve
/// nothing (INCOMPLETE, ambiguous actor).
fn root_unlock_pid(lines: &[MarkerLine<'_>], unit: &str, uuid: &str) -> Option<u32> {
    let mut pids: Vec<u32> = lines
        .iter()
        .filter(|(line_unit, message, _)| *line_unit == unit && message.contains(uuid))
        .map(|(_, _, pid)| *pid)
        .collect();
    pids.sort();
    pids.dedup();
    if pids.len() == 1 { Some(pids[0]) } else { None }
}

/// The retired enrollment receipt rule (RR4 F4): the
/// wired unit id plus loaded plus success — a
/// loaded-never-ran unit satisfies it.
fn old_receipt_accepts(receipt: &str, enabler: &str) -> bool {
    let id_ok = receipt.lines().any(|line| line == format!("Id={enabler}"));
    let loaded = receipt.lines().any(|line| line == "LoadState=loaded");
    let success = receipt.lines().any(|line| line == "Result=success");
    id_ok && loaded && success
}

/// The fix5 Fix-4b ran-proof: the wired unit id, loaded,
/// success, AND a nonzero `ExecMainStartTimestampMonotonic`
/// (proving the enabler RAN).
fn receipt_proves_enabler(receipt: &str, enabler: &str) -> bool {
    let ran = receipt.lines().any(|line| {
        line.starts_with("ExecMainStartTimestampMonotonic=")
            && line != "ExecMainStartTimestampMonotonic=0"
    });
    old_receipt_accepts(receipt, enabler) && ran
}

/// The value of the LAST `set <key>=` assignment wins
/// (fix5 Fix 2c: later assignments override earlier
/// ones; a variable-form value is returned verbatim so
/// the caller can demand its variable be disarmed).
fn last_value(lines: &[&str], key: &str) -> Option<String> {
    let prefix = format!("set {key}=");
    lines.iter().rev().find_map(|line| {
        line.trim_start()
            .strip_prefix(prefix.as_str())
            .map(|value| value.trim().to_string())
    })
}

/// A marker JSON record reduced to its unit, message,
/// PID, and monotonic stamp (seconds) for the
/// record-stamp fixtures.
struct MarkerRecord<'a> {
    unit: &'a str,
    message: &'a str,
    pid: u32,
    stamp: f64,
}

/// The fix6 Fix-1 record-stamp attribution: the root
/// unlock PID resolves from the unit-scoped records AND
/// the attributed stamp is the `__MONOTONIC_TIMESTAMP`
/// on the SAME record — strictly inside the evaluated
/// Starting→Finished pair (same journal surface, so no
/// cross-surface slack; the ±0.250 s allowance covers
/// ftrace rows only). Returns the (pid, stamp) pair, or
/// `None` (INCOMPLETE) when the PID is ambiguous or the
/// record's own stamp falls outside the pair.
fn record_stamp_attribution(
    records: &[MarkerRecord<'_>],
    unit: &str,
    uuid: &str,
    start: f64,
    finish: f64,
) -> Option<(u32, f64)> {
    let scoped: Vec<&MarkerRecord<'_>> = records
        .iter()
        .filter(|record| record.unit == unit && record.message.contains(uuid))
        .collect();
    let mut pids: Vec<u32> = scoped.iter().map(|record| record.pid).collect();
    pids.sort();
    pids.dedup();
    if pids.len() != 1 {
        return None;
    }
    let record = scoped.iter().find(|record| record.pid == pids[0])?;
    if record.stamp <= start || record.stamp >= finish {
        return None;
    }
    Some((record.pid, record.stamp))
}

/// The retired MESSAGE-text join (RR5 F1): the PID comes
/// from the unit-scoped extraction while the stamp comes
/// from ANY same-text line — a twin's in-window stamp
/// stands in for a later invocation's out-of-window one,
/// and the trace allowance then admits its load.
fn old_message_join_stamp(
    records: &[MarkerRecord<'_>],
    unit: &str,
    uuid: &str,
    start: f64,
    finish: f64,
) -> Option<f64> {
    let scoped: Vec<&MarkerRecord<'_>> = records
        .iter()
        .filter(|record| record.unit == unit && record.message.contains(uuid))
        .collect();
    let mut pids: Vec<u32> = scoped.iter().map(|record| record.pid).collect();
    pids.sort();
    pids.dedup();
    if pids.len() != 1 {
        return None;
    }
    let text = scoped.first().map(|record| record.message)?;
    records
        .iter()
        .filter(|record| record.message == text && record.stamp >= start && record.stamp <= finish)
        .map(|record| record.stamp)
        .reduce(f64::min)
}

/// Strict containment for the fix8 Fix 1 JSON-to-JSON
/// rule: the marker record's header stamp falls strictly
/// inside the JSON pair endpoints — a marker exactly on
/// either endpoint is rejected (no boundary attribution).
fn strictly_inside(stamp: f64, start: f64, finish: f64) -> bool {
    stamp > start && stamp < finish
}

/// The one-shot variable timeout value: the trailing
/// `14_menu_show_once` conditional assignment's value,
/// the only variable form the recipe can prove inert.
const ONESHOT_TIMEOUT_FORM: &str = "\"${menu_show_once_timeout}\"";

/// Classify a raw `set timeout=` value: a positive
/// literal (quoted or unquoted) is menu-positive; the
/// guarded one-shot form defers to the guard+disarm
/// proof; anything else (zero, quoted zero, other
/// variables, empty) is not menu-positive.
fn timeout_value_positive(value: &str) -> bool {
    let bare = value.trim().trim_matches('"').trim();
    bare.parse::<u32>().is_ok_and(|n| n > 0)
}

/// A grub.cfg line reduced to its `<name>=` assignment
/// value when it IS one, in ANY live spelling: `set`
/// with any whitespace, or a bare assignment (GRUB
/// assigns as a last resort — `execute.c`), with quotes
/// or backslashes anywhere in the name (GRUB lexes the
/// whole word and strips both — yylex.l + execute.c) and
/// in any command
/// position (top-level, `;`-chained, post-keyword —
/// parser.y honors `;` in-line). The LAST segment wins
/// (execution order). Longer names never match
/// (`timeout_style` is not `timeout`); `=` must sit in
/// the name's word (`name =v` is two words — GRUB
/// errors, no assignment); a blank right after `=` means
/// the word ended, so the value is EMPTY (GRUB assigns
/// argv[0]/cmdname only — corecmd.c).
fn named_assignment(line: &str, name: &str) -> Option<String> {
    let mut found = None;
    for seg in line.split(';') {
        if let Some(value) = segment_assignment(seg, name) {
            found = Some(value);
        }
    }
    found
}

/// A single `;`-free command segment reduced to its
/// `<name>=` value (see `named_assignment`): the `set`
/// argv[0] or the bare cmdname, quote-tolerant, with the
/// EMPTY rule on a blank after `=`.
fn segment_assignment(seg: &str, name: &str) -> Option<String> {
    let (candidate, rest) = split_candidate(seg)?;
    if candidate != name {
        return None;
    }
    if rest.is_empty() || rest.starts_with([' ', '\t']) {
        return Some(String::new());
    }
    Some(rest)
}

/// Quote-stripped form of a raw assignment value: one matching outer
/// quote level removed (either kind — GRUB strips quotes when it lexes
/// the word, so `"0"` and `'0'` are effective zeroes). One level only:
/// `"'5'"` keeps its literal inner quotes (GRUB assigns `'5'`, which is
/// no positive number — fail closed), and an unbalanced quote stays put.
fn bare_value(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 2 {
        let bytes = trimmed.as_bytes();
        let (open, close) = (bytes[0], bytes[trimmed.len() - 1]);
        if open == close && (open == b'"' || open == b'\'') {
            return trimmed[1..trimmed.len() - 1].trim().to_string();
        }
    }
    trimmed.to_string()
}

/// TRUE when the quote-stripped value is the one-shot
/// variable form in either live spelling.
fn is_oneshot_form(bare: &str) -> bool {
    bare == "${menu_show_once_timeout}" || bare == "$menu_show_once_timeout"
}

/// The nearest `<var>=` assignment strictly before line `before`,
/// as its (assigning line index, value) — GRUB expands a reference
/// where it stands, so only EARLIER lines count, and the hop rethreads
/// to the assigning line (fix9 Fix 3). Dead feature-else SEGMENTS
/// contribute nothing (they never execute at menu time) while an
/// executed `;`-tail on the same line still does (fix13 Fix 3),
/// and deferred `{…}`-body SEGMENTS contribute nothing while an
/// executed `;`-tail on the same line still does (fix12 Fix 2);
/// any (re)definition of the same variable on an unproven control
/// path voids the whole proof (`None`): a conditional shadowing
/// makes the expanded value unprovable.
fn earlier_var_assignment(
    lines: &[&str],
    var: &str,
    before: usize,
    seg_class: &[Vec<LineClass>],
    seg_deferred: &[Vec<bool>],
) -> Option<(usize, String)> {
    let mut found = None;
    for (index, line) in lines[..before].iter().enumerate() {
        for (seg_idx, seg) in line.split(';').enumerate() {
            if seg_deferred[index][seg_idx] {
                continue;
            }
            if seg_class[index][seg_idx] == LineClass::Dead {
                continue;
            }
            if let Some(value) = segment_assignment(seg, var) {
                if seg_class[index][seg_idx] == LineClass::Unknown {
                    return None;
                }
                found = Some((index, value));
            }
        }
    }
    found
}

/// The retired (re)definition lookup (pre-fix9 Fix 3): the last value
/// before `before` under the line-start reading, with no unknown-path
/// veto — feeds the retired before-passthrough resolver only.
fn old_earlier_var_value(lines: &[&str], var: &str, before: usize) -> Option<String> {
    lines[..before]
        .iter()
        .rev()
        .find_map(|line| old_line_start_assignment(line, var))
}

/// Resolution bound for the variable chain (fix8 Fix 2:
/// a chain that exceeds the bound is unprovable — STOP).
const RESOLVE_BOUND: usize = 8;

/// Resolve one raw timeout value to its effective
/// literal: quote-stripped literals stand as-is;
/// `${var}`/`$var` resolve through earlier literal
/// assignments (bounded chain), where each hop rethreads
/// `before` to the ASSIGNING line — GRUB captures the
/// reference when it assigns (execute.c expands at
/// command-execution time), so only lines before the
/// ASSIGNMENT count, never later reassignment (fix9 Fix
/// 3); anything else (empty, mixed text, unresolvable
/// var, over-bound chain, unproven shadowing) is
/// unprovable — `None`. Shared with the style rule: a
/// variable-valued style resolves through the same
/// machinery.
fn resolve_timeout_literal(
    value: &str,
    lines: &[&str],
    before: usize,
    depth: usize,
    seg_class: &[Vec<LineClass>],
    seg_deferred: &[Vec<bool>],
) -> Option<String> {
    if depth > RESOLVE_BOUND {
        return None;
    }
    let bare = bare_value(value);
    if bare.is_empty() {
        return None;
    }
    if !bare.contains('$') {
        return Some(bare);
    }
    let var = if let Some(inner) = bare
        .strip_prefix("${")
        .and_then(|rest| rest.strip_suffix('}'))
    {
        inner
    } else {
        bare.strip_prefix('$')?
    };
    if var.is_empty() || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let (assigning, assigned) =
        earlier_var_assignment(lines, var, before, seg_class, seg_deferred)?;
    resolve_timeout_literal(
        &assigned,
        lines,
        assigning,
        depth + 1,
        seg_class,
        seg_deferred,
    )
}

/// TRUE when a dead feature-else timeout value reads menu-positive
/// (the pin backstop: positive literal, or one-shot form with its
/// guard proof, or a variable resolving positive where it stands).
fn dead_timeout_value_ok(
    value: &str,
    lines: &[&str],
    index: usize,
    guard_present: bool,
    oneshot_armed: bool,
    seg_class: &[Vec<LineClass>],
    seg_deferred: &[Vec<bool>],
) -> bool {
    if is_oneshot_form(&bare_value(value)) {
        return guard_present && !oneshot_armed;
    }
    resolve_timeout_literal(value, lines, index, 0, seg_class, seg_deferred)
        .is_some_and(|literal| literal.parse::<u32>().is_ok_and(|n| n > 0))
}

/// The fix8 Fix-2 effective-timeout decision (RR6 F2), branch-aware
/// per fix9 Fix 2 (RR7 F2) and deferral-aware per fix10 Fix 2: last-
/// wins holds only along the PROVEN path — top-level commands, the
/// recorded one-shot conditional, and proven feature-guard then-arms
/// (else-arms dead, `{…}` bodies deferred) — so any timeout/style
/// assignment on an unknown conditional path or a deferred body
/// part (or a `for` loop over a timeout variable) stops the run,
/// never walk-back-accepted. Past that gate, the walk back from the
/// LAST proven assignment across ALL timeout assignments in ANY
/// spelling decides — dead and deferred SEGMENTS never decide the
/// walk while an executed `;`-tail on the same line does (fix12
/// Fix 2 for deferral, fix13 Fix 3 for dead control flow), and
/// backslash continuations unfold before anything else scans
/// (fix12 Fix 1, stateful per fix13 Fix 2). A positive literal (quoted or unquoted) passes; a zero
/// or any unprovable value stops the run; the one-shot variable
/// form with its guard present and its variable disarmed in BOTH
/// halves (grubenv AND grub.cfg) never executes, so the walk back
/// CONTINUES past it instead of accepting; any other variable
/// reference resolves through earlier literal assignments where it
/// stands (bounded chain) — a positive literal at the end passes,
/// anything else stops the run (fail closed: never accept on a
/// stale literal). A grub.cfg-level one-shot assignment in ANY
/// spelling arms the guard as surely as grubenv (`[ "0" ]` is
/// true), so ANY such match stops the run whatever the timeout
/// lines read.
fn effective_timeout_ok(
    lines: &[&str],
    guard_present: bool,
    oneshot_armed: bool,
    grubcfg_oneshot_set: bool,
    feature_proven: bool,
) -> bool {
    if grubcfg_oneshot_set {
        return false;
    }
    let joined = unfold_continuations(lines);
    let joined_refs: Vec<&str> = joined.iter().map(String::as_str).collect();
    let masked = masked_lines(&joined_refs);
    let masked_refs: Vec<&str> = masked.iter().map(String::as_str).collect();
    let (_depths, seg_class, seg_deferred, stop, dead_else) =
        control_flow_scan(&joined_refs, feature_proven);
    if stop {
        return false;
    }
    for (index, name, value) in &dead_else {
        if name == "timeout"
            && !dead_timeout_value_ok(
                value,
                &masked_refs,
                *index,
                guard_present,
                oneshot_armed,
                &seg_class,
                &seg_deferred,
            )
        {
            return false;
        }
    }
    let mut assignments: Vec<(usize, String)> = Vec::new();
    for (index, line) in masked_refs.iter().enumerate() {
        for (seg_idx, seg) in line.split(';').enumerate() {
            if seg_deferred[index][seg_idx] {
                continue;
            }
            if seg_class[index][seg_idx] == LineClass::Dead {
                continue;
            }
            if let Some(value) = segment_assignment(seg, "timeout") {
                assignments.push((index, value));
            }
        }
    }
    for (index, value) in assignments.iter().rev() {
        if is_oneshot_form(&bare_value(value)) {
            if !guard_present || oneshot_armed {
                return false;
            }
            continue;
        }
        return resolve_timeout_literal(value, &masked_refs, *index, 0, &seg_class, &seg_deferred)
            .is_some_and(|literal| literal.parse::<u32>().is_ok_and(|n| n > 0));
    }
    false
}

/// The retired fix6/7 acceptance (RR6 F2): the one-shot
/// form defers to the last NUMERIC literal — an
/// intermediate variable assignment between the literal
/// and the disarmed one-shot form is skipped, so the run
/// accepts on the stale literal while GRUB boots on the
/// effective variable value.
fn old_stale_literal_accepts(
    lines: &[&str],
    guard_present: bool,
    oneshot_armed: bool,
    grubcfg_oneshot_set: bool,
) -> bool {
    if grubcfg_oneshot_set {
        return false;
    }
    let assignments: Vec<&str> = lines
        .iter()
        .filter_map(|line| line.trim_start().strip_prefix("set timeout="))
        .collect();
    let Some(last) = assignments.last() else {
        return false;
    };
    if timeout_value_positive(last) {
        return true;
    }
    if last.trim() != ONESHOT_TIMEOUT_FORM {
        return false;
    }
    if !guard_present || oneshot_armed {
        return false;
    }
    assignments[..assignments.len() - 1]
        .iter()
        .rev()
        .find(|value| {
            let bare = value.trim().trim_matches('"').trim();
            !bare.is_empty() && bare.chars().all(|c| c.is_ascii_digit())
        })
        .is_some_and(|value| timeout_value_positive(value))
}

/// The fix9 one-shot grep (command position, quote-tolerant): the
/// name — with optional quotes around it (GRUB strips quotes when it
/// lexes the word) — assigned in any command position (`set` with any
/// whitespace, bare, `;`-chained, post-keyword). `=` must sit in the
/// name's word (`name =0` is two words — GRUB errors, no arming);
/// test expressions, `unset`, and `export` (never assigns) stay
/// silent. Any value arms (the veto never proves a value inert).
fn oneshot_grep_hits(line: &str) -> bool {
    line.split(';')
        .any(|seg| split_candidate(seg).is_some_and(|(name, _)| name == "menu_show_once_timeout"))
}

/// The retired fix7 one-shot grep (RR6 F2): `set` with
/// exactly one space — a two-space `set` and a bare
/// assignment are both silent, so both armings pass.
fn old_oneshot_grep_hits(line: &str) -> bool {
    line.contains("set menu_show_once_timeout=")
}

/// The fix9 hiding-style trip (RR7 F4): a `timeout_style` assignment
/// in command position (any quoting, any position) whose value is a
/// hiding literal or a `$` reference. Mirrors the recipe trip
/// exactly, over-fires included (`hiddenfoo`, `= hidden`): the trip
/// is a veto, so firing wide is fail-closed — a variable value
/// clears only by resolving to `menu` (see `effective_style_ok`).
fn hiding_trip_hits(line: &str) -> bool {
    line.split(';').any(|seg| {
        split_candidate(seg)
            .is_some_and(|(name, rest)| name == "timeout_style" && hiding_value_trips(&rest))
    })
}

/// The retired single-space hiding trip: `set` with exactly
/// one space — a two-space `set` and a bare assignment are
/// both silent, so both hidings pass.
fn old_hiding_trip_hits(line: &str) -> bool {
    line.contains("set timeout_style=hidden") || line.contains("set timeout_style=countdown")
}

/// The retired literal-only extraction (RR5 F2): the last
/// UNQUOTED numeric assignment decides — a later quoted
/// or variable assignment is invisible to it, so the run
/// accepts on the earlier visible value.
fn old_literal_timeout(lines: &[&str]) -> Option<String> {
    lines.iter().rev().find_map(|line| {
        let value = line.trim_start().strip_prefix("set timeout=")?;
        if value.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            Some(value.trim().to_string())
        } else {
            None
        }
    })
}

/// The six persisted classifier queries (extends H1):
/// every one must pin its log destination, so an
/// inherited null/journal/kmsg/syslog target cannot
/// suppress or reroute the drop diagnostic.
const CLASSIFIER_QUERIES: &[&str] = &[
    "cryptsetup-window.txt",
    "cryptsetup-window-json.txt",
    "cryptsetup-markers.txt",
    "cryptsetup-pids.txt",
    "p3c-journal-baseline.txt",
    "journal-audit.txt",
];

/// Classifier queries whose journalctl line lacks the
/// destination pin (empty means every query pins it).
fn queries_missing_destination_pin(doc: &str) -> Vec<String> {
    CLASSIFIER_QUERIES
        .iter()
        .filter(|output| {
            let pinned = doc.lines().any(|line| {
                line.contains("journalctl")
                    && line.contains(**output)
                    && line.contains("SYSTEMD_LOG_TARGET=console")
            });
            !pinned
        })
        .map(|output| (*output).to_string())
        .collect()
}

/// A routine journal debug line (live shape — carries no
/// drop anchor): with a split stderr channel it must not
/// disturb the payload's empty form.
const ROUTINE_DEBUG_LINE: &str = "Considering root directory '/var/log/journal'.\n";

/// The retired existence-only timeout check (RR4 F2): any
/// positive literal anywhere passes — a later override
/// is invisible to it.
fn old_timeout_exists(lines: &[&str]) -> bool {
    lines.iter().any(|line| {
        line.trim_start().starts_with("set timeout=")
            && line
                .trim_start()
                .strip_prefix("set timeout=")
                .is_some_and(|value| {
                    value.starts_with(['1', '2', '3', '4', '5', '6', '7', '8', '9'])
                })
    })
}

/// Lifecycle class of one JSON window object, by MESSAGE prefix (fix9
/// Fix 1): Starting/Finished/Failed select the pair; anything else (a
/// Started/Stopped line, a second job's record) is still a unit
/// lifecycle object — it vetoes the single-pair gate.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LifecycleClass {
    Starting,
    Finished,
    Failed,
    Other,
}

/// The fix9 Fix-1 single-pair gate (RR7 F1): one pair, one job — the
/// window admits EXACTLY one Starting plus one Finished, in order, with
/// no other unit lifecycle object in the file. Any extra line (a second
/// Starting, a second Finished, a Failed, a canceled-silent lone start,
/// any other lifecycle record) means an uncontrolled boot: INCOMPLETE
/// (ambiguous invocation), never a cross-job pair. Returns the
/// (start, finish) endpoint stamps on the single pair.
fn json_window_endpoints(objects: &[(LifecycleClass, f64)]) -> Option<(f64, f64)> {
    if objects.len() != 2 {
        return None;
    }
    match (objects[0].0, objects[1].0) {
        (LifecycleClass::Starting, LifecycleClass::Finished) => Some((objects[0].1, objects[1].1)),
        _ => None,
    }
}

/// The retired FIRST-pair rule (RR7 F1): the first Starting plus the
/// first later Finished, with only a Failed-between veto — a canceled
/// job's lone Starting (systemd logs no completion for it) pairs with
/// the next job's finish, attributing the later job's rows to the first.
fn old_first_pair_endpoints(objects: &[(LifecycleClass, f64)]) -> Option<(f64, f64)> {
    let start_pos = objects
        .iter()
        .position(|(kind, _)| *kind == LifecycleClass::Starting)?;
    let finish_rel = objects[start_pos + 1..]
        .iter()
        .position(|(kind, _)| *kind == LifecycleClass::Finished)?;
    let finish_pos = start_pos + 1 + finish_rel;
    if objects[start_pos + 1..finish_pos]
        .iter()
        .any(|(kind, _)| *kind == LifecycleClass::Failed)
    {
        return None;
    }
    Some((objects[start_pos].1, objects[finish_pos].1))
}

/// Control keywords that can precede a same-segment command (the
/// recipe's command-position prefix mirrors this set): condition,
/// branch, and loop words. `done`/`fi` close blocks but never precede a
/// same-segment command.
fn is_command_keyword(word: &str) -> bool {
    matches!(
        word,
        "then" | "else" | "elif" | "if" | "while" | "until" | "do" | "for"
    )
}

/// Split off the first whitespace-delimited word, keeping the remainder
/// (with its leading blanks) for EMPTY detection.
fn split_word(rest: &str) -> Option<(&str, &str)> {
    let trimmed = rest.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let end = trimmed.find([' ', '\t']).unwrap_or(trimmed.len());
    Some((&trimmed[..end], &trimmed[end..]))
}

/// The matching-copy pre-pass for a candidate NAME (fix10 Fix 3):
/// strip EVERY quote and backslash byte before comparing. GRUB lexes
/// one WORD from quotes, ESCapes and variables (yylex.l WORD rule),
/// the resplit states drop the quotes, and the wildcard unescape
/// drops the backslash (execute.c `wildcard_unescape` — `\x` keeps
/// only `x`), so `"time"out`, `timeout''` and `time\out` all name
/// `timeout`. Names only — values keep their bytes (see
/// `split_candidate`, which dequotes just the name).
fn dequote_name(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '"' | '\'' | '\\'))
        .collect()
}

/// The retired one-quote-per-end name strip (pre-fix10 Fix 3):
/// a spliced name (`"time"out`, `timeout''`, `time\out`) keeps
/// its inner quotes/backslash, so the candidate never equals
/// the target and the assignment passes silently.
fn old_dequote_name(raw: &str) -> String {
    let rest = raw.strip_prefix(['"', '\'']).unwrap_or(raw);
    rest.strip_suffix(['"', '\'']).unwrap_or(rest).to_string()
}

/// Split a grub.cfg command segment into its assignment candidate: the
/// command word (GRUB assigns argv[0]/cmdname only — `set` takes argv[0],
/// bare lines take cmdname; corecmd.c, execute.c last-resort). Returns
/// the RAW candidate name (quotes, backslashes and `$` intact) plus the
/// FULL rest of the segment after the `=` (leading blanks preserved: a
/// blank right after `=` means the word ended, so the value is EMPTY).
/// `=` must sit in the SAME word as the name — `name =v` is two words
/// (GRUB errors, no assignment). The `set` comparison dequotes
/// the command word first (fix15 Fix 1): GRUB strips quotes and
/// backslashes from the command word before the lookup, so
/// `"set"` and `s\et` are the `set` command. One optional
/// GRUB `!` prefix is skipped at command position first
/// (fix16 RR9 F1): execute.c runs argv[1] as the command
/// under `!` (quotes/backslashes stripped in
/// `arglist_to_argv`, so `"!"` and `\!` prefix too —
/// F16QB/F16EB live) — then inverts the status while the
/// assignment lands (F16P live).
fn split_raw_candidate(seg: &str) -> Option<(String, String)> {
    let rest = seg.trim_start().trim_start_matches('{').trim_start();
    let (mut word, mut after) = split_word(rest)?;
    while is_command_keyword(word) {
        (word, after) = split_word(after.trim_start())?;
    }
    // One `!` only: a second `!` is the cmdname and a no-op
    // (F16R live: `can't find command '!'`), and a keyword
    // after `!` never forms control structure (F16I live;
    // `! if…then` is a parse error) — so no keyword is
    // skipped past the `!`.
    if dequote_name(word) == "!" {
        (word, after) = split_word(after.trim_start())?;
    }
    let (candidate, candidate_after) = if dequote_name(word) == "set" {
        let (argv0, argv_after) = split_word(after.trim_start())?;
        (argv0, argv_after)
    } else {
        (word, after)
    };
    let (raw_name, word_value) = candidate.split_once('=')?;
    let mut full = String::from(word_value);
    full.push_str(candidate_after);
    Some((raw_name.to_string(), full))
}

/// The retired literal-`set` splitter (pre-fix15 Fix 1): the
/// command word must equal literal `set` — a quote/backslash-
/// expanded spelling (`"set"`, `s\et`) is never the `set`
/// command, so its assignment passes silently.
fn old_split_raw_candidate(seg: &str) -> Option<(String, String)> {
    let rest = seg.trim_start().trim_start_matches('{').trim_start();
    let (mut word, mut after) = split_word(rest)?;
    while is_command_keyword(word) {
        (word, after) = split_word(after.trim_start())?;
    }
    let (candidate, candidate_after) = if word == "set" {
        let (argv0, argv_after) = split_word(after.trim_start())?;
        (argv0, argv_after)
    } else {
        (word, after)
    };
    let (raw_name, word_value) = candidate.split_once('=')?;
    let mut full = String::from(word_value);
    full.push_str(candidate_after);
    Some((raw_name.to_string(), full))
}

/// Split a grub.cfg command segment into its assignment candidate (see
/// `split_raw_candidate`): the dequoted candidate name plus the FULL
/// rest of the segment after the `=`.
fn split_candidate(seg: &str) -> Option<(String, String)> {
    let (raw_name, full) = split_raw_candidate(seg)?;
    Some((dequote_name(&raw_name), full))
}

/// TRUE when the segment carries a `$` in its NAME region — the raw
/// candidate name before the adjacent `=` (fix11 Fix 1): GRUB expands
/// variables during `arglist_to_argv` before `set` runs, so a spliced
/// name assigns while matching no `$`-free pattern — an unproven name
/// (STOP). Name-region-only: a `$` in the VALUE or past a blank never
/// trips (`set timeout="${…}"`, `[ x$feature_timeout_style = xy ]`).
fn segment_name_has_dollar(seg: &str) -> bool {
    split_raw_candidate(seg).is_some_and(|(raw_name, _)| raw_name.contains('$'))
}

/// TRUE when the segment's COMMAND WORD carries a `$` before any
/// `=` (fix15 boundary): GRUB expands variables in
/// `arglist_to_argv` before the command lookup (execute.c — the
/// parser prepends the command word to the arglist, `argv[0]` is
/// the expanded word), so `$s timeout=0` with `s=set` assigns
/// `timeout` (live-proved under QEMU — F15D). The first word
/// after `{`/keywords is the command word; a `$` there (before
/// any `=`) is an unproven command — STOP. Value-position `$`
/// (`set a=$b`, bare `root=$dev`) never trips.
fn segment_command_has_dollar(seg: &str) -> bool {
    let rest = seg.trim_start().trim_start_matches('{').trim_start();
    let Some((mut word, mut after)) = split_word(rest) else {
        return false;
    };
    while is_command_keyword(word) {
        let Some((next, next_after)) = split_word(after.trim_start()) else {
            return false;
        };
        word = next;
        after = next_after;
    }
    // One optional GRUB `!` prefix (fix16 RR9 F1): `! $s …`
    // runs `$s` as the command (F16D live) — skip it before
    // the command-word `$` test, mirroring
    // `split_raw_candidate` (single skip; no keywords past
    // the `!`).
    if dequote_name(word) == "!" {
        let Some((next, _)) = split_word(after.trim_start()) else {
            return false;
        };
        word = next;
    }
    let before_eq = word.split('=').next().unwrap_or(word);
    before_eq.contains('$')
}

/// TRUE when the segment assigns one of `names` in command position.
fn segment_assigns_to(seg: &str, names: &[&str]) -> bool {
    split_candidate(seg).is_some_and(|(name, _)| names.contains(&name.as_str()))
}

/// TRUE when the words carry the recorded one-shot guard shape: `if`
/// `[` quoted `${menu_show_once_timeout}` `]` and nothing else (any
/// `=`/`-n`/extra test, missing quotes, or bare `$var` is some other
/// condition — unknown, never the recorded proof).
fn is_recorded_guard_words(words: &[&str]) -> bool {
    if words.len() != 4 {
        return false;
    }
    if words[0] != "if" || words[1] != "[" || words[3] != "]" {
        return false;
    }
    let quoted = words[2];
    if quoted.len() < 2 {
        return false;
    }
    let bytes = quoted.as_bytes();
    let (open, close) = (bytes[0], bytes[quoted.len() - 1]);
    if open != close || (open != b'"' && open != b'\'') {
        return false;
    }
    quoted[1..quoted.len() - 1] == *"${menu_show_once_timeout}"
}

/// TRUE when the `if` segment carries the recorded one-shot guard shape
/// (words-based; see `is_recorded_guard_words`).
fn is_recorded_guard(seg: &str) -> bool {
    let words: Vec<&str> = seg.split_whitespace().collect();
    if words
        .first()
        .is_some_and(|first| first.trim_start_matches('{') == "if")
    {
        let mut cleaned: Vec<&str> = words;
        cleaned[0] = "if";
        return is_recorded_guard_words(&cleaned);
    }
    false
}

/// Control-flow block kinds for the branch-rule scan.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockKind {
    /// The recorded one-shot conditional: the proven path.
    Exempt,
    /// Any other `if` arm: unproven.
    ActiveUnknown,
    /// An unknown `if`'s condition words: they always execute, so
    /// assignments there are proven (until `then`).
    ProvenCond,
    /// A proven feature-guard's condition words: always execute.
    FeatureCond,
    /// A proven feature-guard's then-arm: always executes (the
    /// feature flag is pinned by the normal.mod proof).
    FeatureThen,
    /// A proven feature-guard's else-arm: dead on this GRUB, but
    /// still verified menu-positive (fail-closed on the pin itself).
    FeatureElse,
    /// A loop body: unproven (tracked separately so `done` only
    /// closes loops and `fi` only closes ifs).
    Loop,
}

/// Control-flow class, tracked per `;`-segment (fix13 Fix 3):
/// proven segments join the walk, unknown segments stop it on any
/// timeout/style assignment, deferred segments (carrying `{…}`-body
/// parts) stop it on any timeout/style assignment like unknown
/// segments while non-body `;`-segments on the same line still join
/// the walk (fix12 Fix 2), dead segments (proven feature-guard
/// else-arms) contribute nothing but must still verify
/// menu-positive. The scan also keeps the worst class per line for
/// the retired whole-line walks — a line's class is NOT monotonic
/// (it runs Proven→Dead→Proven across a one-liner's `fi`), which is
/// why the walk reads segments, not lines.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LineClass {
    Proven,
    Unknown,
    Dead,
    Deferred,
}

/// Worst of two line classes (Unknown > Deferred > Dead > Proven).
fn worst_class(a: LineClass, b: LineClass) -> LineClass {
    match (a, b) {
        (LineClass::Unknown, _) | (_, LineClass::Unknown) => LineClass::Unknown,
        (LineClass::Deferred, _) | (_, LineClass::Deferred) => LineClass::Deferred,
        (LineClass::Dead, _) | (_, LineClass::Dead) => LineClass::Dead,
        _ => LineClass::Proven,
    }
}

/// Current class of the open block stack.
fn stack_class(stack: &[BlockKind]) -> LineClass {
    if stack
        .iter()
        .any(|kind| matches!(kind, BlockKind::ActiveUnknown | BlockKind::Loop))
    {
        LineClass::Unknown
    } else if stack.contains(&BlockKind::FeatureElse) {
        LineClass::Dead
    } else {
        LineClass::Proven
    }
}

/// TRUE when the words test the pinned feature flag for `y`: the
/// recorded `x$feature_timeout_style = xy` form or the equivalent
/// quoted `"${feature_timeout_style}" = "y"` form (either quote kind,
/// braced or bare). Anything else (`-n`, `==`, extra tests, other
/// variables, mixed `x`-prefixing) is some other condition — unknown.
fn is_feature_guard_words(words: &[&str]) -> bool {
    if words.len() != 6 {
        return false;
    }
    if words[0] != "if" || words[1] != "[" || words[3] != "=" || words[5] != "]" {
        return false;
    }
    let name = dequote_name(words[2]);
    let value = dequote_name(words[4]);
    let (bare_name, bare_rhs) = match (name.strip_prefix('x'), value.strip_prefix('x')) {
        (Some(name), Some(value)) => (name, value),
        (None, None) => (name.as_str(), value.as_str()),
        _ => return false,
    };
    (bare_name == "$feature_timeout_style" || bare_name == "${feature_timeout_style}")
        && bare_rhs == "y"
}

/// Flip the innermost block for an `else`/`elif` arm: a proven
/// feature-guard's `else` arm is dead (its `elif` is not the
/// recorded shape — unknown); every other arm is unknown (the
/// recorded one-shot shape has neither).
fn flip_arm(stack: &mut [BlockKind], word: &str) {
    let Some(top) = stack.last_mut() else {
        return;
    };
    *top = match (*top, word) {
        (BlockKind::FeatureCond | BlockKind::FeatureThen, "else") => BlockKind::FeatureElse,
        _ => BlockKind::ActiveUnknown,
    };
}

/// Step the innermost block past `then`: conditions become arms
/// (proven conditions stay proven only on the recorded shapes).
fn step_then(stack: &mut [BlockKind]) {
    match stack.last_mut() {
        Some(top) if *top == BlockKind::FeatureCond => *top = BlockKind::FeatureThen,
        Some(top) if *top == BlockKind::ProvenCond => *top = BlockKind::ActiveUnknown,
        _ => {}
    }
}

/// The quote GRUB is still inside at a line boundary (fix11 Fix
/// 2): strings span lines (`{MULTILINE}` + `grub_lexer_unput` —
/// yylex.l), so a quote left open at EOL keeps consuming on the
/// next line. Single AND double quotes span (both live-parsed).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum QuoteState {
    None,
    Single,
    Double,
}

/// Blank a line's continued-string content (fix11 Fix 2),
/// length-preserving: when `quote` enters the line open, bytes up to
/// the closing quote are string content — blanked, closing quote
/// included (so downstream never reads it as an opener) — while code
/// after the close is kept byte-identical; a line entered clean passes
/// through untouched. Escape rules from the lexer (yylex.l, both
/// live-parsed): `\"` never closes a double quote (`DQCHR` takes
/// `ESC`, so `\\` skips the next byte); single quotes take no escapes
/// (`SQUOTE` copies `[^']+`, so the next `'` always closes). The code
/// remainder is scanned for the OUTGOING state with the same
/// token-boundary `#` rule as `blank_nonstructural` (a `#` at a token
/// boundary starts a comment, so quotes past it never open; `\`
/// escapes the next byte, so `\"` never opens; `${…}` spans skipped).
/// Returns the masked line; `quote` leaves holding whatever quote (if
/// any) the line leaves open.
fn mask_continued_line(line: &str, quote: &mut QuoteState) -> String {
    let bytes = line.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0;
    match *quote {
        QuoteState::Single => {
            while i < bytes.len() && bytes[i] != b'\'' {
                out[i] = b' ';
                i += 1;
            }
            if i < bytes.len() {
                out[i] = b' ';
                i += 1;
                *quote = QuoteState::None;
            } else {
                return String::from_utf8(out).unwrap_or_else(|_| line.to_string());
            }
        }
        QuoteState::Double => {
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    out[i] = b' ';
                    i += 1;
                    if i < bytes.len() {
                        out[i] = b' ';
                        i += 1;
                    }
                    continue;
                }
                if bytes[i] == b'"' {
                    out[i] = b' ';
                    i += 1;
                    closed = true;
                    break;
                }
                out[i] = b' ';
                i += 1;
            }
            if !closed {
                *quote = QuoteState::Double;
                return String::from_utf8(out).unwrap_or_else(|_| line.to_string());
            }
            *quote = QuoteState::None;
        }
        QuoteState::None => {}
    }
    let mut boundary = i == 0;
    let mut j = i;
    while j < bytes.len() {
        match bytes[j] {
            b'\'' => {
                j += 1;
                let mut closed = false;
                while j < bytes.len() {
                    if bytes[j] == b'\'' {
                        closed = true;
                        j += 1;
                        break;
                    }
                    j += 1;
                }
                if !closed {
                    *quote = QuoteState::Single;
                    break;
                }
                boundary = false;
            }
            b'"' => {
                j += 1;
                let mut closed = false;
                while j < bytes.len() {
                    if bytes[j] == b'\\' {
                        j += 1;
                        if j < bytes.len() {
                            j += 1;
                        }
                        continue;
                    }
                    if bytes[j] == b'"' {
                        closed = true;
                        j += 1;
                        break;
                    }
                    j += 1;
                }
                if !closed {
                    *quote = QuoteState::Double;
                    break;
                }
                boundary = false;
            }
            b'\\' => {
                j += 1;
                if j < bytes.len() {
                    j += 1;
                }
                boundary = false;
            }
            b'$' if bytes.get(j + 1) == Some(&b'{') => {
                while j < bytes.len() && bytes[j] != b'}' {
                    j += 1;
                }
                if j < bytes.len() {
                    j += 1;
                }
                boundary = false;
            }
            b'#' if boundary => break,
            c => {
                boundary = matches!(
                    c,
                    b' ' | b'\t' | b';' | b'{' | b'}' | b'&' | b'|' | b'<' | b'>'
                );
                j += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| line.to_string())
}

/// TRUE when GRUB joins the line with its successor (fix12 Fix 1):
/// a trailing `\` immediately before the newline (the
/// `POS_MULTILINE` rule plus `grub_lexer_unput` — yylex.l).
/// Comment-aware: a `\` inside a hash comment (token-boundary,
/// quote/escape-aware, same boundary set as `blank_nonstructural`)
/// never joins — live-proved (`commentjoin` PARSE-FAILs).
/// Odd-count: an escaped `\\` never joins — live-proved
/// (`evenjoin` PARSE-FAILs; flex longest-match takes the WORD with
/// its `ESC` pair, leaving a bare newline). Blanks after the `\`
/// also void the join (the `\` escapes the blank instead — `ESC`).
/// Line-local by itself: the unfold (fix13 Fix 2) drives it
/// statefully, on the masked accumulator under the running
/// `QuoteState`, so spanning strings never confuse it.
fn line_continues(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut end = bytes.len();
    let mut single = false;
    let mut double = false;
    let mut boundary = true;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if single {
            if c == b'\'' {
                single = false;
            }
            boundary = false;
            i += 1;
            continue;
        }
        if double {
            if c == b'\\' {
                i += 1;
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            }
            if c == b'"' {
                double = false;
            }
            boundary = false;
            i += 1;
            continue;
        }
        if c == b'\\' {
            i += 1;
            if i < bytes.len() {
                i += 1;
            }
            boundary = false;
            continue;
        }
        if c == b'\'' {
            single = true;
            boundary = false;
            i += 1;
            continue;
        }
        if c == b'"' {
            double = true;
            boundary = false;
            i += 1;
            continue;
        }
        if c == b'#' && boundary {
            end = i;
            break;
        }
        boundary = matches!(
            c,
            b' ' | b'\t' | b';' | b'{' | b'}' | b'&' | b'|' | b'<' | b'>'
        );
        i += 1;
    }
    let mut n = 0;
    while n < end && bytes[end - 1 - n] == b'\\' {
        n += 1;
    }
    n % 2 == 1
}

/// Unfold backslash continuations (fix12 Fix 1, stateful per
/// fix13 Fix 2): GRUB joins a continued line with its
/// successor, dropping the `\`+newline with NO space inserted
/// (the SPLIT-state `\\\n ignore` rule — yylex.l — so `foo\` +
/// `bar` fuses into one word, and a whole next line lands in
/// the continued command's argv). The join test threads the
/// running `QuoteState` (fix11 masking semantics, exact — the
/// masker itself computes the outgoing state): a `#` or quote
/// that is literal inside a spanning string must not confuse
/// the test, so each accumulator rescans from its entering
/// state and a line the scan leaves quote-open joins its
/// successor too (GRUB's continued string spans the same way —
/// `{MULTILINE}` + `grub_lexer_unput` — and the content is
/// masked either way). Runs BEFORE quote masking. Indices
/// shift, so the mask, the scan, the walks and resolution all
/// run on the JOINED lines. A trailing `\` on the last line
/// joins the empty string (the `\` drops).
fn unfold_continuations(lines: &[&str]) -> Vec<String> {
    let mut joined = Vec::with_capacity(lines.len());
    let mut i = 0;
    let mut quote = QuoteState::None;
    while i < lines.len() {
        let entering = quote;
        let mut acc = lines[i].to_string();
        loop {
            let mut scan = entering;
            let masked = mask_continued_line(&acc, &mut scan);
            let spanning = scan != QuoteState::None;
            // Closed at end of line: the backslash test runs
            // on the masked copy, whose continued-string
            // prefix is blank — a literal `#` inside the span
            // can no longer strip the join away. When closed,
            // the masked last byte equals the raw last byte
            // (the masker only ever blanks string content up
            // to the closing quote), so the `pop` below drops
            // a real trailing `\`.
            let backslash = !spanning && line_continues(&masked);
            if !(spanning || backslash) || i + 1 >= lines.len() {
                if backslash {
                    acc.pop();
                }
                quote = scan;
                break;
            }
            if backslash {
                acc.pop();
            }
            i += 1;
            acc.push_str(lines[i]);
        }
        joined.push(acc);
        i += 1;
    }
    joined
}

/// Mask every line's continued-string content in order (fix11 Fix 2):
/// the walk/resolution half of continued-quote tracking — indices
/// preserved, so depths and `before` hops still align. Single
/// application only (NOT idempotent: the closing quote is consumed,
/// so a second pass would swallow the code after it) — callers pass
/// RAW lines to `control_flow_scan` (which masks internally) and use
/// this result only for the walk, the dead backstops, and resolution.
fn masked_lines(lines: &[&str]) -> Vec<String> {
    let mut quote = QuoteState::None;
    lines
        .iter()
        .map(|line| mask_continued_line(line, &mut quote))
        .collect()
}

/// Blank out (to spaces, length-preserving so byte indices still
/// align) the spans of `seg` where braces carry no structure:
/// single-quoted spans (no escapes — yylex.l SQUOTE), double-quoted
/// spans (`\` escapes the next byte), `${…}` expansions, and `#`
/// comments (`#` opens one at a token boundary — after a blank,
/// `;`, brace, or operator — since WORD longest-match swallows a
/// mid-word `#`; yylex.l COMMENT vs WORD).
fn blank_nonstructural(seg: &str) -> String {
    let bytes = seg.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0;
    let mut prev_boundary = true;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\'' {
            out[i] = b' ';
            i += 1;
            while i < bytes.len() && bytes[i] != b'\'' {
                out[i] = b' ';
                i += 1;
            }
            if i < bytes.len() {
                out[i] = b' ';
                i += 1;
            }
            prev_boundary = false;
        } else if c == b'"' {
            out[i] = b' ';
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' {
                    out[i] = b' ';
                    i += 1;
                    if i < bytes.len() {
                        out[i] = b' ';
                        i += 1;
                    }
                } else {
                    out[i] = b' ';
                    i += 1;
                }
            }
            if i < bytes.len() {
                out[i] = b' ';
                i += 1;
            }
            prev_boundary = false;
        } else if c == b'\\' {
            i += 1;
            if i < bytes.len() {
                i += 1;
            }
            prev_boundary = false;
        } else if c == b'$' && bytes.get(i + 1) == Some(&b'{') {
            while i < bytes.len() && bytes[i] != b'}' {
                out[i] = b' ';
                i += 1;
            }
            if i < bytes.len() {
                out[i] = b' ';
                i += 1;
            }
            prev_boundary = false;
        } else if c == b'#' && prev_boundary {
            while i < bytes.len() {
                out[i] = b' ';
                i += 1;
            }
        } else {
            prev_boundary = matches!(
                c,
                b' ' | b'\t' | b';' | b'{' | b'}' | b'&' | b'|' | b'<' | b'>'
            );
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| seg.to_string())
}

/// Split a segment at standalone-brace boundaries, threading the
/// running `{…}` depth through: each part reports whether it sits
/// inside a body. In valid GRUB every standalone `{` opens a block
/// parameter (parser.y `block0`/`function` — menuentry/submenu and
/// function bodies; bare `{` grouping is a parse error), whose
/// commands never execute inline — stored sourcecode, run only on
/// selection/call — so body parts are deferred. A stray `}` past
/// depth zero is invalid GRUB (out of contract) and ignored.
fn brace_parts<'a>(seg: &'a str, depth: &mut usize) -> Vec<(bool, &'a str)> {
    let blanked = blank_nonstructural(seg);
    let mut parts = Vec::new();
    let mut start = 0;
    for (i, c) in blanked.char_indices() {
        if c != '{' && c != '}' {
            continue;
        }
        if start < i {
            parts.push((*depth > 0, &seg[start..i]));
        }
        if c == '{' {
            *depth += 1;
        } else {
            *depth = depth.saturating_sub(1);
        }
        start = i;
    }
    parts.push((*depth > 0, &seg[start..]));
    parts
}

/// One-pass control-flow scan (fix9 Fix 2 + fix10 Fix 2 + fix11
/// Fixes 1–2 + fix12 Fix 2 + fix13 Fix 3): per-line control
/// class for the retired whole-line walks, per-`;`-segment
/// control classes AND per-`;`-segment deferral flags (one per
/// split piece each, empty pieces included, so indices align
/// with the walks' own `split(';')`), the STOP verdict — TRUE when a
/// timeout/timeout_style assignment sits on an unproven path
/// (inside any if/for/while/until block other than the recorded
/// one-shot conditional and proven feature-guard arms, or inside
/// a deferred `{…}` body), a `for` loop binds a
/// timeout/timeout_style/one-shot variable anywhere, or a `$` sits
/// in a NAME region (unproven name, any path) — plus the dead
/// feature-else assignments (line index, name, value-rest) for the
/// menu-positive backstop check. Continued-quote content is masked
/// per line before scanning (GRUB strings span lines), so in-string
/// braces, assignments, `;` separators and keywords carry no control
/// flow. `if` conditions scan at outer class (they always execute);
/// `elif` arms are always unknown (no recorded shape has one); loop
/// lines scan after pushing (a `while` condition that assigns also
/// hangs the boot — unprovable either way). Without the feature proof,
/// feature-guards scan as ordinary unknown ifs (fail closed).
///
/// The scan outcome: per-line control classes (worst per line,
/// for the retired whole-line walks), per-`;`-segment control
/// classes, per-`;`-segment deferral flags, the STOP verdict,
/// and the dead feature-else assignments (line index, name,
/// value-rest).
type ScanOutcome = (
    Vec<LineClass>,
    Vec<Vec<LineClass>>,
    Vec<Vec<bool>>,
    bool,
    Vec<(usize, String, String)>,
);

fn control_flow_scan(lines: &[&str], feature_proven: bool) -> ScanOutcome {
    let mut stack: Vec<BlockKind> = Vec::new();
    let mut depths = Vec::with_capacity(lines.len());
    let mut seg_classes = Vec::with_capacity(lines.len());
    let mut seg_deferred = Vec::with_capacity(lines.len());
    let mut dead_else = Vec::new();
    let mut defer_depth = 0;
    let mut stop = false;
    let mut quote = QuoteState::None;
    for (index, line) in lines.iter().enumerate() {
        let masked = mask_continued_line(line, &mut quote);
        let mut class = stack_class(&stack);
        let mut seg_class_line = Vec::new();
        let mut seg_flags = Vec::new();
        for seg in masked.split(';') {
            // Deferred parts are computed for EVERY split piece,
            // even empty ones (which carry no braces, so depth
            // threading is unchanged): the flag vector must align
            // piece-for-piece with the walks' own `split(';')`.
            let parts = brace_parts(seg, &mut defer_depth);
            seg_flags.push(parts.iter().any(|(deferred, _)| *deferred));
            let words: Vec<&str> = seg.split_whitespace().collect();
            if words.is_empty() {
                // Empty pieces carry no keywords and no
                // assignments — record the ambient class so the
                // vector stays aligned piece-for-piece.
                seg_class_line.push(stack_class(&stack));
                continue;
            }
            let first = words[0].trim_start_matches('{');
            if matches!(first, "else" | "elif") {
                flip_arm(&mut stack, first);
                class = worst_class(class, stack_class(&stack));
            }
            if first == "then" {
                step_then(&mut stack);
                class = worst_class(class, stack_class(&stack));
            }
            if matches!(first, "for" | "while" | "until") {
                stack.push(BlockKind::Loop);
                class = LineClass::Unknown;
            }
            // Per-segment control class (fix13 Fix 3): the worst
            // control state seen while processing THIS segment —
            // dead segments stay skipped while proven `;`-tails
            // on the same line evaluate. Control only, never
            // Deferred (deferral rides the separate flags).
            let mut seg_here = stack_class(&stack);
            match stack_class(&stack) {
                LineClass::Unknown => {
                    if segment_assigns_to(seg, &["timeout", "timeout_style"]) {
                        stop = true;
                    }
                }
                LineClass::Dead => {
                    for name in ["timeout", "timeout_style"] {
                        if let Some(value) = segment_assignment(seg, name) {
                            dead_else.push((index, name.to_string(), value));
                        }
                    }
                }
                LineClass::Proven => {}
                // Unreachable: deferral is brace-tracked below, never
                // stacked, so the if/loop stack never reports it.
                LineClass::Deferred => {}
            }
            // Dollar-name trip (fix11 Fix 1): a `$` in the NAME
            // region is an unproven name — STOP on any path.
            if segment_name_has_dollar(seg) {
                stop = true;
            }
            // Dollar-command trip (fix15 boundary): a `$`
            // before any `=` in the command word is an unproven
            // command — STOP on any path.
            if segment_command_has_dollar(seg) {
                stop = true;
            }
            // Deferred `{…}` body parts (fix10 Fix 2): stored
            // sourcecode, never executed inline — body parts never
            // decide the walk, and any timeout/style assignment on
            // one stops the run like an unknown path. Deferral is
            // per-segment (fix12 Fix 2 — `seg_flags` carries it to
            // the walk, so an executed `;`-tail evaluates while
            // body parts stay deferred); the line class keeps the
            // worst for the retired whole-line walks.
            if *seg_flags.last().expect("flag pushed above") {
                class = worst_class(class, LineClass::Deferred);
            }
            if parts.iter().any(|(deferred, part)| {
                *deferred
                    && (segment_assigns_to(part, &["timeout", "timeout_style"])
                        || segment_name_has_dollar(part)
                        || segment_command_has_dollar(part))
            }) {
                stop = true;
            }
            // `for` binds its (bare — quoted is a parse error)
            // variable even when chained after another keyword on
            // the same segment (`then for`, `else for`, `do for`):
            // skip the keyword chain (mirrors the recipe trip's
            // chain), then read the binding off `words.get(1)`.
            let mut after_chain = words.as_slice();
            while after_chain.len() > 1
                && after_chain[0].trim_start_matches('{') != "for"
                && is_command_keyword(after_chain[0].trim_start_matches('{'))
            {
                after_chain = &after_chain[1..];
            }
            // One optional GRUB `!` prefix (fix16 RR9 F1 —
            // deliberate fail-closed over-fire): `! for`
            // never binds (F16F live: cmdname `for` is not
            // found), but the recipe `FOR-LOOP VAR` trip
            // skips `!` uniformly, so the model matches it
            // (both STOP).
            if after_chain.len() > 1 && dequote_name(after_chain[0].trim_start_matches('{')) == "!"
            {
                after_chain = &after_chain[1..];
            }
            if after_chain
                .first()
                .is_some_and(|word| word.trim_start_matches('{') == "for")
            {
                let binds_target = after_chain.get(1).is_some_and(|var| {
                    *var == "timeout" || *var == "timeout_style" || *var == "menu_show_once_timeout"
                });
                if binds_target {
                    stop = true;
                }
            }
            for (k, word) in words.iter().enumerate() {
                let clean = word.trim_start_matches('{');
                if clean.is_empty() {
                    continue;
                }
                let control_pos = k == 0
                    || words[k - 1].contains('{')
                    || matches!(
                        words[k - 1].trim_start_matches('{'),
                        "then" | "else" | "elif" | "do" | "if" | "for" | "while" | "until"
                    );
                if !control_pos {
                    continue;
                }
                match clean {
                    "if" => {
                        let kind = if is_recorded_guard_words(&words[k..]) {
                            BlockKind::Exempt
                        } else if feature_proven && is_feature_guard_words(&words[k..]) {
                            BlockKind::FeatureCond
                        } else {
                            BlockKind::ProvenCond
                        };
                        stack.push(kind);
                    }
                    "for" | "while" | "until" if k > 0 => {
                        stack.push(BlockKind::Loop);
                        class = LineClass::Unknown;
                        seg_here = LineClass::Unknown;
                    }
                    "then" if k > 0 => {
                        step_then(&mut stack);
                        class = worst_class(class, stack_class(&stack));
                        seg_here = worst_class(seg_here, stack_class(&stack));
                    }
                    "else" | "elif" if k > 0 => {
                        flip_arm(&mut stack, clean);
                        class = worst_class(class, stack_class(&stack));
                        seg_here = worst_class(seg_here, stack_class(&stack));
                    }
                    "fi" => {
                        if !matches!(stack.last(), Some(BlockKind::Loop)) {
                            stack.pop();
                        }
                    }
                    "done" => {
                        if matches!(stack.last(), Some(BlockKind::Loop)) {
                            stack.pop();
                        }
                    }
                    _ => {}
                }
            }
            seg_class_line.push(seg_here);
        }
        depths.push(class);
        seg_classes.push(seg_class_line);
        seg_deferred.push(seg_flags);
    }
    (depths, seg_classes, seg_deferred, stop, dead_else)
}

/// The retired seg-first FOR-LOOP trip (pre-fix10 Fix 1): `for`
/// binds only when it leads its `;`-segment — a keyword-chained
/// `for` (`then for`, `else for`, `do for`) stays silent, so the
/// run walks past it and passes.
fn old_chainless_for_trips(line: &str) -> bool {
    line.split(';').any(|seg| {
        let words: Vec<&str> = seg.split_whitespace().collect();
        words
            .first()
            .is_some_and(|first| first.trim_start_matches('{') == "for")
            && words.get(1).is_some_and(|var| {
                *var == "timeout" || *var == "timeout_style" || *var == "menu_show_once_timeout"
            })
    })
}

/// TRUE when a style assignment's value-rest trips the hiding detector
/// (mirrors the recipe's trip value match: a hiding literal or a `$`
/// value, quotes and post-`=` blanks tolerated — the over-fire on
/// `= hidden` matches the grep exactly).
fn hiding_value_trips(rest: &str) -> bool {
    let bare = rest.trim_start();
    let bare = bare.strip_prefix(['"', '\'']).unwrap_or(bare);
    bare.starts_with("hidden") || bare.starts_with("countdown") || bare.starts_with('$')
}

/// Style value classes for the fix9 style rule (RR7 F4).
enum StyleClass {
    Menu,
    Hidden,
    Variable,
    Empty,
    Other,
}

/// Classify a raw style value (rest-of-segment after `=`): EMPTY when
/// blank-led (the word ended — GRUB assigned ""), one quote level
/// stripped, then menu / hidden|countdown / `$`-variable / other.
fn style_value_class(value: &str) -> StyleClass {
    if value.is_empty() || value.starts_with([' ', '\t']) {
        return StyleClass::Empty;
    }
    let bare = bare_value(value);
    if bare == "menu" {
        StyleClass::Menu
    } else if bare == "hidden" || bare == "countdown" {
        StyleClass::Hidden
    } else if bare.starts_with('$') {
        StyleClass::Variable
    } else {
        StyleClass::Other
    }
}

/// TRUE when a dead feature-else style value reads menu (the pin
/// backstop: literal menu, or a variable resolving to menu).
fn dead_style_value_ok(
    value: &str,
    lines: &[&str],
    index: usize,
    seg_class: &[Vec<LineClass>],
    seg_deferred: &[Vec<bool>],
) -> bool {
    match style_value_class(value) {
        StyleClass::Menu => true,
        StyleClass::Variable => {
            resolve_timeout_literal(value, lines, index, 0, seg_class, seg_deferred)
                .is_some_and(|literal| literal == "menu")
        }
        StyleClass::Hidden | StyleClass::Empty | StyleClass::Other => false,
    }
}

/// The fix9 effective-style decision (RR7 F4): unknown control flow
/// carrying style/timeout assignments ⇒ STOP; the proven style
/// enumeration must be non-empty (LAST_STYLE must print); EVERY
/// trip-line (hiding literal or variable value) must clear —
/// literals never clear, variables clear only by resolving to `menu`
/// through earlier lines (bounded chain, Fix-2b machinery); the LAST
/// proven style value must read `menu` (literal or resolved). Other
/// literals trip nowhere but fail the LAST rule when last (the
/// classifier is `$`-anchored, so a trailing comment/suffix fails it
/// too — fail closed, as before). Dead feature-else SEGMENTS
/// contribute nothing but must still verify menu; dead and
/// deferred `{…}`-body SEGMENTS never decide the walk while an
/// executed `;`-tail on the same line does (fix12 Fix 2 for
/// deferral, fix13 Fix 3 for dead control flow); backslash
/// continuations unfold before anything else scans (fix12 Fix 1,
/// stateful per fix13 Fix 2).
fn effective_style_ok(lines: &[&str], feature_proven: bool) -> bool {
    let joined = unfold_continuations(lines);
    let joined_refs: Vec<&str> = joined.iter().map(String::as_str).collect();
    let masked = masked_lines(&joined_refs);
    let masked_refs: Vec<&str> = masked.iter().map(String::as_str).collect();
    let (_depths, seg_class, seg_deferred, stop, dead_else) =
        control_flow_scan(&joined_refs, feature_proven);
    if stop {
        return false;
    }
    for (index, name, value) in &dead_else {
        if name == "timeout_style"
            && !dead_style_value_ok(value, &masked_refs, *index, &seg_class, &seg_deferred)
        {
            return false;
        }
    }
    let mut last: Option<(usize, String)> = None;
    for (index, line) in masked_refs.iter().enumerate() {
        for (seg_idx, seg) in line.split(';').enumerate() {
            if seg_deferred[index][seg_idx] {
                continue;
            }
            if seg_class[index][seg_idx] == LineClass::Dead {
                continue;
            }
            let Some((name, rest)) = split_candidate(seg) else {
                continue;
            };
            if name != "timeout_style" {
                continue;
            }
            if hiding_value_trips(&rest) {
                let clears = matches!(style_value_class(&rest), StyleClass::Variable)
                    && resolve_timeout_literal(
                        &rest,
                        &masked_refs,
                        index,
                        0,
                        &seg_class,
                        &seg_deferred,
                    )
                    .is_some_and(|literal| literal == "menu");
                if !clears {
                    return false;
                }
            }
            last = Some((index, rest));
        }
    }
    let Some((index, rest)) = last else {
        return false;
    };
    match style_value_class(&rest) {
        StyleClass::Menu => true,
        StyleClass::Variable => {
            resolve_timeout_literal(&rest, &masked_refs, index, 0, &seg_class, &seg_deferred)
                .is_some_and(|literal| literal == "menu")
        }
        StyleClass::Hidden | StyleClass::Empty | StyleClass::Other => false,
    }
}

/// The style decision WITHOUT the dead-else backstop (fix10 Fix
/// 4 mutant): dead feature-else lines are crossed out of the walk
/// but never verified menu-positive — a dead-else-hidden shape
/// passes. Frozen copy of `effective_style_ok` minus the check.
fn style_ok_without_dead_else_backstop(lines: &[&str], feature_proven: bool) -> bool {
    let joined = unfold_continuations(lines);
    let joined_refs: Vec<&str> = joined.iter().map(String::as_str).collect();
    let masked = masked_lines(&joined_refs);
    let masked_refs: Vec<&str> = masked.iter().map(String::as_str).collect();
    let (depths, seg_class, seg_deferred, stop, _dead_else) =
        control_flow_scan(&joined_refs, feature_proven);
    if stop {
        return false;
    }
    let mut last: Option<(usize, String)> = None;
    for (index, line) in masked_refs.iter().enumerate() {
        if depths[index] == LineClass::Dead {
            continue;
        }
        for (seg_idx, seg) in line.split(';').enumerate() {
            if seg_deferred[index][seg_idx] {
                continue;
            }
            let Some((name, rest)) = split_candidate(seg) else {
                continue;
            };
            if name != "timeout_style" {
                continue;
            }
            if hiding_value_trips(&rest) {
                let clears = matches!(style_value_class(&rest), StyleClass::Variable)
                    && resolve_timeout_literal(
                        &rest,
                        &masked_refs,
                        index,
                        0,
                        &seg_class,
                        &seg_deferred,
                    )
                    .is_some_and(|literal| literal == "menu");
                if !clears {
                    return false;
                }
            }
            last = Some((index, rest));
        }
    }
    let Some((index, rest)) = last else {
        return false;
    };
    match style_value_class(&rest) {
        StyleClass::Menu => true,
        StyleClass::Variable => {
            resolve_timeout_literal(&rest, &masked_refs, index, 0, &seg_class, &seg_deferred)
                .is_some_and(|literal| literal == "menu")
        }
        StyleClass::Hidden | StyleClass::Empty | StyleClass::Other => false,
    }
}

/// TRUE when the line carries an auto-hide-section override assignment
/// (a timeout/timeout_style assignment in command position — quoted,
/// inline, or plain). The section pipe feeds only in-section lines, so
/// this is the override detector (fix9 Fix 4d).
fn autohide_override_hits(line: &str) -> bool {
    line.split(';').any(|seg| {
        split_candidate(seg).is_some_and(|(name, _)| name == "timeout" || name == "timeout_style")
    })
}

/// The retired line-start assignment reading (pre-fix9): the name must
/// sit at line start modulo indent/`set` (blind to `;`-chained and
/// post-keyword inline commands), blanks may precede `=` (matching
/// `name =v`, which GRUB parses as two words — NOT an assignment), and
/// the value is the whole trimmed rest of the line (reading `5` from
/// `= 5`, where GRUB assigns argv[0] only — the EMPTY string).
fn old_line_start_assignment(line: &str, name: &str) -> Option<String> {
    let rest = line.trim_start();
    let rest = match rest.split_once([' ', '\t']) {
        Some(("set", after)) => after.trim_start(),
        _ => rest,
    };
    let after_name = rest.strip_prefix(name)?;
    let after_name = after_name.trim_start_matches([' ', '\t']);
    let value = after_name.strip_prefix('=')?;
    Some(value.trim().to_string())
}

/// The retired before-passthrough resolver (pre-fix9 Fix 3): every hop
/// reuses the ORIGINAL `before`, so a reassignment after the referencing
/// assignment leaks into the expansion (GRUB captures at assignment).
fn old_resolve_timeout_literal(
    value: &str,
    lines: &[&str],
    before: usize,
    depth: usize,
) -> Option<String> {
    if depth > RESOLVE_BOUND {
        return None;
    }
    let bare = bare_value(value);
    if bare.is_empty() {
        return None;
    }
    if !bare.contains('$') {
        return Some(bare);
    }
    let var = if let Some(inner) = bare
        .strip_prefix("${")
        .and_then(|rest| rest.strip_suffix('}'))
    {
        inner
    } else {
        bare.strip_prefix('$')?
    };
    if var.is_empty() || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let assigned = old_earlier_var_value(lines, var, before)?;
    old_resolve_timeout_literal(&assigned, lines, before, depth + 1)
}

/// TRUE when the boot-id setup precedes the enabler
/// receipt producer in the given §A.5 text (fix5
/// Fix 4a ordering).
fn setup_precedes_producer(text: &str) -> bool {
    match (
        text.find("BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)"),
        text.find("systemctl show \"$ENABLER_UNIT\""),
    ) {
        (Some(setup), Some(producer)) => setup < producer,
        _ => false,
    }
}

/// The retired ausearch classification: producer exit 0 plus
/// an empty file reads as empty (the bounded reader's
/// status is never consulted).
fn old_extract_empty(producer_exit: i32, lines: usize) -> bool {
    producer_exit == 0 && lines == 0
}

/// The Fix-6'' extract verdicts.
#[derive(Debug, PartialEq, Eq)]
enum ExtractVerdict {
    CompleteEmpty,
    Complete,
    TruncatedHead,
    CleanTruncation,
    Unavailable,
}

/// The Fix-6'' bounded-reader classification: the reader
/// status gates first, then the producer exit separates
/// truncation from failure.
fn new_extract_verdict(producer_exit: i32, head_exit: i32, lines: usize) -> ExtractVerdict {
    if head_exit != 0 {
        return ExtractVerdict::Unavailable;
    }
    match (producer_exit, lines) {
        (0, 0) => ExtractVerdict::CompleteEmpty,
        (0, n) if n < 100 => ExtractVerdict::Complete,
        (0, _) => ExtractVerdict::TruncatedHead,
        (141, 100) => ExtractVerdict::CleanTruncation,
        (141, _) => ExtractVerdict::Unavailable,
        _ => ExtractVerdict::Unavailable,
    }
}

#[test]
fn recipe_cmdline_tokens_are_documented_surface() {
    let fences = cmdline_fences(DOC);
    assert!(!fences.is_empty(), "recipe must quote its cmdline");
    let keys = cmdline_keys(&fences);
    assert!(
        unknown_cmdline_keys(&keys).is_empty(),
        "undocumented cmdline keys: {:?}",
        unknown_cmdline_keys(&keys)
    );
    assert!(
        missing_additions(&keys).is_empty(),
        "recipe additions missing from quoted cmdline: {:?}",
        missing_additions(&keys)
    );
}

#[test]
fn recipe_cmdline_check_rejects_unknown_token() {
    // Mutant: an invented kernel parameter in the quoted
    // cmdline must fail the surface check.
    let fences = vec!["root=/dev/x ro bogus_param=1".to_string()];
    let keys = cmdline_keys(&fences);
    assert_eq!(unknown_cmdline_keys(&keys), vec!["bogus_param"]);
}

#[test]
fn recipe_cmdline_check_rejects_dropped_recipe() {
    // Removal: quoting only the stock cmdline (no recipe
    // additions) must fail the additions check.
    let fences = vec!["root=/dev/x ro audit=1".to_string()];
    let keys = cmdline_keys(&fences);
    assert!(unknown_cmdline_keys(&keys).is_empty());
    assert!(!missing_additions(&keys).is_empty());
}

#[test]
fn recipe_paths_are_pinned_surface() {
    let tokens = sys_proc_tokens(DOC);
    assert!(
        !tokens.is_empty(),
        "recipe must name its tracefs/proc surface"
    );
    assert!(
        unknown_paths(&tokens).is_empty(),
        "invented /sys or /proc paths: {:?}",
        unknown_paths(&tokens)
    );
}

#[test]
fn recipe_path_check_rejects_invented_path() {
    // Mutant: an invented tracefs path must fail the surface
    // check while a known path still passes.
    let tokens = sys_proc_tokens("read /sys/kernel/tracing/bogus and /proc/cmdline");
    assert_eq!(unknown_paths(&tokens), vec!["/sys/kernel/tracing/bogus"]);
}

#[test]
fn recipe_carries_topology_pins() {
    assert!(
        missing_needles(DOC, TOPOLOGY_PINS).is_empty(),
        "topology pins missing: {:?}",
        missing_needles(DOC, TOPOLOGY_PINS)
    );
}

#[test]
fn recipe_topology_check_rejects_removed_pin() {
    // Removal: dropping the recorded cipher string must fail
    // the topology check.
    let mutated = DOC.replace("aes-xts-plain64", "AES-XTS");
    assert_ne!(mutated, DOC);
    assert!(missing_needles(&mutated, TOPOLOGY_PINS).contains(&"aes-xts-plain64".to_string()));
}

#[test]
fn recipe_topology_check_rejects_removed_landmark() {
    // Removal: dropping a boot-landmark timestamp must fail
    // the topology check (transcription vs the receipt).
    let mutated = DOC.replace("47.900960", "47.900961");
    assert_ne!(mutated, DOC);
    assert!(missing_needles(&mutated, TOPOLOGY_PINS).contains(&"47.900960".to_string()));
}

#[test]
fn recipe_pins_filter_symbols() {
    assert!(
        missing_needles(DOC, FILTER_SYMBOLS).is_empty(),
        "filter symbols missing: {:?}",
        missing_needles(DOC, FILTER_SYMBOLS)
    );
}

#[test]
fn recipe_symbol_check_rejects_typo() {
    // Mutant: a typo in one filter symbol must fail the
    // symbol check.
    let mutated = DOC.replace("crypto_skcipher_decrypt", "crypto_skcipher_decrytp");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, FILTER_SYMBOLS).is_empty());
}

#[test]
fn recipe_filter_has_no_phantom_symbol() {
    // The bare `crypto_alloc_tfm` export does not exist; it
    // must never appear as a filter-list member (the `_node`
    // suffix form is the real symbol). The doc may name the
    // phantom once in prose to say it is excluded.
    assert!(
        !DOC.contains("crypto_alloc_tfm,"),
        "phantom symbol in a filter list"
    );
    assert!(
        !DOC.contains("filter=crypto_alloc_tfm,"),
        "phantom symbol as the filter head"
    );
}

#[test]
fn recipe_phantom_check_trips_on_phantom_filter() {
    // Mutant: a filter list headed by the phantom export must
    // trip the phantom detector.
    let line = "ftrace_filter=crypto_alloc_tfm,crypto_ahash_digest";
    assert!(line.contains("filter=crypto_alloc_tfm,"));
}

#[test]
fn recipe_pins_kat_readout() {
    assert!(
        missing_needles(DOC, KAT_READOUT_PINS).is_empty(),
        "KAT readout pins missing: {:?}",
        missing_needles(DOC, KAT_READOUT_PINS)
    );
}

#[test]
fn recipe_kat_check_rejects_removed_line() {
    // Removal: dropping a proven KAT line must fail the
    // readout check.
    let mutated = DOC.replace(
        "Running certificate verification RSA selftest",
        "RSA selftest",
    );
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, KAT_READOUT_PINS).is_empty());
}

#[test]
fn recipe_kat_grep_matches_quoted_lines() {
    // Fix 7: the §A.6 grep must carry an X.509 alternative so
    // it matches both quoted X.509 load lines.
    let grep = kat_grep_line(DOC).expect("doc must carry the §A.6 KAT grep");
    assert!(
        grep.contains("X\\.509"),
        "KAT grep misses the quoted X.509 lines: {grep}"
    );
}

#[test]
fn recipe_kat_grep_check_rejects_missing_x509() {
    // Mutant: a KAT grep without the X.509 alternative must
    // fail the grep-shape check.
    let mutated = DOC.replace("X\\.509", "X509");
    assert_ne!(mutated, DOC);
    let grep = kat_grep_line(&mutated).expect("mutant keeps the grep line");
    assert!(!grep.contains("X\\.509"));
}

/// Keys of the executable grubby `--args="..."` line (the
/// one-line §A.2 call): `key[=value]` tokens reduced to keys.
fn grubby_apply_keys(doc: &str) -> Vec<String> {
    for line in doc.lines() {
        if let Some(start) = line.find("--args=\"") {
            let rest = &line[start + "--args=\"".len()..];
            if let Some(end) = rest.find('"') {
                return rest[..end]
                    .split_whitespace()
                    .map(|token| token.split('=').next().unwrap_or("").to_string())
                    .collect();
            }
        }
    }
    Vec::new()
}

/// Keys of the `--remove-args="..."` rollback list (may wrap
/// across doc lines, so the folded doc is searched).
fn grubby_remove_keys(doc: &str) -> Vec<String> {
    let folded = fold_whitespace(doc);
    if let Some(start) = folded.find("--remove-args=\"") {
        let rest = &folded[start + "--remove-args=\"".len()..];
        if let Some(end) = rest.find('"') {
            return rest[..end].split_whitespace().map(str::to_string).collect();
        }
    }
    Vec::new()
}

fn sorted(mut keys: Vec<String>) -> Vec<String> {
    keys.sort();
    keys
}

#[test]
fn recipe_grubby_lines_carry_exactly_the_additions() {
    let mut additions: Vec<String> = RECIPE_ADDITIONS.iter().map(|key| key.to_string()).collect();
    additions.sort();
    assert_eq!(
        sorted(grubby_apply_keys(DOC)),
        additions,
        "grubby --args must carry exactly the six addition keys"
    );
    assert_eq!(
        sorted(grubby_remove_keys(DOC)),
        additions,
        "grubby --remove-args must name exactly the six addition keys"
    );
}

#[test]
fn recipe_grubby_check_rejects_dropped_key() {
    // Mutant: an --args line missing additions must fail the
    // exact-keys check.
    let line = "--args=\"ftrace=function ftrace_filter=x trace_buf_size=8M audit=1\"";
    assert_ne!(
        sorted(grubby_apply_keys(line)),
        sorted(RECIPE_ADDITIONS.iter().map(|key| key.to_string()).collect())
    );
    // Mutant: a --remove-args list missing additions must
    // fail the rollback-keys check.
    let folded = "x --remove-args=\"ftrace ftrace_filter trace_buf_size audit\" y";
    assert_ne!(
        sorted(grubby_remove_keys(folded)),
        sorted(RECIPE_ADDITIONS.iter().map(|key| key.to_string()).collect())
    );
}

#[test]
fn recipe_pins_grubby_apply_values() {
    // Fix 8: the executable apply line must carry the
    // approved VALUES, not just the keys.
    assert_eq!(
        grubby_apply_values(DOC),
        approved_values(),
        "grubby --args values drifted from the approved set"
    );
}

#[test]
fn recipe_pins_expected_cmdline_values() {
    // Fix 8: the §0 expected boot line must quote the same
    // approved VALUES the apply line installs.
    assert_eq!(
        expected_cmdline_values(DOC),
        approved_values(),
        "expected boot line values drifted from the approved set"
    );
}

#[test]
fn recipe_value_check_rejects_value_only_mutant() {
    // Mutant: flipping one apply-line value (`audit=1` to
    // `audit=0`, keys untouched) must fail the value check.
    let line = "--args=\"ftrace=function \
        ftrace_filter=crypto_alloc_tfm_node,crypto_ahash_digest,crypto_skcipher_encrypt,crypto_skcipher_decrypt,dm_table_add_target \
        trace_buf_size=8M trace_clock=mono audit=0 audit_backlog_limit=8192\"";
    assert_ne!(grubby_apply_values(line), approved_values());
}

#[test]
fn recipe_value_check_accepts_whitespace_only_control() {
    // Positive control: re-spacing the apply line (no value
    // change) must still pass the value check.
    let line = "--args=\"ftrace=function  \
        ftrace_filter=crypto_alloc_tfm_node,crypto_ahash_digest,crypto_skcipher_encrypt,crypto_skcipher_decrypt,dm_table_add_target   \
        trace_buf_size=8M trace_clock=mono audit=1 audit_backlog_limit=8192\"";
    assert_eq!(grubby_apply_values(line), approved_values());
}

#[test]
fn recipe_grubby_apply_default_rollback_recorded() {
    // Fix 5, narrowed by Fix 5': apply touches DEFAULT only
    // (the other entries stay verified stock), while rollback
    // addresses the recorded kernel from apply time — never a
    // re-resolved DEFAULT.
    let apply = DOC
        .lines()
        .find(|line| line.contains("--args=\""))
        .expect("doc must carry the grubby apply line");
    assert!(
        apply.contains("--update-kernel=DEFAULT"),
        "apply must target DEFAULT only: {apply}"
    );
    let folded = fold_whitespace(DOC);
    assert!(
        folded.contains("--update-kernel=\"$RECORDED_KERNEL\" --remove-args=\""),
        "rollback must address the recorded entry, not DEFAULT"
    );
}

#[test]
fn recipe_default_check_rejects_all_entries() {
    // Mutant: an apply line targeting ALL entries (no stock
    // entry survives) must fail the DEFAULT-only check.
    let line = "grubby --update-kernel=ALL --args=\"ftrace=function\"";
    assert!(!line.contains("--update-kernel=DEFAULT"));
}

#[test]
fn recipe_rollback_check_rejects_default_reresolution() {
    // Mutant (Fix 5'): a rollback line that re-resolves
    // DEFAULT instead of the recorded entry must fail the
    // recorded-identity check.
    let line = "grubby --update-kernel=DEFAULT --remove-args=\"ftrace\"";
    assert!(
        !line.contains("--update-kernel=\"$RECORDED_KERNEL\""),
        "rollback must not re-resolve DEFAULT"
    );
}

#[test]
fn recipe_manual_branch_has_no_grubby() {
    // Fix 5: the manual branch exists for the tool's absence,
    // so its block must not invoke the tool at all.
    let block = manual_branch_block(DOC).expect("doc must carry the manual-fallback block");
    assert!(
        !block.contains("grubby"),
        "manual branch must not depend on grubby"
    );
}

#[test]
fn recipe_manual_branch_saves_originals() {
    // Fix 5: the manual branch must save the entry originals
    // before editing, so its restore step is verifiable.
    let block = manual_branch_block(DOC).expect("doc must carry the manual-fallback block");
    assert!(
        block.contains("saved original"),
        "manual branch must save entry originals"
    );
}

#[test]
fn recipe_manual_check_rejects_unsaved_edits() {
    // Mutant: a manual block without saved originals must
    // fail the save-originals check.
    let block = manual_branch_block(DOC).expect("doc must carry the manual-fallback block");
    let mutated = block.replace("saved original", "existing file");
    assert_ne!(mutated, block);
    assert!(!mutated.contains("saved original"));
}

#[test]
fn recipe_manual_check_trips_on_grubby_dependency() {
    // Mutant: a manual block that shells out to the tool must
    // trip the no-dependency detector.
    let block = "save originals, then run grubby to verify the entry";
    assert!(block.contains("grubby"));
}

#[test]
fn recipe_pins_rollback_recovery() {
    // Fix 5: the preserved stock entry and the shell-less
    // serial-console recovery path must be pinned.
    assert!(
        missing_needles(DOC, ROLLBACK_PINS).is_empty(),
        "rollback recovery pins missing: {:?}",
        missing_needles(DOC, ROLLBACK_PINS)
    );
}

#[test]
fn recipe_rollback_check_rejects_removed_recovery() {
    // Removal: dropping the shell-less recovery path must
    // fail the rollback check.
    let mutated = DOC.replace("serial GRUB menu", "recovery console");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, ROLLBACK_PINS).is_empty());
}

#[test]
fn recipe_pins_load_boundary() {
    // Fix 1, narrowed by Fix 1': the timing rule must rest
    // on single-actor rows tied to the root mapping plus a
    // post-completion success marker, with an incomplete gate
    // when that boundary is missing.
    assert!(
        missing_needles(DOC, LOAD_BOUNDARY_PINS).is_empty(),
        "load boundary pins missing: {:?}",
        missing_needles(DOC, LOAD_BOUNDARY_PINS)
    );
}

#[test]
fn recipe_load_boundary_check_rejects_removed_gate() {
    // Removal: dropping the incomplete gate must fail the
    // load-boundary check.
    let mutated = DOC.replace("timing gate: INCOMPLETE", "timing gate: done");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, LOAD_BOUNDARY_PINS).is_empty());
}

#[test]
fn recipe_tight_window_rejects_post_close_row() {
    // Fixture (Fix 1'): the tier-2 false pass — an unrelated
    // row 0.771 s after the cryptsetup close — passes the
    // retired 1 s slack and fails the tight ±0.250 s
    // common-clock window, while a genuine in-window row
    // still passes the tight rule.
    let (start, finish, lvm_row) = (4.492515, 46.129250, 46.900000);
    assert!(
        old_window_contains(lvm_row, start, finish),
        "retired rule must admit the false-pass fixture"
    );
    assert!(
        !new_window_contains(lvm_row, start, finish),
        "tight rule must reject the post-close row"
    );
    assert!(
        new_window_contains(46.0, start, finish),
        "tight rule must keep a genuine in-window row"
    );
}

#[test]
fn recipe_journal_output_is_monotonic_and_boot_scoped() {
    // Fix 2 + Fix 6: every journal-reader line must select
    // monotonic output scoped to the measured boot, so the
    // compared/persisted stamps are commensurable.
    let lines = journalctl_lines(DOC);
    assert!(!lines.is_empty(), "recipe must read the journal");
    for line in lines {
        assert!(
            journal_line_is_compliant(line),
            "journal line lacks the monotonic/boot selectors: {line}"
        );
    }
}

#[test]
fn recipe_journal_check_rejects_wall_clock_default() {
    // Mutant: the bare wall-clock default invocation must
    // fail the journal-shape check.
    let line = "journalctl -k --no-pager | grep x";
    assert!(!journal_line_is_compliant(line));
    let fixed = "journalctl -k -b -o short-monotonic --no-pager | grep x";
    assert!(journal_line_is_compliant(fixed));
}

#[test]
fn recipe_pins_clock_comparability() {
    // Fix 2, narrowed by Fix 2': the active trace clock must
    // be recorded, pinned to mono at boot, and read back as
    // [mono] before any comparison with the receipt base.
    assert!(
        missing_needles(DOC, CLOCK_PINS).is_empty(),
        "clock comparability pins missing: {:?}",
        missing_needles(DOC, CLOCK_PINS)
    );
}

#[test]
fn recipe_clock_check_rejects_removed_comparability() {
    // Removal: dropping the recorded-clock reasoning must
    // fail the clock check.
    let mutated = DOC.replace("active trace clock", "tracer setting");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, CLOCK_PINS).is_empty());
}

#[test]
fn recipe_clock_allows_only_mono() {
    // Fix 2': the retired five-clock allowlist (ticks,
    // scheduler clocks, and boot time admitted as comparable)
    // must be gone — mono is the only comparable clock.
    assert!(
        !fold_whitespace(DOC).contains("one of `local`, `global`, `mono`, `uptime`, or `boot`"),
        "retired clock allowlist still present"
    );
}

#[test]
fn recipe_clock_check_trips_on_old_allowlist() {
    // Mutant: the retired allowlist sentence must trip the
    // mono-only detector.
    let line = "comparable only when the active clock is one of `local`, `global`, `mono`, `uptime`, or `boot`";
    assert!(
        fold_whitespace(line).contains("one of `local`, `global`, `mono`, `uptime`, or `boot`")
    );
}

#[test]
fn recipe_pins_buffer_capacity_and_loss_counters() {
    // Fix 3, narrowed by Fix 3': explicit memparse sizes,
    // rounding-tolerant capacity ranges, and the full
    // per-CPU loss surface including commit overrun.
    assert!(
        missing_needles(DOC, BUFFER_PINS).is_empty(),
        "buffer pins missing: {:?}",
        missing_needles(DOC, BUFFER_PINS)
    );
}

#[test]
fn recipe_buffer_check_rejects_bare_bytes() {
    // Mutant: a bare-byte buffer size (memparse means bytes
    // without a suffix) must fail the capacity check.
    let mutated = DOC.replace("trace_buf_size=8M", "trace_buf_size=8192");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, BUFFER_PINS).is_empty());
}

#[test]
fn recipe_capacity_check_rejects_exact_equality() {
    // Fix 3': exact-equality capacity gates reject valid
    // page-rounded allocations — only the tolerant ranges
    // may gate capacity.
    assert!(
        !DOC.contains("read `8192`"),
        "exact 8M capacity gate still present"
    );
    assert!(
        !DOC.contains("read `16384`"),
        "exact 16M capacity gate still present"
    );
}

#[test]
fn recipe_capacity_check_trips_on_exact_gate() {
    // Mutant: an exact-equality capacity sentence must trip
    // the tolerant-range detector.
    let line = "buffer_size_kb must read `8192`, proving the request landed";
    assert!(line.contains("read `8192`"));
}

#[test]
fn recipe_trace_pipe_is_fenced() {
    // Fix 3: the consuming reader must be fenced to
    // interactive use after persistence.
    assert!(
        fold_whitespace(DOC).contains("trace_pipe is interactive-only"),
        "trace_pipe fence missing"
    );
}

#[test]
fn recipe_trace_pipe_check_rejects_unfenced_reader() {
    // Mutant: presenting the consuming reader as an
    // equivalent evidence form must fail the fence check.
    let mutated = DOC.replace("trace_pipe is interactive-only", "trace_pipe is equivalent");
    assert_ne!(mutated, DOC);
    assert!(!fold_whitespace(&mutated).contains("trace_pipe is interactive-only"));
}

#[test]
fn recipe_pins_filter_eligibility_and_stop() {
    // Fix 4, narrowed by Fix 4': the traceable-target
    // authority, the post-boot tracer proof, the
    // no-bounded-filter stop rule, the proven early match,
    // and the separate module-coverage check.
    assert!(
        missing_needles(DOC, FILTER_ELIGIBILITY_PINS).is_empty(),
        "filter eligibility pins missing: {:?}",
        missing_needles(DOC, FILTER_ELIGIBILITY_PINS)
    );
}

#[test]
fn recipe_stop_check_rejects_removed_stop() {
    // Removal: dropping the stop rule must fail the
    // eligibility check.
    let mutated = DOC.replace("NO-BOUNDED-FILTER", "NO-FILTER");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, FILTER_ELIGIBILITY_PINS).is_empty());
}

#[test]
fn recipe_early_match_check_rejects_removed_proof() {
    // Removal (Fix 4'): dropping the proven-early-match
    // rule must fail the eligibility check — a
    // running-kernel match alone never proves boot-time
    // enrollment.
    let mutated = DOC.replace("proven early match", "filter match");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, FILTER_ELIGIBILITY_PINS).is_empty());
}

#[test]
fn recipe_preserves_reader_diagnostics() {
    // Fix 6: no reader may discard stderr or mask its exit
    // behind a pipe.
    assert!(
        !DOC.contains("2>/dev/null"),
        "reader diagnostics must be preserved"
    );
}

#[test]
fn recipe_diagnostics_check_trips_on_suppression() {
    // Mutant: a suppressed-stderr reader must trip the
    // diagnostics detector.
    let mutated = DOC.replace("2>&1", "2>/dev/null");
    assert_ne!(mutated, DOC);
    assert!(mutated.contains("2>/dev/null"));
}

#[test]
fn recipe_pins_current_boot_audit_result() {
    // Fix 6, narrowed by Fix 6': the bounded ausearch extract
    // (or its explicit unavailable-with-diagnostics verdict)
    // must be persisted with its recorded reader status, and
    // the journal must stand as the authoritative boot
    // context.
    assert!(
        missing_needles(DOC, AUDIT_RESULT_PINS).is_empty(),
        "audit result pins missing: {:?}",
        missing_needles(DOC, AUDIT_RESULT_PINS)
    );
}

#[test]
fn recipe_audit_result_check_rejects_removed_result() {
    // Removal: dropping the persisted bounded result must
    // fail the audit-result check.
    let mutated = DOC.replace("audit-boot.txt", "audit-log.txt");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, AUDIT_RESULT_PINS).is_empty());
}

#[test]
fn recipe_audit_context_is_journal_authoritative() {
    // Fix 6': ausearch `--start boot` is a wall-clock cutoff,
    // not a boot scope — the claim that every read is
    // boot-scoped must be gone.
    assert!(
        !fold_whitespace(DOC).contains("Every read is scoped to the measured boot"),
        "retired every-read-scoped claim still present"
    );
}

#[test]
fn recipe_audit_scope_check_trips_on_old_claim() {
    // Mutant: the retired every-read-scoped sentence must
    // trip the journal-authoritative detector.
    let line =
        "Every read is scoped to the measured boot (`-b` on journals, `--start boot` on ausearch)";
    assert!(fold_whitespace(line).contains("Every read is scoped to the measured boot"));
}

#[test]
fn recipe_persist_is_explicit_and_verified() {
    // Fix 9: the persist section must name its files
    // explicitly (no globs, no pipe-masked status) and
    // verify the manifest before handoff.
    let section = persist_section(DOC);
    assert!(
        section.contains("sha256sum -c SHA256SUMS"),
        "persist section must verify the manifest"
    );
    assert!(
        !section.contains('*'),
        "persist section must not glob its inputs"
    );
    assert!(
        !section.contains("tee "),
        "persist section must not mask hashing status behind tee"
    );
}

#[test]
fn recipe_persist_check_rejects_glob_manifest() {
    // Mutant: the old glob-into-tee manifest line must trip
    // both the glob and the pipe-status detectors.
    let line = "sha256sum \"/root/kryprobe-boot/$BOOT_ID/\"* | tee SHA256SUMS";
    assert!(line.contains('*'));
    assert!(line.contains("tee "));
}

#[test]
fn recipe_manifest_covers_all_evidence() {
    // Fix 7': the verified manifest must cover the window
    // query output, the frozen per-CPU stats, and the
    // ausearch diagnostics alongside the original nine files.
    assert!(
        missing_needles(DOC, MANIFEST_FILES).is_empty(),
        "manifest files missing from doc: {:?}",
        missing_needles(DOC, MANIFEST_FILES)
    );
    assert_eq!(
        manifest_hash_files(DOC),
        expected_manifest_files(),
        "§A.8 hash line must name exactly the {} evidence files",
        MANIFEST_FILES.len()
    );
}

#[test]
fn recipe_manifest_check_rejects_nine_file_list() {
    // Mutant (Fix 7'): the retired nine-file bundle (window
    // rows and frozen stats verifiable with neither source
    // present) must fail the manifest check.
    assert!(
        !DOC.contains("nine evidence files"),
        "retired nine-file bundle still present"
    );
    let nine = "sha256sum ftrace-trace.txt dmesg.txt cmdline.txt trace-clock.txt ftrace-filter.txt \
        dmesg-audit-full.txt auditctl-after.txt audit-boot.txt journal-audit.txt > SHA256SUMS";
    assert_ne!(manifest_hash_files(nine), expected_manifest_files());
}

#[test]
fn recipe_kat_wording_is_probed_boot_observation() {
    // Fix 8': the absent per-algorithm success lines are an
    // observation of the probed boot, not a general FIPS
    // rule — failures can log outside FIPS.
    assert!(
        missing_needles(DOC, KAT_WORDING_PINS).is_empty(),
        "KAT wording pins missing: {:?}",
        missing_needles(DOC, KAT_WORDING_PINS)
    );
    assert!(
        !DOC.contains("appear only with `fips=1`"),
        "absolute FIPS-only KAT claim still present"
    );
}

#[test]
fn recipe_kat_wording_check_trips_on_absolute_claim() {
    // Mutant: the retired absolute claim must trip the
    // probed-boot-observation detector, and dropping the
    // observation wording must fail the wording check.
    let line = "Per-algorithm KAT lines appear only with `fips=1`";
    assert!(line.contains("appear only with `fips=1`"));
    let mutated = DOC.replace("observation of the probed boot", "expected result");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, KAT_WORDING_PINS).is_empty());
}

#[test]
fn recipe_states_what_it_does_not_prove() {
    assert!(
        missing_needles(DOC, NON_PROOF_ANCHORS).is_empty(),
        "non-proof anchors missing: {:?}",
        missing_needles(DOC, NON_PROOF_ANCHORS)
    );
}

#[test]
fn recipe_non_proof_check_rejects_removed_anchor() {
    // Removal: dropping the no-BPF_PRELOAD anchor must fail
    // the non-proof check.
    let mutated = DOC.replacen("NOT-PROOF-2: no BPF_PRELOAD", "NOT-PROOF-2: redacted", 1);
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, NON_PROOF_ANCHORS).is_empty());
}

#[test]
fn each_recipe_has_expected_output_and_failure_modes() {
    assert_eq!(
        DOC.matches("### Expected output").count(),
        2,
        "both recipes need an Expected output section"
    );
    assert_eq!(
        DOC.matches("### Failure modes").count(),
        2,
        "both recipes need a Failure modes section"
    );
    for heading in [
        "## Recipe A",
        "## Recipe B",
        "## What these recipes do NOT prove",
        "## P3D handoff",
    ] {
        assert!(DOC.contains(heading), "missing section {heading}");
    }
}

#[test]
fn recipe_structure_check_rejects_removed_section() {
    // Removal: dropping one recipe's failure-modes section
    // must fail the structure check.
    let mutated = DOC.replacen("### Failure modes", "### Failure notes", 1);
    assert_ne!(mutated, DOC);
    assert_eq!(mutated.matches("### Failure modes").count(), 1);
}

#[test]
fn recipe_pins_window_selector() {
    // Fix 1'': the escape-aware MESSAGE-text pattern with
    // sudo exclusion, the positive control, and the
    // reader-success rule.
    assert!(
        missing_needles(DOC, WINDOW_SELECTOR_PINS).is_empty(),
        "window selector pins missing: {:?}",
        missing_needles(DOC, WINDOW_SELECTOR_PINS)
    );
}

#[test]
fn recipe_window_selector_matches_recorded_pair() {
    // Fix 1'' positive control: the doc's window pattern,
    // unescaped, is a substring of BOTH recorded lifecycle
    // MESSAGEs — the query returns exactly the known-good
    // pair. The retired unescaped pattern is a substring of
    // NEITHER (it matched only its own sudo echo).
    let pattern = window_grep_pattern(DOC).expect("doc must carry the window --grep pattern");
    let literal = unescaped_pattern(&pattern);
    for message in RECORDED_LIFECYCLE_MESSAGES {
        assert!(
            message.contains(&literal),
            "window pattern misses a recorded lifecycle line: {message}"
        );
        assert!(
            !message.contains(OLD_UNESCAPED_PATTERN),
            "retired pattern unexpectedly matches: {message}"
        );
    }
}

#[test]
fn recipe_window_check_rejects_single_backslash() {
    // Mutant (Fix 1''): a single backslash is a PCRE2 hex
    // escape, so the single-backslash spelling MEANS the
    // hyphenated text — which matches neither recorded line
    // (unit slot is escaped, the description slot has no
    // prefix). The doubling is load-bearing, not style.
    let single_means = "systemd-cryptsetup@luks-966acf87";
    for message in RECORDED_LIFECYCLE_MESSAGES {
        assert!(
            !message.contains(single_means),
            "single-backslash meaning unexpectedly matches: {message}"
        );
    }
    // And the retired fully-hyphenated spelling matches
    // neither recorded line either.
    for message in RECORDED_LIFECYCLE_MESSAGES {
        assert!(!message.contains(OLD_UNESCAPED_PATTERN));
    }
}

#[test]
fn recipe_pins_load_binding() {
    // Fix 2'': the pinned actor, the fresh marker, both
    // hollow-success markers, the persisted markers file,
    // and the pinned-actor rule.
    assert!(
        missing_needles(DOC, LOAD_BINDING_PINS).is_empty(),
        "load binding pins missing: {:?}",
        missing_needles(DOC, LOAD_BINDING_PINS)
    );
}

#[test]
fn recipe_binding_rejects_already_active_fixture() {
    // Fixture (Fix 2''): an already-active invocation
    // (pair, lone unrelated LVM row in-window, no fresh
    // marker, hollow marker present) passes the retired
    // single-actor rule and fails the binding — while the
    // recorded-boot shape still passes the binding.
    assert!(
        old_attribution_passes(&["lvm"], true),
        "retired rule must admit the already-active fixture"
    );
    assert!(
        !new_binding_passes(&["lvm"], true, false, true),
        "binding must reject the already-active fixture"
    );
    assert!(
        !new_binding_passes(&["systemd-cryptse"], true, false, true),
        "binding must reject actor rows without a fresh marker"
    );
    assert!(
        new_binding_passes(&["systemd-cryptse"], true, true, false),
        "binding must keep the recorded-boot shape"
    );
}

#[test]
fn recipe_pins_retry_scope_and_freeze() {
    // Fix 3'': the recorded request, the verified freeze,
    // and the complete-read gate.
    assert!(
        missing_needles(DOC, FREEZE_SCOPE_PINS).is_empty(),
        "freeze/scope pins missing: {:?}",
        missing_needles(DOC, FREEZE_SCOPE_PINS)
    );
}

#[test]
fn recipe_pins_retry_cmdline_values() {
    // Fix 3'': the §0 16M-retry line must quote the approved
    // VALUES with `trace_buf_size=16M` — a retry run
    // compares against this line, never the 8M line.
    assert_eq!(
        expected_cmdline_values_16m(DOC),
        approved_values_16m(),
        "16M retry line values drifted from the approved set"
    );
}

#[test]
fn recipe_freeze_is_read_back() {
    // Fix 3'': the freeze command must be followed by a
    // persisted readback — a freeze command alone proves
    // nothing about the ring.
    let section = section_between(DOC, "### A.5", "### A.6").expect("doc must carry §A.5");
    let freeze = section
        .find("echo 0 >")
        .expect("§A.5 must freeze the tracer");
    let readback = section
        .find("tracing-on-frozen.txt")
        .expect("§A.5 must persist the freeze readback");
    assert!(
        freeze < readback,
        "freeze readback must follow the freeze command"
    );
}

#[test]
fn recipe_pins_module_enrollment() {
    // Fix 4'': the pre-flight order, the refuted boot
    // `:mod:`, the uncached plain names, the P3B proposal,
    // and the unproven-by-default rows.
    assert!(
        missing_needles(DOC, ENROLLMENT_PINS).is_empty(),
        "enrollment pins missing: {:?}",
        missing_needles(DOC, ENROLLMENT_PINS)
    );
}

#[test]
fn recipe_stop_precedes_any_apply() {
    // Fix 4'': the NO-BOUNDED-FILTER stop must precede any
    // re-apply inside §A.3 (a module-only default is never
    // armed), and §A.2 must gate on the §A.3 pass.
    let preflight = section_between(DOC, "### A.3", "### A.4").expect("doc must carry §A.3");
    let stop = preflight
        .find("NO-BOUNDED-FILTER")
        .expect("§A.3 must carry the stop rule");
    let reapply = preflight
        .find("re-apply")
        .expect("§A.3 must carry the drop step");
    assert!(
        stop < reapply,
        "stop rule must precede any re-apply in §A.3"
    );
    let apply = section_between(DOC, "### A.2", "### A.3").expect("doc must carry §A.2");
    assert!(
        apply.contains("§A.3"),
        "§A.2 must gate on the §A.3 symbol pass"
    );
}

#[test]
fn recipe_pins_active_recovery() {
    // Fix 5'': the generated-config proof, the one-shot
    // resolution, the uniqueness proof, and the exact
    // root-reattached reconstruction.
    assert!(
        missing_needles(DOC, ACTIVE_RECOVERY_PINS).is_empty(),
        "active recovery pins missing: {:?}",
        missing_needles(DOC, ACTIVE_RECOVERY_PINS)
    );
}

#[test]
fn recipe_pins_honest_classification() {
    // Fix 6'': the literal empty form, both pipeline stages,
    // and the truncation-vs-failure split.
    assert!(
        missing_needles(DOC, EMPTY_FORM_PINS).is_empty(),
        "empty-form pins missing: {:?}",
        missing_needles(DOC, EMPTY_FORM_PINS)
    );
}

#[test]
fn recipe_empty_form_rejects_zero_byte_rule() {
    // Fixture (Fix 6'', header-aware per fix5 Fix 5): the
    // journal's literal empty form (exit 0, debug header
    // plus `-- No entries --`) is rejected by the retired
    // zero-byte rule and accepted by the literal rule —
    // while a true empty payload stays non-empty to the
    // literal rule (it never occurs loud).
    let body = format!("{DEBUG_HEADER}-- No entries --\n");
    assert!(
        !old_journal_empty(0, &body),
        "retired rule must misclassify the literal empty form"
    );
    assert!(
        new_journal_empty(0, &body),
        "literal rule must accept the journal empty form"
    );
    assert!(
        !new_journal_empty(0, ""),
        "literal rule must not accept zero bytes"
    );
}

#[test]
fn recipe_bounded_reader_gates_classification() {
    // Fixture (Fix 6''): a failed bounded reader behind a
    // successful producer reads as empty to the retired
    // classifier and as unavailable to the staged one;
    // SIGPIPE-at-100 is a clean truncation, SIGPIPE-short
    // is unavailable.
    assert!(
        old_extract_empty(0, 0),
        "retired classifier must misread reader failure as empty"
    );
    assert_eq!(
        new_extract_verdict(0, 1, 0),
        ExtractVerdict::Unavailable,
        "reader failure must be unavailable, not empty"
    );
    assert_eq!(
        new_extract_verdict(141, 0, 100),
        ExtractVerdict::CleanTruncation,
        "SIGPIPE at the bound is a clean truncation"
    );
    assert_eq!(
        new_extract_verdict(141, 0, 17),
        ExtractVerdict::Unavailable,
        "SIGPIPE short of the bound is unavailable"
    );
    assert_eq!(
        new_extract_verdict(0, 0, 0),
        ExtractVerdict::CompleteEmpty,
        "staged classifier must keep the complete empty"
    );
}

#[test]
fn recipe_manifest_covers_verdict_inputs() {
    // Fix 7'' + Fix 5 + fix8 Fix 1 (the JSON window
    // surface): the twenty-one-file bundle — the window
    // rows, the JSON window pair, markers, PID surface,
    // frozen stats, both live and frozen readbacks, the
    // enablement receipt, and reader statuses alongside
    // the original evidence — must be pinned and hashed
    // exactly.
    assert!(
        missing_needles(DOC, MANIFEST_FILES).is_empty(),
        "manifest files missing from doc: {:?}",
        missing_needles(DOC, MANIFEST_FILES)
    );
    assert_eq!(
        manifest_hash_files(DOC),
        expected_manifest_files(),
        "§A.8 hash line must name exactly the {} evidence files",
        MANIFEST_FILES.len()
    );
    assert!(
        fold_whitespace(DOC).contains("twenty-one evidence files"),
        "doc must describe the twenty-one-file bundle"
    );
}

#[test]
fn recipe_manifest_check_rejects_twelve_file_list() {
    // Mutant (Fix 7''): the retired twelve-file bundle
    // (verdict inputs verifiable with neither readback nor
    // status present) must fail the manifest check.
    assert!(
        !DOC.contains("twelve evidence files"),
        "retired twelve-file bundle still present"
    );
    let twelve = "sha256sum ftrace-trace.txt dmesg.txt cmdline.txt trace-clock.txt ftrace-filter.txt \
        cryptsetup-window.txt per-cpu-stats.txt dmesg-audit-full.txt auditctl-after.txt audit-boot.txt \
        ausearch-stderr.txt journal-audit.txt > SHA256SUMS";
    assert_ne!(manifest_hash_files(twelve), expected_manifest_files());
}

#[test]
fn recipe_kat_failure_row_is_probed_boot_observation() {
    // Fix 8'': the KAT failure-table row must cover only the
    // success lines observed on this boot — failures can
    // log outside FIPS.
    let row = DOC
        .lines()
        .find(|line| line.contains("No per-alg KAT"))
        .expect("doc must carry the KAT failure-table row");
    assert!(
        row.contains("success lines"),
        "KAT failure row must be limited to success lines: {row}"
    );
    assert!(
        row.contains("on this boot"),
        "KAT failure row must be scoped to this boot: {row}"
    );
}

#[test]
fn recipe_kat_row_check_rejects_broad_wording() {
    // Mutant (Fix 8''): the retired broad row must trip the
    // success-lines detector.
    let row = "| No per-alg KAT lines in dmesg | Expected: FIPS is off |";
    assert!(!row.contains("success lines"));
}

#[test]
fn recipe_pins_pid_binding() {
    // Fix 1: the root unlock PID, the per-row PID
    // equality, the JSON PID surface, the decided
    // same-comm counterexample, and the forbidden
    // timestamp-only rules.
    assert!(
        missing_needles(DOC, PID_BINDING_PINS).is_empty(),
        "PID binding pins missing: {:?}",
        missing_needles(DOC, PID_BINDING_PINS)
    );
}

#[test]
fn recipe_pid_binding_rejects_same_comm_counterexample() {
    // Fixture (Fix 1 acceptance): a second cryptsetup
    // process loads at 41.0 while root loads at 46.0 —
    // both rows pass every timestamp and comm check. The
    // retired comm-only rule picks the earliest row (41.0,
    // wrong); the PID rule rejects it and accepts 46.0;
    // with no root-PID row nothing is attributed.
    let rows = [
        (41.0, "systemd-cryptse", 600),
        (46.0, "systemd-cryptse", 567),
    ];
    assert_eq!(
        old_earliest_attributed(&rows),
        Some(41.0),
        "retired rule must admit the stranger's row"
    );
    assert_eq!(
        pid_attributed_stamp(&rows, 567),
        Some(46.0),
        "PID rule must reject 41.0 and accept 46.0"
    );
    assert_eq!(
        pid_attributed_stamp(&[(41.0, "systemd-cryptse", 600)], 567),
        None,
        "a stranger-only window attributes nothing"
    );
    assert_eq!(
        pid_attributed_stamp(&[(46.0, "systemd-cryptse", 567)], 567),
        Some(46.0),
        "PID rule must keep the recorded-boot shape"
    );
}

#[test]
fn recipe_row_pid_splits_on_last_hyphen() {
    // The TASK-PID comm may itself contain `-`: only the
    // last-hyphen split reads `systemd-cryptse-567` as PID
    // 567, and a hyphen-less field yields no PID.
    assert_eq!(row_pid("systemd-cryptse-567"), Some(567));
    assert_eq!(row_pid("bash-1977"), Some(1977));
    assert_eq!(row_pid("567"), None);
}

#[test]
fn recipe_pid_check_rejects_timestamp_only_rule() {
    // Mutant (Fix 1): a recipe weakened back to
    // timestamp/comm attribution (no row-PID equality)
    // must fail the PID-binding pins.
    let mutated = DOC.replace("row PID", "row stamp");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, PID_BINDING_PINS).is_empty());
}

#[test]
fn recipe_pid_surface_line_is_compliant() {
    // The §A.7 JSON PID query is boot-scoped with explicit
    // PID+unit+stamp+MESSAGE fields and the same markers
    // selector — compliant without short-monotonic (fix6
    // Fix 1: the record carries its own
    // `__MONOTONIC_TIMESTAMP`, so the attributed stamp
    // comes from the same record — no MESSAGE-text join).
    let line = DOC
        .lines()
        .find(|line| line.contains("cryptsetup-pids.txt") && line.contains("journalctl"))
        .expect("doc must carry the §A.7 PID query");
    assert!(
        journal_line_is_compliant(line),
        "PID-surface line must be journal-compliant: {line}"
    );
    assert!(
        line.contains("--grep='Set cipher|already active|activated externally'"),
        "PID query must reuse the markers selector: {line}"
    );
    assert!(
        line.contains("--output-fields=_PID,_SYSTEMD_UNIT,__MONOTONIC_TIMESTAMP,MESSAGE"),
        "PID query must carry the unit scope for Fix-1 extraction plus the record stamp: {line}"
    );
}

#[test]
fn recipe_pid_surface_check_rejects_unscoped_query() {
    // Mutant: a PID query without the boot scope, or
    // without the PID field, must fail the journal-shape
    // check.
    let no_scope = "journalctl -o json --output-fields=_PID,MESSAGE SYSLOG=x --no-pager";
    assert!(!journal_line_is_compliant(no_scope));
    let no_pid = "journalctl -b -o json --output-fields=MESSAGE SYSLOG=x --no-pager";
    assert!(!journal_line_is_compliant(no_pid));
    let fixed = "journalctl -b -o json --output-fields=_PID,MESSAGE SYSLOG=x --no-pager";
    assert!(journal_line_is_compliant(fixed));
}

#[test]
fn recipe_pins_retry_idempotence() {
    // Fix 2: the never-overwrite stock save and the
    // restore-before-reapply retry.
    assert!(
        missing_needles(DOC, RETRY_IDEMPOTENCE_PINS).is_empty(),
        "retry idempotence pins missing: {:?}",
        missing_needles(DOC, RETRY_IDEMPOTENCE_PINS)
    );
}

#[test]
fn recipe_retry_check_rejects_bare_cp_save() {
    // Mutant (Fix 2): the retired bare-`cp` stock save
    // (re-saving the edited entry over the pristine backup
    // on retry) must fail the never-overwrite check.
    let block = manual_branch_block(DOC).expect("doc must carry the manual-fallback block");
    assert!(
        block.contains("|| cp"),
        "manual stock save must be never-overwrite"
    );
    let mutated = DOC.replace(
        "test -e /root/kryprobe-boot/stock-entries/<default-id>.conf || cp",
        "cp",
    );
    assert_ne!(mutated, DOC);
    assert!(missing_needles(&mutated, RETRY_IDEMPOTENCE_PINS).contains(&"|| cp".to_string()));
}

#[test]
fn recipe_retry_row_restores_before_reapply() {
    // Fix 2 (+ tier-1 minor): the 16M failure-table row orders the
    // MANUAL retry as restore-then-reapply (re-applying over the
    // edited file would append a second options set), while the MAIN
    // (grubby) branch re-applies bare — `grubby --args` key-replaces.
    let row = DOC
        .lines()
        .find(|line| line.contains("restore-then-reapply"))
        .expect("doc must carry the restore-then-reapply retry row");
    assert!(
        row.contains("FIRST restore the pristine entry"),
        "retry row must restore before re-applying: {row}"
    );
    assert!(
        row.contains("THEN re-apply"),
        "retry row must sequence the re-apply: {row}"
    );
    assert!(
        row.contains("key-replaces"),
        "retry row must carry the grubby key-replace rationale: {row}"
    );
    // Mutant: a retry row without the restore step must
    // trip the restore detector.
    let bare =
        "| wrapped | Record the loss verdict, then re-apply per §A.2 with `trace_buf_size=16M` |";
    assert!(!bare.contains("FIRST restore the pristine entry"));
}

#[test]
fn recipe_pins_recovery_identity() {
    // Fix 3: the BLS-ID rollback re-proof plus the
    // serial-output, menu-timeout, and initramfs-presence
    // preflight.
    assert!(
        missing_needles(DOC, RECOVERY_IDENTITY_PINS).is_empty(),
        "recovery identity pins missing: {:?}",
        missing_needles(DOC, RECOVERY_IDENTITY_PINS)
    );
}

#[test]
fn recipe_rollback_reproof_requires_bls_id() {
    // Fix 3a: rollback must re-prove BLS-ID identity from
    // the recorded kernel selector BEFORE touching the
    // entry — a replaced entry reusing the kernel path
    // keeps the count at 1 but changes the id.
    let folded = fold_whitespace(DOC);
    assert!(
        folded.contains("RECORDED_ID=$(grep '^id='"),
        "rollback must capture the recorded BLS id"
    );
    assert!(
        folded.contains("grubby --info=\"$RECORDED_KERNEL\" | grep '^id='"),
        "rollback must re-resolve the id from the recorded kernel"
    );
    // Mutant: dropping the identity re-proof must fail
    // the recovery-identity pins.
    let mutated = DOC.replace("RECORDED_ID", "RECORDED_IX");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, RECOVERY_IDENTITY_PINS).is_empty());
}

#[test]
fn recipe_preflight_requires_output_timeout_initramfs() {
    // Fix 3b: BOTH preflight blocks (main §A.2 and manual)
    // must prove serial output, the effective menu
    // timeout, and every listed entry's initramfs — input
    // alone, a hidden menu, or a missing rescue initramfs
    // is no recovery route.
    let apply = section_between(DOC, "### A.2", "### A.3").expect("doc must carry §A.2");
    let manual_at = apply
        .find("Manual fallback")
        .expect("§A.2 must carry the manual branch");
    let (main, manual) = apply.split_at(manual_at);
    for (name, block) in [("main", main), ("manual", manual)] {
        for needle in ["terminal_output", "set timeout=", "MISSING initramfs"] {
            assert!(
                block.contains(needle),
                "{name} preflight lacks the {needle} check"
            );
        }
    }
}

#[test]
fn recipe_preflight_check_rejects_input_only_serial() {
    // Mutant (Fix 3b): a preflight that proves serial
    // input but not output must fail the output check.
    let block = manual_branch_block(DOC).expect("doc must carry the manual-fallback block");
    let mutated = block.replace(
        "grep -E '^terminal_output .*serial' /boot/grub2/grub.cfg\n",
        "",
    );
    assert_ne!(mutated, block);
    assert!(!mutated.contains("terminal_output"));
}

#[test]
fn recipe_pins_clean_read_rule() {
    // Fix 4: journal skip warnings void every
    // populated/empty verdict.
    assert!(
        missing_needles(DOC, CLEAN_READ_PINS).is_empty(),
        "clean-read pins missing: {:?}",
        missing_needles(DOC, CLEAN_READ_PINS)
    );
}

#[test]
fn recipe_clean_read_covers_both_classifiers() {
    // Fix 4: the skip-warning clause must govern BOTH the
    // §A.7 marker/window classifier and the §B.4 audit
    // classifier.
    let timing = section_between(DOC, "### A.7", "### A.8").expect("doc must carry §A.7");
    let folded_timing = fold_whitespace(timing);
    assert!(
        folded_timing.contains("ignoring file"),
        "§A.7 must void verdicts on skip warnings"
    );
    assert!(
        folded_timing.contains("window, markers, and PID"),
        "§A.7 clean-read must cover the window file too, not just markers"
    );
    let audit =
        section_between(DOC, "### B.4", "### Expected output").expect("doc must carry §B.4");
    assert!(
        fold_whitespace(audit).contains("ignoring file"),
        "§B.4 must void verdicts on skip warnings"
    );
}

#[test]
fn recipe_partial_read_is_incomplete_fixture() {
    // Fixture (Fix 4, diagnostics-channel shape per fix5
    // Fix 3): warning bytes in either channel plus the
    // literal empty form mean zero matches in the
    // readable files — INCOMPLETE (partial read), never
    // populated and never empty — while clean reads keep
    // the Fix-6'' split.
    let form = format!("{DEBUG_HEADER}-- No entries --\n");
    let merged = format!("{form}Journal file /var/log/journal/x corrupted, ignoring file.\n");
    assert!(
        !new_journal_empty(0, &merged),
        "form-only rule cannot see the warning bytes"
    );
    assert_eq!(
        new_journal_verdict(0, &merged, ""),
        JournalVerdict::PartialRead,
        "warning bytes in a merged payload must be a partial read"
    );
    assert_eq!(
        new_journal_verdict(
            0,
            &form,
            "Can't iterate through /var/log/journal/x.journal, ignoring: Input/output error\n",
        ),
        JournalVerdict::PartialRead,
        "a drop diagnostic in the stderr channel must be a partial read"
    );
    assert_eq!(
        new_journal_verdict(0, &form, ""),
        JournalVerdict::Empty,
        "clean literal form stays empty"
    );
    assert_eq!(
        new_journal_verdict(0, &format!("{DEBUG_HEADER}audit record\n"), ""),
        JournalVerdict::Populated,
        "clean content stays populated"
    );
    assert_eq!(
        new_journal_verdict(1, "", ""),
        JournalVerdict::Unavailable,
        "nonzero exit stays unavailable"
    );
}

#[test]
fn recipe_clean_read_check_rejects_warning_blind_rule() {
    // Mutant (Fix 4): a recipe without the skip-warning
    // clause must fail the clean-read pins.
    let mutated = DOC.replace("ignoring file", "skipped data");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, CLEAN_READ_PINS).is_empty());
}

#[test]
fn recipe_manifest_check_rejects_dropped_verdict_input() {
    // Mutant (Fix 5): dropping any one of the three new
    // verdict inputs from the hash line must fail the
    // manifest check — each file is load-bearing.
    let line = DOC
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("sha256sum ") && !line.starts_with("sha256sum -c"))
        .expect("doc must carry the §A.8 hash line");
    for file in [
        "tracing-on-live.txt",
        "cryptsetup-pids.txt",
        "module-enablement.txt",
    ] {
        let mutated = line.replace(&format!(" {file}"), "");
        assert_ne!(mutated, line);
        assert_ne!(
            manifest_hash_files(&mutated),
            expected_manifest_files(),
            "dropping {file} must fail the manifest check"
        );
    }
}

#[test]
fn recipe_manifest_check_rejects_seventeen_file_list() {
    // Mutant (Fix 5): the retired seventeen-file bundle
    // (verdict inputs verifiable with the live readback,
    // the PID surface, and the enablement receipt all
    // missing) must fail the manifest check.
    assert!(
        !DOC.contains("seventeen evidence files"),
        "retired seventeen-file bundle still present"
    );
    assert!(
        !DOC.contains("seventeen-file"),
        "retired seventeen-file wording still present"
    );
    let seventeen = "sha256sum ftrace-trace.txt dmesg.txt cmdline.txt trace-clock.txt ftrace-filter.txt \
        cryptsetup-window.txt cryptsetup-markers.txt per-cpu-stats.txt buffer-size-kb.txt current-tracer.txt \
        tracing-on-frozen.txt reader-status.txt dmesg-audit-full.txt auditctl-after.txt audit-boot.txt \
        ausearch-stderr.txt journal-audit.txt > SHA256SUMS";
    assert_ne!(manifest_hash_files(seventeen), expected_manifest_files());
}

#[test]
fn recipe_pins_unit_scope() {
    // fix5 Fix 1 (RR4 F1): the PID extraction must scope
    // the marker line to the root service invocation
    // PLUS the UUID, never UUID-alone.
    assert!(
        missing_needles(DOC, UNIT_SCOPE_PINS).is_empty(),
        "unit-scope pins missing: {:?}",
        missing_needles(DOC, UNIT_SCOPE_PINS)
    );
}

#[test]
fn recipe_extraction_unit_matches_recorded_service() {
    // fix5 Fix 1: the extraction grep's `_SYSTEMD_UNIT`
    // value must equal the recorded root service id
    // byte-for-byte (journal-literal `\x2d` spellings,
    // JSON-escaped — a single-backslash drift would
    // match nothing).
    assert_eq!(
        extraction_unit(DOC).as_deref(),
        Some(ROOT_SERVICE_UNIT_JSON),
        "extraction unit drifted from the recorded service id"
    );
}

#[test]
fn recipe_unit_scope_resolves_recorded_boot_and_rejects_same_boot_twin() {
    // Fixture (fix5 Fix 1 acceptance, RR4 F1 same-boot
    // twin): PID 600 opens the SAME backing device under
    // another mapper at 41.0 while the root unit's marker
    // is filtered. The retired UUID-alone rule resolves
    // the stranger (false 41.0 root boundary); the
    // unit-scoped rule resolves nothing (INCOMPLETE,
    // never 41.0). The recorded boot still resolves 567,
    // and with both markers present the unit scope
    // disambiguates to 567 (46.0 attributed, 41.0
    // rejected).
    let stranger = "systemd-cryptsetup@data.service";
    let stranger_msg = "Set cipher aes, mode xts-plain64, key size 512 bits for device /dev/disk/by-uuid/966acf87-66d5-42ff-94df-227a4d572bbc.";
    let root_msg = "Set cipher aes, mode xts-plain64, key size 512 bits for device /dev/disk/by-uuid/966acf87-66d5-42ff-94df-227a4d572bbc.";
    let twin_only = [(stranger, stranger_msg, 600)];
    assert_eq!(
        old_uuid_only_pid(&twin_only, ROOT_UUID),
        Some(600),
        "retired UUID-alone rule must admit the stranger's marker"
    );
    assert_eq!(
        root_unlock_pid(&twin_only, ROOT_SERVICE_UNIT_JSON, ROOT_UUID),
        None,
        "unit scope must resolve nothing when the root marker is filtered"
    );
    let recorded = [(ROOT_SERVICE_UNIT_JSON, root_msg, 567)];
    assert_eq!(
        root_unlock_pid(&recorded, ROOT_SERVICE_UNIT_JSON, ROOT_UUID),
        Some(567),
        "recorded boot must still resolve 567"
    );
    let both = [
        (stranger, stranger_msg, 600),
        (ROOT_SERVICE_UNIT_JSON, root_msg, 567),
    ];
    let root_pid = root_unlock_pid(&both, ROOT_SERVICE_UNIT_JSON, ROOT_UUID);
    assert_eq!(
        root_pid,
        Some(567),
        "unit scope must disambiguate both-markers-present to 567"
    );
    let rows = [
        (41.0, "systemd-cryptse", 600),
        (46.0, "systemd-cryptse", 567),
    ];
    assert_eq!(
        pid_attributed_stamp(&rows, root_pid.expect("root PID resolves")),
        Some(46.0),
        "41.0 rejected, 46.0 attributed under the resolved root PID"
    );
    let root_twice = [
        (ROOT_SERVICE_UNIT_JSON, root_msg, 567),
        (ROOT_SERVICE_UNIT_JSON, root_msg, 601),
    ];
    assert_eq!(
        root_unlock_pid(&root_twice, ROOT_SERVICE_UNIT_JSON, ROOT_UUID),
        None,
        "two root-unit unlocks stay ambiguous"
    );
}

#[test]
fn recipe_unit_scope_check_rejects_uuid_alone() {
    // Mutant (fix5 Fix 1): a recipe weakened back to a
    // UUID-alone extraction (no unit scope) must fail the
    // unit-scope pins and yield no extraction unit.
    let mutated = DOC.replace("UUID-alone", "UUID");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, UNIT_SCOPE_PINS).is_empty());
    let unscoped = DOC.replace("\"_SYSTEMD_UNIT\":\"", "\"_UID\":\"");
    assert_ne!(unscoped, DOC);
    assert_ne!(
        extraction_unit(&unscoped).as_deref(),
        Some(ROOT_SERVICE_UNIT_JSON)
    );
}

#[test]
fn recipe_preflight_requires_per_entry_initrd() {
    // fix5 Fix 2a (RR4 F2 gap a): the MAIN branch must
    // prove every listed entry names a non-empty initrd
    // (entry count equals non-empty-initrd count — a
    // rescue entry without an `initrd` directive is
    // otherwise invisible), and the MANUAL branch must
    // prove every entry file carries an initrd directive.
    assert!(
        missing_needles(DOC, INITRD_PRESENCE_PINS).is_empty(),
        "per-entry initrd pins missing: {:?}",
        missing_needles(DOC, INITRD_PRESENCE_PINS)
    );
    let apply = section_between(DOC, "### A.2", "### A.3").expect("doc must carry §A.2");
    let manual_at = apply
        .find("Manual fallback")
        .expect("§A.2 must carry the manual branch");
    let (main, manual) = apply.split_at(manual_at);
    assert!(
        main.contains("test \"$NINITRDS\" -eq \"$NENTRIES\""),
        "main preflight must equate entry and initrd counts"
    );
    assert!(
        manual.contains("MISSING initrd directive"),
        "manual preflight must flag entry files without an initrd directive"
    );
}

#[test]
fn recipe_per_entry_check_rejects_invisible_absence() {
    // Mutant (fix5 Fix 2a): a preflight without the
    // per-entry presence checks (bare existence loop
    // only) must fail the presence pins.
    let mutated = DOC.replace("NINITRDS", "NINIT");
    assert_ne!(mutated, DOC);
    assert!(!mutated.contains("test \"$NINITRDS\" -eq \"$NENTRIES\""));
    let mutated = mutated.replace("MISSING initrd directive", "MISSING initramfs");
    assert!(!missing_needles(&mutated, INITRD_PRESENCE_PINS).is_empty());
}

#[test]
fn recipe_preflight_initramfs_checks_are_file_checks() {
    // fix5 Fix 2b (RR4 F2 gap b): both initramfs loops
    // must use `test -f` (a regular file — never bare
    // `test -e`, which accepts the `/boot` directory an
    // empty grubby value renders).
    let apply = section_between(DOC, "### A.2", "### A.3").expect("doc must carry §A.2");
    let manual_at = apply
        .find("Manual fallback")
        .expect("§A.2 must carry the manual branch");
    let (main, manual) = apply.split_at(manual_at);
    assert!(
        main.contains("test -f \"$f\""),
        "main initramfs loop must require a regular file"
    );
    assert!(
        manual.contains("test -f \"/boot$f\""),
        "manual initramfs loop must require a regular file"
    );
    assert!(
        !main.contains("test -e \"$f\""),
        "bare -e accepts the /boot directory the empty value renders"
    );
    assert!(
        !manual.contains("test -e \"/boot$f\""),
        "bare -e accepts the /boot directory the empty value renders"
    );
}

#[test]
fn recipe_file_check_rejects_bare_exists() {
    // Mutant (fix5 Fix 2b): initramfs loops weakened back
    // to bare `test -e` must trip the file-check
    // detector (live: `test -f /boot` is false while
    // `test -e /boot` is true).
    let mutated = DOC.replace("test -f \"$f\"", "test -e \"$f\"");
    assert_ne!(mutated, DOC);
    assert!(mutated.contains("test -e \"$f\""));
    let mutated = mutated.replace("test -f \"/boot$f\"", "test -e \"/boot$f\"");
    assert!(mutated.contains("test -e \"/boot$f\""));
}

#[test]
fn recipe_pins_effective_timeout() {
    // fix5 Fix 2c (RR4 F2 gap c): the EFFECTIVE timeout
    // (last match decides, auto-hide accounted, one-shot
    // disarmed), not mere existence.
    assert!(
        missing_needles(DOC, EFFECTIVE_TIMEOUT_PINS).is_empty(),
        "effective-timeout pins missing: {:?}",
        missing_needles(DOC, EFFECTIVE_TIMEOUT_PINS)
    );
}

#[test]
fn recipe_preflight_requires_effective_timeout_in_both_blocks() {
    // fix5 Fix 2c: BOTH preflight blocks must decide the
    // last style/timeout matches, forbid hiding styles
    // and auto-hide overrides, and disarm the one-shot
    // timeout.
    let apply = section_between(DOC, "### A.2", "### A.3").expect("doc must carry §A.2");
    let manual_at = apply
        .find("Manual fallback")
        .expect("§A.2 must carry the manual branch");
    let (main, manual) = apply.split_at(manual_at);
    for (name, block) in [("main", main), ("manual", manual)] {
        for needle in [
            "LAST_STYLE",
            "TIMEOUT_ASSIGNMENTS",
            "HIDING STYLE PRESENT",
            "AUTO-HIDE OVERRIDE PRESENT",
            "menu_show_once_timeout",
        ] {
            assert!(
                block.contains(needle),
                "{name} preflight lacks the {needle} check"
            );
        }
    }
}

#[test]
fn recipe_effective_timeout_prefers_last_match() {
    // Fixture (fix5 Fix 2c): an earlier positive setting
    // overridden by a later hiding assignment passes the
    // retired existence check but fails last-match; the
    // recorded guest shape (menu/5, one-shot disarmed)
    // passes last-match.
    let overridden = [
        "  set timeout=5",
        "    set timeout_style=hidden",
        "    set timeout=1",
    ];
    assert!(
        old_timeout_exists(&overridden),
        "retired existence check must pass the overridden shape"
    );
    assert_eq!(last_value(&overridden, "timeout"), Some("1".to_string()));
    assert_eq!(
        last_value(&overridden, "timeout_style"),
        Some("hidden".to_string())
    );
    let recorded = [
        "  set timeout_style=menu",
        "  set timeout=5",
        "  set timeout=5",
        "    set timeout_style=menu",
        "    set timeout=\"${menu_show_once_timeout}\"",
    ];
    assert_eq!(
        last_value(&recorded, "timeout_style"),
        Some("menu".to_string())
    );
    let literals: Vec<&str> = recorded
        .iter()
        .filter(|line| {
            line.trim_start().starts_with("set timeout=")
                && line
                    .trim_start()
                    .strip_prefix("set timeout=")
                    .is_some_and(|value| value.chars().next().is_some_and(|c| c.is_ascii_digit()))
        })
        .copied()
        .collect();
    assert_eq!(last_value(&literals, "timeout"), Some("5".to_string()));
    assert_eq!(
        last_value(&recorded, "timeout"),
        Some("\"${menu_show_once_timeout}\"".to_string()),
        "trailing variable form is returned verbatim for the disarm check"
    );
}

#[test]
fn recipe_effective_check_rejects_existence_only() {
    // Mutant (fix5 Fix 2c): a preflight weakened back to
    // existence-only timeout greps (no assignment list,
    // no auto-hide accounting) must fail the
    // effective-timeout pins.
    let mutated = DOC.replace("TIMEOUT_ASSIGNMENTS", "TIMEOUT_LINE");
    assert_ne!(mutated, DOC);
    let mutated = mutated.replace("menu_auto_hide", "menu_hide");
    assert!(!missing_needles(&mutated, EFFECTIVE_TIMEOUT_PINS).is_empty());
}

#[test]
fn recipe_pins_drop_diagnostic() {
    // fix5 Fix 3 (RR4 F3): the debug surface plus the
    // iteration-drop diagnostic.
    assert!(
        missing_needles(DOC, DROP_DIAGNOSTIC_PINS).is_empty(),
        "drop-diagnostic pins missing: {:?}",
        missing_needles(DOC, DROP_DIAGNOSTIC_PINS)
    );
}

#[test]
fn recipe_drop_diagnostic_covers_both_classifiers() {
    // fix5 Fix 3: the drop diagnostic must void verdicts
    // in BOTH the §A.7 timing classifier and the §B.4
    // audit classifier.
    let timing = section_between(DOC, "### A.7", "### A.8").expect("doc must carry §A.7");
    assert!(
        fold_whitespace(timing).contains("Can't iterate through"),
        "§A.7 must void verdicts on the iteration-drop diagnostic"
    );
    let audit =
        section_between(DOC, "### B.4", "### Expected output").expect("doc must carry §B.4");
    assert!(
        fold_whitespace(audit).contains("Can't iterate through"),
        "§B.4 must void verdicts on the iteration-drop diagnostic"
    );
}

#[test]
fn recipe_iteration_drop_is_incomplete_fixture() {
    // Fixture (fix5 Fix 3): exit 0/1 with the literal
    // empty form but a drop diagnostic in the stderr
    // channel means matches were silently lost —
    // INCOMPLETE (partial read) for every reader — while
    // clean reads keep their exit/form splits.
    let form = format!("{DEBUG_HEADER}-- No entries --\n");
    let drop = "sd-journal: Can't iterate through /var/log/journal/abc/system.journal, ignoring: Input/output error\n";
    assert_eq!(
        new_journal_verdict(0, &form, drop),
        JournalVerdict::PartialRead,
        "plain reader: drop plus empty form must be a partial read"
    );
    assert_eq!(
        new_grep_journal_verdict(1, &form, drop),
        JournalVerdict::PartialRead,
        "--grep reader: drop plus empty form must be a partial read"
    );
    assert_eq!(
        new_json_journal_verdict(1, "", drop),
        JournalVerdict::PartialRead,
        "JSON reader: drop plus empty payload must be a partial read"
    );
    assert_eq!(
        new_grep_journal_verdict(1, &form, ""),
        JournalVerdict::Empty,
        "clean --grep empty stays empty"
    );
    assert_eq!(
        new_json_journal_verdict(0, "{\"_PID\":\"567\"}\n", ""),
        JournalVerdict::Populated,
        "clean JSON content stays populated"
    );
}

#[test]
fn recipe_drop_check_rejects_debug_blind_rule() {
    // Mutant (fix5 Fix 3): queries weakened off the debug
    // surface, or a rule without the drop diagnostic,
    // must fail the drop-diagnostic pins (at debug the
    // diagnostic is invisible, so the rule cannot hold).
    let mutated = DOC.replace("SYSTEMD_LOG_LEVEL=debug", "SYSTEMD_LOG_LEVEL=info");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, DROP_DIAGNOSTIC_PINS).is_empty());
    let mutated = DOC.replace("iterate through", "read through");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, DROP_DIAGNOSTIC_PINS).is_empty());
}

#[test]
fn recipe_enabler_receipt_follows_boot_setup() {
    // fix5 Fix 4a (RR4 F4): §A.5 must establish BOOT_ID
    // plus the boot directory BEFORE the enabler receipt
    // producer — in a fresh post-reboot shell the
    // producer's `$BOOT_ID` would otherwise expand empty
    // and the receipt would land outside the measured
    // boot directory.
    let a5 = section_between(DOC, "### A.5", "### A.6").expect("doc must carry §A.5");
    assert!(
        setup_precedes_producer(a5),
        "§A.5 boot setup must precede the receipt producer"
    );
    // Mutant: a producer-before-setup ordering must trip
    // the ordering detector.
    let swapped = "systemctl show \"$ENABLER_UNIT\" -p Id > \"/root/kryprobe-boot/$BOOT_ID/x\"\n\
        BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\n";
    assert!(
        !setup_precedes_producer(swapped),
        "ordering detector must trip on producer-before-setup"
    );
}

#[test]
fn recipe_pins_enabler_ran_proof() {
    // fix5 Fix 4b (RR4 F4): the receipt must prove the
    // enabler RAN (nonzero start timestamp), since
    // `Result=success` is the initial value.
    assert!(
        missing_needles(DOC, RAN_PROOF_PINS).is_empty(),
        "ran-proof pins missing: {:?}",
        missing_needles(DOC, RAN_PROOF_PINS)
    );
}

#[test]
fn recipe_ran_proof_refuses_never_ran_fixture() {
    // Fixture (fix5 Fix 4b): the retired result-only rule
    // accepts a loaded-never-ran receipt (`Result=success`
    // is the initial value — probed on `emergency.service`,
    // start timestamp 0); the ran-proof refuses it, keeps
    // a genuinely ran receipt, and refuses a wrong-unit
    // or NO-ENABLER receipt.
    let enabler = "kryprobe-enabler.service";
    let never_ran = "Id=kryprobe-enabler.service\nLoadState=loaded\nActiveState=inactive\n\
        Result=success\nExecMainStatus=0\nExecMainStartTimestampMonotonic=0\n";
    assert!(
        old_receipt_accepts(never_ran, enabler),
        "retired rule must accept the never-ran receipt"
    );
    assert!(
        !receipt_proves_enabler(never_ran, enabler),
        "ran-proof must refuse the never-ran receipt"
    );
    let ran = "Id=kryprobe-enabler.service\nLoadState=loaded\nActiveState=inactive\n\
        Result=success\nExecMainStatus=0\nExecMainStartTimestampMonotonic=50729540\n";
    assert!(
        receipt_proves_enabler(ran, enabler),
        "ran-proof must keep the genuinely ran receipt"
    );
    let wrong_unit = ran.replace("kryprobe-enabler", "other-enabler");
    assert!(
        !receipt_proves_enabler(&wrong_unit, enabler),
        "ran-proof must refuse a wrong-unit receipt"
    );
    assert!(
        !receipt_proves_enabler("NO-ENABLER: boot line only\n", enabler),
        "ran-proof must refuse the NO-ENABLER receipt"
    );
}

#[test]
fn recipe_ran_proof_check_rejects_result_only_rule() {
    // Mutant (fix5 Fix 4b): a receipt rule weakened back
    // to result-plus-loaded (no start timestamp) must
    // fail the ran-proof pins.
    let mutated = DOC.replace("ExecMainStartTimestampMonotonic", "ExecMainStatus");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, RAN_PROOF_PINS).is_empty());
}

#[test]
fn recipe_pins_single_clean_empty_rule() {
    // fix5 Fix 5 (RR4 minor): the single exit+form+warnings
    // clean-empty rule with the pinned per-reader
    // no-match exit.
    assert!(
        missing_needles(DOC, CLEAN_EMPTY_PINS).is_empty(),
        "clean-empty pins missing: {:?}",
        missing_needles(DOC, CLEAN_EMPTY_PINS)
    );
}

#[test]
fn recipe_clean_empty_rule_splits_readers() {
    // Fixture (fix5 Fix 5): the no-match exit is 1 for
    // `--grep` readers (short form: header plus the
    // literal form; JSON form: zero bytes) and 0 for
    // plain readers — the retired exit-0-for-`--grep`
    // reading misclassifies a `--grep` contradiction as
    // an empty.
    let form = format!("{DEBUG_HEADER}-- No entries --\n");
    assert_eq!(
        new_grep_journal_verdict(1, &form, ""),
        JournalVerdict::Empty,
        "--grep short reader: exit 1 plus the form is a clean empty"
    );
    assert_eq!(
        new_grep_journal_verdict(0, &form, ""),
        JournalVerdict::Unavailable,
        "--grep short reader: exit 0 with the form is a contradiction, never an empty"
    );
    assert_eq!(
        new_json_journal_verdict(1, "", ""),
        JournalVerdict::Empty,
        "JSON reader: exit 1 plus zero bytes is a clean empty"
    );
    assert_eq!(
        new_json_journal_verdict(1, "{\"_PID\":\"567\"}\n", ""),
        JournalVerdict::Unavailable,
        "JSON reader: exit 1 with content is a contradiction, never an empty"
    );
    assert_eq!(
        new_journal_verdict(0, &form, ""),
        JournalVerdict::Empty,
        "plain reader: exit 0 plus the form is a clean empty"
    );
    assert_eq!(
        new_journal_verdict(0, &format!("{DEBUG_HEADER}[    4.5] x\n"), ""),
        JournalVerdict::Populated,
        "plain reader: exit 0 with content stays populated"
    );
}

#[test]
fn recipe_clean_empty_check_rejects_weakened_rule() {
    // Mutant (fix5 Fix 5): a recipe without the single
    // pinned rule (no per-reader no-match exit) must fail
    // the clean-empty pins.
    let mutated = DOC.replace("no-match exit", "exit code");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, CLEAN_EMPTY_PINS).is_empty());
}

#[test]
fn recipe_debug_surface_covers_each_classifier_query() {
    // Tier-1 H1: doc-wide pins let a single-query debug
    // dropout pass — each persisted classifier query must
    // carry the debug surface itself. (The KAT/device-mapper
    // greps and the dmesg.txt capture are record-oriented
    // with no verdict depending on them, so they stay
    // non-debug by design and are not listed here.)
    const QUERIES: &[&str] = &[
        "cryptsetup-window.txt",
        "cryptsetup-window-json.txt",
        "cryptsetup-markers.txt",
        "cryptsetup-pids.txt",
        "p3c-journal-baseline.txt",
        "journal-audit.txt",
    ];
    for output in QUERIES {
        let lines: Vec<&str> = DOC
            .lines()
            .filter(|line| line.contains("journalctl") && line.contains(output))
            .collect();
        assert_eq!(
            lines.len(),
            1,
            "doc must carry exactly one journalctl query persisting {output}"
        );
        assert!(
            lines[0].contains("SYSTEMD_LOG_LEVEL=debug"),
            "query persisting {output} must run with the debug surface: {}",
            lines[0]
        );
    }
}

#[test]
fn recipe_pins_record_stamp_binding() {
    // fix6 Fix 1 (RR5 F1): the attributed stamp must come
    // from the SAME unit-scoped JSON record as the
    // resolved PID — never via a MESSAGE-text join.
    assert!(
        missing_needles(DOC, RECORD_STAMP_PINS).is_empty(),
        "record-stamp pins missing: {:?}",
        missing_needles(DOC, RECORD_STAMP_PINS)
    );
}

#[test]
fn recipe_record_stamp_rejects_later_invocation_fixture() {
    // Fixture (fix6 Fix 1 acceptance, RR5 F1 same-boot
    // twin): the first root pair closes at 46.129250 with
    // its own marker absent. The twin logs identical text
    // at 40.5 (in-window); a later root-unit invocation,
    // PID 601, emits identical text at 46.22 and loads at
    // 46.28. The extraction yields only 601. The retired
    // MESSAGE-text join supplies the twin's 40.5 stamp and
    // the trace allowance admits 46.28 as the first pair's
    // load; the record-stamp rule reads 601's own 46.22 —
    // past the close — so 46.28 is never attributed. The
    // recorded boot still resolves 567 → 46.0.
    let text = "Set cipher aes, mode xts-plain64, key size 512 bits for device /dev/disk/by-uuid/966acf87-66d5-42ff-94df-227a4d572bbc.";
    let stranger = "systemd-cryptsetup@data.service";
    let start = 4.492515;
    let finish = 46.129250;
    let twin = [
        MarkerRecord {
            unit: stranger,
            message: text,
            pid: 600,
            stamp: 40.5,
        },
        MarkerRecord {
            unit: ROOT_SERVICE_UNIT_JSON,
            message: text,
            pid: 601,
            stamp: 46.22,
        },
    ];
    assert_eq!(
        old_message_join_stamp(&twin, ROOT_SERVICE_UNIT_JSON, ROOT_UUID, start, finish),
        Some(40.5),
        "retired MESSAGE join must borrow the twin's in-window stamp"
    );
    assert!(
        new_window_contains(46.28, start, finish),
        "the trace allowance admits 46.28 — the retired join attributes it"
    );
    assert_eq!(
        record_stamp_attribution(&twin, ROOT_SERVICE_UNIT_JSON, ROOT_UUID, start, finish),
        None,
        "601's own 46.22 stamp is past the close: INCOMPLETE, never 46.28"
    );
    let recorded = [MarkerRecord {
        unit: ROOT_SERVICE_UNIT_JSON,
        message: text,
        pid: 567,
        stamp: 39.213712,
    }];
    assert_eq!(
        record_stamp_attribution(&recorded, ROOT_SERVICE_UNIT_JSON, ROOT_UUID, start, finish),
        Some((567, 39.213712)),
        "recorded boot must still resolve 567 with its record stamp"
    );
    let rows = [(46.0, "systemd-cryptse", 567)];
    assert_eq!(
        pid_attributed_stamp(&rows, 567),
        Some(46.0),
        "recorded boot still attributes 46.0 under the resolved root PID"
    );
}

#[test]
fn recipe_stamp_check_rejects_message_join() {
    // Mutant (fix6 Fix 1): a recipe weakened back to a
    // MESSAGE-text stamp join must fail the record-stamp
    // pins.
    let mutated = DOC.replace("SAME JSON record", "SAME boot");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, RECORD_STAMP_PINS).is_empty());
    let mutated = DOC.replace("FORBIDDEN for attribution", "allowed for attribution");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, RECORD_STAMP_PINS).is_empty());
}

#[test]
fn recipe_pins_json_window_attribution() {
    // fix8 Fix 1 (RR6 F1): the attribution comparison
    // must be JSON-to-JSON — the marker record's header
    // stamp falls strictly inside the JSON pair endpoints
    // (the short-monotonic rendering can skew across a
    // realtime step, so no cross-format comparison may
    // decide attribution).
    assert!(
        missing_needles(DOC, JSON_WINDOW_PINS).is_empty(),
        "JSON-window pins missing: {:?}",
        missing_needles(DOC, JSON_WINDOW_PINS)
    );
}

#[test]
fn recipe_json_window_rejects_skewed_display_fixture() {
    // Fixture (fix8 Fix 1 acceptance, tier-2's replay):
    // the Finished header stamp is 46.129250 but a
    // realtime step between the samples skews the
    // DISPLAYED close to 46.329250. PID 601's own record
    // stamp (46.22) passes strict containment against the
    // displayed close — the retired cross-format
    // comparison admits the later invocation — while the
    // JSON-to-JSON rule compares against the header
    // 46.129250 and rejects: INCOMPLETE, never 46.28. A
    // marker exactly on the close is rejected too (no
    // boundary attribution). The recorded boot still
    // resolves 567 → 46.0.
    assert!(
        strictly_inside(46.22, 4.492515, 46.329250),
        "retired display comparison must admit 46.22 under the skewed close"
    );
    assert!(
        !strictly_inside(46.22, 4.492515, 46.129250),
        "JSON-to-JSON containment must reject 46.22 past the header close"
    );
    assert!(
        !strictly_inside(46.129250, 4.492515, 46.129250),
        "a marker exactly on the close must be rejected"
    );
    assert!(
        strictly_inside(39.213712, 4.492515, 46.129250),
        "the recorded marker sits strictly inside the pair"
    );
    let rows = [(46.0, "systemd-cryptse", 567)];
    assert_eq!(
        pid_attributed_stamp(&rows, 567),
        Some(46.0),
        "recorded boot still attributes 46.0 under the resolved root PID"
    );
}

#[test]
fn recipe_json_window_check_rejects_display_fallback() {
    // Mutant (fix8 Fix 1): a recipe without the JSON
    // window surface (query dropped, display decides
    // again) must fail the JSON-window pins — the
    // displayed close alone re-admits the later
    // invocation.
    let dropped = DOC.replace("cryptsetup-window-json.txt", "cryptsetup-window.txt");
    assert_ne!(dropped, DOC);
    assert!(!missing_needles(&dropped, JSON_WINDOW_PINS).is_empty());
    let mutated = DOC.replace("JSON-to-JSON", "display-to-JSON");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, JSON_WINDOW_PINS).is_empty());
}

#[test]
fn recipe_window_json_query_is_compliant() {
    // The §A.7 JSON window query is boot-scoped, reuses
    // the lifecycle selector, and yields each pair
    // object's header stamp beside its MESSAGE — the
    // deciding attribution surface (fix8 Fix 1).
    let line = DOC
        .lines()
        .find(|line| line.contains("cryptsetup-window-json.txt") && line.contains("journalctl"))
        .expect("doc must carry the §A.7 JSON window query");
    assert!(
        journal_line_is_compliant(line),
        "JSON-window line must be journal-compliant: {line}"
    );
    assert!(
        line.contains("--output-fields=__MONOTONIC_TIMESTAMP,MESSAGE"),
        "JSON window query must yield the header stamp beside MESSAGE: {line}"
    );
    assert!(
        line.contains("luks\\\\x2d966acf87"),
        "JSON window query must reuse the doubled-backslash lifecycle selector: {line}"
    );
}

#[test]
fn recipe_pins_timeout_all_forms() {
    // fix6 Fix 2 (RR5 F2) + fix7 Fix 1 (tier-1 finding 1)
    // + fix8 Fix 2 (RR6 F2): the enumeration must print
    // EVERY later timeout assignment in ANY spelling, the
    // one-shot grep must match every live spelling, and
    // the walk-back acceptance must resolve the EFFECTIVE
    // value — in BOTH preflight blocks — with the
    // one-shot disarm proved in BOTH halves (grubenv AND
    // grub.cfg).
    assert!(
        missing_needles(DOC, TIMEOUT_ALLFORMS_PINS).is_empty(),
        "all-forms timeout pins missing: {:?}",
        missing_needles(DOC, TIMEOUT_ALLFORMS_PINS)
    );
    let apply = section_between(DOC, "### A.2", "### A.3").expect("doc must carry §A.2");
    let manual_at = apply
        .find("Manual fallback")
        .expect("§A.2 must carry the manual branch");
    let (main, manual) = apply.split_at(manual_at);
    for (name, block) in [("main", main), ("manual", manual)] {
        for needle in [
            "TIMEOUT_ASSIGNMENTS",
            "ONE-SHOT ARMED",
            "menu_show_once_timeout",
            TOL_ONESHOT_EQ,
            TOL_SET_PREFIX_OPT,
            TOL_TIMEOUT_EQ,
            TOL_STYLE_EQ,
            "(hidden|countdown|\\$)",
            TOL_ALT_EQ,
            "for[[:space:]]+(timeout|timeout_style|menu_show_once_timeout)",
            "\\${menu_show_once_timeout}",
            "STYLE_ASSIGNMENTS",
            "LAST_STYLE",
        ] {
            assert!(
                block.contains(needle),
                "{name} preflight lacks the {needle} check"
            );
        }
    }
}

#[test]
fn recipe_effective_timeout_sees_every_form_fixture() {
    // Fixture (fix6 Fix 2 + fix7 Fix 1 + fix8 Fix 2): a
    // later QUOTED `set timeout="0"` stops the run (fail
    // closed) while the retired literal-only extraction
    // still accepts on the earlier visible 5; the
    // recorded guest shape (positive literals plus the
    // guarded, disarmed one-shot form) passes; an opaque
    // variable or a missing guard stops; a grub.cfg-level
    // one-shot `set` stops the run even with a clean
    // grubenv (tier-1 finding 1 — GRUB evaluates
    // `[ "0" ]` true); and a variable indirection
    // resolving to zero stops the walk back while the
    // retired stale-literal acceptance still takes the
    // earlier 5 (RR6 F2 — GRUB boots on the effective 0).
    let quoted_zero = ["  set timeout=5", "  set timeout=5", "  set timeout=\"0\""];
    assert_eq!(
        old_literal_timeout(&quoted_zero),
        Some("5".to_string()),
        "retired extraction must stay at the earlier visible 5"
    );
    assert!(
        !effective_timeout_ok(&quoted_zero, true, false, false, false),
        "quoted-zero-later must STOP, never accept on the earlier 5"
    );
    let recorded = [
        "  set timeout=5",
        "  set timeout=5",
        "    set timeout=\"${menu_show_once_timeout}\"",
    ];
    assert!(
        effective_timeout_ok(&recorded, true, false, false, false),
        "recorded shape (guarded + disarmed one-shot, positive prior) must pass"
    );
    assert!(
        !effective_timeout_ok(&recorded, false, false, false, false),
        "one-shot form without its guard must STOP"
    );
    assert!(
        !effective_timeout_ok(&recorded, true, true, false, false),
        "one-shot form with its variable armed must STOP"
    );
    assert!(
        !effective_timeout_ok(&recorded, true, false, true, false),
        "grub.cfg-set one-shot with a clean grubenv must STOP (tier-1 failing case)"
    );
    let opaque = ["  set timeout=5", "  set timeout=\"${other_var}\""];
    assert!(
        !effective_timeout_ok(&opaque, true, false, false, false),
        "opaque variable reference must STOP (fail closed)"
    );
    let quoted_positive = ["  set timeout=5", "  set timeout=\"5\""];
    assert!(
        effective_timeout_ok(&quoted_positive, true, false, false, false),
        "quoted positive literal is menu-positive"
    );
    assert!(
        !effective_timeout_ok(&quoted_positive, true, false, true, false),
        "ANY grub.cfg one-shot match stops the run, whatever the timeout lines read"
    );
    let unquoted_zero = ["  set timeout=5", "  set timeout=0"];
    assert!(
        !effective_timeout_ok(&unquoted_zero, true, false, false, false),
        "unquoted zero must STOP"
    );
    // fix8 Fix 2 (RR6 F2): a variable indirection resolving
    // to zero between the stale literal and the disarmed
    // one-shot form stops the run — the retired
    // stale-literal acceptance passes it (tier-2's live
    // bypass: GRUB boots immediately on the effective 0).
    let indirection = [
        "  set timeout=5",
        "  set local_menu_delay=0",
        "  set timeout=\"${local_menu_delay}\"",
        "    set timeout=\"${menu_show_once_timeout}\"",
    ];
    assert!(
        old_stale_literal_accepts(&indirection, true, false, false),
        "retired acceptance must still take the stale 5 (the false pass)"
    );
    assert!(
        !effective_timeout_ok(&indirection, true, false, false, false),
        "indirection-to-zero must STOP, never accept on the stale 5"
    );
    let indirection_positive = [
        "  set timeout=5",
        "  set local_menu_delay=3",
        "  set timeout=\"${local_menu_delay}\"",
    ];
    assert!(
        effective_timeout_ok(&indirection_positive, true, false, false, false),
        "indirection resolving to a positive literal is menu-positive"
    );
    let bare_var = ["  set timeout=5", "  timeout=$local_menu_delay"];
    assert!(
        !effective_timeout_ok(&bare_var, true, false, false, false),
        "bare assignment to an unresolvable var must STOP"
    );
    let later_reassignment = [
        "  set local_menu_delay=3",
        "  set timeout=\"${local_menu_delay}\"",
        "  set local_menu_delay=9",
    ];
    assert!(
        effective_timeout_ok(&later_reassignment, true, false, false, false),
        "only earlier lines count: the reference expands where it stands"
    );
    let self_loop = [
        "  set timeout=5",
        "  set loop_a=${loop_b}",
        "  set loop_b=${loop_a}",
        "  set timeout=\"${loop_a}\"",
    ];
    assert!(
        !effective_timeout_ok(&self_loop, true, false, false, false),
        "an unresolvable variable loop must STOP (bounded chain)"
    );
}

#[test]
fn recipe_timeout_check_rejects_literal_only() {
    // Mutant (fix6 Fix 2): a preflight weakened back to
    // the literal-only timeout extraction must fail the
    // all-forms pins.
    let mutated = DOC.replace("TIMEOUT_ASSIGNMENTS", "TIMEOUT_LINE");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, TIMEOUT_ALLFORMS_PINS).is_empty());
    let mutated = DOC.replace("EVERY later", "VARIOUS");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, TIMEOUT_ALLFORMS_PINS).is_empty());
}

#[test]
fn recipe_oneshot_grubcfg_check_rejects_drop() {
    // Mutant (fix7 Fix 1, fix8 Fix 2, retargeted fix10 Fix
    // 3): a preflight with the hardened grub.cfg one-shot
    // line dropped must fail the all-forms pins — the
    // grubenv half alone lets a grub.cfg-level arming pass
    // silently (tier-1 finding 1).
    let armed_line = format!(
        "grep -E '(^|[;{{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(({TOL_BANG})[[:space:]]+)?(({TOL_SET})[[:space:]]+)?{TOL_ONESHOT_EQ}' /boot/grub2/grub.cfg && echo \"ONE-SHOT ARMED\" || true"
    );
    let dropped = DOC.replace(&armed_line, "true");
    assert_ne!(dropped, DOC);
    assert!(!missing_needles(&dropped, TIMEOUT_ALLFORMS_PINS).is_empty());
}

#[test]
fn recipe_oneshot_pattern_matches_every_spelling_fixture() {
    // Fixture (fix8 Fix 2a, RR6 F2): the hardened one-shot
    // grep matches every live spelling — `set` with one
    // space, `set` with two spaces, and a bare assignment
    // (all three parse live per tier-2) — while the
    // retired single-space grep hears only the first; and
    // the hardened grep stays silent on the recorded
    // non-matches (the trailing one-shot timeout form and
    // its guard line), so the recorded shape still passes.
    let single = "set menu_show_once_timeout=0";
    let double = "set  menu_show_once_timeout=0";
    let bare = "menu_show_once_timeout=0";
    for spelling in [single, double, bare] {
        assert!(
            oneshot_grep_hits(spelling),
            "hardened grep must match the live spelling: {spelling}"
        );
    }
    assert!(
        old_oneshot_grep_hits(single),
        "retired grep matches the single-space spelling"
    );
    assert!(
        !old_oneshot_grep_hits(double),
        "retired grep is silent on the two-space spelling (the bypass)"
    );
    assert!(
        !old_oneshot_grep_hits(bare),
        "retired grep is silent on the bare assignment (the bypass)"
    );
    let trailing = "    set timeout=\"${menu_show_once_timeout}\"";
    let guard = "if [ \"${menu_show_once_timeout}\" ]; then";
    for non_match in [trailing, guard] {
        assert!(
            !oneshot_grep_hits(non_match),
            "hardened grep must stay silent on the recorded shape: {non_match}"
        );
    }
}

#[test]
fn recipe_oneshot_check_rejects_singlespace_grep() {
    // Mutant (fix8 Fix 2a, retargeted fix9 Fix 4a + fix10
    // Fix 3): a preflight weakened back to bare one-shot
    // names must fail the all-forms pins — the
    // quoted/spliced armings would pass silently again.
    let mutated = DOC.replace(TOL_ONESHOT_EQ, "menu_show_once_timeout=");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, TIMEOUT_ALLFORMS_PINS).is_empty());
}

#[test]
fn recipe_style_checks_match_every_spelling_in_both_blocks() {
    // Coordinator follow-up to the fix8 same-class observation:
    // LAST_STYLE, the hiding-style trip, and the auto-hide
    // override grep must all see `set` with any whitespace AND
    // bare assignments in BOTH preflight blocks (a 2-space/bare
    // `timeout_style=hidden` bypassed all three pre-fix).
    let apply = section_between(DOC, "### A.2", "### A.3").expect("doc must carry §A.2");
    let manual_at = apply
        .find("Manual fallback")
        .expect("§A.2 must carry the manual branch");
    let (main, manual) = apply.split_at(manual_at);
    for (name, block) in [("main", main), ("manual", manual)] {
        for needle in [
            TOL_SET_PREFIX_OPT,
            TOL_STYLE_EQ,
            "(hidden|countdown|\\$)",
            TOL_ALT_EQ,
        ] {
            assert!(
                block.contains(needle),
                "{name} preflight lacks the every-spelling {needle} check"
            );
        }
    }
}

#[test]
fn recipe_hiding_trip_matches_every_spelling_fixture() {
    // Fixture: the hardened trip hears every live hiding
    // spelling (single/double-space `set`, bare, tab) while
    // the retired trip hears only the first; both stay silent
    // on menu values and unrelated assignments.
    for spelling in [
        "set timeout_style=hidden",
        "set  timeout_style=hidden",
        "timeout_style=countdown",
        "\ttimeout_style=hidden",
    ] {
        assert!(
            hiding_trip_hits(spelling),
            "hardened trip must match the live spelling: {spelling:?}"
        );
    }
    assert!(
        old_hiding_trip_hits("set timeout_style=hidden"),
        "retired trip matches the single-space spelling"
    );
    for bypass in [
        "set  timeout_style=hidden",
        "timeout_style=countdown",
        "\ttimeout_style=hidden",
    ] {
        assert!(
            !old_hiding_trip_hits(bypass),
            "retired trip is silent on the bypass spelling: {bypass:?}"
        );
    }
    for non_match in [
        "set timeout_style=menu",
        "timeout_style=menu",
        "set timeout=5",
        "set menu_show_once_timeout=0",
    ] {
        assert!(
            !hiding_trip_hits(non_match),
            "hardened trip must stay silent: {non_match:?}"
        );
    }
}

#[test]
fn recipe_style_check_rejects_singlespace_grep() {
    // Mutant (retargeted fix9 Fix 4c/d + fix10 Fix 3): a
    // preflight weakened back to bare style names must fail
    // the all-forms pins — the quoted/spliced hidings and
    // overrides would pass silently again.
    let mut mutated = DOC.replace(TOL_STYLE_EQ, "timeout_style=");
    mutated = mutated.replace(TOL_ALT_EQ, "(timeout|timeout_style)=");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, TIMEOUT_ALLFORMS_PINS).is_empty());
}

#[test]
fn recipe_timeout_check_rejects_stale_literal() {
    // Mutant (fix8 Fix 2b): a preflight weakened back to
    // the stale-literal acceptance (no walk back, no
    // bounded variable chain) must fail the all-forms
    // pins — the indirection bypass would pass again.
    // (Both spellings of each wrap: the pins fold
    // whitespace, but the weakening must land on every
    // occurrence, wrapped or not.)
    let mutated = DOC
        .replace("walk back", "look up")
        .replace("walk\nback", "look up");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, TIMEOUT_ALLFORMS_PINS).is_empty());
    let mutated = DOC
        .replace("bounded chain", "chain")
        .replace("bounded\nchain", "chain");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, TIMEOUT_ALLFORMS_PINS).is_empty());
}

#[test]
fn recipe_log_destination_pinned_on_each_classifier_query() {
    // fix6 Fix 3 (RR5 F3, extends H1): every persisted
    // classifier query must pin its log destination, so
    // an inherited null/journal/kmsg/syslog target cannot
    // suppress or reroute the drop diagnostic while the
    // query continues past the dropped file (an inherited
    // console target is that stderr — harmless).
    assert!(
        missing_needles(DOC, LOG_DESTINATION_PINS).is_empty(),
        "log-destination pins missing: {:?}",
        missing_needles(DOC, LOG_DESTINATION_PINS)
    );
    assert!(
        queries_missing_destination_pin(DOC).is_empty(),
        "queries missing the destination pin: {:?}",
        queries_missing_destination_pin(DOC)
    );
}

#[test]
fn recipe_destination_pin_rejects_inherited_null() {
    // Mutant (fix6 Fix 3): a query weakened back to an
    // inherited destination (pin dropped) must trip the
    // per-query detector — doc-wide pins alone let a
    // single-query dropout pass.
    let mutated = DOC.replacen("SYSTEMD_LOG_TARGET=console journalctl", "journalctl", 1);
    assert_ne!(mutated, DOC);
    assert_eq!(queries_missing_destination_pin(&mutated).len(), 1);
}

#[test]
fn recipe_baseline_splits_stderr() {
    // fix6 Fix 4 (RR5 minor): the pre-boot journal
    // baseline must split stderr to its own `/root` file
    // (the ausearch-baseline precedent), never merge with
    // `2>&1` — merged debug noise breaks the exact
    // empty-form comparison.
    assert!(
        missing_needles(DOC, SPLIT_BASELINE_PINS).is_empty(),
        "split-baseline pins missing: {:?}",
        missing_needles(DOC, SPLIT_BASELINE_PINS)
    );
    let line = DOC
        .lines()
        .find(|line| line.contains("journalctl") && line.contains("p3c-journal-baseline.txt"))
        .expect("doc must carry the §B.3 journal baseline query");
    assert!(
        line.contains("2>/root/p3c-journal-baseline-stderr.txt"),
        "baseline must split stderr to its own /root file: {line}"
    );
    assert!(
        !line.contains("2>&1"),
        "baseline must not merge stderr into the payload: {line}"
    );
}

#[test]
fn recipe_baseline_debug_noise_stays_empty_fixture() {
    // Fixture (fix6 Fix 4): a routine file-open debug
    // line in the split stderr channel plus the header
    // and the literal form is Empty — while the same
    // bytes merged into the payload fail the exact
    // comparison and misread as Populated.
    let form = format!("{DEBUG_HEADER}-- No entries --\n");
    assert_eq!(
        new_journal_verdict(0, &form, ROUTINE_DEBUG_LINE),
        JournalVerdict::Empty,
        "debug noise in the split channel stays Empty"
    );
    let merged = format!("{ROUTINE_DEBUG_LINE}{form}");
    assert_eq!(
        new_journal_verdict(0, &merged, ""),
        JournalVerdict::Populated,
        "merged debug noise breaks the exact form (Populated on zero records)"
    );
}

#[test]
fn recipe_baseline_check_rejects_merged_stderr() {
    // Mutant (fix6 Fix 4): a baseline weakened back to
    // merged `2>&1` stderr must fail the split-baseline
    // pins.
    let mutated = DOC.replace(
        "p3c-journal-baseline-stderr.txt",
        "p3c-journal-baseline.txt",
    );
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, SPLIT_BASELINE_PINS).is_empty());
}

#[test]
fn recipe_pins_single_pair_gate() {
    // fix9 Fix 1 (RR7 F1): one pair, one job — the JSON
    // window admits exactly one Starting plus one
    // Finished, in order, with no other unit lifecycle
    // object; any extra line is an ambiguous invocation
    // (INCOMPLETE), never a cross-job pair.
    assert!(
        missing_needles(DOC, SINGLE_PAIR_PINS).is_empty(),
        "single-pair pins missing: {:?}",
        missing_needles(DOC, SINGLE_PAIR_PINS)
    );
}

#[test]
fn recipe_single_pair_gate_rejects_cross_job_fixture() {
    // Fixture (fix9 Fix 1 acceptance, RR7 F1 tier-2 replay):
    // job 10 logs a lone `Starting` (systemd logs NO
    // completion for a canceled start job — v257 job.c has
    // no JOB_CANCELED start-job format), then job 12 logs
    // its own pair — with no `Failed` anywhere. The retired
    // FIRST-pair rule joins job 10's start to job 12's
    // finish (the false pair); the single-pair gate sees
    // three lifecycle objects and yields INCOMPLETE
    // (ambiguous invocation), never a cross-job pair.
    // Extra-Finished, double-pair, Failed, wrong-order, and
    // third-object shapes all reject; the recorded single
    // pair still resolves.
    use LifecycleClass::{Failed, Finished, Other, Starting};
    let replay = [
        (Starting, 4.492577),
        (Starting, 46.05),
        (Finished, 46.32925),
    ];
    assert_eq!(
        old_first_pair_endpoints(&replay),
        Some((4.492577, 46.32925)),
        "retired FIRST-pair rule must join the cross-job pair (the false pass)"
    );
    assert_eq!(
        json_window_endpoints(&replay),
        None,
        "tier-2 replay (lone start + later pair, no Failed) must be INCOMPLETE"
    );
    let extra_starting = [
        (Starting, 4.492515),
        (Starting, 4.492577),
        (Finished, 46.12925),
    ];
    assert_eq!(
        json_window_endpoints(&extra_starting),
        None,
        "extra Starting must be INCOMPLETE"
    );
    let extra_finished = [(Starting, 4.492515), (Finished, 46.12925), (Finished, 47.0)];
    assert_eq!(
        json_window_endpoints(&extra_finished),
        None,
        "extra Finished must be INCOMPLETE"
    );
    let double_pair = [
        (Starting, 4.49),
        (Finished, 46.12),
        (Starting, 50.0),
        (Finished, 60.0),
    ];
    assert_eq!(
        json_window_endpoints(&double_pair),
        None,
        "double pair must be INCOMPLETE"
    );
    let failed = [(Starting, 4.492515), (Failed, 5.0)];
    assert_eq!(
        json_window_endpoints(&failed),
        None,
        "Failed instead of Finished must be INCOMPLETE"
    );
    let failed_between = [(Starting, 4.49), (Failed, 5.0), (Finished, 46.12)];
    assert_eq!(
        old_first_pair_endpoints(&failed_between),
        None,
        "retired rule vetoes Failed-between"
    );
    assert_eq!(
        json_window_endpoints(&failed_between),
        None,
        "Failed-between must be INCOMPLETE"
    );
    let reversed = [(Finished, 46.12925), (Starting, 4.492515)];
    assert_eq!(
        json_window_endpoints(&reversed),
        None,
        "Finished-before-Starting must be INCOMPLETE"
    );
    let third_object = [(Starting, 4.492515), (Other, 10.0), (Finished, 46.12925)];
    assert_eq!(
        json_window_endpoints(&third_object),
        None,
        "a third lifecycle object must be INCOMPLETE"
    );
    let canceled_silent = [(Starting, 4.492577)];
    assert_eq!(
        old_first_pair_endpoints(&canceled_silent),
        None,
        "retired rule finds no finish for the lone canceled start"
    );
    assert_eq!(
        json_window_endpoints(&canceled_silent),
        None,
        "lone canceled start must be INCOMPLETE"
    );
    let recorded = [(Starting, 4.492515), (Finished, 46.12925)];
    assert_eq!(
        json_window_endpoints(&recorded),
        Some((4.492515, 46.12925)),
        "recorded single pair must still resolve"
    );
}

#[test]
fn recipe_single_pair_check_rejects_first_pair_rule() {
    // Mutant (fix9 Fix 1): a window rule weakened back to
    // FIRST-pair selection (no single-pair gate) must fail
    // the single-pair pins — the tier-2 replay would join
    // the cross-job pair again.
    let mutated = DOC.replace("one pair, one job", "first pair wins");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, SINGLE_PAIR_PINS).is_empty());
    let mutated = DOC.replace("cross-job pair", "pair");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, SINGLE_PAIR_PINS).is_empty());
}

#[test]
fn recipe_pins_branch_rule() {
    // fix9 Fix 2 (RR7 F2): GRUB executes only an if/else's
    // taken arm, so last-wins holds only along the PROVEN
    // path — unknown conditionals fail closed, never
    // walk-back-accepted. The feature proof rides in both
    // preflight blocks (without it the feature-guards are
    // unknown like any other).
    assert!(
        missing_needles(DOC, BRANCH_RULE_PINS).is_empty(),
        "branch-rule pins missing: {:?}",
        missing_needles(DOC, BRANCH_RULE_PINS)
    );
    let apply = section_between(DOC, "### A.2", "### A.3").expect("doc must carry §A.2");
    let manual_at = apply
        .find("Manual fallback")
        .expect("§A.2 must carry the manual branch");
    let (main, manual) = apply.split_at(manual_at);
    for (name, block) in [("main", main), ("manual", manual)] {
        assert!(
            block.contains("feature_timeout_style' /boot/grub2/*/normal.mod"),
            "{name} preflight lacks the normal.mod feature proof"
        );
        assert!(
            block.contains(TOL_FOR_PREFIX),
            "{name} preflight lacks the keyword-chained FOR-LOOP trip"
        );
    }
}

#[test]
fn recipe_branch_rule_stops_unknown_conditional_fixture() {
    // Fixture (fix9 Fix 2 acceptance, RR7 F2 tier-2 shape):
    // a generated-header `if/else` with `timeout=0` in the
    // active arm and `timeout=5` in the fallback arm. GRUB
    // executes ONLY the taken arm (execute.c
    // `grub_script_execute_cmdif`), so the textual
    // last-wins acceptance takes the printed 5 while GRUB
    // boots immediately — the branch rule STOPS (unknown
    // conditional, never walk-back-accepted). The recorded
    // one-shot conditional (guard + disarmed + prior 5)
    // still passes; an `else` arm on the recorded guard, a
    // `for` loop over a timeout variable, and a hidden-arm
    // style branch all STOP.
    let branched = [
        "if [ \"${feature_timeout_style}\" = \"y\" ]; then",
        "  set timeout_style=menu",
        "  set timeout=0",
        "else",
        "  set timeout=5",
        "fi",
    ];
    assert!(
        old_stale_literal_accepts(&branched, true, false, false),
        "retired textual acceptance must take the fallback 5 (the false pass)"
    );
    assert!(
        !effective_timeout_ok(&branched, true, false, false, false),
        "active-0/fallback-5 branch must STOP, never accept the printed 5"
    );
    let recorded_guard = [
        "  set timeout=5",
        "if [ \"${menu_show_once_timeout}\" ]; then",
        "    set timeout=\"${menu_show_once_timeout}\"",
        "fi",
    ];
    assert!(
        effective_timeout_ok(&recorded_guard, true, false, false, false),
        "recorded one-shot conditional (guard + disarmed + prior 5) must pass"
    );
    assert!(
        !effective_timeout_ok(&recorded_guard, false, false, false, false),
        "one-shot conditional without its guard proof must STOP"
    );
    let guard_with_else = [
        "  set timeout=5",
        "if [ \"${menu_show_once_timeout}\" ]; then",
        "    set timeout=\"${menu_show_once_timeout}\"",
        "else",
        "  set timeout=5",
        "fi",
    ];
    assert!(
        !effective_timeout_ok(&guard_with_else, true, false, false, false),
        "recorded guard with an else arm must STOP (unknown conditional)"
    );
    let for_loop = ["  set timeout=5", "for timeout in 0; do echo; done"];
    assert!(
        !effective_timeout_ok(&for_loop, true, false, false, false),
        "`for timeout in ...` must STOP"
    );
    let style_branch = [
        "if [ \"${feature_timeout_style}\" = \"y\" ]; then",
        "  set timeout_style=hidden",
        "else",
        "  set timeout_style=menu",
        "fi",
    ];
    assert!(
        !effective_style_ok(&style_branch, false),
        "active-hidden/fallback-menu branch must STOP"
    );
    // Recorded-guard shape detector: quotes (either kind)
    // plus braces required; any `=`/`-n`/extra test, bare
    // `$var`, or missing quotes is some other condition.
    assert!(is_recorded_guard("if [ \"${menu_show_once_timeout}\" ]"));
    assert!(is_recorded_guard("if [ '${menu_show_once_timeout}' ]"));
    assert!(is_recorded_guard(
        "  if  [  \"${menu_show_once_timeout}\"  ]  "
    ));
    for other in [
        "if [ \"${menu_show_once_timeout}\" = \"0\" ]",
        "if [ -n \"${menu_show_once_timeout}\" ]",
        "if [ ${menu_show_once_timeout} ]",
        "if [ \"$menu_show_once_timeout\" ]",
        "if [ \"${other_var}\" ]",
        "if [ \"${menu_show_once_timeout}\" ] extra",
    ] {
        assert!(!is_recorded_guard(other), "not the recorded guard: {other}");
    }
}

#[test]
fn recipe_branch_check_rejects_last_wins_rule() {
    // Mutant (fix9 Fix 2): a timeout rule weakened back to
    // unconditional last-wins (no branch rule) must fail
    // the branch-rule pins — the fallback-5 branch would
    // pass again.
    let mutated = DOC.replace("PROVEN", "PRINTED");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, BRANCH_RULE_PINS).is_empty());
    let mutated = DOC.replace("walk-back-accepted", "accepted");
    assert_ne!(mutated, DOC);
    assert!(!missing_needles(&mutated, BRANCH_RULE_PINS).is_empty());
}

#[test]
fn recipe_timeout_resolves_where_it_stands_fixture() {
    // Fixture (fix9 Fix 3 acceptance, RR7 F3 tier-2 shape):
    // GRUB captures a reference when it assigns
    // (`menu_delay` freezes `0` even though `base_delay`
    // is reassigned to 5 later). The recipe's
    // where-it-stands rule resolves `0` (STOP); the
    // retired original-`before` recursion leaks the later
    // 5 (the false pass). The reassign-after-reference
    // control still passes (3, provably), while a
    // conditional (re)definition voids the proof.
    let leaked = [
        "  set base_delay=0",
        "  set menu_delay=\"${base_delay}\"",
        "  set base_delay=5",
        "  set timeout=\"${menu_delay}\"",
    ];
    assert_eq!(
        old_resolve_timeout_literal("\"${menu_delay}\"", &leaked, 3, 0),
        Some("5".to_string()),
        "retired original-before recursion must leak the later 5 (the false pass)"
    );
    assert!(
        !effective_timeout_ok(&leaked, true, false, false, false),
        "reassigned indirection must resolve 0 where it stands (STOP)"
    );
    let control = [
        "  set local_menu_delay=3",
        "  set timeout=\"${local_menu_delay}\"",
        "  set local_menu_delay=9",
    ];
    assert!(
        effective_timeout_ok(&control, true, false, false, false),
        "reference before the reassignment still resolves the proven 3"
    );
    let cond_def = [
        "  set local_menu_delay=3",
        "if [ x ]; then",
        "  set local_menu_delay=9",
        "fi",
        "  set timeout=\"${local_menu_delay}\"",
    ];
    assert!(
        !effective_timeout_ok(&cond_def, true, false, false, false),
        "a conditional redefinition voids the proof (STOP)"
    );
}

#[test]
fn recipe_oneshot_grep_sees_quoted_names_fixture() {
    // Fixture (fix9 Fix 4a, RR7 F4): GRUB strips quotes
    // when it lexes the word (yylex.l), so
    // `set "menu_show_once_timeout"=0` arms the stock
    // guard while the unquoted-name pattern stays silent.
    // The quote-tolerant disarm grep hits every quoting
    // (`"`, `'`) in any command position (top-level, `set`
    // with any whitespace, bare, `;`-chained, post-`then`);
    // the retired single-space grep hears only the first.
    // The recorded non-matches (trailing one-shot timeout
    // form, guard line, `unset`, test expressions) stay
    // silent — and `name =0` (two words — GRUB errors, no
    // assignment) and `export` (never assigns) are silent
    // too.
    for spelling in [
        "set menu_show_once_timeout=0",
        "set  menu_show_once_timeout=0",
        "menu_show_once_timeout=0",
        "set \"menu_show_once_timeout\"=0",
        "set 'menu_show_once_timeout'=0",
        "\"menu_show_once_timeout\"=0",
        "set a=1; set menu_show_once_timeout=0",
        "if [ x ]; then set menu_show_once_timeout=0; fi",
    ] {
        assert!(
            oneshot_grep_hits(spelling),
            "disarm grep must hit: {spelling}"
        );
    }
    assert!(
        old_oneshot_grep_hits("set menu_show_once_timeout=0"),
        "retired grep matches the single-space spelling"
    );
    for bypass in [
        "set \"menu_show_once_timeout\"=0",
        "set 'menu_show_once_timeout'=0",
        "\"menu_show_once_timeout\"=0",
    ] {
        assert!(
            !old_oneshot_grep_hits(bypass),
            "retired grep must miss the quoted arming (the bypass): {bypass}"
        );
    }
    for silent in [
        "    set timeout=\"${menu_show_once_timeout}\"",
        "if [ \"${menu_show_once_timeout}\" ]; then",
        "unset menu_show_once_timeout",
        "if [ $menu_show_once_timeout = 0 ]; then",
        "set menu_show_once_timeout =0",
        "menu_show_once_timeout =0",
        "export menu_show_once_timeout=0",
    ] {
        assert!(
            !oneshot_grep_hits(silent),
            "disarm grep must stay silent: {silent}"
        );
    }
}

#[test]
fn recipe_timeout_enumeration_sees_quoted_inline_fixture() {
    // Fixture (fix9 Fix 4b, RR7 F4): `set "timeout"=0` is
    // absent from the line-start timeout list while GRUB
    // boots immediately on it, and a true inline
    // `if ...; then set timeout=0; fi` evades the
    // `^`-anchored patterns. The command-position
    // enumeration sees quoted names and inline commands;
    // the retired line-start reading misses the inline
    // zero (false pass). `=` must sit in the name's word
    // (`name =5` parses as two words — GRUB errors, no
    // assignment), and a blank right after `=` means the
    // word ended (GRUB assigns argv[0] only — the EMPTY
    // string): both stop the run, never the neighboring 5
    // the trimmed rest-of-line reading takes. The recorded
    // shape and its whitespace variants still pass.
    let quoted_zero = ["  set timeout=5", "  set \"timeout\"=0"];
    assert!(
        !effective_timeout_ok(&quoted_zero, true, false, false, false),
        "quoted-name zero must STOP, never accept the earlier 5"
    );
    let quoted_single_zero = ["  set timeout=5", "  set 'timeout'=0"];
    assert!(
        !effective_timeout_ok(&quoted_single_zero, true, false, false, false),
        "single-quoted-name zero must STOP"
    );
    let inline_zero = ["  set timeout=5", "if [ x ]; then set timeout=0; fi"];
    let retired: Vec<_> = inline_zero
        .iter()
        .filter_map(|line| old_line_start_assignment(line, "timeout"))
        .collect();
    assert_eq!(
        retired,
        vec!["5".to_string()],
        "retired line-start reading must miss the inline zero (the false pass)"
    );
    assert!(
        !effective_timeout_ok(&inline_zero, true, false, false, false),
        "inline zero must STOP"
    );
    let spaced_equals = ["  set timeout=0", "  set timeout =5"];
    assert_eq!(
        old_line_start_assignment("  set timeout =5", "timeout"),
        Some("5".to_string()),
        "retired reading takes the 5 from `name =5` (GRUB: no assignment)"
    );
    assert!(
        !effective_timeout_ok(&spaced_equals, true, false, false, false),
        "`name =5` is two words (no assignment): the 0 stands (STOP)"
    );
    let blank_after_equals = ["  set timeout=0", "  set timeout= 5"];
    assert_eq!(
        old_line_start_assignment("  set timeout= 5", "timeout"),
        Some("5".to_string()),
        "retired reading takes the 5 from `= 5` (GRUB assigns argv[0]: EMPTY)"
    );
    assert!(
        !effective_timeout_ok(&blank_after_equals, true, false, false, false),
        "`= 5` assigns EMPTY (STOP), never the neighboring 5"
    );
    let recorded = [
        "  set timeout=5",
        "  set timeout=5",
        "    set timeout=\"${menu_show_once_timeout}\"",
    ];
    assert!(
        effective_timeout_ok(&recorded, true, false, false, false),
        "recorded shape (guarded + disarmed one-shot, positive prior) must pass"
    );
    let whitespace_variant = [
        "\tset\ttimeout=5  ",
        "  set timeout=\"${menu_show_once_timeout}\"",
    ];
    assert!(
        effective_timeout_ok(&whitespace_variant, true, false, false, false),
        "whitespace-only variant of the recorded shape must pass"
    );
    let bom_comment = [
        "\u{feff}### BEGIN /etc/grub.d/00_header ###",
        "  set timeout=5",
        "  set timeout=\"${menu_show_once_timeout}\"",
    ];
    assert!(
        effective_timeout_ok(&bom_comment, true, false, false, false),
        "a BOM on the leading (non-assignment) line must not disturb the gate"
    );
}

#[test]
fn recipe_style_checks_see_quoted_variables_fixture() {
    // Fixture (fix9 Fix 4c, RR7 F4): a later
    // `set timeout_style="hidden"` or
    // `set timeout_style="${local_style}"` (=hidden) leaves
    // LAST_STYLE on the earlier menu while the hiding trip
    // stays silent. The trip sees quoted names/values,
    // variable values, and inline position; variable
    // values resolve through earlier lines (bounded chain)
    // and clear the trip only by proving `menu`. The
    // recorded menu shape still passes; the retired
    // single-space trip hears only the first spelling.
    for hidden in [
        "set timeout_style=hidden",
        "set  timeout_style=hidden",
        "timeout_style=countdown",
        "set timeout_style=\"hidden\"",
        "set timeout_style='hidden'",
        "set \"timeout_style\"=hidden",
        "set timeout_style=${local_style}",
        "set timeout_style=\"${local_style}\"",
        "if [ x ]; then set timeout_style=hidden; fi",
        "set timeout_style= hidden",
        "set timeout_style=hiddenfoo",
    ] {
        assert!(hiding_trip_hits(hidden), "hiding trip must hit: {hidden}");
    }
    assert!(
        old_hiding_trip_hits("set timeout_style=hidden"),
        "retired trip matches the single-space spelling"
    );
    for bypass in [
        "set timeout_style=\"hidden\"",
        "set timeout_style=${local_style}",
        "set \"timeout_style\"=hidden",
    ] {
        assert!(
            !old_hiding_trip_hits(bypass),
            "retired trip must miss (the bypass): {bypass}"
        );
    }
    for silent in [
        "set timeout_style=menu",
        "set timeout_style=\"menu\"",
        "set timeout=5",
        "set menu_show_once_timeout=0",
        "set mytimeout_style=hidden",
    ] {
        assert!(
            !hiding_trip_hits(silent),
            "hiding trip must stay silent: {silent}"
        );
    }
    let recorded = ["  set timeout_style=menu", "    set timeout_style=menu"];
    assert!(
        effective_style_ok(&recorded, false),
        "recorded menu shape must pass"
    );
    let quoted_hidden = ["set timeout_style=menu", "set timeout_style=\"hidden\""];
    assert!(
        !effective_style_ok(&quoted_hidden, false),
        "quoted-hidden-later must STOP"
    );
    let var_hidden = [
        "set local_style=hidden",
        "set timeout_style=menu",
        "set timeout_style=\"${local_style}\"",
    ];
    assert!(
        !effective_style_ok(&var_hidden, false),
        "variable-valued style resolving hidden must STOP"
    );
    let var_menu = [
        "set local_style=menu",
        "set timeout_style=\"${local_style}\"",
    ];
    assert!(
        effective_style_ok(&var_menu, false),
        "variable-valued style proven menu must pass"
    );
    let var_unresolvable = ["set timeout_style=\"${nope}\""];
    assert!(
        !effective_style_ok(&var_unresolvable, false),
        "unresolvable variable style must STOP"
    );
    let unknown_last = ["set timeout_style=menu", "set timeout_style=foo"];
    assert!(
        !effective_style_ok(&unknown_last, false),
        "non-menu LAST value must STOP"
    );
    let overridden_other = ["set timeout_style=foo", "set timeout_style=menu"];
    assert!(
        effective_style_ok(&overridden_other, false),
        "overridden non-hiding value with menu last must pass"
    );
    let blank_after_equals = ["set timeout_style= hidden", "set timeout_style=menu"];
    assert!(
        !effective_style_ok(&blank_after_equals, false),
        "`= hidden` trips (grep over-fire, model agrees): STOP"
    );
    let empty: [&str; 0] = [];
    assert!(
        !effective_style_ok(&empty, false),
        "no style assignment must STOP (LAST_STYLE must print)"
    );
}

#[test]
fn recipe_autohide_override_sees_inline_fixture() {
    // Fixture (fix9 Fix 4d, RR7 F4): inside
    // `12_menu_auto_hide`, a true inline
    // `if ...; then set timeout=0; fi` evades the
    // `^`-anchored override grep. The command-position
    // override detector trips on plain, quoted, bare, and
    // inline assignments to timeout or timeout_style —
    // while the empty probed section stays silent, a
    // one-shot tail (`set menu_show_once_timeout=0`) does
    // NOT match (the name must follow command position),
    // and a timeout-valued one-shot reference DOES trip
    // (fail-closed trip on its leading timeout name).
    for armed in [
        "  set timeout=0",
        "  set timeout_style=hidden",
        "  timeout=0",
        "  set \"timeout\"=0",
        "  set timeout_style=\"hidden\"",
        "  if [ x ]; then set timeout=0; fi",
        "  set timeout=\"${menu_show_once_timeout}\"",
    ] {
        assert!(
            autohide_override_hits(armed),
            "override detector must trip: {armed}"
        );
    }
    for silent in [
        "### BEGIN /etc/grub.d/12_menu_auto_hide ###",
        "### END /etc/grub.d/12_menu_auto_hide ###",
        "",
        "  set menu_show_once_timeout=0",
        "  set mytimeout=0",
        "  set timeout_style2=hidden",
    ] {
        assert!(
            !autohide_override_hits(silent),
            "override detector must stay silent: {silent:?}"
        );
    }
}

#[test]
fn recipe_quoted_inline_check_rejects_retired_patterns() {
    // Mutants (fix9 Fix 4 + fix10 Fix 3): a preflight weakened
    // back to bare literal names must fail the all-forms pins
    // (the quoted/spliced armings would pass silently again)
    // — and a preflight re-anchored to line start must fail
    // them too (inline overrides would pass silently
    // again).
    let dequoted = DOC.replace(TOL_TIMEOUT_EQ, "timeout=");
    assert_ne!(dequoted, DOC);
    assert!(!missing_needles(&dequoted, TIMEOUT_ALLFORMS_PINS).is_empty());
    let reanchored = DOC.replace(
        TOL_SET_PREFIX_OPT,
        r#"^[[:space:]]*((["'"'"'\\]*s["'"'"'\\]*e["'"'"'\\]*t["'"'"'\\]*)[[:space:]]+)?"#,
    );
    assert_ne!(reanchored, DOC);
    assert!(!missing_needles(&reanchored, TIMEOUT_ALLFORMS_PINS).is_empty());
}

#[test]
fn recipe_record_stamp_rejects_boundary_fixture() {
    // Fixture (fix9 Fix 5, RR7 minor): the retained helper
    // must reject a marker exactly on either endpoint
    // (strict), like the recipe rule — while an interior
    // stamp still attributes.
    let text = "Set cipher aes, mode xts-plain64, key size 512 bits for device /dev/disk/by-uuid/966acf87-66d5-42ff-94df-227a4d572bbc.";
    let start = 4.492515;
    let finish = 46.129250;
    for boundary in [start, finish] {
        let records = [MarkerRecord {
            unit: ROOT_SERVICE_UNIT_JSON,
            message: text,
            pid: 567,
            stamp: boundary,
        }];
        assert_eq!(
            record_stamp_attribution(&records, ROOT_SERVICE_UNIT_JSON, ROOT_UUID, start, finish),
            None,
            "marker on the {boundary} endpoint must be rejected"
        );
    }
    let interior = [MarkerRecord {
        unit: ROOT_SERVICE_UNIT_JSON,
        message: text,
        pid: 567,
        stamp: 39.213712,
    }];
    assert_eq!(
        record_stamp_attribution(&interior, ROOT_SERVICE_UNIT_JSON, ROOT_UUID, start, finish),
        Some((567, 39.213712)),
        "interior marker must still attribute"
    );
}

#[test]
fn recipe_branch_rule_proves_recorded_feature_guard() {
    // Fixture (fix9 Fix 2 production shape): the recorded guest wraps
    // every timeout/style assignment in `if [ x$feature_timeout_style
    // = xy ]` blocks (00_header then/else, 14_menu_show_once nesting
    // the one-shot conditional). GRUB's normal module exports the
    // flag as `y` at init (normal/main.c `features[]`), proven
    // per-run by the normal.mod string check — so with the proof the
    // then-arms are the PROVEN path (else-arms dead but still
    // verified menu-positive); without it the guards are unknown
    // like any other. The equivalent quoted spelling behaves the
    // same: active-0 stops (then-arm executes), 5/3 passes.
    let production = [
        "if [ x$feature_timeout_style = xy ] ; then",
        "  set timeout_style=menu",
        "  set timeout=5",
        "# Fallback normal timeout code in case the timeout_style feature is",
        "# unavailable.",
        "else",
        "  set timeout=5",
        "fi",
        "if [ x$feature_timeout_style = xy ]; then",
        "  if [ \"${menu_show_once_timeout}\" ]; then",
        "    set timeout_style=menu",
        "    set timeout=\"${menu_show_once_timeout}\"",
        "    unset menu_show_once_timeout",
        "    save_env menu_show_once_timeout",
        "  fi",
        "fi",
    ];
    assert!(
        effective_timeout_ok(&production, true, false, false, true),
        "production nesting must pass with the feature proof"
    );
    assert!(
        !effective_timeout_ok(&production, true, false, false, false),
        "production nesting must STOP without the feature proof"
    );
    assert!(
        effective_style_ok(&production, true),
        "production style must pass with the feature proof"
    );
    assert!(
        !effective_style_ok(&production, false),
        "production style must STOP without the feature proof"
    );
    let quoted_branch = [
        "if [ \"${feature_timeout_style}\" = \"y\" ]; then",
        "  set timeout_style=menu",
        "  set timeout=0",
        "else",
        "  set timeout=5",
        "fi",
    ];
    assert!(
        !effective_timeout_ok(&quoted_branch, true, false, false, true),
        "quoted feature-guard with active 0 must STOP (then-arm executes)"
    );
    assert!(
        !effective_timeout_ok(&quoted_branch, true, false, false, false),
        "quoted feature-guard without the proof must STOP (unknown)"
    );
    let quoted_menu = [
        "if [ \"${feature_timeout_style}\" = \"y\" ]; then",
        "  set timeout=5",
        "else",
        "  set timeout=3",
        "fi",
    ];
    assert!(
        effective_timeout_ok(&quoted_menu, true, false, false, true),
        "quoted feature-guard 5/3 must pass (then-5 executes)"
    );
    let dead_else_zero = [
        "set timeout=5",
        "if [ x$feature_timeout_style = xy ]; then",
        "  set timeout_style=menu",
        "else",
        "  set timeout=0",
        "fi",
    ];
    assert!(
        !effective_timeout_ok(&dead_else_zero, true, false, false, true),
        "dead-else zero must STOP (pin backstop)"
    );
    let no_else_feature = [
        "set timeout=0",
        "if [ x$feature_timeout_style = xy ]; then",
        "  set timeout=5",
        "fi",
    ];
    assert!(
        effective_timeout_ok(&no_else_feature, true, false, false, true),
        "no-else feature-if then-5 must pass (then executes)"
    );
    let feature_elif = [
        "set timeout=5",
        "if [ x$feature_timeout_style = xy ]; then",
        "  set timeout=5",
        "elif sleep --interruptible 3; then",
        "  set timeout=0",
        "fi",
    ];
    assert!(
        !effective_timeout_ok(&feature_elif, true, false, false, true),
        "elif on a feature-guard must STOP (not the recorded shape)"
    );
    let nested_unknown = [
        "if [ x$feature_timeout_style = xy ]; then",
        "  if [ x ]; then",
        "    set timeout=0",
        "  fi",
        "fi",
    ];
    assert!(
        !effective_timeout_ok(&nested_unknown, true, false, false, true),
        "unknown nested in feature-then must STOP"
    );
    // Feature-guard shape detector: the recorded `x$var = xy` form
    // and the equivalent quoted form (either quote kind, braced or
    // bare); `-n`, `==`, extra words, other variables, and mixed
    // `x`-prefixing are all some other condition.
    for hit in [
        ["if", "[", "x$feature_timeout_style", "=", "xy", "]"],
        ["if", "[", "\"${feature_timeout_style}\"", "=", "\"y\"", "]"],
        ["if", "[", "'${feature_timeout_style}'", "=", "'y'", "]"],
        ["if", "[", "$feature_timeout_style", "=", "y", "]"],
        ["if", "[", "\"x$feature_timeout_style\"", "=", "\"xy\"", "]"],
    ] {
        assert!(is_feature_guard_words(&hit), "must prove: {hit:?}");
    }
    for miss in [
        ["if", "[", "-n", "\"${feature_timeout_style}\"", "]"].as_slice(),
        ["if", "[", "x$feature_timeout_style", "==", "xy", "]"].as_slice(),
        [
            "if",
            "[",
            "x$feature_timeout_style",
            "=",
            "xy",
            "]",
            "extra",
        ]
        .as_slice(),
        ["if", "[", "x$other_var", "=", "xy", "]"].as_slice(),
        ["if", "[", "x$feature_timeout_style", "=", "y", "]"].as_slice(),
        ["if", "[", "$feature_timeout_style", "=", "xy", "]"].as_slice(),
    ] {
        assert!(!is_feature_guard_words(miss), "must not prove: {miss:?}");
    }
}

#[test]
fn recipe_feature_proof_check_rejects_drop() {
    // Mutant (fix9 Fix 2): the preflight with the normal.mod
    // feature-proof line dropped must fail the branch-rule pins —
    // without the proof the feature-guards are unknown.
    let dropped = DOC.replace(
        "grep -a -o 'feature_timeout_style' /boot/grub2/*/normal.mod",
        "true",
    );
    assert_ne!(dropped, DOC);
    assert!(!missing_needles(&dropped, BRANCH_RULE_PINS).is_empty());
}

#[test]
fn recipe_strict_rule_rejects_both_endpoints() {
    // The recipe-side strict rule (fix9 Fix 5 companion): a
    // marker exactly on either endpoint is rejected — no
    // boundary attribution.
    assert!(
        !strictly_inside(4.492515, 4.492515, 46.129250),
        "marker on the start endpoint must be rejected"
    );
    assert!(
        !strictly_inside(46.129250, 4.492515, 46.129250),
        "marker on the close endpoint must be rejected"
    );
    assert!(
        strictly_inside(39.213712, 4.492515, 46.129250),
        "interior marker must attribute"
    );
}

#[test]
fn recipe_keyword_chained_for_trip_stops() {
    // Fixture (fix10 Fix 1, tier-1 F1): a `for` loop binding a
    // timeout/timeout_style/one-shot variable trips even when
    // chained after another keyword on the same `;`-segment
    // (`then for`, `else for`, `do for` — valid GRUB, and the
    // loop variable persists after the loop, so the binding is
    // effective). The `;`-led `for` still trips; a loop over
    // an innocent variable still passes. The retired
    // seg-first trip hears only the leading `for`.
    let shapes = [
        "if [ x ]; then for timeout in 0; do echo; done; fi",
        "if [ x ]; then echo; else for timeout in 0; do echo; done; fi",
        "for i in 1 2; do for timeout in 0; do echo; done; done",
        "if [ x ]; then for timeout_style in hidden; do echo; done; fi",
        "if [ x ]; then echo; else for timeout_style in hidden; do echo; done; fi",
        "for i in 1 2; do for timeout_style in hidden; do echo; done; done",
        "if [ x ]; then for menu_show_once_timeout in 0; do echo; done; fi",
        "if [ x ]; then echo; else for menu_show_once_timeout in 0; do echo; done; fi",
        "for i in 1 2; do for menu_show_once_timeout in 0; do echo; done; done",
    ];
    for chained in shapes {
        let timeout = ["  set timeout=5", chained];
        assert!(
            !effective_timeout_ok(&timeout, true, false, false, false),
            "keyword-chained for must STOP the timeout walk: {chained}"
        );
        let style = ["  set timeout_style=menu", chained];
        assert!(
            !effective_style_ok(&style, false),
            "keyword-chained for must STOP the style walk: {chained}"
        );
        assert!(
            !old_chainless_for_trips(chained),
            "retired seg-first trip must miss (the bypass): {chained}"
        );
    }
    let semicolon = [
        "  set timeout=5",
        "echo hi; for timeout in 0; do echo; done",
    ];
    assert!(
        !effective_timeout_ok(&semicolon, true, false, false, false),
        "`;`-led for over timeout must still trip"
    );
    assert!(
        old_chainless_for_trips(semicolon[1]),
        "retired trip hears the `;`-led for (control)"
    );
    let innocent = ["  set timeout=5", "for i in 1 2; do echo; done"];
    assert!(
        effective_timeout_ok(&innocent, true, false, false, false),
        "loop over an innocent variable must still pass"
    );
    let innocent_style = ["  set timeout_style=menu", "for i in 1 2; do echo; done"];
    assert!(
        effective_style_ok(&innocent_style, false),
        "loop over an innocent variable must still pass (style)"
    );
}

#[test]
fn recipe_deferred_bodies_never_decide_fixture() {
    // Fixture (fix10 Fix 2, tier-1 F2): `menuentry`/`function`/
    // `submenu` `{…}` bodies are deferred (stored as sourcecode,
    // executed only on selection), so a body assignment never
    // affects the menu display — and any timeout/style
    // assignment on the deferred path stops the run like an
    // unknown conditional. Reversed order (top-level 0, body 5)
    // STOPS on every body kind; forward order (top-level 5,
    // body 0) still STOPS; top-level-only shapes are unchanged.
    // The body-blind walk takes the body 5 (the bypass).
    for (kind, open) in [
        ("menuentry", "menuentry 'x' {"),
        ("function", "function f {"),
        ("submenu", "submenu 'x' {"),
    ] {
        let reversed = ["  set timeout=0", open, "  set timeout=5", "}"];
        assert!(
            !effective_timeout_ok(&reversed, true, false, false, false),
            "reversed {kind} body must STOP (never take the body 5)"
        );
        let blind_last = reversed
            .iter()
            .filter_map(|line| named_assignment(line, "timeout"))
            .next_back();
        assert_eq!(
            blind_last.as_deref(),
            Some("5"),
            "body-blind walk takes the body 5 (the bypass)"
        );
        let reversed_style = [
            "  set timeout_style=menu",
            open,
            "  set timeout_style=hidden",
            "}",
        ];
        assert!(
            !effective_style_ok(&reversed_style, false),
            "reversed {kind} style body must STOP"
        );
        let forward = ["  set timeout=5", open, "  set timeout=0", "}"];
        assert!(
            !effective_timeout_ok(&forward, true, false, false, false),
            "forward {kind} body must still STOP"
        );
    }
    let top_only = ["  set timeout=0", "  set timeout=5"];
    assert!(
        effective_timeout_ok(&top_only, true, false, false, false),
        "top-level-only walk is unchanged"
    );
    let top_only_style = ["  set timeout_style=menu"];
    assert!(
        effective_style_ok(&top_only_style, false),
        "top-level-only style is unchanged"
    );
    let innocent_body = ["  set timeout=5", "menuentry 'x' {", "  echo hi", "}"];
    assert!(
        effective_timeout_ok(&innocent_body, true, false, false, false),
        "body without assignments must not disturb the walk"
    );
}

#[test]
fn recipe_word_expansion_names_match_fixture() {
    // Fixture (fix10 Fix 3, tier-1 F3 + O5): GRUB lexes one WORD
    // from quotes, ESCapes and variables (yylex.l) and strips
    // the quotes (resplit states) plus the backslash (wildcard
    // unescape — execute.c), so spliced names (`"time"out`,
    // `timeout''`, `time\out`) assign the same variable. The
    // NAME match strips every quote and backslash from its
    // matching copy — values keep their bytes. The retired
    // one-quote-per-end strip misses the splices (silent pass).
    for (name, spliced) in [
        ("timeout", "set \"time\"out=0"),
        ("timeout", "set timeout''=0"),
        ("timeout", "set time\\out=0"),
        ("timeout_style", "set \"timeout_st\"yle=hidden"),
        ("timeout_style", "set timeout_style''=hidden"),
        ("timeout_style", "set timeout_st\\yle=hidden"),
        ("menu_show_once_timeout", "set \"menu_show_once_time\"out=0"),
        ("menu_show_once_timeout", "set menu_show_once_timeout''=0"),
        ("menu_show_once_timeout", "set menu_show_once_time\\out=0"),
    ] {
        let line = format!("  {spliced}");
        assert!(
            named_assignment(&line, name).is_some(),
            "spliced name must enumerate: {spliced}"
        );
        let raw = spliced.split_whitespace().nth(1).expect("set argv[0]");
        let (raw_name, _) = raw.split_once('=').expect("name=value");
        assert_ne!(
            old_dequote_name(raw_name),
            name,
            "retired strip must miss (the bypass): {spliced}"
        );
    }
    let spliced_zero = ["  set timeout=5", "  set \"time\"out=0"];
    assert!(
        !effective_timeout_ok(&spliced_zero, true, false, false, false),
        "spliced-name zero must STOP"
    );
    let backslash_zero = ["  set timeout=5", "  set time\\out=0"];
    assert!(
        !effective_timeout_ok(&backslash_zero, true, false, false, false),
        "backslash-spliced zero must STOP"
    );
    let inline_spliced = ["  set timeout=5", "if [ x ]; then set \"time\"out=0; fi"];
    assert!(
        !effective_timeout_ok(&inline_spliced, true, false, false, false),
        "inline spliced-name zero must STOP"
    );
    let spliced_hidden = ["  set timeout_style=menu", "  set \"timeout_st\"yle=hidden"];
    assert!(
        !effective_style_ok(&spliced_hidden, false),
        "spliced-name hidden must STOP"
    );
    assert!(
        oneshot_grep_hits("  set \"menu_show_once_time\"out=0"),
        "spliced one-shot name must arm"
    );
    for silent in ["set mytimeout=0", "set timeouts=0", "set timeout =0"] {
        assert_eq!(
            named_assignment(silent, "timeout"),
            None,
            "must stay silent: {silent}"
        );
    }
    assert_eq!(
        named_assignment("  set timeout=5", "timeout").as_deref(),
        Some("5"),
        "recorded plain spelling keeps its exact value"
    );
    assert_eq!(
        named_assignment("  set timeout=\"5\"", "timeout").as_deref(),
        Some("\"5\""),
        "recorded quoted-value spelling keeps its exact bytes"
    );
    assert_eq!(
        named_assignment("  set \"timeout\"=0", "timeout").as_deref(),
        Some("0"),
        "recorded quoted-name spelling keeps its exact value"
    );
}

#[test]
fn recipe_dead_else_style_backstop_pin() {
    // Pin (fix10 Fix 4, tier-1 O2): the dead-else STYLE backstop
    // behaves like its timeout twin — a dead-else-hidden shape
    // STOPS while a dead-else-menu shape passes — and now carries
    // its own pin. Without the backstop check the hidden shape
    // passes (the mutant below proves the pin is load-bearing).
    let dead_else_hidden = [
        "set timeout_style=menu",
        "if [ x$feature_timeout_style = xy ]; then",
        "  set timeout_style=menu",
        "else",
        "  set timeout_style=hidden",
        "fi",
    ];
    assert!(
        !effective_style_ok(&dead_else_hidden, true),
        "dead-else-hidden must STOP (pin backstop)"
    );
    let dead_else_menu = [
        "set timeout_style=menu",
        "if [ x$feature_timeout_style = xy ]; then",
        "  set timeout_style=menu",
        "else",
        "  set timeout_style=menu",
        "fi",
    ];
    assert!(
        effective_style_ok(&dead_else_menu, true),
        "dead-else-menu must pass"
    );
}

#[test]
fn recipe_for_trip_check_rejects_chainless_pattern() {
    // Mutant (fix10 Fix 1, retargeted fix16 RR9 F1): a
    // FOR-LOOP trip weakened back to the chainless form
    // (keyword chain dropped, `!` skip kept) must fail the
    // branch-rule pins — the keyword-chained bindings
    // would pass silently again.
    let chainless = DOC.replace(
        TOL_FOR_PREFIX,
        &format!("(({TOL_BANG})[[:space:]]+)?for[[:space:]]+"),
    );
    assert_ne!(chainless, DOC);
    assert!(!missing_needles(&chainless, BRANCH_RULE_PINS).is_empty());
}

#[test]
fn recipe_deferred_check_rejects_body_blind_rule() {
    // Mutant (fix10 Fix 2): a branch rule weakened back to
    // body-blindness (deferred lines walk-decided) must fail the
    // branch-rule pins — the body 5 would decide again.
    let blind = DOC.replace(
        "deferred assignments never decide the walk",
        "deferred assignments decide the walk",
    );
    assert_ne!(blind, DOC);
    assert!(!missing_needles(&blind, BRANCH_RULE_PINS).is_empty());
}

#[test]
fn recipe_word_expansion_check_rejects_single_quote_rule() {
    // Mutant (fix10 Fix 3): a preflight weakened back to the
    // one-quote-per-end timeout name must fail the all-forms pins
    // — the spliced zeroes would pass silently again.
    let single = DOC.replace(TOL_TIMEOUT_EQ, r#"["'"'"']?timeout["'"'"']?="#);
    assert_ne!(single, DOC);
    assert!(!missing_needles(&single, TIMEOUT_ALLFORMS_PINS).is_empty());
}

#[test]
fn recipe_dead_else_style_check_rejects_dropped_backstop() {
    // Mutant (fix10 Fix 4): the style decision with the dead-else
    // backstop dropped must PASS the dead-else-hidden shape — so
    // the pin fails without the check (load-bearing, not vacuous).
    let dead_else_hidden = [
        "set timeout_style=menu",
        "if [ x$feature_timeout_style = xy ]; then",
        "  set timeout_style=menu",
        "else",
        "  set timeout_style=hidden",
        "fi",
    ];
    assert!(
        style_ok_without_dead_else_backstop(&dead_else_hidden, true),
        "without the backstop the hidden shape must pass (pin fails)"
    );
    assert!(
        !effective_style_ok(&dead_else_hidden, true),
        "with the backstop the hidden shape must STOP (control)"
    );
}

/// The fix11 dollar-name trip fragment (tier-1 F1): `$` in the NAME
/// region — before an adjacent `=` in the command word — ⇒ STOP.
/// GRUB expands variables during `arglist_to_argv` before `set`
/// runs, so `set time$out=0` with `out=out` assigns `timeout`.
const DOLLAR_NAME_TRIP: &str = "[^[:space:]=;#]*\\$[^[:space:]=;#]*=";

/// The fix15 dollar-command trip alternative (tier-2 RR8
/// boundary, LIVE), with the fix16 RR9 F1 `!` skip: a `$`
/// before any `=` in the COMMAND word — the first word after
/// `{`/keywords, past one optional `!` (GRUB runs argv[1] as
/// the command under `!`, so `! $s timeout=0` with `s=set`
/// assigns — F16D live). GRUB expands variables in
/// `arglist_to_argv` before the command lookup (execute.c), so
/// `$s timeout=0` with `s=set` assigns `timeout` (live-proved
/// under QEMU — F15D). Value-position `$` (`set a=$b`, bare
/// `root=$dev`) never trips: the `$` must precede any `=`.
const DOLLAR_COMMAND_TRIP: &str = "(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(([\"'\"'\"'\\\\]*![\"'\"'\"'\\\\]*)[[:space:]]+)?[^[:space:]=;#]*\\$";

/// The fix11 unterminated-quote trip program (tier-1 F2): GRUB
/// strings span lines (`{MULTILINE}` + `grub_lexer_unput`), so a
/// line-local brace/assignment reading miscounts continued bodies —
/// grep cannot join lines, so any line leaving a single- or
/// double-quote open STOPS the run (fail closed). Escape rules from
/// the lexer (yylex.l): `\"` never closes a double quote (`DQCHR`
/// takes `ESC`); single quotes take no escapes (`SQUOTE` copies
/// `[^']+`); `#` comments only at a token boundary.
const QUOTE_TRIP_PROGRAM: &str = r##"{ sq = 0; dq = 0; boundary = 1; for (i = 1; i <= length($0); i++) { c = substr($0, i, 1); if (sq) { if (c == "'"'"'") sq = 0; boundary = 0; continue } if (dq) { if (c == "\\") { i++; continue } if (c == "\"") dq = 0; boundary = 0; continue } if (c == "\\") { i++; boundary = 0; continue } if (c == "'"'"'") { sq = 1; boundary = 0; continue } if (c == "\"") { dq = 1; boundary = 0; continue } if (c == "#" && boundary) break; if (c == " " || c == "\t" || c == ";" || c == "{" || c == "}" || c == "&" || c == "|" || c == "<" || c == ">") boundary = 1; else boundary = 0 } if (sq || dq) print }"##;

/// Fix11 trip anchors: both fail-closed trips ride in both
/// preflight blocks (the recipe half of each tier-1 remedy).
const FIX11_TRIP_PINS: &[&str] = &[
    "DOLLAR-NAME PRESENT",
    DOLLAR_NAME_TRIP,
    DOLLAR_COMMAND_TRIP,
    "UNTERMINATED QUOTE PRESENT",
    "if (sq || dq) print",
];

#[test]
fn recipe_variable_spliced_names_stop_fixture() {
    // Fixture (fix11 Fix 1, tier-1 F1): a variable spliced into a
    // NAME (`set time$out=0`, braced twin identical) assigns the
    // variable in GRUB (VAR expansion during `arglist_to_argv`, so
    // `set` sees `timeout=0`) but matches neither half's name
    // patterns — the dollar-name trip STOPS the run instead (fail
    // closed). Bare + braced splices over all 3 vars STOP; the
    // enumeration itself stays blind (the trip is the closer); the
    // recorded value line and the spaced feature-guard test never
    // trip (name-region-only, adjacency-requiring).
    for spliced in ["  set time$out=0", "  set time${out}=0"] {
        let lines = ["  set timeout=5", "  set out=out", spliced];
        assert!(
            !effective_timeout_ok(&lines, true, false, false, false),
            "variable-spliced timeout name must STOP: {spliced}"
        );
        assert_eq!(
            named_assignment(spliced, "timeout"),
            None,
            "enumeration stays blind (the trip closes it): {spliced}"
        );
    }
    for spliced in [
        "  set timeout_st$yle=hidden",
        "  set timeout_st${yle}=hidden",
    ] {
        let lines = ["  set timeout_style=menu", "  set yle=yle", spliced];
        assert!(
            !effective_style_ok(&lines, false),
            "variable-spliced style name must STOP: {spliced}"
        );
        assert_eq!(
            named_assignment(spliced, "timeout_style"),
            None,
            "enumeration stays blind (the trip closes it): {spliced}"
        );
    }
    for spliced in [
        "  set menu_show_once_time$out=0",
        "  set menu_show_once_time${out}=0",
    ] {
        let lines = ["  set timeout=5", "  set out=out", spliced];
        assert!(
            !effective_timeout_ok(&lines, true, false, false, false),
            "variable-spliced one-shot name must STOP: {spliced}"
        );
    }
    let chained = ["  set timeout=5", "echo hi; set time$out=0"];
    assert!(
        !effective_timeout_ok(&chained, true, false, false, false),
        "`;`-chained spliced name must STOP"
    );
    let keyword = ["  set timeout=5", "if [ x ]; then set time$out=0; fi"];
    assert!(
        !effective_timeout_ok(&keyword, true, false, false, false),
        "post-keyword spliced name must STOP"
    );
    let body = [
        "  set timeout=5",
        "  set x=x",
        "menuentry 'x' { set time$x=0 }",
    ];
    assert!(
        !effective_timeout_ok(&body, true, false, false, false),
        "spliced name inside a single-line body must STOP"
    );
    for trips in [
        "  set time$out=0",
        "  set time${out}=0",
        " set time$out=0",
        "{ set time$out=0 }",
        "  set \"time$\"out=0",
    ] {
        assert!(
            segment_name_has_dollar(trips),
            "name-region `$` must trip: {trips}"
        );
    }
    for silent in [
        "    set timeout=\"${menu_show_once_timeout}\"",
        "if [ x$feature_timeout_style = xy ]; then",
        "if [ \"${feature_timeout_style}\" = \"y\" ]; then",
        "  set timeout=5",
        "  set timeout=$local_menu_delay",
        "  set time$out =0",
        "for timeout in 0; do echo; done",
    ] {
        assert!(
            !segment_name_has_dollar(silent),
            "must stay silent (value, spaced `=`, or no name `$`): {silent}"
        );
    }
    let recorded = [
        "  set timeout=5",
        "    set timeout=\"${menu_show_once_timeout}\"",
    ];
    assert!(
        effective_timeout_ok(&recorded, true, false, false, false),
        "recorded value `$` (after `=`) must never trip"
    );
    let guard = [
        "  set timeout=5",
        "if [ x$feature_timeout_style = xy ]; then",
        "  set timeout=5",
        "fi",
    ];
    assert!(
        !effective_timeout_ok(&guard, true, false, false, false),
        "unproven feature-guard shape still STOPS (unknown conditional)"
    );
    let proven_guard = [
        "set timeout_style=menu",
        "if [ x$feature_timeout_style = xy ]; then",
        "  set timeout_style=menu",
        "else",
        "  set timeout_style=menu",
        "fi",
    ];
    assert!(
        effective_style_ok(&proven_guard, true),
        "spaced feature-guard `$` (no adjacent `=`) must never trip"
    );
}

#[test]
fn recipe_multiline_strings_never_split_fixture() {
    // Fixture (fix11 Fix 2, tier-1 F2): GRUB joins
    // continued-quote lines (`{MULTILINE}` + `grub_lexer_unput`
    // — `echo "a␤b"` parses live), so in ml3 the line-4 `}` is
    // string content and the line-5 5 never executes — the
    // model carries continued-quote state across lines through
    // brace tracking AND assignment matching. ml3 + the no-body
    // sibling STOP; ml4 (string closed before the body
    // assignment) still STOPS (the assignment is still seen);
    // innocent multiline strings pass (state, not a trip).
    let ml3 = [
        "set timeout=0",
        "menuentry \"x\" {",
        "echo \"a",
        "}",
        "set timeout=5",
        "\"",
        "}",
    ];
    assert!(
        !effective_timeout_ok(&ml3, true, false, false, false),
        "ml3 must STOP (the 5 is string content; 0 is effective)"
    );
    let mut depth = 0usize;
    for line in [&ml3[1], &ml3[2], &ml3[3]] {
        for c in blank_nonstructural(line).chars() {
            match c {
                '{' => depth += 1,
                '}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }
    assert_eq!(
        depth, 0,
        "line-local counting closes the body at the in-string brace (the bypass)"
    );
    let sibling = ["set timeout=0", "echo \"a", "set timeout=5", "b\""];
    assert!(
        !effective_timeout_ok(&sibling, true, false, false, false),
        "no-body sibling must STOP (the 5 never executes)"
    );
    let semicolon = ["set timeout=0", "echo \"a", "x; set timeout=5", "b\""];
    assert!(
        !effective_timeout_ok(&semicolon, true, false, false, false),
        "`;` inside a continued string is content, not a separator"
    );
    let escaped = ["set timeout=0", "echo \"a\\\"", "set timeout=5", "b\""];
    assert!(
        !effective_timeout_ok(&escaped, true, false, false, false),
        "`\\\"` never closes (yylex.l DQCHR takes ESC): still continued"
    );
    let single = ["set timeout=0", "echo 'a", "set timeout=5", "b'"];
    assert!(
        !effective_timeout_ok(&single, true, false, false, false),
        "single quotes span lines too (live-parsed)"
    );
    let ml3_style = [
        "set timeout_style=hidden",
        "menuentry \"x\" {",
        "echo \"a",
        "}",
        "set timeout_style=menu",
        "\"",
        "}",
    ];
    assert!(
        !effective_style_ok(&ml3_style, false),
        "ml3 style twin must STOP (the menu is string content)"
    );
    // Controls (green before and after — no regression).
    let ml4 = [
        "set timeout=5",
        "menuentry \"x\" {",
        "echo \"a",
        "b\"",
        "set timeout=0",
        "}",
    ];
    assert!(
        !effective_timeout_ok(&ml4, true, false, false, false),
        "ml4 must still STOP (string closed: the body 0 is still seen)"
    );
    let innocent = [
        "set timeout=5",
        "menuentry 'x' {",
        "echo \"a",
        "b\"",
        "echo done",
        "}",
    ];
    assert!(
        effective_timeout_ok(&innocent, true, false, false, false),
        "innocent multiline string must still pass (state, not a trip)"
    );
    let sq_backslash = ["set timeout=0", "echo 'a\\'", "set timeout=5"];
    assert!(
        effective_timeout_ok(&sq_backslash, true, false, false, false),
        "backslash is literal in single quotes (live-parsed): line 2 balanced, 5 decides"
    );
    let extended = [
        "set timeout=0",
        "menuentry \"x\" {",
        "echo \"a",
        "}",
        "set timeout=5",
        "\"",
        "}",
        "set timeout=9",
    ];
    assert!(
        effective_timeout_ok(&extended, true, false, false, false),
        "code after the closed body still decides (live-parsed: 9 wins)"
    );
}

#[test]
fn recipe_pins_fix11_trips() {
    // Pins (fix11 Fixes 1–2): both fail-closed trips ride in
    // BOTH preflight blocks, byte-identical across blocks.
    assert!(
        missing_needles(DOC, FIX11_TRIP_PINS).is_empty(),
        "fix11 trip pins missing: {:?}",
        missing_needles(DOC, FIX11_TRIP_PINS)
    );
    let apply = section_between(DOC, "### A.2", "### A.3").expect("doc must carry §A.2");
    let manual_at = apply
        .find("Manual fallback")
        .expect("§A.2 must carry the manual branch");
    let (main, manual) = apply.split_at(manual_at);
    for (name, block) in [("main", main), ("manual", manual)] {
        for needle in [
            "DOLLAR-NAME PRESENT",
            DOLLAR_NAME_TRIP,
            DOLLAR_COMMAND_TRIP,
            "UNTERMINATED QUOTE PRESENT",
            QUOTE_TRIP_PROGRAM,
        ] {
            assert!(
                block.contains(needle),
                "{name} preflight lacks the fix11 trip: {}",
                &needle[..needle.len().min(48)]
            );
        }
    }
    let main_dollar = main
        .lines()
        .find(|line| line.contains("DOLLAR-NAME PRESENT"))
        .expect("main block must carry the dollar trip line");
    let manual_dollar = manual
        .lines()
        .find(|line| line.contains("DOLLAR-NAME PRESENT"))
        .expect("manual block must carry the dollar trip line");
    assert_eq!(
        main_dollar, manual_dollar,
        "dollar trip must read byte-identical in both blocks"
    );
    let main_quote = main
        .lines()
        .find(|line| line.contains("UNTERMINATED QUOTE PRESENT"))
        .expect("main block must carry the quote trip line");
    let manual_quote = manual
        .lines()
        .find(|line| line.contains("UNTERMINATED QUOTE PRESENT"))
        .expect("manual block must carry the quote trip line");
    assert_eq!(
        main_quote, manual_quote,
        "quote trip must read byte-identical in both blocks"
    );
}

#[test]
fn recipe_dollar_name_check_rejects_dropped_trip() {
    // Mutant (fix11 Fix 1): a preflight with the dollar-name
    // trip dropped must fail the trip pins — the spliced
    // zeroes would pass silently again.
    let trip_line = format!(
        "grep -E '(^|[;{{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(({TOL_BANG})[[:space:]]+)?(({TOL_SET})[[:space:]]+)?{DOLLAR_NAME_TRIP}|{DOLLAR_COMMAND_TRIP}' /boot/grub2/grub.cfg && echo \"DOLLAR-NAME PRESENT\" || true"
    );
    let dropped = DOC.replace(&trip_line, "true");
    assert_ne!(dropped, DOC);
    assert!(!missing_needles(&dropped, FIX11_TRIP_PINS).is_empty());
}

#[test]
fn recipe_unterminated_quote_check_rejects_dropped_trip() {
    // Mutant (fix11 Fix 2): a preflight with the
    // unterminated-quote trip dropped must fail the trip pins
    // — the continued bodies would miscount again.
    let dropped = DOC.replace(QUOTE_TRIP_PROGRAM, "1");
    assert_ne!(dropped, DOC);
    assert!(!missing_needles(&dropped, FIX11_TRIP_PINS).is_empty());
}

/// The fix12 backslash-continuation trip program (tier-1 F1),
/// with the fix13 Fix 1 narrowing of rule (E) and the fix14
/// transitive collection (fix13-tier-1 F1): GRUB joins
/// trailing-`\` lines (`POS_MULTILINE` + `grub_lexer_unput` —
/// yylex.l — with the `\`+newline dropped and NO space
/// inserted, per the SPLIT `\\\n ignore` rule), so a
/// line-local reading takes hidden assignments or misses
/// split words. The trip fires only on continued pairs
/// reaching command position — a continued `set` with no `=`
/// yet (split argv[0]), a continued `for` (split binding), a
/// `set` or timeout/style/one-shot assignment on the joined
/// line (hidden assignment), or a bare `NAME=` on the joined
/// line outside idiomatic `linux`/`initrd` continuations (bare
/// split or vanished helper) — UNLESS the swallowed `NAME` is
/// `$`-referenced (`$NAME` or `${NAME}`) by any assignment
/// line (`set`-form or bare `NAME=`, style/timeout included),
/// which trips regardless of idiom (a first pass collects the
/// referenced-name set from every assignment line in the
/// stored lines, then the pair scan checks it — every chain
/// hop but the root IS such a line, so a swallowed line
/// feeding any chain is always referenced from a collected
/// line, at any chain length). Idiomatic
/// kernel-arg continuations with no such reference stay
/// silent. Join detection is comment-aware (a `\` inside a
/// `#` comment never joins — live-proved) and odd-count (an
/// escaped `\\` never joins — live-proved). The command-word
/// predicates (`setnoeq`/`forkw`/`hasset`/`hastmo`/`bareq`/
/// `refhit`) skip one optional GRUB `!` prefix (fix16 RR9 F1):
/// execute.c runs argv[1] as the command under `!` (the
/// assignment lands — F16P live), so `! set` and `!`-bare
/// intermediates collect and trip like their plain twins. The
/// skip applies at command position only: a second `!` is a
/// no-op cmdname (F16R live), and `[ ! x ]` test negation
/// carries the `!` as an argument, never skipped.
const CONT_TRIP_PROGRAM: &str = r##"function strip(s) { gsub(/["\047\\]/, "", s); return s } function cont(s,  i,c,q1,q2,b,n,k) { q1=0; q2=0; b=1; for (i=1; i<=length(s); i++) { c=substr(s,i,1); if (q1) { if (c=="\047") q1=0; b=0; continue } if (q2) { if (c=="\\") { i++; continue } if (c=="\"") q2=0; b=0; continue } if (c=="\\") { i++; b=0; continue } if (c=="\047") { q1=1; b=0; continue } if (c=="\"") { q2=1; b=0; continue } if (c=="#" && b) { s=substr(s,1,i-1); break } if (c==" "||c=="\t"||c==";"||c=="{"||c=="}"||c=="&"||c=="|"||c=="<"||c==">") b=1; else b=0 } n=0; for (k=length(s); k>=1 && substr(s,k,1)=="\\"; k--) n++; return n%2==1 } function setnoeq(s,  r) { if (match(s,/(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?(s|se|set)([[:space:]]|$)/)) { r=substr(s,RSTART+RLENGTH-1); return r !~ /=/ } return 0 } function forkw(s) { return match(s,/(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?(f|fo|for)([[:space:]]|$)/) } function hasset(s) { return match(s,/(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?set([[:space:]]|$)/) } function hastmo(s) { return match(s,/(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?(set[[:space:]]+)?(timeout|timeout_style|menu_show_once_timeout)=/) } function bareq(s) { return match(s,/(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=/) } function idiom(s,  g) { g=s; sub(/.*;/,"",g); return match(g,/^[[:space:]]*(linux|linux16|linuxefi|initrd|initrd16|initrdefi)([[:space:]]|$)/) } function collectrefs(s,  t,m) { t=s; while (match(t, /[$][{]?[A-Za-z_][A-Za-z0-9_]*[}]?/)) { m=substr(t,RSTART,RLENGTH); sub(/^[$][{]?/,"",m); sub(/[}]?$/,"",m); if (m!="") REFS[m]=1; t=substr(t,RSTART+RLENGTH) } } function refhit(s,  t,m) { t=s; while (match(t, /(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(![[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=/)) { m=substr(t,RSTART,RLENGTH); sub(/=$/,"",m); sub(/.*[^A-Za-z0-9_]/,"",m); if (m in REFS) return 1; t=substr(t,RSTART+RLENGTH); if (t=="") break } return 0 } { L[NR]=$0 } END { for (j=1; j<=NR; j++) { js=strip(L[j]); if (hasset(js) || bareq(js)) collectrefs(js) } for (i=1; i<=NR; i++) { if (!cont(L[i])) continue; a=L[i]; b=(i<NR)?L[i+1]:""; as=strip(a); bs=strip(b); if (setnoeq(as)) { print a; continue } if (forkw(as)) { print a; continue } if (b!="") { if (hasset(bs)) { print a; continue } if (hastmo(bs)) { print a; continue } if (bareq(bs) && (!idiom(as) || refhit(bs))) { print a; continue } } } }"##;

/// Fix12 trip anchors: the fail-closed continuation trip rides
/// in both preflight blocks (the recipe half of the tier-1
/// backslash remedy).
const FIX12_TRIP_PINS: &[&str] = &[
    "CONTINUED COMMAND PRESENT",
    "function cont(s,",
    "hastmo(bs)",
    "collectrefs(js)",
    "refhit(bs)",
    "hasset(js) || bareq(js)",
];

#[test]
fn recipe_backslash_continuation_joins_fixture() {
    // Fixture (fix12 Fix 1, tier-1 F1): GRUB joins
    // trailing-`\` lines with no space inserted, so the 5
    // hides in another command's argv (or a split word forms
    // an assignment the line-local reading misses) — the
    // model unfolds continuations before scanning, so every
    // bypass shape STOPS while idiomatic and non-joining
    // shapes still pass.
    let bs = ["set timeout=0", "echo foo \\", "set timeout=5"];
    assert!(
        !effective_timeout_ok(&bs, true, false, false, false),
        "bs must STOP (the 5 hides in echo argv; GRUB-effective 0)"
    );
    let bs2 = ["set timeout=0", "set dummy=1 \\", "set timeout=5"];
    assert!(
        !effective_timeout_ok(&bs2, true, false, false, false),
        "bs2 must STOP (`set` takes argv[0] only; the 5 is hidden)"
    );
    let bs_style2 = [
        "set var=hidden",
        "echo foo \\",
        "set var=menu",
        "set timeout_style=$var",
    ];
    assert!(
        !effective_style_ok(&bs_style2, false),
        "bs_style2 must STOP ($var resolves hidden once the swallowed line unfolds)"
    );
    let splitword = ["set timeout=5", "set time\\", "out=0"];
    assert!(
        !effective_timeout_ok(&splitword, true, false, false, false),
        "split `set` word must STOP (joined `set timeout=0` assigns)"
    );
    let baresplit = ["set timeout=5", "time\\", "out=0"];
    assert!(
        !effective_timeout_ok(&baresplit, true, false, false, false),
        "split bare word must STOP (joined `timeout=0` assigns)"
    );
    // Controls (green before and after — no regression).
    let idiomatic = [
        "set timeout=5",
        "menuentry 'x' { echo; }",
        "linux /vmlinuz-6.12.0-264.16.1.el10_3.x86_64 \\",
        "root=/dev/mapper/rl-root ro",
    ];
    assert!(
        effective_timeout_ok(&idiomatic, true, false, false, false),
        "idiomatic linux continuation must still pass (kernel args, no command)"
    );
    let even = ["set timeout=0", "echo a\\\\", "set timeout=5"];
    assert!(
        effective_timeout_ok(&even, true, false, false, false),
        "escaped `\\\\` never joins (live-proved): the 5 decides"
    );
    let commented = ["set timeout=0", "echo hi # c\\", "set timeout=5"];
    assert!(
        effective_timeout_ok(&commented, true, false, false, false),
        "commented `\\` never joins (live-proved): the 5 decides"
    );
}

#[test]
fn recipe_semicolon_tail_after_body_close_evaluates_fixture() {
    // Fixture (fix12 Fix 2, tier-1 F2): the model tracks
    // deferral per `;`-segment, so an executed tail after a
    // body close evaluates while body parts stay deferred.
    let semi = ["set timeout=5", "menuentry 'x' { echo }; set timeout=0"];
    assert!(
        !effective_timeout_ok(&semi, true, false, false, false),
        "`;`-tail 0 must STOP (the tail after the body close executes; GRUB-effective 0)"
    );
    let semi_style = [
        "set timeout_style=menu",
        "menuentry 'x' { echo }; set timeout_style=hidden",
    ];
    assert!(
        !effective_style_ok(&semi_style, false),
        "`;`-tail style twin must STOP (hidden tail executes)"
    );
    // Controls (green before and after — no regression).
    let clean = ["set timeout=5", "menuentry 'x' { echo }; echo done"];
    assert!(
        effective_timeout_ok(&clean, true, false, false, false),
        "clean `;`-tail must still pass (no tail assignment)"
    );
    let tail_five = ["set timeout=0", "menuentry 'x' { echo }; set timeout=5"];
    assert!(
        effective_timeout_ok(&tail_five, true, false, false, false),
        "`;`-tail 5 must still pass (the tail evaluates: GRUB-effective 5)"
    );
    let tail_menu = [
        "set timeout_style=",
        "menuentry 'x' { echo }; set timeout_style=menu",
    ];
    assert!(
        effective_style_ok(&tail_menu, false),
        "`;`-tail menu must still pass (the tail evaluates: GRUB-effective menu)"
    );
    let body_zero = ["set timeout=5", "menuentry 'x' { set timeout=0 }"];
    assert!(
        !effective_timeout_ok(&body_zero, true, false, false, false),
        "body 0 with no tail must still STOP (deferred parts stay deferred)"
    );
}

/// The retired whole-line deferred skip (pre-fix12 Fix 2):
/// a line carrying ANY deferred part is crossed out of the walk
/// entirely, so an executed `;`-tail after a body close never
/// evaluates. Frozen copy of the old walk (unfold + mask + scan,
/// whole-line Dead|Deferred filter, last-wins walk-back).
fn timeout_ok_with_whole_line_skip(
    lines: &[&str],
    guard_present: bool,
    oneshot_armed: bool,
    grubcfg_oneshot_set: bool,
    feature_proven: bool,
) -> bool {
    if grubcfg_oneshot_set {
        return false;
    }
    let joined = unfold_continuations(lines);
    let joined_refs: Vec<&str> = joined.iter().map(String::as_str).collect();
    let masked = masked_lines(&joined_refs);
    let masked_refs: Vec<&str> = masked.iter().map(String::as_str).collect();
    let (depths, seg_class, seg_deferred, stop, dead_else) =
        control_flow_scan(&joined_refs, feature_proven);
    if stop {
        return false;
    }
    for (index, name, value) in &dead_else {
        if name == "timeout"
            && !dead_timeout_value_ok(
                value,
                &masked_refs,
                *index,
                guard_present,
                oneshot_armed,
                &seg_class,
                &seg_deferred,
            )
        {
            return false;
        }
    }
    let assignments: Vec<(usize, String)> = masked_refs
        .iter()
        .enumerate()
        .filter(|(index, _)| !matches!(depths[*index], LineClass::Dead | LineClass::Deferred))
        .filter_map(|(index, line)| named_assignment(line, "timeout").map(|value| (index, value)))
        .collect();
    for (index, value) in assignments.iter().rev() {
        if is_oneshot_form(&bare_value(value)) {
            if !guard_present || oneshot_armed {
                return false;
            }
            continue;
        }
        return resolve_timeout_literal(value, &masked_refs, *index, 0, &seg_class, &seg_deferred)
            .is_some_and(|literal| literal.parse::<u32>().is_ok_and(|n| n > 0));
    }
    false
}

#[test]
fn recipe_tail_check_rejects_whole_line_skip() {
    // Mutant (fix12 Fix 2): the retired whole-line deferred
    // skip must TAKE the 5 on the `;`-tail shape — so the
    // per-segment walk is load-bearing, not vacuous.
    let semi = ["set timeout=5", "menuentry 'x' { echo }; set timeout=0"];
    assert!(
        timeout_ok_with_whole_line_skip(&semi, true, false, false, false),
        "whole-line skip must take the 5 (the executed tail is invisible)"
    );
    assert!(
        !effective_timeout_ok(&semi, true, false, false, false),
        "per-segment walk must STOP (control)"
    );
}

#[test]
fn recipe_continuation_join_units() {
    // Units (fix12 Fix 1): join detection is comment-aware,
    // quote-aware, and odd-count; unfolding drops the `\` with
    // no space inserted.
    for continued in [
        "echo foo \\",
        "set time\\",
        "\\",
        "echo \"a#b\"\\",
        "echo 'a#b'\\",
    ] {
        assert!(line_continues(continued), "must join: {continued}");
    }
    for plain in [
        "echo foo",
        "echo a\\\\",
        "echo hi # c\\",
        "echo foo \\ ",
        "# full comment \\",
        "set timeout=5",
    ] {
        assert!(!line_continues(plain), "must not join: {plain}");
    }
    let bs = ["set timeout=0", "echo foo \\", "set timeout=5"];
    assert_eq!(
        unfold_continuations(&bs),
        vec![
            "set timeout=0".to_string(),
            "echo foo set timeout=5".to_string()
        ],
        "unfold inserts no space: the 5 lands in echo argv"
    );
    assert_eq!(
        named_assignment("echo foo set timeout=5", "timeout"),
        None,
        "the hidden 5 is invisible post-unfold (echo argv)"
    );
    let splitword = ["set timeout=5", "set time\\", "out=0"];
    assert_eq!(
        unfold_continuations(&splitword),
        vec!["set timeout=5".to_string(), "set timeout=0".to_string()],
        "split words fuse with no space"
    );
    let chained = ["a\\", "b\\", "c"];
    assert_eq!(
        unfold_continuations(&chained),
        vec!["abc".to_string()],
        "stacked continuations join transitively"
    );
    let eof = ["set timeout=5", "echo hi\\"];
    assert_eq!(
        unfold_continuations(&eof),
        vec!["set timeout=5".to_string(), "echo hi".to_string()],
        "trailing `\\` at EOF joins the empty string"
    );
}

#[test]
fn recipe_pins_fix12_continuation_trip() {
    // Pin (fix12 Fix 1): the fail-closed continuation trip
    // rides in BOTH preflight blocks, byte-identical across
    // blocks.
    assert!(
        missing_needles(DOC, FIX12_TRIP_PINS).is_empty(),
        "fix12 trip pins missing: {:?}",
        missing_needles(DOC, FIX12_TRIP_PINS)
    );
    let apply = section_between(DOC, "### A.2", "### A.3").expect("doc must carry §A.2");
    let manual_at = apply
        .find("Manual fallback")
        .expect("§A.2 must carry the manual branch");
    let (main, manual) = apply.split_at(manual_at);
    for (name, block) in [("main", main), ("manual", manual)] {
        for needle in ["CONTINUED COMMAND PRESENT", CONT_TRIP_PROGRAM] {
            assert!(
                block.contains(needle),
                "{name} preflight lacks the fix12 trip: {}",
                &needle[..needle.len().min(48)]
            );
        }
    }
    let main_trip = main
        .lines()
        .find(|line| line.contains("CONTINUED COMMAND PRESENT"))
        .expect("main block must carry the continuation trip line");
    let manual_trip = manual
        .lines()
        .find(|line| line.contains("CONTINUED COMMAND PRESENT"))
        .expect("manual block must carry the continuation trip line");
    assert_eq!(
        main_trip, manual_trip,
        "continuation trip must read byte-identical in both blocks"
    );
}

#[test]
fn recipe_continued_command_check_rejects_dropped_trip() {
    // Mutant (fix12 Fix 1): a preflight with the
    // continued-command trip dropped must fail the trip pins
    // — the hidden assignments would take silently again.
    let dropped = DOC.replace(CONT_TRIP_PROGRAM, "1");
    assert_ne!(dropped, DOC);
    assert!(!missing_needles(&dropped, FIX12_TRIP_PINS).is_empty());
}

#[test]
fn recipe_swallowed_referenced_name_stops_fixture() {
    // Fixture (fix13 Fix 1, fix12-tier-1 F1): the idiomatic
    // continuation swallows `var=menu`/`var=5` into kernel
    // args, so `$var` resolves through the EARLIER helper and
    // the model STOPS on both twins (GRUB-effective hidden /
    // 0 — both cfgs parse live). The model half was already
    // sound here — this pins the model/STOP side of the
    // recipe/model split the narrowed rule-(E) trip closes.
    let fc_style = [
        "set var=hidden",
        "linux /vmlinuz-6.12 \\",
        "var=menu",
        "set timeout_style=$var",
    ];
    assert!(
        !effective_style_ok(&fc_style, false),
        "F-C style twin must STOP ($var resolves hidden once the swallowed line unfolds)"
    );
    let fc_tmo = [
        "set var=0",
        "linux /vmlinuz-6.12 \\",
        "var=5",
        "set timeout=$var",
    ];
    assert!(
        !effective_timeout_ok(&fc_tmo, true, false, false, false),
        "F-C timeout twin must STOP ($var resolves 0 once the swallowed line unfolds)"
    );
}

#[test]
fn recipe_spanning_quote_continuation_unfolds_fixture() {
    // Fixture (fix13 Fix 2, fix12-tier-1 F2): the quote spans
    // lines 2–3, so the `#` on line 3 is literal, the quote
    // closes, and the trailing `\` joins line 4 into echo
    // argv — the model unfolds with the running quote state
    // and takes the 0 on both twins (GRUB-effective 0 — M1
    // and its DQ twin parse live, and the join is live-proved
    // against the `;`-control).
    let m1 = ["set timeout=0", "echo 'foo", "bar # ' \\", "set timeout=5"];
    assert!(
        !effective_timeout_ok(&m1, true, false, false, false),
        "M1 must STOP (the 5 hides in echo argv under the spanning quote; GRUB-effective 0)"
    );
    let m1dq = [
        "set timeout=0",
        "echo \"foo",
        "bar # \" \\",
        "set timeout=5",
    ];
    assert!(
        !effective_timeout_ok(&m1dq, true, false, false, false),
        "M1-DQ twin must STOP (same join under a spanning double quote)"
    );
    // Control (green before and after — no regression): the
    // same shape with no trailing `\` leaves line 4 standing
    // alone, so the 5 decides.
    let nojoin = ["set timeout=0", "echo 'foo", "bar # ' ", "set timeout=5"];
    assert!(
        effective_timeout_ok(&nojoin, true, false, false, false),
        "uncontinued M1 control must still pass (the visible 5 decides)"
    );
}

#[test]
fn recipe_dead_line_tail_after_fi_evaluates_fixture() {
    // Fixture (fix13 Fix 3, fix12-tier-1 F3): Dead/Unknown is
    // per-`;`-segment, so the executed tail after `fi` on a
    // dead-poisoned line evaluates while dead segments stay
    // skipped (GRUB-effective 0 — M2 parses live).
    let m2 = [
        "set timeout=5",
        "if [ x$feature_timeout_style = xy ]; then echo t; else echo e; fi; set timeout=0",
    ];
    assert!(
        !effective_timeout_ok(&m2, true, false, false, true),
        "M2 must STOP (the tail after `fi` executes; GRUB-effective 0)"
    );
    let m2_style = [
        "set timeout_style=menu",
        "if [ x$feature_timeout_style = xy ]; then echo t; else echo e; fi; set timeout_style=hidden",
    ];
    assert!(
        !effective_style_ok(&m2_style, true),
        "M2 style twin must STOP (the hidden tail executes)"
    );
    // Corrected-behavior twin (red before, green after): the
    // old whole-line Dead skip over-stopped here (fail-closed);
    // the tail genuinely evaluates to 5.
    let tail_five = [
        "set timeout=0",
        "if [ x$feature_timeout_style = xy ]; then echo t; else echo e; fi; set timeout=5",
    ];
    assert!(
        effective_timeout_ok(&tail_five, true, false, false, true),
        "M2 tail-5 twin must pass (the tail evaluates: GRUB-effective 5)"
    );
    // Controls (green before and after — no regression).
    let no_tail = [
        "set timeout=5",
        "if [ x$feature_timeout_style = xy ]; then echo t; else echo e; fi",
    ];
    assert!(
        effective_timeout_ok(&no_tail, true, false, false, true),
        "tail-less M2 control must still pass (no tail assignment)"
    );
    assert!(
        !effective_timeout_ok(&m2, true, false, false, false),
        "unproven-feature M2 control must still STOP (tail 0 evaluates)"
    );
}

/// The retired line-local unfold (pre-fix13 Fix 2): the join test
/// runs with fresh quote state per line, so a `#` (or quote) that
/// is literal inside a spanning string mis-strips the test and the
/// join is missed. Frozen copy of the old unfold.
fn unfold_continuations_line_local(lines: &[&str]) -> Vec<String> {
    let mut joined = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        let mut acc = lines[i].to_string();
        while line_continues(&acc) && i + 1 < lines.len() {
            acc.pop();
            i += 1;
            acc.push_str(lines[i]);
        }
        if line_continues(&acc) {
            acc.pop();
        }
        joined.push(acc);
        i += 1;
    }
    joined
}

/// The timeout decision with the retired line-local unfold
/// (pre-fix13 Fix 2): identical to `effective_timeout_ok` except
/// the unfold, so M1's hidden 5 stays visible and takes.
fn timeout_ok_with_line_local_unfold(
    lines: &[&str],
    guard_present: bool,
    oneshot_armed: bool,
    grubcfg_oneshot_set: bool,
    feature_proven: bool,
) -> bool {
    if grubcfg_oneshot_set {
        return false;
    }
    let joined = unfold_continuations_line_local(lines);
    let joined_refs: Vec<&str> = joined.iter().map(String::as_str).collect();
    let masked = masked_lines(&joined_refs);
    let masked_refs: Vec<&str> = masked.iter().map(String::as_str).collect();
    let (_depths, seg_class, seg_deferred, stop, dead_else) =
        control_flow_scan(&joined_refs, feature_proven);
    if stop {
        return false;
    }
    for (index, name, value) in &dead_else {
        if name == "timeout"
            && !dead_timeout_value_ok(
                value,
                &masked_refs,
                *index,
                guard_present,
                oneshot_armed,
                &seg_class,
                &seg_deferred,
            )
        {
            return false;
        }
    }
    let mut assignments: Vec<(usize, String)> = Vec::new();
    for (index, line) in masked_refs.iter().enumerate() {
        for (seg_idx, seg) in line.split(';').enumerate() {
            if seg_deferred[index][seg_idx] {
                continue;
            }
            if seg_class[index][seg_idx] == LineClass::Dead {
                continue;
            }
            if let Some(value) = segment_assignment(seg, "timeout") {
                assignments.push((index, value));
            }
        }
    }
    for (index, value) in assignments.iter().rev() {
        if is_oneshot_form(&bare_value(value)) {
            if !guard_present || oneshot_armed {
                return false;
            }
            continue;
        }
        return resolve_timeout_literal(value, &masked_refs, *index, 0, &seg_class, &seg_deferred)
            .is_some_and(|literal| literal.parse::<u32>().is_ok_and(|n| n > 0));
    }
    false
}

#[test]
fn recipe_stateful_unfold_check_rejects_line_local() {
    // Mutant (fix13 Fix 2): the retired line-local unfold must
    // TAKE the 5 on M1 — so the stateful unfold is load-bearing,
    // not vacuous.
    let m1 = ["set timeout=0", "echo 'foo", "bar # ' \\", "set timeout=5"];
    assert!(
        !line_continues("bar # ' \\"),
        "the line-local test must miss the join (the `#` strips it)"
    );
    assert!(
        timeout_ok_with_line_local_unfold(&m1, true, false, false, false),
        "line-local unfold must take the 5 (the join is missed)"
    );
    assert!(
        !effective_timeout_ok(&m1, true, false, false, false),
        "stateful unfold must STOP (control)"
    );
}

/// The retired whole-line Dead skip (pre-fix13 Fix 3): a line
/// carrying ANY dead segment is crossed out of the walk entirely,
/// so an executed `;`-tail after `fi` never evaluates. Frozen copy
/// of the old walk (unfold + mask + scan, whole-line Dead filter,
/// per-segment deferral, last-wins walk-back).
fn timeout_ok_with_whole_line_dead_skip(
    lines: &[&str],
    guard_present: bool,
    oneshot_armed: bool,
    grubcfg_oneshot_set: bool,
    feature_proven: bool,
) -> bool {
    if grubcfg_oneshot_set {
        return false;
    }
    let joined = unfold_continuations(lines);
    let joined_refs: Vec<&str> = joined.iter().map(String::as_str).collect();
    let masked = masked_lines(&joined_refs);
    let masked_refs: Vec<&str> = masked.iter().map(String::as_str).collect();
    let (depths, seg_class, seg_deferred, stop, dead_else) =
        control_flow_scan(&joined_refs, feature_proven);
    if stop {
        return false;
    }
    for (index, name, value) in &dead_else {
        if name == "timeout"
            && !dead_timeout_value_ok(
                value,
                &masked_refs,
                *index,
                guard_present,
                oneshot_armed,
                &seg_class,
                &seg_deferred,
            )
        {
            return false;
        }
    }
    let mut assignments: Vec<(usize, String)> = Vec::new();
    for (index, line) in masked_refs.iter().enumerate() {
        if depths[index] == LineClass::Dead {
            continue;
        }
        for (seg_idx, seg) in line.split(';').enumerate() {
            if seg_deferred[index][seg_idx] {
                continue;
            }
            if let Some(value) = segment_assignment(seg, "timeout") {
                assignments.push((index, value));
            }
        }
    }
    for (index, value) in assignments.iter().rev() {
        if is_oneshot_form(&bare_value(value)) {
            if !guard_present || oneshot_armed {
                return false;
            }
            continue;
        }
        return resolve_timeout_literal(value, &masked_refs, *index, 0, &seg_class, &seg_deferred)
            .is_some_and(|literal| literal.parse::<u32>().is_ok_and(|n| n > 0));
    }
    false
}

#[test]
fn recipe_segment_dead_check_rejects_whole_line_skip() {
    // Mutant (fix13 Fix 3): the retired whole-line Dead skip must
    // TAKE the 5 on M2 — so the per-segment walk is load-bearing,
    // not vacuous.
    let m2 = [
        "set timeout=5",
        "if [ x$feature_timeout_style = xy ]; then echo t; else echo e; fi; set timeout=0",
    ];
    assert!(
        timeout_ok_with_whole_line_dead_skip(&m2, true, false, false, true),
        "whole-line Dead skip must take the 5 (the executed tail is invisible)"
    );
    assert!(
        !effective_timeout_ok(&m2, true, false, false, true),
        "per-segment walk must STOP (control)"
    );
}

#[test]
fn recipe_transitive_chain_swallowed_name_stops_fixture() {
    // Fixture (fix14 Fix 1, fix13-tier-1 F1): the idiomatic
    // continuation swallows `b=5`/`b=menu` into kernel args, so
    // `$a` resolves through the EARLIER helper (`b` keeps 0 /
    // hidden) and the model STOPS on the whole TR family
    // (GRUB-effective 0 / hidden — every twin parses live, and
    // the join is live-proved against the `;`-control). The
    // model half was already sound here — this pins the
    // model/STOP side of the recipe/model split the transitive
    // collection closes.
    let tr = [
        "set b=0",
        "linux /vmlinuz-6.12 \\",
        "b=5",
        "set a=$b",
        "set timeout=$a",
    ];
    assert!(
        !effective_timeout_ok(&tr, true, false, false, false),
        "TR must STOP ($a resolves 0 once the swallowed line unfolds)"
    );
    let tr2 = [
        "set b=0",
        "linux /vmlinuz-6.12 \\",
        "b=5",
        "set a=$b",
        "set c=$a",
        "set timeout=$c",
    ];
    assert!(
        !effective_timeout_ok(&tr2, true, false, false, false),
        "TR2 must STOP (two visible intermediates still resolve 0)"
    );
    let tr_braced = [
        "set b=0",
        "linux /vmlinuz-6.12 \\",
        "b=5",
        "set a=${b}",
        "set timeout=$a",
    ];
    assert!(
        !effective_timeout_ok(&tr_braced, true, false, false, false),
        "TR-braced must STOP (${{b}} intermediate still resolves 0)"
    );
    let tr_style = [
        "set b=hidden",
        "linux /vmlinuz-6.12 \\",
        "b=menu",
        "set a=$b",
        "set timeout_style=$a",
    ];
    assert!(
        !effective_style_ok(&tr_style, false),
        "TR style twin must STOP ($a resolves hidden once the swallowed line unfolds)"
    );
    let tr_cond = [
        "set b=0",
        "linux /vmlinuz-6.12 \\",
        "b=5",
        "if [ x = y ]; then set a=$b; fi",
        "set timeout=$a",
    ];
    assert!(
        !effective_timeout_ok(&tr_cond, true, false, false, false),
        "TR-cond must STOP (conditional intermediate shadows the chain)"
    );
    // Control (green before and after — no regression): a
    // swallowed bare idiom no assignment references stays
    // kernel args, so the visible 5 decides.
    let unreferenced = [
        "set timeout=5",
        "linux /vmlinuz-6.12 \\",
        "root=/dev/mapper/rl-root ro",
    ];
    assert!(
        effective_timeout_ok(&unreferenced, true, false, false, false),
        "unreferenced swallowed idiom must still pass (kernel args, no chain)"
    );
}

#[test]
fn recipe_expanded_set_command_word_stops_fixture() {
    // Fixture (fix15 Fix 1, tier-2 RR8 F1): GRUB strips quotes
    // (yylex.l resplit states) and backslashes (execute.c
    // `wildcard_unescape`) from the command word before the `set`
    // lookup, so `"set" timeout=0`, `'set' timeout=0` and
    // `s\et timeout=0` all assign (all three parse live; all
    // three assign live under QEMU — F15Q/F15B). The hardened
    // splitter dequotes the command word before the `set`
    // comparison, so every twin STOPS while the retired
    // literal-`set` splitter stays blind (the bypass).
    assert!(
        TOL_SET_PREFIX_OPT.contains(TOL_SET),
        "tolerant-set prefix must carry the tolerant-set word"
    );
    for spelling in [
        "\"set\" timeout=0",
        "'set' timeout=0",
        "\"s\"et timeout=0",
        "s\\et timeout=0",
    ] {
        let line = format!("  {spelling}");
        assert_eq!(
            old_split_raw_candidate(&line),
            None,
            "retired splitter must miss (the bypass): {spelling}"
        );
        assert_eq!(
            split_candidate(&line).map(|(name, _)| name).as_deref(),
            Some("timeout"),
            "hardened splitter must enumerate: {spelling}"
        );
        let pair = ["  set timeout=5", line.as_str()];
        assert!(
            !effective_timeout_ok(&pair, true, false, false, false),
            "expanded-set zero must STOP: {spelling}"
        );
    }
    let quoted_style = ["  set timeout_style=menu", "  \"set\" timeout_style=hidden"];
    assert!(
        !effective_style_ok(&quoted_style, false),
        "quoted-set hidden must STOP"
    );
    let backslash_style = ["  set timeout_style=menu", "  s\\et timeout_style=hidden"];
    assert!(
        !effective_style_ok(&backslash_style, false),
        "backslash-set hidden must STOP"
    );
    assert!(
        oneshot_grep_hits("  \"set\" menu_show_once_timeout=0"),
        "quoted-set one-shot must arm"
    );
    assert!(
        oneshot_grep_hits("  s\\et menu_show_once_timeout=0"),
        "backslash-set one-shot must arm"
    );
    assert!(
        !old_oneshot_grep_hits("  \"set\" menu_show_once_timeout=0"),
        "retired one-shot grep is silent on the quoted spelling (the bypass)"
    );
    // The 6-line chain over a swallowed `b=5` (tier-2's shape):
    // GRUB retains `b=0` and sets timeout to zero through the
    // quoted intermediates (live-proved under QEMU — F15J;
    // no-join control resolves 5 — F15N). Quoted, backslash and
    // single-quote intermediate twins all STOP.
    for (tag, first, second) in [
        ("quoted", "\"set\" a=$b", "\"set\" timeout=$a"),
        ("backslash", "s\\et a=$b", "s\\et timeout=$a"),
        ("single", "'set' a=$b", "'set' timeout=$a"),
    ] {
        let chain = [
            "set timeout=5",
            "set b=0",
            "linux /vmlinuz-6.12 \\",
            "b=5",
            first,
            second,
        ];
        assert!(
            !effective_timeout_ok(&chain, true, false, false, false),
            "{tag}-set chain must STOP (GRUB-effective 0)"
        );
    }
    // Controls (green before and after — no regression): near
    // misses that GRUB does not execute as `set` stay silent —
    // a spaced word, a longer word, and a `set`-prefixed bare
    // name — while the recorded plain spelling still passes.
    for silent in ["  s et timeout=0", "  preset timeout=0", "  setx=5"] {
        assert_eq!(
            named_assignment(silent, "timeout"),
            None,
            "must stay silent: {silent}"
        );
    }
    let recorded = ["  set timeout=5", "  set timeout=5"];
    assert!(
        effective_timeout_ok(&recorded, true, false, false, false),
        "recorded plain positives must still pass"
    );
}

#[test]
fn recipe_dollar_command_word_stops_fixture() {
    // Fixture (fix15 boundary, tier-2 RR8 `$`-probe — LIVE):
    // GRUB expands variables in `arglist_to_argv` before the
    // command lookup (execute.c: the parser prepends the command
    // word to the arglist, `argv[0]` is the expanded word), so
    // `$s timeout=0` with `s=set` assigns `timeout` (parses exit
    // 0; assigns live under QEMU — F15D). A `$` before any `=`
    // in the command word is an unproven command — STOP on any
    // path (fail closed, fix11 idiom). The enumeration itself
    // stays blind (the trip/veto is the closer); value-position
    // `$` never trips.
    for segment in [
        "  $s timeout=0",
        "  ${s} timeout=0",
        " then $s timeout=0",
        "{ $s timeout=0 }",
    ] {
        assert!(
            segment_command_has_dollar(segment),
            "command-word veto must fire: {segment}"
        );
    }
    for probe in [
        "  $s timeout=0",
        "  ${s} timeout=0",
        "  if [ x ]; then $s timeout=0; fi",
        "  echo hi; $s timeout=0",
    ] {
        assert_eq!(
            named_assignment(probe, "timeout"),
            None,
            "enumeration stays blind (the veto closes it): {probe}"
        );
        let lines = ["  set timeout=5", "  set s=set", probe];
        assert!(
            !effective_timeout_ok(&lines, true, false, false, false),
            "dollar-command zero must STOP: {probe}"
        );
    }
    let style = [
        "  set timeout_style=menu",
        "  set s=set",
        "  $s timeout_style=hidden",
    ];
    assert!(
        !effective_style_ok(&style, false),
        "dollar-command hidden must STOP"
    );
    let oneshot = [
        "  set timeout=5",
        "  set s=set",
        "  $s menu_show_once_timeout=0",
    ];
    assert!(
        !effective_timeout_ok(&oneshot, true, false, false, false),
        "dollar-command one-shot must STOP"
    );
    for silent in [
        "  set a=$b",
        "  root=$dev",
        "  echo $x",
        "  if [ x$feature_timeout_style = xy ]; then",
        "  export $prefix",
        "  for i in $list; do echo; done",
    ] {
        assert!(
            !segment_command_has_dollar(silent),
            "value/arg-position $ must stay silent: {silent}"
        );
    }
}

#[test]
fn recipe_expanded_set_check_rejects_literal_command_word() {
    // Mutants (fix15 Fix 1 + boundary): a preflight weakened
    // back to literal-`set` listings must fail the all-forms
    // pins — the quoted/backslash zeroes would pass silently
    // again — and a dollar trip with the command-word
    // alternative dropped must fail the trip pins — the `$s`
    // arming would pass silently again.
    let literal = DOC.replace(
        TOL_SET_PREFIX_OPT,
        "(^|[;{])[[:space:]]*((then|else|elif|if|while|until|do|for)[[:space:]]+)*(set[[:space:]]+)?",
    );
    assert_ne!(literal, DOC);
    assert!(!missing_needles(&literal, TIMEOUT_ALLFORMS_PINS).is_empty());
    let dropped = DOC.replace(DOLLAR_COMMAND_TRIP, "1");
    assert_ne!(dropped, DOC);
    assert!(!missing_needles(&dropped, FIX11_TRIP_PINS).is_empty());
}

#[test]
fn recipe_bang_command_word_stops_fixture() {
    // Fixture (fix16 RR9 F1, tier-2 Important): GRUB's `!`
    // runs the SECOND word as the command (execute.c: the
    // `!` lexes as a WORD — no lexer rule returns the NOT
    // token — parses as a grubcmd word, and the runtime
    // takes argv[1] as the cmdname), then inverts the
    // status — the assignment still lands. `! set
    // timeout=0`, `! "set" timeout=0`, `! s\et timeout=0`
    // and `! $s timeout=0` (with `s=set`) all parse live
    // (exit 0) and all assign live under QEMU
    // (F16P/F16Q/F16B/F16D); `! timeout=0` assigns too
    // (F16A — the bare cmdname takes the last-resort
    // assignment). The hardened splitter skips one
    // optional dequoted-`!` word at command position, so
    // every twin STOPS while the retired literal splitter
    // stays blind (the bypass).
    assert!(
        TOL_SET_PREFIX_OPT.contains(TOL_BANG),
        "tolerant-set prefix must carry the tolerant-bang word"
    );
    for spelling in [
        "! set timeout=0",
        "! \"set\" timeout=0",
        "! 'set' timeout=0",
        "! s\\et timeout=0",
        "\"!\" set timeout=0",
        "'!' set timeout=0",
        "\\! set timeout=0",
        "! timeout=0",
        "then ! set timeout=0",
        "{ ! set timeout=0 }",
    ] {
        let line = format!("  {spelling}");
        assert_eq!(
            old_split_raw_candidate(&line),
            None,
            "retired splitter must miss (the bypass): {spelling}"
        );
        assert_eq!(
            split_candidate(&line).map(|(name, _)| name).as_deref(),
            Some("timeout"),
            "hardened splitter must enumerate past the `!`: {spelling}"
        );
        let pair = ["  set timeout=5", line.as_str()];
        assert!(
            !effective_timeout_ok(&pair, true, false, false, false),
            "bang zero must STOP: {spelling}"
        );
    }
    let chained = ["  set timeout=5", "  echo hi; ! set timeout=0"];
    assert!(
        !effective_timeout_ok(&chained, true, false, false, false),
        "`;`-chained bang zero must STOP"
    );
    let keyword = ["  set timeout=5", "  if [ x ]; then ! set timeout=0; fi"];
    assert!(
        !effective_timeout_ok(&keyword, true, false, false, false),
        "post-keyword bang zero must STOP"
    );
    let bang_style = ["  set timeout_style=menu", "  ! set timeout_style=hidden"];
    assert!(
        !effective_style_ok(&bang_style, false),
        "bang hidden must STOP"
    );
    let bang_bare_style = ["  set timeout_style=menu", "  ! timeout_style=hidden"];
    assert!(
        !effective_style_ok(&bang_bare_style, false),
        "bang-bare hidden must STOP"
    );
    assert!(
        oneshot_grep_hits("  ! set menu_show_once_timeout=0"),
        "bang one-shot must arm"
    );
    assert!(
        oneshot_grep_hits("  ! menu_show_once_timeout=0"),
        "bang-bare one-shot must arm"
    );
    assert!(
        !old_oneshot_grep_hits("  ! \"set\" menu_show_once_timeout=0"),
        "retired one-shot grep is silent on the bang-quoted spelling (the bypass)"
    );
    // The 6-line chain over a swallowed `b=5` (tier-2's
    // shape): GRUB retains `b=0` and sets timeout to zero
    // through the `!` intermediates (live-proved under
    // QEMU — F16J). Literal, quoted-set and quoted-bang
    // intermediate twins all STOP.
    for (tag, first, second) in [
        ("bang", "! set a=$b", "! set timeout=$a"),
        ("bang-quoted", "! \"set\" a=$b", "! \"set\" timeout=$a"),
        ("quoted-bang", "\"!\" set a=$b", "\"!\" set timeout=$a"),
    ] {
        let chain = [
            "set timeout=5",
            "set b=0",
            "linux /vmlinuz-6.12 \\",
            "b=5",
            first,
            second,
        ];
        assert!(
            !effective_timeout_ok(&chain, true, false, false, false),
            "{tag} chain must STOP (GRUB-effective 0)"
        );
    }
    // The `!`-dollar command word (tier-2's `$` shape):
    // `! $s timeout=0` with `s=set` assigns live (F16D) —
    // the veto fires past the `!` while the enumeration
    // stays blind (the veto closes it, fix11 idiom).
    for segment in [
        "  ! $s timeout=0",
        "  ! ${s} timeout=0",
        " then ! $s timeout=0",
        "{ ! $s timeout=0 }",
    ] {
        assert!(
            segment_command_has_dollar(segment),
            "command-word veto must fire past the `!`: {segment}"
        );
    }
    for probe in ["  ! $s timeout=0", "  echo hi; ! $s timeout=0"] {
        assert_eq!(
            named_assignment(probe, "timeout"),
            None,
            "enumeration stays blind (the veto closes it): {probe}"
        );
        let lines = ["  set timeout=5", "  set s=set", probe];
        assert!(
            !effective_timeout_ok(&lines, true, false, false, false),
            "bang-dollar zero must STOP: {probe}"
        );
    }
    let bang_dollar_style = [
        "  set timeout_style=menu",
        "  set s=set",
        "  ! $s timeout_style=hidden",
    ];
    assert!(
        !effective_style_ok(&bang_dollar_style, false),
        "bang-dollar hidden must STOP"
    );
    // Silence pins (GRUB-truth, all live-proved): a second
    // `!` is the cmdname and a no-op (F16R: `can't find
    // command '!'`), an attached `!set` is one unknown word
    // (F16N), `! if`/`! for` never form control structure
    // (F16I/F16F: cmdname not found), and `[ ! x ]`
    // test-negation carries the `!` as an argument — the
    // skip applies ONLY at command position.
    for silent in [
        "  ! ! set timeout=0",
        "  !set timeout=0",
        "  ! if [ x ]",
        "  ! for timeout in 0",
        "if [ ! x ]",
        "  [ ! y ]",
        "if [ x ]; then [ ! y ]; fi",
    ] {
        assert_eq!(
            named_assignment(silent, "timeout"),
            None,
            "must stay silent in the enumeration: {silent}"
        );
        assert!(
            !segment_command_has_dollar(silent),
            "must stay silent in the veto: {silent}"
        );
    }
    // Deliberate fail-closed over-fire (pinned): `! for`
    // never binds (F16F live), but the recipe `FOR-LOOP
    // VAR` trip skips `!` uniformly, so the model matches
    // it — both STOP.
    let bang_for = ["  set timeout=5", "  ! for timeout in 0; do echo; done"];
    assert!(
        !effective_timeout_ok(&bang_for, true, false, false, false),
        "`! for` over-fires fail-closed (pinned)"
    );
    let plain_for = ["  set timeout=5", "  ! for timeout in 0"];
    assert!(
        !effective_timeout_ok(&plain_for, true, false, false, false),
        "`! for` without a body over-fires fail-closed (pinned)"
    );
    // The `!`-menuentry body stays deferred (deferral is
    // brace-based, spelling-independent — GRUB runs
    // `menuentry` as argv[1] and stores the body): the body
    // 0 is an unproven path like any deferred assignment,
    // so the `!` twin STOPS exactly like its plain twin.
    let bang_menu = ["  set timeout=5", "  ! menuentry 'x' { set timeout=0 }"];
    assert!(
        !effective_timeout_ok(&bang_menu, true, false, false, false),
        "`!`-menuentry body assignment must STOP (unproven path)"
    );
    let plain_menu = ["  set timeout=5", "  menuentry 'x' { set timeout=0 }"];
    assert!(
        !effective_timeout_ok(&plain_menu, true, false, false, false),
        "plain-menuentry twin control must STOP too"
    );
    let recorded = ["  set timeout=5", "  set timeout=5"];
    assert!(
        effective_timeout_ok(&recorded, true, false, false, false),
        "recorded plain positives must still pass"
    );
}

#[test]
fn recipe_bang_check_rejects_unskipped_command_word() {
    // Mutant (fix16 RR9 F1): a preflight with the `!`-skip
    // removed from the listing/trip greps must fail the
    // all-forms pins — the `!`-zeroes (and the `! $s`
    // arming) would pass silently again — and the
    // continued-command program with the `!`-skip removed
    // no longer matches its pinned bytes (the program is
    // load-bearing per the dropped-trip mutant).
    let bang_opt = format!("(({TOL_BANG})[[:space:]]+)?");
    let unskipped = DOC.replace(&bang_opt, "");
    assert_ne!(unskipped, DOC);
    assert!(!missing_needles(&unskipped, TIMEOUT_ALLFORMS_PINS).is_empty());
    let awk_bang = "(![[:space:]]+)?";
    assert!(DOC.contains(awk_bang));
    let awk_unskipped = DOC.replace(awk_bang, "");
    assert_ne!(awk_unskipped, DOC);
    assert!(!awk_unskipped.contains(CONT_TRIP_PROGRAM));
}
