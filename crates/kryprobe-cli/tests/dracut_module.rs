// SPDX-License-Identifier: GPL-3.0-or-later
//! P3B dracut module 87kryprobe (all unprivileged — no guest, no
//! root; the guest initramfs legs belong to P3D).
//!
//! - `module_dir_*`: the module holds exactly its two shipped files.
//! - `module_setup_*`: `bash -n` plus pinned reviewable content
//!   (fail-loud check, systemd dep, RHEL 10 pins).
//! - `check_*` / `depends_*` / `install_*`: the SHIPPED
//!   `module-setup.sh` sourced under a stub dracut API — complete
//!   payload passes, each removal fails loud, the install call
//!   sequence is pinned exactly, and any single failed helper aborts
//!   the run before the wants link (fail-injection via `fail_at`).
//!   The lifecycle object is pinned ABSENT from probe and install.
//! - `initramfs_unit_*`: the initramfs unit equals the packaged P3A
//!   unit except for its header and the one P3B-owned delta
//!   (`initrd.target`); contract values are also pinned literally.
//! - `real_dracut_discovers_module`: a real `dracut --list-modules`
//!   against a stub sysroot names `kryprobe` (loud skip when dracut
//!   is absent or its layout is unrecognized — but a PRESENT dracut
//!   with a failing probe is a hard failure, pinned by
//!   `dracut_probe_distinguishes_absent_from_broken`).
//! - `update_initramfs_*`: the SHIPPED image-rebuild script run against
//!   a fake `/boot`: success, failed and hollow builds, and refusals.
//! - `guide_*`: the guide's commands name shipped files.
//!
//! Pre-fix mutants (each test fails on the named removal): deleting a
//! module file breaks the file-set test; breaking shell syntax breaks
//! `bash -n`; dropping a `check` probe lets its removal pass; dropping
//! `depends` output breaks the dep pin; touching any `install` line
//! breaks the exact call sequence; flipping a unit value breaks its
//! pin.

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const MODULE_DIR_NAME: &str = "87kryprobe";
const MODULE_NAME: &str = "kryprobe";

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn module_dir() -> PathBuf {
    workspace_root()
        .join("packaging/dracut")
        .join(MODULE_DIR_NAME)
}

fn read_module_file(name: &str) -> String {
    std::fs::read_to_string(module_dir().join(name)).expect("module file reads")
}

fn scratch(tag: &str) -> kryprobe_testkit::TempDir {
    kryprobe_testkit::TempDir::named(&format!("dracut-it-{tag}")).expect("temp dir")
}

fn bash_available() -> bool {
    Command::new("bash")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
}

/// Stages a fake installed payload (binary + both BPF objects) under
/// `<dir>/prefix/` and returns the prefix path.
fn stage_payload(dir: &Path) -> PathBuf {
    let prefix = dir.join("prefix");
    let obj_dir = prefix.join("bin/kryprobe-bpf");
    std::fs::create_dir_all(&obj_dir).expect("mkdir");
    let bin = prefix.join("bin/kryprobe");
    std::fs::write(&bin, b"#!/bin/sh\necho fake-kryprobe\n").expect("write");
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::write(obj_dir.join("kcrypto.bpf.o"), b"fake-obj").expect("write");
    std::fs::write(obj_dir.join("kcrypto-lifecycle.bpf.o"), b"fake-lifecycle").expect("write");
    prefix
}

/// Writes the stub-dracut harness: it stubs the dracut API the module
/// uses (`dfatal`, `derror`, `dinfo`, `inst_binary`, `inst_simple`,
/// `mkdir`, `ln`), sources the SHIPPED `module-setup.sh`, and runs
/// one function (`check`, `depends`, or `install`). Install calls
/// append to `$KRYPROBE_TEST_CALLS`, fatal/error lines to
/// `$KRYPROBE_TEST_FATAL`. When `$KRYPROBE_TEST_FAIL_AT` names a
/// 1-based helper position, that helper invocation returns 1 (after
/// logging the attempt) instead of 0, so the install-abort test can
/// fail any single helper. A succeeding `inst_binary`/`inst_simple`
/// stages a regular file at its `$initdir` dest (like the real
/// installer), so the module's install-side shape asserts pass on
/// the happy path; when `$KRYPROBE_TEST_SWAP_AT` names a 1-based
/// helper position, that helper stages a DIRECTORY at its dest
/// instead (the check→copy TOCTOU swap — the real installer exits 0
/// on a directory source) while still returning 0 — or, when
/// `$KRYPROBE_TEST_SWAP_MODE` is `mode`, a regular file WITHOUT the
/// executable bit (the mode-strip TOCTOU swap — the real installer
/// preserves a +x-stripped source mode, exit 0). Returns the
/// harness path.
fn write_harness(dir: &Path) -> PathBuf {
    let path = dir.join("harness.sh");
    std::fs::write(
        &path,
        r#"#!/bin/bash
dfatal() { printf 'DFATAL: %s\n' "$*" >> "$KRYPROBE_TEST_FATAL"; return 1; }
derror() { printf 'DERROR: %s\n' "$*" >> "$KRYPROBE_TEST_FATAL"; return 1; }
dinfo() { :; }
_kryprobe_maybe_fail() {
    _n=$(cat "$KRYPROBE_TEST_COUNT" 2>/dev/null || echo 0)
    _n=$((_n + 1))
    printf '%s' "$_n" > "$KRYPROBE_TEST_COUNT"
    if [ -n "${KRYPROBE_TEST_FAIL_AT-}" ] && [ "$_n" = "$KRYPROBE_TEST_FAIL_AT" ]; then
        return 1
    fi
    return 0
}
_kryprobe_stage_dest() {
    _d="$initdir/$1"
    command mkdir -p "$(dirname "$_d")"
    _n=$(cat "$KRYPROBE_TEST_COUNT" 2>/dev/null || echo 0)
    if [ -n "${KRYPROBE_TEST_SWAP_AT-}" ] && [ "$_n" = "$KRYPROBE_TEST_SWAP_AT" ]; then
        if [ "${KRYPROBE_TEST_SWAP_MODE-}" = "mode" ]; then
            command rm -rf "$_d"
            : > "$_d"
            command chmod 644 "$_d"
        else
            command rm -f "$_d"
            command mkdir -p "$_d"
        fi
    else
        command rm -rf "$_d"
        : > "$_d"
        if [ "$_n" = "1" ]; then
            command chmod +x "$_d"
        fi
    fi
}
inst_binary() { printf 'BIN|%s|%s\n' "$1" "${2-$1}" >> "$KRYPROBE_TEST_CALLS"; _kryprobe_maybe_fail || return 1; _kryprobe_stage_dest "${2-$1}"; }
inst_simple() { printf 'FILE|%s|%s\n' "$1" "${2-$1}" >> "$KRYPROBE_TEST_CALLS"; _kryprobe_maybe_fail || return 1; _kryprobe_stage_dest "${2-$1}"; }
mkdir() { printf 'MKDIR|%s\n' "$*" >> "$KRYPROBE_TEST_CALLS"; _kryprobe_maybe_fail; }
ln() { printf 'LN|%s\n' "$*" >> "$KRYPROBE_TEST_CALLS"; _kryprobe_maybe_fail; }
moddir="$KRYPROBE_TEST_MODDIR"
initdir="$KRYPROBE_TEST_INITDIR"
KRYPROBE_PREFIX="$KRYPROBE_TEST_PREFIX"
export KRYPROBE_PREFIX
printf '0' > "$KRYPROBE_TEST_COUNT"
# shellcheck disable=SC1091
source "$moddir/module-setup.sh"
case "$1" in
    check) check ;;
    depends) depends ;;
    install) install ;;
    *) echo "unknown mode $1" >&2; exit 2 ;;
esac
"#,
    )
    .expect("write");
    path
}

/// Runs the harness in one `mode` with the given prefix/moddir/initdir.
/// `fail_at` (1-based) fails a single helper invocation; `None` lets
/// every helper succeed. `swap_at` (1-based) stages a directory at
/// that succeeding helper's dest instead of a regular file (the
/// check→copy TOCTOU swap); `None` stages regular files. Returns
/// (exit code, stdout, calls text, fatal text).
fn run_harness(
    mode: &str,
    prefix: &Path,
    moddir: &Path,
    initdir: &Path,
    fail_at: Option<u32>,
    swap_at: Option<u32>,
) -> (i32, String, String, String) {
    run_harness_mode(mode, prefix, moddir, initdir, fail_at, swap_at, None)
}

/// `run_harness` plus the swap SHAPE: `swap_mode` `Some("mode")`
/// stages a regular file without the executable bit at the swapped
/// dest (the mode-strip TOCTOU swap); `None` (or anything else)
/// stages a directory.
fn run_harness_mode(
    mode: &str,
    prefix: &Path,
    moddir: &Path,
    initdir: &Path,
    fail_at: Option<u32>,
    swap_at: Option<u32>,
    swap_mode: Option<&str>,
) -> (i32, String, String, String) {
    let dir = scratch(&format!("harness-{mode}"));
    let harness = write_harness(dir.path());
    let calls = dir.path().join("calls.log");
    let fatal = dir.path().join("fatal.log");
    let count = dir.path().join("count.txt");
    let mut cmd = Command::new("bash");
    cmd.arg(&harness)
        .arg(mode)
        .env("KRYPROBE_TEST_PREFIX", prefix)
        .env("KRYPROBE_TEST_MODDIR", moddir)
        .env("KRYPROBE_TEST_INITDIR", initdir)
        .env("KRYPROBE_TEST_CALLS", &calls)
        .env("KRYPROBE_TEST_FATAL", &fatal)
        .env("KRYPROBE_TEST_COUNT", &count);
    if let Some(n) = fail_at {
        cmd.env("KRYPROBE_TEST_FAIL_AT", n.to_string());
    }
    if let Some(n) = swap_at {
        cmd.env("KRYPROBE_TEST_SWAP_AT", n.to_string());
    }
    if let Some(shape) = swap_mode {
        cmd.env("KRYPROBE_TEST_SWAP_MODE", shape);
    }
    let out = cmd.output().expect("spawn");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(
        out.stderr.is_empty(),
        "harness stderr must be empty: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let calls_text = std::fs::read_to_string(&calls).unwrap_or_default();
    let fatal_text = std::fs::read_to_string(&fatal).unwrap_or_default();
    (code, stdout, calls_text, fatal_text)
}

#[test]
fn module_dir_holds_exactly_two_files() {
    let mut names: Vec<String> = std::fs::read_dir(module_dir())
        .expect("read")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["kryprobe-boot.service", "module-setup.sh"],
        "minimal footprint: the module is exactly these two files"
    );
}

#[test]
fn module_setup_passes_bash_syntax() {
    if !bash_available() {
        println!("SKIP: module_setup_passes_bash_syntax needs bash on PATH");
        return;
    }
    let out = Command::new("bash")
        .args([
            "-n",
            &module_dir().join("module-setup.sh").to_string_lossy(),
        ])
        .output()
        .expect("spawn");
    assert!(
        out.status.success(),
        "bash -n failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn module_setup_pins_reviewable_content() {
    let text = read_module_file("module-setup.sh");
    // Fail-loud check machinery + every payload probe.
    for marker in [
        "kryprobe_check_file",
        "dfatal \"87kryprobe: missing payload",
        "bin/kryprobe\" x",
        "bin/kryprobe-bpf/kcrypto.bpf.o\" f",
        "kryprobe-boot.service\" f",
        // Fix3 F1: the binary probe requires a REGULAR executable —
        // bare -x passes on a searchable directory, which the real
        // installer would ship as a hollow dest dir (exit 0).
        "x) [ -f \"$1\" ] && [ -x \"$1\" ] ;;",
    ] {
        assert!(text.contains(marker), "module-setup.sh pins {marker:?}");
    }
    // The lifecycle object has no boot consumer: the module must
    // neither probe nor ship it (comments may explain why; the
    // filename itself must not appear).
    assert!(
        !text.contains("kcrypto-lifecycle.bpf.o"),
        "no lifecycle probe or install remains"
    );
    // Dependency + install verbs + enablement.
    for marker in [
        "depends()",
        "echo systemd",
        "install()",
        "inst_binary",
        "inst_simple",
        "/usr/local/bin/kryprobe",
        "/etc/systemd/system/kryprobe-boot.service",
        "initrd.target.wants",
    ] {
        assert!(text.contains(marker), "module-setup.sh pins {marker:?}");
    }
    // Fail-loud install: EVERY required helper aborts the build
    // (`dfatal` + `exit 1` — the module loop ignores install()'s
    // return, so a bare `return 1` must never appear in install()).
    assert_eq!(
        text.matches("exit 1;").count(),
        8,
        "one build abort per required helper (binary, object, unit, mkdir, link) plus one per install-side shape clause (regular; regular-then-executable)"
    );
    for marker in [
        "dfatal \"87kryprobe: cannot install kryprobe binary\"",
        "dfatal \"87kryprobe: cannot install kcrypto.bpf.o\"",
        "dfatal \"87kryprobe: cannot install kryprobe-boot.service\"",
        "dfatal \"87kryprobe: cannot create initrd.target.wants\"",
        "dfatal \"87kryprobe: cannot link initrd.target.wants/kryprobe-boot.service\"",
        // Fix3 F1: install-side shape assert after each payload copy
        // (closes the check→copy TOCTOU swap).
        "kryprobe_assert_regular",
        "installed as non-regular file",
        // Fix4 F1: the binary dest asserts regular AND executable
        // (closes the mode-strip TOCTOU — the `-f`-only call for the
        // binary is retired BY this finding); object/unit stay `-f`
        // (data files, never exec'd).
        "kryprobe_assert_regular_executable",
        "installed as non-executable file",
        "kryprobe_assert_regular_executable /usr/local/bin/kryprobe",
        "kryprobe_assert_regular /usr/local/bin/kryprobe-bpf/kcrypto.bpf.o",
        "kryprobe_assert_regular /etc/systemd/system/kryprobe-boot.service",
        "neither is ever exec'd",
    ] {
        assert!(text.contains(marker), "module-setup.sh pins {marker:?}");
    }
    let install_body = text.split("install() {").nth(1).expect("install() exists");
    assert!(
        !install_body.contains("return 1"),
        "install() aborts via exit 1, never a bare return 1"
    );
    // Qualification pins (RHEL 10 only).
    for marker in ["dracut 107", "systemd 257", "6.12", "RHEL 10 only"] {
        assert!(text.contains(marker), "module-setup.sh pins {marker:?}");
    }
    // No kernel-module hook: BPF/BTF come from the running kernel
    // (the word survives in the header comment explaining why only
    // `exit 1` aborts the build, so the pin targets the hook
    // definition, not the word).
    assert!(
        !text.contains("installkernel()"),
        "no installkernel hook — nothing loadable to add"
    );
}

#[test]
fn check_passes_on_complete_payload() {
    if !bash_available() {
        println!("SKIP: check_passes_on_complete_payload needs bash on PATH");
        return;
    }
    let dir = scratch("check-ok");
    let prefix = stage_payload(dir.path());
    let initdir = dir.path().join("init");
    std::fs::create_dir(&initdir).expect("mkdir");
    let (code, _, calls, fatal) =
        run_harness("check", &prefix, &module_dir(), &initdir, None, None);
    assert_eq!(code, 0, "fatal: {fatal}");
    assert!(fatal.is_empty(), "{fatal}");
    assert!(calls.is_empty(), "check installs nothing: {calls}");
}

#[test]
fn check_fails_loud_on_each_missing_payload_file() {
    if !bash_available() {
        println!("SKIP: check_fails_loud_on_each_missing_payload_file needs bash on PATH");
        return;
    }
    for missing in ["bin/kryprobe", "bin/kryprobe-bpf/kcrypto.bpf.o"] {
        let dir = scratch("check-gap");
        let prefix = stage_payload(dir.path());
        std::fs::remove_file(prefix.join(missing)).expect("remove");
        let initdir = dir.path().join("init");
        std::fs::create_dir(&initdir).expect("mkdir");
        let (code, _, _, fatal) =
            run_harness("check", &prefix, &module_dir(), &initdir, None, None);
        assert_ne!(code, 0, "{missing}: removal must fail check");
        let want = format!(
            "DFATAL: 87kryprobe: missing payload {}",
            prefix.join(missing).display()
        );
        assert!(
            fatal.contains(&want),
            "{missing}: fatal names the file: {fatal}"
        );
    }
}

#[test]
fn check_fails_loud_on_missing_unit() {
    if !bash_available() {
        println!("SKIP: check_fails_loud_on_missing_unit needs bash on PATH");
        return;
    }
    // A moddir holding module-setup.sh but no unit: the install would
    // ship a binary with no ordering point, so check refuses.
    let dir = scratch("check-unit");
    let prefix = stage_payload(dir.path());
    let moddir = dir.path().join("mod");
    std::fs::create_dir(&moddir).expect("mkdir");
    std::fs::copy(
        module_dir().join("module-setup.sh"),
        moddir.join("module-setup.sh"),
    )
    .expect("copy");
    let initdir = dir.path().join("init");
    std::fs::create_dir(&initdir).expect("mkdir");
    let (code, _, _, fatal) = run_harness("check", &prefix, &moddir, &initdir, None, None);
    assert_ne!(code, 0, "missing unit must fail check");
    assert!(
        fatal.contains("DFATAL: 87kryprobe: missing payload"),
        "{fatal}"
    );
    assert!(fatal.contains("kryprobe-boot.service"), "{fatal}");
}

#[test]
fn check_refuses_directory_at_binary_path() {
    if !bash_available() {
        println!("SKIP: check_refuses_directory_at_binary_path needs bash on PATH");
        return;
    }
    // Fix3 F1: bare `-x` passes on a searchable directory, and the
    // real installer exits 0 creating the dest dir for a directory
    // source — a dir at the binary path would ship a hollow image.
    // The binary probe requires a REGULAR executable, so a directory
    // refuses loud. Mutant: restoring the `-x`-only arm passes here.
    let dir = scratch("check-dir");
    let prefix = stage_payload(dir.path());
    std::fs::remove_file(prefix.join("bin/kryprobe")).expect("remove");
    std::fs::create_dir(prefix.join("bin/kryprobe")).expect("mkdir");
    let initdir = dir.path().join("init");
    std::fs::create_dir(&initdir).expect("mkdir");
    let (code, _, _, fatal) = run_harness("check", &prefix, &module_dir(), &initdir, None, None);
    assert_ne!(code, 0, "a directory at the binary path must fail check");
    assert!(
        fatal.contains("DFATAL: 87kryprobe: missing payload"),
        "{fatal}"
    );
    assert!(fatal.contains("bin/kryprobe"), "{fatal}");
}

#[test]
fn check_defaults_prefix_to_usr_local() {
    if !bash_available() {
        println!("SKIP: check_defaults_prefix_to_usr_local needs bash on PATH");
        return;
    }
    // Empty prefix + unit-less moddir: check MUST fail (no unit), and
    // the fatal names the /usr/local fallback (the production prefix)
    // no matter what the build host holds.
    let dir = scratch("check-default");
    let moddir = dir.path().join("mod");
    std::fs::create_dir(&moddir).expect("mkdir");
    std::fs::copy(
        module_dir().join("module-setup.sh"),
        moddir.join("module-setup.sh"),
    )
    .expect("copy");
    let initdir = dir.path().join("init");
    std::fs::create_dir(&initdir).expect("mkdir");
    let (code, _, _, fatal) = run_harness("check", Path::new(""), &moddir, &initdir, None, None);
    assert_ne!(code, 0);
    assert!(
        fatal.contains("--prefix /usr/local"),
        "empty prefix falls back to /usr/local: {fatal}"
    );
}

#[test]
fn depends_names_systemd() {
    if !bash_available() {
        println!("SKIP: depends_names_systemd needs bash on PATH");
        return;
    }
    let dir = scratch("depends");
    let initdir = dir.path().join("init");
    std::fs::create_dir(&initdir).expect("mkdir");
    let (code, stdout, _, _) = run_harness(
        "depends",
        Path::new("/nonexistent"),
        &module_dir(),
        &initdir,
        None,
        None,
    );
    assert_eq!(code, 0);
    assert_eq!(stdout, "systemd\n");
}

#[test]
fn install_pins_exact_initramfs_file_set() {
    if !bash_available() {
        println!("SKIP: install_pins_exact_initramfs_file_set needs bash on PATH");
        return;
    }
    let dir = scratch("install");
    let prefix = stage_payload(dir.path());
    let initdir = dir.path().join("init");
    std::fs::create_dir(&initdir).expect("mkdir");
    let (code, _, calls, fatal) =
        run_harness("install", &prefix, &module_dir(), &initdir, None, None);
    assert_eq!(code, 0, "fatal: {fatal}");
    assert!(fatal.is_empty(), "{fatal}");
    // Exact call sequence: every installed file justified in the doc;
    // any added, removed, reordered, or repathed line fails here.
    let want = format!(
        "BIN|{}/bin/kryprobe|/usr/local/bin/kryprobe\n\
         FILE|{}/bin/kryprobe-bpf/kcrypto.bpf.o|/usr/local/bin/kryprobe-bpf/kcrypto.bpf.o\n\
         FILE|{}/kryprobe-boot.service|/etc/systemd/system/kryprobe-boot.service\n\
         MKDIR|-p {}/etc/systemd/system/initrd.target.wants\n\
         LN|-sfn ../kryprobe-boot.service {}/etc/systemd/system/initrd.target.wants/kryprobe-boot.service\n",
        prefix.display(),
        prefix.display(),
        module_dir().display(),
        initdir.display(),
        initdir.display(),
    );
    assert_eq!(calls, want);
    assert!(
        !calls.contains("lifecycle"),
        "the lifecycle object has no boot consumer and ships nowhere: {calls}"
    );
}

#[test]
fn check_ignores_a_missing_lifecycle_object() {
    if !bash_available() {
        println!("SKIP: check_ignores_a_missing_lifecycle_object needs bash on PATH");
        return;
    }
    // The staged payload mirrors a real install (both objects), but
    // the boot module must not care about the lifecycle object: its
    // absence still passes check (mutant: re-adding the probe fails
    // here).
    let dir = scratch("check-nolifecycle");
    let prefix = stage_payload(dir.path());
    std::fs::remove_file(prefix.join("bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o")).expect("remove");
    let initdir = dir.path().join("init");
    std::fs::create_dir(&initdir).expect("mkdir");
    let (code, _, _, fatal) = run_harness("check", &prefix, &module_dir(), &initdir, None, None);
    assert_eq!(code, 0, "fatal: {fatal}");
    assert!(fatal.is_empty(), "{fatal}");
}

#[test]
fn install_aborts_on_any_failed_helper() {
    if !bash_available() {
        println!("SKIP: install_aborts_on_any_failed_helper needs bash on PATH");
        return;
    }
    // Fail-loud install (F1): failing ANY single helper — a BPF
    // source passing check() then vanishing before its copy, a dead
    // mkdir, a dead link — aborts the whole run with a named fatal,
    // and no later helper runs (in particular the wants link is
    // never published past a failed copy). Mutant: dropping any
    // `|| { dfatal; exit 1; }` lets the run reach exit 0 here.
    let fatal_names = [
        "cannot install kryprobe binary",
        "cannot install kcrypto.bpf.o",
        "cannot install kryprobe-boot.service",
        "cannot create initrd.target.wants",
        "cannot link initrd.target.wants/kryprobe-boot.service",
    ];
    for (position, fatal_name) in fatal_names.iter().enumerate() {
        let fail_at = (position + 1) as u32;
        let dir = scratch("install-abort");
        let prefix = stage_payload(dir.path());
        let initdir = dir.path().join("init");
        std::fs::create_dir(&initdir).expect("mkdir");
        let (code, _, calls, fatal) = run_harness(
            "install",
            &prefix,
            &module_dir(),
            &initdir,
            Some(fail_at),
            None,
        );
        assert_ne!(code, 0, "failed helper #{fail_at} must abort the run");
        assert!(
            fatal.contains(fatal_name),
            "failed helper #{fail_at} names its piece: {fatal}"
        );
        assert_eq!(
            calls.lines().count(),
            position + 1,
            "failed helper #{fail_at} runs nothing after it: {calls}"
        );
        if fail_at < 5 {
            assert!(
                !calls.contains("LN|"),
                "failed helper #{fail_at} never publishes the wants link: {calls}"
            );
        }
    }
}

#[test]
fn install_aborts_when_dest_shape_is_directory() {
    if !bash_available() {
        println!("SKIP: install_aborts_when_dest_shape_is_directory needs bash on PATH");
        return;
    }
    // Fix3 F1: the check→copy TOCTOU swap — the helper SUCCEEDS (exit
    // 0, like the real installer on a directory source) but a
    // directory lands at the dest. The install-side shape assert
    // aborts loud with a named fatal, and no later helper runs (in
    // particular the wants link is never published past a swapped
    // copy). Mutant: dropping any `kryprobe_assert_regular` call lets
    // its swapped run reach exit 0 here.
    let piece_names = ["kryprobe binary", "kcrypto.bpf.o", "kryprobe-boot.service"];
    for (position, piece_name) in piece_names.iter().enumerate() {
        let swap_at = (position + 1) as u32;
        let dir = scratch("install-swap");
        let prefix = stage_payload(dir.path());
        let initdir = dir.path().join("init");
        std::fs::create_dir(&initdir).expect("mkdir");
        let (code, _, calls, fatal) = run_harness(
            "install",
            &prefix,
            &module_dir(),
            &initdir,
            None,
            Some(swap_at),
        );
        assert_ne!(code, 0, "swapped helper #{swap_at} must abort the run");
        assert!(
            fatal.contains("installed as non-regular file"),
            "swapped helper #{swap_at} names the shape: {fatal}"
        );
        assert!(
            fatal.contains(piece_name),
            "swapped helper #{swap_at} names its piece: {fatal}"
        );
        assert!(
            !calls.contains("LN|"),
            "swapped helper #{swap_at} never publishes the wants link: {calls}"
        );
    }
}

#[test]
fn install_aborts_when_binary_dest_loses_exec_bit() {
    if !bash_available() {
        println!("SKIP: install_aborts_when_binary_dest_loses_exec_bit needs bash on PATH");
        return;
    }
    // Fix4 F1: the mode-strip check→copy TOCTOU — the helper SUCCEEDS
    // (exit 0, like the real installer preserving a +x-stripped source
    // mode) but a regular NON-executable file lands at the binary
    // dest. The install-side executable assert aborts loud with a named
    // fatal, and the wants link is never published. Mutant: calling
    // `kryprobe_assert_regular` (no `-x`) for the binary dest lets this
    // run reach exit 0 here (the stripped binary ships).
    let dir = scratch("install-modestrip");
    let prefix = stage_payload(dir.path());
    let initdir = dir.path().join("init");
    std::fs::create_dir(&initdir).expect("mkdir");
    let (code, _, calls, fatal) = run_harness_mode(
        "install",
        &prefix,
        &module_dir(),
        &initdir,
        None,
        Some(1),
        Some("mode"),
    );
    assert_ne!(code, 0, "a mode-stripped binary dest must abort the run");
    assert!(
        fatal.contains("installed as non-executable file"),
        "the abort names the mode shape: {fatal}"
    );
    assert!(
        fatal.contains("kryprobe binary"),
        "the abort names its piece: {fatal}"
    );
    assert!(
        !calls.contains("LN|"),
        "a mode-stripped binary never publishes the wants link: {calls}"
    );
}

#[test]
fn install_accepts_mode_stripped_object_and_unit_dests() {
    if !bash_available() {
        println!("SKIP: install_accepts_mode_stripped_object_and_unit_dests needs bash on PATH");
        return;
    }
    // Fix4 F1: the object and the unit are DATA files (never exec'd),
    // so their install-side asserts stay `-f`-only — a non-executable
    // dest there is the HEALTHY shape (the real installer preserves
    // the 644 source mode), and requiring +x would refuse healthy
    // builds. Mutant: asserting executability on either dest fails
    // here.
    for swap_at in [2, 3] {
        let dir = scratch("install-modestrip-ok");
        let prefix = stage_payload(dir.path());
        let initdir = dir.path().join("init");
        std::fs::create_dir(&initdir).expect("mkdir");
        let (code, _, calls, fatal) = run_harness_mode(
            "install",
            &prefix,
            &module_dir(),
            &initdir,
            None,
            Some(swap_at),
            Some("mode"),
        );
        assert_eq!(
            code, 0,
            "a mode-stripped dest at helper #{swap_at} is healthy: {fatal}"
        );
        assert!(fatal.is_empty(), "{fatal}");
        assert!(
            calls.contains("LN|"),
            "helper #{swap_at} still publishes the wants link: {calls}"
        );
    }
}

#[test]
fn initramfs_unit_pins_p3a_contract() {
    let text = read_module_file("kryprobe-boot.service");
    // Every P3A contract value, literally.
    for line in [
        "Description=KryProbe boot capture (opt-in)",
        "DefaultDependencies=no",
        "Wants=cryptsetup-pre.target",
        "Before=cryptsetup-pre.target cryptsetup.target initrd-switch-root.target",
        "Type=notify",
        "NotifyAccess=main",
        "TimeoutStartSec=30s",
        "Restart=no",
        "ExecStart=/usr/local/bin/kryprobe boot capture --duration 30",
        "ExecStopPost=/usr/local/bin/kryprobe boot finalize",
        "ExecStopPost=-/usr/bin/systemctl start --no-block kryprobe-boot-persist.service",
    ] {
        assert!(
            text.lines().any(|candidate| candidate == line),
            "unit pins {line:?}"
        );
    }
    // No silent-skip gate DIRECTIVES, ever (the word survives in
    // the transcribed comment explaining their absence).
    assert!(
        !text.lines().any(|line| line.starts_with("Condition")),
        "no Condition*= directives"
    );
    // The ONE P3B-owned delta: initrd boot target.
    assert!(
        text.lines().any(|line| line == "WantedBy=initrd.target"),
        "initramfs enablement target"
    );
    assert!(
        !text.contains("multi-user.target"),
        "the real-root target must not leak into initramfs"
    );
}

/// The module unit is a copy of the packaged real-root unit; a change
/// to one that misses the other fails here. Only the leading header
/// (before the shared description comment) and `WantedBy` may differ.
#[test]
fn initramfs_unit_matches_packaged_unit() {
    const BODY_START: &str = "# KryProbe opt-in boot capture";
    let body = |text: &str| {
        let start = text.find(BODY_START).expect("shared unit body");
        assert!(
            text[..start].lines().all(|line| line.starts_with('#')),
            "only comments precede the shared body"
        );
        text[start..].to_owned()
    };
    let packaged_path = workspace_root().join("packaging/systemd/kryprobe-boot.service");
    let packaged = std::fs::read_to_string(packaged_path).expect("packaged unit");
    assert_eq!(packaged.matches("WantedBy=multi-user.target").count(), 1);
    assert_eq!(
        body(&read_module_file("kryprobe-boot.service")),
        body(&packaged).replace("WantedBy=multi-user.target", "WantedBy=initrd.target"),
    );
}

#[test]
fn initramfs_unit_documents_p3a_delta() {
    let text = read_module_file("kryprobe-boot.service");
    for marker in [
        "packaging/systemd/kryprobe-boot.service",
        "render_capture_unit",
        "docs/kcrypto-dracut-module.md",
        "P3A sync point",
    ] {
        assert!(text.contains(marker), "unit header pins {marker:?}");
    }
}

/// The `dracut --version` probe outcome. A missing dracut is a loud
/// skip; a PRESENT dracut whose probe fails is a real failure, never
/// a silent skip (a broken dracut must not masquerade as an absent
/// one).
#[derive(Debug, PartialEq, Eq)]
enum DracutProbe {
    Absent,
    Broken(String),
    Present,
}

/// Whether a `dracut` candidate file exists on the effective PATH
/// (the override when given, else the process PATH). Used to
/// disambiguate a spawn `NotFound`: an existing-but-unspawnable
/// candidate (e.g. a bad-shebang script, whose `execve` fails
/// ENOENT) is Broken, never Absent.
fn dracut_candidate_exists(path_override: Option<&OsStr>) -> bool {
    // Fix4 F8: resolve via `var_os` + `split_paths` — no UTF-8
    // requirement anywhere. `std::env::var("PATH")` REJECTS a non-UTF8
    // inherited PATH (substituting "") while Unix still searches the
    // real bytes, so a broken dracut found that way misread as Absent.
    // Mutant: a UTF-8-requiring mapping here (`to_str`, `var`) reports
    // the non-UTF8 stub below as Absent.
    let owned;
    let path_ref: &OsStr = match path_override {
        Some(path) => path,
        None => {
            owned = std::env::var_os("PATH").unwrap_or_default();
            &owned
        }
    };
    std::env::split_paths(path_ref).any(|dir| dir.join("dracut").is_file())
}

fn probe_dracut_with_path(path_override: Option<&OsStr>) -> DracutProbe {
    let mut cmd = Command::new("dracut");
    cmd.arg("--version");
    if let Some(path) = path_override {
        cmd.env("PATH", path);
    }
    match cmd.output() {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // Fix3 F8: spawn ENOENT is ambiguous — a truly
            // unresolvable `dracut` (Absent) vs an
            // existing-but-unspawnable one (Broken: an executable
            // script with a missing shebang interpreter fails
            // `execve` with ENOENT). Resolve the same PATH: a
            // candidate file exists ⇒ Broken; nothing resolves ⇒
            // Absent.
            if dracut_candidate_exists(path_override) {
                DracutProbe::Broken(format!("dracut resolves but cannot spawn: {err}"))
            } else {
                DracutProbe::Absent
            }
        }
        Err(err) => DracutProbe::Broken(format!("cannot spawn dracut: {err}")),
        Ok(out) if out.status.success() => DracutProbe::Present,
        Ok(out) => DracutProbe::Broken(format!(
            "dracut --version exited {}: {}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr)
        )),
    }
}

fn probe_dracut() -> DracutProbe {
    probe_dracut_with_path(None)
}

#[test]
fn dracut_probe_distinguishes_absent_from_broken() {
    // A stub `dracut` that exits 1 must read Broken (fail), never
    // Absent (skip); an empty-PATH lookup must read Absent.
    // Mutant: the old `is_ok_and(success)` fold reports Broken as a
    // skip, failing the first assert.
    let dir = scratch("dracut-probe");
    let bindir = dir.path().join("bin");
    std::fs::create_dir(&bindir).expect("mkdir");
    let stub = bindir.join("dracut");
    std::fs::write(&stub, b"#!/bin/sh\necho broken >&2\nexit 1\n").expect("write");
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    assert!(
        matches!(
            probe_dracut_with_path(Some(bindir.as_os_str())),
            DracutProbe::Broken(_)
        ),
        "a failing dracut is Broken, never a skip"
    );
    assert_eq!(
        probe_dracut_with_path(Some(OsStr::new("/nonexistent-kryprobe-empty-path"))),
        DracutProbe::Absent,
        "no dracut on PATH is Absent"
    );
}

#[test]
fn dracut_probe_reports_bad_shebang_as_broken() {
    // Fix3 F8: an executable `dracut` script with a missing shebang
    // interpreter fails spawn with ENOENT — the resolved path exists,
    // so this is Broken (fail), never Absent (skip). Mutant: the old
    // NotFound-⇒-Absent fold reports Absent here.
    let dir = scratch("dracut-badshebang");
    let bindir = dir.path().join("bin");
    std::fs::create_dir(&bindir).expect("mkdir");
    let stub = bindir.join("dracut");
    std::fs::write(&stub, b"#!/nonexistent-kryprobe-interp-xyz\necho hi\n").expect("write");
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    assert!(
        matches!(
            probe_dracut_with_path(Some(bindir.as_os_str())),
            DracutProbe::Broken(_)
        ),
        "a bad-shebang dracut is Broken, never a skip"
    );
}

#[test]
fn dracut_probe_reports_non_utf8_path_candidate_as_broken() {
    // Fix4 F8: Unix searches the raw PATH bytes while
    // `std::env::var("PATH")` rejects non-UTF8 bytes — a bad-shebang
    // `dracut` found via such a PATH misread as Absent (skip). The
    // probe resolves via `var_os` + `split_paths` (no UTF-8
    // requirement), so the non-UTF8 stub below is Broken (fail).
    // Mutant: the old UTF-8-requiring mapping reports Absent here.
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    let dir = scratch("dracut-nonutf8");
    let bindir = dir.path().join(OsStr::from_bytes(b"bin-\xff-kryprobe"));
    std::fs::create_dir(&bindir).expect("mkdir");
    let stub = bindir.join("dracut");
    std::fs::write(&stub, b"#!/nonexistent-kryprobe-interp-xyz\necho hi\n").expect("write");
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let path = std::ffi::OsString::from_vec(
        [
            bindir.as_os_str().as_bytes(),
            b":/nonexistent-kryprobe-empty-path",
        ]
        .concat(),
    );
    assert!(
        matches!(probe_dracut_with_path(Some(&path)), DracutProbe::Broken(_)),
        "a bad-shebang dracut on a non-UTF8 PATH is Broken, never a skip"
    );
}

/// Serializes the inherited-PATH probe test against
/// `real_dracut_discovers_module`: both read the process PATH, and the
/// former replaces it briefly (restored before asserting).
static PATH_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn dracut_probe_reads_non_utf8_inherited_path_as_broken() {
    // Fix4 F8 (inherited-PATH shape — the reported misread): the
    // PROCESS PATH itself carries non-UTF8 bytes, and Unix finds a
    // bad-shebang `dracut` through them. The `None` branch resolves
    // via `var_os` (no UTF-8 requirement), so this is Broken (fail),
    // never Absent (skip). Mutant: the old `var("PATH")` mapping in
    // the `None` branch reports Absent here. The window PATH is the
    // stub dir plus a tools dir (symlinks to the host's bash/sh and
    // the harness's mkdir/rm/chmod/dirname/cat/uname, resolved from
    // the pristine PATH first) — a real `dracut` anywhere later in
    // PATH would rescue the lookup (execvp keeps searching past the
    // bad shebang), while concurrent spawns in other tests still
    // resolve; the lock holds only across the set/probe/restore
    // window.
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    let dir = scratch("dracut-inherited-nonutf8");
    let bindir = dir.path().join(OsStr::from_bytes(b"bin-\xff-kryprobe"));
    std::fs::create_dir(&bindir).expect("mkdir");
    let stub = bindir.join("dracut");
    std::fs::write(&stub, b"#!/nonexistent-kryprobe-interp-xyz\necho hi\n").expect("write");
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let pristine = std::env::var_os("PATH").unwrap_or_default();
    let toolsdir = dir.path().join("tools");
    std::fs::create_dir(&toolsdir).expect("mkdir");
    for tool in [
        "bash", "sh", "uname", "mkdir", "rm", "chmod", "dirname", "cat",
    ] {
        let found = std::env::split_paths(&pristine)
            .map(|candidate| candidate.join(tool))
            .find(|candidate| candidate.is_file())
            .unwrap_or_else(|| panic!("host {tool} resolves"));
        std::os::unix::fs::symlink(&found, toolsdir.join(tool)).expect("link");
    }
    let _guard = PATH_ENV_LOCK.lock().expect("lock");
    let mut bytes = bindir.as_os_str().as_bytes().to_vec();
    bytes.push(b':');
    bytes.extend_from_slice(toolsdir.as_os_str().as_bytes());
    // SAFETY: PATH_ENV_LOCK serializes against the only other test
    // reading the process PATH; the window PATH keeps every command
    // concurrent tests spawn (`bash`, harness coreutils) resolvable
    // via the tools dir; the pristine value is restored before the
    // lock drops.
    unsafe { std::env::set_var("PATH", std::ffi::OsString::from_vec(bytes)) };
    let outcome = probe_dracut_with_path(None);
    unsafe { std::env::set_var("PATH", pristine) };
    drop(_guard);
    assert!(
        matches!(outcome, DracutProbe::Broken(_)),
        "a bad-shebang dracut on a non-UTF8 inherited PATH is Broken, never a skip"
    );
}

#[test]
fn real_dracut_discovers_module() {
    // Serialized against the inherited-PATH probe test (see
    // PATH_ENV_LOCK): the process PATH must be pristine here.
    let _guard = PATH_ENV_LOCK.lock().expect("lock");
    match probe_dracut() {
        DracutProbe::Absent => {
            println!("SKIP: real_dracut_discovers_module needs dracut on PATH");
            return;
        }
        DracutProbe::Broken(detail) => {
            panic!("dracut is present but unusable: {detail}");
        }
        DracutProbe::Present => {}
    }
    let system_modules = Path::new("/usr/lib/dracut/modules.d");
    if !system_modules.is_dir() {
        println!("SKIP: real_dracut_discovers_module needs /usr/lib/dracut/modules.d");
        return;
    }
    // Stub sysroot: dracut's `-r` flag re-roots its module tree, so an
    // unprivileged build tree proves real-dracut discovery of the
    // shipped bytes (copied, like the production `cp -r` install).
    let dir = scratch("dracut-sysroot");
    let sys = dir.path().join("sys");
    let lib = sys.join("usr/lib/dracut");
    std::fs::create_dir_all(lib.join("modules.d")).expect("mkdir");
    for entry in std::fs::read_dir("/usr/lib/dracut").expect("read") {
        let entry = entry.expect("entry");
        if entry.file_name() == "modules.d" {
            continue;
        }
        std::os::unix::fs::symlink(entry.path(), lib.join(entry.file_name())).expect("link");
    }
    for entry in std::fs::read_dir(system_modules).expect("read") {
        let entry = entry.expect("entry");
        std::os::unix::fs::symlink(entry.path(), lib.join("modules.d").join(entry.file_name()))
            .expect("link");
    }
    let ours = lib.join("modules.d").join(MODULE_DIR_NAME);
    std::fs::create_dir(&ours).expect("mkdir");
    for name in ["module-setup.sh", "kryprobe-boot.service"] {
        std::fs::copy(module_dir().join(name), ours.join(name)).expect("copy");
    }
    let kver = String::from_utf8(
        Command::new("uname")
            .arg("-r")
            .output()
            .expect("spawn")
            .stdout,
    )
    .expect("utf8");
    let kver = kver.trim();
    assert!(!kver.is_empty());
    std::fs::create_dir_all(sys.join("var/tmp")).expect("mkdir");
    let kmod = sys.join("lib/modules").join(kver);
    std::fs::create_dir_all(&kmod).expect("mkdir");
    std::fs::write(kmod.join("modules.dep"), b"").expect("write");
    let out = Command::new("dracut")
        .args([
            "--list-modules",
            "-r",
            &sys.to_string_lossy(),
            "--kver",
            kver,
        ])
        .output()
        .expect("spawn");
    assert!(
        out.status.success(),
        "dracut --list-modules failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(
        stdout.lines().any(|line| line == MODULE_NAME),
        "real dracut discovers the {MODULE_NAME} module:\n{stdout}"
    );
}

/// One fake `/boot` for the shipped `update-initramfs.sh`, with stub
/// `dracut` and `lsinitrd` (an image is a text file listing its content).
struct FakeBoot {
    dir: kryprobe_testkit::TempDir,
}

const CAPTURE_UNIT: &str = "etc/systemd/system/kryprobe-boot.service";
const IMAGE: &str = "initramfs-6.12.img";

impl FakeBoot {
    /// A current image plus an independent rescue entry. `dracut_body`
    /// runs with `$out` (the requested image) and `$mode` (`--add` or
    /// `--omit`).
    fn new(dracut_body: &str) -> Self {
        let dir = scratch("update-initramfs");
        let boot = Self { dir };
        std::fs::create_dir_all(boot.path("boot/loader/entries")).expect("mkdir");
        std::fs::create_dir(boot.path("bin")).expect("mkdir");
        for (name, text) in [
            (IMAGE, "original\n"),
            ("vmlinuz-6.12", "kernel"),
            ("vmlinuz-0-rescue", "kernel"),
            ("initramfs-0-rescue.img", "rescue\n"),
        ] {
            std::fs::write(boot.path("boot").join(name), text).expect("write");
        }
        boot.entry("main", "/vmlinuz-6.12", "/initramfs-6.12.img $tuned_initrd");
        boot.entry("rescue", "/vmlinuz-0-rescue", "/initramfs-0-rescue.img");
        boot.tool(
            "dracut",
            &format!("echo \"$*\" >> \"$0.calls\"\nmode=$2 out=$4\n{dracut_body}"),
        );
        boot.tool("lsinitrd", "cat \"$1\"");
        boot
    }

    /// A dracut that builds what it is asked for.
    fn working() -> Self {
        Self::new(&format!(
            "echo rebuilt > \"$out\"\n[ \"$mode\" = --omit ] || echo {CAPTURE_UNIT} >> \"$out\""
        ))
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn entry(&self, name: &str, linux: &str, initrd: &str) {
        std::fs::write(
            self.path("boot/loader/entries")
                .join(format!("{name}.conf")),
            format!("title {name}\nlinux {linux}\ninitrd {initrd}\n"),
        )
        .expect("write");
    }

    fn tool(&self, name: &str, body: &str) {
        let path = self.path("bin").join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    fn run(&self, action: &str) -> (i32, String) {
        let path = std::env::var_os("PATH").expect("PATH");
        let path = std::env::join_paths(
            std::iter::once(self.path("bin")).chain(std::env::split_paths(&path)),
        )
        .expect("join PATH");
        let out = Command::new("sh")
            .arg(workspace_root().join("packaging/dracut/update-initramfs.sh"))
            .args([action, "6.12"])
            .env("PATH", path)
            .env("KRYPROBE_BOOT_DIR", self.path("boot"))
            .output()
            .expect("spawn");
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.code().unwrap_or(-1), text)
    }

    fn read(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.path("boot").join(name)).ok()
    }

    /// The refusal contract: nonzero, and `/boot` is as it was.
    fn assert_refused(&self, action: &str, want: &str) {
        let (code, text) = self.run(action);
        assert_eq!(code, 1, "{text}");
        assert!(text.contains(want), "{want:?} in {text}");
        assert!(!text.contains("updated:"), "{text}");
        assert_eq!(self.read(IMAGE).as_deref(), Some("original\n"), "{text}");
        assert_eq!(self.read("initramfs-6.12.img.pre-kryprobe"), None);
        assert_eq!(self.read("initramfs-6.12.img.kryprobe-new"), None);
    }
}

#[test]
fn update_initramfs_adds_keeps_the_original_and_removes() {
    let boot = FakeBoot::working();
    // Twice: a rebuild must not replace the clean backup with an image
    // that already carries the capture.
    for round in 1..=2 {
        let (code, text) = boot.run("add");
        assert_eq!(code, 0, "round {round}: {text}");
        assert!(text.contains("rescue.conf"), "{text}");
        assert_eq!(
            boot.read(IMAGE),
            Some(format!("rebuilt\n{CAPTURE_UNIT}\n")),
            "round {round}"
        );
        assert_eq!(
            boot.read("initramfs-6.12.img.pre-kryprobe").as_deref(),
            Some("original\n"),
            "round {round}"
        );
    }
    let (code, text) = boot.run("remove");
    assert_eq!(code, 0, "{text}");
    assert_eq!(boot.read(IMAGE).as_deref(), Some("rebuilt\n"));
    assert_eq!(boot.read("initramfs-6.12.img.kryprobe-new"), None);
}

#[test]
fn update_initramfs_failed_build_leaves_boot_untouched() {
    for body in ["exit 1", "echo half > \"$out\"; exit 1"] {
        FakeBoot::new(body).assert_refused("add", "dracut failed");
    }
    FakeBoot::new("echo hollow > \"$out\"").assert_refused("add", "lacks the capture unit");
    FakeBoot::new(&format!("echo {CAPTURE_UNIT} > \"$out\""))
        .assert_refused("remove", "still carries the capture unit");
    let unreadable = FakeBoot::working();
    unreadable.tool("lsinitrd", "exit 1");
    unreadable.assert_refused("add", "cannot list");
}

#[test]
fn update_initramfs_requires_an_independent_entry() {
    let cases: [(&str, &str, &str); 5] = [
        ("same image", "/vmlinuz-0-rescue", "/initramfs-6.12.img"),
        ("alias", "/vmlinuz-0-rescue", "/alias.img"),
        (
            "second image on the line",
            "/vmlinuz-0-rescue",
            "/initramfs-0-rescue.img /initramfs-6.12.img",
        ),
        ("missing image", "/vmlinuz-0-rescue", "/gone.img"),
        ("missing kernel", "/vmlinuz-gone", "/initramfs-0-rescue.img"),
    ];
    for (why, linux, initrd) in cases {
        let boot = FakeBoot::working();
        std::os::unix::fs::symlink(IMAGE, boot.path("boot/alias.img")).expect("symlink");
        boot.entry("rescue", linux, initrd);
        boot.assert_refused("add", "no other bootable entry");
        assert!(
            !boot.path("bin/dracut.calls").exists(),
            "{why}: refused before any build"
        );
    }
}

/// A kdump build (mkdumprd exports `IN_KDUMP`) never gets the module:
/// the crash kernel must save the dump, not wait for a capture.
#[test]
fn check_stays_out_of_kdump_images() {
    if !bash_available() {
        println!("SKIP: check_stays_out_of_kdump_images needs bash on PATH");
        return;
    }
    let dir = scratch("check-kdump");
    let prefix = stage_payload(dir.path());
    let script = format!(
        "dfatal() {{ echo \"fatal: $*\"; }}; moddir='{0}'; . '{0}/module-setup.sh'; check",
        module_dir().display()
    );
    for (in_kdump, want) in [(None, 0), (Some("1"), 1)] {
        let mut cmd = Command::new("bash");
        cmd.args(["-c", &script])
            .env("KRYPROBE_PREFIX", &prefix)
            .env_remove("IN_KDUMP");
        if let Some(value) = in_kdump {
            cmd.env("IN_KDUMP", value);
        }
        let out = cmd.output().expect("spawn");
        assert_eq!(out.status.code(), Some(want), "IN_KDUMP={in_kdump:?}");
        assert!(out.stdout.is_empty(), "a kdump skip is not an error");
    }
}

/// The guide's commands name files this tree ships.
#[test]
fn guide_commands_name_shipped_files() {
    let doc = std::fs::read_to_string(workspace_root().join("docs/kcrypto-dracut-module.md"))
        .expect("guide");
    for path in [
        "packaging/dracut/87kryprobe",
        "packaging/dracut/update-initramfs.sh",
        "packaging/install.sh",
        "packaging/systemd/kryprobe-boot.service",
    ] {
        assert!(doc.contains(path), "guide names {path}");
        assert!(workspace_root().join(path).exists(), "{path} ships");
    }
}
