// SPDX-License-Identifier: GPL-3.0-or-later
//! S05: staged release package binds one binary to exactly the BPF
//! objects it allows (T03). Correct object accepted; missing,
//! modified, and wrong-family objects refused before load; empty
//! required pins fail the build. Owned temp dirs only — no global
//! install, no capabilities.

use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn run(cmd: &mut Command) -> std::process::Output {
    cmd.output().expect("spawn")
}

/// `doctor --versions --json` of a staged binary from a neutral CWD
/// with dev object overrides removed, so the exe-bundled tier is the
/// only tier that can resolve.
fn staged_versions(binary: &Path, cwd: &Path) -> serde_json::Value {
    let out = run(Command::new(binary)
        .args(["doctor", "--versions", "--json"])
        .current_dir(cwd)
        .env_remove("KRYPROBE_BPF_DIR")
        .env_remove("KRYPROBE_BPF_OBJ"));
    assert!(
        out.status.success(),
        "doctor --versions exits 0: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_str(&String::from_utf8(out.stdout).expect("utf-8")).expect("json")
}

fn sha256_file(path: &Path) -> String {
    let out = run(Command::new("sha256sum").arg(path));
    assert!(
        out.status.success(),
        "sha256sum works: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("utf-8")
        .split_whitespace()
        .next()
        .expect("digest field")
        .to_owned()
}

fn copy_file(src: &Path, dst: &Path) {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).expect("mkdir");
    }
    std::fs::copy(src, dst).expect("copy");
}

/// S05 matrix: one pinned release stage, four object variants. The
/// release binary is built once by the packaging script; each variant
/// re-stages that same immutable binary with a different object.
#[test]
fn s05_staged_package_binds_binary_to_object() {
    let root = workspace_root();
    let script = root.join("packaging/build-release.sh");
    let kcrypto = root.join("target/kryprobe-bpf/kcrypto.bpf.o");
    let spine = root.join("target/kryprobe-bpf/spine.bpf.o");
    assert!(
        kcrypto.is_file() && spine.is_file(),
        "prebuilt BPF objects required (run `cargo xtask build --bpf` first)"
    );
    let scratch = kryprobe_testkit::TempDir::named("s05-stage").expect("scratch");
    let stage = scratch.path().join("pkg");

    // Two-phase release build + atomic stage + manifest + verify.
    let out = run(Command::new("sh").arg(&script).args(["--dest"]).arg(&stage));
    assert!(
        out.status.success(),
        "build-release.sh exits 0: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let manifest: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(stage.join("manifest.json")).expect("manifest written"),
    )
    .expect("manifest json");
    assert_eq!(manifest["pins_enforced"], true);
    assert_eq!(manifest["kryprobe_release_manifest"], 4);
    assert!(stage.join("bin/kryprobe-workload-helper").is_file());
    assert_eq!(manifest["profile_pins_enforced"], true);
    assert_eq!(manifest["objects"].as_array().expect("objects").len(), 2);
    // Six-payload stage: the spine selftest pair is staged at the
    // elevated layout and recorded in manifest + checksums, but
    // never hash-pinned (pin_digests stays the two production
    // objects).
    let fixture = stage.join("bin/spine_fixture");
    let spine_obj = stage.join("kryprobe-bpf/spine.bpf.o");
    assert!(fixture.is_file(), "release includes spine_fixture");
    assert!(spine_obj.is_file(), "release includes spine.bpf.o");
    assert!(
        !stage.join("bin/kryprobe-bpf/spine.bpf.o").exists(),
        "spine object never under the production-object directory"
    );
    assert_eq!(manifest["fixture"]["path"], "bin/spine_fixture");
    assert_eq!(manifest["fixture"]["sha256"], sha256_file(&fixture));
    assert_eq!(manifest["spine_object"]["name"], "spine.bpf.o");
    assert_eq!(manifest["spine_object"]["path"], "kryprobe-bpf/spine.bpf.o");
    assert_eq!(manifest["spine_object"]["sha256"], sha256_file(&spine_obj));
    let pin_digests = manifest["pin_digests"].as_array().expect("pin_digests");
    assert_eq!(pin_digests.len(), 2, "only production objects are pinned");
    assert!(
        !pin_digests
            .iter()
            .any(|d| d.as_str() == Some(sha256_file(&spine_obj).as_str())),
        "spine object is not hash-pinned"
    );
    let sums = std::fs::read_to_string(stage.join("sha256sums.txt")).expect("sums written");
    assert_eq!(sums.lines().count(), 6, "exactly six checksum lines");
    let pin = manifest["pin_digests"][0]
        .as_str()
        .expect("one pin")
        .to_owned();

    let binary = stage.join("bin/kryprobe");
    let object = stage.join("bin/kryprobe-bpf/kcrypto.bpf.o");
    let lifecycle = stage.join("bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o");
    assert!(lifecycle.is_file(), "release includes the lifecycle object");
    let neutral = scratch.path().join("neutral");
    std::fs::create_dir_all(&neutral).expect("neutral cwd");

    // Correct object: accepted, identity is the staged path + pin.
    let versions = staged_versions(&binary, &neutral);
    assert_eq!(versions["pins_enforced"], true);
    assert_eq!(versions["profile_pins_enforced"], true);
    assert_eq!(versions["kcrypto"]["sha256"], pin.as_str());
    assert_eq!(
        versions["kcrypto"]["path"],
        object.to_str().expect("utf-8 path")
    );
    assert_eq!(
        versions["kcrypto_lifecycle"]["sha256"],
        manifest["pin_digests"][1]
    );
    assert_eq!(
        versions["kcrypto_lifecycle"]["path"],
        lifecycle.to_str().unwrap()
    );

    // Missing object: refused before load (null identity, pins hold).
    let missing = scratch.path().join("missing");
    copy_file(&binary, &missing.join("bin/kryprobe"));
    let versions = staged_versions(&missing.join("bin/kryprobe"), &neutral);
    assert_eq!(versions["pins_enforced"], true);
    assert!(
        versions["kcrypto"].is_null(),
        "missing object has no identity: {versions}"
    );
    assert!(versions["kcrypto_lifecycle"].is_null());

    // Both digests are trusted, but never under each other's name.
    let swapped = scratch.path().join("swapped");
    copy_file(&binary, &swapped.join("bin/kryprobe"));
    copy_file(&lifecycle, &swapped.join("bin/kryprobe-bpf/kcrypto.bpf.o"));
    copy_file(
        &object,
        &swapped.join("bin/kryprobe-bpf/kcrypto-lifecycle.bpf.o"),
    );
    let versions = staged_versions(&swapped.join("bin/kryprobe"), &neutral);
    assert_eq!(versions["profile_pins_enforced"], true);
    assert!(
        versions["kcrypto"].is_null(),
        "swapped aggregate: {versions}"
    );
    assert!(
        versions["kcrypto_lifecycle"].is_null(),
        "swapped lifecycle: {versions}"
    );

    // One-byte-modified object: digest mismatch, refused before load.
    let modified = scratch.path().join("modified");
    copy_file(&binary, &modified.join("bin/kryprobe"));
    let tampered = modified.join("bin/kryprobe-bpf/kcrypto.bpf.o");
    copy_file(&object, &tampered);
    let mut bytes = std::fs::read(&tampered).expect("read");
    bytes[100] ^= 0x01;
    std::fs::write(&tampered, &bytes).expect("write");
    let versions = staged_versions(&modified.join("bin/kryprobe"), &neutral);
    assert_eq!(versions["pins_enforced"], true);
    assert!(
        versions["kcrypto"].is_null(),
        "modified object has no identity: {versions}"
    );

    // Wrong-family object: genuine artifact bytes (the spine
    // object, a different object family — not a previous kcrypto
    // build) under the kcrypto name — wrong identity, refused.
    let wrong_family = scratch.path().join("wrong-family");
    copy_file(&binary, &wrong_family.join("bin/kryprobe"));
    copy_file(&spine, &wrong_family.join("bin/kryprobe-bpf/kcrypto.bpf.o"));
    let versions = staged_versions(&wrong_family.join("bin/kryprobe"), &neutral);
    assert_eq!(versions["pins_enforced"], true);
    assert!(
        versions["kcrypto"].is_null(),
        "wrong-family object has no identity: {versions}"
    );
}

/// S05: `KRYPROBE_REQUIRE_PINS=1` with an empty pin set fails the
/// build instead of shipping a silently unpinned binary.
#[test]
fn s05_empty_required_pins_fail_the_build() {
    let root = workspace_root();
    let cargo = env!("CARGO");
    let out = run(Command::new(cargo)
        .args(["build", "--locked", "-p", "kryprobe-privilege"])
        .current_dir(&root)
        .env("KRYPROBE_REQUIRE_PINS", "1")
        .env_remove("KRYPROBE_PIN_OBJECTS")
        .env_remove("KRYPROBE_PIN_DIGESTS"));
    assert!(
        !out.status.success(),
        "required-but-empty pins must fail the build"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refusing to bake an unpinned binary"),
        "fail-closed reason named: {stderr}"
    );
}

#[test]
fn incomplete_or_ambiguous_profile_pins_fail_the_build() {
    let root = workspace_root();
    let digest = "a".repeat(64);
    for (pins, reason) in [
        (
            format!("kcrypto.bpf.o={digest}"),
            "must bind both kcrypto profiles",
        ),
        (
            format!("kcrypto.bpf.o={digest},kcrypto.bpf.o={digest}"),
            "repeats object",
        ),
        (format!("unknown.bpf.o={digest}"), "unknown object"),
        (
            "kcrypto.bpf.o=bad-digest".to_owned(),
            "must be 64 hex chars",
        ),
    ] {
        let out = run(Command::new(env!("CARGO"))
            .args(["build", "--locked", "-p", "kryprobe-privilege"])
            .current_dir(&root)
            .env("KRYPROBE_REQUIRE_PINS", "1")
            .env("KRYPROBE_PIN_OBJECTS", pins)
            .env_remove("KRYPROBE_PIN_DIGESTS"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "invalid pin map must fail");
        assert!(stderr.contains(reason), "expected {reason}: {stderr}");
    }
}
