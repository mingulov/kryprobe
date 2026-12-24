// SPDX-License-Identifier: GPL-3.0-or-later
//! kryprobe-testkit: dev-only fixtures and golden helpers.
//!
//! 1B-M4: production code must never depend on this crate — the manual
//! clock lives in core (`kryprobe_core::synthetic::ManualClock`) and the
//! stream checker in report (`kryprobe_report::checker`); what remains here
//! is fixtures
//! ([`alg_fixture`]: committed AF_ALG traffic for the privileged
//! exactness suite) and [`assert_golden`] for byte-exact golden files.
//! All dependents wire this crate through `[dev-dependencies]`.

pub mod alg_fixture;
pub mod golden;
pub mod kcrypto_rows;
pub mod kernel_crypto_ledger;
pub mod links;
pub mod tempdir;

pub use alg_fixture::{
    BurstCounts, CipherCounts, FixtureError, HashCounts, aead_decrypt_bad_tag, aead_roundtrip,
    burst_encrypt, hash_digest, hash_digest_multi, skcipher_canary_roundtrip, skcipher_roundtrip,
};
pub use golden::{UPDATE_ENV_VAR, assert_golden};
pub use tempdir::TempDir;

/// The program `name` from the `examples` folder of a crate. Every `cargo test`
/// of the whole workspace builds it; with one test only, build it first with
/// `cargo build --example`. Cargo decides how far above the test program its
/// folder is.
#[must_use]
pub fn example_program(name: &str) -> std::path::PathBuf {
    let test = std::env::current_exe().expect("path of the test program");
    let mut places = test
        .ancestors()
        .map(|folder| folder.join("examples").join(name));
    places
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("{name} is not built: run `cargo test --workspace --no-run`"))
}
