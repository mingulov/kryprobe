// SPDX-License-Identifier: GPL-3.0-or-later
//! Only for tests: traffic for the kernel's crypto API, expected outputs and
//! temporary folders. All crates name it in `[dev-dependencies]`.

pub mod alg_fixture;
pub mod capture_gate;
pub mod golden;
pub mod kcrypto_rows;
pub mod lane;
pub mod links;
pub mod tempdir;

pub use alg_fixture::{
    BurstCounts, CipherCounts, FixtureError, HashCounts, aead_decrypt_bad_tag, aead_roundtrip,
    burst_encrypt, hash_digest, hash_digest_multi, skcipher_canary_roundtrip, skcipher_roundtrip,
};
pub use golden::{UPDATE_ENV_VAR, assert_golden};
pub use tempdir::TempDir;

/// A test that needs root says so when the computer lacks something else.
/// `scripts/root-tests.py` accepts only this text, and `docs/development.md`
/// lists the names of the things.
pub fn skip_needs(test: &str, thing: &str) {
    println!("SKIP (env-gated): {test} requires {thing}; see docs/development.md");
}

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
