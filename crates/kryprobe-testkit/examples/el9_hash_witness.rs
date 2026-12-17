// SPDX-License-Identifier: GPL-3.0-or-later
//! Guest-only acceptance witness. No input, no keys, no digest output.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let truth = kryprobe_testkit::hash_digest("sha256", 7)?;
    if (truth.digests, truth.digest_len) != (7, 32) {
        return Err("fixed SHA-256 workload did not complete".into());
    }
    Ok(())
}
