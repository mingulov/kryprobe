// SPDX-License-Identifier: GPL-3.0-or-later
//! Replay the real writer's released lifecycle formats through the CLI.
use std::io::Write;
use std::process::{Command, Output, Stdio};

use kryprobe_report::{
    KCRYPTO_LIFECYCLE_SESSION_V1, KCRYPTO_LIFECYCLE_SESSION_V2, KCRYPTO_LIFECYCLE_V1,
    KCRYPTO_LIFECYCLE_V2, SessionWriter, validate_lifecycle_session,
};
use kryprobe_testkit::TempDir;
use serde_json::json;

fn stream(version: &str, clean: bool) -> String {
    let mut writer = SessionWriter::new("session:archive");
    writer
        .session_start("request-lifecycle", "evidence:test", "rule:test", version)
        .unwrap();
    let mut row = json!({"schema": version, "request_id":"fixture:request",
        "tfm_id":null, "terminal":"sync", "status":0, "duration_ns":"120"});
    if version == KCRYPTO_LIFECYCLE_V2 {
        row["tfm_flags"] = json!(0);
        row["tfm_flags_state"] = json!("known_fips_false");
        row["setkey_presence"] = json!("successful");
    }
    writer.observation(&row).unwrap();
    if clean {
        writer.coverage(1, 1, 0, vec![], 0, 0).unwrap();
        writer.receipt(true, 1, 1, 0).unwrap();
    } else {
        writer
            .coverage(1, 1, 0, vec![("decode.bad_records", 1)], 0, 0)
            .unwrap();
        writer
            .receipt_partial(1, 1, 0, vec![("decode.bad_records", 1)])
            .unwrap();
    }
    let text = writer.into_string();
    assert!(validate_lifecycle_session(&text).is_empty());
    text
}

fn replay(text: &str, pipe: bool) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kryprobe"));
    cmd.arg("report");
    if pipe {
        let mut child = cmd
            .arg("/dev/stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    } else {
        let tmp = TempDir::named("lifecycle-archive").unwrap();
        let path = tmp.path().join("archive.jsonl");
        std::fs::write(&path, text).unwrap();
        cmd.arg(path).output().unwrap()
    }
}

#[test]
fn both_envelope_versions_replay_the_writers_clean_and_partial_receipts() {
    for (payload, label) in [(KCRYPTO_LIFECYCLE_V1, "v1"), (KCRYPTO_LIFECYCLE_V2, "v2")] {
        for (clean, verdict, code, loss) in [(true, "clean", 0, 0), (false, "partial", 3, 1)] {
            let text = stream(payload, clean);
            let want = format!(
                "lifecycle-session {label} verdict={verdict}\nreceipt: admitted=1 emitted=1 unfinished=0 loss={loss} truncated=false\ncoverage: admitted=1 emitted=1 unfinished=0 loss={loss} unknown=0 filtered=0\n"
            );
            for pipe in [false, true] {
                let out = replay(&text, pipe);
                assert_eq!(
                    out.status.code(),
                    Some(code),
                    "{}",
                    String::from_utf8_lossy(&out.stderr)
                );
                assert_eq!(out.stdout, want.as_bytes());
                assert!(out.stderr.is_empty());
            }
        }
    }
}

#[test]
fn v2_declaration_does_not_bless_a_mixed_or_truncated_archive() {
    let text = stream(KCRYPTO_LIFECYCLE_V2, true);
    let (first, rest) = text.split_once('\n').unwrap();
    let mixed = format!(
        "{first}\n{}",
        rest.replacen(
            KCRYPTO_LIFECYCLE_SESSION_V2,
            KCRYPTO_LIFECYCLE_SESSION_V1,
            1
        )
    );
    let missing = text.lines().take(3).collect::<Vec<_>>().join("\n");
    for bad in [mixed, missing] {
        assert!(!validate_lifecycle_session(&bad).is_empty());
        for pipe in [false, true] {
            let out = replay(&bad, pipe);
            assert_eq!(out.status.code(), Some(2));
            assert!(out.stdout.is_empty(), "no partial success output");
            assert!(!out.stderr.is_empty());
        }
    }
}
