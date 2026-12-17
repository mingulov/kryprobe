// SPDX-License-Identifier: GPL-3.0-or-later
//! Serialize the resolved object identity, without inventing a path for embedded bytes.
use kryprobe_privilege::ObjectOrigin;

pub(crate) fn receipt(origin: &ObjectOrigin, digest: &str) -> serde_json::Value {
    match origin {
        ObjectOrigin::File(path) => {
            serde_json::json!({"path": path.display().to_string(), "sha256": digest})
        }
        ObjectOrigin::Embedded(name) => {
            serde_json::json!({"path": null, "source": "embedded", "object": name, "sha256": digest})
        }
    }
}
