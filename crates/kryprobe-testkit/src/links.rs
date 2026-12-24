// SPDX-License-Identifier: GPL-3.0-or-later
//! Which kernel functions have a probe now, as `bpftool link show` tells it.

use std::process::Command;

/// The probes of `fexit` and `kprobe.session` programs on the whole computer.
/// Several on one function are listed as often.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Hooked {
    /// The BTF ids of the functions with an `fexit` program.
    pub ids: Vec<u32>,
    /// The names of the functions with a `kprobe.multi` or `kprobe.session`
    /// program: bpftool shows no BTF id for them.
    pub names: Vec<String>,
}

impl Hooked {
    /// `None` while bpftool fails, which happens when links come and go.
    #[must_use]
    pub fn now() -> Option<Self> {
        let show = |bpftool| Command::new(bpftool).args(["link", "show"]).output();
        let output = show("bpftool")
            .or_else(|_| show("/usr/sbin/bpftool"))
            .ok()?;
        let text = String::from_utf8(output.stdout).ok()?;
        output.status.success().then(|| Self::parse(&text))
    }

    /// The number of probes.
    #[must_use]
    pub fn count(&self) -> usize {
        self.ids.len() + self.names.len()
    }

    fn parse(output: &str) -> Self {
        let mut hooked = Self::default();
        let mut kind = "";
        for line in output.lines() {
            let words: Vec<&str> = line.split_whitespace().collect();
            if !line.starts_with(char::is_whitespace) {
                kind = words.get(1).copied().unwrap_or("");
            } else if line.contains("attach_type") {
                kind = if line.contains("attach_type trace_fexit") {
                    "fexit"
                } else {
                    ""
                };
            } else if kind == "fexit" {
                let id = words.iter().skip_while(|word| **word != "target_btf_id");
                hooked
                    .ids
                    .extend(id.skip(1).find_map(|id| id.parse::<u32>().ok()));
            } else if kind == "kprobe_multi" && is_address(words[0]) {
                // Address, cookie, function, and the module in brackets.
                let name = words.iter().rfind(|word| !word.starts_with('['));
                hooked.names.extend(name.map(|name| (*name).to_owned()));
            }
        }
        hooked
    }
}

fn is_address(word: &str) -> bool {
    word.len() == 16 && word.bytes().all(|digit| digit.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_kinds_of_probes_are_seen_and_foreign_ones_are_not() {
        let output = "\
15125: tracing  prog 18393
\tprog_type tracing  attach_type trace_fexit
\ttarget_obj_id 1  target_btf_id 105300
15126: tracing  prog 18394
\tprog_type tracing  attach_type trace_fentry
\ttarget_obj_id 1  target_btf_id 105301
15127: kprobe_multi  prog 18395
\tkprobe.multi  func_cnt 1
\taddr             cookie           func [module]
\tffffffff81654360 0                crypto_shash_update
15128: kprobe_multi  prog 18396
\tkprobe.multi  func_cnt 1  missed 3
\taddr             func [module]
\tffffffffc0a54360 xchacha20poly1305_encrypt [libchacha20poly1305]
Error: can't get link by id (15129): Resource temporarily unavailable
15130: raw_tracepoint  prog 18717
\tprog_type tracing  attach_type trace_raw_tp
\ttarget_obj_id 0  target_btf_id 999999
15131: perf_event  prog 18715
\tuprobe /proc/self/fd/18+0x27a60
\turetprobe /proc/self/fd/58+0x315f0  cookie 413
15132: tracing  prog 18397
\tprog_type tracing  attach_type trace_fexit
\ttarget_obj_id 1  target_btf_id 105300
";
        let hooked = Hooked::parse(output);
        assert_eq!(hooked.ids, [105300, 105300]);
        assert_eq!(
            hooked.names,
            ["crypto_shash_update", "xchacha20poly1305_encrypt"]
        );
        assert_eq!(hooked.count(), 4);
        assert_eq!(Hooked::parse(""), Hooked::default());
    }
}
