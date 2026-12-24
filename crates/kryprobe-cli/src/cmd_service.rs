// SPDX-License-Identifier: GPL-3.0-or-later
//! `service`: a unit of systemd that records all the time.

use std::fmt::Write as _;
use std::io::Write;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

/// The unit makes this folder.
pub(crate) const LOG_FILE: &str = "/var/log/kryprobe/crypto.jsonl";

/// Prints the unit that runs `kryprobe report` with `arguments`.
pub(crate) fn run(
    arguments: &[String],
    metrics_file: Option<&Path>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let program = match std::env::current_exe().and_then(std::fs::canonicalize) {
        Ok(program) => program,
        Err(err) => {
            let _ = writeln!(stderr, "service: cannot find this program: {err}");
            return 1;
        }
    };
    if !only_root_changes(&program) {
        let _ = writeln!(
            stderr,
            "service: {0} can be changed by users other than root, and the service runs it as \
             root; install KryProbe and use the installed program",
            program.display()
        );
    }
    let Some(text) = unit(&program, arguments, metrics_file) else {
        let _ = writeln!(stderr, "service: control characters are not possible here");
        return 2;
    };
    if let Err(err) = stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        let _ = writeln!(stderr, "service: cannot write standard output: {err}");
        return 1;
    }
    0
}

fn only_root_changes(program: &Path) -> bool {
    let safe_file =
        std::fs::metadata(program).is_ok_and(|file| file.uid() == 0 && file.mode() & 0o022 == 0);
    let safe_folder = program
        .parent()
        .is_some_and(|parent| kryprobe_privilege::filecaps::checked_mint_directory(parent).is_ok());
    safe_file && safe_folder
}

/// A word as systemd reads it back; `None` with control characters.
fn quoted(word: &str) -> Option<String> {
    if word.chars().any(char::is_control) {
        return None;
    }
    let text = word.replace('%', "%%");
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-=:,@%$+".contains(c);
    if !text.is_empty() && text.chars().all(plain) {
        return Some(text);
    }
    Some(format!(
        "\"{}\"",
        text.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

fn unit(program: &Path, arguments: &[String], metrics_file: Option<&Path>) -> Option<String> {
    let mut command = quoted(program.to_str()?)?;
    for argument in arguments {
        let _ = write!(command, " {}", quoted(argument)?);
    }
    // Only in commands it is the begin of a variable.
    let command = command.replace('$', "$$");
    // The service sees all other folders as read-only. This one can belong to
    // another user than root.
    let (metrics, also) = match metrics_file.and_then(Path::parent) {
        Some(folder) => (
            format!("ReadWritePaths={}\n", quoted(folder.to_str()?)?),
            " CAP_DAC_OVERRIDE",
        ),
        None => (String::new(), ""),
    };
    Some(format!(
        "\
# Written by `kryprobe service`, version {version}.
[Unit]
Description=Record the use of the kernel's crypto with KryProbe
Documentation=https://github.com/mingulov/kryprobe

[Service]
ExecStart={command}
# 3: something is missing in the file, which says what.
SuccessExitStatus=3
Restart=on-failure
RestartSec=30
# 2: wrong options; 4: this computer cannot record.
RestartPreventExitStatus=2 4

LogsDirectory=kryprobe
LogsDirectoryMode=0700
{metrics}ProtectSystem=strict
NoNewPrivileges=yes
# For the messages of the kernel about loaded modules.
RestrictAddressFamilies=AF_NETLINK
CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_SYS_ADMIN CAP_SYS_RESOURCE CAP_SYS_PTRACE CAP_SYSLOG CAP_DAC_READ_SEARCH{also}

[Install]
WantedBy=multi-user.target
",
        version = env!("CARGO_PKG_VERSION"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_reach_the_program_unchanged() {
        for (word, expected) in [
            ("--interval", "--interval"),
            ("/usr/bin/kryprobe", "/usr/bin/kryprobe"),
            ("50%", "50%%"),
            ("$HOME", "$HOME"),
            ("*aes*", "\"*aes*\""),
            ("a b", "\"a b\""),
            ("say \"hi\" \\", "\"say \\\"hi\\\" \\\\\""),
            ("", "\"\""),
        ] {
            assert_eq!(quoted(word).as_deref(), Some(expected));
        }
        let words = ["$HOME".to_owned()];
        let text = unit(
            Path::new("/usr/bin/kryprobe"),
            &words,
            Some(Path::new("/$a/x")),
        );
        let text = text.expect("a unit");
        assert!(
            text.contains("\nExecStart=/usr/bin/kryprobe $$HOME\n"),
            "{text}"
        );
        assert!(text.contains("\nReadWritePaths=/$a\n"), "{text}");
        // A new line would begin a setting of its own.
        assert_eq!(quoted("x\nExecStartPre=/tmp/evil"), None);
    }

    #[test]
    fn the_unit_can_write_where_the_options_say() {
        let words = ["report".to_owned(), "--json".to_owned()];
        let text = |metrics| unit(Path::new("/usr/bin/kryprobe"), &words, metrics).expect("a unit");
        let with = text(Some(Path::new("/var/lib/node exporter/kryprobe.prom")));
        assert!(
            with.contains("\nReadWritePaths=\"/var/lib/node exporter\"\n"),
            "{with}"
        );
        // The folder can belong to the user of `node_exporter`.
        assert!(with.contains(" CAP_DAC_OVERRIDE\n"), "{with}");
        let without = text(None);
        assert!(!without.contains("ReadWritePaths"), "{without}");
        assert!(!without.contains("CAP_DAC_OVERRIDE"), "{without}");
        assert!(without.contains("\nExecStart=/usr/bin/kryprobe report --json\n"));
    }
}
