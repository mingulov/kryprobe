// SPDX-License-Identifier: GPL-3.0-or-later
//! Help texts.

/// The list of commands.
pub const USAGE: &str = "\
usage: kryprobe <command> [options]

KryProbe shows which crypto the Linux kernel does, and for whom.

record (needs root, or `kryprobe caps grant` once):
  report                   what the whole system does in one minute
  report --interval 60s    the same, every 60 seconds until Ctrl-C
  watch                    a new table every 5 seconds until Ctrl-C
  run -- COMMAND           what one command does
  library-counts           calls of the kernel's crypto library

read saved files:
  report FILE              show a file
  diff OLD NEW             what is new, gone or different
  export --format F FILE   as a CBOM or as metrics of OpenTelemetry

prepare:
  doctor                   whether KryProbe can work on this computer
  caps grant|status|revoke captures without root
  service                  a unit of systemd that records all the time

more:
  check --policy FILE      compare the whole system with a policy
  boot                     record a system start
  inspect --pid N          facts about one process

options:
  -h, --help      this text; `kryprobe <command> --help` for a command
  -V, --version   the version; without a command
  -v, --verbose   details about the capture itself
  --json          output for programs, where the command has one

exit codes: 0 complete; 1 internal error; 2 wrong usage or input;
  3 something is missing, and the output says what; 4 this computer or user
  cannot do it; 5 this boot was already recorded (boot); 10 policy violation
  (check).
";

/// Help of one command, `None` when there is no such command.
#[must_use]
pub fn of_command(command: &str) -> Option<&'static str> {
    Some(match command {
        "report" => REPORT,
        "watch" => WATCH,
        "run" => RUN,
        "diff" => DIFF,
        "export" => EXPORT,
        "service" => SERVICE,
        "library-counts" => LIBRARY_COUNTS,
        "doctor" => DOCTOR,
        "caps" | "token" => CAPS,
        "check" => CHECK,
        "boot" => BOOT,
        "inspect" => INSPECT,
        _ => return None,
    })
}

const REPORT: &str = "\
usage: kryprobe report [--duration T] [--interval T] [options] [filters]
       kryprobe report FILE [filters]
       kryprobe report --compare-rng-reference FILE

Records the calls of the kernel's crypto API and crypto library on the whole
system and shows them: who called, which algorithm, key size, result and why.
With FILE it shows a saved file, `-` for standard input; that needs no
privileges.

  --duration T     how long: 90, 90s, 5m, 2h or 1d (default: 60s)
  --interval T     a report every T, without --duration until Ctrl-C. Each call
                   is in exactly one interval
  --json           JSON lines, the format to save (same as --format jsonl)
  -o, --out FILE   write to FILE. With --interval --json, records are added to
                   it, and a renamed file (log rotation) starts a new one
  --metrics-file FILE  with --interval: the totals so far for Prometheus, as
                   node_exporter reads them. Replaced after each interval
  --wide           more columns: program, user, service, driver
  --all            all rows, each process for itself, and calls inside calls
  --no-library     without the calls of the crypto library: starts faster
  --keys           the keys in use at the end: how old they are, and how many
                   calls and bytes the most used one had. Never the keys
  --cost           how much processor time KryProbe itself takes (needs root).
                   Until the end the kernel measures all BPF programs, which
                   makes each run of them a little slower
  -v, --verbose    details about the capture

filters (of a capture or a FILE; the totals follow them):
  --pid N                 same as --filter-pid N
  --cgroup PATH           a cgroup and all below it, same as --filter-cgroup
  --filter-comm NAME      name of the thread or process
  --filter-uid N          user ID
  --filter-algorithm A    such as 'gcm(aes)' or '*aes*'
  --filter-driver D       such as 'aesni*'
  --filter-origin O       self-test, random, signature, dm-crypt, ipsec, tls,
                          af_alg, other, or a kernel function
  --filter-result R       ok, error, queued, or an error such as EBADMSG
  --filter-service S, --filter-container ID, --filter-cgroup-id N
  `*` stands for any text. The same filter twice means one or the other.
  Different filters must all match.

examples:
  sudo kryprobe report --duration 10s
  sudo kryprobe report --duration 1m --filter-origin af_alg
  sudo kryprobe report --interval 1m --json -o crypto.jsonl
  kryprobe report crypto.jsonl --filter-service sshd.service

older reports, for the whole system and at most one day. They keep their form:
  --format json                      one document, cannot be read back
  --format workload-json             calls for each cgroup, one document
  --group-by none|cgroup|container   calls for each cgroup or container, text
  --workload-metadata FILE           names for cgroups
  --expose-stack-ips                 kernel addresses of call stacks (sensitive;
                                     with --format json)
  --kcrypto-profile request-lifecycle  follow single requests, without callers
                                     (Linux 7.0 or newer)
  --require-ready --session-out FILE   first count 32 own test calls. Start your
                                     work after 'kryprobe: live canary=32/32'.
                                     Without all 32, exit 4 and no report
  --exclude-selftest                 hide these test calls
  They take --filter-pid, --filter-uid and --filter-comm, which only hide rows
  of callers, and --filter-cgroup-id.

--compare-rng-reference compares the counts of a --session-out file with one
known pattern of the kernel's random number generator. It does not prove where
calls came from.

exit codes: 0 complete; 3 something is missing, and the report says what;
  4 this computer or user cannot record; 2 wrong usage or damaged FILE;
  1 internal error. Older reports normally end with 3.
";

const WATCH: &str = "\
usage: kryprobe watch [--interval T] [--duration T] [filters]

Shows a table of the kernel's crypto calls every 5 seconds until Ctrl-C. In a
terminal each table takes the place of the last one, with as many rows as fit.
It takes the options of `kryprobe report --interval 5s`, which shows one table
below the other: see `kryprobe report --help`.

With --group-by, --workload-metadata or --kcrypto-profile request-lifecycle it
shows one older report at the end, after at most one day.

examples:
  sudo kryprobe watch
  sudo kryprobe watch --interval 1s --filter-comm curl

exit codes: as `kryprobe report`.
";

const RUN: &str = "\
usage: kryprobe run [-o FILE] [--json] [filters] -- COMMAND [ARGUMENT...]

Starts COMMAND and shows which kernel crypto it and all its child processes
use. The report follows on standard error when COMMAND has ended, or goes to
FILE. Must be started as root. With `sudo`, COMMAND runs as the user who
called sudo, not as root.

  -o, --out FILE   write the report to FILE
  --json           JSON lines instead of a table; needs -o
  --wide, --all, -v and filters: see `kryprobe report --help`

Not seen: what COMMAND lets others do, such as a service or the kernel's
threads for disk encryption, and crypto in the program itself, such as in
OpenSSL.

examples:
  sudo kryprobe run -- cryptsetup benchmark
  sudo kryprobe run -o crypto.txt -- ./my-tests --all

exit codes: that of COMMAND, 128+N when signal N ended it, 126 or 127 when it
  could not be started. When COMMAND ended with 0: 3 if the report is
  incomplete, 1 if it could not be saved. When KryProbe cannot start: 1, 2
  or 4, and COMMAND did not run.
";

const DIFF: &str = "\
usage: kryprobe diff [filters] OLD NEW

Compares two files of `kryprobe report --json`: shows what only OLD or only
NEW has. A row is a command with an algorithm, driver, key size, operation,
result and origin; numbers of calls do not matter. `-` is standard input.

  --all            also rows that both files have, with their calls
  filters          see `kryprobe report --help`

example:
  kryprobe diff before-update.jsonl after-update.jsonl

exit codes: 0, also with differences; 3 a file is not complete, so something
  can be missing; 2 wrong usage or damaged file; 1 internal error.
";

const EXPORT: &str = "\
usage: kryprobe export --format cyclonedx|otlp [filters] FILE

Writes a file of `kryprobe report --json` to standard output in the format of
another program. `-` is standard input.

  --format cyclonedx   which crypto was in use, and by which programs: a CBOM in
                       CycloneDX 1.6
  --format otlp        metrics of OpenTelemetry: a line of JSON for each interval,
                       at once when it is finished
  filters              see `kryprobe report --help`

examples:
  kryprobe export --format cyclonedx crypto.jsonl > cbom.json
  kryprobe report --interval 60s --json | kryprobe export --format otlp - >> FILE

exit codes: 0 complete; 3 something is missing in the file; 2 wrong usage or
  damaged file; 1 internal error.
";

const SERVICE: &str = "\
usage: kryprobe service [--interval T] [--metrics-file FILE] [filters]

Prints a unit of systemd that records all the time into
/var/log/kryprobe/crypto.jsonl. It changes nothing on this computer.

  --interval T         a report every T (default: 60s)
  --metrics-file FILE  also write the totals so far for Prometheus
  --no-library, filters  see `kryprobe report --help`

examples:
  kryprobe service | sudo tee /etc/systemd/system/kryprobe.service
  sudo systemctl daemon-reload
  sudo systemctl enable --now kryprobe.service
  sudo kryprobe report /var/log/kryprobe/crypto.jsonl

The file grows without a limit: docs/monitoring.md has a setting for logrotate.

exit codes: 0 printed; 2 wrong usage; 1 internal error.
";

const LIBRARY_COUNTS: &str = "\
usage: kryprobe library-counts --duration T [--all] [--format json|human]

Counts calls of functions of the kernel's crypto library, which WireGuard and
others use without the crypto API. It tells no callers. One function can call
another, so never add the rows.

  --duration T   1s to 5m (required)
  --all          count every function KryProbe knows (ChaCha20-Poly1305,
                 Curve25519, BLAKE2s, MD5, SHA-1, SHA-2, HMAC, ARC4, DES, AES
                 key setup); without it only the two ChaCha20-Poly1305
                 scatterlist functions
  --format F     json or human (default: human in a terminal, else json)

It needs root; `kryprobe caps grant` is not enough. A function that was not
counted is named with the reason.

exit codes: 0 complete; 3 something could not be counted; 4 nothing could;
  2 wrong usage; 1 internal error.
";

const DOCTOR: &str = "\
usage: kryprobe doctor [--json] [--versions]

Tells whether KryProbe can record on this computer and for this user, and what
to do if not.

  -v, --verbose   every check that was made
  --json          every check, for programs
  --versions      versions of the program and its BPF files instead

exit codes: 0 ready; 3 not everything works; 2 wrong usage; 1 internal error.
";

const CAPS: &str = "\
usage: kryprobe caps grant [--bin PATH] [--receipt PATH] [--force]
       kryprobe caps status [--bin PATH]
       kryprobe caps revoke [--bin PATH] [--force]

grant: run once as root. The program file gets the capabilities CAP_BPF and
  CAP_PERFMON, so that captures need no root. Every user who may start the
  program can then record the whole system. The file and its directories must
  belong to root. Repeat it after each update: a new file has none.
status: show the capabilities of the program file. Needs no privileges.
revoke: take the capabilities away again. Needs root.

  --bin PATH      the program file (default: this one)
  --receipt PATH  write the receipt to this file instead of standard output
  --force         also for another program than this one, or replace a receipt

`kryprobe token mint` and `token status` are the old names.

exit codes: 0 done; 3 the capabilities cannot be read; 4 not possible for this
  user or file system; 2 wrong usage; 1 internal error.
";

const CHECK: &str = "\
usage: kryprobe check --policy FILE [--duration T] [--filter-cgroup-id N]

Records the whole system (default: 60s) and compares it with a policy: a JSON
file that names forbidden algorithms, drivers or callers. The policy is read
before the capture starts. See docs/policy.md.

  --policy FILE              the policy (required)
  --duration T               1s to 24h
  --filter-cgroup-id N       only calls of one cgroup, that of the caller at the
                             time of the call
  --workload-metadata FILE   names for cgroups (with --filter-cgroup-id)
  --kcrypto-profile P        api-returns (default) or request-lifecycle: single
                             requests, without callers (Linux 7.0 or newer)

The verdict goes to standard output, its details to standard error.

example policy:
  {\"version\": 1, \"rules\": [
    {\"id\": \"no-md5\", \"source\": \"kernel-crypto\",
     \"match\": {\"stage\": \"returned\", \"algorithm\": \"md5\"}, \"decision\": \"deny\"}
  ]}

exit codes: 10 violation; 3 none seen, which does not prove that there was none,
  so it is never 0; 4 this computer or user cannot record; 2 wrong usage;
  1 internal error.
";

const BOOT: &str = "\
usage: kryprobe boot capture [--duration T] [--run-root DIR] [--store-root DIR] [--boot-id ID]
       kryprobe boot finalize [--run-root DIR] [--store-root DIR] [--boot-id ID]
       kryprobe boot persist [--run-root DIR] [--store-root DIR] [--boot-id ID]
       kryprobe boot units [--prefix P] [--out-dir DIR]

Records a system start, before the disks are unlocked. See
docs/kcrypto-boot-capture.md. systemd starts these commands:

  capture    first counts 32 own test calls, then records into
             /run/kryprobe/boot/<boot-id>/. The boot does not wait for it
  finalize   after capture, also when it failed: saves the result of the
             service, and the reason when there is no recording. Always exit 0
  persist    copies the files to /var/lib/kryprobe/boot/<boot-id>/ and writes
             SHA256SUMS
  units      prints the unit files, or writes them with --out-dir

  --duration T       1s to 24h (default: 30s)
  --run-root DIR     default /run/kryprobe/boot
  --store-root DIR   default /var/lib/kryprobe/boot
  --boot-id ID       default /proc/sys/kernel/random/boot_id
  --prefix P         where KryProbe is installed: /usr/lib/kryprobe for a
                     package, /usr/local for the tar file
  --out-dir DIR      an existing directory for the unit files

The variables KRYPROBE_BOOT_RUN_ROOT, KRYPROBE_BOOT_STORE_ROOT and
KRYPROBE_BOOT_ID do the same as the options, which come first.

exit codes: 0 done; 3 incomplete or stopped (capture); 4 recording is not
  possible (capture); 5 this boot was already recorded (capture); 2 wrong usage;
  1 the files cannot be written, or an internal error.
";

const INSPECT: &str = "\
usage: kryprobe inspect --pid N [--json]

Shows user, capabilities, namespaces and cgroup of one process.

exit codes: 0 done; 1 no such process, or an internal error; 4 not allowed: a
  process of another user needs root; 2 wrong usage.
";

#[cfg(test)]
mod tests {
    use super::*;

    /// The first words of `usage:` lines, and nothing is wider than a terminal.
    #[test]
    fn every_command_has_help_that_fits_into_a_terminal() {
        for command in [
            "report",
            "watch",
            "run",
            "diff",
            "export",
            "service",
            "library-counts",
            "doctor",
            "caps",
            "check",
            "boot",
            "inspect",
        ] {
            assert!(USAGE.contains(command), "{command}");
            let help = of_command(command).expect(command);
            assert!(
                help.starts_with(&format!("usage: kryprobe {command} ")),
                "{command}"
            );
            assert!(help.contains("\nexit codes: "), "{command}");
        }
        assert_eq!(of_command("token"), of_command("caps"), "the old name");
        let texts = [USAGE, REPORT, WATCH, RUN, DIFF, LIBRARY_COUNTS, DOCTOR];
        let more = [CAPS, CHECK, BOOT, INSPECT];
        for line in texts.iter().chain(&more).flat_map(|text| text.lines()) {
            assert!(
                line.len() <= 80 || line.contains("kryprobe boot capture"),
                "{line}"
            );
        }
    }

    /// Messages are for people who do not know the source code.
    #[test]
    fn texts_have_no_words_of_the_developers() {
        fn sources(folder: &std::path::Path, files: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(folder).expect("folder") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    sources(&path, files);
                } else if path.extension().is_some_and(|name| name == "rs") {
                    files.push(path);
                }
            }
        }
        let mut files = Vec::new();
        let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        sources(&folder, &mut files);
        assert!(files.len() > 20, "{files:?}");
        let mut found = Vec::new();
        for file in files {
            let text = std::fs::read_to_string(&file).expect("source");
            let program = text.split("#[cfg(test)]\nmod tests").next();
            let lines = program.into_iter().flat_map(str::lines).enumerate();
            for (number, line) in lines {
                let line = line.trim_start();
                let text = match (line.find('"'), line.rfind('"')) {
                    _ if line.starts_with("//") => continue,
                    (Some(first), Some(last)) if first < last => &line[first..last],
                    _ if line.ends_with('\\') => line,
                    _ => continue,
                };
                for word in [
                    " v0.1",
                    " v0.5",
                    " M1",
                    " M2",
                    "P2/P3",
                    "thin spine",
                    "thin-spine",
                    "rundir",
                    "darkened by",
                    "capability gate",
                    " gated ",
                    " leg ",
                    "statistics: {",
                ] {
                    if text.contains(word) {
                        found.push(format!("{}:{}: {line}", file.display(), number + 1));
                    }
                }
            }
        }
        assert!(found.is_empty(), "{found:#?}");
    }
}
