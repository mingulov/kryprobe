<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Changelog

All notable user-facing changes. The `kryprobe.event/v0` session schema is
frozen and never appears here; any schema change requires an ADR plus a
version bump.

## Unreleased

### Fixed

- The table of `--kcrypto-profile request-lifecycle` did not say when events were lost. Now it has a line `MISSED`
  with their number. JSON had it already.

## 0.13.0 - 2026-12-24

KryProbe can run all the time, and other programs can use what it finds.

### New

- **`kryprobe service`** prints a unit of systemd that records all the time. A new page tells
  [how to run it](docs/monitoring.md), with log rotation and monitoring.
- **`--metrics-file FILE`** writes the totals for Prometheus after each interval.
- **`kryprobe export`** writes a saved file as a CBOM (CycloneDX 1.6), or as metrics for OpenTelemetry.
- **`--keys`** shows the keys in use by algorithm and size: how many, how old, and how often the most used one was used.
  It never shows the keys themselves.
- **`--cost`** shows how much processor time KryProbe itself takes.

### Fixed

- A kernel module that was loaded, used and removed again between two looks at the tables was not noticed. Now the
  report says that something is missing.

### For developers

- The same commit and tools give the same bytes in every folder.
- Rust 1.101.0.

## 0.12.0 - 2026-12-24

A smaller project: about 100,000 lines less, most of them tools for measuring and demonstrations. What
`report`, `watch` and `run` show is as before.

### Can affect your scripts

- **Policy files for `check` are JSON.** A YAML file is refused with a hint how to convert it. The rules
  mean the same.
- Removed commands: `selftest`, which tested only itself, and `backends`, whose one useful line is in `doctor`.
- **`doctor --json` has fewer rows:** those of the second, unused sensor are gone. These are `synthetic`
  in `backends`, the checks `prog_load_minimal`, `attach_cookies` and `uprobe_multi_link_self`, and `spine`
  with `--versions`.
- `KRYPROBE_PIN_DIGESTS`, for people who build KryProbe, is gone. `KRYPROBE_PIN_OBJECTS` does the
  same and names the files.
- `--source` and the variable for it still accept their one value, `kernel-crypto`. Help and
  manuals do not name them any more.
- The packages contain only pages for users. The others are on the web, and the packages link to them.

### New

- **Manual page** `kryprobe(1)`, and **completion** of commands and options for bash, zsh and fish, in the DEB, RPM and tar
  packages.
- **Short pages** for [installation](docs/deployment.md), [problems](docs/runbook.md) and
  [the meaning of the numbers](docs/kcrypto-evidence.md), and a list of
  [everything KryProbe reads](docs/kcrypto-capture-allowlist.md). A new page says [what stays stable](docs/versioning.md).
- **`watch` is a live view** in a terminal: each table takes the place of the last one and fits the window.
- **An example** of a saved report is in the packages: `kryprobe report /usr/share/doc/kryprobe/docs/example.jsonl`.
- **The installer** of the tar package says what to do next, has a short `--help`, and names the packages with the
  programs that it needs.

### For developers

- The version is only in `Cargo.toml`. `scripts/release.sh X.Y.Z` makes a release: tag, build, comparison of two
  builds, draft.
- 14 packages of other people less. One scanner for known weaknesses and licences instead of two.
- Checks in CI share one cache, and pull requests test three kernels instead of all.

## 0.11.0 - 2026-12-24

Reports show for whom the kernel uses its crypto library, not only the crypto API.

### Can affect your scripts

- **`report`, `watch` and `run` can have a second table**, for the crypto library. The first table
  and its total are as before. `--no-library` switches the second one off.
- **JSON lines have the new record `library_calls`**, and `start`, `interval` and `end` have fields for
  the library. The format is still `kryprobe.intervals/v2`, and 0.10 can read these files: it says that they have
  records it does not know, and ends with exit code 3.

### New

- **Calls of the crypto library**, which WireGuard, TCP-MD5, BLAKE2s of the random number generator and, in
  newer kernels, more and more others make without the crypto API: about 130 functions, with callers, origin,
  key size, tag size and failed authentication.
- **Public-key operations** by algorithm: RSA, ECDSA, ML-DSA, DH, ECDH and Curve25519.
- The origin `wireguard`. The random number generator of `/dev/urandom` has the origin `random`.
- Reports say how many functions of the library cannot be observed on the running kernel, and `-v` names them.
  `diff` does not compare calls of functions that only one of the two kernels lets KryProbe observe.
- Functions of modules that are loaded during a capture are observed from then on. That interval says that
  something is missing.
- New reasons for something missing: `skipped_library_probes` and `library_caller_table_full`. Both are about
  the library only.

### Fixed

- Some calls were taken for calls inside others, so they were missing from the table and only `--all` showed them:
  hashes of a key derivation (`keyctl`, Kerberos) and allocations by `crypto_clone_*` and `crypto_get_default_*`.
- `diff` said "no calls in either of them" when the only calls were of functions that it does not compare.

## 0.10.0 - 2026-12-24

One good report: the same rows for people and for programs, with key sizes, errors and the
names of programs and services.

### Can affect your scripts

- **`report` and `watch` have a new table**, and `report` ends with exit code 0 when nothing
  is missing. Until now it ended with 3 in most cases. The [older reports](docs/older-reports.md) with
  `--format json`, `--group-by`, `--require-ready` and some other options are as before.
- **JSON lines have the format `kryprobe.intervals/v2`**, also those of `report --format jsonl`,
  which wrote `kryprobe.event/v0` before. Version 1 can still be read. A long capture
  goes on in its old file with new lines, which 0.9 cannot read.
- **Rows differ in more facts:** user, key size and error. So one row of 0.9 can be several.
- **`watch` shows a table every 5 seconds** until Ctrl-C. It showed one table at the end.
- **Filters apply to all totals.** `--filter-pid`, `--filter-uid` and `--filter-comm` left the first
  table as it was. The table says how many other calls there were.
- **`caps grant`, `caps status` and `caps revoke`** are the new names of `token mint` and `token status`,
  which still work. `caps status` prints one line.
- **`doctor` prints a few lines.** `doctor -v` has the long list, and `doctor --json` is as before.
- Files written with `sudo` belong to the user who called it, when that user could have
  made them there.
- A closed pipe, as in `| head`, is no error any more.
- `report session.json`, for the file of `--session-out`, shows a table. The file itself is JSON.
- `--workload-metadata` is refused for root, which never read it.
- `watch` does not end any more when its standard input is closed.
- `library-counts` prints a table when its output is a terminal. In a pipe or a file it is JSON as before.
- `kryprobe.workload-report.v1`, the workload report of the first versions, needs KryProbe 0.9 to be read.
- Removed, because they never worked: the commands `plan`, `observe` and `selftest token-smoke`, the
  option `--token` and the variable `KRYPROBE_TOKEN`.

### New

- **Key sizes** for each caller, also for keys that were set before the capture, for example of
  encrypted disks and IPsec. For such an older key the size is unknown for hashes (`hmac`), up to Linux 6.18
  also for `ccm` and `rfc7539`, and on Linux 5.10 for all ciphers except `chacha20`.
- **Errors by name**, such as `EBADMSG`, for each caller.
- **Names:** the process and its program, the service, the container and the cgroup path. They are those of the
  last call, so a process that started another program has the new name.
- **`run -- COMMAND`** shows what one command and its child processes do.
- **`diff OLD NEW`** shows what is new or gone, for example after an update of the kernel.
- **Filters** by algorithm, driver, origin, result, cgroup, service and container, with `*`, for captures
  and for saved files.
- **Each operation counts once.** The kernel works in layers: `gcm(aes)` calls `ctr(aes)`. The inner calls are
  marked and left out of the table; `--all` shows them. This needs root: after `caps grant` alone, KryProbe
  cannot tell them apart and says for how many calls that is so.
- The origin `other` names the kernel function that called.
- **The origin belongs to the place that called**, not to the first call of a process with an algorithm.
  A process that uses SHA-512 for signatures and for random numbers has two rows.
- Requests that the kernel finishes later (`cryptd`) have an algorithm and a driver. They had only a number.
- Facts about each driver in JSON and with `-v`: module, priority, self-test and, on Red Hat's kernels,
  whether FIPS mode allows it.
- Names of computer, kernel and FIPS mode at the beginning of each report.
- Usual short forms: `-o`, `-v`, `-V`, `--json`, `--pid`, `--cgroup`, `--option=value`, times such as `5m`, `help`,
  and `report -` for standard input. `--system` is no longer needed.
- `--interval` captures can be filtered.

### Fixed

- Error numbers could come from another process.
- One process that ran for two users had one row.
- `fips` says `unsupported` on a kernel without a FIPS mode, instead of `unreadable`.
- In a container with its own process IDs, the report says that its numbers are those of the host.
- Messages and unit files are in plain words.
- The BPF programs used 504 of the 512 bytes of stack that the kernel allows. Now it is 408, and the build
  checks it.

## 0.9.0 - 2026-12-24

Counts and names are right in cases where they were not, and a long capture
survives what happens in hours and days.

### Can affect your scripts

- **Exit code 4 instead of an empty report** when no hook can work, for example on
  a kernel in lockdown mode `confidentiality` or on Linux 6.0. The message
  names the reason.
- **`--filter-cgroup-id` filters.** The table and its total had the calls of all
  cgroups. The last line now has both totals. A saved `workload-json` file still
  keeps all rows.
- **Work in a softirq has no process.** It was charged to the process that
  happened to run at that moment, so a report could name the wrong program,
  mostly for received IPsec packets. Such rows have the command `(softirq)`, and
  in JSON `context` `softirq`, `tgid` 0 and `comm` `null`.
- **`--out` refuses a symbolic link and the file of a running `--interval` capture.**
  It replaced both. When the file cannot be written at the end of a capture, the
  report goes to standard output and the exit code is 1.
- `report FILE` goes on after a damaged line, says which intervals are missing and
  exits with 3. It refused the whole file with 2.
- `token mint` refuses in a container that does not have the capabilities, and a
  capability that a file cannot give is named. The program could not be started
  any more after such a `mint`.

### New

- **No missed calls on busy CPUs with Linux 6.14 and newer.** Kernels with the
  preemption mode `full` or `lazy` skipped probe runs when several busy tasks shared
  a CPU: 44 % of the calls in one test. KryProbe now chooses another kind of
  probe on these kernels, and `doctor` says which one. Older kernels with `full`
  still need the boot option `preempt=voluntary`. See
  [Missed calls on busy CPUs](docs/kcrypto-support.md#missed-calls-on-busy-cpus).
- Skipped probe runs are shown for each kernel function, in tables and as the
  counters `kernel_misses:<function>` in JSON.
- One more hook, `crypto_shash_tfm_digest`. fscrypt, fs-verity, NVMe authentication
  and ESSIV use it, and on newer kernels (6.12 to 7.4) their digests were not seen.
- `start` records of `--interval` have `probes`, the kind of probe, and
  `origins_known`. It is `false` when all origins are unknown because only root can
  read the names of kernel functions; a message says that too. Files of 0.7 and 0.8
  can still be read, and 0.7 and 0.8 can read the new files.

### Fixed: long captures

- A closed terminal ended a capture without a report. Now `SIGHUP` ends it like
  Ctrl-C, and `nohup` works.
- `--interval` ended for good when its file could not be written once, or when
  its folder got a new name. It now keeps the records in memory, up to 64 MiB, tries
  again after each interval, and prints them when nothing helps.
- Many short processes filled the table of callers in long intervals. The tables
  are now read at least every 5 seconds.
- `report FILE` took minutes for a large file or one with many restarts.
- A capture during which somebody switched the function tracing of the kernel off
  was called complete. An interval now has the loss `hooks_not_attached`, and an
  ordinary report is partial. KryProbe looks 10 times and once a second.
- After a full disk, records could be in the file twice, and `report FILE` refused it.
- Any user could fill the table of algorithms with 1,500 invented names, and
  later algorithms had no rows. After 128 such names, new ones share one row. When
  the table is full for another reason, a report says so.
- A standard error or standard output that nobody reads could stop the program for
  ever.
- The example service waits 30 seconds before it starts again, so a full disk does
  not make it start all the time.

### Fixed: other

- Messages no longer print control characters from damaged files.
- A capture that failed at its start left an empty file.
- `library-counts` missed calls on busy CPUs, too. With Linux 5.18 and newer it uses
  another kind of probe.
- `library-counts` said nothing when its result could not be written, and a file
  size limit killed the program without a message.
- The released program no longer contains the path of the folder it was built in
  for its schema.

### For developers

- Rust 1.100.1. Rust 1.98.0 can compile some code wrongly; no effect on KryProbe is
  known.
- A weekly workflow tests with the newest kernel and lists crypto functions
  without a hook. Dependabot proposes updates once a month.

## 0.8.0 - 2026-12-24

### New

- Callers have an origin: the caller tables of `report`, `watch` and
  `--interval` have a column `ORIGIN`, and JSON a field `origin`. It tells
  whether calls come from the kernel's random number generator, its self-tests,
  a signature check, dm-crypt, IPsec, TLS or a program that uses `AF_ALG`.
  `report` and `watch` also add up the calls by origin. See
  [Where calls come from](docs/call-origin.md).

### Can affect your scripts

- The caller table of `report` and `watch` has one more column at its end, and
  a line `ORIGIN of calls` after it. The tables of `--interval` have the new
  column before `CALLS`.
- The `calls` records of `--interval --format jsonl` have a new field `origin`.
  The format is still `kryprobe.intervals/v1`, and files of 0.7 can be read.
  Later versions can have more origins, so accept words that you do not know.

### Fixed

- `watch --system` works in a terminal. It ended by itself about one second
  after the start, because it took "nothing typed" for the end of its input.
- KryProbe no longer changes the mode of the terminal or pipe that it writes
  to. After `kill -9`, other programs of the same shell could fail with
  "Resource temporarily unavailable".
- `report FILE` says when a file has a format of a newer version. It listed
  missing fields, as for a damaged file.
- `report FILE` no longer ends with an internal error when a damaged interval
  file has a name of more than 65,535 characters.
- Fewer callers without a call stack. The kernel had stored another stack in the
  same place, and now there is a second place. In a boot of RHEL 10.3, 24 of
  1,607 callers had no stack, after 99 of 1,707 with 0.7.0.
- `doctor` explains the result `failed` of `fsession_capable`: Linux before 7.0
  does not have this feature, and only the profile `request-lifecycle` needs it.

## 0.7.0 - 2026-12-24

### New

- `report --system --interval N` reports every N seconds and can run for hours
  or days. Each counted call is in exactly one interval, and each says whether
  something is missing. With `--format jsonl --out FILE` it appends to a file
  that log rotation may rename. `report FILE` checks and adds up such a file.
  See [Capture for hours or days](docs/interval-capture.md).
- `library-counts --all` counts 49 kernel crypto library functions that kernel
  code can call without the crypto API: ChaCha20-Poly1305, Curve25519, BLAKE2s,
  MD5, SHA-1, SHA-2, HMAC, ARC4, DES, AES and more. `--format text` prints a
  table. Without `--all` the output is unchanged.
- KryProbe works on Linux 5.10 to 6.6 and on all versions of RHEL 9, so also on
  Debian 11 and 12 and Ubuntu 22.04. These kernels refused most or all of its
  programs. Two limits: 6.0 is not usable, and on RHEL 8 only hashes are seen. One
  binary still serves all kernels: see
  [Kernels tested](docs/kcrypto-support.md#kernels-tested).
- A capture starts about ten times faster: the programs are shorter, and the
  kernel checks them side by side, without a log that nobody read. In a virtual
  machine with two CPUs it took 2 seconds instead of 19 on Linux 7.4, and 3
  instead of 48 on 6.12. Boot capture, which the boot waits for, was ready after
  3 seconds on 7.4, where 0.6.0 needed 25.
- SIGTERM now ends a capture like Ctrl-C does: the result so far is kept, with
  the stop reason `sigterm`. Before, it was lost.

### Can affect your scripts

- `report FILE` exits 3 instead of 0 for a JSONL session (`--format jsonl`)
  that ended `PARTIAL`, was cut short, or has missing or repeated records. It
  prints the stored verdict, and the reason on stderr.
- `check --system --filter-cgroup-id ID` now exits 10 for a rule that names an
  algorithm. Before, it missed the violation and exited 3.
- Repeated options, and options used as the value of another option, are
  refused (exit 2). Before, the last value won, and `--out --exclude-selftest`
  wrote a file of that name. Write `./--name` for such a file.
- `--out` and `--session-out` refuse a FIFO, socket, device or `/dev/stdout`
  (exit 1). Omit `--out` to write to stdout. They also refuse the file given to
  `--workload-metadata` (exit 2), which was overwritten before.
- `--filter-comm` refuses names longer than 15 bytes (exit 2). The kernel cuts
  thread names there, so such a filter hid every caller.
- `watch` ends its tables with a `WINDOW` line, and no longer says `COMPLETE`
  when it was interrupted.
- The human tables of `--group-by` show family, operation, result and context
  as words, not numbers. The columns `FAM`, `RES` and `CTX` are now `FAMILY`,
  `RESULT` and `CONTEXT`. JSON keeps the numbers.
- `actual_duration_ns` and the coverage intervals no longer include the time of
  attaching and detaching, and calls in that time are not counted.
- A synchronous hash that returns "busy" or "in progress" is counted as an
  error, not as queued: nothing completes it later.
- `aggregate_counts` is `partial` when calls belong to algorithms beyond the
  rows of the table (now 1024). Before, it stayed `unknown`.
- The tables of `report` and `watch` have a line `MISSED` when the kernel
  skipped probe runs, so that the counts are too low. Before, only JSON and
  `PARTIAL: capture-integrity` told it.
- The caller table of `report` and `watch` has two more columns, `OP` and
  `ALGORITHM`, so that it shows who used what.
- `--group-by container` counts calls with a stale container name as `unknown`,
  no longer for that container.
- Stored files in which a JSON object has the same key twice are refused.
  KryProbe never wrote such files.
- Live `--format jsonl` has `"qualification_id": "qualification:live"` instead
  of `"live"`, as its published schema requires. Algorithm names that the
  format cannot hold are null.
- Arguments that are not valid UTF-8 are refused (exit 2).
- A wrong option prints the usage of that command only, not of all commands.

### Fixed: capture

- A capture begins when all hooks are attached. Before, the reported time
  included the seconds of attaching, when some hooks were still missing: a
  capture of 4 seconds could claim 15 complete seconds.
- All hooks stop counting at the same moment. Before, they were detached one
  after another, which took 2 to 3 seconds on RHEL: a capture of 18 seconds
  counted some calls for 21 seconds.
- Errors and parameters that were recorded after a caller went quiet were
  missing from live output.
- The tables of algorithms have 1024 rows instead of 256. A boot of RHEL 10 in
  FIPS mode needs 464, because the kernel tests its algorithms. With 256 rows, a
  boot capture that saw these tests had calls without a name and ended as a
  failed unit.
- The call stacks in JSON gave wrong names to KryProbe's own probes, such as
  `xfs_qm_init`, or the name of another probe. These frames, and addresses that
  are not certainly code of a known function, now have `"sym": null`.
- The first-seen time of a row could be 0 during a capture.
- A suspend, or stopping and resuming the terminal job, during startup could
  leave a hook out of the whole capture.
- The `request-lifecycle` profile found no asynchronous completions when
  another program had loaded its own BPF type information, or when `cryptd` is
  built into the kernel, as in Fedora 45. These requests ended `unknown`. For
  a built-in `cryptd` it needs root.
- The `request-lifecycle` profile no longer says that a hook is missing on
  every machine. It waited for one that only our tests have.
- The `request-lifecycle` profile stopped accepting requests after 4096 that
  never finished. It now ends the oldest as `unknown` and counts them.
- `fips=true` in the `request-lifecycle` profile needs no setting any more. It
  repeats a mark that Red Hat and Fedora kernels set on IPsec AES-GCM, and is
  recognised on any kernel version. `fips=false` is gone: it was shown for
  approved algorithms such as AES-CBC when `KRYPROBE_FIPS_COMPLIANCE_BIT` was
  set. The variable has no effect now.
- A key change whose return value could not be read took a slot of the
  `request-lifecycle` profile for good.
- Kernels with very large BTF types were refused with a misleading error.
- A capture that could not be closed properly, or that lost its counter of
  missed callers, now ends as failed. It could look valid before.

### Fixed: reports and saved files

- A saved session that failed or was cut off no longer reads as complete.
- Text from a saved file can no longer control the terminal.
- `report FILE` says how many records it does not show, and names the right
  format version in its errors.
- `report FILE` explains that the output of `--format json` and
  `library-counts` cannot be read back.

### Fixed: container and workload names

- A short container ID in the metadata file no longer discards the whole
  report; only that name is dropped.
- A name that came from a label is no longer reported as coming from a file.
- A process whose name is not valid UTF-8 no longer loses its container.

### Fixed: installation and boot capture

- A failed upgrade with `install.sh` leaves the old version as it was, and says
  which step failed. A stage below a symbolic link is accepted.
- `boot persist` writes the evidence to disk before it reports success, and
  keeps good files when it runs again.
- `boot persist` works when a mount path is not valid UTF-8, and no longer
  warns about a healthy btrfs.
- `boot finalize` restores a missing `readiness.json`, so a refused session is
  not lost at reboot.

### Fixed: diagnosis and messages

- When a kernel lacks one of the nine core hooks, `attachment` in JSON is
  `partial`, and `--require-ready` refuses. Before, only stderr named the hook.
- `doctor` says `degraded` when a kernel lacks one of the nine core hooks. It
  said `ready` on a kernel with one of them.
- `doctor` says what to do next when a host is not ready. It no longer claims
  that the kernel supports BPF tokens when the kernel refused to say.
- `doctor` no longer says `token_delegated: failed` to an ordinary user, who is
  not allowed to look for a token.
- `inspect` works for processes whose name or paths are not valid UTF-8, and
  describes the program file, not the link to it in `/proc`.
- `-h` works like `--help`. The help texts are shorter and say what each exit
  code means.
- `--require-ready` says what to do when the kernel refuses its test digests.
  Since Linux 7.3 they need root.
- A capture says when it starts to attach and when it has attached.
- The exit code stays correct when stderr cannot be written.

## 0.6.0 - 2026-12-18

- Per-caller snapshots no longer expand every possible CPU's full identity row
  into a second array. All lanes are still read and checked for counts, time
  bounds, saturation and provenance; wire formats and loss reporting are unchanged.

- Workload metadata helper: avoid copying validated operator snapshots and parsing the same JSON twice; retain all policy/validation gates and cap reads at one byte beyond the configured limit.

- Compare a saved API-return session with the documented RHEL 10.3 RNG count
  reference using `report --compare-rng-reference FILE`. Raw evidence is
  unchanged; matching counts identify neither a reseed nor generated bytes.

- Long-running API-return captures resolve caller stack symbols at the final
  sample, rather than reading the whole kernel symbol table every tick.
  Captures without caller frames need no symbol table. Output is unchanged.

- A staged x86-64 build can target static musl (`packaging/build-release.sh
  --portable`); the CLI, workload helper and test fixture are each checked
  for a dynamic interpreter and shared-library dependencies. This removes
  a userspace dependency, not BPF kernel or privilege requirements.
- Build a standalone CLI, offline notices and native RPM/DEB candidates
  from that same pinned stage. Neither package starts a service or grants
  capabilities when installed.

- A gated API-return capture can qualify an exclusive native SHA-256
  ahash/final path as well as the original ahash/digest path. Both its
  readiness gate and terminal reconciliation count the observed operation.
  New final-only session/v2 and workload/v5 receipts preserve the native
  evidence. Existing digest receipts and ungated output keep their formats.

- `report FILE` recognizes and faithfully labels enriched
  `kryprobe.kcrypto.lifecycle-session/v2` archives, including on stdin. The
  stored verdict still controls exit status and a mixed-version stream is
  refused; v1 rendering is unchanged.

- Opt in to separate observed entry counts for two direct kernel-library
  scatterlist functions using `library-counts --system --duration N`.
  The per-point JSON distinguishes a zero from a missing/refused hook. API
  returns retain their existing meaning; the two domains must not be summed.

- Workload metadata resolution preserves the exact first fitting response while
  avoiding repeated complete JSON encodings under the 64 KiB wire budget.

- The native RPM/DEB executable now generates host boot units for its own
  installation. Custom or mixed layouts can select an explicit `--prefix`;
  package installation still does not install units or enable services.

- Replay large canonical API-return session archives from a file or pipe;
  complete and interrupted receipts preserve their status and bytes. High-cardinality
  replay avoids duplicating the complete caller-row JSON tree.

## 0.5.1

- The package is built from the tag by GitHub Actions and has a build
  attestation. `gh attestation verify <file> --repo mingulov/kryprobe`
  checks it.
- No change to what KryProbe observes or reports.

## 0.5.0

- Request-lifecycle records (Linux 7.x) carry transform flags, including
  the kernel's FIPS indicator, and key-set state. Workload reports carry
  key length per algorithm and summed AEAD sizes, on Linux 6.12 too.
  Unknown values are marked, never shown as zero.
- A live-checked capture ends as failed when the kernel skipped a probe
  run, a hook gave up on a call, or the skip counters cannot be read.
- Captures on FIPS hosts hold up to about 3,200 processes instead of about
  200: the caller tables have up to 16,384 rows. Workload captures keep
  1,024.
- The human report adds up algorithms whose names only look the same. It
  showed the calls of one of them.
- A saved session ends as failed when caller identities cannot be read or
  counted calls have no algorithm name.
- `report --system --require-ready --session-out FILE` counts 32 test digests
  of its own before it calls itself live. A shortfall exits 4 with a typed
  reason.
- JSON reports mark interrupted captures and give the requested and actual
  window. `--exclude-selftest` hides KryProbe's own traffic.
- Workload reports show container names.
- `kryprobe boot capture|finalize|persist|units`, two opt-in systemd units
  and a dracut module capture early boot, including the unlock of an
  encrypted root.
- The stage and installer carry six files, so `selftest bpf` works on an
  installed host. Uninstall still handles older installations.
- New formats: `kryprobe.workload-report.v4` and
  `kryprobe.api-return-session/v1`. Existing formats are unchanged, but
  `report --format workload-json` now writes v4 instead of v2 when it saw
  a key or AEAD length.

## 0.4.0

- PR #27 review batch: thirteen discrepancy fixes (A1–A13) and ten
  contract choices (B1–B10) across report replay, workload rendering,
  packaging, argument handling and synthetic visibility.
- Mixed-session JSONL summaries are refused (exit 2); a single-open
  dispatch probe replays event-v0, workload v2/v3 and lifecycle streams
  identically from file and pipe.
- Lifecycle-session replay renders stored receipts with an exact exit
  taxonomy — clean (0), partial (3), truncated verdict (2), invalid
  input (2) — and turns overlong lines and bad UTF-8 into findings,
  never panics.
- Workload-report v3 carries `window.state`: SIGINT-interrupted captures
  emit v3 bytes while uninterrupted captures stay byte-identical v2;
  saved-human replay preserves the interruption marker.
- Bounded workload rendering reserves the matched row and its group
  within the 64-caps and counts omitted rows, groups and calls in
  trailers; ancestor lifetimes and pod identities render distinctly.
- `--out` preflight plus atomic-writer hardening; exactly-once guards
  for `--pid`, `--out` and token mint operands; the installer selects
  only complete release/debug pairs.
- Synthetic selftest and replay name scripted phase counts and the
  intentional detail drops; zero-synthetic streams are byte-identical.
- Versioned QA verdict rules (`kcrypto-perf-verdicts/v2` measured
  epoch): R19 ledger and R22 summary checks with crash guards; filed
  verdicts are never rewritten.

## 0.3.0

- Absorbs the unreleased 0.2.0 candidate scope; 0.2.0 was never
  published or tagged.
- Workload-level kernel-crypto views group observed API-return counts
  by cgroup or container and can narrow a capture to one exact cgroup.
- Staged installation carries the matching workload helper, records
  four measured payloads, supports bounded receipt-based uninstall and
  reports incomplete live installation with exit 3.
- Scoped policy checks preserve incomplete coverage and unevaluable
  rules as `INCONCLUSIVE` (exit 3) instead of a false `CLEAN`; report
  and watch signal partial coverage with exit 3.
  `--duration` is bounded to 1–86400 seconds.
- Live JSON reports redact sampled kernel stack IPs by default;
  `--expose-stack-ips` explicitly includes them for local diagnosis.
  Historical stored files retain their original bytes.

## 0.2.0 — absorbed into 0.3.0, never released

See 0.3.0 above; the candidate notes are kept at
docs/releases/v0.2.0.md as the absorbed scope record.

## 0.1.0 — first public release

- Kernel-only observation with the default api-returns profile on Linux
  6.12+ and request-lifecycle on capable 7.x kernels, with typed refusals
  and explicit coverage/loss reporting.
- Profile-bound binary/BPF packaging, verified staged installation,
  lifecycle session replay, filtering and kernel-crypto support tables.
- QEMU demonstrations of provider selection, controlled consumers, early
  initramfs capture and explicit observation gaps.
- Initial release scope approved with measured performance limits:
  both 7.x 4 KiB budget FAILs and all 13 detail INVALID sets stand.
  The corrected offline evaluation gives both 6.12 floor sets ENVELOPE
  with 5/5 valid pairs each; no performance budget applies to those sets.
- Boot continuity through `switch_root` is deferred. Original evidence
  from the two completed demo campaigns may retain kernel stack addresses.
  Future demo runs require strict host exclusivity.

See [release notes](docs/releases/v0.1.0.md) for the exact scope, evidence
identities and remaining qualification gaps. The entries below describe
development leading to this first release, not earlier public releases.

## Pre-release development — kcrypto backend (K5)

Live kernel-crypto observation on top of the thin spine: the BPF
sensor, system-wide watch/report/check, policy verdicts, and token
bring-up. KryProbe is kernel-crypto-only now (see ADR-0004): the
`import` surface and the p11/openssl rows are retired. Exit codes
were renumbered — see the migration note below.

### Added

- kcrypto BPF sensor (9 fexit points, percpu aggregates, ident ring)
  plus the configured loader (BTF resolution, offsets snapshot,
  token-fd delegation).
- Live capture session: `watch --system`, `report --system`
  (human/json/validated-JSONL), `check --system` with the YAML
  policy engine (`VIOLATION`/`CLEAN`/`INCONCLUSIVE` verdicts).
- Who attribution: per-identity rows with kallsyms symbolization
  and the K5 surface (`token mint|status`, doctor matrix rows).
- Deployment runbook (`docs/deployment.md`), policy guide
  (`docs/policy.md`), versioning policy (`docs/versioning.md`).

### Removed

- `import` (osslscope/p11scope docs as shell JSONL) and the
  p11/openssl backend rows: kernel-crypto-only scope per ADR-0004.
  Old shell JSONL still replays through `report FILE`.
- Policy `stage: executed` no longer matches bare API returns; use
  `stage: returned` for api-returns rows. Execution requires
  completion evidence.

### Changed — exit-code migration

- The kp2 family is now 0 clean/ok, 1 internal failure, 2
  usage/invalid input, 3 inconclusive/PARTIAL, 4
  environment-unusable, 10 policy violation. Previously 3 meant
  refused/unsupported/denied and 4 meant partial: **every consumer
  script keyed on 3/4 must swap those two branches and add exit 10**.
  Stubs (`plan`/`observe`/`run`) and inspect denials moved from 3
  to 4 with the family.

### Changed — evidence honesty

- `check` absence is `INCONCLUSIVE` (exit 3), never clean, for the
  api-returns profile: unmeasured delivery/completion cannot prove
  absence.
- Live JSONL exports api-returns rows at the `api` boundary with no
  per-request latency and no exact errno: aggregate windows are not
  operation latency, class representatives are not native errnos.
- `install.sh --stage` verifies the versioned manifest, the exact
  payload checksums, and the binary/object pin before copying, and
  re-hashes the installed pair; inconsistent stages are refused.

### Fixed

- Per-tick drain respawns replaced by one session drain; kallsyms
  parses once per tick (not per row); fail-open policy verdicts
  closed (unevaluable rules yield `INCONCLUSIVE`, never `Clean`).

## Pre-release development — thin-spine milestone (historical)

Executable skeleton: frozen contracts plus a working runtime spine
(session/target/authority model, CLI, reporting, synthetic backend,
BPF load/attach/drain pipeline, token plumbing, bench receipts) that
backends plug into without redesign. (Written when p11/openssl rows
were still planned; those rows are retired by ADR-0004 — only
kcrypto observes live.)

### Added

- Core contracts: session-scoped identities, wire enums, backend
  errors, probe plans, session state machine, authority facet traits,
  capability requirements, budget manager, evidence model
  (observations, coverage, integrity, relationships), seven-method
  `Backend` trait with duplicate-safe registry, and a deterministic
  scripted synthetic backend.
- Session-scoped observation ID issuer: backends take IDs from the
  decode context, so two backends can never collide in one session.
- CLI: `doctor`, `backends`, `inspect`, `selftest synthetic`,
  `selftest bpf`, `selftest token-smoke`, `report`, with `--json`
  output, typed exit codes (0/1/2/3/4), and honest stubs for
  `plan`/`observe`/`run`.
- Reporting: JSONL writer, schema validator, and summary renderer
  with per-phase tables, eight-dimension coverage, and integrity
  accounting; zero observations are always qualified.
- BPF spine: raw loader (parse, frozen map dims, relocations,
  reachability gate), uprobe-multi attach with generation guard,
  ring-buffer drain with loss ledger, and a 20k-call selftest that
  reconciles exact kernel counters against received events.
- Token lane: private-bpffs token mint, SCM_RIGHTS passing, nobody
  worker spawn with checked privilege drop, tokenized load path.
- Bench receipts: attach, drain, ELF-access, and end-to-end suites
  with median/p99 over measured runs, or typed denials.
- Command reference: `docs/commands.md`.

### Fixed

- BPF object carried dead compiler builtins the kernel verifier
  rejects; the build now strips unreachable `.text` functions and the
  loader fails closed naming the dead function.
- Drain throughput: ranged ring snapshots, full-ring budgets, and a
  concurrent collector take the 20k selftest from 88% loss to zero.
- Token mint passed the mount fd where the kernel wants a directory
  fd; mint now opens the mount root (this host's kernel still answers
  `EOPNOTSUPP`, honestly reported as `Denied`).
- Worker spawn checked nothing: `setgroups`/`setgid`/`setuid` are now
  all checked (exit 126 on failure), the worker marker travels in a
  private `envp` instead of mutating the parent environment, and the
  worker refuses outer root gid as well as uid.
- BPF selftest now reports the fixture exit code/signal in
  `session_end` instead of `null`.
- TGID guard is fail-closed: an unpinned target matches nothing.

### Security

- Privilege stays in three facets (BPF load, attach, inspection);
  backends perform no privileged syscalls directly.
- Keys, PINs, passwords, payload bytes, and arbitrary target memory
  are never retained; `inspect` takes bounded snapshots only.
