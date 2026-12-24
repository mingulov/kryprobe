<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# KryProbe as a service, and other programs

## The service

```sh
kryprobe service | sudo tee /etc/systemd/system/kryprobe.service
sudo systemctl daemon-reload
sudo systemctl enable --now kryprobe.service
sudo kryprobe report /var/log/kryprobe/crypto.jsonl
```

`kryprobe service` only prints the unit. Read it before you use it. It runs
`kryprobe report --interval 60s --json` as root, and may write only to
`/var/log/kryprobe`. Options such as `--interval`, `--no-library` and filters go
into the unit.

An incomplete interval is a result and not a failure of the service, so the unit has
`SuccessExitStatus=3`. After a restart the new capture is added to the same file, with its
own `session`. After an update from 0.9 the file goes on in the new format, which older
versions cannot read.

## Log rotation

The file grows without a limit. Put this into `/etc/logrotate.d/kryprobe`:

```text
/var/log/kryprobe/crypto.jsonl {
    daily
    rotate 14
    compress
    delaycompress
    missingok
    nocreate
}
```

The file should be renamed, not copied: with `copytruncate`, lines that are written
between the copy and the truncation are lost. KryProbe notices the new name at the end
of the interval, ends the old file with `rotated` and continues in a new file; no
signal is needed. The old file is used for up to one more interval, so compress it
only in the next round.

`session` and `part` connect the files of one capture. `report` accepts them joined,
oldest first, and names intervals that are missing in between:

```sh
zcat -f crypto.jsonl.2.gz crypto.jsonl.1 crypto.jsonl | kryprobe report -
```

New files can be read only by their owner, because they name processes and users. An
existing file keeps its permissions. KryProbe refuses files that hold something else,
symbolic links, and a file that another capture is writing.

## Prometheus

`report --interval` and `service` have `--metrics-file FILE`. KryProbe replaces that file after
each interval, so that the textfile collector of `node_exporter` can read it at any time:

```sh
kryprobe service --metrics-file /var/lib/prometheus/node-exporter/kryprobe.prom
```

The folder must exist and be only for such files, and the name must end with `.prom`. It is the folder that
`node_exporter` got with `--collector.textfile.directory`; the one here is that of Debian and Ubuntu.

| Metric | Meaning |
|---|---|
| `kryprobe_calls_total`, `kryprobe_bytes_total` | calls and their bytes, by `api` (`crypto-api` or `library`), `algorithm`, `key_bits`, `operation`, `result`, `origin` and `service` |
| `kryprobe_intervals_total`, `kryprobe_incomplete_intervals_total` | finished intervals, and those where something is missing |
| `kryprobe_missing_total` | how much is missing at least, by `reason`. The words are those of [`loss`](interval-capture.md#what-the-numbers-mean) |
| `kryprobe_unobservable_functions` | functions that KryProbe knows, and that this kernel does not have or does not show. Newer kernels always have some. `kryprobe report -v FILE` names them |
| `kryprobe_last_interval_timestamp_seconds` | when the last interval ended, or the capture began |
| `kryprobe_info` | version of KryProbe, the kernel, and its FIPS mode |

- All totals begin with 0 at the start of a capture. Calls inside other calls are not in them.
- Never add the two values of `api`: the crypto API uses the library too.
- No label names a process, because each new name would be a series for ever. All sessions of users share the
  service `session-*.scope`, and all commands of `systemd-run` share `run-*.service`.
- After 5000 series, new ones have the service `(other)`. After 10,000 they have `(other)` in all labels.
- Every user of the computer can read the file.

Two rules that are worth an alert. The first one says that KryProbe does not run any more; its number must be larger than
the interval. The second one says that something uses an old algorithm, also when it does so for the first time:

```yaml
groups:
  - name: kryprobe
    rules:
      - alert: KryProbeIsSilent
        expr: time() - kryprobe_last_interval_timestamp_seconds > 300
      - alert: OldCryptoInUse
        expr: |
          increase(kryprobe_calls_total{algorithm=~".*(des|md5|arc4|other).*", result=~"ok|queued", origin!="self-test"}[1h]) > 0
          or (kryprobe_calls_total{algorithm=~".*(des|md5|arc4|other).*", result=~"ok|queued", origin!="self-test"}
              unless kryprobe_calls_total offset 1h)
```

The rule has `other` in it because algorithms without a series or row of their own are called `(other)` or
`(other names)`.

## OpenTelemetry

```sh
sudo kryprobe report --interval 60s --json | kryprobe export --format otlp - >> kryprobe-otlp.jsonl
```

Each interval is one line in the JSON form of OTLP, with the metrics `kryprobe.calls`, `kryprobe.bytes` and
`kryprobe.missing`: what happened in this interval, not totals. Do not add up `kryprobe.missing`: intervals can name the
same hooks again. The receiver `otlpjsonfile` of the
OpenTelemetry Collector reads such files.

## CBOM

```sh
kryprobe export --format cyclonedx crypto.jsonl > cbom.json
```

The file lists the algorithms that were in use, with key sizes, and the programs that used them, in the format
CycloneDX 1.6. It says only what KryProbe saw: a program that did not run is not in it, and neither is crypto
in user space. `metadata.properties` has the limits:

- `kryprobe:complete` is `false` when something is missing in the capture. The exit code is then 3.
- `kryprobe:not-observed` names each function that this kernel does not have or does not show to KryProbe.
- `kryprobe:captured-only` and `kryprobe:exported-only` are the filters of the capture and of the export.

Read the file before you give it away: it has the name of the computer and the full paths of programs. Self-tests of the
kernel are in it with the origin `self-test`.
