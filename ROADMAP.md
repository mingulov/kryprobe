<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Roadmap

No large work is planned. The next releases update the packages that KryProbe is built from. What is done
is in the [changelog](CHANGELOG.md).

Ideas and problems are welcome as
[issues](https://github.com/mingulov/kryprobe/issues).

Done in 0.13:

- **Use by other programs.** A [service](docs/monitoring.md) with metrics for Prometheus, and `kryprobe export` for a
  CBOM or OpenTelemetry. `--keys` shows the keys in use, `--cost` what KryProbe itself takes.

Done in 0.12:

- **A smaller and simpler project,** and better manuals.

Done in 0.11:

- **The crypto library of the kernel.** More and more kernel code uses it instead of the crypto
  API. Reports show those calls with callers and origins, and public-key operations too.

Done in 0.10:

- **One good report.** The same rows for tables and [JSON](docs/json.md), with key sizes, errors by
  name, programs and services. `run` shows one command, and `diff` compares two files.

Done in 0.9:

- **Missed calls on busy CPUs.** Linux 6.14 and newer need no boot option any more:
  see [the measurements](docs/kcrypto-support.md#missed-calls-on-busy-cpus).
  ([#43](https://github.com/mingulov/kryprobe/issues/43))
- **Right names.** Work in a softirq is no longer charged to an uninvolved
  process.

Done in 0.8:

- **RNG attribution.** Each caller shows [where its calls come
  from](docs/call-origin.md): the random number generator, a self-test, disk
  encryption, a program and others.
  ([#10](https://github.com/mingulov/kryprobe/issues/10))
- **Duplicate decoding code** stays as it is, after a measurement: a session of
  the default profile with 16,250 rows is shown in 1.0 s with 55 MB of memory. New tests pin the intended differences between the old formats.
  ([#11](https://github.com/mingulov/kryprobe/issues/11))

Done in 0.7:

- **Periodic output for long captures**, with each call in exactly one
  interval: [`report --interval`](docs/interval-capture.md).
  ([#12](https://github.com/mingulov/kryprobe/issues/12))
- **Direct kernel library calls**, as opt-in counts without callers:
  [`library-counts --all`](docs/decisions/ADR-0016.md).
  ([#31](https://github.com/mingulov/kryprobe/issues/31))

Limits of a release are in its [release notes](docs/releases) and in
[kernel support](docs/kcrypto-support.md).
