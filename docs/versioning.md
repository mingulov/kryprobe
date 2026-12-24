<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# What stays stable

For people who build scripts, monitoring or other programs on KryProbe.

## Stays as it is

| What | The promise |
|---|---|
| Commands and options in [commands](commands.md) | They keep their names and meaning. When one gets a better name, the old one goes on working: `token mint` still does what `caps grant` does. |
| [Exit codes](commands.md) | No code changes its meaning. |
| JSON with a `schema` of its own | See [JSON output](json.md). Fields and records are never removed and never change their meaning under the same name of the format. `kryprobe.intervals/v2` can get new fields and new records, so skip what you do not know. The older formats do not change at all. |
| Saved files | A newer KryProbe reads the files of older ones, with one exception: workload reports version 1 need 0.9 or older. |
| Policy files | `version: 1` keeps its meaning. |
| Metrics | Names and labels of the [metrics](monitoring.md) for Prometheus and OpenTelemetry. There can be new ones. |
| Paths of the packages | `/usr/bin/kryprobe` and `/usr/lib/kryprobe`. |

A change that breaks one of these comes only with a new name of the format, or with a
line under "Can affect your scripts" in the [changelog](../CHANGELOG.md).

## Can change in any release

- Tables, their columns and all other text for people, on standard output and standard
  error. Read `--json` in scripts.
- The lines of `doctor`. Its exit code stays. Fields can be added to `doctor --json`.
- Which crypto functions are observed. A new kernel can have others, and a report names
  those that it cannot observe.
- The words in `loss`, `origin` and other lists can become more.
- Environment variables, except those in [commands](commands.md).
- The files of the build, and the interfaces between the Rust crates. They are not published.

## Kernels

KryProbe looks at what the running kernel can do, not at its version. The
[tested kernels](kcrypto-support.md#kernels-tested) are the oldest, all long-term and the
newest ones. A new kernel can rename or remove what KryProbe observes. It then says so and
does not guess.

## Releases

The [releases page](https://github.com/mingulov/kryprobe/releases) shows which versions
are published. 0.2.0 to 0.5.0 are not there: 0.5.1 contains them. A published tag is never
moved, and the files of a release are never replaced. A release that only updates
dependencies changes the last number of the version.

## All formats

| Format | Where | Versions that can be read |
|---|---|---|
| `kryprobe.intervals` | JSON of `report`, `watch` and `run` | v1, v2 |
| `kryprobe/library-entry-counts` | JSON of `library-counts` | v1, and v2 with `--all`; not read by `report FILE` |
| `kryprobe.rng-reference` | JSON of `report --compare-rng-reference` | v1; not read by `report FILE` |
| `kryprobe.event` | older event files | v0 |
| API-return session | `--session-out`, and boot capture | v1; v2 for a native ahash |
| Workload report and snapshot | `--format workload-json` | reports v2 to v5, snapshots v1 |
| `kryprobe.kcrypto.lifecycle` and its session | `request-lifecycle` | v1, v2 |
| Policy | `check --policy` | `version: 1` |

A reader takes only the versions that it knows, and refuses others with a message. A new
version gets a new name beside the old one. The [schemas](../schemas/) are part of the packages.
