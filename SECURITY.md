<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Security policy

## Versions and reports

| Version | Status |
|---|---|
| 0.7.0 | Current release; security reports are triaged. No fix-time guarantee is promised. |
| 0.6.0 | Prior published release; security reports are triaged. No fix-time guarantee is promised. |
| 0.5.1 | Prior published release; security reports are triaged. No fix-time guarantee is promised. |
| 0.5.0 | Prior published release; security reports are triaged. No fix-time guarantee is promised. |
| 0.4.0 | Tagged, no published assets; security reports are triaged. No fix-time guarantee is promised. |
| 0.3.0 | Tagged, no published assets; security reports are triaged. No fix-time guarantee is promised. |
| 0.1.0 | Prior published release; security reports are triaged. No fix-time guarantee is promised. |
| 0.2.0 | Never published or tagged; absorbed into 0.3.0. |
| Earlier development builds | No public support commitment. |

Send a private vulnerability report to **denis@mingulov.com** with the
affected version or commit, attack prerequisites, impact and a minimal
reproducer. This address is the maintainer contact in this repository's
commit metadata; the owner must confirm the reporting route before the
next publication. Do not put exploit details or production captures in
a public issue. Do not send keys, payloads or other secrets.

## Security boundaries

KryProbe is a local kernel-crypto observer. Live BPF loading needs
elevated authority. The production Crypto API return and request-lifecycle
backends load two name-bound, digest-pinned BPF objects from the trusted
installation. The standalone CLI can use the authenticated embedded copies
when there is no adjacent sensor directory. An installed but incomplete
layout is not repaired from embedded bytes; elevated loaders do not accept
environment or working-directory paths.

The opt-in `library-counts --system` command is a separate load path. The
trusted CLI constructs a fixed count-only instruction sequence for the
kernel-library functions of a fixed list (two, or all with `--all`); this sequence comes from the executable,
not from either pinned sensor object. The kernel still must accept the
program and its attachment to a typed target. There is no user-supplied
bytecode, symbol or program path, and the counter reads no function
arguments, return values or payloads. Its results are separate from API
returns. See [the entry-count contract](docs/decisions/ADR-0016.md).

The product is intended to observe operation metadata and coverage,
not keys, payload bytes or arbitrary target memory. A privileged
operator controls capture, report location and any sharing of output.

Reports and measurement receipts are **unsigned local evidence**. File
hashes detect changed bytes relative to a recorded digest but do not
attest the host, kernel or collector. Observed API returns do not prove
provider-body execution or asynchronous completion. Missing coverage
is reported explicitly and must not be read as a clean observation.

New v0.3.0 live JSON api-returns reports set sampled kernel stack
`frames[].ip` to `null` by default. The explicit
`report --system --format json --expose-stack-ips` command retains
numeric IPs for local diagnosis.
Human, JSONL and workload reports do not carry those frames. This
presentation rule does not erase IPs from internal capture maps or
historical files: older sealed reports and explicit opt-in reports
may contain kernel addresses. Review local reports before sharing.
