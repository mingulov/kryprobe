<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Security policy

## Versions and reports

| Version | Status |
|---|---|
| 0.1.0 | Current published release; security reports are triaged. No fix-time guarantee is promised. |
| 0.2.0 | Development candidate; not a published or qualified release. |
| Earlier development builds | No public support commitment. |

Send a private vulnerability report to **denis@mingulov.com** with the
affected version or commit, attack prerequisites, impact and a minimal
reproducer. This address is the maintainer contact in this repository's
commit metadata; the owner must confirm the reporting route before the
next publication. Do not put exploit details or production captures in
a public issue. Do not send keys, payloads or other secrets.

## Security boundaries

KryProbe is a local kernel-crypto observer. Live BPF loading needs
elevated authority; installed release executables load only their
name-bound, digest-pinned BPF objects from the trusted install path.
The product is intended to observe operation metadata and coverage,
not keys, payload bytes or arbitrary target memory. A privileged
operator controls capture, report location and any sharing of output.

Reports and measurement receipts are **unsigned local evidence**. File
hashes detect changed bytes relative to a recorded digest but do not
attest the host, kernel or collector. Observed API returns do not prove
provider-body execution or asynchronous completion. Missing coverage
is reported explicitly and must not be read as a clean observation.

Kernel stack instruction addresses can be present in api-returns
reports under the existing default. Treat such reports as sensitive
host data and review them before sharing. The v0.2.0 release notes
will state the final owner-approved privacy and support boundaries.
