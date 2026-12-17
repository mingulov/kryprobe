# Versioning policy (1B-M5)

## Product releases

The product version is `[workspace.package].version` in `Cargo.toml`.
The published first release is `0.1.0` at Git tag `v0.1.0`.
`0.3.0`, tagged `v0.3.0` without published assets, absorbs the
unreleased `0.2.0` candidate, which was never published or tagged.
`0.4.0` is tagged `v0.4.0`. `0.5.0` is prepared for release at Git tag
`v0.5.0` (tag creation is a separate action, per the rule below).
Preparation of release notes does not create a tag or publish it.
Published tags identify immutable commits and are never moved to replace
released bytes. Source and binary assets record their source revision and
checksums. A product release does not imply a bump of the internal markers
below or completion of every qualification milestone.

## Internal surfaces

Seven markers version seven independent surfaces. Each marker versions
exactly one surface; a change to one surface never bumps another
marker's version.

| Marker | Surface | Scheme | Current |
|---|---|---|---|
| `ABI_VERSION` (`kryprobe-abi/src/ids.rs`) | BPF↔host wire header (`RawEventHeader`) | `u16`, exact match | `0` |
| `EVENT_SCHEMA_V0` (`kryprobe-report/src/lib.rs`) | JSONL event envelope `schema` field | frozen string | `kryprobe.event/v0` |
| `CONTRACT_VERSION_V0` (`kryprobe-report/src/lib.rs`) | `session_start` payload `contract_version` | frozen string | `v0-proposed` |
| `SHELL_SCHEMA_V1` (`kryprobe-report/src/adapters.rs`) | import-shell `schema` field | frozen string | `kryprobe/shell/v1` |
| policy `version` (`kryprobe-policy/src/rule.rs`) | policy YAML language | `u32`, exact match | `1` |
| `KCRYPTO_LIFECYCLE_V1` (`kryprobe-report/src/lib.rs`) | kcrypto lifecycle payload `schema` (standalone report JSON; no v0 envelope carriage) | frozen string (bytes freeze after T05 review) | `kryprobe.kcrypto.lifecycle/v1` |
| `KCRYPTO_LIFECYCLE_V2` (`kryprobe-report/src/lib.rs`) | enriched kcrypto lifecycle payload `schema` (v1 six keys + optional submit-pinned evidence words; tier-2 U2) | frozen string (bytes freeze after review) | `kryprobe.kcrypto.lifecycle/v2` |
| workload-report `SCHEMA_ID` (`kryprobe-report/src/validate/workload_v*.rs`) | workload-report `schema` field | frozen strings, accept-N/N-1 | `kryprobe.workload-report.v3` |

## Bump rules

- A marker bumps only when its surface's wire/parse contract changes in
  a way an old reader could misread (removed/renamed field, changed
  semantics, widened enum with new meaning). Additive, ignorable
  changes do not bump.
- Bumping means adding the new const/value next to the old one and
  updating this table — never editing a frozen value in place.
- `ABI_VERSION` is carried in every BPF event header; the BPF and host
  sides must agree or `split_header` refuses the event (fail-closed).

## Reader tolerance

All readers are strict (accept-N only, reject anything else), except
the workload-report codec's documented accept-N/N-1 below:

- `split_header` rejects any `RawEventHeader.version != ABI_VERSION`.
- The JSONL validator requires exactly `EVENT_SCHEMA_V0` on every
  record.
- `validate_shell` requires exactly `SHELL_SCHEMA_V1`.
- `validate_lifecycle_v1` requires exactly `KCRYPTO_LIFECYCLE_V1`
  (any other version is an `UnknownVersion` finding, fail-closed);
  `validate_lifecycle_v2` likewise requires exactly
  `KCRYPTO_LIFECYCLE_V2` for the enriched payload.
- The lifecycle session validator accepts the two released
  pairings (tier-2 U2 accept-N/N-1 on this surface): envelope
  `lifecycle-session/v1` pinning payload-v1, or envelope
  `lifecycle-session/v2` pinning payload-v2. Cross-version pins
  and mixed-version records refuse fail-closed.
- The policy parser accepts only `version: 1` (any other version is a
  usage error, exit 2).
- The workload-report codec accepts exactly
  `kryprobe.workload-report.v2` (no window claim) and
  `kryprobe.workload-report.v3` (`window.state` required); any other
  version refuses fail-closed (v0.4.0 B3 migration note: live output
  emits v2 when the window ran clean, v3 when SIGINT cut it short).

Rationale: kryprobe versions its surfaces before it has more than one
of anything — strictness keeps every incompatibility loud and
attributed. If a second live version ever ships, the policy for that
surface moves to accept-N/N-1 with a migration note recorded here;
until then, strict rejection is the documented behavior, not an
oversight.
