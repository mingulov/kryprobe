# Versioning policy (1B-M5)

## Product releases

The product version is `[workspace.package].version` in `Cargo.toml`.
The published first release is `0.1.0` at Git tag `v0.1.0`.
`0.3.0`, tagged `v0.3.0` without published assets, absorbs the
unreleased `0.2.0` candidate, which was never published or tagged.
`0.4.0` is tagged `v0.4.0` without published assets. `0.5.0` and `0.5.1`
are published at tags `v0.5.0` and `v0.5.1`, `0.6.0` at `v0.6.0`, `0.7.0`
at `v0.7.0`, `0.8.0` at `v0.8.0`, and `0.9.0` at `v0.9.0`. Release
notes in the source tree do not mean that a version is published; the
[releases page](https://github.com/mingulov/kryprobe/releases) shows that.
Published tags identify immutable commits and are never moved to replace
released bytes. Source and binary assets record their source revision and
checksums. A product release does not imply a bump of the internal markers
below or completion of every qualification milestone.

## Internal surfaces

The independent markers below are not product releases. Each marker versions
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
| lifecycle session envelope | streamed JSONL rows, one payload pin per session | closed reader per envelope | v1 / v2 |
| API-return session | readiness and terminal reconciliation | closed reader per schema | v1; v2 for qualified native ahash/final |
| workload report | stored workload evidence and human replay | closed reader per schema | v1 (legacy); v2, v3, v4 and v5 |
| interval capture | JSONL of `report --interval`, read back by `report FILE` | frozen string in every record | `kryprobe.intervals/v1` |
| library entry counts | JSON of `library-counts`; not readable by `report FILE` | frozen string | `kryprobe/library-entry-counts/v1`; `/v2` with `--all` |
| RNG reference comparison | JSON of `report --compare-rng-reference` | frozen string | `kryprobe.rng-reference/v1` |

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

Input validation is version-specific. Supporting a newer wire format never
changes what an old one can prove:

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
- Stored workload v1 follows its dedicated retained legacy route. V2
  carries no window claim; v3 requires a window; v4 adds closed evidence
  words and supports the original counted digest readiness receipt. V5
  identifies a separately qualified native ahash/final receipt. A final
  observation must not be relabelled as a digest to fit an older schema.
- Raw API-return session v1 preserves its original digest receipt; v2 has
  the native final-operation receipt. Both still require valid row,
  readiness and terminal accounting. A reported algorithm name or successful
  package installation alone never qualifies either live shape.

See the [frozen schemas](../schemas/), [release notes](releases/)
and [profile/coverage limits](kcrypto-support.md).
