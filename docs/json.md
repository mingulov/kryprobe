<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# JSON output

| Command | Format | Stable |
|---|---|---|
| `report`, `watch` and `run` with `--json` | [`kryprobe.intervals/v2`](#report---json), one record in each line | yes |
| `library-counts --json` | `kryprobe/library-entry-counts/v1`, with `--all` `/v2` ([its rules](decisions/ADR-0016.md)) | yes |
| `doctor`, `backends`, `inspect`, `caps grant` | [below](#diagnosis) | fields can be added |
| `report --format json` and `--format workload-json` | [older reports](older-reports.md#json-of-older-reports) | yes, and they do not grow |

The [schemas](../schemas/) of the stable formats are part of the packages. Text on standard
error is for people and can change at any time.

## `report --json`

```json
{"record":"start","schema":"kryprobe.intervals/v2","session":"4c1f9a52-6b0e-4f7e-9d0b-2f6f3a1f7c11","part":1,"next_seq":1,"version":"0.11.0","kernel":"6.12.0-264.el10.x86_64","boot_id":"9be1c0b8-93b5-4a64-8c39-3b0d2a4a6f10","time":"2026-12-24T11:13:44Z","monotonic_ns":81000000000,"interval_seconds":null,"duration_seconds":60,"hooks_expected":23,"hooks_attached":23,"hooks_unavailable":[],"caller_rows_max":16384,"removes_ended_processes":true,"calls_before_start":0,"probes":"fexit","origins_known":true,"softirqs_known":true,"host":"web1","arch":"x86_64","fips":"enabled","filters":null,"library":{"functions_observed":41,"functions_unavailable":[],"calls_before_start":0}}
{"record":"driver","schema":"kryprobe.intervals/v2","session":"4c1f9a52-6b0e-4f7e-9d0b-2f6f3a1f7c11","seq":1,"driver":"cbc-aes-aesni","algorithm":"cbc(aes)","module":"aesni_intel","priority":400,"selftest":"passed","fips":true,"internal":false}
{"record":"calls","schema":"kryprobe.intervals/v2","session":"4c1f9a52-6b0e-4f7e-9d0b-2f6f3a1f7c11","seq":1,"family":"skcipher","algorithm":"cbc(aes)","driver":"cbc-aes-aesni","operation":"encrypt","result":"ok","context":"process","calls":50,"bytes":3200,"tgid":4242,"comm":"worker-1","uid":1000,"cgroup_id":4021,"process_start_ns":79000000000,"last_ns":82000000000,"origin":"af_alg","origin_function":null,"inner":false,"error":null,"key_bytes":16,"iv_bytes":16,"tag_bytes":null,"process":"backup","program":"/usr/bin/backup","cgroup_path":"/system.slice/backup.service","service":"backup.service","container":null}
{"record":"library_calls","schema":"kryprobe.intervals/v2","session":"4c1f9a52-6b0e-4f7e-9d0b-2f6f3a1f7c11","seq":1,"family":"library","algorithm":"chacha20poly1305","driver":null,"operation":"encrypt","function":"chacha20poly1305_encrypt_sg_inplace","result":"ok","context":"kthread","calls":7,"bytes":896,"tgid":311,"comm":"kworker/0:2","uid":0,"cgroup_id":1,"process_start_ns":3000000000,"last_ns":82500000000,"origin":"wireguard","origin_function":null,"inner":false,"error":null,"key_bytes":32,"iv_bytes":null,"tag_bytes":16,"process":"kworker/0:2","program":null,"cgroup_path":"/","service":null,"container":null}
{"record":"interval","schema":"kryprobe.intervals/v2","session":"4c1f9a52-6b0e-4f7e-9d0b-2f6f3a1f7c11","seq":1,"start_time":"2026-12-24T11:13:44Z","end_time":"2026-12-24T11:14:44Z","start_ns":81000000000,"end_ns":141000000000,"read_ns":900000,"rows":1,"calls":50,"complete":true,"loss":[],"missed":[],"inner_calls":0,"filtered_calls":0,"library":{"rows":1,"calls":7,"inner_calls":0,"filtered_calls":0}}
{"record":"end","schema":"kryprobe.intervals/v2","session":"4c1f9a52-6b0e-4f7e-9d0b-2f6f3a1f7c11","reason":"duration","time":"2026-12-24T11:14:44Z","intervals":1,"incomplete_intervals":0,"calls":50,"library_calls":7,"unexplained_calls":0}
```

| Record | Contents |
|---|---|
| `start` | The computer, the kernel, the capture and its limits |
| `driver` | What the kernel says about a driver, once in each file |
| `calls` | One process with one algorithm, driver, key size, operation, result and error |
| `library_calls` | The same for calls of the crypto library that do not go through the crypto API |
| `interval` | Totals. It seals the `calls` before it, and says whether they are complete |
| `rotated` | The capture goes on in another file |
| `end` | Totals of the whole capture |

The [schema](../schemas/intervals-v2.schema.json) explains each field. The most important
rules for a program that reads them:

- **Nothing is missing** when each `interval` has `"complete": true` and `end` has
  `"unexplained_calls": 0`. Otherwise [`loss`](interval-capture.md#what-the-numbers-mean)
  names the reasons. Without `end`, the capture still runs or was stopped by force.
- **`null` means unknown**, never zero or "none". Some facts exist only on some kernels.
- **Count operations without the rows that have `"inner": true`.** The kernel works in
  layers: `gcm(aes)` calls `ctr(aes)`, and both have a row. With `"inner": null` nobody
  knows: all rows are like that when `"origins_known"` is `false`, and then one operation
  can count several times. See [how sure is it](call-origin.md#how-sure-is-it).
- **Do not add `library_calls` to `calls`.** Drivers of the crypto API call the library too, so
  one operation can be in both. `library` in `interval` has the totals of the library, all
  other totals are those of the API. A row names its `function`; one operation can take
  several, for example `sha256_update` and `sha256_final`, and rows of parts of an observed
  call have `"inner": true`. `family` is `library` or `public-key`.
- **`library.functions_unavailable`** in `start` names functions of the library that this kernel
  has and that KryProbe cannot observe. Their calls are missing, and no `loss` says so. An `interval`
  has the same field when a module with such functions was loaded in it. Without
  `library` (0.10, or `--no-library`) no call of the library was observed.
- **`"result": "queued"`** means that the kernel finishes the call later. KryProbe does not
  see its end.
- **Collect `calls` until their `interval` arrives**, and compare their number with its
  `rows`. Rows that are followed by a new `start`, or by nothing, belong to an interval
  that was never finished. A crash can damage a line, and then its interval is not whole.
- **Add up rows that are equal** in the fields that you use. A row can come twice.
- **Ignore records, fields and words that you do not know.** Later versions add some.
  Any other change gets a new format version.
- `start_ns`, `end_ns`, `last_ns` and `process_start_ns` count since boot, without the time
  of suspend, and are only comparable within one `boot_id`. A process is `tgid` and
  `process_start_ns` together.
- Numbers can be up to 2^64-1. Read them as 64-bit integers, not as floating point.
- `selftest` is `passed` for each algorithm that works: the kernel lists it also when the
  tests are switched off. `priority` decides which driver the kernel prefers.

Calls for each command and algorithm, for finished intervals only:

```sh
jq -rnR 'foreach (inputs | fromjson? // {}) as $r ({rows: []}; .done = [] |
    if $r.record == "calls" then .rows += [$r]
    elif $r.record == "start" then .rows = []
    elif $r.record == "interval" then
      (if (.rows | length) == $r.rows then .done = .rows else . end) | .rows = [] | .at = $r.end_time
    else . end;
    .at as $at | .done[] | select(.inner != true)
    | [$at, .process // .comm, .algorithm, .operation, .calls] | @tsv)' crypto.jsonl
```

Files of 0.7 to 0.9 have the format
[`kryprobe.intervals/v1`](../schemas/intervals-v1.schema.json): the same records without
`driver`, and without the fields `inner`, `error`, `key_bytes` and those after them.

## Diagnosis

A reader must accept more fields than these.

### `doctor --json`

```text
{
  "probes": [{"name": str, "outcome": "pass"|"denied"|"skipped"|"failed",
              "detail": str?, "stage": str?, "errno": i32?, "reason": str?}],
  "backends": [{"id": str, "state": str, "note": str|null}],
  "coverage_profile": str,
  "verdict": {"status": "ready"|"degraded", "missing": [str]}
}
```

Outcome payloads: `pass` carries `detail`; `denied` carries
`stage` + `errno`; `skipped` carries `reason`; `failed` carries
`detail` (never an errno — there was none).

### `doctor --versions [--json]`

```text
{"binary": str, "kcrypto": {"path": str, "sha256": str}|null,
 "kcrypto_lifecycle": {"path": str, "sha256": str}|null,
 "spine": {"path": str, "sha256": str}|null, "pins_enforced": bool,
 "profile_pins_enforced": bool}
```

`binary` is the crate version; `kcrypto` is the pin-trusted
api-returns object the locator resolved (null when none is
present); `kcrypto_lifecycle` is the same for the lifecycle
profile object; `spine` is the best-effort exe-bundled/dev-layout
object (null when not built — thin spine loads no spine object);
`pins_enforced` is false exactly when the build baked an empty pin
set (dev build: the pin check is skipped with a stderr warning);
`profile_pins_enforced` is true exactly when both shipped profiles
carry a name-bound digest (a flat allowlist alone cannot stop two
trusted profiles being swapped). Best-effort diagnostic stability:
readers must tolerate new keys.

### `backends --json`

```text
{"backends": [{"id": str, "state": str, "note": str|null,
               "capabilities": {"uprobe_multi": bool, "cookies": bool,
                                "ringbuf": bool, "btf": bool}|null}]}
```

`capabilities` is present for `synthetic` (static gates) and
`kcrypto` (live gates), null for uninstalled backends.

### `inspect --pid N --json`

```text
{"pid": u32, "starttime": u64, "exe_dev": u64, "exe_ino": u64,
 "exe_size": u64, "maps_lines": u64, "maps_first_dev": str,
 "yama_scope": u32, "caps": str}
```

### `caps grant`

```text
{"mechanism": "setcap", "binary": str, "caps": ["cap_bpf", "cap_perfmon"],
 "effective": true, "kernel": str, "time": str}
```

The receipt says what was granted, where and when; it is no credential. After an
interrupted `caps grant` a receipt can have `"status": "pending"` and
`"effective": null`. `caps status` shows what is true now.

### Audit lines on standard error

Captures with `-v`, those with `--format json`, and `boot capture` write one line for each privileged operation:

```text
{"audit": "object-load", "path": str|null, "sha256": str}
{"audit": "attach", "attached": u64, "expected": u64, "hooks": [str]?, "hooks_unavailable": str?}
```

`object-load` names the BPF file and its checksum. `path` is null for the single program
file, which has the BPF files inside; `"source": "embedded"` and `object` then name it.
`attach` says how many probes are attached, and `hooks` gives the result of each one, or
`hooks_unavailable` why the results could not be read. These are the only lines on
standard error with a fixed form.
