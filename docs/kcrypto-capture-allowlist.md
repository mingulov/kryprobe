<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# What KryProbe reads and stores in the kernel

This is the complete list. A test compares it with the structures of the two BPF
programs: a new field that is not named here fails the build.

## Never

KryProbe NEVER reads, stores or reports:

- keys, IVs, nonces, passwords, seeds and random numbers;
- plaintext, ciphertext, associated data, digests, tags and signatures;
- any other buffer that a caller passes, and data of callbacks.

It reads lengths, never what they are the length of. Two tests watch this. One
looks at the source of the programs: the functions that get a seed or a buffer
have no read of it. The other runs with keys, IVs and data that contain a marker,
and looks for the marker in everything the programs store.

Addresses of requests and transforms are needed inside the kernel to join the
start and the end of a call. They are in no report. Addresses of code are: that is
how a caller such as `xfrm` gets its name.

## API calls

For each call of a hooked function of the kernel crypto API the program knows:

| What | Fields |
|---|---|
| function | `fam` (skcipher, AEAD, ahash, shash, akcipher, RNG, allocation), `op` |
| result | `res` (ok, error, queued, not seen), `errno` |
| algorithm and driver | `alg`, `drv`: names, at most 128 bytes each |
| where it ran | `ctx`: process, kernel thread or softirq |
| lengths | `bytes`, `key_bytes`, and for AEADs the ones below |
| who | `cgroup`, `tgid`, `uid`, `start_ns` (start time of the process) |
| caller in the kernel | `caller`: the return address of the hooked function |

A call in a softirq names no process, user or cgroup: the task that was
interrupted did not ask for the work. A realtime kernel (`PREEMPT_RT`) counts
softirqs in another place; there such calls belong to the task that ran them.

The program adds calls up. No single call is stored.

| Table | Key | Value |
|---|---|---|
| `KAGG` | `fam`, `op`, `res`, `ctx`, `alg`, `drv` | `calls`, `bytes`, `ok`, `errors`, `queued`, `first_ns`, `last_ns`; `lat` is reserved and always 0 |
| `KTOT` | hooked function | as `KAGG` |
| `KCTX` | `kh` (a hash of the `KAGG` key), `cgroup`, `tgid`, `uid`, `start_ns`, `key_bytes`, `errno`, `caller` | `calls`, `bytes`, `ok`, `errors`, `queued`, `first_ns`, `last_ns`, and for AEADs `assoclen_bytes`, `assoclen_unknown`, `cryptlen_bytes`, `cryptlen_unknown`, `authsize_value`, `authsize_mixed`, `authsize_known`, `authsize_unknown` |
| `KWHO` | as `KCTX`; the older reports add its rows up by `kh` and `tgid` (`_pad` is 0) | `comm`, `tid`, `uid`, `cgroup`, `ppid`, `pcomm`, `leader_comm` (name of the process), `stack` (number of a stack), `calls`, `first_ns`, `last_ns`, `caller`; `identity_present` marks the CPU that made the entry, `_rsv` is 0 |
| `KSTACK` | number | addresses of kernel code: the stack of the first call of a caller |
| `KERR` | `kh` | the first error code |
| `KQUEUED` | task and request | address of the transform and of the algorithm, `bytes`: from the start to the end of a call to a driver with a queue |
| `KOUTER` | task | address of the transform of a digest call that runs now, so that its inner calls are not counted twice |

`KCTX` and `KWHO` hold up to 16,384 callers ([ADR-0014](decisions/ADR-0014.md)).

## Lengths of keys

| Table | What is in it |
|---|---|
| `KKEYLEN` | per algorithm and driver: `success_obs` and `failed_obs` (calls that set a key), `first_len`, `last_len`, `mixed` (there were different lengths), `last_status` (error code of a failure) |
| `KTFMKEY` | address of a transform → length of its key (`key_bytes`), its algorithm (`alg`), and when it was set (`set_ns`). Entries go away with the transform |
| `KKEYUSE` | only with `--keys`: address of a transform → its `calls` and `bytes` since its key was set, and the row of the last call (`kh`). Entries go away with the key |
| `KKEYAT` | per algorithm: at which distance its driver keeps the length of a key. KryProbe fills it from type data of the kernel. For a key set before the start, the program reads this one number and drops it unless it is 16, 24 or 32 |

## Crypto library

| Table | What is in it |
|---|---|
| `KLIBFN` | per hooked function: which argument is a length, and how long key and tag are. KryProbe fills it from type data of the kernel |
| `KLIB`, `KLIBWHO` | as `KCTX` and `KWHO`; in place of `kh` stands the number of the function with result and context |
| `KCALL` | two arguments of a call that runs now: numbers and addresses, from its start to its end. Only on kernels where the program sits at both ends of a function |

Where a key length is not an argument, the program reads the one field of the key
structure that holds it, or takes the size that the type data gives.

## What was lost

| Table | What it counts |
|---|---|
| `KDROPS` | calls that were not counted, by reason |
| `KCTX_DROPS`, `KATTRLOSS` | callers that found no room |
| `KQSKIP` | requests that a driver put into a queue, and whose algorithm was not read |
| `KFAILED` | names that could not be allocated and have a row of their own: any program can ask for any name, so their number has a limit |
| `KIDN`, `KCTXOVF`, `KRING` | the older reports only: first sight of an algorithm. An event has `kind`, `_p`, `key_hash`, `val0`, `val1`, `val2`, `val3`: numbers, lengths of names, a time; no names |
| `KCTLCLOSED`, `KCTLCOUNT` | whether the capture has ended, and how many programs still run |

The kernel does not run a probe on a CPU where the same probe has not ended. It
counts these skips itself, and reports carry the number: see [missed calls on
busy CPUs](kcrypto-support.md#missed-calls-on-busy-cpus).

## What KryProbe tells the programs

Before the start KryProbe reads the type data (BTF) of the running kernel and
writes into `KCFG` where the fields are that the program needs. These are
distances and flags, no data of calls:
`sk_req_base`, `async_tfm`, `tfm_alg`, `alg_name`, `alg_drv`, `alg_name_len`,
`alg_drv_len`, `alg_flags_off`, `task_flags`, `pf_kthread`, `task_real_parent`,
`task_tgid`, `task_comm`, `parent_ok`, `task_start_off`, `start_ok`,
`task_group_leader_off`, `gl_ok`, `aead_cryptlen_off`, `aead_assoclen_off`,
`aead_authsize_off`, `aead_base_off`, `aead_len_ok`, `ahash_nbytes_off`,
`ahash_base_off`, `ahash_base_ok`, `shash_base`, `akcipher_base`, `sk_base_off`,
`setkey_ok`. `follow_keys` says whether somebody asked for `--keys`. `_pad2`, `_pad3`
and `_pad4` are 0.

## `request-lifecycle`

This older command follows single requests of skciphers and AEADs. Its program
sends events through `LRING`:

| Event | Fields |
|---|---|
| `LEdge`: start or end of a request | `magic`, `version`, `edge`, `site`, `flags`, `key` and `tfm` (addresses, never shown), `ts_ns`, `status`, `cryptlen`, `invoc`, `req_flags`, `fam`, `dir`, `mflags`, `assoclen`, `authsize`, `drv`, `alg`, and who asked: `pair_cgroup`, `pair_start_ns`, `pair_tgid`, `pair_uid`, `pair_ctx`; `pair_pad` and `tail_pad` are 0 |
| `LTfm`: a transform is made, configured or freed | `magic`, `version`, `edge`, `site`, `flags`, `key`, `ts_ns`, `status`, `aux` and `aux2` (type and mask, reference count, length of key or tag, flags of the transform), `token`, `name` |

`LCFG` is its `KCFG`: `magic`, `version`, `flags`, `tfm_alg`, `alg_drv`,
`sk_base`, `refcnt_off`, `refcnt_present`, `req_base`, `req_tfm`, `req_cryptlen`,
`req_flags`, `op_req_off`, `op_req_present`, `aead_req_base`,
`aead_req_cryptlen`, `aead_req_assoclen`, `aead_base`, `aead_authsize`,
`reserved`, `tfm_flags_off`, `tfm_flags_present`, `alg_name`, `task_flags`,
`pf_kthread`, `task_group_leader`, `task_start_time`, `entry_present`.

`KSETKEY` holds whether a transform got a key, `KTOK` joins start and end of the
call that sets it, and `LAGG`, `LCTR`, `LLOSS` and `LSETKLOSS` are counters.
