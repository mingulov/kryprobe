<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# KryProbe

KryProbe shows which cryptography the Linux kernel does, and for whom: which programs and
which parts of the kernel use the kernel's crypto API and its crypto library, with which
algorithms, drivers and key sizes, how often, and with which errors. For example:

```console
$ sudo kryprobe report
2026-12-24T12:00:51Z .. 2026-12-24T12:01:51Z
  KryProbe 0.11.0 on web1, kernel 6.12.114 x86_64, FIPS mode disabled
  83374 calls to the crypto API and 1096 to its library, nothing is missing

  COMMAND    PID     ALGORITHM                 KEY  OPERATION  RESULT   ORIGIN    CALLS     BYTES
  kworker/*  4 PIDs  xts(aes)                  512  encrypt    ok       dm-crypt  81920  41943040
  kworker/*  2 PIDs  xts(aes)                  512  decrypt    ok       dm-crypt   1200    614400
  (softirq)  -       seqiv(rfc4106(gcm(aes)))  128  decrypt    ok       ipsec       100     13600
  ping       186     seqiv(rfc4106(gcm(aes)))  128  encrypt    ok       ipsec       100     12000
  backup     154     cbc(aes)                  128  encrypt    ok       af_alg       50      3200
  backup     154     gcm(aes)                  256  decrypt    EBADMSG  af_alg        3       192
  backup     154     cbc(aes)                  -    alloc      ok       af_alg        1         0
  83402 calls that the kernel made inside these are not shown (--all shows them)

Crypto library and public keys, not included in the calls above:
  COMMAND    PID     ALGORITHM         KEY  OPERATION  RESULT  ORIGIN     CALLS   BYTES
  kworker/*  6 PIDs  chacha20poly1305  256  decrypt    ok      wireguard    303  374492
  kworker/*  6 PIDs  chacha20poly1305  256  encrypt    ok      wireguard    303  369644
  (kernel)   -       blake2s           -    update     ok      wireguard    216    9074
  (kernel)   -       blake2s           -    update     ok      random       158    1012
  (kernel)   -       blake2s           -    final      ok      wireguard    110       0
  kworker/*  3 PIDs  curve25519        256  derive     ok      wireguard      6       0
```

It works on x86-64 with Linux 5.10 or newer (not 6.0), for example Debian 11, Ubuntu 22.04
and RHEL 9. The same program works on all of them. It never reads keys, passwords or
data, only their sizes. When it knows that something is missing, it says what.

## Begin

Download a package from the [releases](https://github.com/mingulov/kryprobe/releases) and
follow the [quick start](docs/kcrypto-quickstart.md).

| Command | What it does |
|---|---|
| `kryprobe doctor` | tells whether KryProbe can work on this computer |
| `kryprobe report` | records the whole system for a minute and shows a table |
| `kryprobe report --interval 60s --json -o crypto.jsonl` | records [for hours or days](docs/interval-capture.md) |
| `kryprobe watch` | shows what goes on now, with a new table every 5 seconds |
| `kryprobe run -- COMMAND` | shows what one command does |
| `kryprobe report FILE`, `kryprobe diff OLD NEW` | show and compare saved files |

Recording needs root, or `sudo kryprobe caps grant` once.

## Read more

- [All commands](docs/commands.md) and [JSON output](docs/json.md)
- [Where calls come from](docs/call-origin.md)
- [Kernel support, limits and cost](docs/kcrypto-support.md)
- [Record a system start](docs/kcrypto-boot-capture.md), before disks are unlocked
- [Check a policy](docs/policy.md)
- [What stays stable](docs/versioning.md)
- [Changes](CHANGELOG.md), [open work](ROADMAP.md) and [security reports](SECURITY.md)
- [Work on KryProbe itself](https://github.com/mingulov/kryprobe/blob/main/docs/development.md)

## Exit codes

| Code | Meaning              |
|------|----------------------|
| 0    | complete                                       |
| 1    | internal error                                 |
| 2    | wrong usage or input                           |
| 3    | something is missing, and the output says what |
| 4    | this computer or user cannot do it             |
| 5    | this boot was already recorded (boot)          |
| 10   | policy violation (check)                       |

## License

The program is GPL-3.0-or-later: see `LICENSE`. The BPF programs, which run in the
kernel, are GPL-2.0-only.
