<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Pinned tools

Each version has one place, and the workflows read it there:

| Tool | Place |
|---|---|
| Rust for the program | `rust-toolchain.toml` |
| Rust for the sensors | `crates/bpf-kcrypto/rust-toolchain.toml`: a nightly of one day |
| `bpf-linker` | `PINNED_BPF_LINKER` in `xtask/src/bpf/mod.rs` |
| `aya-ebpf` | `crates/bpf-kcrypto/Cargo.toml` and its own `Cargo.lock` |

Dependabot proposes new versions of Rust, the crates and the actions once a month.
The tools for the sensors are changed by hand, because they change the programs that
run in the kernel. After that, start the workflow `kernels` by hand.

## Install

```sh
rustup toolchain install
(cd crates/bpf-kcrypto && rustup toolchain install)
cargo xtask build --bpf        # without the right bpf-linker, it prints the command to install it
```

`bpf-linker` must be built from source: the downloadable program of 0.10.4 says that it is version
0.0.0, and the build refuses it.

## How the sensors are built

`cargo xtask build --bpf` checks format and lints, builds `kcrypto.bpf.o` and
`kcrypto-lifecycle.bpf.o`, and copies them to `target/kryprobe-bpf/`.

- The compiler puts `memcpy`, `memmove` and `memset` into each object, also when nothing calls them, and
  the kernel refuses unused functions. So the build removes them (`xtask/src/bpf/strip.rs`), and
  the loader refuses an object that still has some.
- Entries of the ring buffer are written field by field with volatile writes. Otherwise the compiler
  makes a call of `memset` out of them.
- One run of `bpf-linker` 0.10.4 did not end. So each build has a limit of 120 seconds and one more try.
- `unable to open LLVM shared lib ... falls back` is a harmless message of `bpf-linker`.
