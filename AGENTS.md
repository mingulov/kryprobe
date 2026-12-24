# Rules for changes to KryProbe

For people and for assistants. How to build, test and release: [docs/development.md](docs/development.md).

## What KryProbe is

It shows who uses the crypto API and the crypto library of the Linux kernel. One program runs on any kernel that has
type data (BTF), and looks at the running kernel to decide what works, never at its version number.

Not planned: network or TLS content, scanning of files, enforcement, a server or a user interface, plugins.

## Never

- Record keys, PINs, passwords, data before or after encryption, digests, signatures or IVs. New facts read from the
  kernel need a fixed size, a reason and a test.
- Say more than was seen. "Zero observed" is not "absent", and a call that returned is not an operation that completed.
  What is missing is counted and named, and then a report is not `complete`.
- Relate two events only because they happened at nearly the same time.
- Go on when a kernel structure or a file is not what the code expects. Refuse, and say why.
- Weaken a security setting of the system to make a test pass.
- Change the meaning of a released format. New optional fields are fine: see [versions](docs/versioning.md).

## Code

- The smallest change that does the job. No framework for a possible later use.
- BPF code: no loops without a limit, no sizes chosen by the observed program. Copied code is fine there when the kernel's
  verifier needs it.
- Raw system calls and `unsafe` belong into the few files that `cargo xtask check` allows.
- Decisions with their reasons are in [docs/DECISIONS.md](docs/DECISIONS.md). Add one when you change such a decision.

## Tests

- For a bug, first a test that fails. Fix all places with the same mistake.
- Check numbers that you know from elsewhere, not only the exit code. A test that could not run is skipped by name, not passed.
- Do not repair a race with a longer wait.
- `cargo xtask check` before each push. Changes to the BPF code or to `kryprobe-privilege` also need the tests as root.

## Commits

`feat`, `fix`, `test`, `docs`, `build` or `refactor`, one topic each. Published tags and `main` are never rewritten.
