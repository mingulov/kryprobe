<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Roadmap

Open work. Order and dates are not fixed. What is done is in the
[changelog](CHANGELOG.md).

- **RNG attribution.** `report --compare-rng-reference` says how many copies of
  a known pattern fit into a capture, including zero. Which calls *came from*
  the kernel random number generator needs independent evidence; matching a
  count is not enough.
  ([#10](https://github.com/mingulov/kryprobe/issues/10))
- **Internal cleanup.** Remove duplicate decoding code. Workload identity and
  attribution are done.
  ([#11](https://github.com/mingulov/kryprobe/issues/11))

Done in 0.7:

- **Periodic output for long captures**, with each call in exactly one
  interval: [`report --interval`](docs/interval-capture.md).
  ([#12](https://github.com/mingulov/kryprobe/issues/12))
- **Direct kernel library calls**, as opt-in counts without callers:
  [`library-counts --all`](docs/decisions/ADR-0016.md).
  ([#31](https://github.com/mingulov/kryprobe/issues/31))

Limits of the current release are in its [release notes](docs/releases/v0.7.0.md)
and in [kernel support](docs/kcrypto-support.md).
