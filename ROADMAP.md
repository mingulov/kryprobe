<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Roadmap

Planned for versions after v0.5.0. Order and dates are not fixed.

- **Periodic output for long captures.** One capture runs for hours or days
  and adds its results to a JSONL file at a set interval. Each interval says
  whether it is complete, so other tools can check it.
  ([#12](https://github.com/mingulov/kryprobe/issues/12))
- **Notes on random-number activity.** Mark the rows that come from the
  kernel's own random-number generator.
  ([#10](https://github.com/mingulov/kryprobe/issues/10))
- **Internal cleanup.** Remove duplicate decoding code.
  ([#11](https://github.com/mingulov/kryprobe/issues/11))

Current limits are in the [v0.5.0 release notes](docs/releases/v0.5.0.md#limits).
