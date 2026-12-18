<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Roadmap

The [0.6.0 candidate](docs/releases/v0.6.0.md) improves saved-session replay,
userland portability and qualified readiness. The following work is still open;
order and dates are not fixed.

- **Periodic output for long captures.** One capture runs for hours or days
  and adds its results to a JSONL file at a set interval. Each interval says
  whether it is complete, so other tools can check it. This requires an
  exact-once boundary and bounded tables while remaining attached. Repeated
  captures still leave gaps; they do not implement this guarantee.
  ([#12](https://github.com/mingulov/kryprobe/issues/12))
- **RNG attribution.** The offline count-reference comparison can bound the
  number of copies of a historical pattern, including zero. Identifying
  which calls *came from* the kernel RNG requires independent attribution
  evidence; matching a count is not enough.
  ([#10](https://github.com/mingulov/kryprobe/issues/10))
- **Internal cleanup.** Remove duplicate decoding code.
  ([#11](https://github.com/mingulov/kryprobe/issues/11))

See the [candidate evidence boundaries](docs/releases/v0.6.0.md#evidence-boundaries)
and [kernel- and profile-specific support](docs/kcrypto-support.md). Older
release notes retain their original scope.
