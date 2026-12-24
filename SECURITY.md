<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Security policy

## Report a vulnerability

Please [report it privately on
GitHub](https://github.com/mingulov/kryprobe/security/advisories/new), not in a
public issue. Say which version you use, what an attacker needs, what they gain,
and how to reproduce it. Do not send keys, other secrets or captures of a
production system.

Fixes go into the latest release. There is no promised time for a fix.

## Good to know

- KryProbe needs root or capabilities to load its programs into the kernel. It
  loads only its own programs, never one that a user supplies.
- It records metadata of crypto calls, such as algorithms, sizes and process names,
  but no keys and no data.
- Reports are not signed. They can contain process and user IDs and, with
  `--expose-stack-ips`, kernel addresses: look at a report before you share it.
