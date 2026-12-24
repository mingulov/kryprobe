# SPDX-License-Identifier: GPL-3.0-or-later
Name: kryprobe
Version: %{kryprobe_version}
Release: 1
Summary: Linux kernel cryptographic observability
License: GPL-3.0-or-later AND GPL-2.0-only
URL: https://github.com/mingulov/kryprobe
ExclusiveArch: x86_64
# Repacking an already verified release stage is intentional. Stripping or
# altering installed ELF bytes invalidates the cryptographic install receipt.
%global debug_package %{nil}
%global _build_id_links none
%global __os_install_post %{nil}
%global use_source_date_epoch_as_buildtime 1
%global clamp_mtime_to_source_date_epoch 1
%global _buildhost reproducible
%global _binary_payload w6.xzdio
# The ELF generator treats .gnu.hash in static PIE as a runtime-linker
# requirement. All three native ELFs must first pass the PT_INTERP and
# DT_NEEDED audit; filter only this one spurious virtual dependency.
%global __requires_exclude ^rtld[(]GNU_HASH[)]$

%description
Inspect kernel cryptographic activity and replay saved KryProbe sessions.
Privileged live observation requires compatible kernel facilities. The
package installs neither a service nor an automatic grant of capabilities.

%install
mkdir -p "%{buildroot}"
cp -a "$KRYPROBE_FILETREE/." "%{buildroot}/"

%files
%defattr(-,root,root,-)
/usr/bin/kryprobe
/usr/lib/kryprobe
/usr/share/doc/kryprobe
/usr/share/licenses/kryprobe
/usr/share/man/man1/kryprobe.1
/usr/share/bash-completion/completions/kryprobe
/usr/share/zsh/site-functions/_kryprobe
/usr/share/fish/vendor_completions.d/kryprobe.fish
