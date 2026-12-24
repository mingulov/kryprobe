// SPDX-License-Identifier: GPL-3.0-or-later
//! Which kernel modules were loaded, also those that are gone again.
//!
//! The kernel tells it with the message `add@/module/NAME`, which any user may
//! read: when the first function of the module has run, or before that.

use crate::fd::OwnedFd;
use crate::probe::bpf_sys::{fd_or_errno, last_errno};
use std::collections::BTreeSet;
use std::ffi::c_void;

const PREFIX: &[u8; 12] = b"add@/module/";
/// Messages of the kernel itself, not those of udev.
const KERNEL_GROUP: u32 = 1;

/// Collects the names from now on.
#[derive(Debug)]
pub(crate) struct ModuleLoads {
    socket: OwnedFd,
}

impl ModuleLoads {
    pub(crate) fn begin() -> std::io::Result<Self> {
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        // SAFETY: no pointers.
        let socket = unsafe { libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_KOBJECT_UEVENT) };
        let socket = fd_or_errno(socket.into()).map_err(std::io::Error::from_raw_os_error)?;
        keep_modules_only(&socket)?;
        // SAFETY: all zeros is a valid address, and it outlives the call.
        let answer = unsafe {
            let mut address: libc::sockaddr_nl = std::mem::zeroed();
            address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            address.nl_groups = KERNEL_GROUP;
            libc::bind(
                socket.as_raw_fd(),
                (&raw const address).cast(),
                size_of_val(&address) as libc::socklen_t,
            )
        };
        done(answer)?;
        Ok(Self { socket })
    }

    /// The modules since the last call.
    ///
    /// # Errors
    ///
    /// Some names are lost.
    pub(crate) fn names(&mut self) -> std::io::Result<BTreeSet<String>> {
        let mut names = BTreeSet::new();
        let mut failed = None;
        // More than the kernel ever sends in one message.
        let mut buffer = [0u8; 8192];
        loop {
            // SAFETY: the address and the buffer outlive the call, and their
            // lengths are right.
            let (got, sender) = unsafe {
                let mut sender: libc::sockaddr_nl = std::mem::zeroed();
                let mut len = size_of_val(&sender) as libc::socklen_t;
                let got = libc::recvfrom(
                    self.socket.as_raw_fd(),
                    buffer.as_mut_ptr().cast::<c_void>(),
                    buffer.len(),
                    0,
                    (&raw mut sender).cast(),
                    &raw mut len,
                );
                (got, sender.nl_pid)
            };
            match usize::try_from(got) {
                // Another program can send such messages, too.
                Ok(got) if sender == 0 => names.extend(module_of(&buffer[..got])),
                Ok(_) => {}
                Err(_) => match last_errno() {
                    libc::EAGAIN => break,
                    libc::EINTR => {}
                    // The rest of the messages is still there.
                    libc::ENOBUFS => failed = Some(libc::ENOBUFS),
                    errno => return Err(std::io::Error::from_raw_os_error(errno)),
                },
            }
        }
        match failed {
            Some(errno) => Err(std::io::Error::from_raw_os_error(errno)),
            None => Ok(names),
        }
    }
}

/// The name in a message about a loaded module.
fn module_of(message: &[u8]) -> Option<String> {
    let name = message
        .strip_prefix(PREFIX)?
        .split(|byte| *byte == 0)
        .next()?;
    Some(String::from_utf8_lossy(name).into_owned())
}

/// All other messages would only fill the buffer: some computers get thousands
/// of them at once.
fn keep_modules_only(socket: &OwnedFd) -> std::io::Result<()> {
    let (load, equal, answer) = (
        (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
        (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        (libc::BPF_RET | libc::BPF_K) as u16,
    );
    let step = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let mut filter = Vec::new();
    for (index, word) in PREFIX.as_chunks::<4>().0.iter().enumerate() {
        let word = word.iter().fold(0, |sum, byte| sum << 8 | u32::from(*byte));
        // To the last step, which drops the message.
        let to_the_end = 5 - 2 * index as u8;
        filter.push(step(load, 0, 0, 4 * index as u32));
        filter.push(step(equal, 0, to_the_end, word));
    }
    filter.push(step(answer, 0, 0, u32::MAX));
    filter.push(step(answer, 0, 0, 0));
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: the kernel copies the filter during the call.
    done(unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const program).cast::<c_void>(),
            size_of_val(&program) as libc::socklen_t,
        )
    })
}

fn done(answer: i32) -> std::io::Result<()> {
    if answer == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_come_from_messages_about_modules_only() {
        let message = b"add@/module/libcurve25519\0ACTION=add\0DEVPATH=/module/libcurve25519\0";
        assert_eq!(module_of(message).as_deref(), Some("libcurve25519"));
        assert_eq!(
            module_of(b"remove@/module/libcurve25519\0ACTION=remove\0"),
            None
        );
        assert_eq!(
            module_of(b"add@/devices/virtual/bdi/7:0\0ACTION=add\0"),
            None
        );
        assert_eq!(module_of(b""), None);
    }

    /// Also without privileges.
    #[test]
    fn the_kernel_accepts_the_socket_and_its_filter() {
        let mut loads = ModuleLoads::begin().expect("a socket");
        loads.names().expect("nothing is lost");
    }
}
