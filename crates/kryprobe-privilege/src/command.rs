// SPDX-License-Identifier: GPL-3.0-or-later
//! Runs one command in a cgroup of its own, so that its calls and those of its
//! children can be told from all others.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};

/// A cgroup below our own one. It has no limits and no controllers.
#[derive(Debug)]
pub struct OwnCgroup {
    folder: PathBuf,
    path: String,
}

impl OwnCgroup {
    /// Makes the cgroup.
    ///
    /// # Errors
    ///
    /// Why there is none, for the user.
    pub fn create() -> Result<Self, String> {
        let own = std::fs::read_to_string("/proc/self/cgroup")
            .map_err(|err| format!("/proc/self/cgroup: {err}"))?;
        let root = crate::places::cgroup_root()
            .ok_or("this system has no cgroups of version 2, which `run` needs")?;
        Self::create_below(&root, &own, std::process::id())
    }

    fn create_below(root: &Path, own: &str, id: u32) -> Result<Self, String> {
        let own = own
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .ok_or("this process has no cgroup of version 2")?;
        let path = format!("{}/kryprobe-run-{id}", own.trim_end_matches('/'));
        let folder = root.join(path.trim_start_matches('/'));
        std::fs::create_dir(&folder).map_err(|err| {
            let shown = folder.display();
            match err.kind() {
                io::ErrorKind::PermissionDenied => {
                    format!("cannot make the cgroup {shown}: {err}; start it as root")
                }
                io::ErrorKind::ReadOnlyFilesystem => format!(
                    "cannot make the cgroup {shown}: {err}; in a container this is normal, so run \
                     KryProbe on the host"
                ),
                _ => format!("cannot make the cgroup {shown}: {err}"),
            }
        })?;
        Ok(Self { folder, path })
    }

    /// Its path below the root of the hierarchy.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Removes the cgroup.
    ///
    /// # Errors
    ///
    /// Processes of the command still run in it. They are left alone.
    pub fn remove(self) -> io::Result<()> {
        remove_empty(&self.folder)
    }
}

/// Removes a cgroup and those that the command made below it.
fn remove_empty(folder: &Path) -> io::Result<()> {
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            remove_empty(&entry.path())?;
        }
    }
    std::fs::remove_dir(folder)
}

/// User and group ID of the user who called `sudo`; `None` without `sudo`, or
/// when this process is not root.
#[must_use]
pub fn sudo_user() -> Option<(u32, u32)> {
    if !crate::host::euid_is_root() {
        return None;
    }
    let number = |name| std::env::var(name).ok()?.parse::<u32>().ok();
    let (uid, gid) = (number("SUDO_UID")?, number("SUDO_GID")?);
    (uid != 0).then_some((uid, gid))
}

/// Where a file is written to. Its folder is looked up only once, so nobody can
/// put another one in its place after the question whom the file belongs to.
#[derive(Debug)]
pub struct Place {
    folder: File,
    path: PathBuf,
}

impl Place {
    /// Opens the folder of `path`.
    ///
    /// # Errors
    ///
    /// There is no such folder, or `path` names no file.
    pub fn at(path: &Path) -> io::Result<Self> {
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not the name of a file"))?;
        let folder = path
            .parent()
            .filter(|folder| !folder.as_os_str().is_empty());
        let folder = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(folder.unwrap_or(Path::new(".")))?;
        let path = PathBuf::from(format!("/proc/self/fd/{}", folder.as_raw_fd())).join(name);
        Ok(Self { folder, path })
    }

    /// A path to the file that always leads into the opened folder.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whom the file belongs to when it is not for this process: the user who
    /// called `sudo`, wherever that user could make the file too. Otherwise
    /// `sudo kryprobe` could give somebody a file of the system.
    #[must_use]
    pub fn owner(&self) -> Option<(u32, u32)> {
        sudo_user().filter(|(uid, _)| self.could_be_made_by(*uid))
    }

    fn could_be_made_by(&self, uid: u32) -> bool {
        if let Ok(old) = std::fs::symlink_metadata(&self.path) {
            return old.uid() == uid;
        }
        (self.folder.metadata())
            .is_ok_and(|folder| folder.uid() == uid || folder.mode() & 0o002 != 0)
    }
}

/// Who a command runs as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    uid: libc::uid_t,
    gid: libc::gid_t,
    groups: Vec<libc::gid_t>,
    /// `HOME`, `USER`, `LOGNAME` and `SHELL`.
    variables: [(&'static str, String); 4],
}

impl User {
    /// The user who called `sudo`, as the user database knows them; `None`
    /// without `sudo`.
    ///
    /// # Errors
    ///
    /// The database does not know the user, or cannot be read.
    pub fn of_sudo() -> Result<Option<Self>, String> {
        let Some((uid, gid)) = sudo_user() else {
            return Ok(None);
        };
        // A static program cannot load the modules for LDAP and the like, but
        // these programs of the system can.
        let entry = answer("getent", &["passwd", &uid.to_string()])?;
        let name = entry.split(':').next().unwrap_or_default().to_owned();
        let groups = answer("id", &["-G", "--", &name])?;
        Self::from_answers(uid, gid, &entry, &groups)
            .map(Some)
            .ok_or_else(|| format!("the user database has no usable entry for user {uid}"))
    }

    fn from_answers(uid: u32, gid: u32, entry: &str, groups: &str) -> Option<Self> {
        let fields: Vec<_> = entry.trim_end().split(':').collect();
        let [name, _, id, _, _, home, shell] = fields[..] else {
            return None;
        };
        if name.is_empty() || id.parse() != Ok(uid) {
            return None;
        }
        let shell = if shell.is_empty() { "/bin/sh" } else { shell };
        let groups: Result<Vec<_>, _> = groups.split_whitespace().map(str::parse).collect();
        Some(Self {
            uid,
            gid,
            groups: groups.ok().filter(|groups| !groups.is_empty())?,
            variables: [
                ("HOME", home.to_owned()),
                ("USER", name.to_owned()),
                ("LOGNAME", name.to_owned()),
                ("SHELL", shell.to_owned()),
            ],
        })
    }
}

/// Where the programs of the system are; the last one is NixOS.
const SYSTEM_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin:/run/current-system/sw/bin";

/// What a program of the system prints. Root must not run a program of the same
/// name from the user's `PATH`.
fn answer(program: &str, arguments: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(arguments)
        .env_clear()
        .env("PATH", SYSTEM_PATH)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|err| format!("{program}: {err}"))?;
    if !output.status.success() {
        return Err(format!("`{program} {}` failed", arguments.join(" ")));
    }
    String::from_utf8(output.stdout).map_err(|_| format!("{program}: its answer is no text"))
}

/// The command and what became of it.
#[derive(Debug)]
pub struct Contained {
    child: Child,
}

impl Contained {
    /// Starts `argv` in `cgroup` with our standard streams, as `user` or, when
    /// there is none, as ourselves.
    ///
    /// # Errors
    ///
    /// The command could not be started; `NotFound` when there is none with
    /// this name.
    pub fn start(argv: &[String], cgroup: &OwnCgroup, user: Option<User>) -> io::Result<Self> {
        let (program, arguments) = argv
            .split_first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no command"))?;
        let mut command = Command::new(program);
        command.args(arguments);
        if let Some(user) = &user {
            command.envs(user.variables.iter().map(|(name, value)| (name, value)));
            for name in ["UID", "GID", "USER", "COMMAND", "HOME"] {
                command.env_remove(format!("SUDO_{name}"));
            }
        }
        // Opened here: the user may not write to it.
        let members = OpenOptions::new()
            .write(true)
            .open(cgroup.folder.join("cgroup.procs"))?;
        let own = crate::host::OwnSettings::changed_so_far();
        // SAFETY: the closure only makes system calls, on values that were made
        // before the fork.
        unsafe { command.pre_exec(move || enter(&members, &own, user.as_ref())) };
        Ok(Self {
            child: command.spawn()?,
        })
    }

    /// The exit status when the command has ended.
    ///
    /// # Errors
    ///
    /// The kernel does not tell it.
    pub fn ended(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    /// Asks the command to end.
    pub fn terminate(&self) {
        if let Ok(pid) = libc::pid_t::try_from(self.child.id()) {
            // SAFETY: the child was not waited for, so the ID is still its own.
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
    }
}

/// In the child, before the program starts: enters the cgroup and becomes the
/// user. First the cgroup, which only root may write to.
fn enter(members: &File, own: &crate::host::OwnSettings, user: Option<&User>) -> io::Result<()> {
    // SAFETY: a valid descriptor and a buffer of one byte.
    if unsafe { libc::write(members.as_raw_fd(), b"0".as_ptr().cast(), 1) } != 1 {
        return Err(io::Error::last_os_error());
    }
    own.undo()?;
    if let Some(user) = user {
        // SAFETY: `groups` is valid for its length. The user comes last: only
        // root may do the rest.
        let failed = unsafe {
            libc::setgroups(user.groups.len(), user.groups.as_ptr()) != 0
                || libc::setgid(user.gid) != 0
                || libc::setuid(user.uid) != 0
        };
        if failed {
            return Err(io::Error::last_os_error());
        }
        leave_keyrings_of_root()?;
    }
    Ok(())
}

/// Whoever has a session keyring may use the keys in it, whatever the user ID
/// is. So the user gets a new one that holds only their own keyring, as after a
/// login.
fn leave_keyrings_of_root() -> io::Result<()> {
    // <linux/keyctl.h>
    const JOIN_SESSION_KEYRING: libc::c_long = 1;
    const LINK: libc::c_long = 8;
    const SESSION: libc::c_long = -3;
    const OF_USER: libc::c_long = -4;
    let keyctl = |operation: libc::c_long, keyring: libc::c_long, other: libc::c_long| {
        // SAFETY: only numbers. The name of a new keyring is a pointer, and 0
        // asks for one without a name.
        unsafe { libc::syscall(libc::SYS_keyctl, operation, keyring, other) }
    };
    if keyctl(JOIN_SESSION_KEYRING, 0, 0) < 0 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            // No keys in this kernel, or none for this container.
            Some(libc::ENOSYS | libc::EPERM) => Ok(()),
            _ => Err(err),
        };
    }
    // Without the link, programs find fewer keys.
    keyctl(LINK, OF_USER, SESSION);
    Ok(())
}

/// The exit code that a shell shows for this status.
#[must_use]
pub fn shell_code(status: ExitStatus) -> i32 {
    let signal = || status.signal().map(|signal| 128 + signal);
    status.code().or_else(signal).unwrap_or(1)
}

/// The exit code that a shell shows when a command cannot be started.
#[must_use]
pub fn shell_code_of_failure(err: &io::Error) -> i32 {
    if err.kind() == io::ErrorKind::NotFound {
        127
    } else {
        126
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cgroup_is_made_below_our_own_and_removed() {
        let root = kryprobe_testkit::TempDir::named("own-cgroup").expect("temp dir");
        std::fs::create_dir_all(root.path().join("a.slice/b.scope")).expect("folders");
        let own = "1:name=systemd:/x\n0::/a.slice/b.scope\n";
        let cgroup = OwnCgroup::create_below(root.path(), own, 7).expect("made");
        assert_eq!(cgroup.path(), "/a.slice/b.scope/kryprobe-run-7");
        let folder = root.path().join("a.slice/b.scope/kryprobe-run-7");
        assert!(folder.is_dir());
        // A command can make cgroups itself.
        std::fs::create_dir(folder.join("inner")).expect("folder");
        cgroup.remove().expect("empty");
        assert!(!folder.exists() && root.path().join("a.slice/b.scope").is_dir());

        let of_root = OwnCgroup::create_below(root.path(), "0::/\n", 7).expect("made");
        assert_eq!(of_root.path(), "/kryprobe-run-7");
        let old = OwnCgroup::create_below(root.path(), "4:cpu:/x\n", 7);
        assert!(old.expect_err("version 1").contains("version 2"));
        let gone = OwnCgroup::create_below(root.path(), "0::/gone\n", 7);
        assert!(
            gone.expect_err("no folder")
                .contains("/gone/kryprobe-run-7")
        );
    }

    #[test]
    fn a_user_has_a_home_and_groups() {
        let entry = "ada:x:1000:1000:Ada L.,,,:/home/ada:/bin/zsh\n";
        let ada = User::from_answers(1000, 1000, entry, "1000 10 988\n").expect("valid");
        assert_eq!((ada.uid, ada.gid), (1000, 1000));
        assert_eq!(ada.groups, [1000, 10, 988]);
        let [home, user, login, shell] = ada.variables.map(|(_, value)| value);
        assert_eq!(
            [&*home, &*user, &*login, &*shell],
            ["/home/ada", "ada", "ada", "/bin/zsh"]
        );
        for (entry, groups) in [
            ("", "1000"),
            ("ada:x:1001:1000::/home/ada:/bin/zsh", "1000"),
            (":x:1000:1000::/home/ada:/bin/zsh", "1000"),
            (entry, ""),
            (entry, "1000 x"),
        ] {
            assert_eq!(
                User::from_answers(1000, 1000, entry, groups),
                None,
                "{entry} {groups}"
            );
        }
        assert!(
            answer("id", &["-G", "root"])
                .expect("exists")
                .starts_with('0')
        );
        assert!(answer("id", &["-G", "no such user"]).is_err());
        assert!(answer("/no/such/program", &[]).is_err());
        let own = answer("env", &[]).expect("exists");
        assert_eq!(own.trim_end(), format!("PATH={SYSTEM_PATH}"));
    }

    #[test]
    fn only_files_that_the_user_could_make_are_given_away() {
        use std::os::unix::fs::PermissionsExt;
        let folder = kryprobe_testkit::TempDir::named("owner").expect("temp dir");
        let me = crate::host::effective_uid();
        let place = |name: &str| Place::at(&folder.path().join(name)).expect("a folder");
        let (new, old) = (place("new"), place("old"));
        std::fs::write(old.path(), "x").expect("write");
        assert!(folder.path().join("old").is_file());
        assert!(new.could_be_made_by(me) && old.could_be_made_by(me));
        assert!(!new.could_be_made_by(me + 1) && !old.could_be_made_by(me + 1));
        // Like /tmp: everybody can make files, but not replace those of others.
        let everybody = std::fs::Permissions::from_mode(0o1777);
        std::fs::set_permissions(folder.path(), everybody).expect("mode");
        assert!(new.could_be_made_by(me + 1) && !old.could_be_made_by(me + 1));
        Place::at(&folder.path().join("no/new")).expect_err("no folder");
        Place::at(Path::new("..")).expect_err("no file name");
    }

    #[test]
    fn a_folder_cannot_be_exchanged_later() {
        let folder = kryprobe_testkit::TempDir::named("place").expect("temp dir");
        let at = |name: &str| folder.path().join(name);
        for name in ["mine", "system"] {
            std::fs::create_dir(at(name)).expect("folder");
        }
        std::os::unix::fs::symlink(at("mine"), at("link")).expect("link");
        let place = Place::at(&at("link/out")).expect("a folder");
        std::fs::remove_file(at("link")).expect("remove");
        std::os::unix::fs::symlink(at("system"), at("link")).expect("link");
        std::fs::write(place.path(), "x").expect("write");
        assert!(at("mine/out").is_file() && !at("system/out").exists());
    }

    /// The command must not notice what KryProbe changed for itself.
    #[test]
    fn a_command_starts_with_the_settings_of_our_caller() {
        let folder = kryprobe_testkit::TempDir::named("settings").expect("temp dir");
        std::fs::write(folder.path().join("cgroup.procs"), "").expect("write");
        let cgroup = OwnCgroup {
            folder: folder.path().to_owned(),
            path: String::new(),
        };
        crate::host::ignore_file_size_signal().expect("ignored");
        let bit = 1u64 << (libc::SIGXFSZ - 1);
        let ignored = |status: &str| {
            let line = status.lines().find_map(|line| line.strip_prefix("SigIgn:"));
            u64::from_str_radix(line.expect("a line").trim(), 16).expect("hex") & bit != 0
        };
        let own = std::fs::read_to_string("/proc/self/status").expect("status");
        assert!(ignored(&own));
        let script = format!("cat /proc/self/status > {}/status", folder.path().display());
        let argv = ["sh", "-c", &script].map(str::to_owned);
        let mut command = Contained::start(&argv, &cgroup, None).expect("started");
        assert!(command.child.wait().expect("ended").success());
        let status = std::fs::read_to_string(folder.path().join("status")).expect("status");
        assert!(!ignored(&status), "{status}");
    }

    #[test]
    fn exit_codes_are_those_of_a_shell() {
        let ended = |raw| shell_code(ExitStatus::from_raw(raw));
        assert_eq!(ended(0), 0);
        assert_eq!(ended(7 << 8), 7);
        assert_eq!(ended(libc::SIGKILL), 137);
        let failed = |errno| shell_code_of_failure(&io::Error::from_raw_os_error(errno));
        assert_eq!(failed(libc::ENOENT), 127);
        assert_eq!(failed(libc::EACCES), 126);
    }
}
