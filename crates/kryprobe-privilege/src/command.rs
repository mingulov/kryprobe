// SPDX-License-Identifier: GPL-3.0-or-later
//! Runs one command in a cgroup of its own, so that its calls and those of its
//! children can be told from all others.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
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

/// Whom a new file at `path` belongs to when it is not for this process: the
/// user who called `sudo`, wherever that user could make the file too.
/// Otherwise `sudo kryprobe` could give somebody a file of the system.
#[must_use]
pub fn owner_of_output(path: &Path) -> Option<(u32, u32)> {
    let user = sudo_user()?;
    could_make(path, user.0).then_some(user)
}

fn could_make(path: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    if let Ok(old) = std::fs::symlink_metadata(path) {
        return old.uid() == uid;
    }
    let folder = path
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty());
    std::fs::metadata(folder.unwrap_or(Path::new(".")))
        .is_ok_and(|folder| folder.uid() == uid || folder.mode() & 0o002 != 0)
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

/// What a program of the system prints.
fn answer(program: &str, arguments: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(arguments)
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
        // SAFETY: the closure only makes system calls, on values that were made
        // before the fork.
        unsafe { command.pre_exec(move || enter(&members, user.as_ref())) };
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
fn enter(members: &File, user: Option<&User>) -> io::Result<()> {
    // SAFETY: a valid descriptor and a buffer of one byte.
    if unsafe { libc::write(members.as_raw_fd(), b"0".as_ptr().cast(), 1) } != 1 {
        return Err(io::Error::last_os_error());
    }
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
    }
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
    }

    #[test]
    fn only_files_that_the_user_could_make_are_given_away() {
        use std::os::unix::fs::PermissionsExt;
        let folder = kryprobe_testkit::TempDir::named("owner").expect("temp dir");
        let me = crate::host::effective_uid();
        let (new, old) = (folder.path().join("new"), folder.path().join("old"));
        std::fs::write(&old, "x").expect("write");
        assert!(could_make(&new, me) && could_make(&old, me));
        assert!(!could_make(&new, me + 1) && !could_make(&old, me + 1));
        // Like /tmp: everybody can make files, but not replace those of others.
        let everybody = std::fs::Permissions::from_mode(0o1777);
        std::fs::set_permissions(folder.path(), everybody).expect("mode");
        assert!(could_make(&new, me + 1) && !could_make(&old, me + 1));
        assert!(!could_make(&folder.path().join("no/new"), me));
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
