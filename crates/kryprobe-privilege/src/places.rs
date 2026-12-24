// SPDX-License-Identifier: GPL-3.0-or-later
//! Where a caller belongs: its program, cgroup, service and container.
//!
//! The kernel side gives numbers only: a process ID with a start time, and a
//! cgroup ID. Their names are looked up soon after a call, because both can be
//! gone at the end of a capture.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{DirEntryExt, MetadataExt};
use std::path::{Path, PathBuf};

/// Cgroups are nested only a few levels deep; damaged mounts are not followed
/// for ever.
const DEPTH_MAX: usize = 32;

/// A start time in `/proc` has 100 steps in a second, always rounded down.
const NANOS_PER_TICK: u64 = 10_000_000;

/// Names of cgroups and programs that were looked up before.
#[derive(Debug, Default)]
pub struct Places {
    /// `None`: there is no version 2 hierarchy.
    cgroups: Option<PathBuf>,
    /// `None`: process IDs of the kernel mean something else here.
    processes: Option<PathBuf>,
    paths: HashMap<u64, Option<String>>,
    programs: HashMap<(u32, u64, String), Option<String>>,
}

impl Places {
    /// Those of the running system.
    #[must_use]
    pub fn of_system() -> Self {
        Self {
            cgroups: cgroup_root(),
            processes: crate::host::in_initial_pid_namespace().then(|| PathBuf::from("/proc")),
            ..Self::default()
        }
    }

    /// Path of the cgroup below the root of the hierarchy, such as
    /// `/system.slice/web.service`. `None` when it is gone.
    pub fn cgroup(&mut self, id: u64) -> Option<String> {
        if id == 0 {
            return None;
        }
        if !self.paths.contains_key(&id)
            && let Some(root) = &self.cgroups
        {
            // Its number is that of the folder.
            if let Ok(folder) = fs::metadata(root) {
                self.paths.insert(folder.ino(), Some("/".to_owned()));
            }
            add_folders(root, "", 0, &mut self.paths);
        }
        self.paths.entry(id).or_default().clone()
    }

    /// Path of the program of a process that started at this monotonic time and
    /// had this name. `None` for kernel threads and when the process is gone
    /// or runs another program now.
    pub fn program(&mut self, pid: u32, start_ns: u64, name: &str) -> Option<String> {
        let processes = self.processes.as_ref()?;
        if pid == 0 || start_ns == 0 {
            return None;
        }
        let find = || {
            let folder = processes.join(pid.to_string());
            let program = fs::read_link(folder.join("exe")).ok()?;
            // Checked last: the process could have started another program.
            let current = fs::read(folder.join("comm")).ok()?;
            if String::from_utf8_lossy(current.trim_ascii_end()) != name.trim_ascii_end() {
                return None;
            }
            // The ID could be in use again.
            let stat = fs::read_to_string(folder.join("stat")).ok()?;
            started_at(&stat, start_ns, slept_ns()?).then(|| program.to_string_lossy().into_owned())
        };
        let known = self.programs.entry((pid, start_ns, name.to_owned()));
        known.or_insert_with(find).clone()
    }
}

/// Where the hierarchy of cgroups of version 2 is mounted.
pub(crate) fn cgroup_root() -> Option<PathBuf> {
    ["/sys/fs/cgroup", "/sys/fs/cgroup/unified"]
        .map(PathBuf::from)
        .into_iter()
        .find(|root| root.join("cgroup.controllers").exists())
}

/// Adds the folders below `folder`, whose path is `path`.
fn add_folders(folder: &Path, path: &str, depth: usize, paths: &mut HashMap<u64, Option<String>>) {
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        if depth < DEPTH_MAX && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            let path = format!("{path}/{}", entry.file_name().to_string_lossy());
            add_folders(&entry.path(), &path, depth + 1, paths);
            paths.insert(entry.ino(), Some(path));
        }
    }
}

/// How long the computer has slept since its boot. Only the clock of `/proc`
/// goes on in that time.
fn slept_ns() -> Option<u64> {
    let now = |clock| {
        let mut time = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `time` is valid for the call.
        let failed = unsafe { libc::clock_gettime(clock, &raw mut time) } != 0;
        let nanos = u64::try_from(time.tv_nsec).ok()?;
        let seconds = u64::try_from(time.tv_sec).ok()?;
        (!failed).then(|| seconds * 1_000_000_000 + nanos)
    };
    let awake = now(libc::CLOCK_MONOTONIC)?;
    Some(now(libc::CLOCK_BOOTTIME)?.saturating_sub(awake))
}

/// Whether the process with this `/proc/PID/stat` is not younger than the one
/// that started at `start_ns`: a later user of the same ID is.
fn started_at(stat: &str, start_ns: u64, slept_ns: u64) -> bool {
    // The name of the process, in parentheses, can contain anything.
    let fields = stat.rsplit_once(')').map(|(_, fields)| fields);
    let start = fields
        .and_then(|fields| fields.split_whitespace().nth(19))
        .and_then(|ticks| ticks.parse::<u64>().ok());
    start.is_some_and(|ticks| {
        ticks.saturating_mul(NANOS_PER_TICK) <= start_ns.saturating_add(slept_ns)
    })
}

/// The unit of systemd that manages a cgroup.
#[must_use]
pub fn service_of(cgroup: &str) -> Option<&str> {
    let kinds = [".service", ".scope", ".socket", ".mount", ".swap"];
    let is_unit = |name: &&str| kinds.iter().any(|kind| name.ends_with(kind));
    cgroup.split('/').rev().find(is_unit)
}

/// The container ID in the name of a cgroup, as container engines write it:
/// 64 hexadecimal digits, after a prefix such as `docker-` or `cri-containerd-`.
#[must_use]
pub fn container_of(cgroup: &str) -> Option<&str> {
    let is_digit = |byte: &u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    cgroup.split('/').rev().find_map(|name| {
        let name = name.strip_suffix(".scope").unwrap_or(name);
        let id = name.rsplit(['-', ':']).next()?;
        (id.len() == 64 && id.as_bytes().iter().all(is_digit)).then_some(id)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder for one test, removed at its end.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("kryprobe-{name}-{}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_cgroup_is_found_by_the_number_of_its_folder() {
        let root = Folder::new("cgroups");
        let service = root.0.join("system.slice/web.service");
        fs::create_dir_all(&service).unwrap();
        fs::write(root.0.join("cgroup.procs"), "").unwrap();
        let id = |path: &Path| fs::metadata(path).unwrap().ino();
        let mut places = Places {
            cgroups: Some(root.0.clone()),
            ..Places::default()
        };
        let path = places.cgroup(id(&service));
        assert_eq!(path.as_deref(), Some("/system.slice/web.service"));
        assert_eq!(places.cgroup(id(&root.0)).as_deref(), Some("/"));
        assert_eq!(places.cgroup(id(&root.0.join("cgroup.procs"))), None);
        assert_eq!(places.cgroup(0), None);
        // One that comes later, and one that is gone.
        let later = root.0.join("later");
        fs::create_dir(&later).unwrap();
        assert_eq!(places.cgroup(id(&later)).as_deref(), Some("/later"));
        let known = id(&service);
        fs::remove_dir(&service).unwrap();
        assert!(
            places.cgroup(known).is_some(),
            "looked up while it was there"
        );
    }

    #[test]
    fn the_program_of_a_running_process() {
        let pid = std::process::id();
        let mut places = Places {
            processes: Some(PathBuf::from("/proc")),
            ..Places::default()
        };
        let program = std::env::current_exe().unwrap();
        let now = crate::host::monotonic_ns().unwrap();
        let name = fs::read_to_string("/proc/self/comm").unwrap();
        let name = name.trim_end();
        assert_eq!(
            places.program(pid, now, name).as_deref(),
            Some(program.to_str().unwrap())
        );
        // It had another name when it made the call.
        assert_eq!(places.program(pid, now, "bash"), None);
        // This process is younger than the one that made the call.
        assert_eq!(places.program(pid, 1, name), None);
        assert_eq!(places.program(pid, 0, name), None);
        assert_eq!(places.program(0, now, name), None);
    }

    #[test]
    fn a_later_user_of_a_process_id_is_another_process() {
        let stat = |ticks: u64| {
            let zeros = "0 ".repeat(18);
            format!("42 (a) b) c) S {zeros}{ticks} 0 0\n")
        };
        // 5 s after the boot, on a computer that never slept.
        assert!(started_at(&stat(500), 5_000_000_000, 0));
        assert!(started_at(&stat(500), 5_009_999_999, 0));
        assert!(!started_at(&stat(501), 5_009_999_999, 0));
        // It slept for 1 s before the start of the process, or after it.
        assert!(started_at(&stat(600), 5_000_000_000, 1_000_000_000));
        assert!(started_at(&stat(500), 5_000_000_000, 1_000_000_000));
        assert!(!started_at(&stat(601), 5_000_000_000, 1_000_000_000));
        assert!(!started_at("42 (cat) S 1", 5_000_000_000, 0));
    }

    #[test]
    fn units_and_containers_in_paths() {
        let id = "0123456789abcdef".repeat(4);
        let id = id.as_str();
        for (path, service, container) in [
            ("/", None, None),
            ("/system.slice", None, None),
            ("/system.slice/web.service", Some("web.service"), None),
            (
                "/system.slice/web.service/worker",
                Some("web.service"),
                None,
            ),
            (
                "/user.slice/user-1000.slice/user@1000.service/app.slice/app-mail.scope",
                Some("app-mail.scope"),
                None,
            ),
            (
                "/system.slice/docker-ID.scope",
                Some("docker-ID.scope"),
                Some(id),
            ),
            ("/docker/ID", None, Some(id)),
            ("/kubepods/burstable/podb3/ID", None, Some(id)),
            (
                "/kubepods.slice/kubepods-podb3.slice/cri-containerd-ID.scope",
                Some("cri-containerd-ID.scope"),
                Some(id),
            ),
            (
                "/system.slice/containerd.service/kubepods-podb3.slice:cri-containerd:ID",
                Some("containerd.service"),
                Some(id),
            ),
            (
                "/machine.slice/libpod-ID.scope/container",
                Some("libpod-ID.scope"),
                Some(id),
            ),
            (
                "/machine.slice/libpod-conmon-0123.scope",
                Some("libpod-conmon-0123.scope"),
                None,
            ),
        ] {
            let with_id = |text: &str| text.replace("ID", id);
            let path = with_id(path);
            assert_eq!(service_of(&path), service.map(with_id).as_deref(), "{path}");
            assert_eq!(container_of(&path), container, "{path}");
        }
    }
}
