// SPDX-License-Identifier: GPL-3.0-or-later
//! `run`: records what one command does.

use crate::args::CaptureArgs;
use crate::interval::{self, Subject};
use kryprobe_privilege::command::{Contained, OwnCgroup, User, shell_code, shell_code_of_failure};
use kryprobe_privilege::host;
use std::io::Write;
use std::process::ExitStatus;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// How long the command may take to end after a stop signal.
const PATIENCE: Duration = Duration::from_secs(5);

/// Time between two looks whether the command has ended.
const POLL: Duration = Duration::from_millis(50);

/// What a shell shows for a command that SIGINT or SIGTERM ended.
const INTERRUPTED: i32 = 128 + 2;
const TERMINATED: i32 = 128 + 15;

enum State {
    /// The probes are not attached yet.
    Waiting(Option<User>),
    Running(Contained),
    Ended(ExitStatus),
    /// It could not be started.
    Failed(std::io::Error),
    /// It goes on after a stop signal.
    Left,
}

struct Watched<'a> {
    argv: &'a [String],
    cgroup: &'a OwnCgroup,
    state: State,
    told_to_stop: Option<Instant>,
}

impl Watched<'_> {
    /// Passes a stop signal on. Whether the command had time enough since then.
    fn told_and_waited(&mut self) -> bool {
        if let State::Running(command) = &self.state
            && host::SIGINT_SEEN.swap(false, Ordering::Relaxed)
            // The terminal gives Ctrl-C to the command too, which may use it
            // for something else than its end.
            && host::stop_signal_reason() != "sigint"
        {
            command.terminate();
            self.told_to_stop.get_or_insert_with(Instant::now);
        }
        self.told_to_stop
            .is_some_and(|since| since.elapsed() >= PATIENCE)
    }
}

impl Subject for Watched<'_> {
    fn ends(&mut self) -> Option<&'static str> {
        const COMMAND: &str = "command";
        if let State::Waiting(user) = &mut self.state {
            // Told to stop while the probes were attached.
            if host::SIGINT_SEEN.load(Ordering::Relaxed) {
                return Some(host::stop_signal_reason());
            }
            self.state = match Contained::start(self.argv, self.cgroup, user.take()) {
                Ok(command) => State::Running(command),
                Err(err) => State::Failed(err),
            };
        }
        let State::Running(command) = &mut self.state else {
            return Some(COMMAND);
        };
        match command.ended() {
            Ok(Some(status)) => self.state = State::Ended(status),
            Err(err) => self.state = State::Failed(err),
            Ok(None) if self.told_and_waited() => {
                self.state = State::Left;
                return Some(host::stop_signal_reason());
            }
            Ok(None) => return None,
        }
        Some(COMMAND)
    }
}

/// Runs `argv` and reports on it. The exit code is that of the command, or
/// that of the report when the command had no problem.
pub(crate) fn run(args: &CaptureArgs, argv: &[String], stderr: &mut dyn Write) -> i32 {
    // Before there is anything that a signal could leave behind.
    if let Err(err) = host::install_sigint_flag().and_then(|()| host::install_sigterm_flag()) {
        let _ = writeln!(stderr, "run: signal handlers: {err}");
        return 1;
    }
    // All this can fail, so it comes before the command starts.
    let prepared = User::of_sudo().and_then(|user| Ok((user, OwnCgroup::create()?)));
    let (user, cgroup) = match prepared {
        Ok(prepared) => prepared,
        Err(detail) => {
            let _ = writeln!(stderr, "run: {detail}");
            return 4;
        }
    };
    let mut args = args.clone();
    if let Err(err) = args.filter.add("cgroup", cgroup.path()) {
        let _ = writeln!(stderr, "run: {}", err.0);
        return 1;
    }
    let mut watched = Watched {
        argv,
        cgroup: &cgroup,
        state: State::Waiting(user),
        told_to_stop: None,
    };
    // The report must not get between the output of the command.
    let mut report = Vec::new();
    let recorded = interval::run_with(&args, Some(&mut watched), &mut report, stderr);
    if matches!(watched.state, State::Running(_)) {
        let _ = writeln!(
            stderr,
            "run: the command goes on without KryProbe; waiting for its end"
        );
        while watched.ends().is_none() {
            std::thread::sleep(POLL);
        }
    }
    let code = match &watched.state {
        State::Waiting(_) => {
            let _ = writeln!(stderr, "run: the command was not started");
            match recorded {
                0 if host::stop_signal_reason() == "sigint" => INTERRUPTED,
                0 => TERMINATED,
                code => code,
            }
        }
        State::Failed(err) => {
            let _ = writeln!(stderr, "run: cannot start '{}': {err}", argv[0]);
            shell_code_of_failure(err)
        }
        State::Ended(status) => match shell_code(*status) {
            0 => recorded,
            code => code,
        },
        State::Running(_) | State::Left => TERMINATED,
    };
    if matches!(watched.state, State::Ended(_) | State::Left) {
        let _ = stderr.write_all(&report);
    }
    let path = cgroup.path().to_owned();
    if cgroup.remove().is_err() {
        let _ = writeln!(
            stderr,
            "run: processes of the command still run, so their cgroup {path} stays"
        );
    }
    code
}
