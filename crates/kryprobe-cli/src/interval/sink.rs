// SPDX-License-Identifier: GPL-3.0-or-later
//! Where interval records go: standard output or a file that is only ever
//! appended to.

use kryprobe_privilege::command::Place;
use kryprobe_privilege::host::STALL_LIMIT;
use kryprobe_privilege::nofollow;
use kryprobe_report::intervals::starts_stream;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The longest `start` record that is accepted when checking an old file.
const MAX_FIRST_LINE: u64 = 64 * 1024;

/// A destination for blocks of whole lines.
pub(super) enum Sink<'a> {
    Stdout(&'a mut dyn Write),
    File(AppendFile),
}

/// Whether the next block needs a `start` record of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Destination {
    /// Same file as before.
    Same,
    /// The name now points to another file, or to none (log rotation).
    Moved,
    /// The file was emptied or cut.
    Emptied,
}

impl Sink<'_> {
    /// Writes `block` completely and hands it to the system.
    pub(super) fn write(&mut self, block: &str) -> Result<(), String> {
        match self {
            Sink::Stdout(out) => write_patiently(*out, block.as_bytes(), STALL_LIMIT)
                .map_err(|err| format!("cannot write standard output: {err}")),
            Sink::File(file) => file.write(block),
        }
    }

    /// Looks where the next block would go.
    pub(super) fn destination(&mut self) -> Result<Destination, String> {
        match self {
            Sink::Stdout(_) => Ok(Destination::Same),
            Sink::File(file) => file.destination(),
        }
    }

    /// Continues in the file that the name points to now. The old file gets
    /// `last_line` when that file is open: it must not name a successor
    /// that does not exist.
    ///
    /// Without a new file the old one goes on, as long as it has a name: then
    /// this returns why.
    pub(super) fn move_on(&mut self, last_line: &str) -> Result<Option<String>, String> {
        if let Sink::File(file) = self {
            let next = match AppendFile::open(&file.path) {
                Ok(next) => next,
                Err(detail) => {
                    let named = file.file.metadata().is_ok_and(|open| open.nlink() > 0);
                    return if named { Ok(Some(detail)) } else { Err(detail) };
                }
            };
            file.write(last_line)?;
            *file = next;
        }
        Ok(None)
    }

    /// Whether a failed write can succeed later. Nobody reads a closed pipe
    /// again.
    pub(super) fn can_recover(&self) -> bool {
        matches!(self, Sink::File(_))
    }
}

/// Like `write_all`, but ends when nothing was read for `patience` and the
/// capture was told to stop. `InterruptibleWriter` reports that state as
/// `Interrupted`, which `write_all` would retry for ever.
pub(super) fn write_patiently(
    out: &mut dyn Write,
    mut block: &[u8],
    patience: Duration,
) -> std::io::Result<()> {
    let mut progress = Instant::now();
    while !block.is_empty() {
        match out.write(block) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(taken) => {
                block = &block[taken..];
                progress = Instant::now();
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                if progress.elapsed() >= patience {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "nobody reads it, and the capture was told to stop",
                    ));
                }
            }
            Err(err) => return Err(err),
        }
    }
    out.flush()
}

/// An open output file, locked against a second capture.
pub(super) struct AppendFile {
    path: PathBuf,
    /// The same file in the folder that it was opened in.
    place: Place,
    file: File,
    /// Length after the last write. Only somebody else makes it shorter.
    len: u64,
    /// A failed write left a part of its text behind.
    cut: bool,
    /// The file did not exist before.
    created: bool,
}

/// A capture that could not start leaves no empty file behind.
impl Drop for AppendFile {
    fn drop(&mut self) {
        if self.created && self.len == 0 && matches!(self.destination(), Ok(Destination::Same)) {
            let _ = std::fs::remove_file(self.place.path());
        }
    }
}

impl AppendFile {
    /// Opens or creates `path`. An old file must be empty or hold interval
    /// records. A last line that was cut off gets its line break.
    pub(super) fn open(path: &Path) -> Result<Self, String> {
        let failed = |err: std::io::Error| format!("cannot write {}: {err}", path.display());
        let place = Place::at(path).map_err(failed)?;
        let created = std::fs::symlink_metadata(place.path())
            .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound);
        let owner = place.owner().filter(|_| created);
        let file = nofollow::open_append_nofollow(place.path()).map_err(|err| {
            if nofollow::is_symlink_refusal(&err) {
                return format!("cannot write {}: it is a symbolic link", path.display());
            }
            failed(err)
        })?;
        file.try_lock().map_err(|err| match err {
            std::fs::TryLockError::WouldBlock => {
                format!("cannot write {}: another capture uses it", path.display())
            }
            std::fs::TryLockError::Error(err) => failed(err),
        })?;
        let file_now = file.metadata().map_err(failed)?;
        let len = file_now.len();
        // Only the file that was made here, not one that took its place.
        if let Some((user, group)) = owner
            && len == 0
            && file_now.nlink() == 1
        {
            std::os::unix::fs::fchown(&file, Some(user), Some(group)).map_err(failed)?;
        }
        if len > 0 && !holds_intervals(&file).map_err(failed)? {
            return Err(format!(
                "cannot write {}: it holds something else than interval records",
                path.display()
            ));
        }
        let mut opened = Self {
            path: path.to_owned(),
            place,
            file,
            len,
            cut: false,
            created,
        };
        opened.end_last_line().map_err(failed)?;
        Ok(opened)
    }

    /// Adds the line break that a cut-off last line does not have.
    fn end_last_line(&mut self) -> std::io::Result<()> {
        if self.len > 0 {
            let mut last = [0];
            self.file.seek(SeekFrom::Start(self.len - 1))?;
            self.file.read_exact(&mut last)?;
            if last != *b"\n" {
                self.file.write_all(b"\n")?;
                self.len += 1;
            }
        }
        Ok(())
    }

    /// Writes all of `block`, or nothing: a failed write can be repeated.
    fn write(&mut self, block: &str) -> Result<(), String> {
        let written = self.write_whole(block);
        if written.is_err() && self.file.set_len(self.len).is_err() {
            let len = self.file.metadata().map_or(self.len, |open| open.len());
            self.cut |= len > self.len;
            self.len = len;
        }
        written.map_err(|err| format!("cannot write {}: {err}", self.path.display()))
    }

    fn write_whole(&mut self, block: &str) -> std::io::Result<()> {
        if self.cut {
            // Whole or not, the last line must look damaged: the reader then
            // expects that text comes again.
            self.file.write_all(b"!\n")?;
            self.len += 2;
            self.cut = false;
        }
        self.file.write_all(block.as_bytes())?;
        self.file.sync_data()?;
        self.len += block.len() as u64;
        Ok(())
    }

    fn destination(&mut self) -> Result<Destination, String> {
        let shown = self.path.display().to_string();
        let failed = |err: std::io::Error| format!("cannot check {shown}: {err}");
        let open = self.file.metadata().map_err(failed)?;
        match std::fs::symlink_metadata(&self.path) {
            Ok(named) if (named.dev(), named.ino()) == (open.dev(), open.ino()) => {
                if open.len() >= self.len {
                    return Ok(Destination::Same);
                }
                self.len = open.len();
                self.end_last_line().map_err(failed)?;
                Ok(Destination::Emptied)
            }
            Ok(_) => Ok(Destination::Moved),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Destination::Moved),
            Err(err) => Err(failed(err)),
        }
    }
}

/// Whether the first line belongs to an interval stream.
fn holds_intervals(file: &File) -> std::io::Result<bool> {
    let mut first = Vec::new();
    BufReader::new(file)
        .take(MAX_FIRST_LINE)
        .read_until(b'\n', &mut first)?;
    Ok(starts_stream(&first))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const LINE: &str = "{\"record\":\"start\",\"schema\":\"kryprobe.intervals/v1\"}\n";

    fn scratch() -> kryprobe_testkit::TempDir {
        kryprobe_testkit::TempDir::named("interval-sink").expect("temp dir")
    }

    fn text(path: &Path) -> String {
        std::fs::read_to_string(path).expect("read")
    }

    /// Refuses some writes like the interruptible standard output does while
    /// a stop signal waits and the pipe is full.
    struct Stalling {
        refusals: u32,
        taken: Vec<u8>,
    }

    impl Write for Stalling {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.refusals > 0 {
                self.refusals -= 1;
                std::thread::sleep(Duration::from_millis(1));
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            let taken = buf.len().min(7);
            self.taken.extend_from_slice(&buf[..taken]);
            Ok(taken)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_reader_that_stopped_reading_cannot_keep_the_capture_alive() {
        let stalling = |refusals| {
            let mut out = Stalling {
                refusals,
                taken: Vec::new(),
            };
            let written = write_patiently(&mut out, LINE.as_bytes(), Duration::from_millis(50));
            (written.map_err(|err| err.kind()), out.taken)
        };
        assert_eq!(stalling(3), (Ok(()), LINE.as_bytes().to_vec()), "slow");
        let (result, taken) = stalling(u32::MAX);
        assert_eq!(result, Err(std::io::ErrorKind::TimedOut));
        assert!(taken.is_empty());
    }

    #[test]
    fn a_new_file_is_private_and_an_old_one_is_continued() {
        let dir = scratch();
        let path = dir.path().join("out.jsonl");
        let mut file = AppendFile::open(&path).expect("new");
        file.write(LINE).expect("write");
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        drop(file);
        AppendFile::open(&path)
            .expect("again")
            .write(LINE)
            .expect("write");
        assert_eq!(text(&path), LINE.repeat(2));
    }

    #[test]
    fn a_line_that_was_cut_off_is_closed_first() {
        let dir = scratch();
        let path = dir.path().join("out.jsonl");
        for cut in [
            format!("{LINE}{{\"record\":\"ca"),
            "{\"record\":\"start\",\"sch".to_owned(),
        ] {
            std::fs::write(&path, &cut).expect("prepare");
            AppendFile::open(&path)
                .expect("open")
                .write(LINE)
                .expect("write");
            assert_eq!(text(&path), format!("{cut}\n{LINE}"));
            AppendFile::open(&path).expect("once more");
        }
    }

    #[test]
    fn foreign_files_links_and_directories_are_refused_unchanged() {
        let dir = scratch();
        let path = dir.path().join("notes");
        for foreign in [
            "my notes\n",
            "{\"schema\":\"kryprobe.event/v0\"}\n",
            "{\"a\"",
        ] {
            std::fs::write(&path, foreign).expect("prepare");
            assert!(AppendFile::open(&path).is_err(), "{foreign}");
            assert_eq!(text(&path), foreign);
        }
        std::fs::write(&path, LINE).expect("prepare");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        let err = AppendFile::open(&link).err().expect("symlink");
        assert!(err.ends_with("link: it is a symbolic link"), "{err}");
        let alias = dir.path().join("alias");
        std::fs::hard_link(&path, &alias).expect("hard link");
        assert!(AppendFile::open(&path).is_err(), "hard link");
        assert!(AppendFile::open(dir.path()).is_err(), "directory");
        assert_eq!(text(&path), LINE);
    }

    #[test]
    fn two_captures_cannot_share_a_file() {
        let dir = scratch();
        let path = dir.path().join("out.jsonl");
        let first = AppendFile::open(&path).expect("first");
        let err = AppendFile::open(&path).err().expect("second is refused");
        assert!(err.contains("another capture"), "{err}");
        drop(first);
        AppendFile::open(&path).expect("free again");
    }

    #[test]
    fn a_new_file_that_got_nothing_goes_away() {
        let dir = scratch();
        let path = dir.path().join("out.jsonl");
        drop(AppendFile::open(&path).expect("open"));
        assert!(!path.exists());
        std::fs::write(&path, "").expect("an empty file of the user");
        drop(AppendFile::open(&path).expect("open"));
        assert!(path.exists());
        std::fs::remove_file(&path).expect("remove");
        let mut file = AppendFile::open(&path).expect("open");
        file.write(LINE).expect("write");
        drop(file);
        assert_eq!(text(&path), LINE);
    }

    /// A full disk takes a part of a block.
    #[test]
    fn a_failed_write_can_be_repeated() {
        let dir = scratch();
        let path = dir.path().join("out.jsonl");
        let mut file = AppendFile::open(&path).expect("open");
        file.write(LINE).expect("write");
        let read_only = File::open(&path).expect("read only");
        let writable = std::mem::replace(&mut file.file, read_only);
        file.write(LINE).expect_err("read only");
        assert!(!file.cut, "it left nothing behind");
        (&writable).write_all(b"{\"rec").expect("part");
        file.write(LINE).expect_err("read only");
        assert!(file.cut, "it could not be cut either");
        file.file = writable;
        file.write(LINE).expect("write");
        assert_eq!(text(&path), format!("{LINE}{{\"rec!\n{LINE}"));
        assert_eq!(file.len, text(&path).len() as u64);
    }

    #[test]
    fn rotation_and_truncation_are_noticed() {
        let dir = scratch();
        let path = dir.path().join("out.jsonl");
        let mut sink = Sink::File(AppendFile::open(&path).expect("open"));
        sink.write(LINE).expect("write");
        assert_eq!(sink.destination(), Ok(Destination::Same));

        let old = dir.path().join("out.jsonl.1");
        std::fs::rename(&path, &old).expect("rotate");
        assert_eq!(
            sink.destination(),
            Ok(Destination::Moved),
            "no new file yet"
        );
        std::fs::write(&path, "").expect("logrotate creates it");
        assert_eq!(sink.destination(), Ok(Destination::Moved));
        let stays = sink.move_on(LINE).expect("the old file still takes a line");
        assert_eq!(stays, None);
        assert_eq!(sink.destination(), Ok(Destination::Same));
        sink.write(LINE).expect("write");
        assert_eq!(text(&old), LINE.repeat(2));
        assert_eq!(text(&path), LINE);

        std::fs::write(&path, "").expect("copytruncate");
        assert_eq!(sink.destination(), Ok(Destination::Emptied));
        sink.write(LINE).expect("write");
        assert_eq!(sink.destination(), Ok(Destination::Same), "only once");
    }
}
