//! The outcome log: one JSON line per connection.
//!
//! The proxy never waits for the disk: lines go through a bounded queue to
//! a writer thread, and a line that does not fit is dropped and counted.
//! The file is created `0600` in a `0700` directory, never through a
//! symbolic link, and is moved to `<name>.1` once it would pass
//! [`ROTATE_BYTES`]; one old file is kept.

use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread;
use std::time::SystemTime;

use tracing::warn;

/// The size at which the file is rotated.
pub const ROTATE_BYTES: u64 = 16 << 20;

/// Lines waiting for the writer.
const QUEUE: usize = 1024;

/// The open outcome log.
#[derive(Debug)]
pub struct OutcomeLog {
    tx: SyncSender<String>,
    dropped: Arc<AtomicU64>,
}

impl OutcomeLog {
    /// Open (or create) the log at `path` and start its writer.
    pub fn open(path: &Path) -> io::Result<OutcomeLog> {
        OutcomeLog::open_with(path, ROTATE_BYTES)
    }

    fn open_with(path: &Path, rotate: u64) -> io::Result<OutcomeLog> {
        let file = open_file(path)?;
        let size = file.metadata()?.len();
        let (tx, rx) = sync_channel(QUEUE);
        let dropped = Arc::new(AtomicU64::new(0));
        let writer = Writer {
            path: path.to_owned(),
            file,
            size,
            rotate,
            dropped: Arc::clone(&dropped),
        };
        thread::Builder::new()
            .name("outcome-log".to_owned())
            .spawn(move || writer.run(rx))?;
        Ok(OutcomeLog { tx, dropped })
    }

    /// Queue one line (without its newline); never waits.
    pub fn send(&self, line: String) {
        if self.tx.try_send(line).is_err() {
            self.dropped.fetch_add(1, Relaxed);
        }
    }
}

/// Create the directory (`0700`) and open the file for appending: `0600`,
/// not through a symbolic link, and only a regular file (`O_NONBLOCK`
/// keeps a FIFO from blocking the open).
fn open_file(path: &Path) -> io::Result<File> {
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
    {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    // A file that already existed keeps its mode: narrow it.
    file.set_permissions(Permissions::from_mode(0o600))?;
    Ok(file)
}

/// `outcomes.jsonl` → `outcomes.jsonl.1`.
fn rotated(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".1");
    path.with_file_name(name)
}

struct Writer {
    path: PathBuf,
    file: File,
    size: u64,
    rotate: u64,
    dropped: Arc<AtomicU64>,
}

impl Writer {
    fn run(mut self, rx: Receiver<String>) {
        // Warn once per run of failures, not once per line.
        let mut failing = false;
        for mut line in rx {
            line.push('\n');
            let lost = self.dropped.swap(0, Relaxed);
            if lost > 0 {
                warn!(lost, "outcome log: records dropped, the writer fell behind");
            }
            let len = line.len() as u64;
            let result = self
                .make_room(len)
                .and_then(|()| self.file.write_all(line.as_bytes()));
            match result {
                Ok(()) => {
                    self.size += len;
                    failing = false;
                }
                Err(e) => {
                    if !failing {
                        warn!(error = %e, "outcome log: write failed");
                    }
                    failing = true;
                }
            }
        }
    }

    /// Rotate if `len` more bytes would pass the limit.
    fn make_room(&mut self, len: u64) -> io::Result<()> {
        if self.size == 0 || self.size + len <= self.rotate {
            return Ok(());
        }
        match std::fs::rename(&self.path, rotated(&self.path)) {
            // Gone (removed by hand, or a reopen failed after an earlier
            // rename): there is nothing to move, open a new file.
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        self.file = open_file(&self.path)?;
        self.size = 0;
        Ok(())
    }
}

/// `t` in UTC with milliseconds: `2026-12-18T19:04:11.123Z`, as the cache
/// file writes it too.
pub fn utc(t: SystemTime) -> String {
    meltem_engine::persist::utc(t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant, UNIX_EPOCH};

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("meltem-outcome-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// The file's text once it is `want`, or after 5 s.
    fn settled(path: &Path, want: &str) -> String {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let text = std::fs::read_to_string(path).unwrap_or_default();
            if text == want || Instant::now() > until {
                return text;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Removes a test's directory when the test ends.
    struct Clean(PathBuf);

    impl Drop for Clean {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn lines_are_appended_to_a_private_file() {
        let d = dir("append");
        let path = d.join("state/meltem/outcomes.jsonl");
        let log = OutcomeLog::open(&path).unwrap();
        let _clean = Clean(d.clone());
        log.send("{\"conn\":1}".to_owned());
        log.send("{\"conn\":2}".to_owned());
        let two = "{\"conn\":1}\n{\"conn\":2}\n";
        assert_eq!(settled(&path, two), two);
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        drop(log);

        // Reopened: appended to, and a looser mode is narrowed.
        std::fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
        let log = OutcomeLog::open(&path).unwrap();
        assert_eq!(mode(&path), 0o600);
        log.send("{\"conn\":3}".to_owned());
        let three = format!("{two}{{\"conn\":3}}\n");
        assert_eq!(settled(&path, &three), three);
    }

    #[test]
    fn a_full_file_is_rotated_once() {
        let d = dir("rotate");
        let path = d.join("outcomes.jsonl");
        let log = OutcomeLog::open_with(&path, 20).unwrap();
        let _clean = Clean(d.clone());
        // 10 bytes each with the newline: two fit, the third rotates.
        for n in 1..=5 {
            log.send(format!("line-{n}-xx"));
        }
        let old = rotated(&path);
        assert_eq!(old, d.join("outcomes.jsonl.1"));
        assert_eq!(settled(&path, "line-5-xx\n"), "line-5-xx\n");
        assert_eq!(
            std::fs::read_to_string(&old).unwrap(),
            "line-3-xx\nline-4-xx\n"
        );
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&old), 0o600);

        // A file removed by hand: the next rotation opens a new one.
        std::fs::remove_file(&path).unwrap();
        log.send("line-6-xx".to_owned());
        log.send("line-7-xx".to_owned());
        assert_eq!(settled(&path, "line-7-xx\n"), "line-7-xx\n");
    }

    #[test]
    fn links_and_other_files_are_refused() {
        let d = dir("refuse");
        std::fs::create_dir_all(&d).unwrap();
        let _clean = Clean(d.clone());
        let target = d.join("elsewhere");
        std::fs::write(&target, "").unwrap();
        let link = d.join("outcomes.jsonl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(OutcomeLog::open(&link).is_err());
        // A directory is not a log file.
        assert!(OutcomeLog::open(&d).is_err());
    }

    #[test]
    fn timestamps_are_utc_with_milliseconds() {
        let at =
            |s: u64, ms: u64| utc(UNIX_EPOCH + Duration::from_secs(s) + Duration::from_millis(ms));
        assert_eq!(at(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(at(951_782_400, 7), "2000-02-29T00:00:00.007Z");
        assert_eq!(at(1_798_070_400, 0), "2026-12-24T00:00:00.000Z");
        assert_eq!(at(1_798_155_851, 999), "2026-12-24T23:44:11.999Z");
        // Before the epoch (a clock set wrong): the epoch.
        assert_eq!(
            utc(UNIX_EPOCH - Duration::from_secs(1)),
            "1970-01-01T00:00:00.000Z"
        );
    }
}
