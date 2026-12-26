//! The persisted cache's file: what is in it is `meltem_engine::persist`'s;
//! this module only reads and writes it. Like the outcome log, the file is
//! `0600` in a `0700` directory and never read through a symbolic link. It is
//! replaced atomically: a temporary file in the same directory, flushed to
//! disk, then renamed over the old one, so a crash leaves the old file or the
//! new one.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// A file larger than this is not read. The cache's largest size
/// (1048576 targets, one line each of at most about 600 bytes with the
/// longest names) writes less.
const READ_MAX: u64 = 1 << 30;

/// Create the file's directory (`0700`) if missing, and refuse a path that
/// is a symbolic link or not a regular file. A missing file is fine.
pub fn prepare(path: &Path) -> io::Result<()> {
    make_dir(path)?;
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a symbolic link (refused)",
        )),
        Ok(m) if !m.is_file() => Err(not_regular()),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// The file's bytes; `None` if there is no file yet.
pub fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path);
    let file = match file {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !file.metadata()?.is_file() {
        return Err(not_regular());
    }
    let mut bytes = Vec::new();
    file.take(READ_MAX + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > READ_MAX {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
    }
    Ok(Some(bytes))
}

/// Replace the file with `text`: written to a temporary file (`0600`) in
/// the same directory, synced, and renamed over it.
pub fn write(path: &Path, text: &str) -> io::Result<()> {
    make_dir(path)?;
    let tmp = temporary(path);
    // A leftover of a run that stopped mid-write.
    let _ = fs::remove_file(&tmp);
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        // The rename itself, to disk; a directory that cannot be synced
        // still has the new file.
        if let Ok(dir) = File::open(dir_of(path)) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn not_regular() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "not a regular file")
}

fn dir_of(path: &Path) -> &Path {
    match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    }
}

fn make_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir_of(path))
}

/// `cache.v1.json` → `.cache.v1.json.tmp`, next to it.
fn temporary(path: &Path) -> PathBuf {
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(".tmp");
    path.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("meltem-cache-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    /// Removes a test's directory when the test ends.
    struct Clean(PathBuf);

    impl Drop for Clean {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn the_file_is_replaced_whole_and_kept_private() {
        let d = dir("write");
        let _clean = Clean(d.clone());
        let path = d.join("state/meltem/cache.v1.json");
        prepare(&path).unwrap();
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        assert_eq!(read(&path).unwrap(), None);

        write(&path, "one").unwrap();
        assert_eq!(read(&path).unwrap().unwrap(), b"one");
        assert_eq!(mode(&path), 0o600);
        // A looser mode does not survive the next save, nor does a
        // leftover temporary file stop it.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(temporary(&path), "partial").unwrap();
        write(&path, "two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        assert_eq!(mode(&path), 0o600);
        assert!(!temporary(&path).exists());
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn links_and_other_files_are_refused() {
        let d = dir("refuse");
        fs::create_dir_all(&d).unwrap();
        let _clean = Clean(d.clone());
        let target = d.join("elsewhere");
        fs::write(&target, "{}").unwrap();
        let link = d.join("cache.v1.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(prepare(&link).is_err());
        assert!(read(&link).is_err());
        // A directory is not a cache file.
        assert!(prepare(&d).is_err());
        assert!(read(&d).is_err());
    }
}
