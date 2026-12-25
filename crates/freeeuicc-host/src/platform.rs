//! The core's [`Platform`] on a computer: its storage is a directory (one
//! file per key), its random numbers the operating system's, its clock a
//! monotonic one, its log standard error.

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Instant;

use freeeuicc::platform::{Level, Platform, RandomError, StorageError};

const STORAGE_CAPACITY: u64 = 10 * 1024 * 1024;

/// The platform: the directory of the card's state.
pub struct HostPlatform {
    dir: PathBuf,
    start: Instant,
    level: AtomicU8,
}

/// The file of a storage key: the key's lower-case letters and digits as they
/// are, every other byte as `%XX` (keys differ in case: "p0F" and "p0f"; some
/// file systems do not).
fn file_name(key: &str) -> String {
    let mut name = String::with_capacity(key.len() + 8);
    for b in key.bytes() {
        if b.is_ascii_lowercase() || b.is_ascii_digit() {
            name.push(char::from(b));
        } else {
            name.push_str(&format!("%{b:02X}"));
        }
    }
    name
}

impl HostPlatform {
    /// The platform storing in `dir` (made owner-only if it does not exist:
    /// it holds the card's keys; an existing one is left as it is), logging up
    /// to `level`.
    pub fn new(dir: &Path, level: Level) -> io::Result<HostPlatform> {
        if !dir.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir)?;
        }
        Ok(HostPlatform { dir: dir.to_path_buf(), start: Instant::now(), level: AtomicU8::new(level as u8) })
    }

    /// The directory of the card's state.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Log up to `level` from now on.
    pub fn set_level(&self, level: Level) {
        self.level.store(level as u8, Ordering::Relaxed);
    }

    fn path(&self, key: &str) -> PathBuf {
        self.dir.join(file_name(key))
    }

    /// Write `data` to `key`'s file durably: a temporary file, synced, renamed
    /// over it, the directory synced.
    fn write(&self, key: &str, data: &[u8]) -> io::Result<()> {
        let path = self.path(key);
        let tmp = self.dir.join(format!(".{}.tmp", file_name(key)));
        {
            let mut options = fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut f = options.open(&tmp)?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        sync_dir(&self.dir)
    }
}

/// Sync a directory's entries (a rename in it) to disk.
fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

impl Platform for HostPlatform {
    fn random(&self, buf: &mut [u8]) -> Result<(), RandomError> {
        getrandom::fill(buf).map_err(|_| RandomError)
    }

    /// A stored value; None for a key not stored.  Any other failure ends the
    /// process: taken for "not stored", it would make the card replace its
    /// state (its profiles, its identity) with a new one.
    fn storage_read(&self, key: &str, buf: &mut [u8]) -> Option<usize> {
        let data = match fs::read(self.path(key)) {
            Ok(data) => data,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
            Err(e) => panic!("freeeuicc: reading {key} of {}: {e}", self.dir.display()),
        };
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Some(data.len())
    }

    fn storage_write(&self, key: &str, data: &[u8]) -> Result<(), StorageError> {
        self.write(key, data).map_err(|e| {
            eprintln!("freeeuicc: storing {key}: {e}");
            StorageError
        })
    }

    fn storage_erase(&self, key: &str) -> Result<(), StorageError> {
        match fs::remove_file(self.path(key)) {
            Ok(()) => sync_dir(&self.dir).map_err(|_| StorageError),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => {
                eprintln!("freeeuicc: erasing {key}: {e}");
                Err(StorageError)
            }
        }
    }

    fn storage_request(&self, _size: usize) -> Result<(), StorageError> {
        Ok(())
    }

    fn storage_free_nvram(&self) -> Result<u32, StorageError> {
        let mut entries = fs::read_dir(&self.dir).map_err(|e| {
            eprintln!("freeeuicc: reading storage directory {}: {e}", self.dir.display());
            StorageError
        })?;
        let used = entries.try_fold(0u64, |used, entry| {
            let entry = entry.map_err(|e| {
                eprintln!("freeeuicc: reading storage directory {}: {e}", self.dir.display());
                StorageError
            })?;
            let file_type = entry.file_type().map_err(|e| {
                eprintln!("freeeuicc: reading storage entry {}: {e}", entry.path().display());
                StorageError
            })?;
            if file_type.is_file() {
                let metadata = entry.metadata().map_err(|e| {
                    eprintln!("freeeuicc: reading storage entry {}: {e}", entry.path().display());
                    StorageError
                })?;
                Ok(used.saturating_add(metadata.len()))
            } else {
                Ok(used)
            }
        })?;
        Ok(STORAGE_CAPACITY.saturating_sub(used) as u32)
    }

    fn millis(&self) -> u32 {
        self.start.elapsed().as_millis() as u32 // (wraps, as the core expects)
    }

    fn log(&self, level: Level, args: fmt::Arguments<'_>) {
        if level as u8 <= self.level.load(Ordering::Relaxed) {
            let tag = match level {
                Level::Error => "E",
                Level::Warn => "W",
                Level::Info => "I",
                Level::Debug => "D",
            };
            eprintln!("{tag} ({}) euicc: {args}", self.millis());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names() {
        assert_eq!(file_name("p0F"), "p0%46");
        assert_eq!(file_name("p0f"), "p0f");
        assert_eq!(file_name("jcp12"), "jcp12");
        assert_ne!(file_name("p0A"), file_name("p0a"));
    }

    #[test]
    fn storage() {
        let dir = std::env::temp_dir().join(format!("freeeuicc-test-{}", std::process::id()));
        let p = HostPlatform::new(&dir, Level::Error).unwrap();
        assert_eq!(p.storage_read("p0F", &mut []), None);
        p.storage_write("p0F", b"abc").unwrap();
        p.storage_write("p0f", b"de").unwrap();
        assert_eq!(p.storage_free_nvram(), Ok(10 * 1024 * 1024 - 5));
        let oversized = dir.join("oversized");
        fs::File::create(&oversized).unwrap().set_len(STORAGE_CAPACITY + 1).unwrap();
        assert_eq!(p.storage_free_nvram(), Ok(0));
        fs::remove_file(oversized).unwrap();
        let mut b = [0u8; 2];
        assert_eq!(p.storage_read("p0F", &mut b), Some(3));
        assert_eq!(&b, b"ab");
        assert_eq!(p.storage_read("p0f", &mut []), Some(2));
        p.storage_erase("p0F").unwrap();
        assert_eq!(p.storage_free_nvram(), Ok(10 * 1024 * 1024 - 2));
        p.storage_erase("p0F").unwrap(); // erased already
        assert_eq!(p.storage_read("p0F", &mut []), None);
        fs::remove_dir_all(&dir).unwrap();
    }
}
