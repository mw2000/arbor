//! Each signing key's own sequence counter, so signers sign ahead of the prover.
//!
//! Every signed entry and manifest carries its signer's sequence number, and
//! the guest requires it to exceed the signer's last one in the proven log
//! (gaps allowed). The operator state that `arbor prove` saves knows only
//! proven batches. A signer that signs a second batch before the first is
//! proven would reuse a number from the state alone, and proving the second
//! batch would fail with `EntrySequence`.
//!
//! So `arbor sign` also keeps `<key>.seq` next to the key file: the last
//! number this key handed out, in decimal. The next number is
//! max(counter, proven state, earlier leaves of the batch) + 1, and the
//! counter is durably on disk (fsync, then rename) before the signature is
//! written anywhere, so a crash never lets one number be handed out twice. A
//! lock file `<key>.seq.lock` keeps two `arbor sign` runs with the same key
//! from reading the same counter. Delete a lock left by a crashed run.

use std::path::{Path, PathBuf};

/// Largest counter file read, in bytes.
const COUNTER_BYTES_MAX: u64 = 64;
/// How long `reserve` waits for another run's lock: attempts and the pause
/// between them.
const LOCK_ATTEMPTS_MAX: u32 = 40;
const LOCK_WAIT_MS: u64 = 50;

/// The counter file of the key at `key_path`.
pub fn counter_path(key_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.seq", key_path.display()))
}

/// Hand out this key's next sequence number: one more than the larger of its
/// counter and `proven` (the last number the log or this batch has seen).
/// The counter holds the number, durably, when this returns.
pub fn reserve(key_path: &Path, proven: u64) -> Result<u64, String> {
    let path = counter_path(key_path);
    let _lock = Lock::acquire(&path)?;
    let counter = read(&path)?;
    let seq = counter
        .max(proven)
        .checked_add(1)
        .ok_or("the signer's sequence number is exhausted")?;
    write_durable(&path, seq)?;
    assert!(seq > counter);
    assert!(seq > proven);
    Ok(seq)
}

/// The counter, or 0 when this key has never signed through `arbor sign`.
pub fn read(path: &Path) -> Result<u64, String> {
    let length = match std::fs::metadata(path) {
        Ok(metadata) => metadata.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    if length > COUNTER_BYTES_MAX {
        return Err(format!("{} is not a sequence counter", path.display()));
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    text.trim()
        .parse()
        .map_err(|_| format!("{} is not a sequence counter", path.display()))
}

/// Replace the counter with `seq`: write a temporary file, fsync it, rename
/// it over the counter, then fsync the directory so the rename is durable.
fn write_durable(path: &Path, seq: u64) -> Result<(), String> {
    use std::io::Write as _;
    let at = |e: std::io::Error| format!("{}: {e}", path.display());
    let temporary = PathBuf::from(format!("{}.tmp", path.display()));
    let mut file = std::fs::File::create(&temporary).map_err(at)?;
    writeln!(file, "{seq}").map_err(at)?;
    file.sync_all().map_err(at)?;
    drop(file);
    std::fs::rename(&temporary, path).map_err(at)?;
    #[cfg(unix)]
    {
        let directory = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        std::fs::File::open(directory)
            .and_then(|d| d.sync_all())
            .map_err(at)?;
    }
    Ok(())
}

/// An exclusive lock on a counter, held as a file created with `create_new`.
struct Lock {
    path: PathBuf,
}

impl Lock {
    fn acquire(counter: &Path) -> Result<Lock, String> {
        let path = PathBuf::from(format!("{}.lock", counter.display()));
        for _ in 0..LOCK_ATTEMPTS_MAX {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(_) => return Ok(Lock { path }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    std::thread::sleep(std::time::Duration::from_millis(LOCK_WAIT_MS));
                }
                Err(e) => return Err(format!("{}: {e}", path.display())),
            }
        }
        Err(format!(
            "{} is held by another arbor sign with this key; if none is running, \
             a crashed one left it: delete it",
            path.display()
        ))
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        // Safe to ignore: a lock that cannot be removed makes the next run
        // report it, and the counter itself is already durable.
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_counter_never_hands_out_a_number_twice() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("hsm.key");
        // Nothing proven, no counter: 1, then 2, though the state says 0.
        assert_eq!(reserve(&key, 0).unwrap(), 1);
        assert_eq!(reserve(&key, 0).unwrap(), 2);
        // The proven log is ahead (signed elsewhere): continue after it.
        assert_eq!(reserve(&key, 7).unwrap(), 8);
        // The proven log is behind (signed ahead): continue after the counter.
        assert_eq!(reserve(&key, 3).unwrap(), 9);
        assert_eq!(read(&counter_path(&key)).unwrap(), 9);
        // A held lock blocks, and the error says what to do.
        std::fs::write(format!("{}.seq.lock", key.display()), b"").unwrap();
        let error = reserve(&key, 0).unwrap_err();
        assert!(error.contains("delete it"), "{error}");
        assert_eq!(read(&counter_path(&key)).unwrap(), 9);
    }
}
