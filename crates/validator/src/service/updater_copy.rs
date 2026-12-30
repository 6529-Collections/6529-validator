//! Windows service setup, after the source and updater folders passed their checks.
//! Only this copy operation recovers its own interrupted work. It never selects an
//! installer, executes a program or changes the scheduled task.

use super::{StagedCheck, UPDATER_EXE};
use keys::replace_file_durably;
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::path::Path;

const MANIFEST: &str = "release.json";
const JOURNAL: &str = "updater-copy.pending";

fn stamp() -> io::Result<u64> {
    let mut bytes = [0; 8];
    getrandom::getrandom(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(u64::from_le_bytes(bytes))
}

fn stage(path: &Path, mut source: impl io::Read) -> io::Result<()> {
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    io::copy(&mut source, &mut file)?;
    file.sync_all()
}

/// Save a whole file, or retire its name durably before discarding its contents.
fn save(dir: &Path, path: &Path, bytes: Option<&[u8]>) -> io::Result<()> {
    let tmp = dir.join(format!("{MANIFEST}.new-{}", stamp()?));
    let result = if let Some(bytes) = bytes {
        stage(&tmp, bytes).and_then(|()| replace_file_durably(&tmp, path, dir))
    } else if path.try_exists()? {
        replace_file_durably(path, &tmp, dir)
    } else {
        return Ok(());
    };
    let _ = fs::remove_file(tmp);
    result
}

fn read_optional(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Save only the installed pair in the protected folder. A running Windows
/// image can be moved aside but can't be opened for a write flush. Make a
/// separate, flushed backup before moving it, and identify that exact copy.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Previous {
    stamp: u64,
    program: Option<[u8; 32]>,
    manifest: Option<Vec<u8>>,
}

impl Previous {
    fn remember(dir: &Path, stamp: u64) -> io::Result<()> {
        let old = read_optional(&dir.join(UPDATER_EXE))?;
        let previous = Self {
            stamp,
            program: old.as_ref().map(|bytes| Sha256::digest(bytes).into()),
            manifest: read_optional(&dir.join(MANIFEST))?,
        };
        if let Some(bytes) = old {
            save(dir, &dir.join(format!("{UPDATER_EXE}.old-{stamp}")), Some(&bytes))?;
        }
        let record = serde_json::to_vec(&previous).map_err(io::Error::other)?;
        save(dir, &dir.join(JOURNAL), Some(&record))
    }

    fn recover(dir: &Path) -> io::Result<()> {
        let journal = dir.join(JOURNAL);
        let Some(bytes) = read_optional(&journal)? else { return Ok(()) };
        let previous: Self = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        let target = dir.join(UPDATER_EXE);
        // The executable is removed first and published last. If present,
        // either the original pair never moved or publication completed.
        if !target.try_exists()? {
            let backup = dir.join(format!("{UPDATER_EXE}.old-{}", previous.stamp));
            if let Some(expected) = previous.program {
                let actual: [u8; 32] = Sha256::digest(fs::read(&backup)?).into();
                if actual != expected {
                    return Err(io::Error::other("the saved updater copy changed"));
                }
            }
            save(dir, &dir.join(MANIFEST), previous.manifest.as_deref())?;
            if previous.program.is_some() {
                replace_file_durably(&backup, &target, dir)?;
            }
        }
        save(dir, &journal, None)
    }
}

/// Stage and check both files before touching either installed name.
/// Reconcile a prior interruption even if this attempt cannot stage a copy.
pub(super) fn copy_updater_in(from: &Path, dir: &Path, check: &StagedCheck<'_>) -> Result<(), String> {
    let problem = |e: io::Error| format!("copy updater in {}: {e}", dir.display());
    fs::create_dir_all(dir).map_err(problem)?;
    Previous::recover(dir).map_err(problem)?;
    let stamp = stamp().map_err(problem)?;
    let target = dir.join(UPDATER_EXE);
    let staged = dir.join(format!("{UPDATER_EXE}.new-{stamp}"));
    let manifest = from.parent().map(|p| p.join(MANIFEST)).filter(|m| m.is_file());
    let staged_manifest = dir.join(format!("{MANIFEST}.new-{stamp}"));
    let prepare = || -> io::Result<()> {
        stage(&staged, fs::File::open(from)?)?;
        if let Some(m) = &manifest {
            stage(&staged_manifest, fs::File::open(m)?)?;
        }
        Ok(())
    };
    let publish = || -> io::Result<()> {
        Previous::remember(dir, stamp)?;
        if target.try_exists()? {
            fs::rename(&target, dir.join(format!("{UPDATER_EXE}.old-{stamp}-running")))?;
        }
        let to = dir.join(MANIFEST);
        if manifest.is_some() {
            replace_file_durably(&staged_manifest, &to, dir)?;
        } else {
            save(dir, &to, None)?;
        }
        replace_file_durably(&staged, &target, dir)?;
        save(dir, &dir.join(JOURNAL), None)
    };
    let result = prepare()
        .map_err(problem)
        .and_then(|()| check(&staged, manifest.as_ref().map(|_| staged_manifest.as_path())))
        .and_then(|()| publish().map_err(problem));
    if let Err(reason) = result {
        let _ = fs::remove_file(staged);
        let _ = fs::remove_file(staged_manifest);
        if let Err(e) = Previous::recover(dir) {
            return Err(format!("{reason}. Restoring the updater copy also failed: {e}"));
        }
        // A failed journal write can leave a complete backup behind.
        // Never discard it if recovery still needs the record.
        let _ = fs::remove_file(dir.join(format!("{UPDATER_EXE}.old-{stamp}")));
        return Err(reason);
    }
    // Only after the pair and the journal retirement are durable. A copy
    // still running can be removed on a later install.
    let prefixes = [format!("{UPDATER_EXE}.old-"), format!("{UPDATER_EXE}.new-"), format!("{MANIFEST}.new-")];
    for entry in fs::read_dir(dir).map_err(problem)?.flatten() {
        if prefixes.iter().any(|p| entry.file_name().to_string_lossy().starts_with(p.as_str())) {
            let _ = fs::remove_file(entry.path());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(test: impl FnOnce(&Path)) {
        let dir = std::env::temp_dir().join(format!("validator-copy-{}", stamp().unwrap()));
        fs::create_dir(&dir).unwrap();
        test(&dir);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn interrupted_copy_recovers_the_recorded_pair_before_trying_the_next_source() {
        for has_manifest in [true, false] {
            fixture(|dir| {
                let program = dir.join(UPDATER_EXE);
                let manifest = dir.join(MANIFEST);
                fs::write(&program, b"previous").unwrap();
                if has_manifest {
                    fs::write(&manifest, b"previous manifest").unwrap();
                }
                Previous::remember(dir, 10).unwrap();
                fs::rename(&program, dir.join(format!("{UPDATER_EXE}.old-10-running"))).unwrap();
                fs::write(&manifest, b"next manifest").unwrap();
                fs::write(dir.join(format!("{UPDATER_EXE}.old-11")), b"unrelated").unwrap();
                let missing = dir.join("missing").join("validator.exe");
                assert!(copy_updater_in(&missing, dir, &|_, _| panic!("nothing staged")).is_err());
                assert_eq!(fs::read(&program).unwrap(), b"previous");
                assert_eq!(read_optional(&manifest).unwrap(), has_manifest.then(|| b"previous manifest".to_vec()));
                assert!(!dir.join(JOURNAL).exists());
                Previous::recover(dir).unwrap();
                assert_eq!(fs::read(program).unwrap(), b"previous");
            });
        }
    }

    #[test]
    fn a_published_copy_survives_interruption_before_journal_cleanup() {
        fixture(|dir| {
            let program = dir.join(UPDATER_EXE);
            fs::write(&program, b"previous").unwrap();
            Previous::remember(dir, 20).unwrap();
            fs::rename(&program, dir.join(format!("{UPDATER_EXE}.old-20-running"))).unwrap();
            fs::write(dir.join(MANIFEST), b"next manifest").unwrap();
            fs::write(&program, b"next").unwrap();
            Previous::recover(dir).unwrap();
            assert_eq!(fs::read(program).unwrap(), b"next");
            assert_eq!(fs::read(dir.join(MANIFEST)).unwrap(), b"next manifest");
            assert!(!dir.join(JOURNAL).exists());
        });
    }

    #[test]
    fn interrupted_first_copy_leaves_no_manifest_or_program() {
        fixture(|dir| {
            Previous::remember(dir, 30).unwrap();
            fs::write(dir.join(MANIFEST), b"first manifest").unwrap();
            Previous::recover(dir).unwrap();
            assert!(!dir.join(UPDATER_EXE).exists());
            assert!(!dir.join(MANIFEST).exists());
            assert!(!dir.join(JOURNAL).exists());
        });
    }

    #[test]
    fn recovery_keeps_the_record_if_the_backup_does_not_match() {
        fixture(|dir| {
            let program = dir.join(UPDATER_EXE);
            fs::write(&program, b"previous").unwrap();
            Previous::remember(dir, 40).unwrap();
            fs::rename(&program, dir.join(format!("{UPDATER_EXE}.old-40-running"))).unwrap();
            fs::write(dir.join(format!("{UPDATER_EXE}.old-40")), b"incomplete").unwrap();
            assert!(Previous::recover(dir).is_err());
            assert!(!program.exists());
            assert!(dir.join(JOURNAL).is_file());
        });
    }
}
