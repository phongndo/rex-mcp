use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rustix::fs::{FlockOperation, flock};
use tempfile::NamedTempFile;

use super::{AuthError, PersistedState};

pub(super) enum Database {
    Memory(Mutex<PersistedState>),
    File {
        path: PathBuf,
        cache: Mutex<Option<Snapshot>>,
    },
}

pub(super) struct Snapshot {
    // Keeping the descriptor open prevents this inode from being reused while it is cached.
    _file: File,
    version: FileVersion,
    state: PersistedState,
}

#[derive(PartialEq, Eq)]
struct FileVersion {
    device: u64,
    inode: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    length: u64,
}

impl From<&fs::Metadata> for FileVersion {
    fn from(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            length: metadata.len(),
        }
    }
}

fn load(file: &File) -> Result<PersistedState, AuthError> {
    let mut state: PersistedState = serde_json::from_reader(BufReader::new(file))?;
    state.rebuild_token_index();
    Ok(state)
}

fn open_current(path: &Path) -> io::Result<Option<File>> {
    match File::open(path) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

// A lock on the configured name cannot protect a writer using the target of a
// symlink. Resolve that target once, including links to a store not created yet.
fn store_path(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    match fs::canonicalize(&absolute) {
        Ok(existing) => return Ok(existing),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let mut pending: VecDeque<_> = absolute
        .components()
        .map(|part| part.as_os_str().to_owned())
        .collect();
    let mut resolved = PathBuf::new();
    let mut links = 0;
    while let Some(part) = pending.pop_front() {
        if part == ".." {
            resolved.pop();
            continue;
        }
        resolved.push(part);
        match fs::read_link(&resolved) {
            Ok(target) => {
                links += 1;
                if links > 40 {
                    return Err(io::Error::other("too many symlinks in auth store path"));
                }
                resolved.pop();
                for part in target.components().rev() {
                    pending.push_front(part.as_os_str().to_owned());
                }
            }
            // An ordinary directory or a missing suffix is a valid first-open path.
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::InvalidInput | io::ErrorKind::NotFound
                ) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(resolved)
}

impl Database {
    pub(super) fn memory() -> Self {
        Self::Memory(Mutex::default())
    }

    pub(super) fn open(path: &Path) -> Result<Self, AuthError> {
        let db = Self::File {
            path: store_path(path)?,
            cache: Mutex::default(),
        };
        db.read(|_| Ok(()))?;
        Ok(db)
    }

    pub(super) fn read<T>(
        &self,
        read: impl FnOnce(&PersistedState) -> Result<T, AuthError>,
    ) -> Result<T, AuthError> {
        match self {
            Self::Memory(state) => read(&state.lock().unwrap()),
            Self::File { path, cache } => {
                let mut cache = cache.lock().unwrap();
                if let Some(snapshot) = cache.as_ref() {
                    match fs::metadata(path) {
                        Ok(current) if snapshot.version == FileVersion::from(&current) => {
                            return read(&snapshot.state);
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            *cache = None;
                            return read(&PersistedState::default());
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                let Some(file) = open_current(path)? else {
                    *cache = None;
                    return read(&PersistedState::default());
                };
                let metadata = file.metadata()?;
                let state = load(&file)?;
                let snapshot = cache.insert(Snapshot {
                    _file: file,
                    version: FileVersion::from(&metadata),
                    state,
                });
                read(&snapshot.state)
            }
        }
    }

    pub(super) fn update<T>(
        &self,
        update: impl FnOnce(&mut PersistedState) -> Result<T, AuthError>,
    ) -> Result<T, AuthError> {
        let path = match self {
            Self::Memory(state) => return update(&mut state.lock().unwrap()),
            Self::File { path, .. } => path,
        };
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        // Lock a stable sibling. Replacing the JSON file leaves this lock held until commit.
        let mut lock_name = path.as_os_str().to_owned();
        lock_name.push(".lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .mode(0o600)
            .open(lock_name)?;
        rustix::io::retry_on_intr(|| flock(&lock, FlockOperation::LockExclusive))
            .map_err(io::Error::from)?;
        let mut state = match open_current(path)? {
            Some(file) => load(&file)?,
            None => PersistedState::default(),
        };
        let result = update(&mut state)?;
        let mut temp = NamedTempFile::new_in(parent)?;
        {
            let mut writer = BufWriter::new(temp.as_file_mut());
            serde_json::to_writer(&mut writer, &state)?;
            writer.flush()?;
        }
        temp.as_file().sync_all()?;
        temp.persist(path).map_err(|err| err.error)?;
        if let Err(err) = File::open(parent).and_then(|dir| dir.sync_all()) {
            tracing::warn!(%err, "auth store committed but directory sync failed");
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::AuthStore;
    use rex_policy::{GrantPolicy, Preset};

    #[test]
    fn writes_refuse_symlinked_lockfiles() {
        let dir = tempfile::tempdir().unwrap();
        let store = AuthStore::open(dir.path().join("auth.json")).unwrap();
        let target = dir.path().join("other");
        fs::write(&target, "original").unwrap();
        symlink(&target, dir.path().join("auth.json.lock")).unwrap();
        assert!(
            store
                .create_bearer_token(
                    "test",
                    GrantPolicy::from_preset(Preset::ReadOnly),
                    None,
                    None
                )
                .is_err()
        );
        assert_eq!(fs::read_to_string(target).unwrap(), "original");
        assert!(!dir.path().join("auth.json").exists());
    }

    #[test]
    fn auth_store_aliases_share_writes_and_revocation() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("data/auth.json");
        let alias = dir.path().join("auth-link.json");
        symlink("data", dir.path().join("data-link")).unwrap();
        symlink("data-link/auth.json", &alias).unwrap();
        let daemon = AuthStore::open(&alias).unwrap();
        let cli = AuthStore::open(&target).unwrap();
        let policy = GrantPolicy::from_preset(Preset::ReadOnly);
        let first = daemon
            .create_bearer_token("daemon", policy.clone(), None, None)
            .unwrap();
        cli.verify_bearer(&first.token, None).unwrap();
        let reopened = AuthStore::open(&alias).unwrap();
        let second = cli.create_bearer_token("cli", policy, None, None).unwrap();
        daemon.verify_bearer(&second.token, None).unwrap();
        reopened.revoke_token(&second.id).unwrap();
        assert!(cli.verify_bearer(&second.token, None).is_err());
        assert!(fs::symlink_metadata(&alias).unwrap().is_symlink());
        assert!(target.with_extension("json.lock").exists());
        assert!(!alias.with_extension("json.lock").exists());
    }
}
