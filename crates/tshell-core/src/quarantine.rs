use std::{
    cmp::Reverse,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::Builder as TempBuilder;
use thiserror::Error;
use uuid::Uuid;

const BUFFER_SIZE: usize = 64 * 1024;
const OBJECT_HEADER: &[u8] = b"TSHELL-QUARANTINE-V1\0";
const NEUTRALIZATION_KEY: u8 = 0xA5;
/// Upper bound on metadata files read in one listing. Directory contents are
/// attacker-influenced through repeated detections, so enumeration must not be
/// able to grow without limit.
const MAX_METADATA_FILES_SCANNED: usize = 20_000;
pub const DEFAULT_LIST_LIMIT: usize = 1_000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineState {
    Active,
    Restored,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: Uuid,
    pub sha256: String,
    pub size_bytes: u64,
    pub original_path: String,
    pub quarantined_at: DateTime<Utc>,
    pub state: QuarantineState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restored_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restored_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detection_summary: Option<String>,
    pub original_readonly: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_unix_mode: Option<u32>,
}

/// Result of enumerating the quarantine store. `invalid_entries` and
/// `truncated` exist so a caller never presents a partial view as complete.
#[derive(Debug, Clone)]
pub struct QuarantineListing {
    pub entries: Vec<QuarantineEntry>,
    pub invalid_entries: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RestoreOptions {
    pub destination: Option<PathBuf>,
    pub overwrite: bool,
}

#[derive(Debug, Error)]
pub enum QuarantineError {
    #[error("quarantine I/O failure: {0}")]
    Io(#[from] io::Error),
    #[error("invalid quarantine metadata: {0}")]
    Metadata(#[from] serde_json::Error),
    #[error("refusing symlink or reparse-point path: {0}")]
    Symlink(PathBuf),
    #[error("only regular files can be quarantined: {0}")]
    NotRegularFile(PathBuf),
    #[error("source path is not valid UTF-8, so a restore target cannot be recorded: {0}")]
    NonUtf8Path(PathBuf),
    #[error("source is inside the quarantine store: {0}")]
    SourceInsideStore(PathBuf),
    #[error("source changed while it was being quarantined: {0}")]
    SourceChanged(PathBuf),
    #[error("source exceeds quarantine size limit of {0} bytes")]
    SizeLimit(u64),
    #[error("invalid quarantine id")]
    InvalidId,
    #[error("quarantine entry was not found: {0}")]
    NotFound(Uuid),
    #[error("quarantine object hash mismatch for entry {0}")]
    HashMismatch(Uuid),
    #[error("quarantine entry is not active: {0}")]
    NotActive(Uuid),
    #[error("restore destination must be an absolute path without '..': {0}")]
    InvalidDestination(PathBuf),
    #[error("restore destination is inside the quarantine store: {0}")]
    DestinationInsideStore(PathBuf),
    #[error("restore destination already exists: {0}")]
    DestinationExists(PathBuf),
    #[error("atomic file operation failed: {0}")]
    Atomic(String),
}

#[derive(Debug, Clone)]
pub struct QuarantineManager {
    root: PathBuf,
    objects: PathBuf,
    metadata: PathBuf,
    temporary: PathBuf,
}

impl QuarantineManager {
    pub fn new(root: impl AsRef<Path>) -> Result<Self, QuarantineError> {
        let requested = absolute_path(root.as_ref())?;
        if let Ok(metadata) = fs::symlink_metadata(&requested) {
            if metadata.file_type().is_symlink() {
                return Err(QuarantineError::Symlink(requested));
            }
        }
        fs::create_dir_all(&requested)?;
        let root = requested.canonicalize()?;
        set_private_directory_permissions(&root)?;
        let object_root = root.join("objects");
        ensure_store_directory(&root, &object_root)?;
        let objects = object_root.join("sha256");
        let metadata = root.join("metadata");
        let temporary = root.join("tmp");
        for directory in [&objects, &metadata, &temporary] {
            ensure_store_directory(&root, directory)?;
        }
        Ok(Self {
            root,
            objects,
            metadata,
            temporary,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Copy a regular file into content-addressed, non-executable storage,
    /// persist metadata atomically, revalidate the source, then remove it.
    pub fn quarantine_file(
        &self,
        source: impl AsRef<Path>,
        detection_summary: Option<String>,
    ) -> Result<QuarantineEntry, QuarantineError> {
        self.quarantine_file_with_limit(source, detection_summary, 4 * 1024 * 1024 * 1024)
    }

    pub fn quarantine_file_with_limit(
        &self,
        source: impl AsRef<Path>,
        detection_summary: Option<String>,
        max_bytes: u64,
    ) -> Result<QuarantineEntry, QuarantineError> {
        if max_bytes == 0 || max_bytes > 4 * 1024 * 1024 * 1024 {
            return Err(QuarantineError::SizeLimit(max_bytes));
        }
        let source = source.as_ref();
        let link_metadata = fs::symlink_metadata(source)?;
        if link_metadata.file_type().is_symlink() {
            return Err(QuarantineError::Symlink(source.to_path_buf()));
        }
        if !link_metadata.is_file() {
            return Err(QuarantineError::NotRegularFile(source.to_path_buf()));
        }
        if link_metadata.len() > max_bytes {
            // Refuse before renaming the source so an oversized file is never
            // moved aside and then restored by the failure path.
            return Err(QuarantineError::SizeLimit(max_bytes));
        }
        let canonical_source = source.canonicalize()?;
        if canonical_source.starts_with(&self.root) {
            return Err(QuarantineError::SourceInsideStore(canonical_source));
        }
        // `original_path` is the restore target. A lossy conversion would point
        // restore at a different file, so refuse instead of guessing.
        let original_path = canonical_source
            .to_str()
            .ok_or_else(|| QuarantineError::NonUtf8Path(canonical_source.clone()))?
            .to_owned();
        ensure_no_symlink_components(&canonical_source)?;
        let original_metadata = fs::symlink_metadata(&canonical_source)?;
        let mut pending = PendingSource::claim(canonical_source.clone())?;
        let mut input = open_read_no_follow(pending.path())?;
        let opened_metadata = input.metadata()?;
        if !opened_metadata.is_file() {
            return Err(QuarantineError::NotRegularFile(canonical_source));
        }
        if !same_file_identity(&original_metadata, &opened_metadata) {
            return Err(QuarantineError::SourceChanged(canonical_source));
        }

        let mut incoming = TempBuilder::new()
            .prefix(".incoming-")
            .tempfile_in(&self.temporary)?;
        let (sha256, size_bytes) =
            copy_and_hash_neutralized(&mut input, incoming.as_file_mut(), max_bytes)?;
        incoming.as_file_mut().flush()?;
        incoming
            .as_file()
            .sync_all()
            .map_err(|error| QuarantineError::Atomic(format!("sync incoming object: {error}")))?;
        incoming.as_file_mut().seek(SeekFrom::Start(0))?;
        let copied_hash = hash_neutralized_reader(incoming.as_file_mut())?.0;
        if copied_hash != sha256 {
            return Err(QuarantineError::Atomic(
                "temporary object failed hash revalidation".to_owned(),
            ));
        }
        let object_path = self.object_path(&sha256)?;
        let bucket = object_path.parent().expect("object path has a parent");
        ensure_store_directory(&self.root, bucket)?;
        if object_path.exists() {
            let existing_hash = hash_neutralized_path(&object_path)?.0;
            if existing_hash != sha256 {
                return Err(QuarantineError::Atomic(format!(
                    "existing content-addressed object {sha256} is corrupted"
                )));
            }
        } else {
            set_non_executable_file_permissions(incoming.path())?;
            match incoming.persist_noclobber(&object_path) {
                Ok(file) => {
                    file.sync_all().map_err(|error| {
                        QuarantineError::Atomic(format!("sync persisted object: {error}"))
                    })?;
                    set_non_executable_file_permissions(&object_path)?;
                }
                Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                    // A concurrent quarantine won the race. Its object must still validate.
                    drop(error.file);
                    if hash_neutralized_path(&object_path)?.0 != sha256 {
                        return Err(QuarantineError::Atomic(
                            "concurrently created object failed hash validation".to_owned(),
                        ));
                    }
                }
                Err(error) => return Err(QuarantineError::Atomic(error.error.to_string())),
            }
        }

        let entry = QuarantineEntry {
            id: Uuid::new_v4(),
            sha256,
            size_bytes,
            original_path,
            quarantined_at: Utc::now(),
            state: QuarantineState::Active,
            restored_at: None,
            restored_path: None,
            detection_summary,
            original_readonly: opened_metadata.permissions().readonly(),
            original_unix_mode: unix_mode(&opened_metadata),
        };
        self.write_entry(&entry).map_err(|error| {
            QuarantineError::Atomic(format!("write quarantine metadata: {error}"))
        })?;

        // Re-open and hash the pathname before removal. On Unix, inode/device
        // comparison additionally prevents deleting a swapped file.
        let current_link_metadata = fs::symlink_metadata(pending.path())?;
        if current_link_metadata.file_type().is_symlink()
            || !same_file_identity(&opened_metadata, &current_link_metadata)
            || hash_path_no_follow(pending.path())?.0 != entry.sha256
        {
            let _ = fs::remove_file(self.metadata_path(entry.id));
            return Err(QuarantineError::SourceChanged(canonical_source));
        }
        drop(input);
        if let Err(error) = pending.delete() {
            let _ = fs::remove_file(self.metadata_path(entry.id));
            return Err(QuarantineError::Io(error));
        }

        Ok(entry)
    }

    pub fn list(&self) -> Result<Vec<QuarantineEntry>, QuarantineError> {
        Ok(self.list_report(DEFAULT_LIST_LIMIT)?.entries)
    }

    /// Enumerate quarantine metadata with an explicit bound.
    ///
    /// A single unreadable or tampered metadata file must not hide every other
    /// entry from the operator, so invalid files are counted and skipped rather
    /// than aborting the whole listing. The counts are reported so the caller
    /// can show a degraded rather than a clean store.
    pub fn list_report(&self, limit: usize) -> Result<QuarantineListing, QuarantineError> {
        let mut entries = Vec::new();
        let mut invalid_entries = 0usize;
        let mut scanned = 0usize;
        let mut truncated = false;
        for item in fs::read_dir(&self.metadata)? {
            let item = item?;
            let file_type = item.file_type()?;
            if file_type.is_symlink() || !file_type.is_file() {
                continue;
            }
            if item.path().extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            scanned += 1;
            if scanned > MAX_METADATA_FILES_SCANNED {
                truncated = true;
                break;
            }
            match read_validated_entry(&item.path(), &item.file_name().to_string_lossy()) {
                Some(entry) => entries.push(entry),
                None => invalid_entries += 1,
            }
        }
        entries.sort_by_key(|entry| Reverse(entry.quarantined_at));
        if entries.len() > limit {
            entries.truncate(limit);
            truncated = true;
        }
        Ok(QuarantineListing {
            entries,
            invalid_entries,
            truncated,
        })
    }

    pub fn get(&self, id: Uuid) -> Result<QuarantineEntry, QuarantineError> {
        let path = self.metadata_path(id);
        if !path.exists() {
            return Err(QuarantineError::NotFound(id));
        }
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(QuarantineError::Symlink(path));
        }
        let entry: QuarantineEntry = serde_json::from_slice(&fs::read(path)?)?;
        if entry.id != id {
            return Err(QuarantineError::InvalidId);
        }
        validate_digest(&entry.sha256)?;
        Ok(entry)
    }

    pub fn restore(
        &self,
        id: Uuid,
        options: RestoreOptions,
    ) -> Result<QuarantineEntry, QuarantineError> {
        let mut entry = self.get(id)?;
        if entry.state != QuarantineState::Active {
            return Err(QuarantineError::NotActive(id));
        }
        let object_path = self.object_path(&entry.sha256)?;
        if hash_neutralized_path(&object_path)
            .map(|value| value.0)
            .ok()
            .as_deref()
            != Some(entry.sha256.as_str())
        {
            return Err(QuarantineError::HashMismatch(id));
        }

        let destination = options
            .destination
            .unwrap_or_else(|| PathBuf::from(&entry.original_path));
        validate_destination_shape(&destination)?;
        let parent = destination
            .parent()
            .ok_or_else(|| QuarantineError::InvalidDestination(destination.clone()))?;
        ensure_no_symlink_components(parent)?;
        let canonical_parent = parent.canonicalize()?;
        if canonical_parent.starts_with(&self.root) {
            return Err(QuarantineError::DestinationInsideStore(destination));
        }
        let file_name = destination
            .file_name()
            .ok_or_else(|| QuarantineError::InvalidDestination(destination.clone()))?;
        let destination = canonical_parent.join(file_name);

        if let Ok(metadata) = fs::symlink_metadata(&destination) {
            if metadata.file_type().is_symlink() {
                return Err(QuarantineError::Symlink(destination));
            }
            if !options.overwrite {
                return Err(QuarantineError::DestinationExists(destination));
            }
            if !metadata.is_file() {
                return Err(QuarantineError::NotRegularFile(destination));
            }
        }

        let mut object = open_read_no_follow(&object_path)?;
        let mut restored = TempBuilder::new()
            .prefix(".tshell-restore-")
            .tempfile_in(&canonical_parent)?;
        set_non_executable_file_permissions(restored.path())?;
        let (restored_hash, restored_size) =
            copy_decoded_and_hash(&mut object, restored.as_file_mut())?;
        restored.as_file_mut().flush()?;
        restored.as_file().sync_all()?;
        if restored_hash != entry.sha256 || restored_size != entry.size_bytes {
            return Err(QuarantineError::HashMismatch(id));
        }

        if options.overwrite {
            restored
                .persist(&destination)
                .map_err(|error| QuarantineError::Atomic(error.error.to_string()))?;
        } else {
            restored
                .persist_noclobber(&destination)
                .map_err(|error| match error.error.kind() {
                    io::ErrorKind::AlreadyExists => {
                        QuarantineError::DestinationExists(destination.clone())
                    }
                    _ => QuarantineError::Atomic(error.error.to_string()),
                })?;
        }
        restore_permissions(
            &destination,
            entry.original_readonly,
            entry.original_unix_mode,
        )?;

        entry.state = QuarantineState::Restored;
        entry.restored_at = Some(Utc::now());
        entry.restored_path = Some(destination.to_string_lossy().into_owned());
        self.write_entry(&entry)?;
        Ok(entry)
    }

    fn metadata_path(&self, id: Uuid) -> PathBuf {
        self.metadata.join(format!("{id}.json"))
    }

    fn object_path(&self, digest: &str) -> Result<PathBuf, QuarantineError> {
        validate_digest(digest)?;
        Ok(self
            .objects
            .join(&digest[..2])
            .join(format!("{digest}.blob")))
    }

    fn write_entry(&self, entry: &QuarantineEntry) -> Result<(), QuarantineError> {
        let mut temporary = TempBuilder::new()
            .prefix(".metadata-")
            .tempfile_in(&self.metadata)?;
        set_private_metadata_file_permissions(temporary.path())?;
        serde_json::to_writer_pretty(temporary.as_file_mut(), entry)?;
        temporary.as_file_mut().write_all(b"\n")?;
        temporary.as_file_mut().flush()?;
        temporary.as_file().sync_all()?;
        temporary
            .persist(self.metadata_path(entry.id))
            .map_err(|error| QuarantineError::Atomic(error.error.to_string()))?;
        Ok(())
    }
}

/// The object container preserves a digest of the original bytes but writes a
/// fixed header and XOR-neutralized payload. This is not encryption; it only
/// ensures a quarantined PE/ELF/Mach-O/script cannot be executed directly.
fn copy_and_hash_neutralized(
    input: &mut File,
    output: &mut File,
    max_bytes: u64,
) -> Result<(String, u64), QuarantineError> {
    output.write_all(OBJECT_HEADER)?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; BUFFER_SIZE];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        if total.saturating_add(count as u64) > max_bytes {
            return Err(QuarantineError::SizeLimit(max_bytes));
        }
        hasher.update(&buffer[..count]);
        for byte in &mut buffer[..count] {
            *byte ^= NEUTRALIZATION_KEY;
        }
        output.write_all(&buffer[..count])?;
        total = total.saturating_add(count as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn copy_decoded_and_hash(input: &mut File, output: &mut File) -> io::Result<(String, u64)> {
    input.seek(SeekFrom::Start(0))?;
    read_and_validate_header(input)?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; BUFFER_SIZE];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        for byte in &mut buffer[..count] {
            *byte ^= NEUTRALIZATION_KEY;
        }
        output.write_all(&buffer[..count])?;
        hasher.update(&buffer[..count]);
        total = total.saturating_add(count as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn hash_neutralized_reader(input: &mut File) -> io::Result<(String, u64)> {
    input.seek(SeekFrom::Start(0))?;
    read_and_validate_header(input)?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; BUFFER_SIZE];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        for byte in &mut buffer[..count] {
            *byte ^= NEUTRALIZATION_KEY;
        }
        hasher.update(&buffer[..count]);
        total = total.saturating_add(count as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn read_and_validate_header(input: &mut File) -> io::Result<()> {
    let mut header = vec![0u8; OBJECT_HEADER.len()];
    input.read_exact(&mut header)?;
    if header != OBJECT_HEADER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid quarantine object container header",
        ));
    }
    Ok(())
}

fn hash_reader(input: &mut File) -> io::Result<(String, u64)> {
    input.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; BUFFER_SIZE];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        total = total.saturating_add(count as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn hash_path_no_follow(path: &Path) -> Result<(String, u64), QuarantineError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(QuarantineError::Symlink(path.to_path_buf()));
    }
    if !metadata.is_file() {
        return Err(QuarantineError::NotRegularFile(path.to_path_buf()));
    }
    let mut file = open_read_no_follow(path)?;
    Ok(hash_reader(&mut file)?)
}

fn hash_neutralized_path(path: &Path) -> Result<(String, u64), QuarantineError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(QuarantineError::Symlink(path.to_path_buf()));
    }
    if !metadata.is_file() {
        return Err(QuarantineError::NotRegularFile(path.to_path_buf()));
    }
    let mut file = open_read_no_follow(path)?;
    Ok(hash_neutralized_reader(&mut file)?)
}

fn ensure_store_directory(root: &Path, directory: &Path) -> Result<(), QuarantineError> {
    match fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(QuarantineError::Symlink(directory.to_path_buf()));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::create_dir(directory)?,
        Err(error) => return Err(error.into()),
    }
    let canonical = directory.canonicalize()?;
    if !canonical.starts_with(root) {
        return Err(QuarantineError::SourceInsideStore(canonical));
    }
    set_private_directory_permissions(&canonical)?;
    Ok(())
}

struct PendingSource {
    original: PathBuf,
    pending: PathBuf,
    active: bool,
}

impl PendingSource {
    fn claim(original: PathBuf) -> io::Result<Self> {
        let parent = original
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "source has no parent"))?;
        let pending = parent.join(format!(".tshell-quarantine-{}.pending", Uuid::new_v4()));
        // rename within one directory is atomic. If Windows sharing rules do
        // not permit it, the source remains untouched and the operation fails.
        fs::rename(&original, &pending)?;
        Ok(Self {
            original,
            pending,
            active: true,
        })
    }

    fn path(&self) -> &Path {
        &self.pending
    }

    fn delete(&mut self) -> io::Result<()> {
        fs::remove_file(&self.pending)?;
        self.active = false;
        Ok(())
    }
}

impl Drop for PendingSource {
    fn drop(&mut self) {
        if self.active && !self.original.exists() {
            // A failure is intentionally recoverable. Never overwrite a path
            // that appeared while quarantine was in progress.
            let _ = fs::rename(&self.pending, &self.original);
        }
    }
}

/// Return an entry only when the file name, embedded id, and digest all agree.
/// Anything else is treated as a damaged or planted file and skipped.
fn read_validated_entry(path: &Path, file_name: &str) -> Option<QuarantineEntry> {
    let entry: QuarantineEntry = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    if file_name != format!("{}.json", entry.id) {
        return None;
    }
    validate_digest(&entry.sha256).ok()?;
    Some(entry)
}

fn validate_digest(digest: &str) -> Result<(), QuarantineError> {
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(QuarantineError::Atomic(
            "metadata contains an invalid SHA-256 digest".to_owned(),
        ));
    }
    Ok(())
}

fn validate_destination_shape(path: &Path) -> Result<(), QuarantineError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(QuarantineError::InvalidDestination(path.to_path_buf()));
    }
    // On Windows a colon in the final component names an NTFS alternate data
    // stream. `notes.txt:payload` would attach a stream to an existing file
    // while the "destination already exists" guard still saw a free name, so a
    // restore could modify a file it was never allowed to replace.
    if windows_stream_suffix(path) {
        return Err(QuarantineError::InvalidDestination(path.to_path_buf()));
    }
    Ok(())
}

/// True when the final path component names an NTFS alternate data stream.
/// Checked on every platform so a metadata file written on Windows cannot be
/// replayed through an agent running elsewhere.
fn windows_stream_suffix(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.contains(':'))
}

fn ensure_no_symlink_components(path: &Path) -> Result<(), QuarantineError> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        // A bare Windows drive prefix (for example `C:` before the following
        // root component is pushed) is not a queryable filesystem path.
        if current.as_os_str().is_empty() || matches!(component, Component::Prefix(_)) {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(QuarantineError::Symlink(current));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(QuarantineError::InvalidDestination(path.to_path_buf()));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn absolute_path(path: &Path) -> io::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

#[cfg(unix)]
fn open_read_no_follow(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// Windows equivalent of `O_NOFOLLOW`; see the scanner for the rationale.
/// Quarantine additionally renames the source aside first, but opening the
/// reparse point rather than its target removes the remaining swap window.
#[cfg(windows)]
fn open_read_no_follow(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[cfg(not(any(unix, windows)))]
fn open_read_no_follow(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).open(path)
}

#[cfg(unix)]
fn same_file_identity(left: &Metadata, right: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino() && left.len() == right.len()
}

#[cfg(not(unix))]
fn same_file_identity(left: &Metadata, right: &Metadata) -> bool {
    left.len() == right.len() && left.modified().ok() == right.modified().ok()
}

#[cfg(unix)]
fn unix_mode(metadata: &Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(metadata.permissions().mode())
}

#[cfg(not(unix))]
fn unix_mode(_metadata: &Metadata) -> Option<u32> {
    None
}

#[cfg(unix)]
fn set_private_directory_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_private_directory_permissions(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_non_executable_file_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(unix)]
fn set_private_metadata_file_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_private_metadata_file_permissions(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(not(unix))]
fn set_non_executable_file_permissions(path: &Path) -> io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions)
}

/// Restore the original access bits but never the set-user-ID, set-group-ID, or
/// sticky bits. Re-creating a setuid binary that was quarantined as malicious
/// would hand back a privilege-escalation primitive; an operator who genuinely
/// needs those bits can set them again deliberately.
#[cfg(unix)]
fn restore_permissions(path: &Path, _readonly: bool, mode: Option<u32>) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let requested = mode.unwrap_or(0o600);
    fs::set_permissions(path, fs::Permissions::from_mode(requested & 0o0777))
}

#[cfg(not(unix))]
fn restore_permissions(path: &Path, readonly: bool, _mode: Option<u32>) -> io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_readonly(readonly);
    fs::set_permissions(path, permissions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn quarantine_and_restore_round_trip_without_overwrite() {
        let temp = tempdir().unwrap();
        let store = QuarantineManager::new(temp.path().join("store")).unwrap();
        let source = temp.path().join("sample.bin");
        fs::write(&source, b"sample payload").unwrap();

        let entry = store
            .quarantine_file(&source, Some("unit test".to_owned()))
            .unwrap();
        assert!(!source.exists());
        assert_eq!(store.list().unwrap().len(), 1);

        fs::write(&source, b"do not overwrite").unwrap();
        assert!(matches!(
            store.restore(entry.id, RestoreOptions::default()),
            Err(QuarantineError::DestinationExists(_))
        ));
        assert_eq!(fs::read(&source).unwrap(), b"do not overwrite");
        fs::remove_file(&source).unwrap();

        let restored = store.restore(entry.id, RestoreOptions::default()).unwrap();
        assert_eq!(restored.state, QuarantineState::Restored);
        assert_eq!(fs::read(source).unwrap(), b"sample payload");
    }

    #[test]
    fn duplicate_content_uses_one_content_addressed_object() {
        let temp = tempdir().unwrap();
        let store = QuarantineManager::new(temp.path().join("store")).unwrap();
        let left = temp.path().join("left.bin");
        let right = temp.path().join("right.bin");
        fs::write(&left, b"same").unwrap();
        fs::write(&right, b"same").unwrap();
        let first = store.quarantine_file(left, None).unwrap();
        let second = store.quarantine_file(right, None).unwrap();
        assert_eq!(first.sha256, second.sha256);
        assert_eq!(store.list().unwrap().len(), 2);
        let bucket = store.objects.join(&first.sha256[..2]);
        assert_eq!(fs::read_dir(bucket).unwrap().count(), 1);
    }

    #[test]
    fn detects_object_corruption_before_restore() {
        let temp = tempdir().unwrap();
        let store = QuarantineManager::new(temp.path().join("store")).unwrap();
        let source = temp.path().join("bad.bin");
        fs::write(&source, b"original").unwrap();
        let entry = store.quarantine_file(source, None).unwrap();
        let object = store.object_path(&entry.sha256).unwrap();
        #[cfg(not(unix))]
        #[allow(clippy::permissions_set_readonly_false)]
        {
            let mut permissions = fs::metadata(&object).unwrap().permissions();
            permissions.set_readonly(false);
            fs::set_permissions(&object, permissions).unwrap();
        }
        fs::write(object, b"corrupted").unwrap();
        assert!(matches!(
            store.restore(entry.id, RestoreOptions::default()),
            Err(QuarantineError::HashMismatch(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_sources_and_destinations() {
        use std::os::unix::fs::symlink;

        let temp = tempdir().unwrap();
        let store = QuarantineManager::new(temp.path().join("store")).unwrap();
        let target = temp.path().join("target");
        fs::write(&target, b"payload").unwrap();
        let link = temp.path().join("link");
        symlink(&target, &link).unwrap();
        assert!(matches!(
            store.quarantine_file(link, None),
            Err(QuarantineError::Symlink(_))
        ));
    }

    #[test]
    fn one_damaged_metadata_file_does_not_hide_the_rest_of_the_store() {
        let temp = tempdir().unwrap();
        let store = QuarantineManager::new(temp.path().join("store")).unwrap();
        for name in ["a.bin", "b.bin"] {
            let source = temp.path().join(name);
            fs::write(&source, name.as_bytes()).unwrap();
            store.quarantine_file(source, None).unwrap();
        }
        fs::write(
            store
                .metadata
                .join("00000000-0000-4000-8000-000000000000.json"),
            b"{ this is not valid metadata",
        )
        .unwrap();

        let listing = store.list_report(DEFAULT_LIST_LIMIT).unwrap();
        assert_eq!(listing.entries.len(), 2);
        assert_eq!(listing.invalid_entries, 1);
        assert!(!listing.truncated);
    }

    #[test]
    fn listing_reports_truncation_instead_of_silently_dropping_entries() {
        let temp = tempdir().unwrap();
        let store = QuarantineManager::new(temp.path().join("store")).unwrap();
        for index in 0..3 {
            let source = temp.path().join(format!("sample-{index}.bin"));
            fs::write(&source, format!("payload {index}").as_bytes()).unwrap();
            store.quarantine_file(source, None).unwrap();
        }
        let listing = store.list_report(2).unwrap();
        assert_eq!(listing.entries.len(), 2);
        assert!(listing.truncated);
    }

    #[test]
    fn refuses_a_restore_destination_naming_an_alternate_data_stream() {
        let temp = tempdir().unwrap();
        let store = QuarantineManager::new(temp.path().join("store")).unwrap();
        let source = temp.path().join("sample.bin");
        fs::write(&source, b"payload").unwrap();
        let entry = store.quarantine_file(&source, None).unwrap();

        // `sample.bin:payload` would write an NTFS stream onto `sample.bin`
        // without ever tripping the destination-exists guard.
        let stream = temp.path().join("sample.bin:payload");
        assert!(matches!(
            store.restore(
                entry.id,
                RestoreOptions {
                    destination: Some(stream),
                    overwrite: false,
                },
            ),
            Err(QuarantineError::InvalidDestination(_))
        ));

        // The ordinary destination still works, so the guard is not overbroad.
        let restored = store.restore(entry.id, RestoreOptions::default()).unwrap();
        assert_eq!(restored.state, QuarantineState::Restored);
        assert_eq!(fs::read(&source).unwrap(), b"payload");
    }

    #[test]
    fn refuses_an_oversized_source_without_moving_it() {
        let temp = tempdir().unwrap();
        let store = QuarantineManager::new(temp.path().join("store")).unwrap();
        let source = temp.path().join("large.bin");
        fs::write(&source, vec![7u8; 4096]).unwrap();
        assert!(matches!(
            store.quarantine_file_with_limit(&source, None, 16),
            Err(QuarantineError::SizeLimit(_))
        ));
        assert!(source.is_file());
        assert_eq!(fs::read(&source).unwrap().len(), 4096);
        assert_eq!(store.list().unwrap().len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn restore_drops_setuid_and_setgid_bits() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempdir().unwrap();
        let store = QuarantineManager::new(temp.path().join("store")).unwrap();
        let source = temp.path().join("suspicious-helper");
        fs::write(&source, b"payload").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o4755)).unwrap();
        if fs::metadata(&source).unwrap().permissions().mode() & 0o7777 != 0o4755 {
            // Some CI filesystems refuse to store the set-user-ID bit at all.
            return;
        }

        let entry = store.quarantine_file(&source, None).unwrap();
        assert_eq!(
            entry.original_unix_mode.map(|mode| mode & 0o7777),
            Some(0o4755)
        );
        store.restore(entry.id, RestoreOptions::default()).unwrap();

        let mode = fs::metadata(&source).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o0755, "setuid must not survive a restore");
    }

    // APFS and HFS+ reject non-UTF-8 names outright, so only Linux can build
    // the fixture this invariant is about.
    #[cfg(target_os = "linux")]
    #[test]
    fn refuses_a_source_path_that_cannot_round_trip_as_utf8() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let temp = tempdir().unwrap();
        let store = QuarantineManager::new(temp.path().join("store")).unwrap();
        let source = temp.path().join(OsStr::from_bytes(b"invalid-\xff-name"));
        if fs::write(&source, b"payload").is_err() {
            return;
        }
        assert!(matches!(
            store.quarantine_file(&source, None),
            Err(QuarantineError::NonUtf8Path(_))
        ));
        assert!(source.exists(), "the source must stay where it was");
    }
}
