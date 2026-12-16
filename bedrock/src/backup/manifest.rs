//! This module contains the logic for managing the backup manifests.
//!
//! The backup manifest is a local file-based system that any module can set to describe which files should
//! be included in the backup.

use std::collections::HashMap;

use anyhow::Context;
use bedrock_macros::bedrock_export;
use chrono::Utc;
use crypto_box::PublicKey;
use once_cell::sync::OnceCell;
use serde::{Deserialize, Serialize};

use crate::backup::backup_format::v0::{V0BackupManifest, V0BackupManifestEntry};
use crate::backup::service_client::BackupServiceClient;
use crate::backup::{
    backup_format::v0::{V0Backup, V0BackupFile},
    BackupError,
};
use crate::backup::{
    BackupFileDesignator, BackupManager, BackupReportEventKind, ClientEventsReporter,
};
use crate::primitives::filesystem::{
    unscoped_filesystem, FileSystemError, ScopedFileSystem,
};
use crate::primitives::logger::{log_message_with_attributes, LogLevel};
use crate::root_key::RootKey;

static DEFAULT_DIGEST_HEX: OnceCell<String> = OnceCell::new();

/// A single, global manifest that describes the backup content.
///
/// All operations on the backup use this as a source.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "version", content = "manifest")]
pub enum BackupManifest {
    V0(V0BackupManifest),
}

impl BackupManifest {
    fn to_digest(&self) -> Result<Vec<u8>, BackupError> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(b"BEDROCK_MANIFEST");
        match self {
            Self::V0(m) => {
                // Version tag for V0
                out.push(0x00);

                // Reject duplicate file paths (case-insensitive) to prevent ambiguous manifests
                {
                    let mut seen_paths_lower =
                        std::collections::HashSet::with_capacity(m.files.len());
                    for entry in &m.files {
                        let key = entry.file_path.to_lowercase();
                        if !seen_paths_lower.insert(key) {
                            return Err(BackupError::InvalidFileForBackup(
                                "Duplicate file path in manifest".to_string(),
                            ));
                        }
                    }
                }

                // Files length (u32 BE)
                #[allow(clippy::cast_possible_truncation)]
                let count = m.files.len() as u32;
                out.extend_from_slice(&count.to_be_bytes());

                let mut sorted_files: Vec<&V0BackupManifestEntry> =
                    m.files.iter().collect();
                sorted_files.sort_by(|a, b| {
                    a.file_path.to_lowercase().cmp(&b.file_path.to_lowercase())
                });

                // Files in-order
                for entry in sorted_files {
                    // Designator (snake_case) + 0x00 separator
                    out.extend_from_slice(entry.designator.to_string().as_bytes());
                    out.push(0x00);

                    // File path (UTF-8) + 0x00 separator
                    out.extend_from_slice(entry.file_path.as_bytes());
                    out.push(0x00);

                    // Checksum: 32 raw bytes from hex
                    let ck_bytes = hex::decode(&entry.checksum_hex).map_err(|_| {
                        crate::critical!(
                            designator = entry.designator,
                            "Unable to decode checksum hex for file. Manifest entry is invalid."
                        );
                        BackupError::InvalidFileForBackup(format!(
                            "Invalid checksum encoding for designator: {}",
                            entry.designator
                        ))
                    })?;
                    let ck_arr: [u8; 32] = ck_bytes.try_into().map_err(|_| {
                        crate::critical!(
                            designator = entry.designator,
                            "Decoded checksum has invalid length for file. Manifest entry is invalid."
                        );
                        BackupError::InvalidFileForBackup(format!(
                            "Invalid checksum length for designator: {}",
                            entry.designator
                        ))
                    })?;
                    out.extend_from_slice(&ck_arr);
                }
            }
        }
        Ok(out)
    }

    /// Computes the BLAKE3 hash of the canonical manifest bytes.
    pub fn to_hash(&self) -> Result<[u8; 32], BackupError> {
        let pre_image = self.to_digest()?;
        Ok(blake3::hash(&pre_image).into())
    }

    /// Returns the hex-encoded hash of the default (empty) manifest.
    #[must_use]
    pub fn default_hash_hex() -> &'static str {
        DEFAULT_DIGEST_HEX.get_or_init(|| {
            // This cannot fail: empty files to decode.
            hex::encode(
                Self::default()
                    .to_hash()
                    .expect("default manifest hash is infallible"),
            )
        })
    }

    /// The number of file entries in the manifest.
    pub const fn entries_length(&self) -> usize {
        match self {
            Self::V0(m) => m.files.len(),
        }
    }
}

impl Default for BackupManifest {
    fn default() -> Self {
        Self::V0(V0BackupManifest { files: vec![] })
    }
}

/// Manager responsible for reading and writing backup manifests and coordinating sync.
///
/// Documentation: <https://docs.toolsforhumanity.com/world-app/backup/structure-and-sync>
#[derive(uniffi::Object)]
pub struct ManifestManager {
    file_system: ScopedFileSystem,
}

#[bedrock_export]
impl ManifestManager {
    #[uniffi::constructor]
    /// Constructs a new `ManifestManager` instance with a file system middleware scoped to backups.
    #[must_use]
    pub fn new() -> Self {
        Self {
            // The prefix must follow the `BackupManager` struct name.
            file_system: ScopedFileSystem::new("backup_manager"),
        }
    }

    /// Returns files recorded in the global manifest after verifying local is not stale vs remote.
    ///
    /// The caller must supply an HTTP client and signer to perform the gate. This method does not mutate state.
    ///
    /// A missing local manifest returns an empty list when the account has no remote backup,
    /// and `RemoteAheadStaleError` when it has one (the device must restore first).
    ///
    /// # Errors
    /// Returns an error if the remote hash does not match local or if network/IO errors occur.
    pub async fn list_files(
        &self,
        designator: BackupFileDesignator,
    ) -> Result<Vec<String>, BackupError> {
        let (manifest, _local_hash) = match self.load_manifest_gated().await {
            Err(BackupError::ManifestNotFound) => {
                return if BackupServiceClient::get_remote_manifest_hash()
                    .await?
                    .is_some()
                {
                    Err(BackupError::RemoteAheadStaleError)
                } else {
                    Ok(Vec::new())
                };
            }
            result => result?,
        };

        let files = manifest
            .files
            .iter()
            .filter(|e| e.designator == designator)
            .map(|e| e.file_path.clone())
            .collect();

        Ok(files)
    }

    /// Applies file changes in order and syncs the backup if needed.
    ///
    /// Include all changed files, including recreated exports. Other files must
    /// still match their saved checksums. Keep files unchanged until this returns
    /// and serialize calls with other backup writes.
    ///
    /// The local manifest is saved after upload. A lost response or failed local
    /// save can leave the server ahead; resolve that state before retrying.
    ///
    /// # Errors
    /// See [`BackupError`].
    pub async fn sync_changes(
        &self,
        root_secret: &str,
        backup_keypair_public_key: String,
        changes: Vec<BackupFileChange>,
    ) -> Result<(), BackupError> {
        if changes.is_empty() {
            return Ok(());
        }
        let result = self
            .mutate_manifest_and_sync(root_secret, backup_keypair_public_key, changes)
            .await;
        Self::send_sync_event(&result).await;
        result
    }

    /// Adds or refreshes a file and syncs the backup when its manifest entry changes.
    ///
    /// # Errors
    /// Returns an error if the remote backup is ahead or the file cannot be backed up.
    pub async fn store_file(
        &self,
        designator: BackupFileDesignator,
        file_path: String,
        root_secret: &str,
        backup_keypair_public_key: String,
    ) -> Result<(), BackupError> {
        self.sync_changes(
            root_secret,
            backup_keypair_public_key,
            vec![BackupFileChange::Put {
                designator,
                path: file_path,
            }],
        )
        .await
    }

    /// Replaces a designator's files and syncs the backup when the manifest changes.
    ///
    /// # Errors
    /// Returns an error if the remote backup is ahead or the file cannot be backed up.
    pub async fn replace_all_files_for_designator(
        &self,
        designator: BackupFileDesignator,
        new_file_path: String,
        root_secret: &str,
        backup_keypair_public_key: String,
    ) -> Result<(), BackupError> {
        self.sync_changes(
            root_secret,
            backup_keypair_public_key,
            vec![BackupFileChange::ReplaceFiles {
                designator,
                paths: vec![new_file_path],
            }],
        )
        .await
    }

    /// Removes a file from the manifest and syncs the backup.
    ///
    /// # Errors
    /// Returns an error if the file is not registered, the remote backup is ahead,
    /// or the remaining files cannot be backed up.
    pub async fn remove_file(
        &self,
        file_path: String,
        root_secret: &str,
        backup_keypair_public_key: String,
    ) -> Result<(), BackupError> {
        self.sync_changes(
            root_secret,
            backup_keypair_public_key,
            vec![BackupFileChange::Remove { path: file_path }],
        )
        .await
    }
}

/// Internal methods for the `ManifestManager` (not exposed to foreign code).
impl ManifestManager {
    /// Normalizes an input path by stripping any leading "./" or "/" segments.
    /// This is tolerant to multiple occurrences (e.g., "././path" or "///path").
    fn normalize_input_path(path: &str) -> &str {
        let mut p = path;
        loop {
            if let Some(rest) = p.strip_prefix("./") {
                p = rest;
                continue;
            }
            if let Some(rest) = p.strip_prefix('/') {
                p = rest;
                continue;
            }
            break;
        }
        p
    }
    /// Thepath to the global manifest file
    const GLOBAL_MANIFEST_FILE: &str = "manifest.json";

    /// Test-only constructor allowing a custom filesystem prefix to isolate tests.
    #[cfg(test)]
    #[must_use]
    pub fn new_with_prefix(prefix: &str) -> Self {
        Self {
            file_system: ScopedFileSystem::new(prefix),
        }
    }

    /// Gated manifest read that ensures local is not stale vs remote.
    ///
    /// When the account has no remote backup, the local manifest is authoritative for
    /// contents, but the returned hash is the default (empty) manifest hash: with no
    /// remote head, that is the parent the next sync must declare.
    ///
    /// # Errors
    /// Returns an error if the remote hash does not match local or if network/IO errors occur.
    pub async fn load_manifest_gated(
        &self,
    ) -> Result<(V0BackupManifest, [u8; 32]), BackupError> {
        let (manifest, local_hash) = self.read_manifest()?;
        let Some(remote_hash) = BackupServiceClient::get_remote_manifest_hash().await?
        else {
            let BackupManifest::V0(manifest) = manifest;
            return Ok((manifest, BackupManifest::default().to_hash()?));
        };
        if remote_hash != local_hash {
            return Err(BackupError::RemoteAheadStaleError);
        }
        let BackupManifest::V0(manifest) = manifest;
        Ok((manifest, local_hash))
    }

    /// Writes the updated manifest to disk.
    ///
    /// # Errors
    /// Returns an error if the manifest cannot be serialized or written.
    pub fn write_manifest(&self, manifest: &BackupManifest) -> Result<(), BackupError> {
        let serialized =
            serde_json::to_vec(manifest).context("serialize BackupManifest")?;
        let BackupManifest::V0(manifest) = manifest;

        crate::info!(
            "Writing manifest file with files: {}",
            manifest
                .files
                .iter()
                .map(|f| f.designator.to_string())
                .collect::<Vec<String>>()
                .join(", "),
        );

        self.file_system
            .write_file(Self::GLOBAL_MANIFEST_FILE, &serialized)
            .context("write manifest.json")?;
        Ok(())
    }

    /// Builds unsealed backup files from the global manifest by reading and checksumming the files.
    /// Validates presence and recomputes checksum to ensure manifest correctness.
    ///
    /// # Errors
    /// Returns an error if the files cannot be read or checksums do not match.
    pub fn build_unsealed_backup_files_from_manifest(
        &self,
        manifest: &V0BackupManifest,
    ) -> Result<Vec<V0BackupFile>, BackupError> {
        let mut files = Vec::with_capacity(manifest.files.len());
        // Use the global filesystem (no prefixing) to read file contents.
        let fs = unscoped_filesystem();
        for entry in &manifest.files {
            let rel = Self::normalize_input_path(&entry.file_path);
            let data = fs.read_file(rel).map_err(|error| {
                Self::log_file_read_failure(
                    &entry.designator,
                    rel,
                    "build_backup",
                    &error,
                );
                BackupError::InvalidFileForBackup(format!(
                    "Failed to load file from {:?}: {error}",
                    entry.designator
                ))
            })?;

            // Validate checksum matches manifest
            let computed_checksum = blake3::hash(&data);
            let expected_checksum: [u8; 32] = hex::decode(&entry.checksum_hex)
                .map_err(|_| {
                    crate::critical!(
                        designator = entry.designator,
                        "Unable to decode checksum hex for file. Manifest entry is invalid."
                    );
                    BackupError::InvalidFileForBackup(format!(
                        "Invalid checksum encoding for designator: {}",
                        entry.designator
                    ))
                })?
                .try_into()
                .map_err(|_| {
                    crate::critical!(
                        designator = entry.designator,
                        "Decoded checksum has invalid length for file. Manifest entry is invalid."
                    );
                    BackupError::InvalidFileForBackup(format!(
                        "Invalid checksum length for designator: {}",
                        entry.designator
                    ))
                })?;

            if computed_checksum != expected_checksum {
                crate::critical!(
                    designator = entry.designator,
                    "Checksum for file does not match the manifest entry"
                );
                return Err(BackupError::InvalidChecksumError {
                    designator: entry.designator.to_string(),
                });
            }

            files.push(V0BackupFile {
                data,
                checksum: computed_checksum.into(),
                path: rel.to_string(),
                designator: entry.designator.clone(),
            });
        }
        Ok(files)
    }

    /// Deletes the global manifest file. This is useful when the backup is deleted.
    ///
    /// # Errors
    /// Returns an error if the manifest file cannot be deleted.
    pub fn danger_delete_manifest(&self) -> Result<(), BackupError> {
        self.file_system.delete_file(Self::GLOBAL_MANIFEST_FILE)?;
        Ok(())
    }

    /// Reads the global manifest from disk.
    ///
    /// # Errors
    /// Returns an error if the manifest file is missing or cannot be parsed.
    pub(crate) fn read_manifest(
        &self,
    ) -> Result<(BackupManifest, [u8; 32]), BackupError> {
        let result = self.file_system.read_file(Self::GLOBAL_MANIFEST_FILE);
        match result {
            Ok(bytes) => {
                let manifest: BackupManifest =
                    serde_json::from_slice(&bytes).context("parse BackupManifest")?;
                let checksum = manifest.to_hash()?;
                Ok((manifest, checksum))
            }
            Err(FileSystemError::FileDoesNotExist) => {
                Err(BackupError::ManifestNotFound)
            }
            Err(e) => {
                let err = anyhow::Error::from(e).context("read manifest.json");
                Err(BackupError::from(err))
            }
        }
    }

    /// Computes both checksum hex and size (bytes) for a given file path using the raw filesystem.
    fn checksum_and_size_for_file(
        designator: &BackupFileDesignator,
        file_path: &str,
    ) -> Result<(String, u64), BackupError> {
        let fs = unscoped_filesystem();
        let normalized = Self::normalize_input_path(file_path);
        fs.calculate_checksum_and_size(normalized)
            .map(|(checksum, size)| (hex::encode(checksum), size))
            .map_err(|error| {
                Self::log_file_read_failure(
                    designator,
                    normalized,
                    "checksum_for_manifest",
                    &error,
                );
                BackupError::InvalidFileForBackup(format!(
                    "Failed to load file: {error}"
                ))
            })
    }

    async fn mutate_manifest_and_sync(
        &self,
        root_secret: &str,
        backup_keypair_public_key: String,
        changes: Vec<BackupFileChange>,
    ) -> Result<(), BackupError> {
        let root = RootKey::from_json(root_secret).map_err(|_| {
            BackupError::InvalidRootSecretError(
                "invalid root secret for backup sync".to_string(),
            )
        })?;
        let pk_bytes = hex::decode(backup_keypair_public_key)
            .map_err(|_| BackupError::DecodeBackupKeypairError)?;
        let pk = PublicKey::from_slice(&pk_bytes)
            .map_err(|_| BackupError::DecodeBackupKeypairError)?;
        let (manifest, remote_hash) = self.load_manifest_gated().await?;
        let mut manifest = BackupManifest::V0(manifest);
        let original_hash = manifest.to_hash()?;
        let BackupManifest::V0(contents) = &mut manifest;
        Self::apply_changes(contents, changes)?;
        let new_hash = manifest.to_hash()?;
        if original_hash == new_hash && remote_hash == new_hash {
            return Ok(());
        }

        self.upload_and_save_manifest(root, &pk, &manifest, remote_hash, new_hash)
            .await
    }

    pub(crate) async fn upload_and_save_manifest(
        &self,
        root: RootKey,
        pk: &PublicKey,
        manifest: &BackupManifest,
        parent_hash: [u8; 32],
        new_hash: [u8; 32],
    ) -> Result<(), BackupError> {
        let BackupManifest::V0(contents) = manifest;
        let files = self.build_unsealed_backup_files_from_manifest(contents)?;
        let unsealed_backup = V0Backup::new(root, files).to_bytes()?;
        let sealed_backup =
            BackupManager::seal_backup_with_public_key(&unsealed_backup, pk)?;

        BackupServiceClient::sync(
            hex::encode(parent_hash),
            hex::encode(new_hash),
            sealed_backup,
        )
        .await?;

        self.write_manifest(manifest)?;
        if let Err(error) = ClientEventsReporter::new().sync_base_report_with_manifest()
        {
            crate::warn!(
                error_message = error,
                "Failed to refresh backup report after sync"
            );
        }
        Ok(())
    }

    fn apply_changes(
        manifest: &mut V0BackupManifest,
        changes: Vec<BackupFileChange>,
    ) -> Result<(), BackupError> {
        for change in changes {
            match change {
                BackupFileChange::Put { designator, path } => {
                    Self::put_file(manifest, designator, &path)?;
                }
                BackupFileChange::Remove { path } => {
                    let path = Self::normalize_input_path(&path);
                    let before = manifest.files.len();
                    manifest.files.retain(|entry| entry.file_path != path);
                    if manifest.files.len() == before {
                        return Err(BackupError::InvalidFileForBackup(format!(
                            "File not found in manifest: {}",
                            path.get(..14).unwrap_or(path)
                        )));
                    }
                }
                BackupFileChange::RemoveIfChecksumMatches {
                    designator,
                    path,
                    checksum_hex,
                } => {
                    let path = Self::normalize_input_path(&path);
                    let Some(index) = manifest
                        .files
                        .iter()
                        .position(|entry| entry.file_path == path)
                    else {
                        Self::log_conditional_removal(
                            &designator,
                            path,
                            "entry_missing",
                            LogLevel::Debug,
                        );
                        continue;
                    };
                    let entry = &manifest.files[index];
                    let designator_matches = entry.designator == designator;
                    let checksum_matches =
                        entry.checksum_hex.eq_ignore_ascii_case(&checksum_hex);
                    let (outcome, level) = match (designator_matches, checksum_matches)
                    {
                        (false, _) => ("designator_mismatch", LogLevel::Warn),
                        (true, false) => ("checksum_mismatch", LogLevel::Warn),
                        (true, true) => ("matched", LogLevel::Debug),
                    };
                    Self::log_conditional_removal(&designator, path, outcome, level);
                    if !designator_matches || !checksum_matches {
                        return Err(BackupError::InvalidFileForBackup(
                            "Backup entry changed before conditional removal"
                                .to_string(),
                        ));
                    }
                    manifest.files.remove(index);
                }
                BackupFileChange::ReplaceFiles { designator, paths } => {
                    manifest
                        .files
                        .retain(|entry| entry.designator != designator);
                    for path in paths {
                        Self::put_file(manifest, designator.clone(), &path)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn log_conditional_removal(
        designator: &BackupFileDesignator,
        path: &str,
        outcome: &str,
        level: LogLevel,
    ) {
        log_message_with_attributes(
            level,
            format_args!("Evaluated conditional removal of backup entry"),
            || {
                let mut attributes = Self::file_log_attributes(designator, path);
                attributes.insert(
                    "conditional_removal_outcome".to_owned(),
                    outcome.to_owned(),
                );
                attributes
            },
        );
    }

    fn log_file_read_failure(
        designator: &BackupFileDesignator,
        path: &str,
        operation: &str,
        error: &FileSystemError,
    ) {
        let failure = match error {
            FileSystemError::FileDoesNotExist => "not_found",
            FileSystemError::IoFailure(_) => "io_error",
            FileSystemError::NotInitialized => "not_initialized",
            FileSystemError::InvalidPath(_) => "invalid_path",
        };
        log_message_with_attributes(
            LogLevel::Error,
            format_args!("Failed to load file for backup"),
            || {
                let mut attributes = Self::file_log_attributes(designator, path);
                attributes.insert("operation".to_owned(), operation.to_owned());
                attributes.insert("file_read_failure".to_owned(), failure.to_owned());
                // Filesystem read errors use path-free OS errors and fixed validation messages.
                attributes.insert("error_message".to_owned(), error.to_string());
                attributes
            },
        );
    }

    fn file_log_attributes(
        designator: &BackupFileDesignator,
        path: &str,
    ) -> HashMap<String, String> {
        let mut attributes =
            HashMap::from([("designator".to_owned(), designator.to_string())]);
        if *designator == BackupFileDesignator::FacePkg {
            let (storage_layout, package_version) = Self::face_pcp_log_fields(path);
            attributes.insert("storage_layout".to_owned(), storage_layout.to_owned());
            attributes.insert("package_version".to_owned(), package_version);
        }
        attributes
    }

    fn face_pcp_log_fields(path: &str) -> (&'static str, String) {
        let mut components = path.splitn(4, '/');
        let (storage_layout, file_name) = match (
            components.next(),
            components.next(),
            components.next(),
            components.next(),
        ) {
            (Some("face_pcp"), Some(file_name), None, None) => ("legacy", file_name),
            (Some(directory), Some("face_pcp"), Some(file_name), None)
                if directory.strip_prefix("face-id-v1-").is_some_and(|suffix| {
                    suffix.len() == 64
                        && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
                }) =>
            {
                ("identity_scoped", file_name)
            }
            _ => return ("unknown", "unknown".to_owned()),
        };
        let package_version = file_name
            .strip_prefix("face-pcp-v")
            .and_then(|version| version.strip_suffix(".tar.gz"))
            .and_then(|version| version.parse::<u32>().ok())
            .map_or_else(|| "unknown".to_owned(), |version| version.to_string());
        (storage_layout, package_version)
    }

    fn put_file(
        manifest: &mut V0BackupManifest,
        designator: BackupFileDesignator,
        path: &str,
    ) -> Result<(), BackupError> {
        let path = Self::normalize_input_path(path);
        let (checksum_hex, _) = Self::checksum_and_size_for_file(&designator, path)?;
        manifest.files.retain(|entry| entry.file_path != path);
        manifest.files.push(V0BackupManifestEntry {
            designator,
            file_path: path.to_string(),
            checksum_hex,
        });
        Ok(())
    }

    pub(crate) async fn send_sync_event(result: &Result<(), BackupError>) {
        if let Err(e) = ClientEventsReporter::new()
            .send_event(
                BackupReportEventKind::Sync,
                result.is_ok(),
                result.as_ref().err().map(std::string::ToString::to_string),
                Utc::now().to_rfc3339(),
                false,
            )
            .await
        {
            crate::warn!("[ClientEvents] failed to send Sync event: {e:?}");
        }
    }
}

impl Default for ManifestManager {
    fn default() -> Self {
        Self::new()
    }
}

/// A change applied by [`ManifestManager::sync_changes`].
#[derive(Debug, Clone, uniffi::Enum)]
pub enum BackupFileChange {
    /// Adds or refreshes a file from its current contents.
    Put {
        /// File category.
        designator: BackupFileDesignator,
        /// Path relative to the app filesystem.
        path: String,
    },
    /// Removes a file. Fails if it is not registered.
    Remove {
        /// Registered path.
        path: String,
    },
    /// Removes only the entry with the expected designator and recorded BLAKE3 checksum.
    /// Missing entries are a retry-safe no-op; a mismatch rejects the whole batch.
    /// The local file need not exist. Path normalization and matching follow `Remove`.
    RemoveIfChecksumMatches {
        /// Expected file category.
        designator: BackupFileDesignator,
        /// Registered path.
        path: String,
        /// Expected BLAKE3 checksum recorded in the manifest.
        checksum_hex: String,
    },
    /// Replaces all files for a designator.
    ReplaceFiles {
        /// File category to replace.
        designator: BackupFileDesignator,
        /// Paths relative to the app filesystem. Empty removes all files for the designator.
        paths: Vec<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::filesystem::init_test_filesystem;
    use crate::primitives::logger::{tests::global_capture, LogContext};
    use serial_test::serial;

    fn mk_entry(
        designator: crate::backup::BackupFileDesignator,
        path: &str,
        data: &[u8],
    ) -> V0BackupManifestEntry {
        V0BackupManifestEntry {
            designator,
            file_path: path.to_string(),
            checksum_hex: hex::encode(blake3::hash(data).as_bytes()),
        }
    }

    #[test]
    fn face_pcp_log_fields_include_only_layout_and_version() {
        let scoped =
            format!("face-id-v1-{}/face_pcp/face-pcp-v2.tar.gz", "ab".repeat(32));
        assert_eq!(
            ManifestManager::face_pcp_log_fields(&scoped),
            ("identity_scoped", "2".to_owned())
        );
        assert_eq!(
            ManifestManager::face_pcp_log_fields("face_pcp/face-pcp-v1.tar.gz"),
            ("legacy", "1".to_owned())
        );
        assert_eq!(
            ManifestManager::face_pcp_log_fields("face_pcp/unrecognized.tar.gz"),
            ("legacy", "unknown".to_owned())
        );
        assert_eq!(
            ManifestManager::face_pcp_log_fields(
                "arbitrary-directory/face_pcp/face-pcp-v2.tar.gz"
            ),
            ("unknown", "unknown".to_owned())
        );
    }

    #[test]
    fn manifest_file_log_attributes_only_include_layout_for_face_pcp() {
        use BackupFileDesignator as D;
        let path =
            format!("face-id-v1-{}/face_pcp/face-pcp-v2.tar.gz", "ab".repeat(32));
        assert_eq!(
            ManifestManager::file_log_attributes(&D::FacePkg, &path),
            HashMap::from([
                ("designator".to_owned(), "face_pkg".to_owned()),
                ("storage_layout".to_owned(), "identity_scoped".to_owned()),
                ("package_version".to_owned(), "2".to_owned()),
            ])
        );
        for designator in [
            D::OrbPkg,
            D::DocumentPkg,
            D::CredentialVault,
            D::AnonymizedThirdPartyAnalytics,
        ] {
            assert_eq!(
                ManifestManager::file_log_attributes(&designator, &path),
                HashMap::from([("designator".to_owned(), designator.to_string())])
            );
        }
    }

    #[test]
    #[serial]
    fn conditional_removal_logs_outcomes_and_severity() {
        let logger = global_capture();
        let path = "face_pcp/face-pcp-v1.tar.gz";
        let entry = mk_entry(BackupFileDesignator::FacePkg, path, b"legacy");
        let checksum_hex = entry.checksum_hex.clone();
        let wrong_designator = mk_entry(BackupFileDesignator::OrbPkg, path, b"legacy");
        let wrong_checksum = mk_entry(BackupFileDesignator::FacePkg, path, b"other");

        for (outcome, existing, rejected) in [
            ("entry_missing", None, false),
            ("designator_mismatch", Some(wrong_designator), true),
            ("checksum_mismatch", Some(wrong_checksum), true),
            ("matched", Some(entry), false),
        ] {
            let _context = LogContext::new(outcome);
            let mut manifest = V0BackupManifest {
                files: existing.into_iter().collect(),
            };
            let result = ManifestManager::apply_changes(
                &mut manifest,
                vec![BackupFileChange::RemoveIfChecksumMatches {
                    designator: BackupFileDesignator::FacePkg,
                    path: path.to_owned(),
                    checksum_hex: checksum_hex.clone(),
                }],
            );
            assert_eq!(result.is_err(), rejected, "{outcome}");
            let (level, _, attributes) = logger.record(outcome);
            assert!(
                matches!(
                    (level, rejected),
                    (LogLevel::Warn, true) | (LogLevel::Debug, false)
                ),
                "wrong log level for {outcome}"
            );
            assert_eq!(attributes["conditional_removal_outcome"], outcome);
        }
    }

    #[test]
    #[serial]
    fn checksum_for_missing_file_logs_not_found() {
        init_test_filesystem();
        let logger = global_capture();
        let _context = LogContext::new("checksum_for_missing_file_logs_not_found");

        let result = ManifestManager::checksum_and_size_for_file(
            &BackupFileDesignator::CredentialVault,
            "manifest_log_test/missing.bin",
        );
        assert!(matches!(result, Err(BackupError::InvalidFileForBackup(_))));
        let (level, _, attributes) = logger.record(
            "[checksum_for_missing_file_logs_not_found] Failed to load file for backup",
        );
        assert!(matches!(level, LogLevel::Error));
        assert_eq!(attributes["designator"], "credential_vault");
        assert_eq!(attributes["operation"], "checksum_for_manifest");
        assert_eq!(attributes["file_read_failure"], "not_found");
    }

    #[test]
    #[serial]
    fn file_read_failure_logs_io_cause_without_path() {
        let logger = global_capture();
        let _context = LogContext::new("file_read_failure_logs_io_cause_without_path");
        let path = "credential_vault/private-file.bin";
        let error = FileSystemError::IoFailure(format!(
            "failed to open file: {}",
            std::io::Error::from(std::io::ErrorKind::PermissionDenied)
        ));

        ManifestManager::log_file_read_failure(
            &BackupFileDesignator::CredentialVault,
            path,
            "checksum_for_manifest",
            &error,
        );

        let (_, message, attributes) = logger.record(
            "[file_read_failure_logs_io_cause_without_path] Failed to load file for backup",
        );
        assert_eq!(attributes["file_read_failure"], "io_error");
        assert_eq!(attributes["error_message"], error.to_string());
        assert!(!message.contains(path));
        assert!(!attributes.values().any(|value| value.contains(path)));
    }

    #[test]
    fn test_digest_default_and_known_hash() {
        let manifest = BackupManifest::default();
        let digest = manifest.to_digest().unwrap();
        assert_eq!(digest, b"BEDROCK_MANIFEST\x00\x00\x00\x00\x00");
        let hash = manifest.to_hash().unwrap();
        assert_eq!(
            hex::encode(hash),
            "85c9d3437fbd13e892674f14603650fff5cb32db314d375722f39f84f501036f"
        );
        assert_eq!(
            BackupManifest::default_hash_hex(),
            "85c9d3437fbd13e892674f14603650fff5cb32db314d375722f39f84f501036f"
        );
    }

    #[test]
    fn test_order_independent_hashing() {
        use crate::backup::BackupFileDesignator as D;
        let e1 = mk_entry(D::OrbPkg, "a/file1.bin", b"DATA1");
        let e2 = mk_entry(D::DocumentPkg, "b/file2.bin", b"DATA2");
        let m1 = BackupManifest::V0(V0BackupManifest {
            files: vec![
                V0BackupManifestEntry {
                    designator: e1.designator.clone(),
                    file_path: e1.file_path.clone(),
                    checksum_hex: e1.checksum_hex.clone(),
                },
                V0BackupManifestEntry {
                    designator: e2.designator.clone(),
                    file_path: e2.file_path.clone(),
                    checksum_hex: e2.checksum_hex.clone(),
                },
            ],
        });
        let m2 = BackupManifest::V0(V0BackupManifest {
            files: vec![e2, e1],
        });
        assert_eq!(m1.to_hash().unwrap(), m2.to_hash().unwrap());
    }

    #[test]
    fn test_duplicate_paths_rejected_case_insensitive() {
        use crate::backup::BackupFileDesignator as D;
        let e1 = mk_entry(D::OrbPkg, "PCP/FILE.bin", b"DATA");
        let e2 = mk_entry(D::DocumentPkg, "pcp/file.BIN", b"DATA");
        let m = BackupManifest::V0(V0BackupManifest {
            files: vec![e1, e2],
        });
        let err = m.to_hash().expect_err("expected duplicate path error");
        assert!(err.to_string().to_lowercase().contains("duplicate"));
    }

    #[test]
    fn test_checksum_hex_must_be_valid_and_32_bytes() {
        use crate::backup::BackupFileDesignator as D;
        // invalid hex
        let e1 = V0BackupManifestEntry {
            designator: D::OrbPkg,
            file_path: "p.bin".into(),
            checksum_hex: "zz".into(),
        };
        let m = BackupManifest::V0(V0BackupManifest { files: vec![e1] });
        let err = m.to_hash().expect_err("expected invalid hex");
        assert!(err
            .to_string()
            .to_lowercase()
            .contains("invalid checksum encoding"));

        // wrong length (not 32 bytes)
        let e2 = V0BackupManifestEntry {
            designator: D::OrbPkg,
            file_path: "p.bin".into(),
            checksum_hex: hex::encode([0u8; 31]),
        };
        let m = BackupManifest::V0(V0BackupManifest { files: vec![e2] });
        let err = m.to_hash().expect_err("expected invalid length");
        assert!(err
            .to_string()
            .to_lowercase()
            .contains("invalid checksum length"));
    }

    #[test]
    fn test_hash_changes_when_entry_changes() {
        use crate::backup::BackupFileDesignator as D;
        let e1 = mk_entry(D::OrbPkg, "same.bin", b"A");
        let e2 = mk_entry(D::OrbPkg, "same.bin", b"B");
        // Different checksums but can't have dup paths; instead compare single-entry manifests
        let m1 = BackupManifest::V0(V0BackupManifest { files: vec![e1] });
        let m2 = BackupManifest::V0(V0BackupManifest { files: vec![e2] });
        assert_ne!(m1.to_hash().unwrap(), m2.to_hash().unwrap());
    }

    #[test]
    fn test_hash_stable_across_serialization_variations() {
        use crate::backup::BackupFileDesignator as D;
        // Manifest with two files; serialize and deserialize shouldn't affect hash
        let orig = BackupManifest::V0(V0BackupManifest {
            files: vec![
                mk_entry(D::OrbPkg, "x.bin", b"X"),
                mk_entry(D::DocumentPkg, "y.bin", b"Y"),
            ],
        });
        let h0 = orig.to_hash().unwrap();
        let json = serde_json::to_string_pretty(&orig).unwrap();
        let round: BackupManifest = serde_json::from_str(&json).unwrap();
        let h1 = round.to_hash().unwrap();
        assert_eq!(h0, h1);
    }

    #[test]
    fn test_unicode_paths_order_independent_hashing() {
        use crate::backup::BackupFileDesignator as D;
        // French, Turkish, Thai
        let entry_french = mk_entry(D::OrbPkg, "pcp/résumé.bin", b"FR");
        let entry_turkish = mk_entry(D::DocumentPkg, "docs/İstanbul-şğü.bin", b"TR");
        let entry_thai = mk_entry(D::DocumentPkg, "docs/ไทย/บีน.bin", b"TH");

        let m1 = BackupManifest::V0(V0BackupManifest {
            files: vec![
                V0BackupManifestEntry {
                    designator: entry_french.designator.clone(),
                    file_path: entry_french.file_path.clone(),
                    checksum_hex: entry_french.checksum_hex.clone(),
                },
                V0BackupManifestEntry {
                    designator: entry_turkish.designator.clone(),
                    file_path: entry_turkish.file_path.clone(),
                    checksum_hex: entry_turkish.checksum_hex.clone(),
                },
                V0BackupManifestEntry {
                    designator: entry_thai.designator.clone(),
                    file_path: entry_thai.file_path.clone(),
                    checksum_hex: entry_thai.checksum_hex.clone(),
                },
            ],
        });
        let m2 = BackupManifest::V0(V0BackupManifest {
            files: vec![entry_thai, entry_turkish, entry_french],
        });
        assert_eq!(m1.to_hash().unwrap(), m2.to_hash().unwrap());
    }

    #[test]
    fn test_unicode_duplicate_paths_rejected_case_insensitive() {
        use crate::backup::BackupFileDesignator as D;
        // The uppercase path lowercases to the same as the lowercase path (accents included)
        let e1 = mk_entry(D::OrbPkg, "docs/résumé.bin", b"X");
        let e2 = mk_entry(D::OrbPkg, "DOCS/RÉSUMÉ.BIN", b"X");
        let m = BackupManifest::V0(V0BackupManifest {
            files: vec![e1, e2],
        });
        let err = m.to_hash().expect_err("expected duplicate path error");
        assert!(err.to_string().to_lowercase().contains("duplicate"));
    }
}
