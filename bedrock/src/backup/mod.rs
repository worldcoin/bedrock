//! World App's "Backup & Recovery" (client-side primitives).
//!
//! This module owns the backup file format, manifest computation, sealing/unsealing,
//! and the Turnkey stamping helpers shared across iOS and Android.
//!
//! For the architecture, factor model, flows, and threat model, see the central docs:
//! <https://docs.toolsforhumanity.com/world-app/backup>.

mod backup_format;
mod backup_service;
mod client_events;
mod flows;
mod manifest;
mod service_client;
mod turnkey;

#[cfg(test)]
mod test;

pub use backup_service::{
    BackupEncryptionKey, BackupFactor, BackupFactorKind, BackupMetadata,
    BackupOidcAccount,
};
pub use flows::RemoveFactorOutcome;

use base64::Engine;
use bedrock_macros::bedrock_export;
pub use client_events::{
    BackupReportEncryptionKeyKind, BackupReportEventKind, BackupReportMainFactor,
    BaseReport, ClientEventsError, ClientEventsReporter,
};
use k256::ecdsa::{signature::Signer, Signature, SigningKey};
pub use manifest::{BackupFileChange, ManifestManager};
use siegel_uniffi::SiegelSession;
use std::sync::Arc;

use crate::backup::backup_format::v0::{
    V0Backup, V0BackupFile, V0BackupManifest, V0BackupManifestEntry,
};
use crate::backup::backup_format::BackupFormat;
use crate::backup::client_events::BackupReportInput;
use crate::backup::manifest::BackupManifest;
use crate::primitives::filesystem::{
    unscoped_filesystem, FileSystemError, ScopedFileSystem,
};
use crate::root_key::RootKey;
use base64::engine::general_purpose::STANDARD;
use crypto_box::SecretKey;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::str::FromStr;

use once_cell::sync::OnceCell;

use crate::backup::backup_service::BackupServiceClient;
use crate::backup::flows::{BackupFlow, DeleteBackup, FlowContext, RemoveFactor};
use crate::backup::turnkey::{TurnkeyApiClient, TurnkeyApiError};
use crate::primitives::config::get_config;
use crate::primitives::{KeypairSignerError, P256Signer};

/// Tools for storing, retrieving, encrypting and decrypting backup data.
///
/// Unsealed backups are raw bytes with the `RootKey` and files.
///
/// Unsealed backups becomes sealed backups when they are encrypted with "a backup keypair".
/// Backup keypair is a keypair that is used to encryp  t the raw backup data and generated
/// during the backup creation.
///
/// Backup keypair itself is encrypted with "a factor secret" to create "encrypted backup keypair".
/// The factor secret is a key that the end user's device / cloud stores or recovers. For example,
/// the factor secret could be a passkey PRF, or a random key that is stored in the iCloud Keychain,
/// or a key that's stored in Turnkey.
///
/// "Encrypted backup keypair" is stored alongside the sealed backup data. Both are needed to
/// decrypt the backup.
///
/// Documentation: <https://docs.toolsforhumanity.com/world-app/backup>
#[derive(uniffi::Object, Debug, Default)]
pub struct BackupManager {
    /// Backup-service client
    backup_service: OnceCell<BackupServiceClient>,
}

#[bedrock_export]
impl BackupManager {
    #[uniffi::constructor]
    #[must_use]
    /// Constructs a new `BackupManager` instance.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a sealed backup with metadata for a new user with a factor secret. Since it's a new user,
    /// the backup won't contain PCP data yet.
    ///
    /// * `root_secret` - is the root secret seed of the wallet that is used to derive the wallet,
    ///   World ID identity and PCP encryption keys. Hex encoded for V0 and JSON encoded for V1.
    /// * `factor_secret` - is a factor secret that is used to encrypt the backup keypair. Hex encoded.
    ///   It could be coming from the passkey PRF, or a random key that's stored in the iCloud
    ///   keychain or Turnkey.
    /// * `factor_type` - is the type of factor that was used to encrypt the backup keypair. It should mark what
    ///   kind of key `factor_secret` is.
    ///
    /// # Errors
    /// * `BackupError::DecodeFactorSecretError` - if the factor secret is invalid, e.g. not hex encoded.
    /// * `BackupError::InvalidFactorSecretLengthError` - if the factor secret is not 32 bytes.
    /// * `BackupError::EncryptBackupError` - if the backup keypair cannot be created or the backup cannot be
    ///   encrypted.
    pub fn create_sealed_backup_for_new_user(
        &self,
        root_secret: &str,
        factor_secret: String,
        factor_type: FactorType,
    ) -> Result<CreatedBackup, BackupError> {
        crate::info!(
            "Creating sealed backup for new user with factor: {factor_type:?}"
        );

        // 1: Decode the root secret from multiple formats
        // TODO: Migrate to Siegel
        let root_key = RootKey::from_json(root_secret).map_err(|_| {
            BackupError::InvalidRootSecretError(format!(
                "attempting to add an invalid secret to a new backup: {}",
                root_secret.chars().next().unwrap_or_default() == '{'
            ))
        })?;
        let backup_account_id = Self::backup_account(&root_key)?.id;

        // 2.1: Decode factor secret from hex
        let factor_secret_bytes = hex::decode(factor_secret)
            .map_err(|_| BackupError::DecodeFactorSecretError)?;

        // 2.2: Check that the factor secret is 32 bytes
        if factor_secret_bytes.len() != 32 {
            return Err(BackupError::InvalidFactorSecretLengthError);
        }

        // 2.3: Build a crypto_box SecretKey from factor secret
        // NOTE: SecretKey will get zeroized on drop.
        let factor_secret_key = SecretKey::from_slice(&factor_secret_bytes)
            .map_err(|_| BackupError::DecodeFactorSecretError)?;

        // 3: Build the unsealed backup
        let unsealed_backup = BackupFormat::new_v0(V0Backup::new(root_key, vec![]));
        let unsealed_backup = unsealed_backup.to_bytes()?;

        // 4.1: Create a backup encryption keypair
        // NOTE: Underlying secret key will get zeroized on drop.
        let backup_secret_key = SecretKey::generate(&mut rand::thread_rng());

        // 4.2: Encrypt the backup with the backup encryption public key to create the sealed backup
        let sealed_backup = Self::seal_backup_with_public_key(
            &unsealed_backup,
            &backup_secret_key.public_key(),
        )?;

        // 5: Encrypt the backup keypair with the factor secret
        // NOTE: We're using `.public_key()`, because `crypto_box` only exposes a keypair primitive,
        // but a symmetric would've sufficed here. However, reducing the amount of crypto primitives
        // reduces the attack surface.
        let encrypted_backup_keypair = factor_secret_key
            .public_key()
            .seal(&mut rand::thread_rng(), &backup_secret_key.to_bytes())
            .map_err(|_| BackupError::EncryptBackupError)?;

        // 5.1: Initialize and persist the initial manifest (empty files set) and compute its hash
        let manifest = BackupManifest::default();
        let manifest_hash_hex = hex::encode(manifest.to_hash()?);

        let manifest_manager = ManifestManager::new();
        manifest_manager.write_manifest(&manifest)?;

        // Keep the base report in sync with the freshly initialized (empty) manifest.
        // This ensures we don't keep stale designators (e.g., `orb_pkg`) from a previous state.
        if let Err(e) = ClientEventsReporter::new().sync_base_report_with_manifest() {
            crate::warn!(
                "[ClientEvents] failed to refresh backup report after manifest init: {e:?}"
            );
        }

        // 6: Prepare the result
        let result = CreatedBackup {
            sealed_backup_data: sealed_backup,
            encrypted_backup_keypair: hex::encode(encrypted_backup_keypair),
            backup_keypair_public_key: hex::encode(
                backup_secret_key.public_key().as_bytes(),
            ),
            manifest_hash: manifest_hash_hex,
            backup_account_id,
        };

        Ok(result)
    }

    /// Decrypts the sealed backup using the factor secret and the encrypted backup keypair. It then unpacks the backup
    /// directly into the file system.
    ///
    /// * `sealed_backup_data` - is the sealed backup data that was created during sign up. The data is
    ///   encrypted with the backup keypair public key.
    /// * `encrypted_backup_keypair` - is the backup keypair that was encrypted with the factor secret.
    ///   Hex encoded.
    /// * `factor_secret` - is the factor secret that was used to encrypt the backup keypair. Hex encoded.
    /// * `factor_type` - is the type of factor that was used to encrypt the backup keypair.
    ///   It should mark what kind of key `factor_secret` is.
    ///
    /// # Errors
    /// * `BackupError::DecodeFactorSecretError` - if the factor secret is invalid, e.g. not hex encoded.
    /// * `BackupError::InvalidFactorSecretLengthError` - if the factor secret is not 32 bytes.
    /// * `BackupError::DecodeBackupKeypairError` - if the encrypted backup keypair is invalid.
    /// * `BackupError::DecryptBackupKeypairError` - if the backup keypair cannot be decrypted.
    /// * `BackupError::DecryptBackupError` - if the sealed backup cannot be decrypted.
    /// * `BackupError::InvalidRootSecretError` - if the root secret in the backup is invalid.
    /// * `BackupError::VersionNotDetectedError` - if the backup version cannot be detected.
    /// * `BackupError::BackupTooLargeError` - if the backup decompresses past the size cap.
    /// * `BackupError::IoError` - if the backup cannot be read.
    ///
    /// Decrypts the sealed backup and unpacks it to the file system.
    ///
    /// # Errors
    /// Propagates decoding/decryption errors when inputs are malformed or do not match.
    pub fn decrypt_and_unpack_sealed_backup(
        &self,
        sealed_backup_data: &[u8],
        encrypted_backup_keypair: String,
        factor_secret: String,
        factor_type: FactorType,
    ) -> Result<DecryptedBackup, BackupError> {
        crate::info!("Decrypting sealed backup with factor: {factor_type:?}");

        let (unsealed_backup, backup_secret_key) = Self::decrypt_sealed_backup(
            sealed_backup_data,
            encrypted_backup_keypair,
            factor_secret,
        )?;

        crate::info!("Backup successfully decrypted, initiating unpacking.");

        Self::unpack_backup_to_filesystem(&unsealed_backup)?;

        crate::info!("Backup successfully unpacked to filesystem.");

        Self::decrypted_backup(&unsealed_backup, &backup_secret_key)
    }

    /// Like [`Self::decrypt_and_unpack_sealed_backup`], but restores only `designator`'s files
    /// and replaces only its entries in the local manifest. Other local files and entries are
    /// kept. Safe to retry: files are written before the manifest.
    ///
    /// * `sealed_backup_data` - is the sealed backup data, encrypted with the backup keypair public key.
    /// * `encrypted_backup_keypair` - is the backup keypair that was encrypted with the factor secret.
    ///   Hex encoded.
    /// * `factor_secret` - is the factor secret that was used to encrypt the backup keypair. Hex encoded.
    /// * `factor_type` - is the type of factor that was used to encrypt the backup keypair.
    /// * `designator` - is the kind of files to restore.
    ///
    /// # Errors
    /// * The decoding and decryption errors of [`Self::decrypt_and_unpack_sealed_backup`].
    /// * `BackupError::ManifestNotFound` - if there is no local manifest to merge into. Use
    ///   [`Self::decrypt_and_unpack_sealed_backup`] to restore a device without one.
    /// * `BackupError::InvalidFileForBackup` - if a restored path is unusable, duplicated, or
    ///   already belongs to another designator in the local manifest. Nothing is written.
    /// * `BackupError::IoError` - if the local manifest or a file cannot be read or written.
    pub async fn decrypt_and_unpack_sealed_backup_designator(
        &self,
        sealed_backup_data: Vec<u8>,
        encrypted_backup_keypair: String,
        factor_secret: String,
        factor_type: FactorType,
        designator: BackupFileDesignator,
    ) -> Result<DecryptedBackup, BackupError> {
        crate::info!(
            designator = designator,
            factor_type = format!("{factor_type:?}"),
            "Decrypting sealed backup to restore one designator"
        );

        let (unsealed_backup, backup_secret_key) = Self::decrypt_sealed_backup(
            &sealed_backup_data,
            encrypted_backup_keypair,
            factor_secret,
        )?;

        let decrypted = Self::decrypted_backup(&unsealed_backup, &backup_secret_key)?;
        let BackupFormat::V0(backup) = unsealed_backup;

        Self::unpack_designator_to_filesystem(
            backup,
            &designator,
            &backup_secret_key.public_key(),
        )
        .await?;

        Ok(decrypted)
    }

    /// Adds new factor by re-encrypting the backup keypair (not the backup itself!)
    /// with a new factor secret. (See BF-3 Adding a Main Faactor)
    ///
    /// * `encrypted_backup_key_with_existing_factor_secret` - is the backup keypair that was
    ///   encrypted with the existing factor secret. Hex encoded.
    /// * `existing_factor_secret` - is an existing factor secret that was used to encrypt the backup keypair. Hex encoded.
    ///   For example, it could be coming from the passkey PRF, or a random key that's
    ///   stored in the iCloud keychain or Turnkey.
    /// * `new_factor_secret` - is the new factor secret that will be used to encrypt the backup keypair. Hex encoded.
    ///   For example, if the main factor is PRF, this could be a random key that's
    ///   stored in the iCloud keychain or Turnkey.
    /// * `existing_factor_type` - is the type of factor that was used to encrypt the backup keypair.
    ///   It should mark what kind of key `existing_factor_secret` is.
    /// * `new_factor_type` - is the type of factor that will be used to encrypt the backup keypair.
    ///   It should mark what kind of key `new_factor_secret` is.
    ///
    /// # Errors
    /// * `BackupError::DecodeFactorSecretError` - if the factor secret is invalid, e.g. not hex encoded.
    /// * `BackupError::InvalidFactorSecretLengthError` - if the factor secret is not 32 bytes.
    /// * `BackupError::DecodeBackupKeypairError` - if the backup keypair is invalid.
    /// * `BackupError::DecryptBackupKeypairError` - if the backup keypair cannot be decrypted.
    /// * `BackupError::EncryptBackupError` - if the backup keypair cannot be encrypted.
    pub fn add_new_factor(
        &self,
        encrypted_backup_key_with_existing_factor_secret: String,
        existing_factor_secret: String,
        new_factor_secret: String,
        existing_factor_type: FactorType,
        new_factor_type: FactorType,
    ) -> Result<AddNewFactorResult, BackupError> {
        crate::info!("Creating new encrypted backup key: existing - {existing_factor_type:?}, new - {new_factor_type:?}");

        // 1: Decode the backup keypair that was encrypted with the existing factor secret
        let encrypted_backup_keypair_bytes =
            hex::decode(encrypted_backup_key_with_existing_factor_secret)
                .map_err(|_| BackupError::DecodeBackupKeypairError)?;

        // 2.1: Decode the existing factor secret from hex
        let existing_factor_secret_bytes = hex::decode(existing_factor_secret)
            .map_err(|_| BackupError::DecodeFactorSecretError)?;
        // 2.2: Check that the existing factor secret is 32 bytes
        if existing_factor_secret_bytes.len() != 32 {
            return Err(BackupError::InvalidFactorSecretLengthError);
        }
        // 2.3: Build a crypto_box SecretKey from the existing factor secret
        // NOTE: SecretKey will get zeroized on drop.
        let existing_factor_secret_key =
            SecretKey::from_slice(&existing_factor_secret_bytes)
                .map_err(|_| BackupError::DecodeFactorSecretError)?;

        // 3.1: Decode new factor secret from hex
        let new_factor_secret_bytes = hex::decode(new_factor_secret)
            .map_err(|_| BackupError::DecodeFactorSecretError)?;
        // 3.2: Check that the new factor secret is 32 bytes
        if new_factor_secret_bytes.len() != 32 {
            return Err(BackupError::InvalidFactorSecretLengthError);
        }
        // 3.3: Build a crypto_box SecretKey from new factor secret
        // NOTE: SecretKey will get zeroized on drop.
        let new_factor_secret_key = SecretKey::from_slice(&new_factor_secret_bytes)
            .map_err(|_| BackupError::DecodeFactorSecretError)?;

        // 4: Decrypt the backup keypair with the existing factor secret
        let backup_keypair_bytes = existing_factor_secret_key
            .unseal(&encrypted_backup_keypair_bytes)
            .map_err(|_| BackupError::DecryptBackupKeypairError)?;

        // 5: Re-encrypt the backup keypair with the new factor secret
        let encrypted_backup_keypair_with_new_factor = new_factor_secret_key
            .public_key()
            .seal(&mut rand::thread_rng(), &backup_keypair_bytes)
            .map_err(|_| BackupError::EncryptBackupError)?;

        // 6: Prepare the result
        let result = AddNewFactorResult {
            encrypted_backup_keypair_with_new_factor: hex::encode(
                encrypted_backup_keypair_with_new_factor,
            ),
        };

        Ok(result)
    }

    /// Signs the given challenge with the backup account key.
    ///
    /// This is used for the `/v1/reset` endpoint for when the user has lost access
    /// to all their factors but they still have access to their account. This allows
    /// for a remote reset of their backup.
    ///
    /// Returns the signature as a base64-encoded DER string.
    ///
    /// # Errors
    /// - `BackupError::InvalidRootSecretError` if the root secret is
    ///   malformed.
    /// - `BackupError::Generic` if key derivation fails.
    pub fn sign_with_backup_account_key(
        &self,
        root_secret: &str,
        challenge: &[u8],
    ) -> Result<String, BackupError> {
        let root_key = RootKey::from_json(root_secret).map_err(|_| {
            BackupError::InvalidRootSecretError(format!(
                "attempting to parse an invalid secret for `sign_with_backup_account_key`: {}",
                root_secret.chars().next().unwrap_or_default() == '{'
            ))
        })?;
        let key =
            root_key
                .derive_backup_account_key()
                .map_err(|_| BackupError::Generic {
                    error_message: "unexpected kdf failure".to_string(),
                })?;
        let signing_key = SigningKey::from(key);
        let sig: Signature = signing_key.sign(challenge);
        Ok(STANDARD.encode(sig.to_der()))
    }

    /// Returns the backup account public key and fully qualified id.
    ///
    /// # Errors
    /// * `BackupError::InvalidRootSecretError` - if the session is not valid UTF-8 or the
    ///   root secret cannot be parsed.
    /// * `BackupError::Generic` - if the Siegel session cannot be read or key derivation
    ///   fails.
    pub fn get_backup_account(
        &self,
        root_secret: Arc<SiegelSession>,
    ) -> Result<BackupAccount, BackupError> {
        Self::with_root_key(root_secret, Self::backup_account)
    }

    /// **Client Event Streams**. Set the base report attributes for event reports.
    pub fn set_backup_report_attributes(&self, input: BackupReportInput) {
        let client_events = ClientEventsReporter::new();
        match client_events.set_backup_report_attributes(input) {
            Ok(()) => {}
            Err(e) => {
                crate::error!("Failed to set backup report attributes: {e:?}");
            }
        }
    }

    /// Send a single event by merging with base report and posting to backend.
    ///
    /// Sends events to the REST API endpoint `/v1/backup/events` or `/public/v1/backup/events`.
    ///
    /// # Arguments
    ///
    /// * `kind` - The type of event being reported.
    /// * `success` - Whether the event was successful.
    /// * `error_message` - An optional error message if the event failed.
    /// * `timestamp_iso8601` - The current timestamp in ISO 8601 format.
    /// * `is_public` - Whether the event is being reported unauthenticated (because the user
    /// has not authenticated yet). This is used for log in failures.
    ///
    /// # Errors
    /// Returns an error if HTTP client is not initialized or network/serialization fails.
    pub async fn send_event(
        &self,
        kind: BackupReportEventKind,
        success: bool,
        error_message: Option<String>,
        timestamp_iso8601: String,
        is_public: bool,
    ) -> Result<(), BackupError> {
        if kind == BackupReportEventKind::Sync
            || kind == BackupReportEventKind::RemoveMainFactor
            || kind == BackupReportEventKind::Delete
        {
            return Err(BackupError::Generic {
                error_message: format!(
                    "{kind} events are automatically sent by Bedrock"
                ),
            });
        }

        let client_events = ClientEventsReporter::new();

        let result = client_events
            .send_event(kind, success, error_message, timestamp_iso8601, is_public)
            .await;

        match result {
            Ok(()) => Ok(()),
            Err(e) => {
                crate::error!("Failed to send backup event: {e:?}");
                Err(e.into())
            }
        }
    }

    /// Checks if the local backup is stale compared to the provided remote manifest hash.
    ///
    /// # Errors
    /// Returns an error if the remote manifest hash is invalid.
    ///
    /// # Returns
    /// Returns true if the local backup is stale, false otherwise.
    pub fn is_local_backup_stale(
        &self,
        remote_manifest_hash: &str,
    ) -> Result<bool, BackupError> {
        let remote_manifest_hash = hex::decode(remote_manifest_hash)
            .map_err(|_| BackupError::InvalidManifestHash)?;

        if remote_manifest_hash.len() != 32 {
            return Err(BackupError::InvalidManifestHash);
        }

        let manifest_manager = ManifestManager::new();
        let (_manifest, local_manifest_hash) = manifest_manager.read_manifest()?;
        if remote_manifest_hash == local_manifest_hash.to_vec() {
            return Ok(false);
        }
        Ok(true)
    }

    /// **For debugging purposes only**. Returns information on the local manifest.
    ///
    /// # Errors
    /// Returns an error if the manifest is not found or cannot be serialized.
    pub fn debug_get_local_manifest(&self) -> Result<ManifestDebug, BackupError> {
        let manifest_manager = ManifestManager::new();
        let (manifest, manifest_hash) = manifest_manager.read_manifest()?;
        let manifest_json =
            serde_json::to_string(&manifest).map_err(|_| BackupError::Generic {
                error_message: "error serializing manifest to JSON".to_string(),
            })?;

        Ok(ManifestDebug {
            manifest_json,
            manifest_hash: hex::encode(manifest_hash),
        })
    }

    /// Removes the main factor `factor_id` from the user's backup (BF-7) everywhere.
    ///
    /// # Important Considerations
    /// - If you're removing the last main factor, the backup will be destroyed instead, the
    ///   user MUST see an explicit prompt and approve.
    /// - If removing an OIDC Factor and it's **not the last** OIDC factor, a [`MainFactor`] is
    ///   needed. Passkey removal does not need Turnkey.
    /// - iCloud Keychain factors are not yet supported and return [`BackupOperationError::Unsupported`];
    ///   in any case they're currently not displayed in the UI and are getting deprecated.
    ///
    ///  # Native responsibilities
    /// - On [`RemoveFactorOutcome::BackupDeleted`] the caller MUST delete its stored
    ///   sync-factor keypair and refresh its "backup enabled" state.
    ///
    /// # Arguments
    /// - `sync_factor`: the sync-factor [`P256Signer`]; authenticates the backup
    ///   service calls and stamps the Turnkey sub-organization teardown.
    /// - `main_factor`: an optional main-factor [`P256Signer`]. Required to delete an
    ///   OAuth provider if it is **not** the last one.
    /// - `factor_id`: the id of the factor to remove.
    /// - `user_confirmed_backup_removal`: set only after the user has confirmed that
    ///   removing the last main factor will delete the entire backup.
    ///
    /// # Errors
    /// Returns [`BackupOperationError`]. Two variants are signals native clients must
    /// handle specifically rather than surfacing as a generic failure:
    /// [`BackupOperationError::WouldDeleteBackup`] (prompt for confirmation, then retry
    /// with `user_confirmed_backup_removal`) and [`BackupOperationError::NeedsReauth`]
    /// (run a passkey ceremony to obtain what the reason names, then retry).
    pub async fn remove_factor(
        &self,
        sync_factor: &P256Signer,
        main_factor: Option<Arc<P256Signer>>,
        factor_id: String,
        user_confirmed_backup_removal: bool,
        backup_id: String,
    ) -> Result<RemoveFactorOutcome, BackupOperationError> {
        let service = self.service()?;
        let turnkey = TurnkeyApiClient::new();
        let ctx = FlowContext {
            service,
            turnkey: &turnkey,
            sync_factor,
            main_factor: main_factor.as_deref(),
            backup_id: &backup_id,
        };
        let flow = RemoveFactor {
            factor_id,
            user_confirmed_backup_removal,
        };

        let result = flow.run(&ctx).await;

        if let Ok(RemoveFactorOutcome::FactorRemoved { metadata }) = &result {
            client_events::sync_report_with_metadata(metadata);
        }

        client_events::send_operation_event(
            BackupReportEventKind::RemoveMainFactor,
            &result,
        );

        let outcome = result?;

        if matches!(outcome, RemoveFactorOutcome::BackupDeleted) {
            Self::post_delete_backup("remove_factor");
        }
        Ok(outcome)
    }

    /// Deletes the user's entire backup (BF-8). Clears state with the backup-service
    /// (authoritative), then Turnkey (best-effort) and the local Bedrock state.
    ///
    /// # Usage
    /// Generally only used after full World App account deletion is requested. For
    /// business-as-usual operations, [`Self::remove_factor`] is used.
    ///
    /// # Native responsibilities
    /// 1. Delete the [`SyncFactor`] stored locally.
    ///
    /// # Errors
    /// Returns [`BackupOperationError`] for processing errors. May return
    /// [`BackupOperationError::NeedsReauth`] if the [`SyncFactor`] is no longer authorized.
    pub async fn delete_backup(
        &self,
        sync_factor: &P256Signer,
        backup_id: String,
    ) -> Result<(), BackupOperationError> {
        let service = self.service()?;
        let turnkey = TurnkeyApiClient::new();
        let ctx = FlowContext {
            service,
            turnkey: &turnkey,
            sync_factor,
            main_factor: None,
            backup_id: &backup_id,
        };

        let result = DeleteBackup.run(&ctx).await;
        client_events::send_operation_event(BackupReportEventKind::Delete, &result);
        result?;

        Self::post_delete_backup("delete_backup");
        Ok(())
    }

    /// Retrieves the user's current backup metadata.
    ///
    /// # Threading
    /// Performs network I/O; callers SHOULD invoke it off the main thread.
    ///
    /// # Errors
    /// Returns [`BackupOperationError`]; an `unauthorized_factor` rejection surfaces
    /// as [`BackupOperationError::NeedsReauth`].
    pub async fn retrieve_metadata(
        &self,
        sync_factor: &P256Signer,
        backup_id: String,
    ) -> Result<BackupMetadata, BackupOperationError> {
        self.service()?
            .retrieve_metadata(sync_factor, &backup_id)
            .await
    }
}

/// A **Sync Factor** signer, has only read permissions and specific delete permissions.
///
/// Reference: <https://docs.toolsforhumanity.com/world-app/backup/factors>
#[derive(Clone, Copy)]
pub struct SyncFactor<'a>(pub &'a P256Signer);

/// A **Main Factor** signer, has full write permissions.
///
/// Reference: <https://docs.toolsforhumanity.com/world-app/backup/factors>
#[derive(Clone, Copy)]
pub struct MainFactor<'a>(pub &'a P256Signer);

/// Debug information about the local manifest on disk.
#[derive(Debug, uniffi::Record)]
pub struct ManifestDebug {
    /// The stringified JSON representation of the manifest.
    pub manifest_json: String,
    /// The hash of the manifest.
    pub manifest_hash: String,
}

/// Internal helpers (not exported)
impl BackupManager {
    /// Clears the local state after a backup deletion: the manifest file and the
    /// backup base report.
    ///
    /// Infallible by design. Every caller reaches here only once the backup is gone
    /// remotely, so there is nothing left to abort.
    fn post_delete_backup(flow: &str) {
        crate::info!("Cleaning up backup system... Deleting manifest file after backup is disabled/deleted.");

        let manifest = match ManifestManager::new().danger_delete_manifest() {
            Ok(())
            | Err(BackupError::FileSystem(FileSystemError::FileDoesNotExist)) => Ok(()),
            Err(error) => Err(error),
        };

        let report = ClientEventsReporter::new().delete_base_report();

        if let Err(error) = manifest {
            crate::critical!(
                flow = flow,
                error_message = error,
                "post_delete_cleanup_failed (backup is deleted remotely; local manifest is stale)"
            );
        }
        if let Err(error) = report {
            crate::warn!(
                flow = flow,
                error_message = error,
                "post_delete_report_cleanup_failed (backup deleted remotely; base report stale)"
            );
        }
    }

    fn service(&self) -> Result<&BackupServiceClient, BackupOperationError> {
        self.backup_service.get_or_try_init(|| {
            let config = get_config().ok_or_else(|| {
                crate::error!("backup service aborted: Bedrock config not initialized");
                BackupOperationError::Generic {
                    error_message: "bedrock config not initialized".to_string(),
                }
            })?;
            BackupServiceClient::new(config.environment())
        })
    }

    /// Reads the root secret out of a one-shot Siegel session, parses it into a
    /// [`RootKey`], and hands it to `f`.
    fn with_root_key<T>(
        root_secret: Arc<SiegelSession>,
        f: impl FnOnce(&RootKey) -> Result<T, BackupError>,
    ) -> Result<T, BackupError> {
        let result = root_secret.read_once(|bytes| {
            let root_key = RootKey::from_slice(bytes).map_err(|_| {
                BackupError::InvalidRootSecretError(
                    "failed to parse root secret from siegel session".to_string(),
                )
            })?;
            f(&root_key)
        });

        // `read_once` already wiped the loaded secret; take ownership specifically so we
        // release the secure-memory session here rather than deferring to the caller.
        drop(root_secret);

        result.map_err(|e| BackupError::Generic {
            error_message: format!("siegel session read failed: {e}"),
        })?
    }

    /// Computes the backup account id and public key from the [`RootKey`].
    fn backup_account(root_key: &RootKey) -> Result<BackupAccount, BackupError> {
        let public_key = root_key.derive_public_backup_account_key().map_err(|e| {
            BackupError::Generic {
                error_message: format!(
                    "unexpected. deriving backup account public key: {e:?}"
                ),
            }
        })?;

        Ok(BackupAccount {
            id: format!("backup_account_{public_key}"),
            public_key,
        })
    }

    fn decrypt_sealed_backup(
        sealed_backup_data: &[u8],
        encrypted_backup_keypair: String,
        factor_secret: String,
    ) -> Result<(BackupFormat, SecretKey), BackupError> {
        if sealed_backup_data.is_empty() {
            return Err(BackupError::InvalidSealedBackupError);
        }

        let factor_secret_bytes = hex::decode(factor_secret)
            .map_err(|_| BackupError::DecodeFactorSecretError)?;

        if factor_secret_bytes.len() != 32 {
            return Err(BackupError::InvalidFactorSecretLengthError);
        }

        let factor_secret_key = SecretKey::from_slice(&factor_secret_bytes)
            .map_err(|_| BackupError::DecodeFactorSecretError)?;

        let encrypted_backup_keypair_bytes = hex::decode(encrypted_backup_keypair)
            .map_err(|_| BackupError::DecodeBackupKeypairError)?;

        let backup_keypair_bytes = factor_secret_key
            .unseal(&encrypted_backup_keypair_bytes)
            .map_err(|_| BackupError::DecryptBackupKeypairError)?;

        let backup_secret_key = SecretKey::from_slice(&backup_keypair_bytes)
            .map_err(|_| BackupError::DecodeBackupKeypairError)?;

        let unsealed_backup = backup_secret_key
            .unseal(sealed_backup_data)
            .map_err(|_| BackupError::DecryptBackupError)?;

        let unsealed_backup = BackupFormat::from_bytes(&unsealed_backup)?;

        Ok((unsealed_backup, backup_secret_key))
    }

    fn decrypted_backup(
        unsealed_backup: &BackupFormat,
        backup_secret_key: &SecretKey,
    ) -> Result<DecryptedBackup, BackupError> {
        let BackupFormat::V0(backup) = unsealed_backup;

        Ok(DecryptedBackup {
            root_key_json: backup.root_secret.danger_to_json().map_err(|_| {
                BackupError::Generic {
                    error_message: "unexpected. failed to serialize root secret"
                        .to_string(),
                }
            })?,
            backup_keypair_public_key: hex::encode(
                backup_secret_key.public_key().as_bytes(),
            ),
        })
    }

    fn unpack_backup_to_filesystem(
        unsealed_backup: &BackupFormat,
    ) -> Result<(), BackupError> {
        let BackupFormat::V0(backup) = unsealed_backup;

        // Reported as itself rather than as an unusable payload path below.
        ScopedFileSystem::data_directory()?;

        // NOTE: we don't use the module's prefix (`backup/`) here; as this
        // unpacks files directly into their module-owned locations.
        let fs = unscoped_filesystem();
        let files: Vec<&V0BackupFile> = backup.files.iter().collect();

        crate::info!("Processing {} files for unpacking.", files.len());

        // Paths come from the sealed backup, so validate all of them before writing any.
        // A write failing later still leaves earlier files replaced and no manifest.
        Self::validate_unpack_destinations(&fs, &files, &[])?;

        let mut manifest_entries: Vec<V0BackupManifestEntry> =
            Vec::with_capacity(files.len());

        for file in files {
            Self::write_unpacked_file(&fs, file)?;
            manifest_entries.push(Self::unpacked_manifest_entry(file));
        }

        Self::save_unpacked_manifest(&BackupManifest::V0(V0BackupManifest {
            files: manifest_entries,
        }))
    }

    async fn unpack_designator_to_filesystem(
        backup: V0Backup,
        designator: &BackupFileDesignator,
        backup_public_key: &crypto_box::PublicKey,
    ) -> Result<(), BackupError> {
        ScopedFileSystem::data_directory()?;

        let manifest_manager = ManifestManager::new();
        let (BackupManifest::V0(mut manifest), _) = manifest_manager.read_manifest()?;

        let backup_hash = BackupManifest::V0(V0BackupManifest {
            files: backup
                .files
                .iter()
                .map(Self::unpacked_manifest_entry)
                .collect(),
        })
        .to_hash()?;

        let fs = unscoped_filesystem();
        let files: Vec<&V0BackupFile> = backup
            .files
            .iter()
            .filter(|file| file.designator == *designator)
            .collect();

        crate::info!(
            designator = designator,
            designator_file_count = files.len(),
            backup_file_count = backup.files.len(),
            "Processing backup files for a designator restore"
        );

        manifest
            .files
            .retain(|entry| entry.designator != *designator);

        Self::validate_unpack_destinations(&fs, &files, &manifest.files)?;

        manifest
            .files
            .extend(files.iter().map(|file| Self::unpacked_manifest_entry(file)));

        let manifest = BackupManifest::V0(manifest);

        let merged_hash = manifest.to_hash().inspect_err(|e| {
            crate::error!(
                designator = designator,
                error_message = e,
                "Rejecting designator restore: merged manifest is invalid"
            );
        })?;

        let remote_hash =
            crate::backup::service_client::BackupServiceClient::get_remote_manifest_hash()
                .await?;

        if let Some(remote_hash) = remote_hash {
            if remote_hash != backup_hash && remote_hash != merged_hash {
                crate::warn!(
                    designator = designator,
                    "Rejecting designator restore: the sealed backup is not the remote head"
                );
                return Err(BackupError::RemoteAheadStaleError);
            }
        }

        for file in files {
            Self::write_unpacked_file(&fs, file)?;
        }

        match remote_hash {
            Some(remote_hash) if remote_hash != merged_hash => {
                let result = manifest_manager
                    .upload_and_save_manifest(
                        backup.root_secret,
                        backup_public_key,
                        &manifest,
                        remote_hash,
                        merged_hash,
                    )
                    .await;

                ManifestManager::send_sync_event(&result).await;

                result.inspect_err(|e| {
                    crate::error!(
                        designator = designator,
                        error_message = e,
                        "Designator restore wrote files but failed to sync the merged manifest"
                    );
                })?;
            }
            _ => Self::save_unpacked_manifest(&manifest)?,
        }

        Ok(())
    }

    fn validate_unpack_destinations(
        fs: &ScopedFileSystem,
        files: &[&V0BackupFile],
        kept_entries: &[V0BackupManifestEntry],
    ) -> Result<(), BackupError> {
        let kept_destinations = kept_entries
            .iter()
            .map(|entry| {
                Self::unpack_destination(fs, &entry.file_path).map_err(|e| {
                    crate::critical!(
                        designator = entry.designator,
                        error_message = e,
                        "Local manifest entry has an unusable file path"
                    );
                    BackupError::InvalidFileForBackup(format!(
                        "unusable local manifest path for designator: {}",
                        entry.designator
                    ))
                })
            })
            .collect::<Result<std::collections::HashSet<String>, BackupError>>()?;

        let mut destinations = std::collections::HashSet::with_capacity(files.len());
        for file in files {
            let destination =
                Self::unpack_destination(fs, &file.path).map_err(|e| {
                    crate::error!(
                        designator = file.designator,
                        error_message = e,
                        "Rejecting backup: unusable file path"
                    );
                    BackupError::InvalidFileForBackup(format!(
                        "unusable file path for designator: {}",
                        file.designator
                    ))
                })?;

            if kept_destinations.contains(&destination) {
                crate::error!(
                    designator = file.designator,
                    "Rejecting backup: a restored file is already used by another designator"
                );
                return Err(BackupError::InvalidFileForBackup(format!(
                    "file path already used by another designator: {}",
                    file.designator
                )));
            }

            if !destinations.insert(destination) {
                crate::error!(
                    designator = file.designator,
                    "Rejecting backup: two entries resolve to the same file"
                );
                return Err(BackupError::InvalidFileForBackup(format!(
                    "duplicate file path for designator: {}",
                    file.designator
                )));
            }
        }

        Ok(())
    }

    fn unpack_destination(
        fs: &ScopedFileSystem,
        path: &str,
    ) -> Result<String, FileSystemError> {
        let destination = fs.resolved_file_path(path.trim_start_matches('/'))?;
        Ok(destination.to_string_lossy().to_lowercase())
    }

    fn write_unpacked_file(
        fs: &ScopedFileSystem,
        file: &V0BackupFile,
    ) -> Result<(), BackupError> {
        let rel_path = file.path.trim_start_matches('/');

        // If a file already exists, verify checksum and log discrepancies before replacing.
        let path_ref = rel_path.get(..14).unwrap_or(rel_path); // don't log the full path to avoid leaking info
        match fs.file_exists(rel_path) {
            Ok(true) => match fs.calculate_checksum_and_size(rel_path) {
                Ok((local_checksum, _)) => {
                    if local_checksum != file.checksum {
                        crate::error!(
                                "[BackupManager] checksum mismatch for existing file at {path_ref} (designator: {}). Replacing with remote content.",
                                file.designator
                            );
                    }
                }
                Err(e) => {
                    crate::error!(
                            "[BackupManager] failed to compute checksum for existing file at {path_ref}: {e:?}. Replacing with remote content.",
                        );
                }
            },
            Ok(false) => {}
            Err(e) => {
                crate::error!(
                    "[BackupManager] failed to check existence for {path_ref}: {e:?}. Proceeding to write.",
                );
            }
        }

        fs.write_file(rel_path, &file.data).map_err(|e| {
            let err = anyhow::Error::from(e)
                .context(format!("write unpacked file: {path_ref}"));
            BackupError::from(err)
        })
    }

    fn unpacked_manifest_entry(file: &V0BackupFile) -> V0BackupManifestEntry {
        V0BackupManifestEntry {
            designator: file.designator.clone(),
            file_path: file.path.trim_start_matches('/').to_string(),
            checksum_hex: hex::encode(file.checksum),
        }
    }

    fn save_unpacked_manifest(manifest: &BackupManifest) -> Result<(), BackupError> {
        crate::debug!(
            "Saving manifest file with {} files",
            manifest.entries_length(),
        );

        ManifestManager::new().write_manifest(manifest)?;

        // Refresh the base report to reflect the unpacked manifest contents. This keeps
        // `backup_file_designators` and `backup_size_kb` in sync after a restore.
        if let Err(e) = ClientEventsReporter::new().sync_base_report_with_manifest() {
            crate::warn!(
                "[ClientEvents] failed to refresh backup report after unpacking backup: {e:?}"
            );
        }

        Ok(())
    }

    /// Encrypts the provided unsealed backup bytes using the given backup public key.
    /// Returns the sealed (encrypted) backup bytes.
    pub(crate) fn seal_backup_with_public_key(
        unsealed_backup: &[u8],
        public_key: &crypto_box::PublicKey,
    ) -> Result<Vec<u8>, BackupError> {
        public_key
            .seal(&mut rand::thread_rng(), unsealed_backup)
            .map_err(|_| BackupError::EncryptBackupError)
    }
}

/// A global identifier that identifies the type of file.
#[derive(
    strum::Display, strum::EnumString, Debug, Clone, PartialEq, Eq, Hash, uniffi::Enum,
)]
#[strum(serialize_all = "snake_case")]
pub enum BackupFileDesignator {
    /// Orb Personal Custody Package (PCP) or "Orb Credential"
    OrbPkg,
    /// Document (NFC) Personal Custody Package (PCP) or "Document Credential"
    DocumentPkg,
    /// Credential storage vault (plaintext export of account.vault.sqlite)
    CredentialVault,
    /// Face Personal Custody Package (PCP) or "Face Credential"
    FacePkg,
    /// Anonymized user IDs and associated requests per Relying Party
    AnonymizedThirdPartyAnalytics,
}

impl Serialize for BackupFileDesignator {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for BackupFileDesignator {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::from_str(&s).map_err(D::Error::custom)
    }
}

/// Errors that can occur when working with backups and manifests.
///
/// Further error documentation: <https://docs.toolsforhumanity.com/world-app/backup/components#what-the-service-rejects>
#[crate::bedrock_error]
pub enum BackupError {
    #[error("Failed to decode factor secret as hex")]
    /// Failed to decode factor secret as hex.
    DecodeFactorSecretError,
    #[error("Invalid factor secret length")]
    /// Factor secret is not the expected length.
    InvalidFactorSecretLengthError,
    #[error("Failed to decode backup keypair")]
    /// Failed to decode backup keypair bytes.
    DecodeBackupKeypairError,
    #[error("Failed to decrypt backup keypair")]
    /// Failed to decrypt backup keypair with factor secret.
    DecryptBackupKeypairError,
    #[error("Failed to decrypt sealed backup")]
    /// Failed to decrypt sealed backup data with backup keypair.
    DecryptBackupError,
    #[error("Invalid sealed backup")]
    /// Provided sealed backup data is empty or malformed.
    InvalidSealedBackupError,
    #[error("Failed to encrypt backup")]
    /// Failed to encrypt data using provided key.
    EncryptBackupError,
    #[error("IO error: {0}")]
    /// IO error while reading/writing backup data.
    IoError(String),
    #[error("Invalid root secret provided: {0}")]
    /// Root secret is invalid.
    InvalidRootSecretError(String),
    #[error("Backup version is not detected")]
    /// Backup version cannot be detected.
    VersionNotDetectedError,
    #[error("Backup archive exceeds the maximum size")]
    /// The backup archive exceeds the maximum size, when it is created or restored.
    BackupTooLargeError,
    #[error("Failed to read file name from archive")]
    /// Failed to read file name from archive entry.
    ReadFileNameError,
    #[error("Failed to encode root secret to JSON")]
    /// Failed to encode root secret to JSON.
    EncodeRootSecretError,
    /// The provided file from a manifest to build the unsealed backup is not valid.
    #[error("Invalid file for backup: {0}")]
    /// The provided file from a manifest to build the unsealed backup is not valid.
    InvalidFileForBackup(String),
    #[error("CBOR encoding error: {0}")]
    /// CBOR encoding error while writing a backup file.
    EncodeBackupFileError(String),
    #[error("CBOR decoding error: {sanitized_error}")]
    /// CBOR decoding error while reading a backup file.
    DecodeBackupFileError {
        /// The underlying decoding error, sanitized for logging.
        sanitized_error: String,
    },
    #[error("Manifest not found")]
    /// Manifest file not found.
    ManifestNotFound,
    #[error("Checksum for file with designator: {designator} does not match the expected value")]
    /// File checksum does not match the expected value.
    ///
    /// Raise sites log this via `crate::critical!`; the severity lives in the log
    /// level, so the message must not carry a `[Critical]` tag.
    InvalidChecksumError {
        /// The designator associated with the file.
        designator: String,
    },
    /// Remote manifest head is ahead of local.
    /// Native layer should trigger a download/apply of the latest backup before retrying.
    #[error("Remote manifest is ahead of local; fetch and apply latest backup before updating")]
    /// Remote manifest head is ahead of local; fetch and apply latest backup before retrying.
    RemoteAheadStaleError,
    #[error("HTTP error: {0}")]
    /// HTTP error
    HttpError(String),
    #[error("Backup API not initialized")]
    /// Backup API not initialized.
    BackupApiNotInitialized,
    #[error("Invalid manifest hash")]
    /// Invalid manifest hash.
    InvalidManifestHash,
    #[error("Client events error: {0}")]
    /// Backup not found.
    ClientEventsError(String),
}

impl From<crate::primitives::http_client::HttpError> for BackupError {
    fn from(e: crate::primitives::http_client::HttpError) -> Self {
        Self::HttpError(e.to_string())
    }
}

impl From<ciborium::ser::Error<std::io::Error>> for BackupError {
    fn from(e: ciborium::ser::Error<std::io::Error>) -> Self {
        Self::EncodeBackupFileError(e.to_string())
    }
}

impl From<ciborium::de::Error<std::io::Error>> for BackupError {
    fn from(e: ciborium::de::Error<std::io::Error>) -> Self {
        match e {
            ciborium::de::Error::Io(_) | ciborium::de::Error::Syntax(_) => {
                Self::DecodeBackupFileError {
                    sanitized_error: e.to_string(),
                }
            } // error is regular IO and only contains the pos offset
            ciborium::de::Error::Semantic(pos, msg) => Self::DecodeBackupFileError {
                sanitized_error: format!(
                    "Semantic error at {pos:?}: {}",
                    msg.replace([' ', '`'], "").get(..14).unwrap_or(&msg)
                ),
            },
            ciborium::de::Error::RecursionLimitExceeded => {
                Self::DecodeBackupFileError {
                    sanitized_error: "recursion limit exceeded".to_string(),
                }
            }
        }
    }
}

impl From<std::io::Error> for BackupError {
    fn from(e: std::io::Error) -> Self {
        Self::IoError(e.to_string())
    }
}

impl From<ClientEventsError> for BackupError {
    fn from(e: ClientEventsError) -> Self {
        Self::ClientEventsError(e.to_string())
    }
}

/// Why a factor operation needs the caller to re-authenticate before retrying.
///
/// Both reasons are remediated by a native passkey ceremony; they differ in what
/// the ceremony must produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NeedsReauthReason {
    /// The operation needs a [`MainFactor`] that was not supplied. The user needs to
    /// authenticate.
    MainFactorRequired,
    /// Provided [`MainFactor`] is not valid (either Turnkey or backup-service). Rare.
    MainFactorInvalid,
    /// Provided [`SyncFactor`] is not valid (either Turnkey or backup-service). Can be
    /// fixed with a [`MainFactor`] re-auth.
    SyncFactorInvalid,
}

/// Error returned by high-level backup flows.
///
/// Most variants are opaque by design (details are logged inside Bedrock).
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum BackupOperationError {
    /// The total operation timed out (including retries). Terminal.
    #[error("request timed out")]
    Timeout,
    /// The factor provided invalid or under-permissioned. Re-authenticate and retry.
    #[error("re-authentication required: {reason:?}")]
    NeedsReauth {
        /// What needs to be fixed
        reason: NeedsReauthReason,
    },
    /// Completing this removal would delete the entire backup because it is the last
    /// main factor. The user must confirm, then retry.
    #[error("operation would delete the entire backup")]
    WouldDeleteBackup,
    /// The backup service rejected the request. `code` is its machine-readable code.
    #[error("backup service error: {code}")]
    BackupService {
        /// The backup service's machine-readable error code.
        code: String,
    },
    /// The native attestation client could not produce a gateway token. It owns the
    /// exchange and the user-facing handling; Bedrock only reports that it failed.
    #[error("attestation failed")]
    Attestation,
    /// Turnkey rejected the request. `code` is a coarse classification.
    #[error("turnkey error: {code}")]
    Turnkey {
        /// A coarse classification of the Turnkey failure.
        code: String,
    },
    /// The signer could not produce a signature or public key.
    #[error("signer error: {inner}")]
    Signer {
        /// The underlying signer failure.
        inner: KeypairSignerError,
    },
    /// A network failure reaching the backup service. `retryable` indicates whether
    /// a later retry may succeed.
    #[error("network error (retryable={retryable})")]
    Network {
        /// Whether retrying the operation may succeed.
        retryable: bool,
    },
    /// The requested operation is not supported. Terminal state.
    #[error("unsupported removal: {detail}")]
    Unsupported {
        /// Human-readable description of what is unsupported.
        detail: String,
    },
    /// The provided `factor_id` is invalid.
    #[error("invalid factor id")]
    InvalidFactorId,
    /// There's some discrepancy or inconsistency that cannot be manually resolved. Can't continue.
    #[error("consistency error")]
    Consistency,
    /// An unexpected internal error. By default, no reason to log (Bedrock already handles it).
    #[error("{error_message}")]
    Generic {
        /// Additional human-readable description.
        error_message: String,
    },
}

impl From<KeypairSignerError> for BackupOperationError {
    fn from(inner: KeypairSignerError) -> Self {
        Self::Signer { inner }
    }
}

impl From<TurnkeyApiError> for BackupOperationError {
    fn from(inner: TurnkeyApiError) -> Self {
        if matches!(inner, TurnkeyApiError::Timeout) {
            return Self::Timeout;
        }
        if inner.indicates_invalid_signer() {
            // Main Factor check is done earlier
            crate::warn!("turnkey.sync_factor_invalid");
            return Self::NeedsReauth {
                reason: NeedsReauthReason::SyncFactorInvalid,
            };
        }
        if inner.is_retryable() {
            return Self::Network { retryable: true };
        }
        Self::Turnkey {
            code: inner.code().to_string(),
        }
    }
}

/// Result of creating a new sealed backup for a user.
#[derive(Debug, uniffi::Record)]
pub struct CreatedBackup {
    /// The backup data, encrypted with the backup keypair.
    sealed_backup_data: Vec<u8>,
    /// The encrypted backup keypair. This value is encrypted with some factor secret
    /// (e.g. PRF, Turnkey, iCloud Keychain). Hex encoded.
    encrypted_backup_keypair: String,
    /// The public key of backup keypair that can be used to re-encrypt the backup data. Hex encoded.
    backup_keypair_public_key: String,
    /// The manifest hash representing the current backup state. Hex-encoded, 32-byte Blake3 hash.
    manifest_hash: String,
    /// The unique identifier for the backup account. Used to ensure that a user can only have a single backup.
    /// The remote backup service will only accept one backup per account.
    backup_account_id: String,
}

/// Result of decrypting a sealed backup.
#[derive(Debug, uniffi::Record)]
pub struct DecryptedBackup {
    /// The JSON-encoded root key. Exposed to foreign code to store securely.
    ///
    /// TODO: Secure memory pointers.
    root_key_json: String,
    /// The public key of the backup keypair that was used to encrypt the backup. Client will need
    /// to save it to re-encrypt future backup updates. Hex encoded.
    backup_keypair_public_key: String,
}

/// Result of re-encrypting the backup keypair with a new factor secret.
#[derive(Debug, uniffi::Record)]
pub struct AddNewFactorResult {
    /// The re-encrypted backup keypair that can be used to decrypt the backup data. The keypair itself
    /// is encrypted with the new factor secret. Hex encoded.
    encrypted_backup_keypair_with_new_factor: String,
}

/// The factor type used to encrypt the backup keypair.
#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum FactorType {
    /// Generated using a passkey PRF.
    Prf,
    /// Generated randomly and stored in the iCloud keychain.
    IcloudKeychain,
    /// Generated randomly and stored in Turnkey.
    Turnkey,
}

/// A representation of the Backup Account and its id.
#[derive(Debug, uniffi::Record)]
pub struct BackupAccount {
    /// The full identifier of the backup account. This is the identifier used with
    /// the remote backup-service.
    id: String,
    /// The underlying public key of the backup account. Hex-encoded SEC.1 compressed point.
    ///
    /// This public key can be used to authenticate with a specific backup.
    public_key: String,
}

/// High-level metadata to perform management operations on a Turnkey account.
#[derive(Clone)]
struct TurnkeyMeta {
    /// The Turnkey ID of the account (sub-organization) of the backup.
    id: String,
    /// The Turnkey ID of the `auth_user_main`.
    auth_user_main_id: String,
}
