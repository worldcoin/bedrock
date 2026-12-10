use crate::backup::backup_format::v0::{V0Backup, V0BackupFile};
use crate::backup::backup_format::v0::{V0BackupManifest, V0BackupManifestEntry};
use crate::backup::backup_format::BackupFormat;
use crate::backup::manifest::{BackupFileChange, BackupManifest, ManifestManager};
use crate::backup::service_client::{
    set_backup_service_api, BackupServiceApi, RetrieveMetadataResponsePayload,
    SyncSubmitRequest,
};
use crate::backup::FactorType;
use crate::backup::{BackupError, BackupFileDesignator, BackupManager};
use crate::primitives::filesystem::{
    init_test_filesystem, unscoped_filesystem, ScopedFileSystem,
};
use crate::root_key::RootKey;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use crypto_box::{PublicKey, SecretKey};
use k256::ecdsa::signature::Verifier;
use k256::ecdsa::{Signature, VerifyingKey};
use serial_test::serial;
use siegel_uniffi::{siegel_fill, SiegelSession, FILL_OK};
use std::str::FromStr;
use std::sync::Mutex;
use std::sync::{Arc, OnceLock};

/// Wraps a string in a one-shot [`SiegelSession`], mirroring how the foreign key store
/// delivers the root secret to `BackupManager` at runtime.
fn siegel_from_str(secret: &str) -> Arc<SiegelSession> {
    let bytes = secret.as_bytes();
    let len = u32::try_from(bytes.len()).expect("secret len must fit in u32");
    let session = SiegelSession::new(len).expect("failed to create siegel session");
    // SAFETY: `session` was just allocated with capacity `len == bytes.len()`, `bytes`
    // is owned by the caller and valid for `len` reads for the duration of this call.
    let rc = unsafe { siegel_fill(session.handle_id(), bytes.as_ptr(), bytes.len()) };
    assert_eq!(rc, FILL_OK, "siegel_fill failed with code {rc}");
    session
}

/// Points Bedrock at the shared per-process test root.
///
/// The root is shared by every test in the process, so each test scopes its files
/// under a prefix of its own, exactly as modules do at runtime.
fn ensure_fs_initialized() {
    init_test_filesystem();
}

// =========================
// ManifestManager tests
// =========================

#[tokio::test]
#[serial]
async fn test_batch_conditional_removal_preserves_other_identity_and_retries() {
    let api = init_test_globals();
    api.reset();
    let prefix = "backup_test_face_migration";
    let legacy = "conditional_face/legacy.bin";
    let scoped = "conditional_face/alice.bin";
    let other = "conditional_face/bob.bin";
    let checksum = hex::encode(blake3::hash(b"ALICE").as_bytes());
    write_global_file(scoped, b"ALICE");
    write_global_file(other, b"BOB");
    // The legacy file has already been renamed: only the manifest still refers to it.
    let initial = BackupManifest::V0(V0BackupManifest {
        files: vec![
            V0BackupManifestEntry {
                designator: BackupFileDesignator::FacePkg,
                file_path: legacy.into(),
                checksum_hex: checksum.clone(),
            },
            V0BackupManifestEntry {
                designator: BackupFileDesignator::FacePkg,
                file_path: other.into(),
                checksum_hex: hex::encode(blake3::hash(b"BOB").as_bytes()),
            },
        ],
    });
    write_manifest_with_prefix(&initial, prefix);
    api.set_remote_hash(compute_manifest_hash(&initial));
    let key = SecretKey::generate(&mut rand::thread_rng());
    let root = RootKey::new_random().danger_to_json().unwrap();
    let manager = ManifestManager::new_with_prefix(prefix);
    for _ in 0..2 {
        let changes = vec![
            BackupFileChange::Put {
                designator: BackupFileDesignator::FacePkg,
                path: scoped.into(),
            },
            BackupFileChange::RemoveIfChecksumMatches {
                designator: BackupFileDesignator::FacePkg,
                path: format!("./{legacy}"),
                checksum_hex: checksum.to_uppercase(),
            },
        ];
        manager
            .sync_changes(&root, hex::encode(key.public_key().as_bytes()), changes)
            .await
            .unwrap();
    }
    let BackupManifest::V0(committed) = get_manifest_from_disk(prefix);
    assert_eq!(committed.files.len(), 2);
    assert!(committed
        .files
        .iter()
        .any(|entry| entry.file_path == scoped));
    let BackupManifest::V0(original) = initial;
    assert_eq!(
        committed
            .files
            .iter()
            .find(|entry| entry.file_path == other),
        Some(&original.files[1]),
    );
    assert_eq!(api.state.lock().unwrap().sync_count, 1);
}

#[tokio::test]
#[serial]
async fn test_batch_conditional_removal_rejects_changed_owner_without_committing() {
    let api = init_test_globals();
    let prefix = "backup_test_face_changed_owner";
    for wrong_designator in [false, true] {
        api.reset();
        let initial = BackupManifest::V0(V0BackupManifest {
            files: vec![V0BackupManifestEntry {
                designator: BackupFileDesignator::FacePkg,
                file_path: "conditional_changed/legacy.bin".into(),
                checksum_hex: hex::encode(blake3::hash(b"BOB").as_bytes()),
            }],
        });
        write_manifest_with_prefix(&initial, prefix);
        api.set_remote_hash(compute_manifest_hash(&initial));
        write_global_file("conditional_changed/new.bin", b"NEW");
        let key = SecretKey::generate(&mut rand::thread_rng());
        let result = ManifestManager::new_with_prefix(prefix)
            .sync_changes(
                &RootKey::new_random().danger_to_json().unwrap(),
                hex::encode(key.public_key().as_bytes()),
                vec![
                    BackupFileChange::Put {
                        designator: BackupFileDesignator::FacePkg,
                        path: "conditional_changed/new.bin".into(),
                    },
                    BackupFileChange::RemoveIfChecksumMatches {
                        designator: if wrong_designator {
                            BackupFileDesignator::OrbPkg
                        } else {
                            BackupFileDesignator::FacePkg
                        },
                        path: "conditional_changed/legacy.bin".into(),
                        checksum_hex: hex::encode(
                            blake3::hash(if wrong_designator {
                                b"BOB"
                            } else {
                                b"ALICE"
                            })
                            .as_bytes(),
                        ),
                    },
                ],
            )
            .await;
        assert!(matches!(
            result,
            Err(crate::backup::BackupError::InvalidFileForBackup(_)),
        ));
        assert_eq!(get_manifest_from_disk(prefix), initial);
        assert_eq!(api.state.lock().unwrap().sync_count, 0);
    }
}

#[derive(Default, Clone, Debug)]
struct NextSyncErrorConfig {
    code: u64,
    response_body: Vec<u8>,
}

#[derive(Default, Clone, Debug)]
struct FakeApiState {
    remote_manifest_hash_hex: Option<String>,
    last_sync: Option<SyncSubmitRequest>,
    sync_count: u64,
    // If set, the next call to sync will fail with this error (one-shot).
    sync_error: Option<NextSyncErrorConfig>,
}

#[derive(Clone, Default)]
struct FakeBackupServiceApi {
    state: Arc<Mutex<FakeApiState>>,
}

impl FakeBackupServiceApi {
    fn reset(&self) {
        *self.state.lock().unwrap() = FakeApiState::default();
    }
    fn set_remote_hash(&self, hex_hash: String) {
        self.state.lock().unwrap().remote_manifest_hash_hex = Some(hex_hash);
    }
    /// Simulates the server reporting no backup for the account (empty `manifest_hash`).
    fn set_no_remote_backup(&self) {
        self.state.lock().unwrap().remote_manifest_hash_hex = Some(String::new());
    }
    fn set_sync_error_bad_status(&self, code: u64, response_body: Vec<u8>) {
        self.state.lock().unwrap().sync_error = Some(NextSyncErrorConfig {
            code,
            response_body,
        });
    }
}

#[async_trait::async_trait]
impl BackupServiceApi for FakeBackupServiceApi {
    #[allow(clippy::significant_drop_tightening)]
    async fn sync(&self, request: SyncSubmitRequest) -> Result<(), crate::HttpError> {
        let mut s = self.state.lock().unwrap();
        if let Some(err_cfg) = s.sync_error.take() {
            return Err(crate::HttpError::BadStatusCode {
                code: err_cfg.code,
                response_body: err_cfg.response_body,
            });
        }
        s.last_sync = Some(request);
        s.sync_count += 1;
        if let Some(last) = &s.last_sync {
            s.remote_manifest_hash_hex = Some(last.new_manifest_hash.clone());
        }
        Ok(())
    }

    #[allow(clippy::significant_drop_tightening)]
    async fn retrieve_metadata(
        &self,
    ) -> Result<RetrieveMetadataResponsePayload, crate::HttpError> {
        let s = self.state.lock().unwrap();
        Ok(RetrieveMetadataResponsePayload {
            manifest_hash: s
                .remote_manifest_hash_hex
                .clone()
                .unwrap_or_else(|| BackupManifest::default_hash_hex().to_string()),
            encryption_keys: None,
            sync_factor_count: None,
            main_factors: None,
        })
    }
}

static TEST_API: OnceLock<Arc<FakeBackupServiceApi>> = OnceLock::new();

fn init_test_globals() -> Arc<FakeBackupServiceApi> {
    // Filesystem
    ensure_fs_initialized();
    // API
    TEST_API.get().cloned().unwrap_or_else(|| {
        let api = Arc::new(FakeBackupServiceApi::default());
        let _ = set_backup_service_api(api.clone());
        let _ = TEST_API.set(api.clone());
        api
    })
}

fn write_manifest_with_prefix(manifest: &BackupManifest, prefix: &str) {
    let bytes = serde_json::to_vec(manifest).unwrap();
    ScopedFileSystem::new(prefix)
        .write_file("manifest.json", &bytes)
        .unwrap();
}

fn get_manifest_from_disk(prefix: &str) -> BackupManifest {
    let bytes = read_manifest_bytes(prefix);
    serde_json::from_slice(&bytes).unwrap()
}

/// Reads the raw manifest written under `prefix`.
fn read_manifest_bytes(prefix: &str) -> Vec<u8> {
    unscoped_filesystem()
        .read_file(&format!("{prefix}/manifest.json"))
        .unwrap()
}

fn compute_manifest_hash(manifest: &BackupManifest) -> String {
    hex::encode(manifest.to_hash().unwrap())
}

fn compute_manifest_hash_from_disk(prefix: &str) -> String {
    let manifest = get_manifest_from_disk(prefix);
    hex::encode(manifest.to_hash().unwrap())
}

fn write_global_file(path: &str, contents: &[u8]) {
    unscoped_filesystem().write_file(path, contents).unwrap();
}

#[test]
fn test_backup_manifest_default_hash() {
    let manifest = BackupManifest::V0(V0BackupManifest { files: vec![] });
    let hash = hex::encode(manifest.to_hash().unwrap());
    assert_eq!(hash, BackupManifest::default_hash_hex());
}

#[tokio::test]
#[serial]
async fn test_batch_refreshes_vault_with_document_changes_in_one_sync() {
    let api = init_test_globals();
    let prefix = "backup_test_batch_vault";
    for operation in ["store", "replace", "remove"] {
        api.reset();
        let initial = BackupManifest::V0(V0BackupManifest {
            files: vec![
                V0BackupManifestEntry {
                    designator: BackupFileDesignator::CredentialVault,
                    file_path: "batch/vault.bin".into(),
                    checksum_hex: hex::encode(blake3::hash(b"OLD VAULT").as_bytes()),
                },
                V0BackupManifestEntry {
                    designator: BackupFileDesignator::DocumentPkg,
                    file_path: "batch/document.bin".into(),
                    checksum_hex: hex::encode(blake3::hash(b"OLD DOCUMENT").as_bytes()),
                },
            ],
        });
        write_manifest_with_prefix(&initial, prefix);
        api.set_remote_hash(compute_manifest_hash(&initial));
        write_global_file("batch/vault.bin", b"FRESH VAULT EXPORT");
        write_global_file("batch/new.bin", b"NEW DOCUMENT");
        // A replace must update BOTH checksums before validation. A separate vault
        // upload would fail here on the old document checksum.
        write_global_file(
            "batch/document.bin",
            if operation == "replace" {
                b"CHANGED"
            } else {
                b"OLD DOCUMENT"
            },
        );
        let mutation = match operation {
            "store" => BackupFileChange::Put {
                designator: BackupFileDesignator::DocumentPkg,
                path: "./batch/new.bin".into(),
            },
            "replace" => BackupFileChange::ReplaceFiles {
                designator: BackupFileDesignator::DocumentPkg,
                paths: vec!["batch/document.bin".into()],
            },
            _ => BackupFileChange::Remove {
                path: "batch/document.bin".into(),
            },
        };
        let key = SecretKey::generate(&mut rand::thread_rng());
        let manager = ManifestManager::new_with_prefix(prefix);
        if operation == "store" {
            // Reproduce the production path: recreating the vault and then only
            // storing the document rejects the previous vault checksum.
            let error = manager
                .store_file(
                    BackupFileDesignator::DocumentPkg,
                    "batch/new.bin".into(),
                    &RootKey::new_random().danger_to_json().unwrap(),
                    hex::encode(key.public_key().as_bytes()),
                )
                .await
                .expect_err("fresh export cannot match the previous vault checksum");
            assert!(
                matches!(error, crate::backup::BackupError::InvalidChecksumError { designator } if designator == "credential_vault")
            );
            assert_eq!(api.state.lock().unwrap().sync_count, 0);
        }
        manager
            .sync_changes(
                &RootKey::new_random().danger_to_json().unwrap(),
                hex::encode(key.public_key().as_bytes()),
                vec![
                    BackupFileChange::ReplaceFiles {
                        designator: BackupFileDesignator::CredentialVault,
                        paths: vec!["batch/vault.bin".into()],
                    },
                    mutation,
                ],
            )
            .await
            .unwrap();
        let committed = get_manifest_from_disk(prefix);
        let state = api.state.lock().unwrap();
        assert_eq!(state.sync_count, 1);
        let upload = state.last_sync.clone().unwrap();
        drop(state);
        assert_eq!(
            upload.current_manifest_hash,
            compute_manifest_hash(&initial)
        );
        assert_eq!(upload.new_manifest_hash, compute_manifest_hash(&committed));
        let BackupManifest::V0(manifest) = committed;
        let files = manager
            .build_unsealed_backup_files_from_manifest(&manifest)
            .unwrap();
        let vault = files
            .iter()
            .find(|file| file.designator == BackupFileDesignator::CredentialVault)
            .unwrap();
        assert_eq!(vault.data, b"FRESH VAULT EXPORT");
        let BackupFormat::V0(uploaded) =
            BackupFormat::from_bytes(&key.unseal(&upload.sealed_backup).unwrap())
                .unwrap();
        assert_eq!(uploaded.files, files);
        assert_eq!(
            files.len(),
            match operation {
                "store" => 3,
                "replace" => 2,
                _ => 1,
            }
        );
    }
}

#[tokio::test]
#[serial]
async fn test_batch_refreshes_document_with_vault_and_referrals_preserving_siblings() {
    let api = init_test_globals();
    api.reset();
    let prefix = "backup_test_batch_refresh";
    let sources = [
        (
            BackupFileDesignator::CredentialVault,
            "batch_refresh/vault.bin",
            "old vault",
            "new vault",
        ),
        (
            BackupFileDesignator::DocumentPkg,
            "batch_refresh/document.bin",
            "old document",
            "new document",
        ),
        (
            BackupFileDesignator::DocumentPkg,
            "batch_refresh/sibling.bin",
            "sibling",
            "sibling",
        ),
        (
            BackupFileDesignator::AnonymizedThirdPartyAnalytics,
            "batch_refresh/referrals.json",
            "old referrals",
            "new referrals",
        ),
        (
            BackupFileDesignator::AnonymizedThirdPartyAnalytics,
            "batch_refresh/other_platform_referrals.json",
            "other platform referrals",
            "other platform referrals",
        ),
    ];
    let initial = BackupManifest::V0(V0BackupManifest {
        files: sources
            .iter()
            .map(|(designator, path, previous, current)| {
                write_global_file(path, current.as_bytes());
                V0BackupManifestEntry {
                    designator: designator.clone(),
                    file_path: (*path).into(),
                    checksum_hex: hex::encode(
                        blake3::hash(previous.as_bytes()).as_bytes(),
                    ),
                }
            })
            .collect(),
    });
    write_manifest_with_prefix(&initial, prefix);
    api.set_remote_hash(compute_manifest_hash(&initial));
    let key = SecretKey::generate(&mut rand::thread_rng());
    ManifestManager::new_with_prefix(prefix)
        .sync_changes(
            &RootKey::new_random().danger_to_json().unwrap(),
            hex::encode(key.public_key().as_bytes()),
            vec![
                BackupFileChange::ReplaceFiles {
                    designator: BackupFileDesignator::CredentialVault,
                    paths: vec!["batch_refresh/vault.bin".into()],
                },
                BackupFileChange::Put {
                    designator: BackupFileDesignator::DocumentPkg,
                    path: "batch_refresh/document.bin".into(),
                },
                BackupFileChange::Put {
                    designator: BackupFileDesignator::AnonymizedThirdPartyAnalytics,
                    path: "batch_refresh/referrals.json".into(),
                },
            ],
        )
        .await
        .unwrap();
    let state = api.state.lock().unwrap();
    assert_eq!(
        state.sync_count, 1,
        "refresh must not upload an intermediate removal"
    );
    let upload = state.last_sync.clone().unwrap();
    drop(state);
    let committed = get_manifest_from_disk(prefix);
    assert_eq!(
        upload.current_manifest_hash,
        compute_manifest_hash(&initial)
    );
    assert_eq!(upload.new_manifest_hash, compute_manifest_hash(&committed));
    let BackupFormat::V0(uploaded) =
        BackupFormat::from_bytes(&key.unseal(&upload.sealed_backup).unwrap()).unwrap();
    let BackupManifest::V0(manifest) = committed;
    assert_eq!(uploaded.files.len(), sources.len());
    assert_eq!(manifest.files.len(), sources.len());
    for (designator, path, _, current) in sources {
        let entry = manifest
            .files
            .iter()
            .find(|entry| entry.file_path == path)
            .unwrap();
        assert_eq!(entry.designator, designator);
        assert_eq!(
            entry.checksum_hex,
            hex::encode(blake3::hash(current.as_bytes()).as_bytes())
        );
        assert!(
            uploaded.files.iter().any(|file| {
                file.designator == designator && file.data == current.as_bytes()
            }),
            "uploaded backup must include {path}"
        );
    }
}

#[tokio::test]
#[serial]
async fn test_batch_preserves_manifest_on_corruption_stale_remote_or_upload_failure() {
    let api = init_test_globals();
    let prefix = "backup_test_batch_failure";
    for failure in ["corruption", "stale", "upload", "missing_source"] {
        api.reset();
        let initial = BackupManifest::V0(V0BackupManifest {
            files: vec![V0BackupManifestEntry {
                designator: BackupFileDesignator::OrbPkg,
                file_path: "batch/unchanged.bin".into(),
                checksum_hex: hex::encode(blake3::hash(b"ORIGINAL").as_bytes()),
            }],
        });
        write_manifest_with_prefix(&initial, prefix);
        let initial_bytes = read_manifest_bytes(prefix);
        api.set_remote_hash(if failure == "stale" {
            hex::encode([42; 32])
        } else {
            compute_manifest_hash(&initial)
        });
        write_global_file(
            "batch/unchanged.bin",
            if failure == "corruption" {
                b"CORRUPTED"
            } else {
                b"ORIGINAL"
            },
        );
        write_global_file("batch/vault.bin", b"FRESH VAULT");
        if failure == "upload" {
            api.set_sync_error_bad_status(500, b"server error".to_vec());
        }
        let mut mutations = vec![BackupFileChange::ReplaceFiles {
            designator: BackupFileDesignator::CredentialVault,
            paths: vec!["batch/vault.bin".into()],
        }];
        if failure == "missing_source" {
            mutations.push(BackupFileChange::Put {
                designator: BackupFileDesignator::DocumentPkg,
                path: "batch/missing_source.bin".into(),
            });
        }
        let key = SecretKey::generate(&mut rand::thread_rng());
        let error = ManifestManager::new_with_prefix(prefix)
            .sync_changes(
                &RootKey::new_random().danger_to_json().unwrap(),
                hex::encode(key.public_key().as_bytes()),
                mutations,
            )
            .await
            .expect_err("batch must fail");
        if failure == "corruption" {
            assert!(matches!(
                error,
                crate::backup::BackupError::InvalidChecksumError { .. }
            ));
        }
        if failure == "stale" {
            assert!(matches!(
                error,
                crate::backup::BackupError::RemoteAheadStaleError
            ));
        }
        assert_eq!(read_manifest_bytes(prefix), initial_bytes);
        assert_eq!(api.state.lock().unwrap().sync_count, 0);
    }
}

#[tokio::test]
#[serial]
async fn test_list_files_happy_path() {
    let api = init_test_globals();
    api.reset();

    // Prepare manifest with two files
    let m = BackupManifest::V0(crate::backup::backup_format::v0::V0BackupManifest {
        files: vec![
            V0BackupManifestEntry {
                designator: BackupFileDesignator::OrbPkg,
                file_path: "orb_pkg/personal_custody/pcp.bin".to_string(),
                checksum_hex: hex::encode(blake3::hash(b"abc").as_bytes()),
            },
            V0BackupManifestEntry {
                designator: BackupFileDesignator::DocumentPkg,
                file_path: "document_pkg/foo.bin".to_string(),
                checksum_hex: hex::encode(blake3::hash(b"def").as_bytes()),
            },
        ],
    });
    write_manifest_with_prefix(&m, "backup_test_list_1");
    api.set_remote_hash(compute_manifest_hash_from_disk("backup_test_list_1"));

    let mgr = ManifestManager::new_with_prefix("backup_test_list_1");
    let list = mgr.list_files(BackupFileDesignator::OrbPkg).await.unwrap();
    assert_eq!(list, vec!["orb_pkg/personal_custody/pcp.bin".to_string()]);
}

#[tokio::test]
#[serial]
async fn test_list_files_stale_remote() {
    let api = init_test_globals();
    api.reset();

    // Local manifest
    let m = BackupManifest::V0(crate::backup::backup_format::v0::V0BackupManifest {
        files: vec![],
    });
    write_manifest_with_prefix(&m, "backup_test_list_2");
    // Remote is different
    api.set_remote_hash(hex::encode(blake3::hash(b"different").as_bytes()));

    let mgr = ManifestManager::new_with_prefix("backup_test_list_2");
    let err = mgr
        .list_files(BackupFileDesignator::OrbPkg)
        .await
        .expect_err("expected stale error");
    assert_eq!(err.to_string(), "Remote manifest is ahead of local; fetch and apply latest backup before updating");
}

#[tokio::test]
#[serial]
async fn test_list_files_no_remote_backup() {
    let api = init_test_globals();
    api.reset();

    let m = BackupManifest::V0(crate::backup::backup_format::v0::V0BackupManifest {
        files: vec![V0BackupManifestEntry {
            designator: BackupFileDesignator::OrbPkg,
            file_path: "orb_pkg/personal_custody/pcp.bin".to_string(),
            checksum_hex: hex::encode(blake3::hash(b"abc").as_bytes()),
        }],
    });
    write_manifest_with_prefix(&m, "backup_test_list_no_remote");
    api.set_no_remote_backup();

    let mgr = ManifestManager::new_with_prefix("backup_test_list_no_remote");
    let list = mgr.list_files(BackupFileDesignator::OrbPkg).await.unwrap();
    assert_eq!(list, vec!["orb_pkg/personal_custody/pcp.bin".to_string()]);
}

#[tokio::test]
#[serial]
async fn test_store_file_no_remote_backup_creates_backup() {
    let api = init_test_globals();
    api.reset();

    // Local manifest exists but the account has no remote backup yet.
    let m0 = BackupManifest::V0(crate::backup::backup_format::v0::V0BackupManifest {
        files: vec![],
    });
    write_manifest_with_prefix(&m0, "backup_test_store_no_remote");
    api.set_no_remote_backup();

    write_global_file("pcp/source.bin", b"hello-bytes");
    let backup_sk = SecretKey::generate(&mut rand::thread_rng());
    let backup_pk_hex = hex::encode(backup_sk.public_key().as_bytes());

    let mgr = ManifestManager::new_with_prefix("backup_test_store_no_remote");
    mgr.store_file(
        BackupFileDesignator::OrbPkg,
        "pcp/source.bin".to_string(),
        &RootKey::new_random().danger_to_json().unwrap(),
        backup_pk_hex,
    )
    .await
    .unwrap();

    // The first sync uses the default (empty) manifest hash as the current state.
    let last = api.state.lock().unwrap().last_sync.clone().unwrap();
    assert_eq!(
        last.current_manifest_hash,
        BackupManifest::default_hash_hex()
    );
    assert_ne!(last.new_manifest_hash, last.current_manifest_hash);
}

#[tokio::test]
#[serial]
async fn test_store_file_no_remote_backup_with_nonempty_local_manifest() {
    let api = init_test_globals();
    api.reset();

    // Local manifest already has an entry, but the account has no remote backup
    // (e.g. local writes raced ahead of the first successful sync).
    write_global_file("docs/existing.bin", b"EXISTING");
    let m0 = BackupManifest::V0(crate::backup::backup_format::v0::V0BackupManifest {
        files: vec![V0BackupManifestEntry {
            designator: BackupFileDesignator::DocumentPkg,
            file_path: "docs/existing.bin".to_string(),
            checksum_hex: hex::encode(blake3::hash(b"EXISTING").as_bytes()),
        }],
    });
    write_manifest_with_prefix(&m0, "backup_test_store_no_remote_nonempty");
    api.set_no_remote_backup();

    write_global_file("pcp/source.bin", b"hello-bytes");
    let backup_sk = SecretKey::generate(&mut rand::thread_rng());
    let backup_pk_hex = hex::encode(backup_sk.public_key().as_bytes());

    let mgr = ManifestManager::new_with_prefix("backup_test_store_no_remote_nonempty");
    mgr.store_file(
        BackupFileDesignator::OrbPkg,
        "pcp/source.bin".to_string(),
        &RootKey::new_random().danger_to_json().unwrap(),
        backup_pk_hex,
    )
    .await
    .unwrap();

    // With no remote head, the sync parent is the default manifest hash even
    // though the local manifest is non-empty; the upload carries both files.
    let last = api.state.lock().unwrap().last_sync.clone().unwrap();
    assert_eq!(
        last.current_manifest_hash,
        BackupManifest::default_hash_hex()
    );

    let committed = get_manifest_from_disk("backup_test_store_no_remote_nonempty");
    assert_eq!(committed.entries_length(), 2);
}

#[tokio::test]
#[serial]
async fn test_list_files_missing_manifest_no_remote_is_empty() {
    let api = init_test_globals();
    api.reset();

    // No local manifest was ever written (account never created a backup).
    api.set_no_remote_backup();

    let mgr = ManifestManager::new_with_prefix("backup_test_list_missing");
    let list = mgr.list_files(BackupFileDesignator::OrbPkg).await.unwrap();
    assert_eq!(list, Vec::<String>::new());
}

#[tokio::test]
#[serial]
async fn test_list_files_missing_manifest_with_remote_is_stale() {
    let api = init_test_globals();
    api.reset();

    // Remote backup exists but the local manifest is missing (e.g. fresh install before restore).
    api.set_remote_hash(hex::encode(blake3::hash(b"remote-backup").as_bytes()));

    let mgr = ManifestManager::new_with_prefix("backup_test_list_missing_remote");
    let err = mgr
        .list_files(BackupFileDesignator::OrbPkg)
        .await
        .expect_err("expected stale error");
    assert_eq!(
        err.to_string(),
        "Remote manifest is ahead of local; fetch and apply latest backup before updating"
    );
}

#[tokio::test]
#[serial]
async fn test_list_files_corrupted_manifest() {
    let api = init_test_globals();
    api.reset();

    // Write an invalid JSON manifest under the backup prefix
    ScopedFileSystem::new("backup_test_list_corrupted")
        .write_file("manifest.json", b"not-json")
        .unwrap();

    // Set remote hash to whatever is on disk (parsing will fail before staleness check)
    api.set_remote_hash(BackupManifest::default_hash_hex().to_string());

    let mgr = ManifestManager::new_with_prefix("backup_test_list_corrupted");
    let err = mgr
        .list_files(BackupFileDesignator::OrbPkg)
        .await
        .expect_err("expected corrupted manifest error");
    let msg = err.to_string();
    assert!(
        msg.contains("parse BackupManifest"),
        "unexpected error: {msg}"
    );
}

#[tokio::test]
#[serial]
async fn test_store_file_happy_path_and_commit() {
    let api = init_test_globals();
    api.reset();

    // Local empty manifest and matching remote
    let m0 = BackupManifest::V0(crate::backup::backup_format::v0::V0BackupManifest {
        files: vec![],
    });
    write_manifest_with_prefix(&m0, "backup_test_store_1");
    api.set_remote_hash(compute_manifest_hash_from_disk("backup_test_store_1"));

    // Source file to store (in global FS)
    write_global_file("pcp/source.bin", b"hello-bytes");

    // Backup pubkey
    let backup_sk = SecretKey::generate(&mut rand::thread_rng());
    let backup_pk_hex = hex::encode(backup_sk.public_key().as_bytes());

    let mgr = ManifestManager::new_with_prefix("backup_test_store_1");
    mgr.store_file(
        BackupFileDesignator::OrbPkg,
        "pcp/source.bin".to_string(),
        &RootKey::new_random().danger_to_json().unwrap(),
        backup_pk_hex,
    )
    .await
    .unwrap();

    // Manifest committed with one entry
    let committed = read_manifest_bytes("backup_test_store_1");
    let committed: serde_json::Value = serde_json::from_slice(&committed).unwrap();
    assert_eq!(committed["version"], "V0");
    assert_eq!(committed["manifest"]["files"].as_array().unwrap().len(), 1);
}

#[tokio::test]
#[serial]
async fn test_store_file_refreshes_changed_contents_without_removing_entry() {
    let api = init_test_globals();
    api.reset();
    let prefix = "backup_test_store_refresh";
    write_manifest_with_prefix(&BackupManifest::default(), prefix);
    let manager = ManifestManager::new_with_prefix(prefix);
    let root = RootKey::new_random().danger_to_json().unwrap();
    let key = SecretKey::generate(&mut rand::thread_rng());
    let public_key = hex::encode(key.public_key().as_bytes());
    let path = "pcp/refresh.bin";

    write_global_file(path, b"before");
    manager
        .store_file(
            BackupFileDesignator::OrbPkg,
            path.into(),
            &root,
            public_key.clone(),
        )
        .await
        .unwrap();
    write_global_file(path, b"after");
    manager
        .store_file(
            BackupFileDesignator::OrbPkg,
            path.into(),
            &root,
            public_key.clone(),
        )
        .await
        .unwrap();

    let BackupManifest::V0(manifest) = get_manifest_from_disk(prefix);
    assert_eq!(manifest.files.len(), 1);
    assert_eq!(
        manifest.files[0].checksum_hex,
        hex::encode(blake3::hash(b"after").as_bytes())
    );
    let uploaded = api.state.lock().unwrap().last_sync.clone().unwrap();
    let archive = key.unseal(&uploaded.sealed_backup).unwrap();
    let BackupFormat::V0(backup) = BackupFormat::from_bytes(&archive).unwrap();
    assert_eq!(backup.files[0].data, b"after");

    manager
        .store_file(BackupFileDesignator::OrbPkg, path.into(), &root, public_key)
        .await
        .unwrap();
    assert_eq!(api.state.lock().unwrap().sync_count, 2);
}

#[tokio::test]
#[serial]
async fn test_store_file_accepts_dot_slash_path() {
    let api = init_test_globals();
    api.reset();

    // Local empty manifest and matching remote
    let m0 = BackupManifest::V0(crate::backup::backup_format::v0::V0BackupManifest {
        files: vec![],
    });
    write_manifest_with_prefix(&m0, "backup_test_store_dot_path");
    api.set_remote_hash(compute_manifest_hash_from_disk(
        "backup_test_store_dot_path",
    ));

    // Source file to store (in global FS)
    write_global_file("pcp/source.bin", b"hello-bytes");

    // Backup pubkey
    let backup_sk = SecretKey::generate(&mut rand::thread_rng());
    let backup_pk_hex = hex::encode(backup_sk.public_key().as_bytes());

    let mgr = ManifestManager::new_with_prefix("backup_test_store_dot_path");
    mgr.store_file(
        BackupFileDesignator::OrbPkg,
        "./pcp/source.bin".to_string(),
        &RootKey::new_random().danger_to_json().unwrap(),
        backup_pk_hex,
    )
    .await
    .unwrap();

    // Manifest committed with previous hash == m0 and one entry with normalized path
    let committed = read_manifest_bytes("backup_test_store_dot_path");
    let committed: serde_json::Value = serde_json::from_slice(&committed).unwrap();
    assert_eq!(committed["version"], "V0");
    let files = committed["manifest"]["files"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["file_path"], "pcp/source.bin");
}

#[tokio::test]
#[serial]
async fn test_store_file_with_unicode_paths() {
    let api = init_test_globals();
    api.reset();

    // Local empty manifest and matching remote
    let m0 = BackupManifest::V0(crate::backup::backup_format::v0::V0BackupManifest {
        files: vec![],
    });
    write_manifest_with_prefix(&m0, "backup_test_store_unicode");
    api.set_remote_hash(compute_manifest_hash_from_disk("backup_test_store_unicode"));

    // Source files to store (in global FS) with Unicode names
    write_global_file("pcp/résumé.bin", b"FR");
    write_global_file("docs/İstanbul-ŞĞÜ.bin", b"TR");
    write_global_file("ไทย/บีน.bin", b"TH");

    // Backup pubkey
    let backup_sk = SecretKey::generate(&mut rand::thread_rng());
    let backup_pk_hex = hex::encode(backup_sk.public_key().as_bytes());

    let mgr = ManifestManager::new_with_prefix("backup_test_store_unicode");
    // Store French path under OrbPkg
    mgr.store_file(
        BackupFileDesignator::OrbPkg,
        "pcp/résumé.bin".to_string(),
        &RootKey::new_random().danger_to_json().unwrap(),
        backup_pk_hex.clone(),
    )
    .await
    .unwrap();
    // Store Turkish path under DocumentPkg
    mgr.store_file(
        BackupFileDesignator::DocumentPkg,
        "docs/İstanbul-ŞĞÜ.bin".to_string(),
        &RootKey::new_random().danger_to_json().unwrap(),
        backup_pk_hex.clone(),
    )
    .await
    .unwrap();
    // Store Thai path under DocumentPkg
    mgr.store_file(
        BackupFileDesignator::DocumentPkg,
        "ไทย/บีน.bin".to_string(),
        &RootKey::new_random().danger_to_json().unwrap(),
        backup_pk_hex,
    )
    .await
    .unwrap();

    // Read manifest and verify paths are present
    let committed = read_manifest_bytes("backup_test_store_unicode");
    let committed: serde_json::Value = serde_json::from_slice(&committed).unwrap();
    assert_eq!(committed["version"], "V0");
    let files = committed["manifest"]["files"].as_array().unwrap();
    assert_eq!(files.len(), 3);
    let paths: std::collections::HashSet<String> = files
        .iter()
        .map(|v| v["file_path"].as_str().unwrap().to_string())
        .collect();
    assert!(paths.contains("pcp/résumé.bin"));
    assert!(paths.contains("docs/İstanbul-ŞĞÜ.bin"));
    assert!(paths.contains("ไทย/บีน.bin"));
}

#[tokio::test]
#[serial]
async fn test_store_file_propagates_sync_failure() {
    let api = init_test_globals();
    api.reset();

    // Local empty manifest and matching remote
    let m0 = BackupManifest::V0(crate::backup::backup_format::v0::V0BackupManifest {
        files: vec![],
    });
    write_manifest_with_prefix(&m0, "backup_test_store_sync_failure");
    api.set_remote_hash(compute_manifest_hash_from_disk(
        "backup_test_store_sync_failure",
    ));

    // Prepare a source file to store
    write_global_file("pcp/source.bin", b"hello-bytes");

    // Configure API to fail on next sync
    api.set_sync_error_bad_status(500, b"server error".to_vec());

    // Backup pubkey
    let backup_sk = SecretKey::generate(&mut rand::thread_rng());
    let backup_pk_hex = hex::encode(backup_sk.public_key().as_bytes());

    let mgr = ManifestManager::new_with_prefix("backup_test_store_sync_failure");
    let err = mgr
        .store_file(
            BackupFileDesignator::OrbPkg,
            "pcp/source.bin".to_string(),
            &RootKey::new_random().danger_to_json().unwrap(),
            backup_pk_hex,
        )
        .await
        .expect_err("expected HTTP error to propagate from sync");

    // The error should be an HTTP error propagated through BackupError
    let msg = err.to_string();
    assert!(msg.contains("Bad status code"), "unexpected error: {msg}");
    assert_eq!(
        compute_manifest_hash_from_disk("backup_test_store_sync_failure"),
        compute_manifest_hash(&m0)
    );
}

#[tokio::test]
#[serial]
async fn test_store_file_fails_when_remote_ahead() {
    let api = init_test_globals();
    api.reset();

    let m0 = BackupManifest::V0(crate::backup::backup_format::v0::V0BackupManifest {
        files: vec![],
    });
    write_manifest_with_prefix(&m0, "backup_test_store_2");
    api.set_remote_hash(hex::encode(blake3::hash(b"different").as_bytes()));

    write_global_file("pcp/source.bin", b"hello-bytes");
    let backup_sk = SecretKey::generate(&mut rand::thread_rng());
    let backup_pk_hex = hex::encode(backup_sk.public_key().as_bytes());
    let mgr = ManifestManager::new_with_prefix("backup_test_store_2");
    let err = mgr
        .store_file(
            BackupFileDesignator::OrbPkg,
            "pcp/source.bin".to_string(),
            &RootKey::new_random().danger_to_json().unwrap(),
            backup_pk_hex,
        )
        .await
        .expect_err("expected stale error");
    assert_eq!(err.to_string(), "Remote manifest is ahead of local; fetch and apply latest backup before updating");
}

#[tokio::test]
#[serial]
async fn test_store_file_invalid_source_path() {
    let api = init_test_globals();
    api.reset();

    let m0 = BackupManifest::V0(crate::backup::backup_format::v0::V0BackupManifest {
        files: vec![],
    });
    write_manifest_with_prefix(&m0, "backup_test_store_3");
    api.set_remote_hash(compute_manifest_hash_from_disk("backup_test_store_3"));

    // Do not create the source file
    let backup_sk = SecretKey::generate(&mut rand::thread_rng());
    let backup_pk_hex = hex::encode(backup_sk.public_key().as_bytes());
    let mgr = ManifestManager::new_with_prefix("backup_test_store_3");
    let err = mgr
        .store_file(
            BackupFileDesignator::OrbPkg,
            "pcp/missing.bin".to_string(),
            &RootKey::new_random().danger_to_json().unwrap(),
            backup_pk_hex,
        )
        .await
        .expect_err("expected invalid file error");
    assert!(err.to_string().contains("Invalid file for backup"));
}

#[tokio::test]
#[serial]
async fn test_store_file_checksum_mismatch_existing_entry() {
    let api = init_test_globals();
    api.reset();

    // Prepare manifest with one entry that has wrong checksum vs actual file
    write_global_file("orb_pkg/existing.bin", b"ACTUAL");
    let wrong_checksum = hex::encode(blake3::hash(b"DIFFERENT").as_bytes());
    let m0 = BackupManifest::V0(crate::backup::backup_format::v0::V0BackupManifest {
        files: vec![V0BackupManifestEntry {
            designator: BackupFileDesignator::OrbPkg,
            file_path: "orb_pkg/existing.bin".to_string(),
            checksum_hex: wrong_checksum,
        }],
    });
    write_manifest_with_prefix(&m0, "backup_test_store_4");
    api.set_remote_hash(compute_manifest_hash(&m0));

    // Attempt to add new file; build should fail due to mismatch on existing
    write_global_file("pcp/new.bin", b"HELLO");
    let backup_sk = SecretKey::generate(&mut rand::thread_rng());
    let backup_pk_hex = hex::encode(backup_sk.public_key().as_bytes());
    let mgr = ManifestManager::new_with_prefix("backup_test_store_4");
    let err = mgr
        .store_file(
            BackupFileDesignator::OrbPkg,
            "pcp/new.bin".to_string(),
            &RootKey::new_random().danger_to_json().unwrap(),
            backup_pk_hex,
        )
        .await
        .expect_err("expected checksum mismatch");
    assert!(err
        .to_string()
        .contains("Checksum for file with designator"));
}

#[tokio::test]
#[serial]
async fn test_store_file_checksum_mismatch_when_file_modified() {
    let api = init_test_globals();
    api.reset();

    // Prepare manifest with one entry that matches the original file contents
    write_global_file("pcp/changed.bin", b"ORIGINAL");
    let correct_checksum = hex::encode(blake3::hash(b"ORIGINAL").as_bytes());
    let m0 = BackupManifest::V0(crate::backup::backup_format::v0::V0BackupManifest {
        files: vec![V0BackupManifestEntry {
            designator: BackupFileDesignator::OrbPkg,
            file_path: "pcp/changed.bin".to_string(),
            checksum_hex: correct_checksum,
        }],
    });
    write_manifest_with_prefix(&m0, "backup_test_store_checksum_modified");
    api.set_remote_hash(compute_manifest_hash_from_disk(
        "backup_test_store_checksum_modified",
    ));

    // Modify the file on disk so it no longer matches the manifest checksum
    write_global_file("pcp/changed.bin", b"MODIFIED");

    // Also add a new source file to attempt to store (won't be reached due to mismatch)
    write_global_file("pcp/new.bin", b"HELLO");
    let backup_sk = SecretKey::generate(&mut rand::thread_rng());
    let backup_pk_hex = hex::encode(backup_sk.public_key().as_bytes());
    let mgr = ManifestManager::new_with_prefix("backup_test_store_checksum_modified");
    let err = mgr
        .store_file(
            BackupFileDesignator::OrbPkg,
            "pcp/new.bin".to_string(),
            &RootKey::new_random().danger_to_json().unwrap(),
            backup_pk_hex,
        )
        .await
        .expect_err("expected checksum mismatch after file modification");
    assert!(
        err.to_string()
            .contains("Checksum for file with designator"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
#[serial]
async fn test_store_file_fails_when_manifest_references_missing_file() {
    let api = init_test_globals();
    api.reset();

    // Prepare manifest with an entry pointing to a non-existent file
    let bogus_checksum = hex::encode(blake3::hash(b"ANY").as_bytes());
    let m0 = BackupManifest::V0(crate::backup::backup_format::v0::V0BackupManifest {
        files: vec![V0BackupManifestEntry {
            designator: BackupFileDesignator::OrbPkg,
            file_path: "pcp/missing.bin".to_string(),
            checksum_hex: bogus_checksum,
        }],
    });
    write_manifest_with_prefix(&m0, "backup_test_store_missing_file");
    api.set_remote_hash(compute_manifest_hash_from_disk(
        "backup_test_store_missing_file",
    ));

    // Create a valid new file to attempt to store (operation should fail before using it)
    write_global_file("pcp/new.bin", b"HELLO");
    let backup_sk = SecretKey::generate(&mut rand::thread_rng());
    let backup_pk_hex = hex::encode(backup_sk.public_key().as_bytes());
    let mgr = ManifestManager::new_with_prefix("backup_test_store_missing_file");
    let err = mgr
        .store_file(
            BackupFileDesignator::OrbPkg,
            "pcp/new.bin".to_string(),
            &RootKey::new_random().danger_to_json().unwrap(),
            backup_pk_hex,
        )
        .await
        .expect_err("expected invalid file error due to missing manifest entry file");
    assert!(
        err.to_string().contains("Invalid file for backup"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
#[serial]
async fn test_replace_all_files_for_designator_happy_path() {
    let api = init_test_globals();
    api.reset();

    // Prepare global source files
    write_global_file("pcp/old1.bin", b"OLD1");
    write_global_file("pcp/old2.bin", b"OLD2");
    write_global_file("docs/keep.bin", b"KEEP");

    // Initial manifest with two Orb entries and one Document entry
    let m0 = BackupManifest::V0(crate::backup::backup_format::v0::V0BackupManifest {
        files: vec![
            V0BackupManifestEntry {
                designator: BackupFileDesignator::OrbPkg,
                file_path: "pcp/old1.bin".to_string(),
                checksum_hex: hex::encode(blake3::hash(b"OLD1").as_bytes()),
            },
            V0BackupManifestEntry {
                designator: BackupFileDesignator::OrbPkg,
                file_path: "pcp/old2.bin".to_string(),
                checksum_hex: hex::encode(blake3::hash(b"OLD2").as_bytes()),
            },
            V0BackupManifestEntry {
                designator: BackupFileDesignator::DocumentPkg,
                file_path: "docs/keep.bin".to_string(),
                checksum_hex: hex::encode(blake3::hash(b"KEEP").as_bytes()),
            },
        ],
    });
    write_manifest_with_prefix(&m0, "backup_test_replace_1");
    api.set_remote_hash(compute_manifest_hash(&m0));

    // New target file
    write_global_file("pcp/new.bin", b"NEWFILE");

    // Backup pubkey and root
    let backup_sk = SecretKey::generate(&mut rand::thread_rng());
    let backup_pk_hex = hex::encode(backup_sk.public_key().as_bytes());
    let root_json = RootKey::new_random().danger_to_json().unwrap();

    let mgr = ManifestManager::new_with_prefix("backup_test_replace_1");
    mgr.replace_all_files_for_designator(
        BackupFileDesignator::OrbPkg,
        "pcp/new.bin".to_string(),
        &root_json,
        backup_pk_hex,
    )
    .await
    .unwrap();

    // Manifest updated and committed
    let committed = read_manifest_bytes("backup_test_replace_1");
    let committed: serde_json::Value = serde_json::from_slice(&committed).unwrap();
    assert_eq!(committed["version"], "V0");
    // previous manifest hash field removed, verify only file set
    let files = committed["manifest"]["files"].as_array().unwrap();
    // 1 (new orb) + 1 (existing document)
    assert_eq!(files.len(), 2);
    // Exactly one orb entry, path is the new file
    let orb_entries: Vec<_> = files
        .iter()
        .filter(|v| v["designator"] == "orb_pkg")
        .collect();
    assert_eq!(orb_entries.len(), 1);
    assert_eq!(orb_entries[0]["file_path"], "pcp/new.bin");
    // Document entry preserved
    let doc_entries: Vec<_> = files
        .iter()
        .filter(|v| v["designator"] == "document_pkg")
        .collect();
    assert_eq!(doc_entries.len(), 1);
    assert_eq!(doc_entries[0]["file_path"], "docs/keep.bin");
}

#[tokio::test]
#[serial]
async fn test_remove_file_happy_and_not_found() {
    let api = init_test_globals();
    api.reset();

    // Prepare global source files
    write_global_file("pcp/target.bin", b"TO-REMOVE");
    write_global_file("docs/keep.bin", b"KEEP");

    // Initial manifest with two entries (one to be removed)
    let m0 = BackupManifest::V0(crate::backup::backup_format::v0::V0BackupManifest {
        files: vec![
            V0BackupManifestEntry {
                designator: BackupFileDesignator::OrbPkg,
                file_path: "pcp/target.bin".to_string(),
                checksum_hex: hex::encode(blake3::hash(b"TO-REMOVE").as_bytes()),
            },
            V0BackupManifestEntry {
                designator: BackupFileDesignator::DocumentPkg,
                file_path: "docs/keep.bin".to_string(),
                checksum_hex: hex::encode(blake3::hash(b"KEEP").as_bytes()),
            },
        ],
    });
    write_manifest_with_prefix(&m0, "backup_test_remove_1");
    api.set_remote_hash(compute_manifest_hash(&m0));

    // Backup pubkey and root
    let backup_sk = SecretKey::generate(&mut rand::thread_rng());
    let backup_pk_hex = hex::encode(backup_sk.public_key().as_bytes());
    let root_json = RootKey::new_random().danger_to_json().unwrap();

    let mgr = ManifestManager::new_with_prefix("backup_test_remove_1");

    // Remove existing file
    mgr.remove_file(
        "pcp/target.bin".to_string(),
        &root_json,
        backup_pk_hex.clone(),
    )
    .await
    .unwrap();

    // Manifest now contains only the document entry
    let committed = read_manifest_bytes("backup_test_remove_1");
    let committed: serde_json::Value = serde_json::from_slice(&committed).unwrap();
    let files = committed["manifest"]["files"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["designator"], "document_pkg");
    assert_eq!(files[0]["file_path"], "docs/keep.bin");

    // Second removal of the same file should error and not sync again
    let err = mgr
        .remove_file("pcp/target.bin".to_string(), &root_json, backup_pk_hex)
        .await
        .expect_err("expected file-not-found error");
    assert!(err.to_string().contains("File not found in manifest"));
}

#[tokio::test]
#[serial]
async fn test_sync_changes_uploads_one_complete_backup() {
    let api = init_test_globals();
    api.reset();
    let prefix = "backup_test_batch";
    let before = BackupManifest::V0(V0BackupManifest {
        files: vec![
            V0BackupManifestEntry {
                designator: BackupFileDesignator::OrbPkg,
                file_path: "orb/old.bin".into(),
                checksum_hex: hex::encode(blake3::hash(b"old").as_bytes()),
            },
            V0BackupManifestEntry {
                designator: BackupFileDesignator::DocumentPkg,
                file_path: "docs/remove.bin".into(),
                checksum_hex: hex::encode(blake3::hash(b"remove").as_bytes()),
            },
            V0BackupManifestEntry {
                designator: BackupFileDesignator::DocumentPkg,
                file_path: "docs/keep.bin".into(),
                checksum_hex: hex::encode(blake3::hash(b"keep").as_bytes()),
            },
        ],
    });
    write_manifest_with_prefix(&before, prefix);
    api.set_remote_hash(compute_manifest_hash(&before));
    let expected_files = [
        ("docs/keep.bin", b"keep".as_slice()),
        ("docs/new.bin", b"new".as_slice()),
        ("orb/one.bin", b"one".as_slice()),
        ("orb/two.bin", b"two".as_slice()),
    ];
    for (path, contents) in expected_files {
        write_global_file(path, contents);
    }
    let key = SecretKey::generate(&mut rand::thread_rng());
    ManifestManager::new_with_prefix(prefix)
        .sync_changes(
            &RootKey::new_random().danger_to_json().unwrap(),
            hex::encode(key.public_key().as_bytes()),
            vec![
                BackupFileChange::Put {
                    designator: BackupFileDesignator::DocumentPkg,
                    path: "docs/new.bin".into(),
                },
                BackupFileChange::Remove {
                    path: "docs/remove.bin".into(),
                },
                BackupFileChange::ReplaceFiles {
                    designator: BackupFileDesignator::OrbPkg,
                    paths: vec!["orb/one.bin".into(), "orb/two.bin".into()],
                },
            ],
        )
        .await
        .unwrap();

    let uploaded = api.state.lock().unwrap().last_sync.clone().unwrap();
    assert_eq!(api.state.lock().unwrap().sync_count, 1);
    assert_eq!(
        uploaded.current_manifest_hash,
        compute_manifest_hash(&before)
    );
    assert_eq!(
        uploaded.new_manifest_hash,
        compute_manifest_hash_from_disk(prefix)
    );
    let archive = key.unseal(&uploaded.sealed_backup).unwrap();
    let BackupFormat::V0(backup) = BackupFormat::from_bytes(&archive).unwrap();
    assert_eq!(backup.files.len(), expected_files.len());
    for (path, contents) in expected_files {
        let file = backup.files.iter().find(|file| file.path == path).unwrap();
        assert_eq!(file.data, contents);
    }
}

#[tokio::test]
#[serial]
async fn test_sync_changes_failure_preserves_manifest() {
    let api = init_test_globals();
    let prefix = "backup_test_batch_failure";
    let manager = ManifestManager::new_with_prefix(prefix);
    let root = RootKey::new_random().danger_to_json().unwrap();
    let key = SecretKey::generate(&mut rand::thread_rng());
    let public_key = hex::encode(key.public_key().as_bytes());
    write_global_file("batch/valid.bin", b"valid");
    let cases = [
        BackupFileChange::Put {
            designator: BackupFileDesignator::OrbPkg,
            path: "batch/missing.bin".into(),
        },
        BackupFileChange::Remove {
            path: "batch/missing.bin".into(),
        },
        BackupFileChange::ReplaceFiles {
            designator: BackupFileDesignator::OrbPkg,
            paths: vec!["batch/valid.bin".into(), "batch/missing.bin".into()],
        },
    ];
    for failing_change in cases {
        api.reset();
        write_manifest_with_prefix(&BackupManifest::default(), prefix);
        let before = read_manifest_bytes(prefix);
        manager
            .sync_changes(
                &root,
                public_key.clone(),
                vec![
                    BackupFileChange::Put {
                        designator: BackupFileDesignator::OrbPkg,
                        path: "batch/valid.bin".into(),
                    },
                    failing_change,
                ],
            )
            .await
            .expect_err("an invalid edit must reject the whole batch");
        assert_eq!(read_manifest_bytes(prefix), before);
        assert!(api.state.lock().unwrap().last_sync.is_none());
    }
}

#[tokio::test]
#[serial]
async fn test_sync_changes_recreates_missing_remote_without_local_changes() {
    let api = init_test_globals();
    api.reset();
    let prefix = "backup_test_batch_missing_remote";
    let path = "batch/existing.bin";
    write_global_file(path, b"existing");
    let manifest = BackupManifest::V0(V0BackupManifest {
        files: vec![V0BackupManifestEntry {
            designator: BackupFileDesignator::OrbPkg,
            file_path: path.into(),
            checksum_hex: hex::encode(blake3::hash(b"existing").as_bytes()),
        }],
    });
    write_manifest_with_prefix(&manifest, prefix);
    api.set_no_remote_backup();
    let key = SecretKey::generate(&mut rand::thread_rng());
    ManifestManager::new_with_prefix(prefix)
        .replace_all_files_for_designator(
            BackupFileDesignator::OrbPkg,
            path.into(),
            &RootKey::new_random().danger_to_json().unwrap(),
            hex::encode(key.public_key().as_bytes()),
        )
        .await
        .unwrap();
    let uploaded = api.state.lock().unwrap().last_sync.clone().unwrap();
    assert_eq!(
        uploaded.current_manifest_hash,
        BackupManifest::default_hash_hex()
    );
    assert_eq!(uploaded.new_manifest_hash, compute_manifest_hash(&manifest));
    assert_eq!(api.state.lock().unwrap().sync_count, 1);
}

#[tokio::test]
#[serial]
async fn test_sync_changes_empty_batch_needs_no_credentials_or_manifest() {
    let api = init_test_globals();
    api.reset();
    ManifestManager::new_with_prefix("backup_test_empty_batch")
        .sync_changes("", String::new(), vec![])
        .await
        .unwrap();
    assert_eq!(api.state.lock().unwrap().sync_count, 0);
}

// =========================
// BackupManager tests
// =========================

fn helper_compare_backups(source: &BackupFormat, target: &BackupFormat) -> bool {
    let BackupFormat::V0(source_backup) = source;
    let BackupFormat::V0(target_backup) = target;
    source_backup.root_secret == target_backup.root_secret
        && source_backup.files == target_backup.files
}

#[test]
fn test_backup_module_enum() {
    assert_eq!(
        BackupFileDesignator::OrbPkg.to_string(),
        "orb_pkg".to_string()
    );
    assert_eq!(
        BackupFileDesignator::DocumentPkg.to_string(),
        "document_pkg".to_string()
    );
    assert_eq!(
        BackupFileDesignator::FacePkg.to_string(),
        "face_pkg".to_string()
    );

    assert_eq!(
        BackupFileDesignator::from_str("orb_pkg").unwrap(),
        BackupFileDesignator::OrbPkg
    );
    assert_eq!(
        BackupFileDesignator::from_str("document_pkg").unwrap(),
        BackupFileDesignator::DocumentPkg
    );
    assert_eq!(
        BackupFileDesignator::from_str("face_pkg").unwrap(),
        BackupFileDesignator::FacePkg
    );

    assert_eq!(
        serde_json::to_string(&BackupFileDesignator::OrbPkg).unwrap(),
        "\"orb_pkg\""
    );
    assert_eq!(
        serde_json::to_string(&BackupFileDesignator::DocumentPkg).unwrap(),
        "\"document_pkg\""
    );
    assert_eq!(
        serde_json::to_string(&BackupFileDesignator::FacePkg).unwrap(),
        "\"face_pkg\""
    );
}

#[test]
#[serial]
fn test_create_sealed_backup_with_prf_for_new_user() {
    ensure_fs_initialized();
    let manager = BackupManager::new();

    // Example root secret seed
    let root_secret =
        "{\"version\":\"V1\",\"key\":\"2111111111111111111111111111111111111111111111111111111111111111\"}".to_string();
    // Example passkey PRF result - converted from base64url "Z6myXXzS4Ry6eBrx1L6Rxz01YeWo-8KQTLbC8nSsrjc=" to hex
    let prf_result =
        "67a9b25d7cd2e11cba781af1d4be91c73d3561e5a8fbc2904cb6c2f274acae37".to_string();

    let result = manager
        .create_sealed_backup_for_new_user(
            &root_secret,
            prf_result.clone(),
            FactorType::Prf,
        )
        .expect("Failed to create sealed backup with PRF for new user");

    // Try to decrypt sealed_backup_data using encrypted_backup_keypair and
    // original PRF result
    let prf_factor_secret =
        SecretKey::from_slice(&hex::decode(&prf_result).unwrap()).unwrap();
    let decrypted_backup_keypair_bytes = prf_factor_secret
        .unseal(&hex::decode(&result.encrypted_backup_keypair).unwrap())
        .unwrap();
    let decrypted_backup_keypair =
        SecretKey::from_slice(&decrypted_backup_keypair_bytes).unwrap();
    let decrypted_backup = decrypted_backup_keypair
        .unseal(&result.sealed_backup_data)
        .unwrap();

    assert!(helper_compare_backups(
        &BackupFormat::from_bytes(&decrypted_backup).unwrap(),
        &BackupFormat::V0(V0Backup {
            root_secret: RootKey::from_json(&root_secret).unwrap(),
            files: vec![]
        })
    ));

    // The backup shouldn't decrypt using incorrect factor secret
    let original_factor_secret = hex::decode(&prf_result).unwrap();
    let mut bitflipped_factor_secret = original_factor_secret;
    bitflipped_factor_secret[3] ^= 1;
    let bitflipped_factor_secret =
        SecretKey::from_slice(&bitflipped_factor_secret).unwrap();
    let decryption_error = bitflipped_factor_secret
        .unseal(&hex::decode(&result.encrypted_backup_keypair).unwrap())
        .expect_err("Expected decryption to fail with bitflipped factor secret");
    assert_eq!(decryption_error.to_string(), "aead::Error");

    // Try to re-encrypt the backup using just the public key
    let new_backup = BackupFormat::V0(V0Backup {
        root_secret: RootKey::from_json(&root_secret).unwrap(),
        files: vec![V0BackupFile {
            data: b"Hello, World!".to_vec(),
            checksum: hex::decode(
                "288a86a79f20a3d6dccdca7713beaed178798296bdfa7913fa2a62d9727bf8f8",
            )
            .unwrap()
            .try_into()
            .unwrap(),
            path: "documents/file1.txt".to_string(),
            designator: BackupFileDesignator::DocumentPkg,
        }],
    });
    let re_encrypted_backup =
        PublicKey::from_slice(&hex::decode(result.backup_keypair_public_key).unwrap())
            .unwrap()
            .seal(&mut rand::thread_rng(), &new_backup.to_bytes().unwrap())
            .unwrap();

    // Decrypt the re-encrypted backup using the backup keypair
    let re_decrypted_backup = decrypted_backup_keypair
        .unseal(&re_encrypted_backup)
        .unwrap();
    assert!(helper_compare_backups(
        &BackupFormat::from_bytes(&re_decrypted_backup).unwrap(),
        &new_backup
    ));
}

#[test]
#[serial]
fn test_decrypt_sealed_backup_with_prf() {
    ensure_fs_initialized();
    let manager = BackupManager::new();

    // Example root secret seed
    let root_secret =
        "{\"version\":\"V1\",\"key\":\"2111111111111111111111111111111111111111111111111111111111111111\"}".to_string();
    // Example passkey PRF result - converted from base64url "Z6myXXzS4Ry6eBrx1L6Rxz01YeWo-8KQTLbC8nSsrjc=" to hex
    let prf_result =
        "67a9b25d7cd2e11cba781af1d4be91c73d3561e5a8fbc2904cb6c2f274acae37".to_string();

    let create_result = manager
        .create_sealed_backup_for_new_user(
            &root_secret,
            prf_result.clone(),
            FactorType::Prf,
        )
        .expect("Failed to create sealed backup with PRF for new user");

    // Decrypt it
    let decrypted = manager
        .decrypt_and_unpack_sealed_backup(
            &create_result.sealed_backup_data,
            create_result.encrypted_backup_keypair.clone(),
            prf_result.clone(),
            FactorType::Prf,
        )
        .unwrap();

    assert_eq!(
        decrypted.backup_keypair_public_key,
        create_result.backup_keypair_public_key
    );
    assert_eq!(
        decrypted.root_key_json,
        RootKey::from_json(&root_secret)
            .unwrap()
            .danger_to_json()
            .unwrap()
    );

    // Test with incorrect factor secret
    let mut incorrect_factor_secret = hex::decode(&prf_result).unwrap();
    incorrect_factor_secret[15] ^= 1;
    let incorrect_factor_secret = hex::encode(incorrect_factor_secret);

    let decryption_error = manager
        .decrypt_and_unpack_sealed_backup(
            &create_result.sealed_backup_data,
            create_result.encrypted_backup_keypair.clone(),
            incorrect_factor_secret,
            FactorType::Prf,
        )
        .expect_err("Expected decryption to fail with incorrect factor secret");
    assert_eq!(
        decryption_error.to_string(),
        "Failed to decrypt backup keypair"
    );

    // Test with incorrect encrypted backup keypair
    let mut incorrect_encrypted_backup_keypair =
        hex::decode(&create_result.encrypted_backup_keypair).unwrap();
    incorrect_encrypted_backup_keypair[0] ^= 1;
    let incorrect_encrypted_backup_keypair =
        hex::encode(incorrect_encrypted_backup_keypair);

    let decryption_error = manager
        .decrypt_and_unpack_sealed_backup(
            &create_result.sealed_backup_data,
            incorrect_encrypted_backup_keypair,
            prf_result,
            FactorType::Prf,
        )
        .expect_err(
            "Expected decryption to fail with incorrect encrypted backup keypair",
        );
    assert_eq!(
        decryption_error.to_string(),
        "Failed to decrypt backup keypair"
    );
}

/// This test the case where the user creates a backup with no files. The user then restores
/// the backup to a new device. This ensures the user ends up with the same manifest hash as the
/// original device and the remote.
#[tokio::test]
#[serial]
async fn test_decrypt_and_unpack_default_manifest_hash() {
    let manager = BackupManager::new();
    ensure_fs_initialized();

    // Example root secret seed
    let root_secret =
        "{\"version\":\"V1\",\"key\":\"2111111111111111111111111111111111111111111111111111111111111111\"}".to_string();
    let prf_result =
        "67a9b25d7cd2e11cba781af1d4be91c73d3561e5a8fbc2904cb6c2f274acae37".to_string();

    let create_result = manager
        .create_sealed_backup_for_new_user(
            &root_secret,
            prf_result.clone(),
            FactorType::Prf,
        )
        .expect("Failed to create sealed backup with PRF for new user");

    let decrypted = manager
        .decrypt_and_unpack_sealed_backup(
            &create_result.sealed_backup_data,
            create_result.encrypted_backup_keypair.clone(),
            prf_result,
            FactorType::Prf,
        )
        .unwrap();

    assert_eq!(
        decrypted.backup_keypair_public_key,
        create_result.backup_keypair_public_key
    );

    let manifest = get_manifest_from_disk("backup_manager");
    let unpacked_manifest_hash = compute_manifest_hash(&manifest);
    assert_eq!(unpacked_manifest_hash, create_result.manifest_hash);
}

#[test]
#[serial]
fn test_unpack_writes_files_and_manifest() {
    ensure_fs_initialized();
    // Arrange filesystem: use the already-initialized global filesystem (tests set it once).
    // We don't replace it if already set; we just assert via the global handle.
    let manager = BackupManager::new();

    // Create a backup with a couple of files resembling real paths
    let root_secret = RootKey::new_random();
    let files = vec![
        V0BackupFile {
            data: b"hello-orb".to_vec(),
            checksum: blake3::hash(b"hello-orb").as_bytes().to_owned(),
            path: "orb_pkg/personal_custody/pcp-1234.bin".to_string(),
            designator: BackupFileDesignator::OrbPkg,
        },
        V0BackupFile {
            data: b"doc-blob".to_vec(),
            checksum: blake3::hash(b"doc-blob").as_bytes().to_owned(),
            path: "document_pkg/document_personal_custody/passport-1.bin".to_string(),
            designator: BackupFileDesignator::DocumentPkg,
        },
    ];
    let unsealed = BackupFormat::V0(V0Backup { root_secret, files });
    let unsealed_bytes = unsealed.to_bytes().unwrap();

    // Encrypt sealed backup using a one-off keypair and then decrypt via manager path
    let backup_sk = SecretKey::generate(&mut rand::thread_rng());
    let sealed = backup_sk
        .public_key()
        .seal(&mut rand::thread_rng(), &unsealed_bytes)
        .unwrap();

    // Factor secret wraps the backup keypair
    let factor_sk = SecretKey::generate(&mut rand::thread_rng());
    let encrypted_backup_keypair = factor_sk
        .public_key()
        .seal(&mut rand::thread_rng(), &backup_sk.to_bytes())
        .unwrap();

    // Act: decrypt and unpack
    let _ = manager
        .decrypt_and_unpack_sealed_backup(
            &sealed,
            hex::encode(encrypted_backup_keypair),
            hex::encode(factor_sk.to_bytes()),
            FactorType::Prf,
        )
        .unwrap();

    // Assert: files exist at expected paths (global filesystem, no prefix)
    let global_fs = unscoped_filesystem();
    assert!(global_fs
        .file_exists("orb_pkg/personal_custody/pcp-1234.bin")
        .unwrap());
    assert!(global_fs
        .file_exists("document_pkg/document_personal_custody/passport-1.bin")
        .unwrap());

    // Manifest is written under backup_manager/manifest.json
    let manifest_bytes = read_manifest_bytes("backup_manager");
    let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
    assert_eq!(manifest["version"], "V0");
    let files_array = manifest["manifest"]["files"].as_array().unwrap();
    assert_eq!(files_array.len(), 2);
    // Checksums match stored values
    let checksum0 = &files_array[0]["checksum_hex"];
    let checksum1 = &files_array[1]["checksum_hex"];
    assert!(checksum0.is_string());
    assert!(checksum1.is_string());
}

/// Seals `files` into a backup and returns the arguments
/// `decrypt_and_unpack_sealed_backup` expects.
fn seal_backup_for_unpacking(files: Vec<V0BackupFile>) -> (Vec<u8>, String, String) {
    let unsealed = BackupFormat::V0(V0Backup {
        root_secret: RootKey::new_random(),
        files,
    });
    let unsealed_bytes = unsealed.to_bytes().unwrap();

    let backup_sk = SecretKey::generate(&mut rand::thread_rng());
    let sealed = backup_sk
        .public_key()
        .seal(&mut rand::thread_rng(), &unsealed_bytes)
        .unwrap();

    let factor_sk = SecretKey::generate(&mut rand::thread_rng());
    let encrypted_backup_keypair = factor_sk
        .public_key()
        .seal(&mut rand::thread_rng(), &backup_sk.to_bytes())
        .unwrap();

    (
        sealed,
        hex::encode(encrypted_backup_keypair),
        hex::encode(factor_sk.to_bytes()),
    )
}

/// A backup payload carries attacker-controlled paths. One the filesystem refuses must
/// abort the whole restore before anything is written, not part-way through it.
#[test]
#[serial]
fn test_unpack_rejects_the_whole_payload_on_an_unusable_path() {
    ensure_fs_initialized();
    let manager = BackupManager::new();

    let reserved = format!(
        "{}/planted.bin",
        crate::primitives::filesystem::ATOMIC_STAGED_DIRECTORY
    );
    for hostile_path in [reserved.as_str(), "./", "."] {
        let good_path = format!("orb_pkg/before-{}.bin", hostile_path.len());
        let files = vec![
            V0BackupFile {
                data: b"written-first".to_vec(),
                checksum: blake3::hash(b"written-first").as_bytes().to_owned(),
                path: good_path.clone(),
                designator: BackupFileDesignator::OrbPkg,
            },
            V0BackupFile {
                data: b"hostile".to_vec(),
                checksum: blake3::hash(b"hostile").as_bytes().to_owned(),
                path: hostile_path.to_string(),
                designator: BackupFileDesignator::DocumentPkg,
            },
        ];
        let (sealed, keypair, factor) = seal_backup_for_unpacking(files);

        let result = manager.decrypt_and_unpack_sealed_backup(
            &sealed,
            keypair,
            factor,
            FactorType::Prf,
        );
        let Err(err) = result else {
            panic!("expected `{hostile_path}` to be rejected");
        };
        assert!(
            err.to_string().contains("Invalid file for backup"),
            "unexpected error for `{hostile_path}`: {err}"
        );

        // The valid entry ahead of it must not have been written either.
        assert!(
            !unscoped_filesystem().file_exists(&good_path).unwrap(),
            "`{hostile_path}` left a partially applied restore behind"
        );
    }
}

#[test]
#[serial]
fn test_unpack_rejects_two_entries_resolving_to_one_file() {
    ensure_fs_initialized();
    let manager = BackupManager::new();

    for alias in ["orb_pkg/./aliased.bin", "orb_pkg/Aliased.bin"] {
        let files = vec![
            V0BackupFile {
                data: b"first".to_vec(),
                checksum: blake3::hash(b"first").as_bytes().to_owned(),
                path: "orb_pkg/aliased.bin".to_string(),
                designator: BackupFileDesignator::OrbPkg,
            },
            V0BackupFile {
                data: b"second".to_vec(),
                checksum: blake3::hash(b"second").as_bytes().to_owned(),
                path: alias.to_string(),
                designator: BackupFileDesignator::DocumentPkg,
            },
        ];
        let (sealed, keypair, factor) = seal_backup_for_unpacking(files);

        let result = manager.decrypt_and_unpack_sealed_backup(
            &sealed,
            keypair,
            factor,
            FactorType::Prf,
        );
        let Err(err) = result else {
            panic!("expected `{alias}` to be rejected as an alias");
        };
        assert!(err.to_string().contains("Invalid file for backup"), "{err}");
        assert!(!unscoped_filesystem()
            .file_exists("orb_pkg/aliased.bin")
            .unwrap());
    }
}

#[test]
#[serial]
fn test_unpack_writes_files_and_manifest_unicode() {
    ensure_fs_initialized();
    let manager = BackupManager::new();

    // Create a backup with Unicode file paths
    let root_secret = RootKey::new_random();
    let files = vec![
        V0BackupFile {
            data: b"bonjour".to_vec(),
            checksum: blake3::hash(b"bonjour").as_bytes().to_owned(),
            path: "orb_pkg/personal_custody/résumé-αβγ.bin".to_string(),
            designator: BackupFileDesignator::OrbPkg,
        },
        V0BackupFile {
            data: b"merhaba".to_vec(),
            checksum: blake3::hash(b"merhaba").as_bytes().to_owned(),
            path: "document_pkg/İstanbul/ŞĞÜ-çö.bin".to_string(),
            designator: BackupFileDesignator::DocumentPkg,
        },
        V0BackupFile {
            data: b"sawasdee".to_vec(),
            checksum: blake3::hash(b"sawasdee").as_bytes().to_owned(),
            path: "document_pkg/ไทย/บีน.bin".to_string(),
            designator: BackupFileDesignator::DocumentPkg,
        },
    ];
    let unsealed = BackupFormat::V0(V0Backup { root_secret, files });
    let unsealed_bytes = unsealed.to_bytes().unwrap();

    // Encrypt sealed backup using a one-off keypair and then decrypt via manager path
    let backup_sk = SecretKey::generate(&mut rand::thread_rng());
    let sealed = backup_sk
        .public_key()
        .seal(&mut rand::thread_rng(), &unsealed_bytes)
        .unwrap();

    // Factor secret wraps the backup keypair
    let factor_sk = SecretKey::generate(&mut rand::thread_rng());
    let encrypted_backup_keypair = factor_sk
        .public_key()
        .seal(&mut rand::thread_rng(), &backup_sk.to_bytes())
        .unwrap();

    // Act: decrypt and unpack
    let _ = manager
        .decrypt_and_unpack_sealed_backup(
            &sealed,
            hex::encode(encrypted_backup_keypair),
            hex::encode(factor_sk.to_bytes()),
            FactorType::Prf,
        )
        .unwrap();

    // Assert: files exist at expected paths (global filesystem, no prefix)
    let global_fs = unscoped_filesystem();
    assert!(global_fs
        .file_exists("orb_pkg/personal_custody/résumé-αβγ.bin")
        .unwrap());
    assert!(global_fs
        .file_exists("document_pkg/İstanbul/ŞĞÜ-çö.bin")
        .unwrap());
    assert!(global_fs.file_exists("document_pkg/ไทย/บีน.bin").unwrap());

    // Manifest is written under backup_manager/manifest.json and includes the paths
    let manifest_bytes = read_manifest_bytes("backup_manager");
    let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
    assert_eq!(manifest["version"], "V0");
    let files_array = manifest["manifest"]["files"].as_array().unwrap();
    let paths: std::collections::HashSet<String> = files_array
        .iter()
        .map(|v| v["file_path"].as_str().unwrap().to_string())
        .collect();
    assert!(paths.contains("orb_pkg/personal_custody/résumé-αβγ.bin"));
    assert!(paths.contains("document_pkg/İstanbul/ŞĞÜ-çö.bin"));
    assert!(paths.contains("document_pkg/ไทย/บีน.bin"));
}

fn backup_file(
    designator: BackupFileDesignator,
    path: &str,
    data: &[u8],
) -> V0BackupFile {
    V0BackupFile {
        data: data.to_vec(),
        checksum: blake3::hash(data).as_bytes().to_owned(),
        path: path.to_string(),
        designator,
    }
}

fn manifest_entry_for(
    designator: BackupFileDesignator,
    path: &str,
    data: &[u8],
) -> V0BackupManifestEntry {
    V0BackupManifestEntry {
        designator,
        file_path: path.to_string(),
        checksum_hex: hex::encode(blake3::hash(data).as_bytes()),
    }
}

fn write_local_manifest(entries: Vec<V0BackupManifestEntry>) -> BackupManifest {
    let manifest = BackupManifest::V0(V0BackupManifest { files: entries });
    ManifestManager::new().write_manifest(&manifest).unwrap();
    manifest
}

fn read_local_manifest() -> BackupManifest {
    serde_json::from_slice(&read_manifest_bytes("backup_manager")).unwrap()
}

fn designator_restore_backup(
    files: Vec<V0BackupFile>,
) -> (Vec<u8>, String, String, String) {
    let entries = files
        .iter()
        .map(|file| manifest_entry_for(file.designator.clone(), &file.path, &file.data))
        .collect();

    let backup_hash =
        compute_manifest_hash(&BackupManifest::V0(V0BackupManifest { files: entries }));

    let (sealed, keypair, factor) = seal_backup_for_unpacking(files);
    (sealed, keypair, factor, backup_hash)
}

#[tokio::test]
#[serial]
async fn test_designator_unpack_restores_only_that_designator_and_syncs_merged_manifest(
) {
    let api = init_test_globals();
    api.reset();
    let fs = unscoped_filesystem();
    let orb_path = "designator_restore/orb_pkg/encrypted-package-a.dat";
    let document_path = "designator_restore/document_pkg/doc.dat";
    let vault_path = "designator_restore/vault/export.json";
    let stale_orb_path = "designator_restore/orb_pkg/encrypted-package-old.dat";

    fs.write_file(document_path, b"newer-local-document")
        .unwrap();

    fs.write_file(vault_path, b"newer-local-vault").unwrap();

    let kept_entries = || {
        vec![
            manifest_entry_for(
                BackupFileDesignator::DocumentPkg,
                document_path,
                b"newer-local-document",
            ),
            manifest_entry_for(
                BackupFileDesignator::CredentialVault,
                vault_path,
                b"newer-local-vault",
            ),
        ]
    };

    let mut local_entries = kept_entries();
    local_entries.push(manifest_entry_for(
        BackupFileDesignator::OrbPkg,
        stale_orb_path,
        b"missing-on-disk",
    ));
    write_local_manifest(local_entries);

    let (sealed, keypair, factor, backup_hash) = designator_restore_backup(vec![
        backup_file(BackupFileDesignator::OrbPkg, orb_path, b"backed-up-orb"),
        backup_file(
            BackupFileDesignator::DocumentPkg,
            document_path,
            b"older-backed-up-document",
        ),
        backup_file(
            BackupFileDesignator::CredentialVault,
            vault_path,
            b"older-backed-up-vault",
        ),
    ]);

    api.set_remote_hash(backup_hash.clone());

    BackupManager::new()
        .decrypt_and_unpack_sealed_backup_designator(
            sealed,
            keypair,
            factor,
            FactorType::Prf,
            BackupFileDesignator::OrbPkg,
        )
        .await
        .unwrap();

    assert_eq!(fs.read_file(orb_path).unwrap(), b"backed-up-orb");
    assert_eq!(
        fs.read_file(document_path).unwrap(),
        b"newer-local-document"
    );
    assert_eq!(fs.read_file(vault_path).unwrap(), b"newer-local-vault");

    let mut expected_entries = kept_entries();
    expected_entries.push(manifest_entry_for(
        BackupFileDesignator::OrbPkg,
        orb_path,
        b"backed-up-orb",
    ));

    let expected_manifest = BackupManifest::V0(V0BackupManifest {
        files: expected_entries,
    });

    assert_eq!(read_local_manifest(), expected_manifest);

    let state = api.state.lock().unwrap().clone();
    let last_sync = state.last_sync.expect("merged manifest should be synced");
    assert_eq!(state.sync_count, 1);
    assert_eq!(last_sync.current_manifest_hash, backup_hash);
    assert_eq!(
        last_sync.new_manifest_hash,
        compute_manifest_hash(&expected_manifest)
    );

    let orb_files = ManifestManager::new()
        .list_files(BackupFileDesignator::OrbPkg)
        .await
        .unwrap();

    assert_eq!(orb_files, vec![orb_path.to_string()]);
}

#[tokio::test]
#[serial]
async fn test_designator_unpack_requires_a_local_manifest() {
    let api = init_test_globals();
    api.reset();
    ManifestManager::new().danger_delete_manifest().unwrap();
    let orb_path = "designator_restore_no_manifest/orb_pkg/encrypted-package-a.dat";
    let (sealed, keypair, factor, backup_hash) =
        designator_restore_backup(vec![backup_file(
            BackupFileDesignator::OrbPkg,
            orb_path,
            b"backed-up-orb",
        )]);

    api.set_remote_hash(backup_hash);

    let result = BackupManager::new()
        .decrypt_and_unpack_sealed_backup_designator(
            sealed,
            keypair,
            factor,
            FactorType::Prf,
            BackupFileDesignator::OrbPkg,
        )
        .await;

    assert!(
        matches!(result, Err(BackupError::ManifestNotFound)),
        "{result:?}"
    );

    assert!(!unscoped_filesystem().file_exists(orb_path).unwrap());
    assert_eq!(api.state.lock().unwrap().sync_count, 0);
}

#[tokio::test]
#[serial]
async fn test_designator_unpack_rejects_a_path_owned_by_another_designator() {
    let api = init_test_globals();
    api.reset();
    let fs = unscoped_filesystem();
    let shared_path = "designator_restore_collision/shared.dat";
    fs.write_file(shared_path, b"local-document").unwrap();

    let local_manifest = write_local_manifest(vec![manifest_entry_for(
        BackupFileDesignator::DocumentPkg,
        shared_path,
        b"local-document",
    )]);

    let (sealed, keypair, factor, backup_hash) =
        designator_restore_backup(vec![backup_file(
            BackupFileDesignator::OrbPkg,
            "designator_restore_collision/SHARED.dat",
            b"backed-up-orb",
        )]);

    api.set_remote_hash(backup_hash);

    let result = BackupManager::new()
        .decrypt_and_unpack_sealed_backup_designator(
            sealed,
            keypair,
            factor,
            FactorType::Prf,
            BackupFileDesignator::OrbPkg,
        )
        .await;

    let Err(err) = result else {
        panic!("expected the colliding path to be rejected");
    };

    assert!(err.to_string().contains("Invalid file for backup"), "{err}");
    assert_eq!(fs.read_file(shared_path).unwrap(), b"local-document");
    assert_eq!(read_local_manifest(), local_manifest);
    assert_eq!(api.state.lock().unwrap().sync_count, 0);
}

#[tokio::test]
#[serial]
async fn test_designator_unpack_rejects_an_alias_of_a_path_owned_by_another_designator()
{
    let api = init_test_globals();
    api.reset();
    let fs = unscoped_filesystem();
    let shared_path = "designator_restore_alias/docs/shared.dat";
    fs.write_file(shared_path, b"local-document").unwrap();

    let local_manifest = write_local_manifest(vec![manifest_entry_for(
        BackupFileDesignator::DocumentPkg,
        shared_path,
        b"local-document",
    )]);

    for alias in [
        "designator_restore_alias/./docs/shared.dat",
        "designator_restore_alias//docs/shared.dat",
    ] {
        let (sealed, keypair, factor, backup_hash) =
            designator_restore_backup(vec![backup_file(
                BackupFileDesignator::OrbPkg,
                alias,
                b"backed-up-orb",
            )]);

        api.set_remote_hash(backup_hash);

        let result = BackupManager::new()
            .decrypt_and_unpack_sealed_backup_designator(
                sealed,
                keypair,
                factor,
                FactorType::Prf,
                BackupFileDesignator::OrbPkg,
            )
            .await;

        let Err(err) = result else {
            panic!("expected the aliased path {alias} to be rejected");
        };

        assert!(err.to_string().contains("Invalid file for backup"), "{err}");
        assert_eq!(fs.read_file(shared_path).unwrap(), b"local-document");
        assert_eq!(read_local_manifest(), local_manifest);
    }

    assert_eq!(api.state.lock().unwrap().sync_count, 0);
}

#[tokio::test]
#[serial]
async fn test_designator_unpack_without_backup_files_drops_local_entries() {
    let api = init_test_globals();
    api.reset();
    let fs = unscoped_filesystem();
    let document_path = "designator_restore_empty/document_pkg/doc.dat";
    fs.write_file(document_path, b"local-document").unwrap();

    let document_entry = || {
        manifest_entry_for(
            BackupFileDesignator::DocumentPkg,
            document_path,
            b"local-document",
        )
    };

    write_local_manifest(vec![
        document_entry(),
        manifest_entry_for(
            BackupFileDesignator::OrbPkg,
            "designator_restore_empty/orb_pkg/gone.dat",
            b"gone",
        ),
    ]);

    let (sealed, keypair, factor, backup_hash) =
        designator_restore_backup(vec![backup_file(
            BackupFileDesignator::DocumentPkg,
            document_path,
            b"older-backed-up-document",
        )]);

    api.set_remote_hash(backup_hash);

    BackupManager::new()
        .decrypt_and_unpack_sealed_backup_designator(
            sealed,
            keypair,
            factor,
            FactorType::Prf,
            BackupFileDesignator::OrbPkg,
        )
        .await
        .unwrap();

    let expected_manifest = BackupManifest::V0(V0BackupManifest {
        files: vec![document_entry()],
    });

    assert_eq!(fs.read_file(document_path).unwrap(), b"local-document");
    assert_eq!(read_local_manifest(), expected_manifest);
    assert_eq!(
        api.state.lock().unwrap().remote_manifest_hash_hex,
        Some(compute_manifest_hash(&expected_manifest))
    );
}

#[tokio::test]
#[serial]
async fn test_designator_unpack_rejects_a_backup_that_is_not_the_remote_head() {
    let api = init_test_globals();
    api.reset();
    let fs = unscoped_filesystem();
    let orb_path = "designator_restore_stale/orb_pkg/encrypted-package-a.dat";

    let local_manifest = write_local_manifest(vec![]);

    let (sealed, keypair, factor, _) = designator_restore_backup(vec![backup_file(
        BackupFileDesignator::OrbPkg,
        orb_path,
        b"older-backed-up-orb",
    )]);

    api.set_remote_hash(hex::encode([7_u8; 32]));

    let result = BackupManager::new()
        .decrypt_and_unpack_sealed_backup_designator(
            sealed,
            keypair,
            factor,
            FactorType::Prf,
            BackupFileDesignator::OrbPkg,
        )
        .await;

    assert!(
        matches!(result, Err(BackupError::RemoteAheadStaleError)),
        "{result:?}"
    );

    assert!(!fs.file_exists(orb_path).unwrap());
    assert_eq!(read_local_manifest(), local_manifest);
    assert_eq!(api.state.lock().unwrap().sync_count, 0);
}

#[tokio::test]
#[serial]
async fn test_designator_unpack_keeps_the_old_manifest_when_sync_fails_and_can_retry() {
    let api = init_test_globals();
    api.reset();
    let orb_path = "designator_restore_sync_error/orb_pkg/encrypted-package-a.dat";
    let document_path = "designator_restore_sync_error/document_pkg/doc.dat";
    unscoped_filesystem()
        .write_file(document_path, b"local-document")
        .unwrap();

    let document_entry = || {
        manifest_entry_for(
            BackupFileDesignator::DocumentPkg,
            document_path,
            b"local-document",
        )
    };

    let local_manifest = write_local_manifest(vec![document_entry()]);

    let files = vec![backup_file(
        BackupFileDesignator::OrbPkg,
        orb_path,
        b"backed-up-orb",
    )];

    let (sealed, keypair, factor, backup_hash) = designator_restore_backup(files);

    api.set_remote_hash(backup_hash);
    api.set_sync_error_bad_status(503, b"unavailable".to_vec());

    let result = BackupManager::new()
        .decrypt_and_unpack_sealed_backup_designator(
            sealed.clone(),
            keypair.clone(),
            factor.clone(),
            FactorType::Prf,
            BackupFileDesignator::OrbPkg,
        )
        .await;

    assert!(result.is_err(), "{result:?}");
    assert_eq!(read_local_manifest(), local_manifest);
    assert_eq!(api.state.lock().unwrap().sync_count, 0);

    BackupManager::new()
        .decrypt_and_unpack_sealed_backup_designator(
            sealed,
            keypair,
            factor,
            FactorType::Prf,
            BackupFileDesignator::OrbPkg,
        )
        .await
        .unwrap();

    let expected_manifest = BackupManifest::V0(V0BackupManifest {
        files: vec![
            document_entry(),
            manifest_entry_for(
                BackupFileDesignator::OrbPkg,
                orb_path,
                b"backed-up-orb",
            ),
        ],
    });

    assert_eq!(read_local_manifest(), expected_manifest);
    assert_eq!(api.state.lock().unwrap().sync_count, 1);
}

#[tokio::test]
#[serial]
async fn test_designator_unpack_accepts_a_remote_already_at_the_merged_manifest() {
    let api = init_test_globals();
    api.reset();
    let document_path = "designator_restore_lost_response/document_pkg/doc.dat";
    let orb_path = "designator_restore_lost_response/orb_pkg/encrypted-package-a.dat";
    unscoped_filesystem()
        .write_file(document_path, b"newer-local-document")
        .unwrap();

    let document_entry = || {
        manifest_entry_for(
            BackupFileDesignator::DocumentPkg,
            document_path,
            b"newer-local-document",
        )
    };

    write_local_manifest(vec![document_entry()]);

    let (sealed, keypair, factor, _) = designator_restore_backup(vec![
        backup_file(BackupFileDesignator::OrbPkg, orb_path, b"backed-up-orb"),
        backup_file(
            BackupFileDesignator::DocumentPkg,
            document_path,
            b"older-backed-up-document",
        ),
    ]);

    let expected_manifest = BackupManifest::V0(V0BackupManifest {
        files: vec![
            document_entry(),
            manifest_entry_for(
                BackupFileDesignator::OrbPkg,
                orb_path,
                b"backed-up-orb",
            ),
        ],
    });

    api.set_remote_hash(compute_manifest_hash(&expected_manifest));

    BackupManager::new()
        .decrypt_and_unpack_sealed_backup_designator(
            sealed,
            keypair,
            factor,
            FactorType::Prf,
            BackupFileDesignator::OrbPkg,
        )
        .await
        .unwrap();

    assert_eq!(read_local_manifest(), expected_manifest);
    assert_eq!(api.state.lock().unwrap().sync_count, 0);
}

#[tokio::test]
#[serial]
async fn test_designator_unpack_without_a_remote_backup_only_saves_locally() {
    let api = init_test_globals();
    api.reset();
    let orb_path = "designator_restore_no_remote/orb_pkg/encrypted-package-a.dat";

    write_local_manifest(vec![]);

    let (sealed, keypair, factor, _) = designator_restore_backup(vec![backup_file(
        BackupFileDesignator::OrbPkg,
        orb_path,
        b"backed-up-orb",
    )]);

    api.set_no_remote_backup();

    BackupManager::new()
        .decrypt_and_unpack_sealed_backup_designator(
            sealed,
            keypair,
            factor,
            FactorType::Prf,
            BackupFileDesignator::OrbPkg,
        )
        .await
        .unwrap();

    assert_eq!(
        read_local_manifest(),
        BackupManifest::V0(V0BackupManifest {
            files: vec![manifest_entry_for(
                BackupFileDesignator::OrbPkg,
                orb_path,
                b"backed-up-orb",
            )],
        })
    );

    assert_eq!(api.state.lock().unwrap().sync_count, 0);
}

#[test]
#[serial]
fn test_re_encrypt_backup() {
    ensure_fs_initialized();
    let manager = BackupManager::new();

    // Example root secret seed
    let root_secret: String =
        "{\"version\":\"V0\",\"key\":\"2111111111111111111111111111111111111111111111111111111111111111\"}".to_string();
    // Example passkey PRF result - converted from base64url "Z6myXXzS4Ry6eBrx1L6Rxz01YeWo-8KQTLbC8nSsrjc=" to hex
    let prf_result =
        "67a9b25d7cd2e11cba781af1d4be91c73d3561e5a8fbc2904cb6c2f274acae37".to_string();
    // New factor secret
    let new_factor_secret = SecretKey::generate(&mut rand::thread_rng());

    let create_result = manager
        .create_sealed_backup_for_new_user(
            &root_secret,
            prf_result.clone(),
            FactorType::Prf,
        )
        .expect("Failed to create sealed backup with PRF for new user");

    // Re-encrypt the backup
    let re_encrypted_backup = manager
        .add_new_factor(
            create_result.encrypted_backup_keypair.clone(),
            prf_result.clone(),
            hex::encode(new_factor_secret.to_bytes()),
            FactorType::Prf,
            FactorType::IcloudKeychain,
        )
        .expect("Failed to re-encrypt backup keypair with new factor secret");

    // Decrypt the re-encrypted backup keypair
    let decrypted_backup_keypair_bytes = new_factor_secret
        .unseal(
            &hex::decode(&re_encrypted_backup.encrypted_backup_keypair_with_new_factor)
                .unwrap(),
        )
        .expect("Failed to decrypt re-encrypted backup keypair");

    let decrypted_backup_keypair =
        SecretKey::from_slice(&decrypted_backup_keypair_bytes).unwrap();
    let decrypted_backup = decrypted_backup_keypair
        .unseal(&create_result.sealed_backup_data)
        .expect("Failed to decrypt backup data");

    assert!(helper_compare_backups(
        &BackupFormat::from_bytes(&decrypted_backup).unwrap(),
        &BackupFormat::V0(V0Backup {
            root_secret: RootKey::from_json(&root_secret).unwrap(),
            files: vec![]
        })
    ));

    // Test with incorrect existing factor secret
    let mut incorrect_existing_factor_secret = hex::decode(&prf_result).unwrap();
    incorrect_existing_factor_secret[10] ^= 1;
    let decryption_error = manager
        .add_new_factor(
            create_result.encrypted_backup_keypair,
            hex::encode(incorrect_existing_factor_secret),
            hex::encode(new_factor_secret.to_bytes()),
            FactorType::Prf,
            FactorType::IcloudKeychain,
        )
        .expect_err(
            "Expected decryption to fail with incorrect existing factor secret",
        );
    assert_eq!(
        decryption_error.to_string(),
        "Failed to decrypt backup keypair"
    );
}

#[test]
fn test_sign_with_backup_account_key_returns_valid_signature() {
    let manager = BackupManager::new();
    let root_secret = format!("{{\"version\":\"V1\",\"key\":\"{}\"}}", "1".repeat(64));
    let challenge = b"test challenge";

    let sig_b64 = manager
        .sign_with_backup_account_key(&root_secret, challenge)
        .expect("signing should succeed");

    // Decode the base64 DER signature and parse it
    let sig_der =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &sig_b64)
            .expect("signature should be valid base64");
    let sig = Signature::from_der(&sig_der).expect("should be valid DER signature");

    // Derive the public key from the same root secret and verify
    let root_key = RootKey::from_json(&root_secret).unwrap();
    let secret_key = root_key.derive_backup_account_key().unwrap();
    let verifying_key = VerifyingKey::from(&k256::ecdsa::SigningKey::from(secret_key));
    verifying_key
        .verify(challenge, &sig)
        .expect("signature should verify against the derived public key");
}

#[test]
fn test_sign_with_backup_account_key_is_deterministic() {
    let manager = BackupManager::new();
    let root_secret = format!("{{\"version\":\"V1\",\"key\":\"{}\"}}", "1".repeat(64));
    let challenge = b"deterministic check";

    let sig1 = manager
        .sign_with_backup_account_key(&root_secret, challenge)
        .expect("first sign");
    let sig2 = manager
        .sign_with_backup_account_key(&root_secret, challenge)
        .expect("second sign");

    assert_eq!(sig1, sig2);
}

#[test]
fn test_sign_with_backup_account_key_invalid_root_secret() {
    let manager = BackupManager::new();
    let err = manager
        .sign_with_backup_account_key("not json", b"challenge")
        .expect_err("should fail with invalid root secret");

    assert!(err.to_string().contains("Invalid root secret"));
}

// SECTION: Turnkey backup-account stamp tests

fn known_root_secret() -> String {
    format!("{{\"version\":\"V1\",\"key\":\"{}\"}}", "1".repeat(64))
}

/// Compressed SEC1 hex of the backup-account public key derived from
/// [`known_root_secret`]. Cross-checked against `test_derive_public_backup_account_key`.
///
/// NOTE this is **NOT** a sensitive value, it's a public key for a test key.
const KNOWN_BACKUP_ACCOUNT_PUBLIC_KEY: &str =
    "039797dc9fec4e3d3f2f27173ba0faac160ee2f803954e8552c308da22ab40ab5c";

#[test]
fn test_get_backup_account_returns_public_key() {
    let manager = BackupManager::new();
    let root_secret = known_root_secret();

    let account = manager
        .get_backup_account(siegel_from_str(&root_secret))
        .expect("deriving backup account should succeed");

    // Turnkey's `API_KEY_CURVE_SECP256K1` expects compressed SEC1 hex: 66 chars, no `0x`,
    // leading `02`/`03` parity byte.
    assert_eq!(account.public_key.len(), 66);
    assert!(
        account.public_key.starts_with("02") || account.public_key.starts_with("03")
    );
    assert!(account.public_key.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(account.public_key, KNOWN_BACKUP_ACCOUNT_PUBLIC_KEY);

    // The remote-service id is the same key with the `backup_account_` prefix.
    assert_eq!(
        account.id,
        format!("backup_account_{KNOWN_BACKUP_ACCOUNT_PUBLIC_KEY}")
    );

    // Cross-check against the underlying `RootKey` derivation.
    let derived = RootKey::from_json(&root_secret)
        .unwrap()
        .derive_public_backup_account_key()
        .unwrap();
    assert_eq!(derived, account.public_key);
}

#[test]
fn test_stamp_with_backup_account_key_produces_valid_secp256k1_stamp() {
    let turnkey = crate::backup::turnkey::Turnkey::new();
    let manager = BackupManager::new();
    let root_secret = known_root_secret();
    let body = serde_json::json!({"example": 123}).to_string();

    let stamp = turnkey
        .stamp_with_backup_account_key(siegel_from_str(&root_secret), body.clone())
        .expect("stamping should succeed");

    // Decode and inspect the stamp.
    let decoded = URL_SAFE_NO_PAD.decode(&stamp).unwrap();
    let decoded: serde_json::Value = serde_json::from_slice(&decoded).unwrap();

    assert_eq!(
        decoded["scheme"].as_str().unwrap(),
        "SIGNATURE_SCHEME_TK_API_SECP256K1"
    );

    // The stamped public key must be the same key the reset_user is registered with.
    let public_key_hex = decoded["publicKey"].as_str().unwrap();
    let registered = manager
        .get_backup_account(siegel_from_str(&root_secret))
        .unwrap()
        .public_key;
    assert_eq!(public_key_hex, registered);
    assert_eq!(public_key_hex, KNOWN_BACKUP_ACCOUNT_PUBLIC_KEY);

    // The signature is a valid ECDSA-secp256k1 signature of SHA256(body) under that key.
    // `Verifier::verify` hashes the message with SHA256 internally, and k256 rejects
    // high-S signatures, so a successful verify also proves low-S normalization.
    let sig_der = hex::decode(decoded["signature"].as_str().unwrap()).unwrap();
    let signature = Signature::from_der(&sig_der).unwrap();
    let verifying_key =
        VerifyingKey::from_sec1_bytes(&hex::decode(public_key_hex).unwrap()).unwrap();
    verifying_key
        .verify(body.as_bytes(), &signature)
        .expect("stamp signature must verify against the backup-account public key");
}

#[test]
fn test_stamp_with_backup_account_key_rejects_invalid_body() {
    let turnkey = crate::backup::turnkey::Turnkey::new();
    let root_secret = known_root_secret();

    let err = turnkey
        .stamp_with_backup_account_key(
            siegel_from_str(&root_secret),
            "not json".to_string(),
        )
        .expect_err("should fail with invalid stamp body");
    assert_eq!(err.to_string(), "Failed to decode request body as JSON");
}

#[test]
fn test_stamp_with_backup_account_key_rejects_invalid_root_secret() {
    let turnkey = crate::backup::turnkey::Turnkey::new();

    let err = turnkey
        .stamp_with_backup_account_key(
            siegel_from_str("not json"),
            serde_json::json!({"example": 123}).to_string(),
        )
        .expect_err("should fail with invalid root secret");
    assert!(err.to_string().contains("Invalid root secret"));
}
