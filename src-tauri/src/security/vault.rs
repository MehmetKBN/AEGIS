use crate::security::dpapi::{
    protect_arbitrary_dpapi_blob, protect_master_key_bytes, restrict_path_to_current_user,
    unprotect_arbitrary_dpapi_blob, unprotect_master_key_bytes, MASTER_KEY_BYTES,
};
use aegis_core::{
    validate_idle_timeout_minutes, validate_pin_format, IpcError, VaultProvisioningState,
    DEFAULT_IDLE_TIMEOUT_MINUTES,
};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const VAULT_ENVELOPE_VERSION: u32 = 1;
const VAULT_DIRECTORY_NAME: &str = "AEGIS-LAN";
const VAULT_FILE_NAME: &str = "vault.bin";
const DATABASE_FILE_NAME: &str = "aegis_telemetry.db";
const VAULT_LOCKOUT_DPAPI_ENTROPY: &[u8] =
    b"AEGIS-LAN::VAULT-LOCKOUT-METADATA-V1::WINDOWS-X64";

const ARGON2_M_COST_KIB: u32 = 65_536;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PersistedPinLockoutState {
    pub failed_pin_attempts: u32,
    pub lockout_until_utc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VaultDiskEnvelope {
    version: u32,
    wrapped_master_key_hex: String,
    argon2_pin_phc: String,
    idle_timeout_minutes: u32,
    created_at_utc: String,
    #[serde(default)]
    wrapped_lockout_metadata_hex: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VaultManager {
    base_dir: Option<PathBuf>,
}

fn wrap_lockout_metadata_hex(state: &PersistedPinLockoutState) -> Result<String, IpcError> {
    let plain_json = serde_json::to_vec(state).map_err(|_| IpcError::internal_failure())?;
    let wrapped = protect_arbitrary_dpapi_blob(&plain_json, VAULT_LOCKOUT_DPAPI_ENTROPY)
        .map_err(|_| IpcError::internal_failure())?;
    Ok(hex::encode(wrapped))
}

fn unwrap_lockout_metadata_hex(hex_str: &str) -> Result<PersistedPinLockoutState, IpcError> {
    let wrapped = hex::decode(hex_str).map_err(|_| IpcError::vault_corrupted())?;
    if wrapped.is_empty() {
        return Err(IpcError::vault_corrupted());
    }
    let plain = unprotect_arbitrary_dpapi_blob(&wrapped, VAULT_LOCKOUT_DPAPI_ENTROPY)
        .map_err(|_| IpcError::vault_corrupted())?;
    let parsed: PersistedPinLockoutState =
        serde_json::from_slice(&plain).map_err(|_| IpcError::vault_corrupted())?;
    if let Some(ref ts) = parsed.lockout_until_utc {
        if chrono::DateTime::parse_from_rfc3339(ts).is_err() {
            return Err(IpcError::vault_corrupted());
        }
    }
    Ok(parsed)
}

impl VaultManager {
    pub fn from_local_app_data() -> Self {
        let resolved = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty() && p.is_absolute())
            .map(|root| root.join(VAULT_DIRECTORY_NAME));
        Self { base_dir: resolved }
    }

    pub fn with_base_dir(base_dir: PathBuf) -> Self {
        let valid = if base_dir.as_os_str().is_empty() {
            None
        } else {
            Some(base_dir)
        };
        Self { base_dir: valid }
    }

    pub fn without_base_dir_for_test() -> Self {
        Self { base_dir: None }
    }

    fn require_base_dir(&self) -> Result<&Path, IpcError> {
        self.base_dir
            .as_deref()
            .ok_or_else(IpcError::storage_failure)
    }

    pub fn vault_file_path(&self) -> Result<PathBuf, IpcError> {
        Ok(self.require_base_dir()?.join(VAULT_FILE_NAME))
    }

    pub fn database_file_path(&self) -> Result<PathBuf, IpcError> {
        Ok(self.require_base_dir()?.join(DATABASE_FILE_NAME))
    }

    pub fn base_dir(&self) -> Option<&Path> {
        self.base_dir.as_deref()
    }

    fn build_argon2_hasher() -> Result<Argon2<'static>, IpcError> {
        let params = Params::new(
            ARGON2_M_COST_KIB,
            ARGON2_T_COST,
            ARGON2_P_COST,
            Some(32),
        )
        .map_err(|_| IpcError::internal_failure())?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }

    fn hash_pin_argon2id(pin: &Zeroizing<String>) -> Result<String, IpcError> {
        let mut salt_bytes = Zeroizing::new([0u8; 16]);
        getrandom::fill(&mut *salt_bytes).map_err(|_| IpcError::internal_failure())?;
        let salt = SaltString::encode_b64(&*salt_bytes).map_err(|_| IpcError::internal_failure())?;
        let argon2 = Self::build_argon2_hasher()?;
        let hash = argon2
            .hash_password(pin.as_bytes(), &salt)
            .map_err(|_| IpcError::internal_failure())?;
        Ok(hash.to_string())
    }

    fn load_validated_envelope(
        &self,
    ) -> Result<Option<(VaultDiskEnvelope, PersistedPinLockoutState)>, IpcError> {
        let path = self.vault_file_path()?;
        if !path.exists() {
            return Ok(None);
        }

        let raw_bytes = fs::read(&path).map_err(|_| IpcError::vault_corrupted())?;
        if raw_bytes.is_empty() || raw_bytes.len() > 65_536 {
            return Err(IpcError::vault_corrupted());
        }

        let envelope: VaultDiskEnvelope =
            serde_json::from_slice(&raw_bytes).map_err(|_| IpcError::vault_corrupted())?;

        if envelope.version != VAULT_ENVELOPE_VERSION {
            return Err(IpcError::vault_corrupted());
        }

        if validate_idle_timeout_minutes(envelope.idle_timeout_minutes).is_err() {
            return Err(IpcError::vault_corrupted());
        }

        let wrapped_bytes = hex::decode(&envelope.wrapped_master_key_hex)
            .map_err(|_| IpcError::vault_corrupted())?;
        if wrapped_bytes.is_empty() {
            return Err(IpcError::vault_corrupted());
        }

        if PasswordHash::new(&envelope.argon2_pin_phc).is_err() {
            return Err(IpcError::vault_corrupted());
        }

        let _ = unprotect_master_key_bytes(&wrapped_bytes)
            .map_err(|_| IpcError::vault_corrupted())?;

        let lockout_state = match envelope.wrapped_lockout_metadata_hex.as_deref() {
            Some(hex_meta) => unwrap_lockout_metadata_hex(hex_meta)?,
            None => PersistedPinLockoutState::default(),
        };

        Ok(Some((envelope, lockout_state)))
    }

    pub fn inspect_state(&self) -> (VaultProvisioningState, u32) {
        if self.base_dir.is_none() {
            return (
                VaultProvisioningState::Uninitialized,
                DEFAULT_IDLE_TIMEOUT_MINUTES,
            );
        }
        match self.load_validated_envelope() {
            Ok(Some((env, _))) => (VaultProvisioningState::Ready, env.idle_timeout_minutes),
            Ok(None) => (
                VaultProvisioningState::Uninitialized,
                DEFAULT_IDLE_TIMEOUT_MINUTES,
            ),
            Err(_) => (
                VaultProvisioningState::Corrupted,
                DEFAULT_IDLE_TIMEOUT_MINUTES,
            ),
        }
    }

    pub fn read_persisted_lockout_state(&self) -> PersistedPinLockoutState {
        match self.load_validated_envelope() {
            Ok(Some((_, lockout))) => lockout,
            _ => PersistedPinLockoutState::default(),
        }
    }

    pub fn save_persisted_lockout_state(
        &self,
        lockout: &PersistedPinLockoutState,
    ) -> Result<(), IpcError> {
        let Some((mut envelope, _)) = self.load_validated_envelope()? else {
            return Ok(());
        };
        envelope.wrapped_lockout_metadata_hex = Some(wrap_lockout_metadata_hex(lockout)?);
        self.write_envelope_atomically(&envelope)
    }

    fn write_envelope_atomically(&self, envelope: &VaultDiskEnvelope) -> Result<(), IpcError> {
        let base_dir = self.require_base_dir()?;
        fs::create_dir_all(base_dir).map_err(|_| IpcError::storage_failure())?;
        restrict_path_to_current_user(base_dir).map_err(|_| IpcError::storage_failure())?;

        let serialized =
            serde_json::to_vec_pretty(envelope).map_err(|_| IpcError::internal_failure())?;
        let temp_path = base_dir.join("vault.bin.tmp");
        let final_path = self.vault_file_path()?;

        fs::write(&temp_path, &serialized).map_err(|_| IpcError::storage_failure())?;
        restrict_path_to_current_user(&temp_path).map_err(|_| IpcError::storage_failure())?;
        fs::rename(&temp_path, &final_path).map_err(|_| IpcError::storage_failure())?;
        restrict_path_to_current_user(&final_path).map_err(|_| IpcError::storage_failure())?;

        Ok(())
    }

    pub fn initialize_new_vault(
        &self,
        pin: &Zeroizing<String>,
        idle_timeout_minutes: u32,
    ) -> Result<Zeroizing<[u8; MASTER_KEY_BYTES]>, IpcError> {
        validate_pin_format(pin)?;
        validate_idle_timeout_minutes(idle_timeout_minutes)?;

        let vault_path = self.vault_file_path()?;
        if vault_path.exists() {
            return Err(IpcError::unauthorized_action());
        }

        let mut master_key = Zeroizing::new([0u8; MASTER_KEY_BYTES]);
        getrandom::fill(&mut *master_key).map_err(|_| IpcError::internal_failure())?;

        let wrapped_blob =
            protect_master_key_bytes(&master_key).map_err(|_| IpcError::internal_failure())?;
        let pin_phc = Self::hash_pin_argon2id(pin)?;
        let initial_lockout_hex = wrap_lockout_metadata_hex(&PersistedPinLockoutState::default())?;

        let envelope = VaultDiskEnvelope {
            version: VAULT_ENVELOPE_VERSION,
            wrapped_master_key_hex: hex::encode(wrapped_blob),
            argon2_pin_phc: pin_phc,
            idle_timeout_minutes,
            created_at_utc: Utc::now().to_rfc3339(),
            wrapped_lockout_metadata_hex: Some(initial_lockout_hex),
        };

        self.write_envelope_atomically(&envelope)?;
        Ok(master_key)
    }

    pub fn verify_pin_constant_time(
        &self,
        candidate_pin: &Zeroizing<String>,
    ) -> Result<bool, IpcError> {
        let Some((envelope, _)) = self.load_validated_envelope()? else {
            return Err(IpcError::vault_setup_required());
        };

        let parsed_hash = PasswordHash::new(&envelope.argon2_pin_phc)
            .map_err(|_| IpcError::vault_corrupted())?;
        let verifier = Argon2::default();

        Ok(verifier
            .verify_password(candidate_pin.as_bytes(), &parsed_hash)
            .is_ok())
    }

    pub fn unwrap_master_key(&self) -> Result<Zeroizing<[u8; MASTER_KEY_BYTES]>, IpcError> {
        let Some((envelope, _)) = self.load_validated_envelope()? else {
            return Err(IpcError::vault_setup_required());
        };

        let wrapped_bytes = hex::decode(&envelope.wrapped_master_key_hex)
            .map_err(|_| IpcError::vault_corrupted())?;
        unprotect_master_key_bytes(&wrapped_bytes).map_err(|_| IpcError::vault_corrupted())
    }

    pub fn update_persisted_idle_timeout(&self, minutes: u32) -> Result<(), IpcError> {
        validate_idle_timeout_minutes(minutes)?;
        let Some((mut envelope, lockout)) = self.load_validated_envelope()? else {
            return Err(IpcError::vault_setup_required());
        };
        envelope.idle_timeout_minutes = minutes;
        if envelope.wrapped_lockout_metadata_hex.is_none() {
            envelope.wrapped_lockout_metadata_hex = Some(wrap_lockout_metadata_hex(&lockout)?);
        }
        self.write_envelope_atomically(&envelope)
    }

    pub fn remove_corrupted_storage_files(&self) -> Result<(), IpcError> {
        let base_dir = self.require_base_dir()?;
        let db_path = self.database_file_path()?;
        let candidates = [
            self.vault_file_path()?,
            base_dir.join("vault.bin.tmp"),
            db_path.clone(),
            PathBuf::from(format!("{}-wal", db_path.display())),
            PathBuf::from(format!("{}-shm", db_path.display())),
        ];

        for file_path in candidates {
            if file_path.exists() {
                fs::remove_file(&file_path).map_err(|_| IpcError::storage_failure())?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::IpcErrorCode;

    #[test]
    fn vault_initializes_64mib_argon2id_verifies_legacy_phc_persists_dpapi_lockout_and_fails_closed() {
        let missing_dir_vault = VaultManager::without_base_dir_for_test();
        let test_pin = Zeroizing::new("739204".to_owned());
        assert_eq!(
            missing_dir_vault
                .initialize_new_vault(&test_pin, 15)
                .err()
                .map(|e| e.code),
            Some(IpcErrorCode::StorageFailure)
        );

        let temp_dir =
            std::env::temp_dir().join(format!("aegis_vault_test_{}", uuid::Uuid::new_v4()));
        let manager = VaultManager::with_base_dir(temp_dir.clone());

        assert_eq!(
            manager.inspect_state().0,
            VaultProvisioningState::Uninitialized
        );

        let wrong_pin = Zeroizing::new("000000".to_owned());
        let created_key = manager.initialize_new_vault(&test_pin, 15);
        assert!(created_key.is_ok());
        assert_eq!(manager.inspect_state(), (VaultProvisioningState::Ready, 15));

        if let Ok(vault_path) = manager.vault_file_path() {
            let raw_text = fs::read_to_string(vault_path).unwrap_or_default();
            assert!(raw_text.contains("m=65536,t=3,p=1"));
        }

        assert_eq!(manager.verify_pin_constant_time(&test_pin), Ok(true));
        assert_eq!(manager.verify_pin_constant_time(&wrong_pin), Ok(false));

        let persisted_lockout = PersistedPinLockoutState {
            failed_pin_attempts: 5,
            lockout_until_utc: Some("2026-11-30T12:00:00Z".to_owned()),
        };
        assert!(manager.save_persisted_lockout_state(&persisted_lockout).is_ok());
        assert_eq!(manager.read_persisted_lockout_state(), persisted_lockout);

        let legacy_params = Params::new(19_456, 2, 1, Some(32));
        assert!(legacy_params.is_ok());
        if let Ok(lp) = legacy_params {
            let legacy_argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, lp);
            let salt = SaltString::encode_b64(&[7u8; 16]);
            assert!(salt.is_ok());
            if let Ok(s) = salt {
                let legacy_phc = legacy_argon
                    .hash_password(test_pin.as_bytes(), &s)
                    .map(|h| h.to_string())
                    .unwrap_or_default();
                assert!(legacy_phc.contains("m=19456,t=2,p=1"));
                if let Ok(Some((mut env, _))) = manager.load_validated_envelope() {
                    env.argon2_pin_phc = legacy_phc;
                    env.wrapped_lockout_metadata_hex = None;
                    assert!(manager.write_envelope_atomically(&env).is_ok());
                }
                assert_eq!(manager.verify_pin_constant_time(&test_pin), Ok(true));
                assert_eq!(manager.verify_pin_constant_time(&wrong_pin), Ok(false));
            }
        }

        let unwrapped = manager.unwrap_master_key();
        assert!(unwrapped.is_ok());
        if let (Ok(k1), Ok(k2)) = (created_key, unwrapped) {
            assert_eq!(&*k1, &*k2);
        }

        if let Ok(vp) = manager.vault_file_path() {
            assert!(fs::write(vp, b"corrupted_payload").is_ok());
        }
        assert_eq!(manager.inspect_state().0, VaultProvisioningState::Corrupted);

        assert!(manager.remove_corrupted_storage_files().is_ok());
        assert_eq!(
            manager.inspect_state().0,
            VaultProvisioningState::Uninitialized
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
