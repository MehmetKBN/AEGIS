use crate::security::dpapi::MASTER_KEY_BYTES;
use crate::security::vault::{PersistedPinLockoutState, VaultManager};
use crate::storage::EncryptedStorage;
use aegis_core::{
    compute_pin_lockout_seconds, IpcError, SessionLockState, SessionStatus, VaultProvisioningState,
    WindowsHelloAvailability, DEFAULT_IDLE_TIMEOUT_MINUTES,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug)]
pub struct SessionController {
    active_master_key: Option<Zeroizing<[u8; MASTER_KEY_BYTES]>>,
    active_storage: Option<EncryptedStorage>,
    failed_pin_attempts: u32,
    lockout_until: Option<Instant>,
    lockout_until_utc: Option<DateTime<Utc>>,
    last_activity: Instant,
    idle_timeout_minutes: u32,
}

impl Drop for SessionController {
    fn drop(&mut self) {
        self.lock_immediately();
    }
}

impl SessionController {
    pub fn new_locked(initial_idle_timeout_minutes: u32) -> Self {
        Self {
            active_master_key: None,
            active_storage: None,
            failed_pin_attempts: 0,
            lockout_until: None,
            lockout_until_utc: None,
            last_activity: Instant::now(),
            idle_timeout_minutes: initial_idle_timeout_minutes.max(1),
        }
    }

    pub fn from_persisted_lockout(
        initial_idle_timeout_minutes: u32,
        persisted: &PersistedPinLockoutState,
    ) -> Self {
        let now_inst = Instant::now();
        let now_utc = Utc::now();

        let mut lockout_until: Option<Instant> = None;
        let mut lockout_until_utc: Option<DateTime<Utc>> = None;

        if let Some(ref raw_ts) = persisted.lockout_until_utc {
            if let Ok(parsed) = DateTime::parse_from_rfc3339(raw_ts) {
                let deadline_utc = parsed.with_timezone(&Utc);
                if deadline_utc > now_utc {
                    let rem_secs = (deadline_utc - now_utc).num_seconds().max(1) as u64;
                    let bounded_secs = rem_secs.min(86_400);
                    lockout_until = Some(now_inst + Duration::from_secs(bounded_secs));
                    lockout_until_utc = Some(deadline_utc);
                }
            }
        }

        Self {
            active_master_key: None,
            active_storage: None,
            failed_pin_attempts: persisted.failed_pin_attempts,
            lockout_until,
            lockout_until_utc,
            last_activity: now_inst,
            idle_timeout_minutes: initial_idle_timeout_minutes.max(1),
        }
    }

    pub fn export_persisted_lockout_state(&mut self, now: Instant) -> PersistedPinLockoutState {
        let _ = self.remaining_lockout_seconds(now);
        PersistedPinLockoutState {
            failed_pin_attempts: self.failed_pin_attempts,
            lockout_until_utc: self.lockout_until_utc.map(|dt| dt.to_rfc3339()),
        }
    }

    pub fn lock_immediately(&mut self) {
        if let Some(mut storage) = self.active_storage.take() {
            storage.close_immediately();
        }
        if let Some(mut key) = self.active_master_key.take() {
            key.zeroize();
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.active_master_key.is_some() && self.active_storage.is_some()
    }

    pub fn lock_state(&self) -> SessionLockState {
        if self.is_unlocked() {
            SessionLockState::UnlockedStandard
        } else {
            SessionLockState::Locked
        }
    }

    pub fn enforce_idle_timeout(&mut self) -> bool {
        if !self.is_unlocked() {
            return false;
        }
        let max_idle = Duration::from_secs(u64::from(self.idle_timeout_minutes) * 60);
        if self.last_activity.elapsed() >= max_idle {
            if let Some(ref storage) = self.active_storage {
                let _ = storage.append_audit_log(
                    "SESSION",
                    "IDLE_AUTO_LOCK",
                    "Session locked automatically after idle timeout elapsed.",
                );
            }
            self.lock_immediately();
            return true;
        }
        false
    }

    pub fn touch_activity(&mut self) {
        if self.is_unlocked() {
            self.last_activity = Instant::now();
        }
    }

    pub fn remaining_lockout_seconds(&mut self, now: Instant) -> u64 {
        let Some(deadline) = self.lockout_until else {
            self.lockout_until_utc = None;
            return 0;
        };
        if now >= deadline {
            self.lockout_until = None;
            self.lockout_until_utc = None;
            return 0;
        }
        deadline.duration_since(now).as_secs().max(1)
    }

    pub fn check_not_locked_out(&mut self, now: Instant) -> Result<(), IpcError> {
        let remaining = self.remaining_lockout_seconds(now);
        if remaining > 0 {
            return Err(IpcError::auth_locked_out(remaining));
        }
        Ok(())
    }

    pub fn record_pin_failure(&mut self, now: Instant) -> IpcError {
        self.failed_pin_attempts = self.failed_pin_attempts.saturating_add(1);
        let penalty_secs = compute_pin_lockout_seconds(self.failed_pin_attempts);
        if penalty_secs > 0 {
            self.lockout_until = Some(now + Duration::from_secs(penalty_secs));
            self.lockout_until_utc =
                Some(Utc::now() + ChronoDuration::seconds(i64::try_from(penalty_secs).unwrap_or(300)));
            IpcError::auth_locked_out(penalty_secs)
        } else {
            self.lockout_until = None;
            self.lockout_until_utc = None;
            IpcError::auth_failed()
        }
    }

    pub fn reset_pin_failures(&mut self) {
        self.failed_pin_attempts = 0;
        self.lockout_until = None;
        self.lockout_until_utc = None;
    }

    pub fn activate_unlocked_session(
        &mut self,
        vault: &VaultManager,
        master_key: Zeroizing<[u8; MASTER_KEY_BYTES]>,
        audit_event: &str,
        audit_summary: &str,
    ) -> Result<(), IpcError> {
        let db_path = vault.database_file_path()?;
        let storage = EncryptedStorage::open_encrypted(&db_path, &master_key)?;
        let settings = storage.read_app_settings().unwrap_or_default();
        let _ = storage.append_audit_log("SESSION", audit_event, audit_summary);

        self.idle_timeout_minutes = settings.idle_timeout_minutes;
        self.last_activity = Instant::now();
        self.reset_pin_failures();
        let _ = vault.save_persisted_lockout_state(&PersistedPinLockoutState::default());
        self.active_storage = Some(storage);
        self.active_master_key = Some(master_key);
        Ok(())
    }

    pub fn set_idle_timeout_minutes(&mut self, minutes: u32) {
        self.idle_timeout_minutes = minutes.max(1);
    }

    pub fn storage_ref(&self) -> Result<&EncryptedStorage, IpcError> {
        if !self.is_unlocked() {
            return Err(IpcError::session_locked());
        }
        self.active_storage.as_ref().ok_or_else(IpcError::session_locked)
    }

    pub fn snapshot_status(
        &mut self,
        vault_state: VaultProvisioningState,
        windows_hello: WindowsHelloAvailability,
    ) -> SessionStatus {
        let now = Instant::now();
        let lockout_remaining = self.remaining_lockout_seconds(now);
        SessionStatus {
            vault_state,
            lock_state: self.lock_state(),
            windows_hello,
            pin_configured: vault_state == VaultProvisioningState::Ready,
            failed_pin_attempts: self.failed_pin_attempts,
            lockout_remaining_seconds: lockout_remaining,
            idle_timeout_minutes: self.idle_timeout_minutes.clamp(1, 120),
        }
    }

    pub fn default_locked() -> Self {
        Self::new_locked(DEFAULT_IDLE_TIMEOUT_MINUTES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_failures_trigger_exponential_lockout_hydrate_across_restarts_and_reset_on_success() {
        let mut controller = SessionController::default_locked();
        let base = Instant::now();

        let err1 = controller.record_pin_failure(base);
        assert_eq!(err1.retry_after_seconds, None);

        let err2 = controller.record_pin_failure(base);
        assert_eq!(err2.retry_after_seconds, None);

        let err3 = controller.record_pin_failure(base);
        assert_eq!(err3.retry_after_seconds, Some(5));
        assert!(controller.check_not_locked_out(base + Duration::from_secs(2)).is_err());

        let persisted = controller.export_persisted_lockout_state(base);
        assert_eq!(persisted.failed_pin_attempts, 3);
        assert!(persisted.lockout_until_utc.is_some());

        let mut restarted = SessionController::from_persisted_lockout(15, &persisted);
        assert_eq!(restarted.failed_pin_attempts, 3);
        assert!(restarted.check_not_locked_out(Instant::now()).is_err());

        assert!(controller.check_not_locked_out(base + Duration::from_secs(6)).is_ok());

        let _ = controller.record_pin_failure(base + Duration::from_secs(6));
        let err5 = controller.record_pin_failure(base + Duration::from_secs(6));
        assert_eq!(err5.retry_after_seconds, Some(30));

        let _ = controller.record_pin_failure(base + Duration::from_secs(40));
        let err7 = controller.record_pin_failure(base + Duration::from_secs(40));
        assert_eq!(err7.retry_after_seconds, Some(120));

        controller.reset_pin_failures();
        assert_eq!(controller.failed_pin_attempts, 0);
        assert!(controller.check_not_locked_out(base + Duration::from_secs(41)).is_ok());
    }
}
