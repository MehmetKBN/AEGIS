use serde::{Deserialize, Serialize};
use std::fmt;

pub type IpcResult<T> = Result<T, IpcError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IpcErrorCode {
    InvalidInput,
    VaultSetupRequired,
    SessionLocked,
    AuthFailed,
    AuthLockedOut,
    WindowsHelloUnavailable,
    WindowsHelloCancelled,
    SandboxRestricted,
    NetworkIneligibleForTrust,
    UnauthorizedAction,
    BrokerUnavailable,
    VaultCorrupted,
    StorageFailure,
    ResourceNotReady,
    RateLimited,
    InternalFailure,
}

impl IpcErrorCode {
    pub const fn default_message_key(self) -> &'static str {
        match self {
            Self::InvalidInput => "ERR_IPC_INVALID_INPUT",
            Self::VaultSetupRequired => "ERR_IPC_VAULT_SETUP_REQUIRED",
            Self::SessionLocked => "ERR_IPC_SESSION_LOCKED",
            Self::AuthFailed => "ERR_IPC_AUTH_FAILED",
            Self::AuthLockedOut => "ERR_IPC_AUTH_LOCKED_OUT",
            Self::WindowsHelloUnavailable => "ERR_IPC_WINDOWS_HELLO_UNAVAILABLE",
            Self::WindowsHelloCancelled => "ERR_IPC_WINDOWS_HELLO_CANCELLED",
            Self::SandboxRestricted => "ERR_IPC_SANDBOX_RESTRICTED",
            Self::NetworkIneligibleForTrust => "ERR_IPC_NETWORK_INELIGIBLE",
            Self::UnauthorizedAction => "ERR_IPC_UNAUTHORIZED_ACTION",
            Self::BrokerUnavailable => "ERR_IPC_BROKER_UNAVAILABLE",
            Self::VaultCorrupted => "ERR_IPC_VAULT_CORRUPTED",
            Self::StorageFailure => "ERR_IPC_STORAGE_FAILURE",
            Self::ResourceNotReady => "ERR_IPC_RESOURCE_NOT_READY",
            Self::RateLimited => "ERR_IPC_RATE_LIMITED",
            Self::InternalFailure => "ERR_IPC_INTERNAL_FAILURE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpcError {
    pub code: IpcErrorCode,
    pub message_key: String,
    pub correlation_id: Option<String>,
    pub retry_after_seconds: Option<u64>,
}

impl IpcError {
    pub fn from_code(code: IpcErrorCode) -> Self {
        Self {
            code,
            message_key: code.default_message_key().to_owned(),
            correlation_id: None,
            retry_after_seconds: None,
        }
    }

    pub fn with_correlation_id(mut self, correlation_id: Option<String>) -> Self {
        self.correlation_id = correlation_id;
        self
    }

    pub fn with_retry_after(mut self, seconds: u64) -> Self {
        self.retry_after_seconds = Some(seconds);
        self
    }

    pub fn invalid_input() -> Self {
        Self::from_code(IpcErrorCode::InvalidInput)
    }

    pub fn vault_setup_required() -> Self {
        Self::from_code(IpcErrorCode::VaultSetupRequired)
    }

    pub fn session_locked() -> Self {
        Self::from_code(IpcErrorCode::SessionLocked)
    }

    pub fn auth_failed() -> Self {
        Self::from_code(IpcErrorCode::AuthFailed)
    }

    pub fn auth_locked_out(seconds: u64) -> Self {
        Self::from_code(IpcErrorCode::AuthLockedOut).with_retry_after(seconds)
    }

    pub fn windows_hello_unavailable() -> Self {
        Self::from_code(IpcErrorCode::WindowsHelloUnavailable)
    }

    pub fn windows_hello_cancelled() -> Self {
        Self::from_code(IpcErrorCode::WindowsHelloCancelled)
    }

    pub fn sandbox_restricted() -> Self {
        Self::from_code(IpcErrorCode::SandboxRestricted)
    }

    pub fn network_ineligible_for_trust() -> Self {
        Self::from_code(IpcErrorCode::NetworkIneligibleForTrust)
    }

    pub fn unauthorized_action() -> Self {
        Self::from_code(IpcErrorCode::UnauthorizedAction)
    }

    pub fn broker_unavailable() -> Self {
        Self::from_code(IpcErrorCode::BrokerUnavailable)
    }

    pub fn vault_corrupted() -> Self {
        Self::from_code(IpcErrorCode::VaultCorrupted)
    }

    pub fn storage_failure() -> Self {
        Self::from_code(IpcErrorCode::StorageFailure)
    }

    pub fn resource_not_ready() -> Self {
        Self::from_code(IpcErrorCode::ResourceNotReady)
    }

    pub fn internal_failure() -> Self {
        Self::from_code(IpcErrorCode::InternalFailure)
    }
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message_key)
    }
}

impl std::error::Error for IpcError {}

impl From<std::io::Error> for IpcError {
    fn from(_value: std::io::Error) -> Self {
        Self::internal_failure()
    }
}

impl From<serde_json::Error> for IpcError {
    fn from(_value: serde_json::Error) -> Self {
        Self::invalid_input()
    }
}
