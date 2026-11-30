use crate::error::{IpcError, IpcErrorCode, IpcResult};
use crate::validation::{validate_canonical_local_executable_syntax, validate_safe_identifier};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const AEGIS_BROKER_PIPE_NAME: &str = r"\\.\pipe\aegis-lan-broker-v1";
pub const AEGIS_WFP_PROVIDER_GUID: &str = "8F4E2D1A-9C3B-4E7A-B1D5-6A0C8E2F4B90";
pub const AEGIS_WFP_SUBLAYER_GUID: &str = "3D7A9E42-51C8-4B29-9F60-2E1B4C8D7A11";
pub const MAX_BROKER_FRAME_BYTES: usize = 65_536;

pub const CRITICAL_SYSTEM_EXECUTABLES: &[&str] = &[
    "system",
    "registry",
    "memcompression",
    "svchost.exe",
    "lsass.exe",
    "lsaiso.exe",
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "explorer.exe",
    "dwm.exe",
    "sihost.exe",
    "smartscreen.exe",
    "msedgewebview2.exe",
    "wmiprvse.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "dllhost.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "mpcmdrun.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
    "wuauclt.exe",
    "usoclient.exe",
    "searchhost.exe",
    "aegis-app.exe",
    "aegis-broker.exe",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProcessEtwCounters {
    pub pid: u32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedWfpRule {
    pub rule_id: String,
    pub executable_path: String,
    pub process_name: String,
    pub outbound_filter_guid: String,
    pub inbound_filter_guid: String,
    pub created_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
pub enum BrokerRequest {
    PingStatus {},
    GetTrafficSnapshot {},
    ListManagedWfpRules {},
    BlockAppByPath {
        #[serde(rename = "executablePath")]
        executable_path: String,
    },
    UnblockAppByRuleId {
        #[serde(rename = "ruleId")]
        rule_id: String,
    },
    RemoveAllManagedRules {},
}

pub type BrokerCommand = BrokerRequest;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "camelCase", deny_unknown_fields)]
pub enum BrokerResponse {
    ServiceStatus {
        #[serde(rename = "serviceVersion")]
        service_version: String,
        #[serde(rename = "etwActive")]
        etw_active: bool,
        #[serde(rename = "wfpReady")]
        wfp_ready: bool,
        #[serde(rename = "managedRuleCount")]
        managed_rule_count: u32,
    },
    TrafficSnapshot {
        #[serde(rename = "capturedAtUtc")]
        captured_at_utc: String,
        #[serde(rename = "etwActive")]
        etw_active: bool,
        #[serde(rename = "totalRxBps")]
        total_rx_bps: u64,
        #[serde(rename = "totalTxBps")]
        total_tx_bps: u64,
        processes: Vec<ProcessEtwCounters>,
    },
    ManagedRules {
        rules: Vec<ManagedWfpRule>,
    },
    RuleApplied {
        rule: ManagedWfpRule,
    },
    RuleRemoved {
        #[serde(rename = "ruleId")]
        rule_id: String,
    },
    AllRulesRemoved {
        #[serde(rename = "removedCount")]
        removed_count: u32,
    },
    Denied {
        code: IpcErrorCode,
    },
}

pub fn extract_executable_leaf_name(path_value: &str) -> Option<&str> {
    let trimmed = path_value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let leaf = trimmed.rsplit(['\\', '/']).next()?;
    if leaf.is_empty() {
        None
    } else {
        Some(leaf)
    }
}

pub fn is_critical_system_executable(executable_name_or_path: &str) -> bool {
    let Some(leaf) = extract_executable_leaf_name(executable_name_or_path) else {
        return true;
    };
    let leaf_lower = leaf.to_ascii_lowercase();
    if CRITICAL_SYSTEM_EXECUTABLES
        .iter()
        .any(|protected| *protected == leaf_lower)
    {
        return true;
    }

    let path_lower = executable_name_or_path
        .trim()
        .replace('/', r"\")
        .to_ascii_lowercase();

    if let Ok(sys_root) = std::env::var("SystemRoot") {
        let root_clean = sys_root
            .trim()
            .trim_end_matches(['\\', '/'])
            .replace('/', r"\")
            .to_ascii_lowercase();
        if !root_clean.is_empty() {
            let sys32 = format!(r"{root_clean}\system32\");
            let syswow64 = format!(r"{root_clean}\syswow64\");
            if path_lower.starts_with(&sys32) || path_lower.starts_with(&syswow64) {
                return true;
            }
        }
    }

    path_lower.contains(r"\windows\system32\")
        || path_lower.contains(r"\windows\syswow64\")
        || path_lower.contains(r"\windows\winsxs\")
        || path_lower.contains(r"\windows\servicing\")
}

pub fn normalize_windows_verbatim_path(raw_path: &str) -> String {
    let trimmed = raw_path.trim();
    if let Some(stripped) = trimmed.strip_prefix(r"\\?\") {
        let bytes = stripped.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            return stripped.to_owned();
        }
    }
    trimmed.to_owned()
}

pub fn validate_blockable_executable_path(raw_path: &str) -> IpcResult<String> {
    let normalized = normalize_windows_verbatim_path(raw_path);
    validate_canonical_local_executable_syntax(&normalized)?;

    if normalized.contains(r"\\") {
        return Err(IpcError::invalid_input());
    }

    if is_critical_system_executable(&normalized) {
        return Err(IpcError::unauthorized_action());
    }

    Ok(normalized)
}

pub fn validate_wfp_rule_id(raw_rule_id: &str) -> IpcResult<String> {
    let trimmed = raw_rule_id.trim();
    validate_safe_identifier(trimmed, 64)?;
    Ok(trimmed.to_owned())
}

pub fn encode_broker_frame<T: Serialize>(message: &T) -> IpcResult<Vec<u8>> {
    let json_bytes = serde_json::to_vec(message).map_err(|_| IpcError::invalid_input())?;
    if json_bytes.is_empty() || json_bytes.len() > MAX_BROKER_FRAME_BYTES {
        return Err(IpcError::invalid_input());
    }
    let len_u32 = u32::try_from(json_bytes.len()).map_err(|_| IpcError::invalid_input())?;
    let mut framed = Vec::with_capacity(4 + json_bytes.len());
    framed.extend_from_slice(&len_u32.to_be_bytes());
    framed.extend_from_slice(&json_bytes);
    Ok(framed)
}

pub fn decode_broker_json_payload<T: DeserializeOwned>(payload: &[u8]) -> IpcResult<T> {
    if payload.is_empty() || payload.len() > MAX_BROKER_FRAME_BYTES {
        return Err(IpcError::invalid_input());
    }
    serde_json::from_slice::<T>(payload).map_err(|_| IpcError::invalid_input())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_pipe_messages_roundtrip_and_reject_unknown_fields_and_oversized_frames() {
        assert_eq!(AEGIS_BROKER_PIPE_NAME, r"\\.\pipe\aegis-lan-broker-v1");

        let req = BrokerRequest::BlockAppByPath {
            executable_path: r"C:\Games\Launcher\game.exe".to_owned(),
        };
        let framed = encode_broker_frame(&req);
        assert!(framed.is_ok());
        let bytes = framed.unwrap_or_default();
        assert!(bytes.len() > 4);

        let decoded: IpcResult<BrokerRequest> = decode_broker_json_payload(&bytes[4..]);
        assert_eq!(decoded, Ok(req));

        let injected_json = br#"{"op":"pingStatus","shellCmd":"whoami"}"#;
        let rejected: IpcResult<BrokerRequest> = decode_broker_json_payload(injected_json);
        assert_eq!(rejected, Err(IpcError::invalid_input()));

        let unknown_op = br#"{"op":"executeArbitraryBinary"}"#;
        let rejected_op: IpcResult<BrokerRequest> = decode_broker_json_payload(unknown_op);
        assert_eq!(rejected_op, Err(IpcError::invalid_input()));

        let oversized = vec![b'a'; MAX_BROKER_FRAME_BYTES + 1];
        let rejected_size: IpcResult<BrokerRequest> = decode_broker_json_payload(&oversized);
        assert_eq!(rejected_size, Err(IpcError::invalid_input()));
    }

    #[test]
    fn wfp_critical_system_executable_allowlist_blocks_os_and_aegis_binaries_and_traversal() {
        for protected in [
            r"C:\Windows\System32\svchost.exe",
            r"C:\Windows\System32\lsass.exe",
            r"C:\Windows\System32\csrss.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe",
            r"C:\Windows\System32\SecurityHealthService.exe",
            r"C:\Windows\explorer.exe",
            r"C:\Program Files\AEGIS\aegis-app.exe",
            r"C:\Program Files\AEGIS\aegis-broker.exe",
            r"C:\Windows\System32\drivers\tcpip.exe",
            r"C:\Windows\System32\notepad.exe",
            r"C:\Windows\SysWOW64\notepad.exe",
            r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe",
            r"C:\Program Files\Vendor\smartscreen.exe",
        ] {
            assert_eq!(
                validate_blockable_executable_path(protected),
                Err(IpcError::unauthorized_action()),
                "Expected protected rejection for {protected}"
            );
        }

        for malformed in [
            r"..\Windows\System32\notepad.exe",
            r"C:\Apps\..\Windows\notepad.exe",
            r"\\192.168.1.10\share\tool.exe",
            r"relative\app.exe",
            r"C:\Program Files\App\library.dll",
            "",
        ] {
            assert_eq!(
                validate_blockable_executable_path(malformed),
                Err(IpcError::invalid_input()),
                "Expected invalid_input for {malformed}"
            );
        }

        let valid = validate_blockable_executable_path(r"\\?\C:\Users\Demo\AppData\Local\TempApp\client.exe");
        assert_eq!(
            valid,
            Ok(r"C:\Users\Demo\AppData\Local\TempApp\client.exe".to_owned())
        );
    }
}
