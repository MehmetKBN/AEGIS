#![allow(unsafe_code)]

use aegis_core::{
    extract_executable_leaf_name, is_critical_system_executable, normalize_windows_verbatim_path,
    sanitize_lan_text, validate_blockable_executable_path, validate_wfp_rule_id, IpcError,
    IpcErrorCode, IpcResult, ManagedWfpRule,
};
use chrono::Utc;
use std::collections::HashMap;
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::Mutex;
use uuid::Uuid;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteByKey0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmSubLayerAdd0, FWPM_ACTION0,
    FWPM_CONDITION_ALE_APP_ID, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_ENUM_TEMPLATE0, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_PROVIDER0,
    FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_EMPTY, FWP_FILTER_ENUM_FULLY_CONTAINED, FWP_MATCH_EQUAL,
    FWP_VALUE0,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

const FWP_E_ALREADY_EXISTS_CODE: u32 = 0x8032_0009;
const FWP_E_FILTER_NOT_FOUND_CODE: u32 = 0x8032_0003;
const WFP_ENUM_PAGE_SIZE: u32 = 256;
const WFP_MAX_ENUM_PAGES: usize = 1_024;

pub const AEGIS_WFP_PROVIDER_GUID_BIN: GUID =
    GUID::from_u128(0x8f4e2d1a_9c3b_4e7a_b1d5_6a0c8e2f4b90);
pub const AEGIS_WFP_SUBLAYER_GUID_BIN: GUID =
    GUID::from_u128(0x3d7a9e42_51c8_4b29_9f60_2e1b4c8d7a11);

struct WfpEngineGuard(HANDLE);

impl WfpEngineGuard {
    fn open() -> Result<Self, IpcError> {
        let mut handle = HANDLE::default();
        let code =
            unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut handle) };
        if code != 0 || handle.is_invalid() || handle.0.is_null() {
            return Err(IpcError::from_code(IpcErrorCode::UnauthorizedAction));
        }
        Ok(Self(handle))
    }
}

impl Drop for WfpEngineGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            unsafe {
                let _ = FwpmEngineClose0(self.0);
            }
        }
    }
}

struct FwpMemoryGuard(*mut c_void);

impl Drop for FwpMemoryGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut ptr = self.0;
            unsafe {
                FwpmFreeMemory0(&mut ptr);
            }
        }
    }
}

struct WfpEnumHandleGuard {
    engine: HANDLE,
    enum_handle: HANDLE,
}

impl Drop for WfpEnumHandleGuard {
    fn drop(&mut self) {
        if !self.enum_handle.is_invalid() && !self.enum_handle.0.is_null() {
            unsafe {
                let _ = FwpmFilterDestroyEnumHandle0(self.engine, self.enum_handle);
            }
        }
    }
}

#[derive(Debug, Clone)]
struct EnumeratedAegisFilter {
    filter_key: GUID,
    layer_key: GUID,
    rule_id_desc: Option<String>,
    title_name: Option<String>,
    app_id_path: Option<String>,
}

#[derive(Debug, Clone)]
struct TrackedFilterBundle {
    rule: ManagedWfpRule,
    filter_guids: Vec<GUID>,
}

#[derive(Debug)]
pub struct WfpFirewallManager {
    ready: bool,
    tracked_rules: Mutex<HashMap<String, TrackedFilterBundle>>,
}

impl Default for WfpFirewallManager {
    fn default() -> Self {
        Self::new_in_memory()
    }
}

fn encode_wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn format_guid_hyphenated(guid: &GUID) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7],
    )
}

fn uuid_to_win32_guid(id: Uuid) -> GUID {
    GUID::from_u128(id.as_u128())
}

fn ensure_provider_and_sublayer(engine: HANDLE) -> Result<(), IpcError> {
    let mut provider_name = encode_wide_null("AEGIS // LAN Firewall Provider");
    let mut provider_desc =
        encode_wide_null("Isolated user-approved application firewall provider for AEGIS // LAN");

    let provider = FWPM_PROVIDER0 {
        providerKey: AEGIS_WFP_PROVIDER_GUID_BIN,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(provider_name.as_mut_ptr()),
            description: PWSTR(provider_desc.as_mut_ptr()),
        },
        flags: 0,
        providerData: FWP_BYTE_BLOB::default(),
        serviceName: PWSTR::null(),
    };

    let prov_code = unsafe { FwpmProviderAdd0(engine, &provider, None) };
    if prov_code != 0 && prov_code != FWP_E_ALREADY_EXISTS_CODE {
        return Err(IpcError::internal_failure());
    }

    let mut sublayer_name = encode_wide_null("AEGIS // LAN App Isolation Sublayer");
    let mut sublayer_desc =
        encode_wide_null("Dedicated WFP sublayer owned strictly by AEGIS // LAN");
    let mut provider_guid_copy = AEGIS_WFP_PROVIDER_GUID_BIN;

    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: AEGIS_WFP_SUBLAYER_GUID_BIN,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(sublayer_name.as_mut_ptr()),
            description: PWSTR(sublayer_desc.as_mut_ptr()),
        },
        flags: 0,
        providerKey: &mut provider_guid_copy,
        providerData: FWP_BYTE_BLOB::default(),
        weight: 0x1000,
    };

    let sub_code = unsafe { FwpmSubLayerAdd0(engine, &sublayer, None) };
    if sub_code != 0 && sub_code != FWP_E_ALREADY_EXISTS_CODE {
        return Err(IpcError::internal_failure());
    }

    Ok(())
}

fn add_single_app_block_filter(
    engine: HANDLE,
    layer_key: GUID,
    filter_guid: GUID,
    app_id_blob: *mut FWP_BYTE_BLOB,
    rule_title: &str,
    rule_id_tag: &str,
) -> Result<(), IpcError> {
    let mut name_wide = encode_wide_null(rule_title);
    let mut desc_wide = encode_wide_null(rule_id_tag);
    let mut provider_guid_copy = AEGIS_WFP_PROVIDER_GUID_BIN;

    let mut condition = FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_APP_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_BYTE_BLOB_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                byteBlob: app_id_blob,
            },
        },
    };

    let filter = FWPM_FILTER0 {
        filterKey: filter_guid,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name_wide.as_mut_ptr()),
            description: PWSTR(desc_wide.as_mut_ptr()),
        },
        providerKey: &mut provider_guid_copy,
        layerKey: layer_key,
        subLayerKey: AEGIS_WFP_SUBLAYER_GUID_BIN,
        weight: FWP_VALUE0 {
            r#type: FWP_EMPTY,
            ..Default::default()
        },
        numFilterConditions: 1,
        filterCondition: &mut condition,
        action: FWPM_ACTION0 {
            r#type: FWP_ACTION_BLOCK,
            ..Default::default()
        },
        ..Default::default()
    };

    let code = unsafe { FwpmFilterAdd0(engine, &filter, None, None) };
    if code != 0 && code != FWP_E_ALREADY_EXISTS_CODE {
        return Err(IpcError::internal_failure());
    }
    Ok(())
}

fn read_pwstr_bounded(ptr: PWSTR) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let raw = unsafe { ptr.to_string().ok()? };
    sanitize_lan_text(&raw)
}

fn decode_app_id_blob_string(filter: &FWPM_FILTER0) -> Option<String> {
    if filter.numFilterConditions == 0 || filter.filterCondition.is_null() {
        return None;
    }
    let conds = unsafe {
        std::slice::from_raw_parts(
            filter.filterCondition,
            (filter.numFilterConditions as usize).min(8),
        )
    };
    for cond in conds {
        if cond.fieldKey == FWPM_CONDITION_ALE_APP_ID
            && cond.conditionValue.r#type == FWP_BYTE_BLOB_TYPE
        {
            let blob_ptr = unsafe { cond.conditionValue.Anonymous.byteBlob };
            if blob_ptr.is_null() {
                continue;
            }
            let blob = unsafe { &*blob_ptr };
            let byte_len = blob.size as usize;
            if blob.data.is_null() || !(2..=2048).contains(&byte_len) || byte_len % 2 != 0 {
                continue;
            }
            let bytes = unsafe { std::slice::from_raw_parts(blob.data, byte_len) };
            let mut u16s = Vec::with_capacity(byte_len / 2);
            for chunk in bytes.chunks_exact(2) {
                let unit = u16::from_le_bytes([chunk[0], chunk[1]]);
                if unit == 0 {
                    break;
                }
                u16s.push(unit);
            }
            if !u16s.is_empty() {
                let decoded = String::from_utf16_lossy(&u16s);
                let trimmed = decoded.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
            }
        }
    }
    None
}

fn enumerate_aegis_owned_filters_on_layer(
    engine: HANDLE,
    layer_key: GUID,
) -> Vec<EnumeratedAegisFilter> {
    let mut provider_guid_copy = AEGIS_WFP_PROVIDER_GUID_BIN;
    let template = FWPM_FILTER_ENUM_TEMPLATE0 {
        providerKey: &mut provider_guid_copy,
        layerKey: layer_key,
        enumType: FWP_FILTER_ENUM_FULLY_CONTAINED,
        actionMask: u32::MAX,
        ..Default::default()
    };

    let mut enum_handle = HANDLE::default();
    let create_code =
        unsafe { FwpmFilterCreateEnumHandle0(engine, Some(&template), &mut enum_handle) };
    if create_code != 0 || enum_handle.is_invalid() || enum_handle.0.is_null() {
        return Vec::new();
    }
    let _enum_guard = WfpEnumHandleGuard {
        engine,
        enum_handle,
    };

    let mut owned = Vec::new();

    for _page in 0..WFP_MAX_ENUM_PAGES {
        let mut entries_ptr: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
        let mut returned = 0u32;
        let enum_code = unsafe {
            FwpmFilterEnum0(
                engine,
                enum_handle,
                WFP_ENUM_PAGE_SIZE,
                &mut entries_ptr,
                &mut returned,
            )
        };
        if enum_code != 0 || returned == 0 || entries_ptr.is_null() {
            if !entries_ptr.is_null() {
                let _ = FwpMemoryGuard(entries_ptr.cast::<c_void>());
            }
            break;
        }
        let _mem_guard = FwpMemoryGuard(entries_ptr.cast::<c_void>());

        let slice = unsafe { std::slice::from_raw_parts(entries_ptr, returned as usize) };
        for &filter_ptr in slice {
            if filter_ptr.is_null() {
                continue;
            }
            let filter = unsafe { &*filter_ptr };
            if filter.providerKey.is_null() {
                continue;
            }
            let filter_provider = unsafe { *filter.providerKey };
            if filter_provider == AEGIS_WFP_PROVIDER_GUID_BIN
                && filter.subLayerKey == AEGIS_WFP_SUBLAYER_GUID_BIN
            {
                owned.push(EnumeratedAegisFilter {
                    filter_key: filter.filterKey,
                    layer_key: filter.layerKey,
                    rule_id_desc: read_pwstr_bounded(filter.displayData.description),
                    title_name: read_pwstr_bounded(filter.displayData.name),
                    app_id_path: decode_app_id_blob_string(filter),
                });
            }
        }

        if returned < WFP_ENUM_PAGE_SIZE {
            break;
        }
    }

    owned
}

fn reconcile_existing_aegis_filters(engine: HANDLE) -> HashMap<String, TrackedFilterBundle> {
    let mut grouped: HashMap<String, Vec<EnumeratedAegisFilter>> = HashMap::new();

    for layer in [
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    ] {
        for item in enumerate_aegis_owned_filters_on_layer(engine, layer) {
            let valid_id = item
                .rule_id_desc
                .as_deref()
                .and_then(|raw| validate_wfp_rule_id(raw).ok())
                .filter(|id| id.starts_with("wfp_"));

            if let Some(rule_id) = valid_id {
                grouped.entry(rule_id).or_default().push(item);
            } else {
                unsafe {
                    let _ = FwpmFilterDeleteByKey0(engine, &item.filter_key);
                }
            }
        }
    }

    let now_utc = Utc::now().to_rfc3339();
    let mut reconciled = HashMap::new();

    for (rule_id, items) in grouped {
        let mut filter_guids = Vec::with_capacity(items.len());
        let mut out_v4_guid: Option<GUID> = None;
        let mut in_v4_guid: Option<GUID> = None;
        let mut process_name: Option<String> = None;
        let mut executable_path: Option<String> = None;

        for item in items {
            filter_guids.push(item.filter_key);
            if item.layer_key == FWPM_LAYER_ALE_AUTH_CONNECT_V4 {
                out_v4_guid = Some(item.filter_key);
            } else if item.layer_key == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 {
                in_v4_guid = Some(item.filter_key);
            }
            if process_name.is_none() {
                if let Some(ref title) = item.title_name {
                    let stripped = title.strip_prefix("AEGIS Block: ").unwrap_or(title).trim();
                    if !stripped.is_empty() {
                        process_name = Some(stripped.to_owned());
                    }
                }
            }
            if executable_path.is_none() {
                executable_path = item.app_id_path;
            }
        }

        let proc_label = process_name.unwrap_or_else(|| "Reconciled App".to_owned());
        let exec_label = executable_path.unwrap_or_else(|| proc_label.clone());
        let out_guid = out_v4_guid
            .or_else(|| filter_guids.first().copied())
            .unwrap_or_default();
        let in_guid = in_v4_guid
            .or_else(|| filter_guids.get(1).copied())
            .unwrap_or(out_guid);

        reconciled.insert(
            rule_id.clone(),
            TrackedFilterBundle {
                rule: ManagedWfpRule {
                    rule_id,
                    executable_path: exec_label,
                    process_name: proc_label,
                    outbound_filter_guid: format_guid_hyphenated(&out_guid),
                    inbound_filter_guid: format_guid_hyphenated(&in_guid),
                    created_at_utc: now_utc.clone(),
                },
                filter_guids,
            },
        );
    }

    reconciled
}

impl WfpFirewallManager {
    pub fn new_in_memory() -> Self {
        Self {
            ready: false,
            tracked_rules: Mutex::new(HashMap::new()),
        }
    }

    pub fn initialize_live() -> Self {
        if let Ok(engine) = WfpEngineGuard::open() {
            if ensure_provider_and_sublayer(engine.0).is_ok() {
                let reconciled = reconcile_existing_aegis_filters(engine.0);
                return Self {
                    ready: true,
                    tracked_rules: Mutex::new(reconciled),
                };
            }
        }

        Self {
            ready: false,
            tracked_rules: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_ready(&self) -> bool {
        self.ready
    }

    pub fn is_protected_system_binary(executable_name_or_path: &str) -> bool {
        is_critical_system_executable(executable_name_or_path)
    }

    pub fn canonicalize_and_verify_target(raw_path: &str) -> IpcResult<(String, String)> {
        let validated_syntax = validate_blockable_executable_path(raw_path)?;
        let candidate_path = Path::new(&validated_syntax);

        let metadata = std::fs::metadata(candidate_path).map_err(|_| IpcError::invalid_input())?;
        if !metadata.is_file() {
            return Err(IpcError::invalid_input());
        }

        let canonical_os =
            std::fs::canonicalize(candidate_path).map_err(|_| IpcError::invalid_input())?;
        let canonical_str = canonical_os.to_string_lossy();
        let clean_canonical = normalize_windows_verbatim_path(&canonical_str);
        let revalidated = validate_blockable_executable_path(&clean_canonical)?;

        let leaf = extract_executable_leaf_name(&revalidated)
            .ok_or_else(IpcError::invalid_input)?
            .to_owned();

        Ok((revalidated, leaf))
    }

    pub fn list_managed_rules(&self) -> Vec<ManagedWfpRule> {
        let Ok(guard) = self.tracked_rules.lock() else {
            return Vec::new();
        };
        let mut rules: Vec<ManagedWfpRule> = guard.values().map(|b| b.rule.clone()).collect();
        rules.sort_by(|a, b| a.process_name.cmp(&b.process_name));
        rules
    }

    pub fn managed_rule_count(&self) -> u32 {
        self.tracked_rules
            .lock()
            .map(|g| g.len() as u32)
            .unwrap_or(0)
    }

    pub fn block_executable(&self, raw_path: &str) -> IpcResult<ManagedWfpRule> {
        let (canonical_path, process_name) = Self::canonicalize_and_verify_target(raw_path)?;

        if let Ok(guard) = self.tracked_rules.lock() {
            if let Some(existing) = guard
                .values()
                .find(|b| b.rule.executable_path.eq_ignore_ascii_case(&canonical_path))
            {
                return Ok(existing.rule.clone());
            }
        }

        let engine = WfpEngineGuard::open()?;
        ensure_provider_and_sublayer(engine.0)?;

        let wide_file: Vec<u16> = Path::new(&canonical_path)
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut app_id_blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let app_id_code =
            unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide_file.as_ptr()), &mut app_id_blob) };
        if app_id_code != 0 || app_id_blob.is_null() {
            return Err(IpcError::invalid_input());
        }
        let _blob_guard = FwpMemoryGuard(app_id_blob.cast::<c_void>());

        let rule_id = format!("wfp_{}", Uuid::new_v4().simple());
        let out_v4_guid = uuid_to_win32_guid(Uuid::new_v4());
        let in_v4_guid = uuid_to_win32_guid(Uuid::new_v4());
        let out_v6_guid = uuid_to_win32_guid(Uuid::new_v4());
        let in_v6_guid = uuid_to_win32_guid(Uuid::new_v4());

        let title = format!("AEGIS Block: {process_name}");
        let layers_and_guids = [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V4, out_v4_guid),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, in_v4_guid),
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, out_v6_guid),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, in_v6_guid),
        ];

        let mut created_guids = Vec::with_capacity(4);
        for (layer, guid) in layers_and_guids {
            if let Err(err) =
                add_single_app_block_filter(engine.0, layer, guid, app_id_blob, &title, &rule_id)
            {
                for rollback_guid in &created_guids {
                    unsafe {
                        let _ = FwpmFilterDeleteByKey0(engine.0, rollback_guid);
                    }
                }
                return Err(err);
            }
            created_guids.push(guid);
        }

        let rule = ManagedWfpRule {
            rule_id: rule_id.clone(),
            executable_path: canonical_path,
            process_name,
            outbound_filter_guid: format_guid_hyphenated(&out_v4_guid),
            inbound_filter_guid: format_guid_hyphenated(&in_v4_guid),
            created_at_utc: Utc::now().to_rfc3339(),
        };

        if let Ok(mut guard) = self.tracked_rules.lock() {
            guard.insert(
                rule_id,
                TrackedFilterBundle {
                    rule: rule.clone(),
                    filter_guids: created_guids,
                },
            );
        }

        Ok(rule)
    }

    pub fn unblock_by_rule_id(&self, raw_rule_id: &str) -> IpcResult<String> {
        let clean_id = validate_wfp_rule_id(raw_rule_id)?;
        let bundle = self
            .tracked_rules
            .lock()
            .map_err(|_| IpcError::internal_failure())?
            .get(&clean_id)
            .cloned()
            .ok_or_else(IpcError::invalid_input)?;

        let engine = WfpEngineGuard::open()?;
        for guid in &bundle.filter_guids {
            let code = unsafe { FwpmFilterDeleteByKey0(engine.0, guid) };
            if code != 0 && code != FWP_E_FILTER_NOT_FOUND_CODE {
                return Err(IpcError::internal_failure());
            }
        }

        let mut guard = self
            .tracked_rules
            .lock()
            .map_err(|_| IpcError::internal_failure())?;
        guard.remove(&clean_id);

        Ok(clean_id)
    }

    pub fn remove_all_managed_rules(&self) -> IpcResult<u32> {
        let engine = WfpEngineGuard::open()?;
        let mut deleted_filters = 0u32;
        let mut completed_rule_ids = Vec::new();
        let mut any_failure = false;

        let snapshot_bundles: Vec<(String, TrackedFilterBundle)> = self
            .tracked_rules
            .lock()
            .map_err(|_| IpcError::internal_failure())?
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        for (rule_id, bundle) in &snapshot_bundles {
            let mut rule_ok = true;
            for guid in &bundle.filter_guids {
                let code = unsafe { FwpmFilterDeleteByKey0(engine.0, guid) };
                if code == 0 {
                    deleted_filters = deleted_filters.saturating_add(1);
                } else if code != FWP_E_FILTER_NOT_FOUND_CODE {
                    rule_ok = false;
                    any_failure = true;
                }
            }
            if rule_ok {
                completed_rule_ids.push(rule_id.clone());
            }
        }

        if let Ok(mut guard) = self.tracked_rules.lock() {
            for rule_id in &completed_rule_ids {
                guard.remove(rule_id);
            }
        }

        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ] {
            for orphan in enumerate_aegis_owned_filters_on_layer(engine.0, layer) {
                let code = unsafe { FwpmFilterDeleteByKey0(engine.0, &orphan.filter_key) };
                if code == 0 {
                    deleted_filters = deleted_filters.saturating_add(1);
                } else if code != FWP_E_FILTER_NOT_FOUND_CODE {
                    any_failure = true;
                }
            }
        }

        if any_failure {
            return Err(IpcError::internal_failure());
        }

        Ok((completed_rule_ids.len() as u32).max(deleted_filters / 4))
    }
}

#[cfg(test)]
mod tests {
    use super::WfpFirewallManager;
    use aegis_core::IpcError;

    #[test]
    fn critical_windows_and_aegis_binaries_are_protected_in_broker() {
        assert!(WfpFirewallManager::is_protected_system_binary("lsass.exe"));
        assert!(WfpFirewallManager::is_protected_system_binary("svchost.exe"));
        assert!(WfpFirewallManager::is_protected_system_binary("MsMpEng.exe"));
        assert!(WfpFirewallManager::is_protected_system_binary("smartscreen.exe"));
        assert!(WfpFirewallManager::is_protected_system_binary("msedgewebview2.exe"));
        assert!(WfpFirewallManager::is_protected_system_binary("aegis-app.exe"));
        assert!(WfpFirewallManager::is_protected_system_binary("aegis-broker.exe"));
        assert!(WfpFirewallManager::is_protected_system_binary(
            r"C:\Windows\System32\notepad.exe"
        ));
        assert!(WfpFirewallManager::is_protected_system_binary(
            r"C:\Windows\SysWOW64\notepad.exe"
        ));
        assert!(!WfpFirewallManager::is_protected_system_binary("custom_game.exe"));

        assert_eq!(
            WfpFirewallManager::canonicalize_and_verify_target(r"C:\Windows\System32\svchost.exe"),
            Err(IpcError::unauthorized_action())
        );
        assert_eq!(
            WfpFirewallManager::canonicalize_and_verify_target(r"..\relative\tool.exe"),
            Err(IpcError::invalid_input())
        );
    }
}
