use crate::network::RawDiscoveredDeviceInput;
use crate::security::dpapi::{restrict_path_to_current_user, MASTER_KEY_BYTES};
use aegis_core::{
    classify_device_category, compute_device_display_name, default_seeded_rules,
    is_generic_placeholder_name, lookup_oui_vendor, validate_device_id,
    validate_optional_device_nickname, validate_optional_device_notes,
    validate_optional_room_group, AllowedRuleAction, AppSettingsRecord, AuditLogEntry,
    AutomationRuleRecord, DeviceCategory, DiscoveredDeviceRecord, IpcError,
    IspOutageIncidentRecord, ManagedWfpRule, OpenPortFinding, PortRiskSeverity,
    PruneExpiredHistoryResponse, RadarAlertRecord, RouterHygieneAdvisory, RuleFiringRecord,
    RuleTriggerKind, ScoreDeductionItem, TimeMachineSnapshotDetail, TimeMachineSnapshotSummary,
    TrustedNetworkRecord, UpdateDeviceMetadataRequest, UpnpPortMappingRecord,
    DEFAULT_IDLE_TIMEOUT_MINUTES, DEFAULT_RETENTION_DAYS,
};
use chrono::{Duration as ChronoDuration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use zeroize::Zeroizing;

const SCHEMA_VERSION_PHASE_ONE: i64 = 1;
const SCHEMA_VERSION_PHASE_TWO: i64 = 2;
const SCHEMA_VERSION_PHASE_THREE: i64 = 3;
const SCHEMA_VERSION_PHASE_FOUR: i64 = 4;
const KEY_DERIVATION_DOMAIN: &[u8] = b"AEGIS-LAN::SQLCIPHER-AES256-KEY-V1::";

#[derive(Debug, Clone)]
pub struct PersistedRadarEvaluation {
    pub network_id: String,
    pub evaluated_at_utc: String,
    pub exposure_score: u8,
    pub deductions: Vec<ScoreDeductionItem>,
    pub upnp_mappings: Vec<UpnpPortMappingRecord>,
    pub advisories: Vec<RouterHygieneAdvisory>,
}

pub struct EncryptedStorage {
    connection: Option<Connection>,
}

impl fmt::Debug for EncryptedStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedStorage")
            .field("is_open", &self.connection.is_some())
            .finish()
    }
}

impl Drop for EncryptedStorage {
    fn drop(&mut self) {
        self.close_immediately();
    }
}

fn severity_to_db_str(severity: PortRiskSeverity) -> &'static str {
    match severity {
        PortRiskSeverity::Low => "low",
        PortRiskSeverity::Medium => "medium",
        PortRiskSeverity::High => "high",
        PortRiskSeverity::Critical => "critical",
    }
}

fn severity_from_db_str(raw: &str) -> PortRiskSeverity {
    match raw {
        "critical" => PortRiskSeverity::Critical,
        "high" => PortRiskSeverity::High,
        "medium" => PortRiskSeverity::Medium,
        _ => PortRiskSeverity::Low,
    }
}

impl EncryptedStorage {
    fn derive_hex_cipher_key(master_key: &Zeroizing<[u8; MASTER_KEY_BYTES]>) -> Zeroizing<String> {
        let mut hasher = Sha256::new();
        hasher.update(KEY_DERIVATION_DOMAIN);
        hasher.update(**master_key);
        let digest = hasher.finalize();

        let mut derived = Zeroizing::new([0u8; 32]);
        derived.copy_from_slice(&digest);
        Zeroizing::new(hex::encode(*derived))
    }

    pub fn open_encrypted(
        db_path: &Path,
        master_key: &Zeroizing<[u8; MASTER_KEY_BYTES]>,
    ) -> Result<Self, IpcError> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).map_err(|_| IpcError::storage_failure())?;
            restrict_path_to_current_user(parent).map_err(|_| IpcError::storage_failure())?;
        }

        let conn = Connection::open(db_path).map_err(|_| IpcError::storage_failure())?;
        restrict_path_to_current_user(db_path).map_err(|_| IpcError::storage_failure())?;

        let hex_key = Self::derive_hex_cipher_key(master_key);
        let key_pragma = Zeroizing::new(format!(
            "PRAGMA cipher = 'sqlcipher';
             PRAGMA legacy = 4;
             PRAGMA legacy_page_size = 4096;
             PRAGMA cipher_page_size = 4096;
             PRAGMA key = '{}';",
            *hex_key
        ));

        conn.execute_batch(&key_pragma)
            .map_err(|_| IpcError::storage_failure())?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA temp_store = MEMORY;
             PRAGMA secure_delete = ON;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(|_| IpcError::storage_failure())?;

        let mut storage = Self {
            connection: Some(conn),
        };
        storage.apply_migrations()?;
        Ok(storage)
    }

    pub fn close_immediately(&mut self) {
        if let Some(conn) = self.connection.take() {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            let _ = conn.close();
        }
    }

    fn conn(&self) -> Result<&Connection, IpcError> {
        self.connection.as_ref().ok_or_else(IpcError::session_locked)
    }

    fn apply_migrations(&mut self) -> Result<(), IpcError> {
        let conn = self.conn()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at_utc TEXT NOT NULL
            );",
        )
        .map_err(|_| IpcError::storage_failure())?;

        let current_version: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .map_err(|_| IpcError::storage_failure())?;

        let now_utc = Utc::now().to_rfc3339();

        if current_version < SCHEMA_VERSION_PHASE_ONE {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS trusted_networks (
                    id TEXT PRIMARY KEY,
                    nickname TEXT NOT NULL,
                    interface_guid TEXT NOT NULL,
                    subnet_prefix TEXT NOT NULL,
                    gateway_ipv4 TEXT NOT NULL,
                    gateway_mac TEXT NOT NULL,
                    wifi_bssid TEXT,
                    network_profile_name TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    last_matched_at_utc TEXT
                );

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    source_module TEXT NOT NULL,
                    message TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS traffic_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    captured_at_utc TEXT NOT NULL,
                    process_name TEXT NOT NULL,
                    executable_path TEXT NOT NULL,
                    rx_bytes INTEGER NOT NULL,
                    tx_bytes INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at_utc TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    alert_kind TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    acknowledged INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS rules (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    trigger_kind TEXT NOT NULL,
                    allowed_action TEXT NOT NULL,
                    cooldown_seconds INTEGER NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    category TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    summary TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS app_settings (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    retention_days INTEGER NOT NULL DEFAULT 14,
                    idle_timeout_minutes INTEGER NOT NULL DEFAULT 15,
                    updated_at_utc TEXT NOT NULL
                );",
            )
            .map_err(|_| IpcError::storage_failure())?;

            conn.execute(
                "INSERT OR IGNORE INTO app_settings (id, retention_days, idle_timeout_minutes, updated_at_utc)
                 VALUES (1, ?1, ?2, ?3)",
                params![
                    i64::from(DEFAULT_RETENTION_DAYS),
                    i64::from(DEFAULT_IDLE_TIMEOUT_MINUTES),
                    &now_utc
                ],
            )
            .map_err(|_| IpcError::storage_failure())?;

            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?1, ?2)",
                params![SCHEMA_VERSION_PHASE_ONE, &now_utc],
            )
            .map_err(|_| IpcError::storage_failure())?;
        }

        if current_version < SCHEMA_VERSION_PHASE_TWO {
            conn.execute_batch(
                "DROP TABLE IF EXISTS devices;
                 CREATE TABLE devices (
                    id TEXT PRIMARY KEY,
                    network_id TEXT NOT NULL,
                    mac_address TEXT NOT NULL,
                    ipv4_address TEXT NOT NULL,
                    hostname TEXT,
                    vendor_oui TEXT,
                    auto_category TEXT NOT NULL,
                    custom_category TEXT,
                    nickname TEXT,
                    room_group TEXT,
                    notes TEXT,
                    services_json TEXT NOT NULL DEFAULT '[]',
                    upnp_model TEXT,
                    is_online INTEGER NOT NULL DEFAULT 1,
                    is_gateway INTEGER NOT NULL DEFAULT 0,
                    is_this_host INTEGER NOT NULL DEFAULT 0,
                    is_newly_discovered INTEGER NOT NULL DEFAULT 1,
                    latency_ms INTEGER,
                    first_seen_utc TEXT NOT NULL,
                    last_seen_utc TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS idx_devices_network_id ON devices (network_id);",
            )
            .map_err(|_| IpcError::storage_failure())?;

            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?1, ?2)",
                params![SCHEMA_VERSION_PHASE_TWO, &now_utc],
            )
            .map_err(|_| IpcError::storage_failure())?;
        }

        if current_version < SCHEMA_VERSION_PHASE_THREE {
            let _ = conn.execute(
                "ALTER TABLE devices ADD COLUMN open_ports_json TEXT NOT NULL DEFAULT '[]'",
                [],
            );

            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS managed_wfp_rules (
                    rule_id TEXT PRIMARY KEY,
                    executable_path TEXT NOT NULL,
                    process_name TEXT NOT NULL,
                    outbound_filter_guid TEXT NOT NULL,
                    inbound_filter_guid TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS radar_evaluations (
                    network_id TEXT PRIMARY KEY,
                    evaluated_at_utc TEXT NOT NULL,
                    exposure_score INTEGER NOT NULL,
                    deductions_json TEXT NOT NULL,
                    upnp_mappings_json TEXT NOT NULL,
                    advisories_json TEXT NOT NULL
                );",
            )
            .map_err(|_| IpcError::storage_failure())?;

            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?1, ?2)",
                params![SCHEMA_VERSION_PHASE_THREE, &now_utc],
            )
            .map_err(|_| IpcError::storage_failure())?;
        }

        if current_version < SCHEMA_VERSION_PHASE_FOUR {
            let _ = conn.execute("ALTER TABLE rules ADD COLUMN threshold_percent INTEGER", []);
            let _ = conn.execute("ALTER TABLE rules ADD COLUMN last_fired_at_utc TEXT", []);
            let _ = conn.execute(
                "ALTER TABLE rules ADD COLUMN fire_count INTEGER NOT NULL DEFAULT 0",
                [],
            );

            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS time_machine_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    captured_at_utc TEXT NOT NULL,
                    network_id TEXT NOT NULL,
                    trigger_reason TEXT NOT NULL,
                    exposure_score INTEGER,
                    active_socket_count INTEGER NOT NULL DEFAULT 0,
                    live_throughput_bps INTEGER NOT NULL DEFAULT 0,
                    online_count INTEGER NOT NULL DEFAULT 0,
                    total_count INTEGER NOT NULL DEFAULT 0,
                    devices_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_tm_snapshots_network_id
                    ON time_machine_snapshots (network_id, id DESC);

                CREATE TABLE IF NOT EXISTS isp_incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at_utc TEXT NOT NULL,
                    ended_at_utc TEXT,
                    duration_seconds INTEGER NOT NULL DEFAULT 0,
                    peak_loss_percent INTEGER NOT NULL DEFAULT 0,
                    fault_scope TEXT NOT NULL,
                    summary TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS rule_firings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_id TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    trigger_kind TEXT NOT NULL,
                    action_taken TEXT NOT NULL,
                    fired_at_utc TEXT NOT NULL,
                    summary TEXT NOT NULL
                );",
            )
            .map_err(|_| IpcError::storage_failure())?;

            let existing_rules_count: i64 = conn
                .query_row("SELECT COUNT(*) FROM rules", [], |row| row.get(0))
                .unwrap_or(0);
            if existing_rules_count == 0 {
                for rule in default_seeded_rules() {
                    let _ = conn.execute(
                        "INSERT OR IGNORE INTO rules (
                            id, name, trigger_kind, threshold_percent, allowed_action,
                            cooldown_seconds, enabled, last_fired_at_utc, fire_count
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 0)",
                        params![
                            &rule.id,
                            &rule.name,
                            rule.trigger_kind.as_db_str(),
                            rule.threshold_percent.map(i64::from),
                            rule.allowed_action.as_db_str(),
                            i64::from(rule.cooldown_seconds),
                            i64::from(rule.enabled),
                        ],
                    );
                }
            }

            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?1, ?2)",
                params![SCHEMA_VERSION_PHASE_FOUR, &now_utc],
            )
            .map_err(|_| IpcError::storage_failure())?;
        }

        Ok(())
    }

    pub fn append_audit_log(
        &self,
        category: &str,
        event_type: &str,
        summary: &str,
    ) -> Result<(), IpcError> {
        let conn = self.conn()?;
        let now_utc = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO audit_log (timestamp_utc, category, event_type, summary)
             VALUES (?1, ?2, ?3, ?4)",
            params![now_utc, category, event_type, summary],
        )
        .map_err(|_| IpcError::storage_failure())?;
        Ok(())
    }

    pub fn list_recent_audit_entries(&self, limit: usize) -> Result<Vec<AuditLogEntry>, IpcError> {
        let conn = self.conn()?;
        let capped_limit = i64::try_from(limit.min(100)).unwrap_or(25);
        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp_utc, category, event_type, summary
                 FROM audit_log
                 ORDER BY id DESC
                 LIMIT ?1",
            )
            .map_err(|_| IpcError::storage_failure())?;

        let rows = stmt
            .query_map([capped_limit], |row| {
                Ok(AuditLogEntry {
                    id: row.get(0)?,
                    timestamp_utc: row.get(1)?,
                    category: row.get(2)?,
                    event_type: row.get(3)?,
                    summary: row.get(4)?,
                })
            })
            .map_err(|_| IpcError::storage_failure())?;

        let mut entries = Vec::new();
        for item in rows {
            entries.push(item.map_err(|_| IpcError::storage_failure())?);
        }
        Ok(entries)
    }

    pub fn list_trusted_networks(&self) -> Result<Vec<TrustedNetworkRecord>, IpcError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, nickname, interface_guid, subnet_prefix, gateway_ipv4,
                        gateway_mac, wifi_bssid, network_profile_name, created_at_utc, last_matched_at_utc
                 FROM trusted_networks
                 ORDER BY created_at_utc DESC",
            )
            .map_err(|_| IpcError::storage_failure())?;

        let rows = stmt
            .query_map([], |row| {
                Ok(TrustedNetworkRecord {
                    id: row.get(0)?,
                    nickname: row.get(1)?,
                    interface_guid: row.get(2)?,
                    subnet_prefix: row.get(3)?,
                    gateway_ipv4: row.get(4)?,
                    gateway_mac: row.get(5)?,
                    wifi_bssid: row.get(6)?,
                    network_profile_name: row.get(7)?,
                    created_at_utc: row.get(8)?,
                    last_matched_at_utc: row.get(9)?,
                })
            })
            .map_err(|_| IpcError::storage_failure())?;

        let mut records = Vec::new();
        for item in rows {
            records.push(item.map_err(|_| IpcError::storage_failure())?);
        }
        Ok(records)
    }

    pub fn upsert_trusted_network(&self, record: &TrustedNetworkRecord) -> Result<(), IpcError> {
        let conn = self.conn()?;
        conn.execute(
            "DELETE FROM trusted_networks
             WHERE UPPER(interface_guid) = UPPER(?1) AND subnet_prefix = ?2",
            params![&record.interface_guid, &record.subnet_prefix],
        )
        .map_err(|_| IpcError::storage_failure())?;

        conn.execute(
            "INSERT INTO trusted_networks (
                id, nickname, interface_guid, subnet_prefix, gateway_ipv4,
                gateway_mac, wifi_bssid, network_profile_name, created_at_utc, last_matched_at_utc
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                &record.id,
                &record.nickname,
                &record.interface_guid,
                &record.subnet_prefix,
                &record.gateway_ipv4,
                &record.gateway_mac,
                &record.wifi_bssid,
                &record.network_profile_name,
                &record.created_at_utc,
                &record.last_matched_at_utc,
            ],
        )
        .map_err(|_| IpcError::storage_failure())?;

        Ok(())
    }

    pub fn touch_trusted_network_match(&self, network_id: &str) -> Result<(), IpcError> {
        let conn = self.conn()?;
        let now_utc = Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE trusted_networks SET last_matched_at_utc = ?1 WHERE id = ?2",
            params![now_utc, network_id],
        )
        .map_err(|_| IpcError::storage_failure())?;
        Ok(())
    }

    pub fn delete_trusted_network(&self, network_id: &str) -> Result<bool, IpcError> {
        let conn = self.conn()?;
        let _ = conn.execute(
            "DELETE FROM devices WHERE network_id = ?1",
            params![network_id],
        );
        let _ = conn.execute(
            "DELETE FROM radar_evaluations WHERE network_id = ?1",
            params![network_id],
        );
        let _ = conn.execute(
            "DELETE FROM time_machine_snapshots WHERE network_id = ?1",
            params![network_id],
        );
        let affected = conn
            .execute(
                "DELETE FROM trusted_networks WHERE id = ?1",
                params![network_id],
            )
            .map_err(|_| IpcError::storage_failure())?;
        Ok(affected > 0)
    }

    fn map_device_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DiscoveredDeviceRecord> {
        let id: String = row.get(0)?;
        let network_id: String = row.get(1)?;
        let mac_address: String = row.get(2)?;
        let ipv4_address: String = row.get(3)?;
        let raw_hostname: Option<String> = row.get(4)?;
        let raw_vendor_oui: Option<String> = row.get(5)?;
        let auto_cat_raw: String = row.get(6)?;
        let custom_cat_raw: Option<String> = row.get(7)?;
        let nickname: Option<String> = row.get(8)?;
        let room_group: Option<String> = row.get(9)?;
        let notes: Option<String> = row.get(10)?;
        let services_json: String = row.get(11)?;
        let raw_upnp_model: Option<String> = row.get(12)?;
        let is_online_int: i64 = row.get(13)?;
        let is_gateway_int: i64 = row.get(14)?;
        let is_this_host_int: i64 = row.get(15)?;
        let is_new_int: i64 = row.get(16)?;
        let latency_raw: Option<i64> = row.get(17)?;
        let first_seen_utc: String = row.get(18)?;
        let last_seen_utc: String = row.get(19)?;
        let open_ports_json: String = row.get(20)?;

        let hostname = raw_hostname.filter(|h| !is_generic_placeholder_name(h));
        let upnp_model = raw_upnp_model.filter(|m| !is_generic_placeholder_name(m));
        let vendor_oui = raw_vendor_oui
            .filter(|v| {
                let trimmed = v.trim();
                !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("Unknown Vendor")
            })
            .or_else(|| lookup_oui_vendor(&mac_address).map(str::to_owned));

        let is_online = is_online_int != 0;
        let is_gateway = is_gateway_int != 0;
        let is_this_host = is_this_host_int != 0;
        let is_newly_discovered = is_new_int != 0;
        let services: Vec<String> = serde_json::from_str(&services_json).unwrap_or_default();
        let open_ports: Vec<OpenPortFinding> =
            serde_json::from_str(&open_ports_json).unwrap_or_default();

        let stored_auto_cat = DeviceCategory::from_db_str(&auto_cat_raw);
        let auto_category = if stored_auto_cat == DeviceCategory::Unknown {
            classify_device_category(
                is_this_host,
                is_gateway,
                vendor_oui.as_deref(),
                hostname.as_deref(),
                upnp_model.as_deref(),
                &services,
            )
        } else {
            stored_auto_cat
        };
        let custom_category = custom_cat_raw.as_deref().map(DeviceCategory::from_db_str);
        let effective_category = custom_category.unwrap_or(auto_category);

        let display_name = compute_device_display_name(
            nickname.as_deref(),
            hostname.as_deref(),
            upnp_model.as_deref(),
            vendor_oui.as_deref(),
            is_this_host,
            is_gateway,
            &ipv4_address,
        );

        Ok(DiscoveredDeviceRecord {
            id,
            network_id,
            mac_address,
            ipv4_address,
            hostname,
            vendor_oui,
            auto_category,
            custom_category,
            effective_category,
            nickname,
            display_name,
            room_group,
            notes,
            services,
            upnp_model,
            open_ports,
            is_online,
            is_gateway,
            is_this_host,
            is_newly_discovered,
            latency_ms: latency_raw.and_then(|v| u32::try_from(v).ok()),
            first_seen_utc,
            last_seen_utc,
        })
    }

    pub fn list_devices_for_network(
        &self,
        network_id: &str,
    ) -> Result<Vec<DiscoveredDeviceRecord>, IpcError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, network_id, mac_address, ipv4_address, hostname, vendor_oui,
                        auto_category, custom_category, nickname, room_group, notes,
                        services_json, upnp_model, is_online, is_gateway, is_this_host,
                        is_newly_discovered, latency_ms, first_seen_utc, last_seen_utc,
                        open_ports_json
                 FROM devices
                 WHERE network_id = ?1
                 ORDER BY is_gateway DESC, is_this_host DESC, is_online DESC, ipv4_address ASC",
            )
            .map_err(|_| IpcError::storage_failure())?;

        let rows = stmt
            .query_map([network_id], Self::map_device_row)
            .map_err(|_| IpcError::storage_failure())?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item.map_err(|_| IpcError::storage_failure())?);
        }
        Ok(list)
    }

    pub fn get_device_by_id(
        &self,
        device_id: &str,
    ) -> Result<Option<DiscoveredDeviceRecord>, IpcError> {
        validate_device_id(device_id)?;
        let conn = self.conn()?;
        conn.query_row(
            "SELECT id, network_id, mac_address, ipv4_address, hostname, vendor_oui,
                    auto_category, custom_category, nickname, room_group, notes,
                    services_json, upnp_model, is_online, is_gateway, is_this_host,
                    is_newly_discovered, latency_ms, first_seen_utc, last_seen_utc,
                    open_ports_json
             FROM devices
             WHERE id = ?1",
            [device_id],
            Self::map_device_row,
        )
        .optional()
        .map_err(|_| IpcError::storage_failure())
    }

    pub fn upsert_discovered_devices(
        &self,
        network_id: &str,
        batch: &[RawDiscoveredDeviceInput],
        mark_missing_offline: bool,
    ) -> Result<Vec<DiscoveredDeviceRecord>, IpcError> {
        let conn = self.conn()?;
        let now_utc = Utc::now().to_rfc3339();

        let existing = self.list_devices_for_network(network_id)?;
        let existing_by_id: HashMap<String, DiscoveredDeviceRecord> = existing
            .iter()
            .map(|d| (d.id.clone(), d.clone()))
            .collect();
        let mut seen_in_batch: HashSet<String> = HashSet::new();

        for item in batch {
            let norm_mac = item.mac_address.trim().to_ascii_uppercase();
            let device_id = format!("{network_id}::{norm_mac}");
            seen_in_batch.insert(device_id.clone());

            let services_json =
                serde_json::to_string(&item.services).unwrap_or_else(|_| "[]".to_owned());
            let latency_db = item.latency_ms.map(i64::from);

            if let Some(prev) = existing_by_id.get(&device_id) {
                let merged_hostname = match (&item.hostname, &prev.hostname) {
                    (Some(fresh), _) if !is_generic_placeholder_name(fresh) => Some(fresh.clone()),
                    (_, Some(old)) if !is_generic_placeholder_name(old) => Some(old.clone()),
                    (Some(fresh), None) => Some(fresh.clone()),
                    _ => None,
                };
                let merged_model = match (&item.upnp_model, &prev.upnp_model) {
                    (Some(fresh), _) if !is_generic_placeholder_name(fresh) => Some(fresh.clone()),
                    (_, Some(old)) if !is_generic_placeholder_name(old) => Some(old.clone()),
                    _ => None,
                };

                conn.execute(
                    "UPDATE devices
                     SET ipv4_address = ?1,
                         hostname = ?2,
                         vendor_oui = COALESCE(?3, vendor_oui),
                         auto_category = ?4,
                         services_json = CASE WHEN ?5 = '[]' THEN services_json ELSE ?5 END,
                         upnp_model = ?6,
                         is_online = 1,
                         is_gateway = ?7,
                         is_this_host = ?8,
                         is_newly_discovered = 0,
                         latency_ms = ?9,
                         last_seen_utc = ?10
                     WHERE id = ?11",
                    params![
                        &item.ipv4_address,
                        merged_hostname,
                        &item.vendor_oui,
                        item.auto_category.as_str(),
                        &services_json,
                        merged_model,
                        i64::from(item.is_gateway),
                        i64::from(item.is_this_host),
                        latency_db,
                        &now_utc,
                        &device_id,
                    ],
                )
                .map_err(|_| IpcError::storage_failure())?;
            } else {
                let is_new = !item.is_gateway && !item.is_this_host;
                conn.execute(
                    "INSERT INTO devices (
                        id, network_id, mac_address, ipv4_address, hostname, vendor_oui,
                        auto_category, custom_category, nickname, room_group, notes,
                        services_json, upnp_model, is_online, is_gateway, is_this_host,
                        is_newly_discovered, latency_ms, first_seen_utc, last_seen_utc,
                        open_ports_json
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL, NULL, NULL, ?8, ?9, 1, ?10, ?11, ?12, ?13, ?14, ?15, '[]')",
                    params![
                        &device_id,
                        network_id,
                        &norm_mac,
                        &item.ipv4_address,
                        &item.hostname,
                        &item.vendor_oui,
                        item.auto_category.as_str(),
                        &services_json,
                        &item.upnp_model,
                        i64::from(item.is_gateway),
                        i64::from(item.is_this_host),
                        i64::from(is_new),
                        latency_db,
                        &now_utc,
                        &now_utc,
                    ],
                )
                .map_err(|_| IpcError::storage_failure())?;
            }
        }

        if mark_missing_offline {
            for old in existing {
                if !seen_in_batch.contains(&old.id) {
                    conn.execute(
                        "UPDATE devices
                         SET is_online = 0, latency_ms = NULL, is_newly_discovered = 0
                         WHERE id = ?1",
                        [&old.id],
                    )
                    .map_err(|_| IpcError::storage_failure())?;
                }
            }
        }

        self.list_devices_for_network(network_id)
    }

    pub fn update_device_open_ports_map(
        &self,
        network_id: &str,
        open_ports_by_device: &HashMap<String, Vec<OpenPortFinding>>,
    ) -> Result<Vec<DiscoveredDeviceRecord>, IpcError> {
        let conn = self.conn()?;
        let existing = self.list_devices_for_network(network_id)?;

        for dev in &existing {
            if !dev.is_online {
                continue;
            }
            let findings = open_ports_by_device
                .get(&dev.id)
                .cloned()
                .unwrap_or_default();
            let ports_json =
                serde_json::to_string(&findings).unwrap_or_else(|_| "[]".to_owned());
            conn.execute(
                "UPDATE devices SET open_ports_json = ?1 WHERE id = ?2",
                params![ports_json, &dev.id],
            )
            .map_err(|_| IpcError::storage_failure())?;
        }

        self.list_devices_for_network(network_id)
    }

    pub fn update_device_user_metadata(
        &self,
        req: &UpdateDeviceMetadataRequest,
    ) -> Result<DiscoveredDeviceRecord, IpcError> {
        validate_device_id(&req.device_id)?;
        let clean_nick = validate_optional_device_nickname(req.nickname.as_deref())?;
        let clean_room = validate_optional_room_group(req.room_group.as_deref())?;
        let clean_notes = validate_optional_device_notes(req.notes.as_deref())?;
        let custom_cat_str = req.custom_category.map(DeviceCategory::as_str);

        let conn = self.conn()?;
        let updated = conn
            .execute(
                "UPDATE devices
                 SET nickname = ?1,
                     room_group = ?2,
                     custom_category = ?3,
                     notes = ?4
                 WHERE id = ?5",
                params![
                    clean_nick,
                    clean_room,
                    custom_cat_str,
                    clean_notes,
                    &req.device_id
                ],
            )
            .map_err(|_| IpcError::storage_failure())?;

        if updated == 0 {
            return Err(IpcError::invalid_input());
        }

        self.get_device_by_id(&req.device_id)?
            .ok_or_else(IpcError::invalid_input)
    }

    pub fn update_device_ping_result(
        &self,
        device_id: &str,
        reachable: bool,
        latency_ms: Option<u32>,
        checked_at_utc: &str,
    ) -> Result<DiscoveredDeviceRecord, IpcError> {
        validate_device_id(device_id)?;
        let conn = self.conn()?;
        let latency_db = latency_ms.map(i64::from);

        if reachable {
            conn.execute(
                "UPDATE devices
                 SET is_online = 1, latency_ms = ?1, last_seen_utc = ?2
                 WHERE id = ?3",
                params![latency_db, checked_at_utc, device_id],
            )
            .map_err(|_| IpcError::storage_failure())?;
        } else {
            conn.execute(
                "UPDATE devices
                 SET is_online = 0, latency_ms = NULL
                 WHERE id = ?1",
                params![device_id],
            )
            .map_err(|_| IpcError::storage_failure())?;
        }

        self.get_device_by_id(device_id)?
            .ok_or_else(IpcError::invalid_input)
    }

    pub fn list_wfp_rules(&self) -> Result<Vec<ManagedWfpRule>, IpcError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT rule_id, executable_path, process_name, outbound_filter_guid,
                        inbound_filter_guid, created_at_utc
                 FROM managed_wfp_rules
                 ORDER BY process_name ASC",
            )
            .map_err(|_| IpcError::storage_failure())?;

        let rows = stmt
            .query_map([], |row| {
                Ok(ManagedWfpRule {
                    rule_id: row.get(0)?,
                    executable_path: row.get(1)?,
                    process_name: row.get(2)?,
                    outbound_filter_guid: row.get(3)?,
                    inbound_filter_guid: row.get(4)?,
                    created_at_utc: row.get(5)?,
                })
            })
            .map_err(|_| IpcError::storage_failure())?;

        let mut rules = Vec::new();
        for item in rows {
            rules.push(item.map_err(|_| IpcError::storage_failure())?);
        }
        Ok(rules)
    }

    pub fn replace_wfp_rules(&self, rules: &[ManagedWfpRule]) -> Result<(), IpcError> {
        let conn = self.conn()?;
        conn.execute("DELETE FROM managed_wfp_rules", [])
            .map_err(|_| IpcError::storage_failure())?;
        for rule in rules {
            self.upsert_wfp_rule(rule)?;
        }
        Ok(())
    }

    pub fn upsert_wfp_rule(&self, rule: &ManagedWfpRule) -> Result<(), IpcError> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT OR REPLACE INTO managed_wfp_rules (
                rule_id, executable_path, process_name, outbound_filter_guid,
                inbound_filter_guid, created_at_utc
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &rule.rule_id,
                &rule.executable_path,
                &rule.process_name,
                &rule.outbound_filter_guid,
                &rule.inbound_filter_guid,
                &rule.created_at_utc,
            ],
        )
        .map_err(|_| IpcError::storage_failure())?;
        Ok(())
    }

    pub fn delete_wfp_rule(&self, rule_id: &str) -> Result<(), IpcError> {
        let conn = self.conn()?;
        conn.execute(
            "DELETE FROM managed_wfp_rules WHERE rule_id = ?1",
            params![rule_id],
        )
        .map_err(|_| IpcError::storage_failure())?;
        Ok(())
    }

    pub fn clear_wfp_rules(&self) -> Result<(), IpcError> {
        let conn = self.conn()?;
        conn.execute("DELETE FROM managed_wfp_rules", [])
            .map_err(|_| IpcError::storage_failure())?;
        Ok(())
    }

    pub fn insert_radar_alert(
        &self,
        severity: PortRiskSeverity,
        alert_kind: &str,
        summary: &str,
    ) -> Result<(), IpcError> {
        let conn = self.conn()?;
        let now_utc = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO alerts (created_at_utc, severity, alert_kind, summary, acknowledged)
             VALUES (?1, ?2, ?3, ?4, 0)",
            params![now_utc, severity_to_db_str(severity), alert_kind, summary],
        )
        .map_err(|_| IpcError::storage_failure())?;
        Ok(())
    }

    pub fn list_radar_alerts(&self, limit: usize) -> Result<Vec<RadarAlertRecord>, IpcError> {
        let conn = self.conn()?;
        let capped = i64::try_from(limit.min(100)).unwrap_or(30);
        let mut stmt = conn
            .prepare(
                "SELECT id, created_at_utc, severity, alert_kind, summary, acknowledged
                 FROM alerts
                 ORDER BY acknowledged ASC, id DESC
                 LIMIT ?1",
            )
            .map_err(|_| IpcError::storage_failure())?;

        let rows = stmt
            .query_map([capped], |row| {
                let raw_sev: String = row.get(2)?;
                let ack_int: i64 = row.get(5)?;
                Ok(RadarAlertRecord {
                    id: row.get(0)?,
                    created_at_utc: row.get(1)?,
                    severity: severity_from_db_str(&raw_sev),
                    alert_kind: row.get(3)?,
                    summary: row.get(4)?,
                    acknowledged: ack_int != 0,
                })
            })
            .map_err(|_| IpcError::storage_failure())?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item.map_err(|_| IpcError::storage_failure())?);
        }
        Ok(list)
    }

    pub fn acknowledge_radar_alert(&self, alert_id: i64) -> Result<(), IpcError> {
        if alert_id <= 0 {
            return Err(IpcError::invalid_input());
        }
        let conn = self.conn()?;
        conn.execute(
            "UPDATE alerts SET acknowledged = 1 WHERE id = ?1",
            params![alert_id],
        )
        .map_err(|_| IpcError::storage_failure())?;
        Ok(())
    }

    pub fn save_radar_evaluation(&self, eval: &PersistedRadarEvaluation) -> Result<(), IpcError> {
        let conn = self.conn()?;
        let deductions_json =
            serde_json::to_string(&eval.deductions).unwrap_or_else(|_| "[]".to_owned());
        let mappings_json =
            serde_json::to_string(&eval.upnp_mappings).unwrap_or_else(|_| "[]".to_owned());
        let advisories_json =
            serde_json::to_string(&eval.advisories).unwrap_or_else(|_| "[]".to_owned());

        conn.execute(
            "INSERT OR REPLACE INTO radar_evaluations (
                network_id, evaluated_at_utc, exposure_score, deductions_json,
                upnp_mappings_json, advisories_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &eval.network_id,
                &eval.evaluated_at_utc,
                i64::from(eval.exposure_score),
                deductions_json,
                mappings_json,
                advisories_json,
            ],
        )
        .map_err(|_| IpcError::storage_failure())?;
        Ok(())
    }

    pub fn load_radar_evaluation(
        &self,
        network_id: &str,
    ) -> Result<Option<PersistedRadarEvaluation>, IpcError> {
        let conn = self.conn()?;
        conn.query_row(
            "SELECT network_id, evaluated_at_utc, exposure_score, deductions_json,
                    upnp_mappings_json, advisories_json
             FROM radar_evaluations
             WHERE network_id = ?1",
            [network_id],
            |row| {
                let net_id: String = row.get(0)?;
                let evaluated_at_utc: String = row.get(1)?;
                let score_raw: i64 = row.get(2)?;
                let ded_json: String = row.get(3)?;
                let map_json: String = row.get(4)?;
                let adv_json: String = row.get(5)?;

                Ok(PersistedRadarEvaluation {
                    network_id: net_id,
                    evaluated_at_utc,
                    exposure_score: u8::try_from(score_raw.clamp(0, 100)).unwrap_or(100),
                    deductions: serde_json::from_str(&ded_json).unwrap_or_default(),
                    upnp_mappings: serde_json::from_str(&map_json).unwrap_or_default(),
                    advisories: serde_json::from_str(&adv_json).unwrap_or_default(),
                })
            },
        )
        .optional()
        .map_err(|_| IpcError::storage_failure())
    }

    pub fn insert_time_machine_snapshot(
        &self,
        network_id: &str,
        trigger_reason: &str,
        exposure_score: Option<u8>,
        telemetry_counts: (u32, u64),
        devices: &[DiscoveredDeviceRecord],
        captured_at_override_utc: Option<&str>,
    ) -> Result<TimeMachineSnapshotSummary, IpcError> {
        let (active_socket_count, live_throughput_bps) = telemetry_counts;
        let conn = self.conn()?;
        let captured_at_utc = captured_at_override_utc
            .map(str::to_owned)
            .unwrap_or_else(|| Utc::now().to_rfc3339());
        let online_count = devices.iter().filter(|d| d.is_online).count() as u32;
        let total_count = devices.len() as u32;
        let devices_json =
            serde_json::to_string(devices).unwrap_or_else(|_| "[]".to_owned());

        conn.execute(
            "INSERT INTO time_machine_snapshots (
                captured_at_utc, network_id, trigger_reason, exposure_score,
                active_socket_count, live_throughput_bps, online_count, total_count, devices_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                &captured_at_utc,
                network_id,
                trigger_reason,
                exposure_score.map(i64::from),
                i64::from(active_socket_count),
                i64::try_from(live_throughput_bps).unwrap_or(0),
                i64::from(online_count),
                i64::from(total_count),
                devices_json,
            ],
        )
        .map_err(|_| IpcError::storage_failure())?;

        let id = conn.last_insert_rowid();
        let _ = self.prune_expired_records();

        Ok(TimeMachineSnapshotSummary {
            id,
            captured_at_utc,
            network_id: network_id.to_owned(),
            trigger_reason: trigger_reason.to_owned(),
            exposure_score,
            active_socket_count,
            live_throughput_bps,
            online_count,
            total_count,
        })
    }

    pub fn list_time_machine_snapshots(
        &self,
        network_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TimeMachineSnapshotSummary>, IpcError> {
        let conn = self.conn()?;
        let capped = i64::try_from(limit.min(200)).unwrap_or(100);

        let map_summary = |row: &rusqlite::Row<'_>| -> rusqlite::Result<TimeMachineSnapshotSummary> {
            let score_raw: Option<i64> = row.get(4)?;
            let socks_raw: i64 = row.get(5)?;
            let bps_raw: i64 = row.get(6)?;
            let online_raw: i64 = row.get(7)?;
            let total_raw: i64 = row.get(8)?;
            Ok(TimeMachineSnapshotSummary {
                id: row.get(0)?,
                captured_at_utc: row.get(1)?,
                network_id: row.get(2)?,
                trigger_reason: row.get(3)?,
                exposure_score: score_raw.and_then(|s| u8::try_from(s.clamp(0, 100)).ok()),
                active_socket_count: u32::try_from(socks_raw.max(0)).unwrap_or(0),
                live_throughput_bps: u64::try_from(bps_raw.max(0)).unwrap_or(0),
                online_count: u32::try_from(online_raw.max(0)).unwrap_or(0),
                total_count: u32::try_from(total_raw.max(0)).unwrap_or(0),
            })
        };

        let mut list = Vec::new();
        if let Some(net_id) = network_id {
            let mut stmt = conn
                .prepare(
                    "SELECT id, captured_at_utc, network_id, trigger_reason, exposure_score,
                            active_socket_count, live_throughput_bps, online_count, total_count
                     FROM time_machine_snapshots
                     WHERE network_id = ?1
                     ORDER BY id DESC
                     LIMIT ?2",
                )
                .map_err(|_| IpcError::storage_failure())?;
            let rows = stmt
                .query_map(params![net_id, capped], map_summary)
                .map_err(|_| IpcError::storage_failure())?;
            for item in rows {
                list.push(item.map_err(|_| IpcError::storage_failure())?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT id, captured_at_utc, network_id, trigger_reason, exposure_score,
                            active_socket_count, live_throughput_bps, online_count, total_count
                     FROM time_machine_snapshots
                     ORDER BY id DESC
                     LIMIT ?1",
                )
                .map_err(|_| IpcError::storage_failure())?;
            let rows = stmt
                .query_map([capped], map_summary)
                .map_err(|_| IpcError::storage_failure())?;
            for item in rows {
                list.push(item.map_err(|_| IpcError::storage_failure())?);
            }
        }
        list.reverse();
        Ok(list)
    }

    pub fn update_device_upnp_model_if_clean(
        &self,
        device_id: &str,
        upnp_model: &str,
    ) -> Result<(), IpcError> {
        let trimmed = upnp_model.trim();
        if trimmed.is_empty() || is_generic_placeholder_name(trimmed) {
            return Ok(());
        }
        let conn = self.conn()?;
        conn.execute(
            "UPDATE devices SET upnp_model = ?1 WHERE id = ?2",
            params![trimmed, device_id],
        )
        .map_err(|_| IpcError::storage_failure())?;
        Ok(())
    }

    pub fn get_time_machine_snapshot(
        &self,
        snapshot_id: i64,
    ) -> Result<Option<TimeMachineSnapshotDetail>, IpcError> {
        if snapshot_id <= 0 {
            return Err(IpcError::invalid_input());
        }
        let conn = self.conn()?;
        let raw_detail = conn
            .query_row(
                "SELECT id, captured_at_utc, network_id, trigger_reason, exposure_score,
                        active_socket_count, live_throughput_bps, online_count, total_count,
                        devices_json
                 FROM time_machine_snapshots
                 WHERE id = ?1",
                [snapshot_id],
                |row| {
                    let score_raw: Option<i64> = row.get(4)?;
                    let socks_raw: i64 = row.get(5)?;
                    let bps_raw: i64 = row.get(6)?;
                    let online_raw: i64 = row.get(7)?;
                    let total_raw: i64 = row.get(8)?;
                    let devices_json: String = row.get(9)?;
                    let devices: Vec<DiscoveredDeviceRecord> =
                        serde_json::from_str(&devices_json).unwrap_or_default();

                    Ok(TimeMachineSnapshotDetail {
                        summary: TimeMachineSnapshotSummary {
                            id: row.get(0)?,
                            captured_at_utc: row.get(1)?,
                            network_id: row.get(2)?,
                            trigger_reason: row.get(3)?,
                            exposure_score: score_raw
                                .and_then(|s| u8::try_from(s.clamp(0, 100)).ok()),
                            active_socket_count: u32::try_from(socks_raw.max(0)).unwrap_or(0),
                            live_throughput_bps: u64::try_from(bps_raw.max(0)).unwrap_or(0),
                            online_count: u32::try_from(online_raw.max(0)).unwrap_or(0),
                            total_count: u32::try_from(total_raw.max(0)).unwrap_or(0),
                        },
                        devices,
                    })
                },
            )
            .optional()
            .map_err(|_| IpcError::storage_failure())?;

        let Some(mut detail) = raw_detail else {
            return Ok(None);
        };

        let current_devices = self
            .list_devices_for_network(&detail.summary.network_id)
            .unwrap_or_default();
        let current_by_id: HashMap<&str, &DiscoveredDeviceRecord> = current_devices
            .iter()
            .map(|d| (d.id.as_str(), d))
            .collect();

        for dev in &mut detail.devices {
            dev.hostname = dev
                .hostname
                .take()
                .filter(|h| !is_generic_placeholder_name(h));
            dev.upnp_model = dev
                .upnp_model
                .take()
                .filter(|m| !is_generic_placeholder_name(m));
            dev.vendor_oui = dev.vendor_oui.take().filter(|v| {
                let t = v.trim();
                !t.is_empty() && !t.eq_ignore_ascii_case("Unknown Vendor")
            });

            if let Some(live_ref) = current_by_id.get(dev.id.as_str()) {
                if dev.upnp_model.is_none() {
                    dev.upnp_model = live_ref.upnp_model.clone();
                }
                if dev.vendor_oui.is_none() {
                    dev.vendor_oui = live_ref.vendor_oui.clone();
                }
                if dev.hostname.is_none() {
                    dev.hostname = live_ref.hostname.clone();
                }
                if dev.nickname.is_none() {
                    dev.nickname = live_ref.nickname.clone();
                }
                if dev.room_group.is_none() {
                    dev.room_group = live_ref.room_group.clone();
                }
                if dev.custom_category.is_none() && live_ref.custom_category.is_some() {
                    dev.custom_category = live_ref.custom_category;
                    dev.effective_category = live_ref.effective_category;
                }
            }

            if dev.vendor_oui.is_none() {
                dev.vendor_oui = lookup_oui_vendor(&dev.mac_address).map(str::to_owned);
            }

            dev.display_name = compute_device_display_name(
                dev.nickname.as_deref(),
                dev.hostname.as_deref(),
                dev.upnp_model.as_deref(),
                dev.vendor_oui.as_deref(),
                dev.is_this_host,
                dev.is_gateway,
                &dev.ipv4_address,
            );
        }

        Ok(Some(detail))
    }

    pub fn find_ongoing_isp_incident(&self) -> Result<Option<IspOutageIncidentRecord>, IpcError> {
        let conn = self.conn()?;
        conn.query_row(
            "SELECT id, started_at_utc, ended_at_utc, duration_seconds, peak_loss_percent,
                    fault_scope, summary
             FROM isp_incidents
             WHERE ended_at_utc IS NULL
             ORDER BY id DESC
             LIMIT 1",
            [],
            |row| {
                let dur_raw: i64 = row.get(3)?;
                let loss_raw: i64 = row.get(4)?;
                Ok(IspOutageIncidentRecord {
                    id: row.get(0)?,
                    started_at_utc: row.get(1)?,
                    ended_at_utc: row.get(2)?,
                    duration_seconds: u64::try_from(dur_raw.max(0)).unwrap_or(0),
                    peak_loss_percent: u8::try_from(loss_raw.clamp(0, 100)).unwrap_or(0),
                    fault_scope: row.get(5)?,
                    summary: row.get(6)?,
                })
            },
        )
        .optional()
        .map_err(|_| IpcError::storage_failure())
    }

    pub fn close_all_ongoing_isp_incidents(
        &self,
        ended_at_utc: &str,
        fallback_duration_seconds: u64,
    ) -> Result<u32, IpcError> {
        let conn = self.conn()?;
        let affected = conn
            .execute(
                "UPDATE isp_incidents
                 SET ended_at_utc = ?1,
                     duration_seconds = CASE
                         WHEN duration_seconds > ?2 THEN duration_seconds
                         ELSE ?2
                     END
                 WHERE ended_at_utc IS NULL",
                params![
                    ended_at_utc,
                    i64::try_from(fallback_duration_seconds.max(10)).unwrap_or(10)
                ],
            )
            .map_err(|_| IpcError::storage_failure())?;
        Ok(affected as u32)
    }

    pub fn insert_isp_incident(
        &self,
        started_at_utc: &str,
        ended_at_utc: Option<&str>,
        duration_seconds: u64,
        peak_loss_percent: u8,
        fault_scope: &str,
        summary: &str,
    ) -> Result<i64, IpcError> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO isp_incidents (
                started_at_utc, ended_at_utc, duration_seconds, peak_loss_percent, fault_scope, summary
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                started_at_utc,
                ended_at_utc,
                i64::try_from(duration_seconds).unwrap_or(10),
                i64::from(peak_loss_percent),
                fault_scope,
                summary,
            ],
        )
        .map_err(|_| IpcError::storage_failure())?;
        Ok(conn.last_insert_rowid())
    }

    pub fn update_isp_incident(
        &self,
        incident_id: i64,
        ended_at_utc: Option<&str>,
        duration_seconds: u64,
        peak_loss_percent: u8,
        summary: &str,
    ) -> Result<(), IpcError> {
        let conn = self.conn()?;
        conn.execute(
            "UPDATE isp_incidents
             SET ended_at_utc = COALESCE(?1, ended_at_utc),
                 duration_seconds = ?2,
                 peak_loss_percent = ?3,
                 summary = ?4
             WHERE id = ?5",
            params![
                ended_at_utc,
                i64::try_from(duration_seconds).unwrap_or(10),
                i64::from(peak_loss_percent),
                summary,
                incident_id,
            ],
        )
        .map_err(|_| IpcError::storage_failure())?;
        Ok(())
    }

    pub fn list_isp_incidents(
        &self,
        limit: usize,
    ) -> Result<Vec<IspOutageIncidentRecord>, IpcError> {
        let conn = self.conn()?;
        let capped = i64::try_from(limit.min(100)).unwrap_or(50);
        let mut stmt = conn
            .prepare(
                "SELECT id, started_at_utc, ended_at_utc, duration_seconds, peak_loss_percent,
                        fault_scope, summary
                 FROM isp_incidents
                 ORDER BY id DESC
                 LIMIT ?1",
            )
            .map_err(|_| IpcError::storage_failure())?;

        let rows = stmt
            .query_map([capped], |row| {
                let dur_raw: i64 = row.get(3)?;
                let loss_raw: i64 = row.get(4)?;
                Ok(IspOutageIncidentRecord {
                    id: row.get(0)?,
                    started_at_utc: row.get(1)?,
                    ended_at_utc: row.get(2)?,
                    duration_seconds: u64::try_from(dur_raw.max(0)).unwrap_or(0),
                    peak_loss_percent: u8::try_from(loss_raw.clamp(0, 100)).unwrap_or(0),
                    fault_scope: row.get(5)?,
                    summary: row.get(6)?,
                })
            })
            .map_err(|_| IpcError::storage_failure())?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item.map_err(|_| IpcError::storage_failure())?);
        }
        Ok(list)
    }

    pub fn list_automation_rules(&self) -> Result<Vec<AutomationRuleRecord>, IpcError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, trigger_kind, threshold_percent, allowed_action,
                        cooldown_seconds, enabled, last_fired_at_utc, fire_count
                 FROM rules
                 ORDER BY id ASC",
            )
            .map_err(|_| IpcError::storage_failure())?;

        let rows = stmt
            .query_map([], |row| {
                let id: String = row.get(0)?;
                let name: String = row.get(1)?;
                let trig_str: String = row.get(2)?;
                let thresh_raw: Option<i64> = row.get(3)?;
                let act_str: String = row.get(4)?;
                let cd_raw: i64 = row.get(5)?;
                let enabled_int: i64 = row.get(6)?;
                let last_fired: Option<String> = row.get(7)?;
                let fire_count_raw: i64 = row.get(8)?;

                let trigger_kind = RuleTriggerKind::from_db_str(&trig_str)
                    .unwrap_or(RuleTriggerKind::UnknownMacJoined);
                let allowed_action =
                    AllowedRuleAction::from_db_str(&act_str).unwrap_or(AllowedRuleAction::Notify);

                Ok(AutomationRuleRecord {
                    id,
                    name,
                    trigger_kind,
                    threshold_percent: thresh_raw
                        .and_then(|t| u8::try_from(t.clamp(1, 100)).ok()),
                    allowed_action,
                    cooldown_seconds: u32::try_from(cd_raw.clamp(30, 86_400)).unwrap_or(300),
                    enabled: enabled_int != 0,
                    last_fired_at_utc: last_fired,
                    fire_count: u32::try_from(fire_count_raw.max(0)).unwrap_or(0),
                })
            })
            .map_err(|_| IpcError::storage_failure())?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item.map_err(|_| IpcError::storage_failure())?);
        }
        Ok(list)
    }

    pub fn upsert_automation_rule(&self, rule: &AutomationRuleRecord) -> Result<(), IpcError> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT OR REPLACE INTO rules (
                id, name, trigger_kind, threshold_percent, allowed_action,
                cooldown_seconds, enabled, last_fired_at_utc, fire_count
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                COALESCE(?8, (SELECT last_fired_at_utc FROM rules WHERE id = ?1)),
                COALESCE((SELECT fire_count FROM rules WHERE id = ?1), ?9)
             )",
            params![
                &rule.id,
                &rule.name,
                rule.trigger_kind.as_db_str(),
                rule.threshold_percent.map(i64::from),
                rule.allowed_action.as_db_str(),
                i64::from(rule.cooldown_seconds),
                i64::from(rule.enabled),
                &rule.last_fired_at_utc,
                i64::from(rule.fire_count),
            ],
        )
        .map_err(|_| IpcError::storage_failure())?;
        Ok(())
    }

    pub fn toggle_automation_rule(&self, rule_id: &str, enabled: bool) -> Result<(), IpcError> {
        let conn = self.conn()?;
        let affected = conn
            .execute(
                "UPDATE rules SET enabled = ?1 WHERE id = ?2",
                params![i64::from(enabled), rule_id],
            )
            .map_err(|_| IpcError::storage_failure())?;
        if affected == 0 {
            return Err(IpcError::invalid_input());
        }
        Ok(())
    }

    pub fn delete_automation_rule(&self, rule_id: &str) -> Result<(), IpcError> {
        let conn = self.conn()?;
        conn.execute("DELETE FROM rules WHERE id = ?1", params![rule_id])
            .map_err(|_| IpcError::storage_failure())?;
        Ok(())
    }

    pub fn record_rule_firing(
        &self,
        rule_id: &str,
        rule_name: &str,
        trigger_kind: RuleTriggerKind,
        action_taken: AllowedRuleAction,
        summary: &str,
    ) -> Result<RuleFiringRecord, IpcError> {
        let conn = self.conn()?;
        let now_utc = Utc::now().to_rfc3339();

        conn.execute(
            "UPDATE rules
             SET last_fired_at_utc = ?1, fire_count = fire_count + 1
             WHERE id = ?2",
            params![&now_utc, rule_id],
        )
        .map_err(|_| IpcError::storage_failure())?;

        conn.execute(
            "INSERT INTO rule_firings (
                rule_id, rule_name, trigger_kind, action_taken, fired_at_utc, summary
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                rule_id,
                rule_name,
                trigger_kind.as_db_str(),
                action_taken.as_db_str(),
                &now_utc,
                summary,
            ],
        )
        .map_err(|_| IpcError::storage_failure())?;

        Ok(RuleFiringRecord {
            id: conn.last_insert_rowid(),
            rule_id: rule_id.to_owned(),
            rule_name: rule_name.to_owned(),
            trigger_kind,
            action_taken,
            fired_at_utc: now_utc,
            summary: summary.to_owned(),
        })
    }

    pub fn list_rule_firings(&self, limit: usize) -> Result<Vec<RuleFiringRecord>, IpcError> {
        let conn = self.conn()?;
        let capped = i64::try_from(limit.min(100)).unwrap_or(30);
        let mut stmt = conn
            .prepare(
                "SELECT id, rule_id, rule_name, trigger_kind, action_taken, fired_at_utc, summary
                 FROM rule_firings
                 ORDER BY id DESC
                 LIMIT ?1",
            )
            .map_err(|_| IpcError::storage_failure())?;

        let rows = stmt
            .query_map([capped], |row| {
                let trig_str: String = row.get(3)?;
                let act_str: String = row.get(4)?;
                Ok(RuleFiringRecord {
                    id: row.get(0)?,
                    rule_id: row.get(1)?,
                    rule_name: row.get(2)?,
                    trigger_kind: RuleTriggerKind::from_db_str(&trig_str)
                        .unwrap_or(RuleTriggerKind::UnknownMacJoined),
                    action_taken: AllowedRuleAction::from_db_str(&act_str)
                        .unwrap_or(AllowedRuleAction::Notify),
                    fired_at_utc: row.get(5)?,
                    summary: row.get(6)?,
                })
            })
            .map_err(|_| IpcError::storage_failure())?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item.map_err(|_| IpcError::storage_failure())?);
        }
        Ok(list)
    }

    pub fn prune_expired_records(&self) -> Result<PruneExpiredHistoryResponse, IpcError> {
        let settings = self.read_app_settings()?;
        let retention_days = settings.retention_days.clamp(7, 90);
        let cutoff_utc = (Utc::now() - ChronoDuration::days(i64::from(retention_days))).to_rfc3339();
        let conn = self.conn()?;

        let pruned_snapshots = conn
            .execute(
                "DELETE FROM time_machine_snapshots WHERE captured_at_utc < ?1",
                params![&cutoff_utc],
            )
            .unwrap_or(0) as u32;
        let pruned_events = conn
            .execute(
                "DELETE FROM audit_log WHERE timestamp_utc < ?1",
                params![&cutoff_utc],
            )
            .unwrap_or(0) as u32;
        let pruned_incidents = conn
            .execute(
                "DELETE FROM isp_incidents WHERE started_at_utc < ?1",
                params![&cutoff_utc],
            )
            .unwrap_or(0) as u32;
        let pruned_rule_firings = conn
            .execute(
                "DELETE FROM rule_firings WHERE fired_at_utc < ?1",
                params![&cutoff_utc],
            )
            .unwrap_or(0) as u32;
        let pruned_alerts = conn
            .execute(
                "DELETE FROM alerts WHERE created_at_utc < ?1",
                params![&cutoff_utc],
            )
            .unwrap_or(0) as u32;

        Ok(PruneExpiredHistoryResponse {
            retention_days,
            pruned_snapshots,
            pruned_events,
            pruned_incidents,
            pruned_rule_firings,
            pruned_alerts,
        })
    }

    pub fn read_app_settings(&self) -> Result<AppSettingsRecord, IpcError> {
        let conn = self.conn()?;
        conn.query_row(
            "SELECT retention_days, idle_timeout_minutes FROM app_settings WHERE id = 1",
            [],
            |row| {
                let retention_raw: i64 = row.get(0)?;
                let idle_raw: i64 = row.get(1)?;
                Ok(AppSettingsRecord {
                    retention_days: u32::try_from(retention_raw).unwrap_or(DEFAULT_RETENTION_DAYS),
                    idle_timeout_minutes: u32::try_from(idle_raw)
                        .unwrap_or(DEFAULT_IDLE_TIMEOUT_MINUTES),
                })
            },
        )
        .map_err(|_| IpcError::storage_failure())
    }

    pub fn update_app_settings(&self, settings: &AppSettingsRecord) -> Result<(), IpcError> {
        let conn = self.conn()?;
        let now_utc = Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE app_settings
             SET retention_days = ?1, idle_timeout_minutes = ?2, updated_at_utc = ?3
             WHERE id = 1",
            params![
                i64::from(settings.retention_days),
                i64::from(settings.idle_timeout_minutes),
                now_utc
            ],
        )
        .map_err(|_| IpcError::storage_failure())?;
        Ok(())
    }

    pub fn wipe_all_local_records(&self) -> Result<(), IpcError> {
        let conn = self.conn()?;
        let now_utc = Utc::now().to_rfc3339();
        conn.execute_batch(
            "DELETE FROM trusted_networks;
             DELETE FROM devices;
             DELETE FROM events;
             DELETE FROM traffic_snapshots;
             DELETE FROM time_machine_snapshots;
             DELETE FROM isp_incidents;
             DELETE FROM alerts;
             DELETE FROM managed_wfp_rules;
             DELETE FROM rules;
             DELETE FROM rule_firings;
             DELETE FROM radar_evaluations;
             DELETE FROM audit_log;",
        )
        .map_err(|_| IpcError::storage_failure())?;

        for rule in default_seeded_rules() {
            let _ = conn.execute(
                "INSERT OR IGNORE INTO rules (
                    id, name, trigger_kind, threshold_percent, allowed_action,
                    cooldown_seconds, enabled, last_fired_at_utc, fire_count
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 0)",
                params![
                    &rule.id,
                    &rule.name,
                    rule.trigger_kind.as_db_str(),
                    rule.threshold_percent.map(i64::from),
                    rule.allowed_action.as_db_str(),
                    i64::from(rule.cooldown_seconds),
                    i64::from(rule.enabled),
                ],
            );
        }

        conn.execute(
            "UPDATE app_settings SET retention_days = ?1, updated_at_utc = ?2 WHERE id = 1",
            params![i64::from(DEFAULT_RETENTION_DAYS), now_utc],
        )
        .map_err(|_| IpcError::storage_failure())?;

        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;");
        self.append_audit_log(
            "STORAGE",
            "LOCAL_DATA_WIPED",
            "User confirmed full local history and trusted network wipe.",
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() || haystack.len() < needle.len() {
            return false;
        }
        haystack.windows(needle.len()).any(|window| window == needle)
    }

    #[test]
    fn encrypted_sqlite_database_has_zero_plaintext_on_disk_and_wal() {
        let temp_dir =
            std::env::temp_dir().join(format!("aegis_sqlcipher_test_{}", uuid::Uuid::new_v4()));
        let db_path = temp_dir.join("aegis_telemetry.db");
        let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));

        let mut master_key = Zeroizing::new([0u8; MASTER_KEY_BYTES]);
        assert!(getrandom::fill(&mut *master_key).is_ok());

        let sentinel_nickname = "SENTINEL_SECRET_NETWORK_OMEGA_99412";
        let sentinel_profile = "SENTINEL_SSID_PRIVATE_BUNKER_7721";
        let sentinel_audit = "SENTINEL_AUDIT_PAYLOAD_SIGMA_4409";

        {
            let storage_res = EncryptedStorage::open_encrypted(&db_path, &master_key);
            assert!(storage_res.is_ok());
            if let Ok(mut storage) = storage_res {
                let record = TrustedNetworkRecord {
                    id: "net_sentinel_01".to_owned(),
                    nickname: sentinel_nickname.to_owned(),
                    interface_guid: "{AABBCCDD-1122-3344-5566-77889900AABB}".to_owned(),
                    subnet_prefix: "192.168.50.0/24".to_owned(),
                    gateway_ipv4: "192.168.50.1".to_owned(),
                    gateway_mac: "DE:AD:BE:EF:12:34".to_owned(),
                    wifi_bssid: Some("AA:11:BB:22:CC:33".to_owned()),
                    network_profile_name: sentinel_profile.to_owned(),
                    created_at_utc: "2026-11-29T00:00:00Z".to_owned(),
                    last_matched_at_utc: None,
                };
                assert!(storage.upsert_trusted_network(&record).is_ok());
                assert!(storage
                    .append_audit_log("TRUST_GUARD", "TEST_SENTINEL", sentinel_audit)
                    .is_ok());

                if wal_path.exists() {
                    let wal_bytes = std::fs::read(&wal_path).unwrap_or_default();
                    assert!(!contains_subslice(&wal_bytes, sentinel_nickname.as_bytes()));
                    assert!(!contains_subslice(&wal_bytes, sentinel_profile.as_bytes()));
                    assert!(!contains_subslice(&wal_bytes, sentinel_audit.as_bytes()));
                }

                storage.close_immediately();
            }
        }

        let raw_db_bytes = std::fs::read(&db_path).unwrap_or_default();
        assert!(!raw_db_bytes.is_empty());
        assert!(!raw_db_bytes.starts_with(b"SQLite format 3\0"));
        assert!(!contains_subslice(&raw_db_bytes, sentinel_nickname.as_bytes()));
        assert!(!contains_subslice(&raw_db_bytes, sentinel_profile.as_bytes()));
        assert!(!contains_subslice(&raw_db_bytes, sentinel_audit.as_bytes()));
        assert!(!contains_subslice(&raw_db_bytes, b"trusted_networks"));

        let mut wrong_key = Zeroizing::new([0u8; MASTER_KEY_BYTES]);
        assert!(getrandom::fill(&mut *wrong_key).is_ok());
        assert!(EncryptedStorage::open_encrypted(&db_path, &wrong_key).is_err());

        let reopened = EncryptedStorage::open_encrypted(&db_path, &master_key);
        assert!(reopened.is_ok());
        if let Ok(mut storage) = reopened {
            let list = storage.list_trusted_networks().unwrap_or_default();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].nickname, sentinel_nickname);
            let settings = storage.read_app_settings().unwrap_or_default();
            assert_eq!(settings.retention_days, DEFAULT_RETENTION_DAYS);
            storage.close_immediately();
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn device_discovery_upsert_preserves_user_nickname_and_prefers_upnp_model() {
        let temp_dir =
            std::env::temp_dir().join(format!("aegis_dev_meta_test_{}", uuid::Uuid::new_v4()));
        let db_path = temp_dir.join("aegis_telemetry.db");
        let mut master_key = Zeroizing::new([0u8; MASTER_KEY_BYTES]);
        assert!(getrandom::fill(&mut *master_key).is_ok());

        let storage = EncryptedStorage::open_encrypted(&db_path, &master_key);
        assert!(storage.is_ok());
        if let Ok(mut db) = storage {
            let first_batch = vec![
                RawDiscoveredDeviceInput {
                    mac_address: "30:1F:48:11:22:33".to_owned(),
                    ipv4_address: "192.168.1.1".to_owned(),
                    hostname: Some("UPnP IGD".to_owned()),
                    vendor_oui: Some("NetGear".to_owned()),
                    auto_category: DeviceCategory::Gateway,
                    services: Vec::new(),
                    upnp_model: Some("Router X100".to_owned()),
                    is_gateway: true,
                    is_this_host: false,
                    latency_ms: Some(1),
                },
                RawDiscoveredDeviceInput {
                    mac_address: "24:0A:C4:AA:BB:CC".to_owned(),
                    ipv4_address: "192.168.1.88".to_owned(),
                    hostname: Some("esp32-plug".to_owned()),
                    vendor_oui: Some("Espressif IoT".to_owned()),
                    auto_category: DeviceCategory::IoT,
                    services: vec!["_hap._tcp".to_owned()],
                    upnp_model: None,
                    is_gateway: false,
                    is_this_host: false,
                    latency_ms: Some(14),
                },
            ];

            let inserted = db
                .upsert_discovered_devices("net_home_01", &first_batch, true)
                .unwrap_or_default();
            assert_eq!(inserted.len(), 2);
            assert_eq!(inserted[0].display_name, "Router X100");

            let plug = inserted
                .iter()
                .find(|d| d.mac_address == "24:0A:C4:AA:BB:CC")
                .cloned();
            assert!(plug.is_some());
            let dev_id = plug.map(|d| d.id).unwrap_or_default();

            let updated_meta = db.update_device_user_metadata(&UpdateDeviceMetadataRequest {
                device_id: dev_id.clone(),
                nickname: Some("Desk Lamp Smart Plug".to_owned()),
                room_group: Some("Work Desk".to_owned()),
                custom_category: Some(DeviceCategory::MediaConsole),
                notes: Some("Smart outlet behind monitor".to_owned()),
            });
            assert!(updated_meta.is_ok());

            let second_batch = vec![RawDiscoveredDeviceInput {
                mac_address: "24:0A:C4:AA:BB:CC".to_owned(),
                ipv4_address: "192.168.1.92".to_owned(),
                hostname: None,
                vendor_oui: Some("Espressif IoT".to_owned()),
                auto_category: DeviceCategory::IoT,
                services: Vec::new(),
                upnp_model: None,
                is_gateway: false,
                is_this_host: false,
                latency_ms: Some(9),
            }];

            let after_rescan = db
                .upsert_discovered_devices("net_home_01", &second_batch, true)
                .unwrap_or_default();
            let found_opt = after_rescan.iter().find(|d| d.id == dev_id);
            assert!(found_opt.is_some());
            if let Some(rec) = found_opt {
                assert_eq!(rec.ipv4_address, "192.168.1.92");
                assert_eq!(rec.nickname.as_deref(), Some("Desk Lamp Smart Plug"));
                assert_eq!(rec.display_name, "Desk Lamp Smart Plug");
                assert_eq!(rec.room_group.as_deref(), Some("Work Desk"));
                assert_eq!(rec.effective_category, DeviceCategory::MediaConsole);
                assert_eq!(rec.notes.as_deref(), Some("Smart outlet behind monitor"));
                assert_eq!(rec.hostname.as_deref(), Some("esp32-plug"));
                assert!(!rec.is_newly_discovered);
                assert_eq!(rec.latency_ms, Some(9));
            }

            db.close_immediately();
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn time_machine_snapshot_round_trip_retention_pruning_and_offline_oui_refresh_work() {
        let temp_dir =
            std::env::temp_dir().join(format!("aegis_tm_test_{}", uuid::Uuid::new_v4()));
        let db_path = temp_dir.join("aegis_telemetry.db");
        let mut master_key = Zeroizing::new([0u8; MASTER_KEY_BYTES]);
        assert!(getrandom::fill(&mut *master_key).is_ok());

        if let Ok(mut db) = EncryptedStorage::open_encrypted(&db_path, &master_key) {
            let batch = vec![RawDiscoveredDeviceInput {
                mac_address: "F0:B0:40:12:34:56".to_owned(),
                ipv4_address: "192.168.1.77".to_owned(),
                hostname: None,
                vendor_oui: None,
                auto_category: DeviceCategory::Unknown,
                services: Vec::new(),
                upnp_model: Some("Linux, UPnP/1.0, Portable SDK for UPnP devices/2.0".to_owned()),
                is_gateway: false,
                is_this_host: false,
                latency_ms: Some(12),
            }];
            let devices = db
                .upsert_discovered_devices("net_tm_01", &batch, true)
                .unwrap_or_default();
            assert_eq!(devices.len(), 1);
            assert_eq!(devices[0].vendor_oui.as_deref(), Some("Fn-Link Technology"));
            assert_eq!(devices[0].effective_category, DeviceCategory::IoT);
            assert_eq!(devices[0].upnp_model, None);

            let expired_ts = "2020-01-01T00:00:00Z";
            let _ = db.insert_time_machine_snapshot(
                "net_tm_01",
                "EXPIRED_SNAPSHOT",
                Some(95),
                (10, 5_000),
                &devices,
                Some(expired_ts),
            );
            let fresh_summary = db.insert_time_machine_snapshot(
                "net_tm_01",
                "MANUAL_CAPTURE",
                Some(100),
                (18, 250_000),
                &devices,
                None,
            );
            assert!(fresh_summary.is_ok());

            let list = db
                .list_time_machine_snapshots(Some("net_tm_01"), 50)
                .unwrap_or_default();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].trigger_reason, "MANUAL_CAPTURE");
            assert_eq!(list[0].exposure_score, Some(100));

            let detail = db.get_time_machine_snapshot(list[0].id).unwrap_or(None);
            assert!(detail.is_some());
            if let Some(d) = detail {
                assert_eq!(d.devices.len(), 1);
                assert_eq!(d.devices[0].mac_address, "F0:B0:40:12:34:56");
            }

            let rules = db.list_automation_rules().unwrap_or_default();
            assert_eq!(rules.len(), 4);

            let gw_seed = vec![RawDiscoveredDeviceInput {
                mac_address: "30:1F:48:AA:BB:CC".to_owned(),
                ipv4_address: "192.168.1.1".to_owned(),
                hostname: None,
                vendor_oui: Some("NetGear".to_owned()),
                auto_category: DeviceCategory::Gateway,
                services: Vec::new(),
                upnp_model: None,
                is_gateway: true,
                is_this_host: false,
                latency_ms: Some(1),
            }];
            let seeded = db
                .upsert_discovered_devices("net_tm_02", &gw_seed, true)
                .unwrap_or_default();
            let snap_before_xml = db
                .insert_time_machine_snapshot(
                    "net_tm_02",
                    "INITIAL_HEARTBEAT",
                    Some(100),
                    (8, 1_024),
                    &seeded,
                    None,
                )
                .ok();
            assert!(snap_before_xml.is_some());

            let _ = db.update_device_upnp_model_if_clean(
                "net_tm_02::30:1F:48:AA:BB:CC",
                "Router X100",
            );
            if let Some(summary) = snap_before_xml {
                let hydrated = db.get_time_machine_snapshot(summary.id).unwrap_or(None);
                assert!(hydrated.is_some());
                if let Some(detail) = hydrated {
                    assert_eq!(detail.devices[0].upnp_model.as_deref(), Some("Router X100"));
                    assert_eq!(detail.devices[0].display_name, "Router X100");
                }
            }

            for idx in 1..=130u32 {
                let _ = db.insert_time_machine_snapshot(
                    "net_tm_cap",
                    &format!("SNAP_{idx}"),
                    Some(100),
                    (1, 100),
                    &seeded,
                    None,
                );
            }
            let latest_120 = db
                .list_time_machine_snapshots(Some("net_tm_cap"), 120)
                .unwrap_or_default();
            assert_eq!(latest_120.len(), 120);
            assert_eq!(latest_120[0].trigger_reason, "SNAP_11");
            assert_eq!(latest_120[119].trigger_reason, "SNAP_130");
            assert!(latest_120[0].id < latest_120[119].id);

            let inc_id = db
                .insert_isp_incident(
                    "2026-11-30T10:00:00Z",
                    None,
                    10,
                    100,
                    "Upstream ISP Line",
                    "Test ongoing incident",
                )
                .unwrap_or(0);
            assert!(inc_id > 0);
            assert!(db.find_ongoing_isp_incident().unwrap_or(None).is_some());
            let closed_count = db
                .close_all_ongoing_isp_incidents("2026-11-30T10:01:00Z", 60)
                .unwrap_or(0);
            assert_eq!(closed_count, 1);
            assert!(db.find_ongoing_isp_incident().unwrap_or(None).is_none());

            db.close_immediately();
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
