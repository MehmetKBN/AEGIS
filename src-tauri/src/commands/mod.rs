use crate::network::execute_bounded_lan_discovery;
use crate::security::RuntimeSecurityState;
use aegis_core::{
    AcknowledgeAlertRequest, AutomationRulesOverviewResponse, BlockApplicationRequest,
    BootstrapStateRequest, BootstrapStateResponse, CancelLanScanRequest,
    CancelTracerouteRequest, CaptureTimeMachineSnapshotRequest, ClearFirewallRulesRequest,
    ClearFirewallRulesResponse, ClearRuleSandboxLockRequest, DeleteAutomationRuleRequest,
    DeviceInventoryResponse, DiscoveredDeviceRecord, DnsBenchmarkResponse, ExportDevicesCsvRequest, ExportFileResponse,
    ExportIspReportRequest, GetIspStatusRequest, GetTimeMachineSnapshotRequest,
    InitializeVaultRequest, IpcError, IspMonitorStatusSnapshot, IspOutageIncidentRecord,
    ListAutomationRulesRequest, ListBlockedApplicationsRequest, ListDevicesRequest,
    ListIspIncidentsRequest, ListTimeMachineSnapshotsRequest, LockSessionRequest, ManagedWfpRule,
    PingDeviceRequest, PingDeviceResponse, PruneExpiredHistoryRequest,
    PruneExpiredHistoryResponse, RadarSnapshotRequest, RadarSnapshotResponse,
    ReconnectBrokerRequest, RecordUserActivityRequest, ResetCorruptedVaultRequest,
    RevokeTrustedNetworkRequest, RuleDryRunPreview, RunDnsBenchmarkRequest,
    RunSecurityAuditRequest, RunTracerouteRequest, SecurityOverviewRequest,
    SecurityOverviewResponse, SendWakeOnLanRequest, SendWakeOnLanResponse,
    StartIspMonitorRequest, StartLanScanRequest, StopIspMonitorRequest,
    TestAutomationRuleRequest, TimeMachineSnapshotDetail, TimeMachineSnapshotSummary,
    ToggleAutomationRuleRequest, TracerouteResponse, TrafficSnapshotRequest,
    TrafficSnapshotResponse, TrustCurrentNetworkRequest, UnblockApplicationRequest,
    UnlockSessionWithPinRequest, UnlockSessionWithWindowsHelloRequest, UpdateAppSettingsRequest,
    UpdateDeviceMetadataRequest, UpsertAutomationRuleRequest, WipeLocalDataRequest,
};
use tauri::{AppHandle, Emitter, Manager, State, WebviewWindow};
use uuid::Uuid;

fn emit_pending_rule_alerts(app_handle: &AppHandle, state: &RuntimeSecurityState) {
    for alert in state.drain_pending_rule_alerts() {
        let _ = app_handle.emit("aegis://rule-alert", &alert);
    }
}

#[tauri::command]
pub fn get_bootstrap_state(
    security_state: State<'_, RuntimeSecurityState>,
    request: Option<BootstrapStateRequest>,
) -> Result<BootstrapStateResponse, IpcError> {
    let raw_request_id = request
        .as_ref()
        .and_then(|payload| payload.client_request_id.as_deref());
    security_state.read_bootstrap_state(raw_request_id)
}

#[tauri::command]
pub fn initialize_vault(
    security_state: State<'_, RuntimeSecurityState>,
    request: InitializeVaultRequest,
) -> Result<BootstrapStateResponse, IpcError> {
    security_state.initialize_vault_and_unlock(request.pin.clone(), request.idle_timeout_minutes)
}

#[tauri::command]
pub fn unlock_session_with_pin(
    security_state: State<'_, RuntimeSecurityState>,
    request: UnlockSessionWithPinRequest,
) -> Result<BootstrapStateResponse, IpcError> {
    security_state.unlock_with_pin(request.pin.clone())
}

#[tauri::command]
pub async fn unlock_session_with_windows_hello(
    window: WebviewWindow,
    app_handle: AppHandle,
    request: Option<UnlockSessionWithWindowsHelloRequest>,
) -> Result<BootstrapStateResponse, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        state.unlock_with_windows_hello(Some(&window))
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub fn lock_session(
    security_state: State<'_, RuntimeSecurityState>,
    request: Option<LockSessionRequest>,
) -> Result<BootstrapStateResponse, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    security_state.lock_session()
}

#[tauri::command]
pub fn record_user_activity(
    security_state: State<'_, RuntimeSecurityState>,
    request: Option<RecordUserActivityRequest>,
) -> Result<(), IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    security_state.record_user_activity()
}

#[tauri::command]
pub fn get_security_overview(
    security_state: State<'_, RuntimeSecurityState>,
    request: Option<SecurityOverviewRequest>,
) -> Result<SecurityOverviewResponse, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    security_state.read_security_overview()
}

#[tauri::command]
pub fn refresh_network_posture(
    security_state: State<'_, RuntimeSecurityState>,
    request: Option<SecurityOverviewRequest>,
) -> Result<SecurityOverviewResponse, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    security_state.read_security_overview()
}

#[tauri::command]
pub async fn trust_current_network(
    window: WebviewWindow,
    app_handle: AppHandle,
    request: TrustCurrentNetworkRequest,
) -> Result<SecurityOverviewResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        state.enroll_current_network(request.nickname, request.reauth, Some(&window))
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub async fn revoke_trusted_network(
    window: WebviewWindow,
    app_handle: AppHandle,
    request: RevokeTrustedNetworkRequest,
) -> Result<SecurityOverviewResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        state.revoke_trusted_network(request.network_id, request.reauth, Some(&window))
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub async fn clear_rule_sandbox_lock(
    window: WebviewWindow,
    app_handle: AppHandle,
    request: ClearRuleSandboxLockRequest,
) -> Result<SecurityOverviewResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        state.clear_rule_sandbox_lock(request.reauth, Some(&window))
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub fn update_app_settings(
    security_state: State<'_, RuntimeSecurityState>,
    request: UpdateAppSettingsRequest,
) -> Result<SecurityOverviewResponse, IpcError> {
    security_state.update_settings(request.retention_days, request.idle_timeout_minutes)
}

#[tauri::command]
pub async fn wipe_local_data(
    window: WebviewWindow,
    app_handle: AppHandle,
    request: WipeLocalDataRequest,
) -> Result<SecurityOverviewResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        state.wipe_local_data(request.confirmation_token, request.reauth, Some(&window))
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub fn reset_corrupted_vault(
    security_state: State<'_, RuntimeSecurityState>,
    request: ResetCorruptedVaultRequest,
) -> Result<BootstrapStateResponse, IpcError> {
    security_state.reset_corrupted_vault(request.confirmation_token)
}

#[tauri::command]
pub fn list_devices(
    security_state: State<'_, RuntimeSecurityState>,
    request: Option<ListDevicesRequest>,
) -> Result<DeviceInventoryResponse, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    security_state.list_devices()
}

#[tauri::command]
pub fn start_lan_scan(
    app_handle: AppHandle,
    security_state: State<'_, RuntimeSecurityState>,
    request: Option<StartLanScanRequest>,
) -> Result<DeviceInventoryResponse, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }

    let scan_ctx = security_state.prepare_trusted_home_scan()?;
    let scan_id = format!("scan_{}", Uuid::new_v4().simple());
    let bg_app = app_handle.clone();

    std::thread::spawn(move || {
        let state = bg_app.state::<RuntimeSecurityState>();
        let discovery_result = execute_bounded_lan_discovery(
            &scan_id,
            &scan_ctx.interface_guid,
            scan_ctx.gateway_ip,
            &scan_ctx.gateway_mac,
            &scan_ctx.cancel_flag,
            |progress| {
                let _ = bg_app.emit("aegis://scan-progress", &progress);
            },
        );

        state.scan_control().finish_scan();

        if let Ok(batch) = discovery_result {
            if let Ok(inventory) = state.persist_discovered_batch(&scan_ctx.network_id, &batch) {
                let _ = bg_app.emit("aegis://discovery-updated", &inventory);
                emit_pending_rule_alerts(&bg_app, &state);
                if let Ok(boot) = state.read_bootstrap_state(None) {
                    let _ = bg_app.emit("aegis://bootstrap-updated", &boot);
                }
            }
        } else if let Ok(inventory) = state.list_devices() {
            let _ = bg_app.emit("aegis://discovery-updated", &inventory);
        }
    });

    security_state.list_devices()
}

#[tauri::command]
pub fn cancel_lan_scan(
    security_state: State<'_, RuntimeSecurityState>,
    request: Option<CancelLanScanRequest>,
) -> Result<DeviceInventoryResponse, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    security_state.cancel_lan_scan()
}

#[tauri::command]
pub fn update_device_metadata(
    security_state: State<'_, RuntimeSecurityState>,
    request: UpdateDeviceMetadataRequest,
) -> Result<DiscoveredDeviceRecord, IpcError> {
    security_state.update_device_metadata(request)
}

#[tauri::command]
pub async fn ping_device(
    app_handle: AppHandle,
    request: PingDeviceRequest,
) -> Result<PingDeviceResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        state.ping_device(request.device_id)
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub async fn get_traffic_snapshot(
    app_handle: AppHandle,
    request: Option<TrafficSnapshotRequest>,
) -> Result<TrafficSnapshotResponse, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }

    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        let (snapshot, updated_bootstrap) = state.get_traffic_snapshot()?;
        let _ = app_handle.emit("aegis://bootstrap-updated", &updated_bootstrap);
        Ok(snapshot)
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub async fn reconnect_broker(
    app_handle: AppHandle,
    request: Option<ReconnectBrokerRequest>,
) -> Result<TrafficSnapshotResponse, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }

    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        let (snapshot, updated_bootstrap) = state.reconnect_broker()?;
        let _ = app_handle.emit("aegis://bootstrap-updated", &updated_bootstrap);
        Ok(snapshot)
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub async fn block_application(
    window: WebviewWindow,
    app_handle: AppHandle,
    request: BlockApplicationRequest,
) -> Result<ManagedWfpRule, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        state.block_application(request.executable_path, request.reauth, Some(&window))
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub async fn unblock_application(
    window: WebviewWindow,
    app_handle: AppHandle,
    request: UnblockApplicationRequest,
) -> Result<Vec<ManagedWfpRule>, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        state.unblock_application(request.rule_id, request.reauth, Some(&window))
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub async fn list_blocked_applications(
    app_handle: AppHandle,
    request: Option<ListBlockedApplicationsRequest>,
) -> Result<Vec<ManagedWfpRule>, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        state.list_blocked_applications()
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub async fn clear_all_aegis_firewall_rules(
    window: WebviewWindow,
    app_handle: AppHandle,
    request: ClearFirewallRulesRequest,
) -> Result<ClearFirewallRulesResponse, IpcError> {
    if let Some(ref cid) = request.client_request_id {
        aegis_core::validate_request_id(cid)?;
    }
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        state.clear_all_aegis_firewall_rules(request.reauth, Some(&window))
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub async fn get_radar_snapshot(
    app_handle: AppHandle,
    request: Option<RadarSnapshotRequest>,
) -> Result<RadarSnapshotResponse, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        let resp = state.get_radar_snapshot()?;
        emit_pending_rule_alerts(&app_handle, &state);
        Ok(resp)
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub async fn run_security_audit(
    app_handle: AppHandle,
    request: Option<RunSecurityAuditRequest>,
) -> Result<RadarSnapshotResponse, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }

    let audit_ctx = {
        let state = app_handle.state::<RuntimeSecurityState>();
        state.prepare_security_audit()?
    };

    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        let (radar_resp, inventory_resp, bootstrap_resp) =
            state.execute_and_persist_security_audit(audit_ctx)?;
        let _ = app_handle.emit("aegis://discovery-updated", &inventory_resp);
        let _ = app_handle.emit("aegis://bootstrap-updated", &bootstrap_resp);
        emit_pending_rule_alerts(&app_handle, &state);
        Ok(radar_resp)
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub fn acknowledge_alert(
    security_state: State<'_, RuntimeSecurityState>,
    request: AcknowledgeAlertRequest,
) -> Result<RadarSnapshotResponse, IpcError> {
    security_state.acknowledge_alert(request.alert_id)
}

#[tauri::command]
pub fn list_time_machine_snapshots(
    security_state: State<'_, RuntimeSecurityState>,
    request: Option<ListTimeMachineSnapshotsRequest>,
) -> Result<Vec<TimeMachineSnapshotSummary>, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    security_state.list_time_machine_snapshots()
}

#[tauri::command]
pub fn get_time_machine_snapshot(
    security_state: State<'_, RuntimeSecurityState>,
    request: GetTimeMachineSnapshotRequest,
) -> Result<TimeMachineSnapshotDetail, IpcError> {
    security_state.get_time_machine_snapshot(request.snapshot_id)
}

#[tauri::command]
pub fn capture_time_machine_snapshot(
    security_state: State<'_, RuntimeSecurityState>,
    request: Option<CaptureTimeMachineSnapshotRequest>,
) -> Result<TimeMachineSnapshotSummary, IpcError> {
    let reason = request.and_then(|r| r.reason);
    security_state.capture_time_machine_snapshot(reason)
}

#[tauri::command]
pub fn prune_expired_history(
    security_state: State<'_, RuntimeSecurityState>,
    request: Option<PruneExpiredHistoryRequest>,
) -> Result<PruneExpiredHistoryResponse, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    security_state.prune_expired_history()
}

#[tauri::command]
pub async fn start_isp_monitor(
    app_handle: AppHandle,
    request: Option<StartIspMonitorRequest>,
) -> Result<IspMonitorStatusSnapshot, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        let snap = state.start_isp_monitor()?;
        emit_pending_rule_alerts(&app_handle, &state);
        Ok(snap)
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub fn stop_isp_monitor(
    security_state: State<'_, RuntimeSecurityState>,
    request: Option<StopIspMonitorRequest>,
) -> Result<IspMonitorStatusSnapshot, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    security_state.stop_isp_monitor()
}

#[tauri::command]
pub fn get_isp_status(
    security_state: State<'_, RuntimeSecurityState>,
    request: Option<GetIspStatusRequest>,
) -> Result<IspMonitorStatusSnapshot, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    security_state.get_isp_status()
}

#[tauri::command]
pub fn list_isp_incidents(
    security_state: State<'_, RuntimeSecurityState>,
    request: Option<ListIspIncidentsRequest>,
) -> Result<Vec<IspOutageIncidentRecord>, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    security_state.list_isp_incidents()
}

#[tauri::command]
pub async fn export_isp_report(
    app_handle: AppHandle,
    request: ExportIspReportRequest,
) -> Result<ExportFileResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        state.export_isp_report(request.format, request.mask_sensitive_data)
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub async fn export_devices_csv(
    app_handle: AppHandle,
    request: ExportDevicesCsvRequest,
) -> Result<ExportFileResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        state.export_devices_csv(request.mask_sensitive_data)
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub async fn send_wake_on_lan(
    app_handle: AppHandle,
    request: SendWakeOnLanRequest,
) -> Result<SendWakeOnLanResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        state.send_wake_on_lan(request.mac_address, request.device_label)
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub async fn run_traceroute(
    app_handle: AppHandle,
    request: RunTracerouteRequest,
) -> Result<TracerouteResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        state.run_traceroute(request.target_ipv4)
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub fn cancel_traceroute(
    security_state: State<'_, RuntimeSecurityState>,
    request: Option<CancelTracerouteRequest>,
) -> Result<(), IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    security_state.cancel_traceroute()
}

#[tauri::command]
pub async fn run_dns_benchmark(
    app_handle: AppHandle,
    request: Option<RunDnsBenchmarkRequest>,
) -> Result<DnsBenchmarkResponse, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    tauri::async_runtime::spawn_blocking(move || {
        let state = app_handle.state::<RuntimeSecurityState>();
        state.run_dns_benchmark()
    })
    .await
    .map_err(|_| IpcError::internal_failure())?
}

#[tauri::command]
pub fn list_automation_rules(
    security_state: State<'_, RuntimeSecurityState>,
    request: Option<ListAutomationRulesRequest>,
) -> Result<AutomationRulesOverviewResponse, IpcError> {
    if let Some(ref req) = request {
        if let Some(ref cid) = req.client_request_id {
            aegis_core::validate_request_id(cid)?;
        }
    }
    security_state.list_automation_rules()
}

#[tauri::command]
pub fn upsert_automation_rule(
    security_state: State<'_, RuntimeSecurityState>,
    request: UpsertAutomationRuleRequest,
) -> Result<AutomationRulesOverviewResponse, IpcError> {
    security_state.upsert_automation_rule(request)
}

#[tauri::command]
pub fn toggle_automation_rule(
    security_state: State<'_, RuntimeSecurityState>,
    request: ToggleAutomationRuleRequest,
) -> Result<AutomationRulesOverviewResponse, IpcError> {
    security_state.toggle_automation_rule(request.rule_id, request.enabled)
}

#[tauri::command]
pub fn delete_automation_rule(
    security_state: State<'_, RuntimeSecurityState>,
    request: DeleteAutomationRuleRequest,
) -> Result<AutomationRulesOverviewResponse, IpcError> {
    security_state.delete_automation_rule(request.rule_id)
}

#[tauri::command]
pub fn test_automation_rule(
    security_state: State<'_, RuntimeSecurityState>,
    request: TestAutomationRuleRequest,
) -> Result<RuleDryRunPreview, IpcError> {
    security_state.test_automation_rule(request.rule_id)
}
