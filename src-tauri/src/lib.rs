pub mod commands;
pub mod network;
pub mod security;
pub mod storage;
pub mod telemetry;

use security::{build_navigation_lock_plugin, RuntimeSecurityState};
use std::process::ExitCode;
use std::time::Duration;
use tauri::webview::NewWindowResponse;
use tauri::{Emitter, Manager, WebviewWindowBuilder};

pub fn run() -> ExitCode {
    let builder_result = tauri::Builder::default()
        .manage(RuntimeSecurityState::new_fail_closed())
        .plugin(build_navigation_lock_plugin())
        .setup(|app| {
            if let Some(main_cfg) = app.config().app.windows.first() {
                WebviewWindowBuilder::from_config(app.handle(), main_cfg)?
                    .on_new_window(|_url, _features| NewWindowResponse::Deny)
                    .build()?;
            }

            let app_handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(4));
                let state = app_handle.state::<RuntimeSecurityState>();
                if let Some(updated_bootstrap) = state.poll_background_transitions() {
                    let _ = app_handle.emit("aegis://bootstrap-updated", &updated_bootstrap);
                }
                for alert in state.drain_pending_rule_alerts() {
                    let _ = app_handle.emit("aegis://rule-alert", &alert);
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_bootstrap_state,
            commands::initialize_vault,
            commands::unlock_session_with_pin,
            commands::unlock_session_with_windows_hello,
            commands::lock_session,
            commands::record_user_activity,
            commands::get_security_overview,
            commands::refresh_network_posture,
            commands::trust_current_network,
            commands::revoke_trusted_network,
            commands::clear_rule_sandbox_lock,
            commands::update_app_settings,
            commands::wipe_local_data,
            commands::reset_corrupted_vault,
            commands::list_devices,
            commands::start_lan_scan,
            commands::cancel_lan_scan,
            commands::update_device_metadata,
            commands::ping_device,
            commands::get_traffic_snapshot,
            commands::reconnect_broker,
            commands::block_application,
            commands::unblock_application,
            commands::list_blocked_applications,
            commands::clear_all_aegis_firewall_rules,
            commands::get_radar_snapshot,
            commands::run_security_audit,
            commands::acknowledge_alert,
            commands::list_time_machine_snapshots,
            commands::get_time_machine_snapshot,
            commands::capture_time_machine_snapshot,
            commands::prune_expired_history,
            commands::start_isp_monitor,
            commands::stop_isp_monitor,
            commands::get_isp_status,
            commands::list_isp_incidents,
            commands::export_isp_report,
            commands::export_devices_csv,
            commands::send_wake_on_lan,
            commands::run_traceroute,
            commands::cancel_traceroute,
            commands::run_dns_benchmark,
            commands::list_automation_rules,
            commands::upsert_automation_rule,
            commands::toggle_automation_rule,
            commands::delete_automation_rule,
            commands::test_automation_rule,
        ])
        .run(tauri::generate_context!());

    match builder_result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
