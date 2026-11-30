#![allow(unsafe_code)]

use aegis_core::{IpcError, IpcErrorCode};
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;
use tauri::{Runtime, WebviewWindow};
use windows::core::HSTRING;
use windows::Security::Credentials::UI::{UserConsentVerificationResult, UserConsentVerifier};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
use windows::Win32::UI::WindowsAndMessaging::IsWindow;
use windows_future::{AsyncOperationCompletedHandler, IAsyncOperation};

static HELLO_VERIFICATION_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

struct HelloSingleFlightGuard;

impl HelloSingleFlightGuard {
    fn try_acquire() -> Option<Self> {
        HELLO_VERIFICATION_IN_FLIGHT
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for HelloSingleFlightGuard {
    fn drop(&mut self) {
        HELLO_VERIFICATION_IN_FLIGHT.store(false, Ordering::SeqCst);
    }
}

fn map_verification_outcome(verification: UserConsentVerificationResult) -> Result<(), IpcError> {
    if verification == UserConsentVerificationResult::Verified {
        Ok(())
    } else if verification == UserConsentVerificationResult::Canceled {
        Err(IpcError::windows_hello_cancelled())
    } else if verification == UserConsentVerificationResult::DeviceNotPresent
        || verification == UserConsentVerificationResult::NotConfiguredForUser
        || verification == UserConsentVerificationResult::DisabledByPolicy
    {
        Err(IpcError::windows_hello_unavailable())
    } else {
        Err(IpcError::auth_failed())
    }
}

pub fn verify_user_with_windows_hello_for_window<R: Runtime>(
    window: Option<&WebviewWindow<R>>,
    prompt_message: &str,
) -> Result<(), IpcError> {
    let Some(win) = window else {
        return Err(IpcError::windows_hello_unavailable());
    };

    let Some(raw_hwnd) = win.hwnd().ok().map(|h| h.0 as isize).filter(|val| *val != 0) else {
        return Err(IpcError::windows_hello_unavailable());
    };

    let Some(_flight_guard) = HelloSingleFlightGuard::try_acquire() else {
        return Err(IpcError::from_code(IpcErrorCode::RateLimited));
    };

    let (tx, rx) = mpsc::sync_channel::<Result<(), IpcError>>(1);
    let tx_launch_fail = tx.clone();
    let owned_prompt = prompt_message.to_owned();
    let cancel_slot: Arc<Mutex<Option<IAsyncOperation<UserConsentVerificationResult>>>> =
        Arc::new(Mutex::new(None));
    let cancel_slot_launch = Arc::clone(&cancel_slot);

    let dispatch_res = win.run_on_main_thread(move || {
        let start_outcome = catch_unwind(AssertUnwindSafe(|| -> Result<(), IpcError> {
            let hwnd = HWND(raw_hwnd as *mut c_void);
            let valid_window = unsafe { IsWindow(Some(hwnd)).as_bool() };
            if !valid_window {
                return Err(IpcError::windows_hello_unavailable());
            }

            let interop =
                windows::core::factory::<UserConsentVerifier, IUserConsentVerifierInterop>()
                    .map_err(|_| IpcError::windows_hello_unavailable())?;

            let message = HSTRING::from(owned_prompt.as_str());
            let async_op: IAsyncOperation<UserConsentVerificationResult> =
                unsafe { interop.RequestVerificationForWindowAsync(hwnd, &message) }
                    .map_err(|_| IpcError::windows_hello_unavailable())?;

            if let Ok(mut guard) = cancel_slot_launch.lock() {
                *guard = Some(async_op.clone());
            }

            let tx_done = tx.clone();
            let cancel_slot_done = Arc::clone(&cancel_slot_launch);
            let handler = AsyncOperationCompletedHandler::new(move |op_ref, _status| {
                if let Ok(mut guard) = cancel_slot_done.lock() {
                    *guard = None;
                }
                let cb_res = catch_unwind(AssertUnwindSafe(|| {
                    let mapped = match op_ref.as_ref() {
                        Some(op) => match op.GetResults() {
                            Ok(result) => map_verification_outcome(result),
                            Err(err) => {
                                if err.code().0 == 0x8007_04C7u32 as i32 {
                                    Err(IpcError::windows_hello_cancelled())
                                } else {
                                    Err(IpcError::windows_hello_unavailable())
                                }
                            }
                        },
                        None => Err(IpcError::windows_hello_unavailable()),
                    };
                    let _ = tx_done.try_send(mapped);
                }));
                if cb_res.is_err() {
                    let _ = tx.try_send(Err(IpcError::windows_hello_unavailable()));
                }
                Ok(())
            });

            if async_op.SetCompleted(&handler).is_err() {
                if let Ok(mut guard) = cancel_slot_launch.lock() {
                    *guard = None;
                }
                let _ = async_op.Cancel();
                return Err(IpcError::windows_hello_unavailable());
            }

            Ok(())
        }));

        match start_outcome {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                let _ = tx_launch_fail.try_send(Err(err));
            }
            Err(_) => {
                let _ = tx_launch_fail.try_send(Err(IpcError::windows_hello_unavailable()));
            }
        }
    });

    if dispatch_res.is_err() {
        return Err(IpcError::windows_hello_unavailable());
    }

    match rx.recv_timeout(Duration::from_secs(60)) {
        Ok(outcome) => outcome,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            if let Ok(mut guard) = cancel_slot.lock() {
                if let Some(pending_op) = guard.take() {
                    let _ = pending_op.Cancel();
                }
            }
            Err(IpcError::windows_hello_cancelled())
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(IpcError::windows_hello_unavailable()),
    }
}

#[cfg(test)]
mod tests {
    use super::{verify_user_with_windows_hello_for_window, HelloSingleFlightGuard};
    use crate::security::net_env::read_active_host_network;
    use crate::security::RuntimeSecurityState;
    use aegis_core::IpcErrorCode;
    use windows::Win32::System::Com::{
        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED,
    };

    #[test]
    fn com_and_winrt_probes_remain_isolated_from_caller_sta_thread_and_guard_single_flight() {
        let check_thread = std::thread::spawn(|| {
            let _state = RuntimeSecurityState::new_fail_closed();
            let _network = read_active_host_network();
            let missing_win_res =
                verify_user_with_windows_hello_for_window::<tauri::Wry>(None, "Test prompt");
            assert_eq!(
                missing_win_res.map_err(|e| e.code),
                Err(IpcErrorCode::WindowsHelloUnavailable)
            );

            let first_guard = HelloSingleFlightGuard::try_acquire();
            assert!(first_guard.is_some());
            assert!(HelloSingleFlightGuard::try_acquire().is_none());
            drop(first_guard);
            assert!(HelloSingleFlightGuard::try_acquire().is_some());

            let sta_hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
            let succeeded = sta_hr.is_ok();
            if succeeded {
                unsafe {
                    CoUninitialize();
                }
            }
            succeeded
        });

        assert_eq!(check_thread.join().ok(), Some(true));
    }
}
