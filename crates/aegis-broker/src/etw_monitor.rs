#![allow(unsafe_code)]

use aegis_core::ProcessEtwCounters;
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0,
    EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    WNODE_FLAG_TRACED_GUID,
};

const AEGIS_ETW_SESSION_NAME: &str = "AegisLanBrokerNetTraceV1";
const KERNEL_NETWORK_PROVIDER_GUID: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
const KERNEL_NETWORK_KEYWORDS_IPV4_IPV6: u64 = 0x30;
const TRACE_LEVEL_INFORMATION: u8 = 4;
const MAX_SINGLE_EVENT_BYTES: u32 = 16_777_216;
const INVALID_TRACE_HANDLE_VALUE: u64 = u64::MAX;

pub const ETW_IDLE_PID_TTL_SECS: u64 = 300;
pub const MAX_SNAPSHOT_PROCESSES: usize = 256;
const MAX_TRACKED_ETW_PIDS: usize = 4_096;

#[derive(Debug, Clone)]
struct PidTransferTotals {
    rx_bytes: u64,
    tx_bytes: u64,
    last_activity: Instant,
}

#[derive(Debug)]
struct EtwAggregatorState {
    totals: HashMap<u32, PidTransferTotals>,
    prev_sample_totals: HashMap<u32, (u64, u64)>,
    prev_sample_time: Instant,
    cached_rates_bps: HashMap<u32, (u64, u64)>,
}

impl Default for EtwAggregatorState {
    fn default() -> Self {
        Self {
            totals: HashMap::new(),
            prev_sample_totals: HashMap::new(),
            prev_sample_time: Instant::now(),
            cached_rates_bps: HashMap::new(),
        }
    }
}

pub struct EtwNetworkMonitor {
    active: Arc<AtomicBool>,
    state: Arc<Mutex<EtwAggregatorState>>,
    session_handle: CONTROLTRACE_HANDLE,
    consumer_handle: PROCESSTRACE_HANDLE,
    worker_thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for EtwNetworkMonitor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EtwNetworkMonitor")
            .field("active", &self.is_active())
            .finish()
    }
}

impl Default for EtwNetworkMonitor {
    fn default() -> Self {
        Self::new_inactive()
    }
}

fn build_trace_properties_buffer() -> (Vec<u64>, Vec<u16>) {
    let wide_name: Vec<u16> = AEGIS_ETW_SESSION_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let name_bytes = wide_name.len() * std::mem::size_of::<u16>();
    let word_len = (props_size + name_bytes + 16).div_ceil(8);
    let total_bytes = word_len * 8;

    let mut buffer = vec![0u64; word_len];
    let props = unsafe { &mut *(buffer.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>()) };
    props.Wnode.BufferSize = total_bytes as u32;
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.Wnode.ClientContext = 1;
    props.BufferSize = 64;
    props.MinimumBuffers = 4;
    props.MaximumBuffers = 24;
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.FlushTimer = 1;
    props.LoggerNameOffset = props_size as u32;

    (buffer, wide_name)
}

fn stop_existing_named_trace() {
    let (mut props_buf, wide_name) = build_trace_properties_buffer();
    let props_ptr = props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    unsafe {
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(wide_name.as_ptr()),
            props_ptr,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

fn record_pid_transfer_at(
    guard: &mut EtwAggregatorState,
    pid: u32,
    is_send: bool,
    raw_size: u32,
    now: Instant,
) {
    if let Some(entry) = guard.totals.get_mut(&pid) {
        if is_send {
            entry.tx_bytes = entry.tx_bytes.saturating_add(u64::from(raw_size));
        } else {
            entry.rx_bytes = entry.rx_bytes.saturating_add(u64::from(raw_size));
        }
        entry.last_activity = now;
        return;
    }

    if guard.totals.len() >= MAX_TRACKED_ETW_PIDS {
        let ttl = Duration::from_secs(ETW_IDLE_PID_TTL_SECS);
        guard
            .totals
            .retain(|_, v| now.saturating_duration_since(v.last_activity) < ttl);
        if guard.totals.len() >= MAX_TRACKED_ETW_PIDS {
            return;
        }
    }

    let (rx_bytes, tx_bytes) = if is_send {
        (0, u64::from(raw_size))
    } else {
        (u64::from(raw_size), 0)
    };
    guard.totals.insert(
        pid,
        PidTransferTotals {
            rx_bytes,
            tx_bytes,
            last_activity: now,
        },
    );
}

fn compute_snapshot_at(
    guard: &mut EtwAggregatorState,
    now: Instant,
) -> (u64, u64, Vec<ProcessEtwCounters>) {
    let ttl = Duration::from_secs(ETW_IDLE_PID_TTL_SECS);
    guard.totals.retain(|pid, cur| {
        let keep = now.saturating_duration_since(cur.last_activity) < ttl;
        if !keep {
            guard.prev_sample_totals.remove(pid);
            guard.cached_rates_bps.remove(pid);
        }
        keep
    });

    let elapsed_secs = now
        .saturating_duration_since(guard.prev_sample_time)
        .as_secs_f64();

    if elapsed_secs >= 0.45 {
        let mut next_rates: HashMap<u32, (u64, u64)> = HashMap::with_capacity(guard.totals.len());
        let mut next_prev: HashMap<u32, (u64, u64)> = HashMap::with_capacity(guard.totals.len());

        for (&pid, cur) in &guard.totals {
            let (prev_rx, prev_tx) = guard
                .prev_sample_totals
                .get(&pid)
                .copied()
                .unwrap_or((cur.rx_bytes, cur.tx_bytes));
            let delta_rx = cur.rx_bytes.saturating_sub(prev_rx);
            let delta_tx = cur.tx_bytes.saturating_sub(prev_tx);

            let rx_bps = ((delta_rx as f64 * 8.0) / elapsed_secs) as u64;
            let tx_bps = ((delta_tx as f64 * 8.0) / elapsed_secs) as u64;

            next_rates.insert(pid, (rx_bps, tx_bps));
            next_prev.insert(pid, (cur.rx_bytes, cur.tx_bytes));
        }

        guard.cached_rates_bps = next_rates;
        guard.prev_sample_totals = next_prev;
        guard.prev_sample_time = now;
    }

    let mut total_rx_bps = 0u64;
    let mut total_tx_bps = 0u64;
    let mut list = Vec::with_capacity(guard.totals.len());

    for (&pid, cur) in &guard.totals {
        let (rx_bps, tx_bps) = guard.cached_rates_bps.get(&pid).copied().unwrap_or((0, 0));
        total_rx_bps = total_rx_bps.saturating_add(rx_bps);
        total_tx_bps = total_tx_bps.saturating_add(tx_bps);

        list.push(ProcessEtwCounters {
            pid,
            rx_bytes: cur.rx_bytes,
            tx_bytes: cur.tx_bytes,
            rx_bps,
            tx_bps,
        });
    }

    list.sort_unstable_by(|a, b| {
        let rate_a = a.rx_bps.saturating_add(a.tx_bps);
        let rate_b = b.rx_bps.saturating_add(b.tx_bps);
        let bytes_a = a.rx_bytes.saturating_add(a.tx_bytes);
        let bytes_b = b.rx_bytes.saturating_add(b.tx_bytes);
        rate_b
            .cmp(&rate_a)
            .then_with(|| bytes_b.cmp(&bytes_a))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    if list.len() > MAX_SNAPSHOT_PROCESSES {
        list.truncate(MAX_SNAPSHOT_PROCESSES);
    }

    (total_rx_bps, total_tx_bps, list)
}

unsafe extern "system" fn etw_event_record_callback(event_record: *mut EVENT_RECORD) {
    if event_record.is_null() {
        return;
    }
    let record = unsafe { &*event_record };
    if record.UserContext.is_null() {
        return;
    }

    if record.EventHeader.ProviderId != KERNEL_NETWORK_PROVIDER_GUID {
        return;
    }

    let event_id = record.EventHeader.EventDescriptor.Id;
    let is_send = matches!(event_id, 10 | 26 | 42 | 58);
    let is_recv = matches!(event_id, 11 | 27 | 43 | 59);
    if !is_send && !is_recv {
        return;
    }

    if record.UserData.is_null() || record.UserDataLength < 8 {
        return;
    }

    let payload = unsafe { std::slice::from_raw_parts(record.UserData.cast::<u8>(), 8usize) };
    let payload_pid = u32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let raw_size = u32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
    if raw_size == 0 || raw_size > MAX_SINGLE_EVENT_BYTES {
        return;
    }

    let effective_pid = if payload_pid != 0 {
        payload_pid
    } else {
        record.EventHeader.ProcessId
    };
    if effective_pid == 0 {
        return;
    }

    let mutex_ptr = record.UserContext.cast::<Mutex<EtwAggregatorState>>();
    let mutex_ref = unsafe { &*mutex_ptr };
    if let Ok(mut guard) = mutex_ref.try_lock() {
        record_pid_transfer_at(&mut guard, effective_pid, is_send, raw_size, Instant::now());
    }
}

impl EtwNetworkMonitor {
    pub fn new_inactive() -> Self {
        Self {
            active: Arc::new(AtomicBool::new(false)),
            state: Arc::new(Mutex::new(EtwAggregatorState::default())),
            session_handle: CONTROLTRACE_HANDLE::default(),
            consumer_handle: PROCESSTRACE_HANDLE {
                Value: INVALID_TRACE_HANDLE_VALUE,
            },
            worker_thread: None,
        }
    }

    pub fn start_realtime() -> Self {
        stop_existing_named_trace();

        let (mut props_buf, mut wide_name) = build_trace_properties_buffer();
        let props_ptr = props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        let mut session_handle = CONTROLTRACE_HANDLE::default();

        let start_err: WIN32_ERROR = unsafe {
            StartTraceW(
                &mut session_handle,
                PCWSTR(wide_name.as_ptr()),
                props_ptr,
            )
        };
        if start_err != ERROR_SUCCESS {
            return Self::new_inactive();
        }

        let enable_err: WIN32_ERROR = unsafe {
            EnableTraceEx2(
                session_handle,
                &KERNEL_NETWORK_PROVIDER_GUID,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                TRACE_LEVEL_INFORMATION,
                KERNEL_NETWORK_KEYWORDS_IPV4_IPV6,
                0,
                0,
                None,
            )
        };
        if enable_err != ERROR_SUCCESS {
            stop_existing_named_trace();
            return Self::new_inactive();
        }

        let state = Arc::new(Mutex::new(EtwAggregatorState::default()));
        let context_ptr = Arc::as_ptr(&state).cast_mut().cast::<c_void>();

        let mut logfile = EVENT_TRACE_LOGFILEW {
            LoggerName: PWSTR(wide_name.as_mut_ptr()),
            Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
            },
            Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                EventRecordCallback: Some(etw_event_record_callback),
            },
            Context: context_ptr,
            ..Default::default()
        };

        let consumer_handle = unsafe { OpenTraceW(&mut logfile) };
        if consumer_handle.Value == INVALID_TRACE_HANDLE_VALUE || consumer_handle.Value == 0 {
            stop_existing_named_trace();
            return Self::new_inactive();
        }

        let active = Arc::new(AtomicBool::new(true));
        let active_worker = Arc::clone(&active);
        let state_keepalive = Arc::clone(&state);

        let worker = std::thread::spawn(move || {
            let _keep_state_alive = state_keepalive;
            let handles = [consumer_handle];
            let _ = unsafe { ProcessTrace(&handles, None, None) };
            active_worker.store(false, Ordering::SeqCst);
        });

        Self {
            active,
            state,
            session_handle,
            consumer_handle,
            worker_thread: Some(worker),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    pub fn snapshot_counters(&self) -> (u64, u64, Vec<ProcessEtwCounters>) {
        let Ok(mut guard) = self.state.lock() else {
            return (0, 0, Vec::new());
        };
        compute_snapshot_at(&mut guard, Instant::now())
    }

    pub fn shutdown(&mut self) {
        self.active.store(false, Ordering::SeqCst);

        if self.consumer_handle.Value != INVALID_TRACE_HANDLE_VALUE
            && self.consumer_handle.Value != 0
        {
            unsafe {
                let _ = CloseTrace(self.consumer_handle);
            }
            self.consumer_handle = PROCESSTRACE_HANDLE {
                Value: INVALID_TRACE_HANDLE_VALUE,
            };
        }

        let (mut props_buf, wide_name) = build_trace_properties_buffer();
        let props_ptr = props_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        unsafe {
            let _ = ControlTraceW(
                self.session_handle,
                PCWSTR(wide_name.as_ptr()),
                props_ptr,
                EVENT_TRACE_CONTROL_STOP,
            );
        }
        stop_existing_named_trace();

        if let Some(handle) = self.worker_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for EtwNetworkMonitor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_trace_properties_buffer, compute_snapshot_at, record_pid_transfer_at,
        EtwAggregatorState, ETW_IDLE_PID_TTL_SECS, MAX_SNAPSHOT_PROCESSES,
    };
    use aegis_core::{encode_broker_frame, BrokerResponse, MAX_BROKER_FRAME_BYTES};
    use std::time::{Duration, Instant};

    #[test]
    fn etw_aggregator_evicts_idle_pids_and_caps_snapshot_within_broker_frame_limit() {
        let (aligned_props, _) = build_trace_properties_buffer();
        assert_eq!((aligned_props.as_ptr() as usize) % 8, 0);

        let t0 = Instant::now();
        let mut state = EtwAggregatorState {
            prev_sample_time: t0,
            ..Default::default()
        };

        record_pid_transfer_at(&mut state, 100, true, 4_096, t0);
        let t_active = t0 + Duration::from_secs(10);
        for pid in 1_000..1_600u32 {
            record_pid_transfer_at(&mut state, pid, false, pid * 10, t_active);
        }

        let (_, _, snap_initial) = compute_snapshot_at(&mut state, t_active + Duration::from_secs(1));
        assert_eq!(snap_initial.len(), MAX_SNAPSHOT_PROCESSES);

        let t_after_ttl = t0 + Duration::from_secs(ETW_IDLE_PID_TTL_SECS + 1);
        record_pid_transfer_at(&mut state, 2_000, true, 500_000, t_after_ttl);
        let (total_rx, total_tx, snap_evicted) =
            compute_snapshot_at(&mut state, t_after_ttl + Duration::from_secs(1));
        assert!(!state.totals.contains_key(&100));
        assert!(snap_evicted.len() <= MAX_SNAPSHOT_PROCESSES);

        let resp = BrokerResponse::TrafficSnapshot {
            captured_at_utc: "2026-11-30T00:00:00Z".to_owned(),
            etw_active: true,
            total_rx_bps: total_rx,
            total_tx_bps: total_tx,
            processes: snap_initial,
        };
        let framed = encode_broker_frame(&resp);
        assert!(framed.is_ok());
        assert!(framed.unwrap_or_default().len() <= MAX_BROKER_FRAME_BYTES);
    }
}
