use aegis_broker::pipe_server::{
    run_broker_console_loop, run_broker_windows_service, BrokerRequestDispatcher,
};
use aegis_core::{BrokerRequest, BrokerResponse};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|arg| arg == "--health-check") {
        let dispatcher = BrokerRequestDispatcher::new_in_memory();
        let response = dispatcher.handle_request(&BrokerRequest::PingStatus {});
        return match response {
            BrokerResponse::ServiceStatus { .. } => ExitCode::SUCCESS,
            _ => ExitCode::FAILURE,
        };
    }

    if args.iter().any(|arg| arg == "--service") {
        return if run_broker_windows_service().is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    let _ = args.iter().any(|arg| arg == "--console");
    if run_broker_console_loop().is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
