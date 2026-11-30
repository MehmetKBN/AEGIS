#![no_main]

use aegis_core::{
    decode_broker_json_payload, sanitize_csv_cell, wrap_text_to_width, BrokerRequest,
    BrokerResponse,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = decode_broker_json_payload::<BrokerRequest>(data);
    let _ = decode_broker_json_payload::<BrokerResponse>(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = sanitize_csv_cell(text);
        let _ = wrap_text_to_width(text, 80);
    }
});
