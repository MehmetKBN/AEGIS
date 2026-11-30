#![no_main]

use aegis_core::parse_mdns_packet;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_mdns_packet(data);
});
