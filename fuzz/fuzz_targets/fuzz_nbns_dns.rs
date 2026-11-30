#![no_main]

use aegis_core::{
    parse_dns_a_response, parse_dns_ptr_response, parse_nbns_node_status_response,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_nbns_node_status_response(data);
    let _ = parse_dns_a_response(data, 0x1234);
    let _ = parse_dns_ptr_response(data, 0x1234);
});
