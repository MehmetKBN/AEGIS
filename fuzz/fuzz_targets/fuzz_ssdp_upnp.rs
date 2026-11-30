#![no_main]

use aegis_core::{
    extract_upnp_igd_control_endpoints, parse_soap_port_mapping_response, parse_ssdp_headers,
    parse_upnp_device_xml, validate_ssdp_location_url,
};
use libfuzzer_sys::fuzz_target;
use std::net::Ipv4Addr;

fuzz_target!(|data: &[u8]| {
    let peer = Ipv4Addr::new(192, 168, 1, 1);
    if let Ok(hdr) = parse_ssdp_headers(data) {
        if let Some(ref loc) = hdr.location {
            let _ = validate_ssdp_location_url(loc, peer);
        }
    }
    let _ = parse_upnp_device_xml(data);
    let _ = parse_soap_port_mapping_response(data);
    let _ = extract_upnp_igd_control_endpoints(data, peer, 1900);
});
