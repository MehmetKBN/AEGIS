#![allow(unsafe_code)]

use aegis_core::{
    detect_vpn_or_tunnel_adapter, normalize_mac_address, sanitize_lan_text, AdapterKind,
    RawAdapterObservation, WindowsNetworkCategory,
};
use std::collections::HashMap;
use std::ffi::c_void;
use std::net::Ipv4Addr;
use windows::core::{GUID, PWSTR};
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS, HANDLE, WIN32_ERROR};
use windows::Win32::System::SystemInformation::{ComputerNameDnsHostname, GetComputerNameExW};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersAddresses, GetIpForwardTable2, GetIpNetTable2,
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPNET_ROW2,
    MIB_IPNET_TABLE2,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::NetworkManagement::WiFi::{
    wlan_interface_state_connected, wlan_intf_opcode_current_connection, WlanCloseHandle,
    WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WlanQueryInterface,
    WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST,
};
use windows::Win32::Networking::NetworkListManager::{
    INetworkConnection, INetworkListManager, NetworkListManager,
    NLM_NETWORK_CATEGORY_DOMAIN_AUTHENTICATED, NLM_NETWORK_CATEGORY_PRIVATE,
    NLM_NETWORK_CATEGORY_PUBLIC,
};
use windows::Win32::Networking::WinSock::{
    NlnsDelay, NlnsPermanent, NlnsProbe, NlnsReachable, NlnsStale, AF_INET, SOCKADDR_IN,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_MULTITHREADED,
};

struct MibTableGuard(*const c_void);

impl Drop for MibTableGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FreeMibTable(self.0);
            }
        }
    }
}

struct WlanHandleGuard(HANDLE);

impl Drop for WlanHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            unsafe {
                let _ = WlanCloseHandle(self.0, None);
            }
        }
    }
}

struct WlanMemoryGuard(*const c_void);

impl Drop for WlanMemoryGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                WlanFreeMemory(self.0);
            }
        }
    }
}

struct ComApartmentGuard {
    should_uninit: bool,
}

impl ComApartmentGuard {
    fn enter() -> Self {
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        Self {
            should_uninit: hr.is_ok(),
        }
    }
}

impl Drop for ComApartmentGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

#[derive(Debug, Clone)]
struct DefaultRouteSelection {
    interface_index: u32,
    gateway_ipv4: Ipv4Addr,
    metric: u32,
}

#[derive(Debug, Clone)]
struct NlaAdapterMetadata {
    profile_name: String,
    category: WindowsNetworkCategory,
}

fn format_guid_braced(guid: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7],
    )
}

fn query_default_ipv4_routes() -> Vec<DefaultRouteSelection> {
    let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let status = unsafe { GetIpForwardTable2(AF_INET, &mut table_ptr) };
    if status != ERROR_SUCCESS || table_ptr.is_null() {
        return Vec::new();
    }
    let _guard = MibTableGuard(table_ptr.cast::<c_void>());

    let num_entries = unsafe { (*table_ptr).NumEntries as usize };
    if num_entries == 0 || num_entries > 65_536 {
        return Vec::new();
    }

    let rows_ptr = unsafe { (*table_ptr).Table.as_ptr() };
    let rows: &[MIB_IPFORWARD_ROW2] = unsafe { std::slice::from_raw_parts(rows_ptr, num_entries) };

    let mut candidates = Vec::new();
    for row in rows {
        let prefix_len = row.DestinationPrefix.PrefixLength;
        let dest_ip = unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr };
        let is_default_or_split =
            (prefix_len == 0 && dest_ip == 0) || (prefix_len == 1 && (dest_ip == 0 || dest_ip == 128));

        if is_default_or_split && !row.Loopback {
            let gw_raw = u32::from_be(unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr });
            candidates.push(DefaultRouteSelection {
                interface_index: row.InterfaceIndex,
                gateway_ipv4: Ipv4Addr::from(gw_raw),
                metric: row.Metric,
            });
        }
    }

    candidates.sort_by_key(|item| item.metric);
    candidates
}

fn query_neighbor_mac(interface_index: u32, target_ip: Ipv4Addr) -> Option<String> {
    let mut table_ptr: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    let status = unsafe { GetIpNetTable2(AF_INET, &mut table_ptr) };
    if status != ERROR_SUCCESS || table_ptr.is_null() {
        return None;
    }
    let _guard = MibTableGuard(table_ptr.cast::<c_void>());

    let num_entries = unsafe { (*table_ptr).NumEntries as usize };
    if num_entries == 0 || num_entries > 65_536 {
        return None;
    }

    let rows_ptr = unsafe { (*table_ptr).Table.as_ptr() };
    let rows: &[MIB_IPNET_ROW2] = unsafe { std::slice::from_raw_parts(rows_ptr, num_entries) };

    for row in rows {
        if row.InterfaceIndex != interface_index {
            continue;
        }

        let valid_state = row.State == NlnsReachable
            || row.State == NlnsStale
            || row.State == NlnsDelay
            || row.State == NlnsProbe
            || row.State == NlnsPermanent;

        if !valid_state {
            continue;
        }

        let row_ip = Ipv4Addr::from(u32::from_be(unsafe {
            row.Address.Ipv4.sin_addr.S_un.S_addr
        }));

        if row_ip == target_ip {
            let mac_len = row.PhysicalAddressLength as usize;
            if mac_len == 6 {
                return normalize_mac_address(&row.PhysicalAddress[..6]);
            }
        }
    }

    None
}

fn query_nla_profiles_on_worker() -> HashMap<String, NlaAdapterMetadata> {
    let _com = ComApartmentGuard::enter();
    let mut result = HashMap::new();

    let Ok(manager) =
        (unsafe { CoCreateInstance::<_, INetworkListManager>(&NetworkListManager, None, CLSCTX_ALL) })
    else {
        return result;
    };

    let Ok(enum_conns) = (unsafe { manager.GetNetworkConnections() }) else {
        return result;
    };

    for _ in 0..64 {
        let mut slot: [Option<INetworkConnection>; 1] = [None];
        let mut fetched = 0u32;
        let next_res = unsafe { enum_conns.Next(&mut slot, Some(&mut fetched)) };
        if next_res.is_err() || fetched == 0 {
            break;
        }
        let Some(conn) = slot[0].take() else {
            break;
        };

        let Ok(adapter_guid) = (unsafe { conn.GetAdapterId() }) else {
            continue;
        };
        let Ok(network) = (unsafe { conn.GetNetwork() }) else {
            continue;
        };

        let profile_name = unsafe { network.GetName() }
            .map(|bstr| bstr.to_string())
            .unwrap_or_else(|_| "Connected Network".to_owned());

        let category = match unsafe { network.GetCategory() } {
            Ok(cat) if cat == NLM_NETWORK_CATEGORY_PRIVATE => WindowsNetworkCategory::Private,
            Ok(cat) if cat == NLM_NETWORK_CATEGORY_DOMAIN_AUTHENTICATED => {
                WindowsNetworkCategory::DomainAuthenticated
            }
            Ok(cat) if cat == NLM_NETWORK_CATEGORY_PUBLIC => WindowsNetworkCategory::Public,
            _ => WindowsNetworkCategory::Unknown,
        };

        result.insert(
            format_guid_braced(&adapter_guid),
            NlaAdapterMetadata {
                profile_name,
                category,
            },
        );
    }

    result
}

fn query_nla_profiles_by_adapter_guid() -> HashMap<String, NlaAdapterMetadata> {
    let worker = std::thread::spawn(query_nla_profiles_on_worker);
    worker.join().unwrap_or_default()
}

fn query_wifi_bssid_by_guid() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut negotiated = 0u32;
    let mut client_handle = HANDLE::default();

    let open_code = unsafe { WlanOpenHandle(2, None, &mut negotiated, &mut client_handle) };
    if WIN32_ERROR(open_code) != ERROR_SUCCESS || client_handle.is_invalid() {
        return map;
    }
    let _handle_guard = WlanHandleGuard(client_handle);

    let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
    let enum_code = unsafe { WlanEnumInterfaces(client_handle, None, &mut list_ptr) };
    if WIN32_ERROR(enum_code) != ERROR_SUCCESS || list_ptr.is_null() {
        return map;
    }
    let _list_guard = WlanMemoryGuard(list_ptr.cast::<c_void>());

    let count = unsafe { (*list_ptr).dwNumberOfItems as usize };
    if count == 0 || count > 32 {
        return map;
    }

    let info_ptr = unsafe { (*list_ptr).InterfaceInfo.as_ptr() };
    let infos = unsafe { std::slice::from_raw_parts(info_ptr, count) };

    for info in infos {
        if info.isState != wlan_interface_state_connected {
            continue;
        }

        let mut data_size = 0u32;
        let mut data_ptr: *mut c_void = std::ptr::null_mut();
        let query_code = unsafe {
            WlanQueryInterface(
                client_handle,
                &info.InterfaceGuid,
                wlan_intf_opcode_current_connection,
                None,
                &mut data_size,
                &mut data_ptr,
                None,
            )
        };

        if WIN32_ERROR(query_code) != ERROR_SUCCESS || data_ptr.is_null() {
            continue;
        }
        let _attr_guard = WlanMemoryGuard(data_ptr.cast_const());

        if (data_size as usize) < std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
            continue;
        }

        let attrs = unsafe { &*(data_ptr.cast::<WLAN_CONNECTION_ATTRIBUTES>()) };
        if let Some(bssid) = normalize_mac_address(&attrs.wlanAssociationAttributes.dot11Bssid) {
            map.insert(format_guid_braced(&info.InterfaceGuid), bssid);
        }
    }

    map
}

#[derive(Debug, Clone)]
struct ParsedHostAdapter {
    if_index: u32,
    if_type: u32,
    guid: String,
    friendly_name: String,
    description: String,
    mac_address: Option<String>,
    ipv4: Option<(Ipv4Addr, u8)>,
    is_vpn: bool,
}

fn enumerate_up_ipv4_adapters() -> Vec<ParsedHostAdapter> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut buf_len = 32_768u32;
    let mut buffer = vec![0u64; (buf_len as usize).div_ceil(8)];
    let mut succeeded = false;

    for _ in 0..3 {
        let code = unsafe {
            GetAdaptersAddresses(
                AF_INET.0 as u32,
                flags,
                None,
                Some(buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &mut buf_len,
            )
        };
        if WIN32_ERROR(code) == ERROR_SUCCESS {
            succeeded = true;
            break;
        }
        if WIN32_ERROR(code) == ERROR_BUFFER_OVERFLOW && buf_len <= 1_048_576 {
            let word_len = (buf_len as usize).div_ceil(8);
            buffer.resize(word_len, 0);
            buf_len = (word_len * 8) as u32;
            continue;
        }
        return Vec::new();
    }

    if !succeeded {
        return Vec::new();
    }

    let mut adapters = Vec::new();
    let mut current = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();

    for _ in 0..128 {
        if current.is_null() {
            break;
        }
        let adapter = unsafe { &*current };
        current = adapter.Next.cast_const();

        if adapter.OperStatus != IfOperStatusUp || adapter.IfType == 24 {
            continue;
        }

        let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        let guid = unsafe { adapter.AdapterName.to_string() }
            .unwrap_or_default()
            .to_ascii_uppercase();
        let friendly_name = unsafe { adapter.FriendlyName.to_string() }.unwrap_or_default();
        let description = unsafe { adapter.Description.to_string() }.unwrap_or_default();

        let mac_address = if adapter.PhysicalAddressLength == 6 {
            normalize_mac_address(&adapter.PhysicalAddress[..6])
        } else {
            None
        };

        let mut selected_ipv4: Option<(Ipv4Addr, u8)> = None;
        let mut unicast_ptr = adapter.FirstUnicastAddress.cast_const();
        for _ in 0..32 {
            if unicast_ptr.is_null() {
                break;
            }
            let unicast = unsafe { &*unicast_ptr };
            unicast_ptr = unicast.Next.cast_const();

            let sock_ptr = unicast.Address.lpSockaddr;
            let min_sockaddr_len = std::mem::size_of::<SOCKADDR_IN>() as i32;
            if !sock_ptr.is_null()
                && unicast.Address.iSockaddrLength >= min_sockaddr_len
                && unsafe { (*sock_ptr).sa_family } == AF_INET
            {
                let sin = unsafe { &*(sock_ptr.cast::<SOCKADDR_IN>()) };
                let ip = Ipv4Addr::from(u32::from_be(unsafe { sin.sin_addr.S_un.S_addr }));
                if !ip.is_loopback() && !ip.is_unspecified() {
                    selected_ipv4 = Some((ip, unicast.OnLinkPrefixLength));
                    break;
                }
            }
        }

        let is_vpn = detect_vpn_or_tunnel_adapter(adapter.IfType, &friendly_name, &description);
        adapters.push(ParsedHostAdapter {
            if_index,
            if_type: adapter.IfType,
            guid,
            friendly_name,
            description,
            mac_address,
            ipv4: selected_ipv4,
            is_vpn,
        });
    }

    adapters
}

pub fn read_local_dns_hostname() -> Option<String> {
    let mut size = 0u32;
    let _ = unsafe { GetComputerNameExW(ComputerNameDnsHostname, None, &mut size) };
    if size == 0 || size > 256 {
        size = 64;
    }
    let mut wide_buf = vec![0u16; (size as usize) + 2];
    let mut actual_len = wide_buf.len() as u32;
    let ok = unsafe {
        GetComputerNameExW(
            ComputerNameDnsHostname,
            Some(PWSTR(wide_buf.as_mut_ptr())),
            &mut actual_len,
        )
    };
    if ok.is_err() || actual_len == 0 || (actual_len as usize) > wide_buf.len() {
        return None;
    }
    let decoded = String::from_utf16_lossy(&wide_buf[..actual_len as usize]);
    sanitize_lan_text(&decoded)
}

pub fn read_local_adapter_identity(interface_guid: &str) -> Option<(Ipv4Addr, u8, String)> {
    let adapters = enumerate_up_ipv4_adapters();
    let matched = adapters
        .into_iter()
        .find(|ad| ad.guid.eq_ignore_ascii_case(interface_guid))?;
    let (ip, prefix) = matched.ipv4?;
    let mac = matched.mac_address?;
    Some((ip, prefix, mac))
}

pub fn read_interface_neighbor_table(interface_guid: &str) -> Vec<(Ipv4Addr, String)> {
    let adapters = enumerate_up_ipv4_adapters();
    let Some(matched) = adapters
        .into_iter()
        .find(|ad| ad.guid.eq_ignore_ascii_case(interface_guid))
    else {
        return Vec::new();
    };

    let mut table_ptr: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    let status = unsafe { GetIpNetTable2(AF_INET, &mut table_ptr) };
    if status != ERROR_SUCCESS || table_ptr.is_null() {
        return Vec::new();
    }
    let _guard = MibTableGuard(table_ptr.cast::<c_void>());

    let num_entries = unsafe { (*table_ptr).NumEntries as usize };
    if num_entries == 0 || num_entries > 65_536 {
        return Vec::new();
    }

    let rows_ptr = unsafe { (*table_ptr).Table.as_ptr() };
    let rows: &[MIB_IPNET_ROW2] = unsafe { std::slice::from_raw_parts(rows_ptr, num_entries) };

    let mut neighbors = Vec::new();
    for row in rows {
        if row.InterfaceIndex != matched.if_index {
            continue;
        }

        let valid_state = row.State == NlnsReachable
            || row.State == NlnsStale
            || row.State == NlnsDelay
            || row.State == NlnsProbe
            || row.State == NlnsPermanent;

        if !valid_state || row.PhysicalAddressLength != 6 {
            continue;
        }

        let ip = Ipv4Addr::from(u32::from_be(unsafe {
            row.Address.Ipv4.sin_addr.S_un.S_addr
        }));
        if !ip.is_private() {
            continue;
        }

        if let Some(mac) = normalize_mac_address(&row.PhysicalAddress[..6]) {
            neighbors.push((ip, mac));
        }
    }

    neighbors
}

pub fn read_active_host_network() -> Option<RawAdapterObservation> {
    let adapters = enumerate_up_ipv4_adapters();
    if adapters.is_empty() {
        return None;
    }

    let routes = query_default_ipv4_routes();
    let nla_map = query_nla_profiles_by_adapter_guid();
    let wifi_map = query_wifi_bssid_by_guid();

    let active_vpn_route = routes.iter().find_map(|route| {
        adapters
            .iter()
            .find(|ad| ad.if_index == route.interface_index && ad.is_vpn)
            .map(|ad| (ad, route.gateway_ipv4))
    });

    if let Some((vpn_adapter, gw_ip)) = active_vpn_route {
        let nla = nla_map.get(&vpn_adapter.guid);
        return Some(RawAdapterObservation {
            interface_name: vpn_adapter.friendly_name.clone(),
            interface_description: vpn_adapter.description.clone(),
            interface_guid: vpn_adapter.guid.clone(),
            network_profile_name: nla
                .map(|m| m.profile_name.clone())
                .unwrap_or_else(|| vpn_adapter.friendly_name.clone()),
            adapter_kind: AdapterKind::VpnTunnel,
            is_vpn_or_tunnel: true,
            ipv4_address: vpn_adapter.ipv4.map(|pair| pair.0),
            prefix_length: vpn_adapter.ipv4.map(|pair| pair.1),
            gateway_ipv4: if gw_ip.is_unspecified() {
                None
            } else {
                Some(gw_ip)
            },
            gateway_mac: None,
            wifi_bssid: None,
            network_category: nla
                .map(|m| m.category)
                .unwrap_or(WindowsNetworkCategory::Unknown),
        });
    }

    let primary_pair = routes
        .iter()
        .find_map(|route| {
            adapters
                .iter()
                .find(|ad| ad.if_index == route.interface_index && ad.ipv4.is_some())
                .map(|ad| (ad, Some(route.gateway_ipv4)))
        })
        .or_else(|| adapters.iter().find(|ad| ad.ipv4.is_some()).map(|ad| (ad, None)))?;

    let (chosen, route_gw) = primary_pair;
    let gateway_ip = route_gw.filter(|ip| !ip.is_unspecified());
    let gateway_mac = gateway_ip.and_then(|gw| query_neighbor_mac(chosen.if_index, gw));
    let nla = nla_map.get(&chosen.guid);
    let wifi_bssid = wifi_map.get(&chosen.guid).cloned();

    let adapter_kind = if chosen.is_vpn {
        AdapterKind::VpnTunnel
    } else if chosen.if_type == 71 {
        AdapterKind::WiFi
    } else if chosen.if_type == 6 {
        AdapterKind::Ethernet
    } else {
        AdapterKind::Other
    };

    Some(RawAdapterObservation {
        interface_name: chosen.friendly_name.clone(),
        interface_description: chosen.description.clone(),
        interface_guid: chosen.guid.clone(),
        network_profile_name: nla
            .map(|m| m.profile_name.clone())
            .unwrap_or_else(|| chosen.friendly_name.clone()),
        adapter_kind,
        is_vpn_or_tunnel: chosen.is_vpn,
        ipv4_address: chosen.ipv4.map(|pair| pair.0),
        prefix_length: chosen.ipv4.map(|pair| pair.1),
        gateway_ipv4: gateway_ip,
        gateway_mac,
        wifi_bssid,
        network_category: nla
            .map(|m| m.category)
            .unwrap_or(WindowsNetworkCategory::Unknown),
    })
}
