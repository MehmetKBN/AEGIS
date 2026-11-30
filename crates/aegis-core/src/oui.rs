use crate::contracts::DeviceCategory;

static CURATED_OUI_TABLE: &[(&str, &str)] = &[
    ("00:03:93", "Apple"),
    ("00:0A:95", "Apple"),
    ("00:17:F2", "Apple"),
    ("00:1C:B3", "Apple"),
    ("00:25:00", "Apple"),
    ("14:7D:DA", "Apple"),
    ("28:CF:E9", "Apple"),
    ("3C:06:30", "Apple"),
    ("40:6C:8F", "Apple"),
    ("4C:57:CA", "Apple"),
    ("58:55:CA", "Apple"),
    ("64:B0:A6", "Apple"),
    ("70:56:81", "Apple"),
    ("78:7B:8A", "Apple"),
    ("88:66:5A", "Apple"),
    ("90:9C:4A", "Apple"),
    ("A4:83:E7", "Apple"),
    ("AC:BC:32", "Apple"),
    ("B8:41:A4", "Apple"),
    ("BC:D0:74", "Apple"),
    ("C8:69:CD", "Apple"),
    ("D0:81:7A", "Apple"),
    ("DC:A9:04", "Apple"),
    ("E0:B5:5F", "Apple"),
    ("F0:18:98", "Apple"),
    ("F8:FF:C2", "Apple"),
    ("00:12:FB", "Samsung"),
    ("00:15:99", "Samsung"),
    ("00:21:19", "Samsung"),
    ("08:D4:6A", "Samsung"),
    ("10:D5:42", "Samsung"),
    ("18:3A:2D", "Samsung"),
    ("24:4B:03", "Samsung"),
    ("28:39:5E", "Samsung"),
    ("34:14:5F", "Samsung"),
    ("38:01:95", "Samsung"),
    ("44:5C:E9", "Samsung"),
    ("50:B7:C3", "Samsung"),
    ("5C:49:7D", "Samsung"),
    ("64:1C:AE", "Samsung"),
    ("70:2A:D5", "Samsung"),
    ("78:BD:BC", "Samsung"),
    ("84:25:19", "Samsung"),
    ("8C:77:12", "Samsung"),
    ("98:06:3C", "Samsung"),
    ("A8:7C:01", "Samsung"),
    ("BC:14:85", "Samsung"),
    ("C4:73:1E", "Samsung"),
    ("D0:DF:C7", "Samsung"),
    ("E4:7C:F9", "Samsung"),
    ("F4:7B:5E", "Samsung"),
    ("FC:A1:3E", "Samsung"),
    ("00:02:B3", "Intel"),
    ("00:13:E8", "Intel"),
    ("00:15:17", "Intel"),
    ("00:1B:21", "Intel"),
    ("00:24:D7", "Intel"),
    ("04:7B:CB", "Intel"),
    ("10:63:C8", "Intel"),
    ("14:75:5B", "Intel"),
    ("18:56:80", "Intel"),
    ("24:EE:9A", "Intel"),
    ("28:7F:CF", "Intel"),
    ("34:13:E8", "Intel"),
    ("3C:9C:0F", "Intel"),
    ("48:51:B7", "Intel"),
    ("4C:79:6E", "Intel"),
    ("58:FB:84", "Intel"),
    ("60:F2:62", "Intel"),
    ("68:05:CA", "Intel"),
    ("70:B5:E8", "Intel"),
    ("7C:B2:7D", "Intel"),
    ("84:3A:4B", "Intel"),
    ("8C:8D:28", "Intel"),
    ("94:E6:F7", "Intel"),
    ("9C:29:76", "Intel"),
    ("A4:34:D9", "Intel"),
    ("AC:12:03", "Intel"),
    ("B4:0E:DE", "Intel"),
    ("C8:58:C0", "Intel"),
    ("CC:6B:1E", "Intel"),
    ("D8:3B:BF", "Intel"),
    ("DC:41:A9", "Intel"),
    ("E4:A4:71", "Intel"),
    ("EC:2E:98", "Intel"),
    ("F4:B3:01", "Intel"),
    ("F8:63:3F", "Intel"),
    ("FC:44:82", "Intel"),
    ("00:E0:4C", "Realtek"),
    ("00:13:3B", "Realtek"),
    ("10:7C:61", "Realtek"),
    ("18:C0:4D", "Realtek"),
    ("20:16:B9", "Realtek"),
    ("2C:F0:5D", "Realtek"),
    ("30:DE:4B", "Realtek"),
    ("48:E2:44", "Realtek"),
    ("54:B2:03", "Realtek"),
    ("6C:1F:F7", "Realtek"),
    ("74:56:3C", "Realtek"),
    ("80:EE:73", "Realtek"),
    ("98:EE:CB", "Realtek"),
    ("A8:A1:59", "Realtek"),
    ("B0:25:AA", "Realtek"),
    ("C8:7F:54", "Realtek"),
    ("D8:BB:C1", "Realtek"),
    ("E0:D5:5E", "Realtek"),
    ("F4:B5:20", "Realtek"),
    ("00:15:AF", "AzureWave"),
    ("1C:4B:D6", "AzureWave"),
    ("2C:33:58", "AzureWave"),
    ("40:E2:30", "AzureWave"),
    ("48:5D:60", "AzureWave"),
    ("6C:71:D9", "AzureWave"),
    ("74:C6:3B", "AzureWave"),
    ("80:32:53", "AzureWave"),
    ("94:DE:80", "AzureWave"),
    ("B0:3C:DC", "AzureWave"),
    ("DC:85:DE", "AzureWave"),
    ("E8:B1:FC", "AzureWave"),
    ("00:1F:E1", "LiteOn"),
    ("18:F4:6A", "LiteOn"),
    ("20:68:9D", "LiteOn"),
    ("30:52:CB", "LiteOn"),
    ("38:B1:DB", "LiteOn"),
    ("4C:BB:58", "LiteOn"),
    ("68:14:01", "LiteOn"),
    ("74:E5:43", "LiteOn"),
    ("9C:AD:97", "LiteOn"),
    ("B8:EE:65", "LiteOn"),
    ("E8:2A:EA", "LiteOn"),
    ("20:0D:B0", "Fn-Link Technology"),
    ("44:01:BB", "Fn-Link Technology"),
    ("68:B9:D3", "Fn-Link Technology"),
    ("90:E8:68", "Fn-Link Technology"),
    ("C4:3C:B0", "Fn-Link Technology"),
    ("F0:B0:40", "Fn-Link Technology"),
    ("00:0C:E7", "MediaTek"),
    ("14:5A:FC", "MediaTek"),
    ("2C:3A:FD", "MediaTek"),
    ("4C:E1:73", "MediaTek"),
    ("6C:5A:B0", "MediaTek"),
    ("7C:26:64", "MediaTek"),
    ("8C:88:2B", "MediaTek"),
    ("A0:C9:A0", "MediaTek"),
    ("CC:F9:E4", "MediaTek"),
    ("E8:48:B8", "MediaTek"),
    ("00:03:7F", "Qualcomm"),
    ("00:0A:F5", "Qualcomm"),
    ("18:E7:F4", "Qualcomm"),
    ("40:4E:36", "Qualcomm"),
    ("64:9A:08", "Qualcomm"),
    ("8C:FD:F0", "Qualcomm"),
    ("AC:37:43", "Qualcomm"),
    ("C4:93:D9", "Qualcomm"),
    ("EC:9B:F3", "Qualcomm"),
    ("00:10:18", "Broadcom"),
    ("20:4E:7F", "Broadcom"),
    ("90:E6:BA", "Broadcom"),
    ("D4:61:9D", "Broadcom"),
    ("52:54:00", "QEMU / Virtual NIC"),
    ("00:50:56", "VMware"),
    ("00:0C:29", "VMware"),
    ("00:15:5D", "Microsoft Hyper-V"),
    ("08:00:27", "Oracle VirtualBox"),
    ("00:31:92", "TP-Link"),
    ("10:FE:ED", "TP-Link"),
    ("14:CC:20", "TP-Link"),
    ("18:D6:C7", "TP-Link"),
    ("28:87:BA", "TP-Link"),
    ("30:B5:C2", "TP-Link"),
    ("40:ED:00", "TP-Link"),
    ("50:C7:BF", "TP-Link"),
    ("5C:A6:E6", "TP-Link"),
    ("60:32:B1", "TP-Link"),
    ("68:FF:7B", "TP-Link"),
    ("70:4F:57", "TP-Link"),
    ("84:16:F9", "TP-Link"),
    ("98:DA:C4", "TP-Link"),
    ("A8:42:A1", "TP-Link"),
    ("B0:95:75", "TP-Link"),
    ("C0:06:C3", "TP-Link"),
    ("D8:07:B6", "TP-Link"),
    ("E8:48:B8", "TP-Link"),
    ("EC:08:6B", "TP-Link"),
    ("F4:F2:6D", "TP-Link"),
    ("04:D4:C4", "ASUS"),
    ("08:60:6E", "ASUS"),
    ("10:7B:44", "ASUS"),
    ("1C:87:2C", "ASUS"),
    ("24:4B:FE", "ASUS"),
    ("2C:FD:A1", "ASUS"),
    ("38:D5:47", "ASUS"),
    ("40:B0:76", "ASUS"),
    ("50:46:5D", "ASUS"),
    ("60:45:CB", "ASUS"),
    ("7C:10:C9", "ASUS"),
    ("AC:9E:17", "ASUS"),
    ("B0:6E:BF", "ASUS"),
    ("D8:5E:D3", "ASUS"),
    ("F0:2F:74", "ASUS"),
    ("FC:34:97", "ASUS"),
    ("00:14:6C", "Netgear"),
    ("20:E5:2A", "Netgear"),
    ("44:94:FC", "Netgear"),
    ("6C:B0:CE", "Netgear"),
    ("9C:3D:CF", "Netgear"),
    ("C4:04:15", "Netgear"),
    ("24:5A:4C", "Ubiquiti"),
    ("44:D9:E7", "Ubiquiti"),
    ("68:D7:9A", "Ubiquiti"),
    ("74:83:C2", "Ubiquiti"),
    ("78:45:58", "Ubiquiti"),
    ("80:2A:A8", "Ubiquiti"),
    ("B4:FB:E4", "Ubiquiti"),
    ("E0:63:DA", "Ubiquiti"),
    ("F0:9F:C2", "Ubiquiti"),
    ("FC:EC:DA", "Ubiquiti"),
    ("00:14:D1", "TRENDnet"),
    ("00:18:F8", "Cisco / Linksys"),
    ("58:6D:8F", "Cisco / Linksys"),
    ("C0:56:27", "Belkin / Linksys"),
    ("08:55:31", "MikroTik"),
    ("18:FD:74", "MikroTik"),
    ("2C:C8:1B", "MikroTik"),
    ("48:A9:8A", "MikroTik"),
    ("64:D1:54", "MikroTik"),
    ("C4:AD:34", "MikroTik"),
    ("D4:CA:6D", "MikroTik"),
    ("50:FF:20", "Keenetic"),
    ("E4:18:6B", "Keenetic"),
    ("00:19:C6", "ZTE"),
    ("08:18:1A", "ZTE"),
    ("14:3E:60", "ZTE"),
    ("20:89:86", "ZTE"),
    ("2C:95:7F", "ZTE"),
    ("30:1F:48", "ZTE"),
    ("34:4B:50", "ZTE"),
    ("48:28:2F", "ZTE"),
    ("54:22:F8", "ZTE"),
    ("60:14:66", "ZTE"),
    ("68:8F:84", "ZTE"),
    ("74:A7:8E", "ZTE"),
    ("84:74:2A", "ZTE"),
    ("94:A7:B7", "ZTE"),
    ("9C:6F:52", "ZTE"),
    ("A0:EC:80", "ZTE"),
    ("B4:B3:62", "ZTE"),
    ("C8:7B:5B", "ZTE"),
    ("D4:76:EA", "ZTE"),
    ("E4:77:23", "ZTE"),
    ("F8:DF:A8", "ZTE"),
    ("00:18:82", "Huawei"),
    ("04:F9:38", "Huawei"),
    ("10:47:80", "Huawei"),
    ("24:69:A5", "Huawei"),
    ("34:6A:C2", "Huawei"),
    ("48:8E:EF", "Huawei"),
    ("58:2A:F7", "Huawei"),
    ("70:72:3C", "Huawei"),
    ("88:CE:FA", "Huawei"),
    ("9C:52:F8", "Huawei"),
    ("B4:CD:27", "Huawei"),
    ("C8:D1:5E", "Huawei"),
    ("E0:24:7F", "Huawei"),
    ("F4:63:1F", "Huawei"),
    ("00:1E:42", "Nokia / Alcatel"),
    ("40:C8:CB", "Nokia"),
    ("98:EE:CB", "Nokia"),
    ("18:83:BF", "Arcadyan"),
    ("74:31:70", "Arcadyan"),
    ("10:13:31", "Technicolor"),
    ("58:90:43", "Sagemcom"),
    ("7C:03:D8", "Sagemcom"),
    ("24:65:11", "AVM FRITZ!Box"),
    ("DC:39:6F", "AVM FRITZ!Box"),
    ("04:CF:8C", "Xiaomi"),
    ("18:59:36", "Xiaomi"),
    ("28:6C:07", "Xiaomi"),
    ("34:CE:00", "Xiaomi"),
    ("44:23:7C", "Xiaomi"),
    ("50:64:2B", "Xiaomi"),
    ("64:CE:62", "Xiaomi"),
    ("78:11:DC", "Xiaomi"),
    ("7C:1D:D9", "Xiaomi"),
    ("8C:DE:F9", "Xiaomi"),
    ("AC:C1:EE", "Xiaomi"),
    ("D4:97:0B", "Xiaomi"),
    ("F8:A4:5F", "Xiaomi"),
    ("00:1A:11", "Google"),
    ("3C:5A:B4", "Google"),
    ("54:60:09", "Google"),
    ("A4:77:33", "Google"),
    ("F4:F5:D8", "Google"),
    ("18:B4:30", "Google Nest"),
    ("64:16:66", "Google Nest"),
    ("0C:47:C9", "Amazon"),
    ("34:D2:70", "Amazon"),
    ("44:65:0D", "Amazon"),
    ("68:54:FD", "Amazon"),
    ("B4:7C:9C", "Amazon"),
    ("F0:27:2D", "Amazon"),
    ("08:3A:F2", "Espressif IoT"),
    ("10:52:1C", "Espressif IoT"),
    ("24:0A:C4", "Espressif IoT"),
    ("24:6F:28", "Espressif IoT"),
    ("30:AE:A4", "Espressif IoT"),
    ("34:86:5D", "Espressif IoT"),
    ("3C:71:BF", "Espressif IoT"),
    ("48:3F:DA", "Espressif IoT"),
    ("5C:CF:7F", "Espressif IoT"),
    ("7C:9E:BD", "Espressif IoT"),
    ("84:CC:A8", "Espressif IoT"),
    ("94:B9:7E", "Espressif IoT"),
    ("A4:CF:12", "Espressif IoT"),
    ("BC:DD:C2", "Espressif IoT"),
    ("CC:50:E3", "Espressif IoT"),
    ("DC:4F:22", "Espressif IoT"),
    ("EC:FA:BC", "Espressif IoT"),
    ("F4:CF:A2", "Espressif IoT"),
    ("10:D5:61", "Tuya Smart IoT"),
    ("50:8A:06", "Tuya Smart IoT"),
    ("D8:1F:12", "Tuya Smart IoT"),
    ("38:1F:8D", "Shelly IoT"),
    ("E8:DB:84", "Shelly IoT"),
    ("28:CD:C1", "Raspberry Pi"),
    ("B8:27:EB", "Raspberry Pi"),
    ("D8:3A:DD", "Raspberry Pi"),
    ("DC:A6:32", "Raspberry Pi"),
    ("E4:5F:01", "Raspberry Pi"),
    ("00:17:88", "Philips Hue"),
    ("EC:B5:FA", "Philips Hue"),
    ("00:0E:58", "Sonos"),
    ("48:A6:B8", "Sonos"),
    ("5C:AA:FD", "Sonos"),
    ("78:28:CA", "Sonos"),
    ("B8:E9:37", "Sonos"),
    ("B0:EE:7B", "Roku"),
    ("C8:3A:6B", "Roku"),
    ("D8:31:34", "Roku"),
    ("00:13:A9", "Sony"),
    ("04:5D:4B", "Sony"),
    ("30:52:CB", "Sony"),
    ("54:42:49", "Sony"),
    ("AC:9B:0A", "Sony"),
    ("00:1F:A7", "Sony PlayStation"),
    ("28:0D:FC", "Sony PlayStation"),
    ("70:9E:29", "Sony PlayStation"),
    ("BC:60:A7", "Sony PlayStation"),
    ("F8:46:1C", "Sony PlayStation"),
    ("00:1F:32", "Nintendo"),
    ("34:AF:2C", "Nintendo"),
    ("58:2F:40", "Nintendo"),
    ("7C:BB:8A", "Nintendo"),
    ("98:B6:E9", "Nintendo"),
    ("00:50:F2", "Microsoft"),
    ("28:18:78", "Microsoft"),
    ("60:45:BD", "Microsoft"),
    ("7C:ED:8D", "Microsoft"),
    ("98:5F:D3", "Microsoft"),
    ("00:1E:75", "LG Electronics"),
    ("10:68:3F", "LG Electronics"),
    ("20:21:A5", "LG Electronics"),
    ("38:8C:50", "LG Electronics"),
    ("44:CB:8B", "LG Electronics"),
    ("58:FD:B1", "LG Electronics"),
    ("64:95:6C", "LG Electronics"),
    ("78:5D:C8", "LG Electronics"),
    ("A8:23:FE", "LG Electronics"),
    ("B4:E6:2A", "LG Electronics"),
    ("CC:2D:8C", "LG Electronics"),
    ("00:09:DF", "Vestel"),
    ("1C:69:7A", "Vestel"),
    ("40:F3:08", "Vestel"),
    ("70:66:55", "Vestel"),
    ("88:4A:18", "Vestel"),
    ("A0:C9:EB", "Vestel"),
    ("D4:4D:A4", "Vestel"),
    ("1C:BC:EC", "TCL Smart TV"),
    ("50:26:EF", "TCL Smart TV"),
    ("A4:08:EA", "Hisense TV"),
    ("C4:36:55", "Hisense TV"),
    ("00:14:22", "Dell"),
    ("18:03:73", "Dell"),
    ("24:B6:FD", "Dell"),
    ("54:BF:64", "Dell"),
    ("B8:CA:3A", "Dell"),
    ("F8:B1:56", "Dell"),
    ("00:17:A4", "HP"),
    ("10:62:E5", "HP"),
    ("2C:44:FD", "HP"),
    ("3C:D9:2B", "HP"),
    ("80:CE:62", "HP"),
    ("94:57:A5", "HP"),
    ("00:21:CC", "Lenovo"),
    ("28:D2:44", "Lenovo"),
    ("40:B0:34", "Lenovo"),
    ("50:7B:9D", "Lenovo"),
    ("6C:0B:84", "Lenovo"),
    ("98:FA:9B", "Lenovo"),
    ("E8:6A:64", "Lenovo"),
    ("00:D8:61", "MSI"),
    ("2C:F0:5D", "MSI"),
    ("30:9C:23", "MSI"),
    ("D8:BB:C1", "MSI"),
    ("18:C0:4D", "Gigabyte"),
    ("74:56:3C", "Gigabyte"),
    ("B4:2E:99", "Gigabyte"),
    ("70:85:C2", "ASRock"),
    ("A8:A1:59", "ASRock"),
    ("00:1B:A9", "Brother"),
    ("30:05:5C", "Brother"),
    ("00:1E:8F", "Canon"),
    ("18:0C:AC", "Canon"),
    ("00:26:AB", "Epson"),
    ("64:EB:8C", "Epson"),
    ("00:11:32", "Synology"),
    ("90:09:D0", "Synology"),
    ("24:5E:BE", "QNAP"),
];

pub fn lookup_oui_vendor(mac_address: &str) -> Option<&'static str> {
    let trimmed = mac_address.trim();
    let slice = trimmed.get(..8)?;

    let prefix = slice.to_ascii_uppercase();
    for (oui, vendor) in CURATED_OUI_TABLE {
        if *oui == prefix {
            return Some(*vendor);
        }
    }

    let bytes = prefix.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_hexdigit() {
        let second = bytes[1];
        if matches!(second, b'2' | b'6' | b'A' | b'E') {
            return Some("Private / Randomized MAC");
        }
    }

    None
}

pub fn is_raw_ssdp_server_or_sdk_string(raw: &str) -> bool {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return true;
    }

    normalized.contains("upnp/")
        || normalized.contains("portable sdk for upnp")
        || normalized.contains("libupnp")
        || normalized.contains("miniupnp")
        || normalized.contains("dlna/")
        || normalized.contains("upnp-device-host")
        || normalized.starts_with("linux/")
        || normalized.starts_with("linux,")
        || normalized.starts_with("posix,")
        || normalized.starts_with("posix/")
        || normalized.starts_with("windows/")
        || normalized.starts_with("microsoft-windows/")
}

pub fn is_generic_placeholder_name(raw: &str) -> bool {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return true;
    }

    if matches!(
        normalized.as_str(),
        "upnp igd"
            | "igd"
            | "internet gateway device"
            | "internetgatewaydevice"
            | "wanipconnection"
            | "wanpppconnection"
            | "home gateway"
            | "home router"
            | "home router / gateway"
            | "wireless router"
            | "router"
            | "gateway"
            | "network device"
            | "unknown"
            | "localhost"
            | "upnp"
    ) {
        return true;
    }

    is_raw_ssdp_server_or_sdk_string(&normalized)
}

pub fn compute_device_display_name(
    nickname: Option<&str>,
    hostname: Option<&str>,
    upnp_model: Option<&str>,
    vendor_oui: Option<&str>,
    is_this_host: bool,
    is_gateway: bool,
    ipv4_address: &str,
) -> String {
    if let Some(nick) = nickname.map(str::trim).filter(|s| !s.is_empty()) {
        return nick.to_owned();
    }

    if is_this_host {
        if let Some(host) = hostname
            .map(str::trim)
            .filter(|s| !s.is_empty() && !is_generic_placeholder_name(s))
        {
            return host.to_owned();
        }
        return "This PC".to_owned();
    }

    if let Some(model) = upnp_model
        .map(str::trim)
        .filter(|s| !s.is_empty() && !is_generic_placeholder_name(s))
    {
        return model.to_owned();
    }

    if let Some(host) = hostname
        .map(str::trim)
        .filter(|s| !s.is_empty() && !is_generic_placeholder_name(s))
    {
        return host.to_owned();
    }

    if is_gateway {
        if let Some(vendor) = vendor_oui
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains("Randomized"))
        {
            return format!("{vendor} Router ({ipv4_address})");
        }
        return "Home Router / Gateway".to_owned();
    }

    if let Some(vendor) = vendor_oui
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains("Randomized"))
    {
        return format!("{vendor} Device ({ipv4_address})");
    }

    format!("Network Device ({ipv4_address})")
}

pub fn classify_device_category(
    is_this_host: bool,
    is_gateway: bool,
    vendor_oui: Option<&str>,
    hostname: Option<&str>,
    upnp_model: Option<&str>,
    services: &[String],
) -> DeviceCategory {
    if is_this_host {
        return DeviceCategory::ThisHost;
    }
    if is_gateway {
        return DeviceCategory::Gateway;
    }

    let vendor_lower = vendor_oui.unwrap_or("").to_ascii_lowercase();
    let host_lower = hostname.unwrap_or("").to_ascii_lowercase();
    let model_lower = upnp_model.unwrap_or("").to_ascii_lowercase();
    let combined = format!(
        "{} {} {} {}",
        vendor_lower,
        host_lower,
        model_lower,
        services.join(" ").to_ascii_lowercase()
    );

    if combined.contains("_ipp._tcp")
        || combined.contains("_printer._tcp")
        || combined.contains("_pdl-datastream")
        || combined.contains("brother")
        || combined.contains("canon")
        || combined.contains("epson")
        || combined.contains("laserjet")
        || combined.contains("officejet")
    {
        return DeviceCategory::Printer;
    }

    if combined.contains("_googlecast._tcp")
        || combined.contains("_airplay._tcp")
        || combined.contains("_raop._tcp")
        || combined.contains("_spotify-connect")
        || combined.contains("playstation")
        || combined.contains("nintendo")
        || combined.contains("xbox")
        || combined.contains("roku")
        || combined.contains("chromecast")
        || combined.contains("apple tv")
        || combined.contains("appletv")
        || combined.contains("sonos")
        || combined.contains("bravia")
        || combined.contains("webos")
        || combined.contains("vestel")
        || combined.contains("hisense")
        || combined.contains("tcl smart")
        || combined.contains("tizen")
        || combined.contains("mediarenderer")
    {
        return DeviceCategory::MediaConsole;
    }

    if combined.contains("espressif")
        || combined.contains("raspberry pi")
        || combined.contains("philips hue")
        || combined.contains("fn-link")
        || combined.contains("_hap._tcp")
        || combined.contains("shelly")
        || combined.contains("tuya")
        || combined.contains("tapo")
        || combined.contains("google nest")
        || combined.contains("roborock")
        || combined.contains("esphome")
    {
        return DeviceCategory::IoT;
    }

    if vendor_lower.contains("randomized mac")
        || combined.contains("iphone")
        || combined.contains("ipad")
        || combined.contains("galaxy")
        || combined.contains("pixel")
        || combined.contains("android")
        || combined.contains("xiaomi")
        || combined.contains("oneplus")
    {
        return DeviceCategory::Mobile;
    }

    if combined.contains("intel")
        || combined.contains("realtek")
        || combined.contains("azurewave")
        || combined.contains("liteon")
        || combined.contains("dell")
        || combined.contains("lenovo")
        || combined.contains("msi")
        || combined.contains("gigabyte")
        || combined.contains("asrock")
        || combined.contains("thinkpad")
        || combined.contains("macbook")
        || combined.contains("imac")
        || combined.contains("desktop-")
        || combined.contains("laptop-")
        || combined.contains("_smb._tcp")
        || combined.contains("_ssh._tcp")
        || combined.contains("synology")
        || combined.contains("qnap")
    {
        return DeviceCategory::Workstation;
    }

    DeviceCategory::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oui_lookup_and_device_classifier_identify_common_lan_profiles() {
        assert_eq!(lookup_oui_vendor("24:0a:c4:11:22:33"), Some("Espressif IoT"));
        assert_eq!(lookup_oui_vendor("b8:27:eb:00:11:22"), Some("Raspberry Pi"));
        assert_eq!(lookup_oui_vendor("30:1F:48:AA:BB:CC"), Some("ZTE"));
        assert_eq!(lookup_oui_vendor("F4:B3:01:12:34:56"), Some("Intel"));
        assert_eq!(
            lookup_oui_vendor("F0:B0:40:99:88:77"),
            Some("Fn-Link Technology")
        );
        assert_eq!(lookup_oui_vendor("00:09:DF:11:22:33"), Some("Vestel"));
        assert_eq!(lookup_oui_vendor("00:15:AF:11:22:33"), Some("AzureWave"));
        assert_eq!(lookup_oui_vendor("00:1F:E1:11:22:33"), Some("LiteOn"));
        assert_eq!(
            lookup_oui_vendor("AA:BB:CC:DD:EE:FF"),
            Some("Private / Randomized MAC")
        );

        assert_eq!(
            classify_device_category(true, false, Some("Intel"), None, None, &[]),
            DeviceCategory::ThisHost
        );
        assert_eq!(
            classify_device_category(
                false,
                true,
                Some("NetGear"),
                None,
                Some("Router X100"),
                &[]
            ),
            DeviceCategory::Gateway
        );
        assert_eq!(
            classify_device_category(
                false,
                false,
                Some("Brother"),
                Some("BRW112233"),
                None,
                &["_ipp._tcp".to_owned()]
            ),
            DeviceCategory::Printer
        );
        assert_eq!(
            classify_device_category(
                false,
                false,
                Some("Vestel"),
                Some("Living-Room-TV"),
                None,
                &[]
            ),
            DeviceCategory::MediaConsole
        );
        assert_eq!(
            classify_device_category(
                false,
                false,
                Some("Espressif IoT"),
                Some("esp32-sensor"),
                None,
                &[]
            ),
            DeviceCategory::IoT
        );
        assert_eq!(
            classify_device_category(
                false,
                false,
                Some("Private / Randomized MAC"),
                Some("Demo-iPhone"),
                None,
                &[]
            ),
            DeviceCategory::Mobile
        );
    }

    #[test]
    fn upnp_model_takes_display_priority_over_generic_igd_placeholders() {
        assert!(is_raw_ssdp_server_or_sdk_string(
            "Linux, UPnP/1.0, Portable SDK for UPnP devices/2.0"
        ));
        assert!(is_generic_placeholder_name(
            "Linux, UPnP/1.0, Portable SDK for UPnP devices/2.0"
        ));
        assert!(!is_generic_placeholder_name("Router X100"));
        assert_eq!(
            compute_device_display_name(
                None,
                Some("UPnP IGD"),
                Some("Router X100"),
                Some("NetGear"),
                false,
                true,
                "192.168.1.1"
            ),
            "Router X100"
        );
        assert_eq!(
            compute_device_display_name(
                None,
                None,
                Some("Linux, UPnP/1.0, Portable SDK for UPnP devices/2.0"),
                Some("NetGear"),
                false,
                true,
                "192.168.1.1"
            ),
            "NetGear Router (192.168.1.1)"
        );
        assert_eq!(
            compute_device_display_name(
                Some("Fiber Gateway"),
                Some("UPnP IGD"),
                Some("Router X100"),
                Some("NetGear"),
                false,
                true,
                "192.168.1.1"
            ),
            "Fiber Gateway"
        );
        assert_eq!(
            compute_device_display_name(
                None,
                Some("DESKTOP-WORKSTATION"),
                None,
                Some("Intel"),
                true,
                false,
                "192.168.1.20"
            ),
            "DESKTOP-WORKSTATION"
        );
    }
}
