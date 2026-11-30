# AEGIS // LAN

**Local-First Windows Home Network Visibility, Telemetry & Defensive Management Console**

> **Target Platform:** Windows 10 / 11 (`x86_64-pc-windows-msvc`)  
> **Core Stack:** Rust (`aegis-core`, `aegis-broker`, `src-tauri` / Tauri v2) + React 19 / TypeScript (Strict)  
> **Architecture:** Zero-Offensive Architecture, Least-Privilege Separation & Fail-Closed Defaults  
> **License:** [MIT](LICENSE)

---

## Overview & Security Philosophy

**AEGIS // LAN** is a local-first desktop console engineered for household and small-office network defenders who want clear visibility into connected LAN devices, per-process socket telemetry, gateway hygiene, and ISP line accountability—without cloud accounts, external telemetry, packet-capture drivers (`Npcap`), or offensive tooling.

### Architectural Commitments

1. **Zero-Offensive Scope:** Official builds strictly exclude offensive networking primitives. ARP spoofing/poisoning, Wi-Fi deauthentication, credential brute-forcing (including testing default router credentials), and active exploitation modules are permanently out of scope.
2. **Standard-User UI + Minimal Privileged Broker:** The desktop GUI (`aegis-app`) runs strictly under a **Standard User** token. Elevated operations—real-time ETW network throughput counters and isolated Windows Filtering Platform (WFP) firewall rules—are confined to an optional, allowlisted service binary (`aegis-broker.exe`) communicating over a DACL-restricted Windows Named Pipe.
3. **Fail-Closed Network Trust Guard:** Public Wi-Fi profiles, unrecognized networks, ambiguous adapter states, and active VPN/virtual tunnel interfaces automatically enforce **Passive Sandbox Mode**, cancelling in-flight scans and blocking active LAN probes.
4. **Zero Shell Execution:** Neither the Rust backend nor the TypeScript frontend ever spawns `cmd.exe`, `powershell.exe`, `netsh.exe`, `ping.exe`, or `tracert.exe`. All OS and network operations use typed Rust libraries and native Win32 APIs (`windows-rs`).
5. **Honest Security Boundaries:** Rust's ownership and type systems significantly reduce memory-safety risks (`#![forbid(unsafe_code)]` is enforced across `aegis-core`), while dedicated Win32 FFI wrappers in `src-tauri` and `aegis-broker` isolate and validate OS API boundaries. Security restrictions, allowlists, and Sandbox protections apply **only to official, unmodified builds** attested via GitHub Releases; independent forks cannot be verified by the project maintainers.

---

## v1.0 Feature Overview

### 1. Interactive Wireframe Network Topology & Device Inventory
- **Tactical Wireframe Canvas:** Renders your gateway, local workstation, and discovered LAN peers using crisp 1.5px-stroke SVG hardware silhouettes (dual-antenna router, desktop workstation, mobile phone, smart TV/media console, IoT chip module, printer, and hexagonal unclassified node) with zero external icon assets.
- **Bounded RFC1918 Discovery:** Confined strictly to directly connected private IPv4 subnets (`/24`–`/30` bounded sweep) with automatic VPN/tunnel adapter exclusion.
- **Hardened Passive/Unicast Enrichment:** Combines mDNS, SSDP/UPnP device XML (with strict exact-peer anti-SSRF and anti-XXE enforcement), NetBIOS Node Status, reverse DNS PTR, and a curated offline OUI manufacturer table.
- **Custom Organization:** Assign persistent nicknames, room groups, category overrides, and notes stored inside the encrypted local database.

### 2. Per-Process Application Traffic & Isolated WFP Blocking
- **Zero-Admin Socket Baseline:** Enumerates live TCP and UDP endpoints (`GetExtendedTcpTable` / `GetExtendedUdpTable`) mapped to owning PIDs and executable paths as a Standard User.
- **Optional Elevated ETW & WFP Control:** When `aegis-broker` is running, streams per-process Rx/Tx byte rates and enables one-click application blocking via isolated AEGIS Provider-GUID WFP filters.
- **Critical System Allowlist:** Hard-blocks attempts to firewall essential Windows binaries (`svchost.exe`, `lsass.exe`, Windows Defender, core DNS/DHCP services) or AEGIS executables, and never alters non-AEGIS firewall rules.

### 3. Defense Radar & 100% Offline Router Hygiene Advisor
- **Gateway & Neighbor Consistency Monitor:** Polls Windows `GetIpNetTable2` with a 2-reading confirmation window to surface sustained gateway MAC mismatches or duplicate-MAC claims while clearly noting legitimate causes (Mesh Wi-Fi roaming, VRRP, VM bridges).
- **UPnP IGD Port Forward Auditor:** Queries `WANIPConnection` / `WANPPPConnection` SOAP endpoints on the enrolled gateway to list active external WAN port forwards.
- **Transparent Exposure Score (0–100):** Evaluates risky local ports (Telnet `23`, FTP `21`, SMB `445`, RDP `3389`, VNC `5900`, RTSP `554`), active UPnP forwards, and ARP anomalies using a deterministic rubric. *A high score indicates reduced local port exposure and does not guarantee the absence of software vulnerabilities.*
- **Offline Router Hardening Advisor:** Synthesizes actionable router configuration guidance locally without external WAN scans or password testing.

### 4. Network Time Machine
- **Encrypted Historical Snapshots:** Captures point-in-time topology, device online/offline status, latency, and exposure scores into AES-256 SQLCipher storage after scans, security audits, periodic heartbeats, or manual triggers.
- **Interactive Scrubber & Retention:** Step backward through historical network states directly on the Topology Canvas with automatic retention pruning (configurable 7–90 days, default 14 days).

### 5. ISP Accountability & Safe CSV/PDF Exports
- **Offline-by-Default Line Monitor:** Sends zero external probes until explicitly started by the user. When active, probes the local gateway alongside `1.1.1.1` and `9.9.9.9` every 10 seconds to distinguish **Gateway / Local Wi-Fi** drops from **Upstream ISP Line** outages.
- **Pure-Rust PDF & Formula-Safe CSV Exports:** Generates self-contained `%PDF-1.4` accountability reports and RFC 4180 CSV inventories inside `%LOCALAPPDATA%\AEGIS-LAN\exports\`. Neutralizes spreadsheet formula injection (`=`, `+`, `-`, `@`, `TAB`, `CR`) and enables **Privacy Masking** by default (`192.168.1.xxx`, `30:1F:48:**:**:**`, `[REDACTED]`).

### 6. Defensive Diagnostic Tools & Allowlisted Local Automation
- **Diagnostic Suite:** Pure-Rust 102-byte **Wake-on-LAN** Magic Packet sender (Trusted Home only), native Win32 TTL **Visual ICMP Traceroute** (`1..=20` hops), and bounded UDP **DNS Resolution Benchmark** comparing your local router against Cloudflare, Quad9, and Google DNS.
- **Closed-Enum Automation Rules:** Trigger local rules on `UnknownMacJoined`, `GatewayMacChanged`, `UpnpPortOpened`, or `IspPacketLossThreshold` mapped strictly to four safe actions (`Notify`, `LogSnapshot`, `StartIspIncident`, `LockSensitiveActions`) with mandatory per-rule cooldowns (`30s–86400s`), global storm rate-limiting, and dry-run impact simulation.

---

## Screenshots

| Network Topology (Wireframe HUD) | Connected Devices Inventory |
| :---: | :---: |
| ![Network Topology](docs/screenshots/topology.png) | ![Connected Devices](docs/screenshots/devices.png) |

| Per-Process App Traffic & WFP | Defense Radar & Router Hygiene |
| :---: | :---: |
| ![App Traffic](docs/screenshots/traffic.png) | ![Defense Radar](docs/screenshots/radar.png) |

| Diagnostic Tools & ISP Accountability |
| :---: |
| ![Diagnostic Tools](docs/screenshots/tools.png) |

---

## Security Architecture & Documentation

Detailed engineering and threat-modeling specifications are maintained in three authoritative documents:

- **[ARCHITECTURE.md](ARCHITECTURE.md):** System topology, Tauri v2 CSP & capability isolation, DPAPI + SQLCipher key lifecycle, privilege separation, and parser boundaries.
- **[THREAT_MODEL.md](THREAT_MODEL.md):** Protected assets, trust boundaries (`TB1`–`TB6`), adversary threat matrix (`T1`–`T11`), and explicit non-goals (local Administrator/SYSTEM compromise, same-user malware vs. DPAPI, and unofficial forks).
- **[SECURITY.md](SECURITY.md):** Coordinated vulnerability disclosure policy, supported versions, and instructions for verifying release checksums, SBOMs, and GitHub Sigstore Artifact Attestations.

---

## Build From Source (Windows)

### Prerequisites
- **OS:** Windows 10 or Windows 11 (`x64`)
- **Rust:** Stable toolchain (`1.81+`, `x86_64-pc-windows-msvc`)
- **C++ Build Tools:** Visual Studio 2022 Build Tools with *Desktop development with C++* and Windows 10/11 SDK
- **Node.js:** `v22+` with `npm`

### 1. Install Dependencies & Run Verification Suite
```powershell
npm ci
npm run typecheck
npm run build
cargo check --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

### 2. Run in Development Mode
```powershell
npm run tauri dev
```

### 3. Build Production Release Binaries & Windows Installers
```powershell
cargo build --release --locked -p aegis-broker
npm run tauri build
```
Generated release artifacts:
- Standalone Privileged Broker: `target\release\aegis-broker.exe`
- NSIS Installer: `target\release\bundle\nsis\AEGIS LAN_1.0.0_x64-setup.exe`
- WiX MSI Installer: `target\release\bundle\msi\AEGIS LAN_1.0.0_x64_en-US.msi`

---

## Running the Optional Elevated `aegis-broker`

`aegis-app` works out of the box as a Standard User. To unlock real-time ETW per-process throughput rates and one-click WFP application blocking:

1. Open an **Administrator** PowerShell or Command Prompt window.
2. Start the broker in console mode (or install it as a Windows Service):
   ```powershell
   .\target\release\aegis-broker.exe --console
   ```
3. In **AEGIS // LAN**, open **App Traffic** and click **Reconnect Broker**. The Named Pipe DACL restricts access to local Administrators, `SYSTEM`, and the interactive user session while rejecting network/anonymous logons.

---

## Optional Offline GeoIP Database (DB-IP Lite)

AEGIS // LAN makes **zero external API calls** to geolocate remote IP addresses. Out of the box, it classifies RFC1918 LAN, loopback, link-local, multicast, CGNAT, and major anycast DNS providers offline.

To enable country/ASN resolution for public internet endpoints:
1. Download a free **DB-IP Lite Country or ASN `.mmdb`** database ([db-ip.com](https://db-ip.com/db/lite.php), licensed under **CC BY 4.0** — *IP Geolocation by DB-IP*).
2. Place the `.mmdb` file inside:
   ```text
   %LOCALAPPDATA%\AEGIS-LAN\geoip\
   ```
3. Click **Refresh Snapshot** in **App Traffic**; the pure-Rust bounded `.mmdb` reader loads it automatically.

---

## v1.5 Roadmap

Remote peer and router management capabilities are intentionally isolated from v1.0 to keep the initial release surface minimal and auditable:

- **Zero-Trust Peer Agent (`aegis-agent`):** Opt-in LAN peer telemetry and management using **SPAKE2** password-authenticated key exchange bound to **Ed25519 mTLS** leaf certificates, 60-second single-use pairing codes, local CRL revocation, and strict `Observer` / `Operator` / `Administrator` RBAC over parameterless allowlisted actions.
- **Official Router Connectors (OpenWrt & MikroTik):** Read/audit and explicitly confirmed configuration workflows protected by DPAPI credential storage and mandatory SSH host-key / TLS certificate fingerprint pinning.

---

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Mehmet Kaban.
