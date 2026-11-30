# AEGIS // LAN — System & Security Architecture

> **Architectural Standard:** Zero-Offensive Architecture & Defense-in-Depth  
> **Target Platform:** Windows 10/11 (x64)  
> **Implementation Language:** Rust (Core & Broker), TypeScript / React (UI)  
> **UI Language (v1.0):** English (`src/locales/en.ts`)

This document is the authoritative technical blueprint for developing **AEGIS // LAN**. All contributors and IDE coding agents must treat the security boundaries, IPC rules, and privilege boundaries defined here as binding architectural contracts.

---

## 1. Architectural Principles

1. **Zero-Offensive Scope:** The codebase strictly excludes offensive primitives. ARP spoofing/poisoning, Wi-Fi deauthentication, credential brute-forcing (including default router credentials), and active exploitation modules are permanently out of scope.
2. **Defense-in-Depth & Fail-Closed Defaults:** Whenever network state, authorization, certificate validity, or broker health is ambiguous or unavailable, the system defaults to denying active or mutating actions.
3. **Least Privilege Separation:** The desktop GUI (`aegis-app`) runs strictly as a **Standard User**. Privileged OS operations (ETW kernel/network telemetry and WFP/Windows Firewall rule management) are isolated into a minimal, allowlisted **Privileged Broker Service** (`aegis-broker`).
4. **Zero Shell Execution:** Executing `cmd.exe`, `powershell.exe`, or shell-interpolated command strings from Rust or the frontend is strictly prohibited. All OS interactions use typed Rust crates and native Windows APIs (`windows-rs`).
5. **Memory Safety Honesty:** Rust significantly reduces memory-safety risks through its ownership and type systems. Every `unsafe` block, FFI boundary, and native Windows API wrapper must be isolated, documented with safety invariants, and reviewed/tested explicitly.

---

## 2. High-Level Workspace & Component Topology

```text
aegis-lan/
├── src/                          # React + TypeScript (Strict) + Tailwind CSS (Standard User WebView2)
│   ├── features/                 # topology/, devices/, traffic/, radar/, tools/, rules/, settings/
│   ├── components/               # Tactical Cyber HUD primitives (strictly escaped text rendering)
│   ├── ipc/                      # Typed Tauri invoke wrappers & sanitized error handling
│   └── locales/                  # en.ts (single source of truth for all UI strings)
├── src-tauri/                    # Cargo Workspace
│   ├── aegis-app/                # Tauri v2 desktop host (Standard User)
│   │   ├── capabilities/         # Least-privilege per-window Tauri v2 capability JSONs
│   │   └── src/
│   │       ├── ipc/              # Schema-validated command handlers & context authorization
│   │       └── security/         # Lock state, Trust Guard bridge, error sanitizer
│   ├── aegis-core/               # Shared pure-Rust library (fuzz-testable, zero UI deps)
│   │   └── src/
│   │       ├── security/         # DPAPI vault, zeroize key guards, Trust Guard, AuthZ engine
│   │       ├── network/          # RFC1918 discovery, hardened parsers (mDNS/SSDP/NetBIOS/OUI)
│   │       ├── radar/            # ARP/Gateway table monitor, UPnP auditor, risk rubric, hygiene advisor
│   │       ├── storage/          # SQLCipher (AES-256) repository, retention & purge engine
│   │       ├── rules/            # Allowlisted local automation engine with cooldown/rate-limit
│   │       └── export/           # PDF/CSV generator with masking & formula-injection escaping
│   └── aegis-broker/             # Minimal Privileged Windows Service (ETW + WFP/Firewall only)
│       └── src/
│           ├── pipe_server.rs    # ACL-restricted Named Pipe IPC with strict schema validation
│           ├── etw_monitor.rs    # Process-level network telemetry reader
│           └── wfp_manager.rs    # Provider-GUID tagged Firewall/WFP rules + critical allowlist
├── fuzz/                         # cargo-fuzz targets for all LAN protocol parsers
├── docs/
├── ARCHITECTURE.md
├── THREAT_MODEL.md
└── SECURITY.md
```

---

## 3. Core Security Subsystems

### 3.1. Tauri v2 WebView & IPC Hardening
* **Content Security Policy (CSP):** Configured strictly in `tauri.conf.json`. Disallow `unsafe-inline`, `unsafe-eval`, and all remote script/style/connect origins (`default-src 'self'`).
* **Capabilities:** Minimal Tauri v2 capability scopes per window. Do **not** include `tauri-plugin-shell` or broad filesystem plugins.
* **Navigation Lock:** External URL navigation and new WebView window creation are blocked by default; documentation links open only via an explicit, hardcoded HTTPS allowlist through the OS browser.
* **Backend-Enforced Authorization:** Every Tauri `invoke` command validates input schemas (types, lengths, ranges, canonical paths) and independently verifies **Lock State**, **Network Trust State**, and **Action Authorization** in Rust. UI hiding is never treated as a security boundary.
* **Error Sanitization:** IPC handlers return opaque, typed error codes to the WebView. Internal file paths, SQL schemas, raw Win32 errors, and secret hints are never returned to the frontend.

### 3.2. Privilege Separation (`aegis-broker`)
* `aegis-app` executes under the logged-in Standard User token.
* `aegis-broker` runs as a dedicated, minimal Windows Service exposing a **Windows Named Pipe** protected by a restrictive DACL allowing connections only from the authorized local interactive user SID (and verifying caller process integrity/identity).
* **Strict Command Allowlist:** The broker accepts only strongly typed binary/JSON RPC messages for:
  1. Subscribing to sanitized per-process ETW network telemetry streams.
  2. Creating, listing, and removing **AEGIS-owned** WFP/Windows Firewall block rules.
* **Safe One-Click App Block (`wfp_manager.rs`):**
  * Target executable paths are canonicalized and validated (must be an existing absolute local file path; reject `..`, UNC paths, and relative paths).
  * **Critical System Allowlist:** The broker hard-blocks attempts to restrict essential OS binaries (e.g., Windows Defender, Windows Update, `lsass.exe`, `svchost.exe`, core DNS/DHCP services, and AEGIS binaries).
  * **Ownership Isolation:** All created rules are tagged with a unique AEGIS Provider GUID / rule group prefix. AEGIS can only inspect, toggle, or delete its own tagged rules and never modifies pre-existing user or third-party firewall rules.
  * **Lifecycle & Recovery:** Every rule mutation is written to the encrypted audit log. Uninstallation removes all AEGIS-tagged rules cleanly; crash recovery reconciles persisted rule state on restart.

### 3.3. Key Lifecycle, Local Storage & Session Lock
* **Database Encryption:** Local data is stored in **SQLite + SQLCipher (AES-256)**. On first launch, a 256-bit database key is generated via OS CSPRNG (`getrandom`) and wrapped with **Windows DPAPI** (`CryptProtectData` with application-specific entropy). No key is ever hardcoded or written in plaintext.
* **Memory Hygiene:** Active encryption keys and sensitive credentials are held in `zeroize`-wrapped types (`Zeroizing<Vec<u8>>`). Locking the application or exiting immediately wipes key material from RAM and closes active database handles.
* **Session Lock & Re-Auth:** Windows Hello (`UserConsentVerifier`) acts as the interactive unlock and high-impact action consent gate (not a substitute for cryptographic key wrapping). Fallback local PIN verification enforces exponential backoff and lockout thresholds.
* **Temp/WAL/Backup Hygiene:** SQLCipher encrypts the main database and WAL pages; temporary exports and backups follow explicit user opt-in and are never left in world-readable temp directories.
* **Data Minimization & Retention:** Time Machine snapshots enforce a configurable retention window (default: 14 or 30 days) with automatic pruning and a one-click **Purge All History** function.

### 3.4. Network Trust Guard (Identification vs. Authorization)
Network recognition signals cannot provide cryptographic proof of network trustworthiness. Therefore, AEGIS separates two components:
1. **Network Identification (TOFU Heuristic):** Combines Windows NLA profile, Gateway IP/MAC, Wi-Fi BSSID (if wireless), interface GUID, and local subnet prefix to recognize previously enrolled home networks.
2. **Action Authorization Engine:** Determines which actions are permitted based on current mode and per-action policy:
   * **Passive Sandbox Mode (Default):** Enforced automatically on Public networks, unrecognized networks, ambiguous states, or whenever a Windows network-change event occurs. Immediately cancels any in-flight discovery/scans and restricts the app to read-only local host monitoring.
   * **Trusted Home Mode:** Requires explicit user enrollment verified via Windows Hello / PIN. Unlocks rate-limited local discovery, passive/safe local port auditing, and Wake-on-LAN.
   * **High-Impact Actions:** Firewall mutations, history purge, and (in v1.5) remote device/router actions always require explicit action authorization and re-authentication as defined by policy, regardless of network mode.

---

## 4. Network Engine, Telemetry & Export Hardening

### 4.1. Discovery Engine & Untrusted LAN Input Defenses
All data received from LAN peers (mDNS, SSDP, NetBIOS, DHCP metadata, hostnames, banners) is classified as **hostile untrusted input**.
* **Scope Restriction:** Active discovery is strictly confined to directly connected **RFC1918** private IPv4 subnets (with explicit IPv6 link-local scope isolation) and enforces packet rate limits, concurrency caps, and strict timeouts.
* **VPN & Tunnel Exclusion:** Virtual VPN/tunnel adapters (e.g., WireGuard, OpenVPN, Cisco, Tailscale, corporate RAS interfaces) are automatically detected and excluded from LAN scanning to prevent unintended probing of corporate or remote networks.
* **SSDP Anti-SSRF & Anti-XXE:**
  * SSDP `LOCATION` HTTP fetches are permitted **only** if the URL resolves directly to the exact private IP address of the peer that sent the SSDP announcement.
  * HTTP redirects (`3xx`) are strictly disabled. Response body size and read timeout are strictly capped (e.g., 64 KB / 2 seconds).
  * XML parsing uses a pure-Rust parser with external entities and DTD expansion disabled.
* **Parser Resilience:** All network protocol parsers reside in `aegis-core` with explicit fuzz targets (`cargo-fuzz`) verified in CI.

### 4.2. Defense Radar (Honest Scope & Accuracy)
* **ARP & Gateway Table Anomaly Monitor:** Because AEGIS operates without Npcap, it monitors neighbor tables via Windows `GetIpNetTable2` and gateway consistency checks. To reduce false positives on Mesh Wi-Fi, VRRP, or VM bridges, anomalies pass through a confirmation window and display clear diagnostic context rather than speculative claims.
* **UPnP Port Mapping Auditor:** Queries local IGD/UPnP tables (with anti-SSRF/XXE protections) to list externally exposed port mappings created by LAN devices.
* **Deterministic Local Port Risk Score (0–100):** Evaluates well-known risky local ports (e.g., Telnet `23`, unauthenticated HTTP `80`, SMB `445`, exposed RDP `3389`, RTSP `554`) using a transparent, documented scoring rubric. UI explicitly states that a high score reflects reduced port exposure and does not guarantee absence of application-layer vulnerabilities.
* **Router Hygiene Advisor (100% Offline):** Combines local UPnP findings, local gateway service observations (in Trusted Home mode), and an interactive hardening checklist. It never sends external WAN probes.

### 4.3. Offline GeoIP & Safe Exports
* **Offline GeoIP:** Uses **DB-IP Lite (CC BY 4.0)** with proper attribution (or an optional user-supplied local `.mmdb` database). Zero external API lookups are made to resolve IP geolocation.
* **Export Security (`export/`):**
  * CSV exports neutralize formula injection by escaping/prefixing cells starting with `=`, `+`, `-`, `@`, `\t`, or `\r`.
  * PDF/CSV reports offer a one-click **Privacy Masking** toggle to redact/anonymize MAC addresses, local IPs, and device hostnames before sharing with an ISP.
  * All LAN-sourced strings are strictly text-escaped in React, logs, and PDF templates (no raw HTML injection).

### 4.4. Local Automation Engine (`rules/`)
* Supports only a closed, hardcoded enum of safe actions: `Notify`, `LogSnapshot`, `StartIspIncident`, `LockSensitiveActions`.
* Arbitrary script, binary, or shell execution is never permitted.
* Every rule enforces mandatory cooldown and rate-limit windows to prevent alert storms or feedback loops.

---

## 5. v1.5 Extension Contracts (Isolated from v1.0)

To keep the v1.0 attack surface minimal and auditable, remote management features are isolated to **v1.5 (Phase 5)** and must adhere to these mandatory contracts before merging:

### 5.1. Zero-Trust Peer Agent (`aegis-agent`)
* **Pairing Protocol:** Uses **PAKE (SPAKE2)** bound to device certificate fingerprints—never bare 6-digit PIN authentication over raw TLS. PINs expire in **60 seconds**, are single-use, enforce strict failed-attempt lockout, and the pairing listener opens only during explicit user-initiated pairing mode. No pre-pairing mDNS broadcast is permitted.
* **Transport & Certificate Lifecycle:** Mutual TLS (**mTLS**) with Ed25519 leaf certificates, explicit user confirmation of peer identity, local certificate revocation list (CRL), unpair/revoke workflow, and key rotation.
* **RBAC & Action Allowlist:** Authentication is decoupled from authorization. Supported roles:
  * `Observer` (default, read-only CPU/RAM/process telemetry)
  * `Operator` (explicitly approved non-destructive actions)
  * `Administrator` (power actions such as sleep/shutdown, requiring explicit target-host policy opt-in)
  * All remote commands are fixed, parameterless allowlisted operations. The agent runs with minimal required privileges—never `NT AUTHORITY\SYSTEM`.

### 5.2. Official Router Connectors (OpenWrt / MikroTik)
* Credentials/keys stored exclusively in the DPAPI vault.
* Mandatory **SSH host key pinning** and **TLS certificate / fingerprint pinning** (silent certificate verification bypass is prohibited).
* Every mutating router configuration call requires explicit user confirmation, impact preview, and audit logging.

---

## 6. UI/UX Engineering Spec (Tactical Cyber HUD)

* **Design Language:** Industrial telemetry / tactical radar console. Avoid generic AI gradients, blurred glassmorphism cards, and decorative neon bloat.
* **Color Tokens:**
  * Canvas Background: `#06080A`
  * Surface Layers: `#0C1014`, `#11171D` with sharp `1px solid #1E2A35` borders
  * Primary Signal: Tactical Cyan `#00E5FF` (alternate theme: Phosphor Amber `#FFB000`)
  * Status Semantics: Healthy `#10B981`, Warning `#F59E0B`, Critical `#FF2A4B`
* **Typography:** `Chakra Petch` / `Space Grotesk` for structural headers and HUD labels; `JetBrains Mono` with `font-variant-numeric: tabular-nums` for all IPs, MACs, ports, throughput metrics, and logs.
* **Layout Grid:** Top Status Bar (`36px`), Left Navigation Rail (`56px`), Central Hairline-Grid Topology Canvas, Right Collapsible Node Inspector Drawer, Bottom Collapsible Event Stream & Time Machine Scrubber.

---

## 7. Build, Supply Chain & Release Pipeline

* **Reproducible Dependencies:** `Cargo.lock` and `package-lock.json` committed; CI runs `cargo build --locked` and `npm ci`.
* **Automated Security Gates:** `cargo audit`, `cargo deny` (license + advisory policy), `npm audit`, `cargo clippy -- -D warnings`, TypeScript strict checks.
* **CI Hardening:** All third-party GitHub Actions pinned to full commit SHAs; protected `main` branch.
* **Artifact Provenance:** Releases publish CycloneDX/SPDX **SBOM**, **SHA-256** checksums, and **GitHub Artifact Attestations (Sigstore)**. Code signing (Authenticode / SignPath.io for open source) and signature-verified-only updates are required before enabling any auto-updater.