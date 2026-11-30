# AEGIS // LAN — Threat Model

> **Scope:** Official AEGIS // LAN v1.0 Windows Desktop Application & Privileged Broker (`aegis-app`, `aegis-core`, `aegis-broker`), plus v1.5 Extension Contracts (`aegis-agent`, Router Connectors).  
> **Methodology:** Asset-centric, trust-boundary, and adversary-driven threat modeling.

---

## 1. Security Objectives & Explicit Non-Goals

### Objectives
1. Protect the user's host machine from malicious or malformed network traffic emitted by untrusted devices on the local network.
2. Maintain strict privilege separation so a compromise in the UI layer cannot escalate to arbitrary system command execution or OS tampering.
3. Protect locally persisted network telemetry, device history, and credentials at rest and during export.
4. Enforce **Zero-Offensive Architecture** in official builds so the application operates strictly as a defensive visibility and legitimate local management tool.

### Explicit Non-Goals & Limits of Protection
* **Compromised Local Administrator / Kernel:** If an attacker already holds Windows Administrator or `SYSTEM` privileges on the host machine, AEGIS cannot protect local secrets, memory, or binaries from tampering.
* **Same-User Malware vs. DPAPI:** Windows DPAPI protects data tied to the Windows user account against offline extraction by other users/machines, **not** against malicious software already executing under the same logged-in Windows user session.
* **Default Router Credentials on Other Devices:** AEGIS cannot prevent another device on the Wi-Fi network from logging into `192.168.1.1` with factory credentials (`admin/admin`). Users must harden router credentials directly; AEGIS provides guidance via the Router Hygiene Advisor.
* **Modified / Unofficial Forks:** Security restrictions (Sandbox Mode, RFC1918 bounds, allowlists) are enforced in official signed/attested builds. AEGIS cannot prevent third parties from modifying open-source code in independent forks.
* **Cryptographic Guarantee of LAN Identity:** MAC addresses, BSSIDs, and Windows NLA profiles can be spoofed. Network Trust Guard is a defensive safety friction and identification layer, not cryptographic authentication of a Wi-Fi network.

---

## 2. Protected Assets

| Asset ID | Asset | Sensitivity | Primary Threat |
| :--- | :--- | :--- | :--- |
| **A1** | Host OS Integrity & Firewall Configuration | Critical | Privilege escalation via broker abuse, accidental lockout of OS security services |
| **A2** | Local Encrypted Database (SQLCipher) | High | Disclosure of household routines, device inventory, app traffic history, DNS/IP logs |
| **A3** | DPAPI Vault Secrets (DB Key, v1.5 Router/Agent Keys) | Critical | Unauthorized decryption of history or takeover of paired devices/routers |
| **A4** | Desktop Application Process & WebView2 | High | RCE/XSS via malicious LAN metadata leading to unauthorized IPC invocation |
| **A5** | Network & Corporate VPN Boundaries | Medium-High | Unintended active scanning on public Wi-Fi or corporate VPN subnets |
| **A6** | Exported Reports (PDF / CSV) | Medium | CSV formula injection on recipient's spreadsheet software; unintended leakage of MAC/IP data |

---

## 3. Trust Boundaries

1. **TB1 — LAN Wire ↔ `aegis-core` Parsers:** All packets and HTTP/XML payloads from LAN peers are hostile untrusted inputs.
2. **TB2 — WebView2 (React UI) ↔ Tauri IPC (`aegis-app`):** The frontend is treated as potentially compromisable; Rust enforces all schema, state, and authorization checks.
3. **TB3 — Standard User (`aegis-app`) ↔ Privileged Service (`aegis-broker`):** Cross-privilege boundary over an ACL-restricted Windows Named Pipe accepting only fixed allowlisted operations.
4. **TB4 — Process RAM ↔ Disk / Exports:** Plaintext keys and telemetry in memory vs. encrypted SQLCipher files, WAL/temp files, and user-exported reports.
5. **TB5 — Build Pipeline ↔ End-User Host:** Supply-chain boundary from source repository to installed Windows binary.
6. **TB6 (v1.5) — Host ↔ Peer Agent / Router:** Remote network control boundary requiring PAKE + mTLS + RBAC or pinned SSH/TLS.

---

## 4. Threat Matrix & Required Mitigations

| # | Threat Actor / Vector | Concrete Attack Scenario | Mandatory Mitigation | Verification Test |
| :--- | :--- | :--- | :--- | :--- |
| **T1** | **Malicious LAN Device (Primary Threat)** | Attacker on the same Wi-Fi broadcasts crafted mDNS/NetBIOS names (`<script>...`, `=HYPERLINK(...)`) or malicious SSDP `LOCATION` pointing to `127.0.0.1` / internal services / huge XML bombs (SSRF, XXE, DoS, XSS). | Strict byte/field/time limits on all parsers; `cargo-fuzz` testing; SSDP `LOCATION` restricted to responding peer's exact RFC1918 IP with redirects disabled and XML external entities off; strict React text escaping; CSV formula prefix sanitization. | Fuzz suite, SSRF/XXE unit tests, XSS & CSV injection tests. |
| **T2** | **Evil Twin / Spoofed Home Wi-Fi** | Attacker clones home SSID/BSSID/Gateway MAC in a public place to trick AEGIS into running active scans or unlocking sensitive tools. | Separate Network Identification from Action Authorization; default to Passive Sandbox Mode on ambiguity or network change; immediately abort active scans on network-change events; require Windows Hello / PIN re-auth for high-impact actions. | Network transition & Sandbox fail-closed integration tests. |
| **T3** | **Unintended Corporate VPN Scanning** | User works from home on a corporate VPN; active subnet discovery leaks probes into corporate internal ranges. | Hard RFC1918 local-subnet restriction, rate limiting, and automatic detection/exclusion of VPN and virtual tunnel adapters. | Adapter filtering & RFC1918 scope unit tests. |
| **T4** | **Compromised WebView / Frontend Dependency** | Vulnerable npm package or XSS inside WebView attempts to invoke privileged commands, load remote payloads, or exfiltrate data. | Strict CSP (no inline/remote scripts), minimal Tauri v2 Capabilities, no `shell`/broad `fs` plugins, backend-enforced Sandbox/AuthZ checks on every IPC command, sanitized error responses. | IPC boundary & unauthorized invoke tests; CSP verification. |
| **T5** | **Local Standard User / Broker Abuse** | Malicious standard-user process connects to `aegis-broker` Named Pipe to disable Windows Defender, delete system firewall rules, or execute commands. | Restrictive Named Pipe DACL (authorized user SID + caller verification); strict RPC allowlist (zero shell/arbitrary commands); canonical path check + hardcoded Critical System Allowlist; unique AEGIS WFP Provider GUID isolation; audit logging. | Privilege boundary tests; Defender/system binary block rejection tests. |
| **T6** | **Stolen Disk / Offline File Theft** | Attacker copies SQLite database or config files from a stolen laptop or backup drive. | SQLCipher (AES-256) with CSPRNG key wrapped by Windows DPAPI + entropy; encrypted WAL handling; zero plaintext key storage; `zeroize` memory wipe on lock/exit; configurable retention & one-click purge. | Offline DB plaintext inspection test; lock-state memory wipe verification. |
| **T7** | **PIN Brute-Force on Locked App** | Physical attacker with unlocked Windows desktop attempts to guess the app's fallback lock PIN. | Windows Hello preferred; fallback PIN enforces exponential backoff, attempt lockout, and never bypasses key release guarantees. | Lockout & backoff unit tests. |
| **T8** | **Runaway Automation Rule** | Misconfigured or attacker-triggered event (e.g., rapid MAC flapping) causes alert storm or self-lockout. | Closed enum of safe actions (no command execution); mandatory cooldown and rate-limiting per rule. | Rule engine storm & cooldown tests. |
| **T9** | **Supply-Chain / Tampered Release** | Compromised dependency, CI action, or tampered download installer. | Committed lockfiles (`--locked`, `npm ci`), `cargo audit`, `cargo deny`, `npm audit`, commit-SHA pinned GitHub Actions, SBOM, SHA-256 + GitHub Artifact Attestations (Sigstore); signed-only updater policy. | CI security gates; tampered artifact/signature rejection tests. |
| **T10** | **v1.5 — Rogue Pairing / Over-Privileged Peer Agent** | Attacker on LAN intercepts 6-digit pairing PIN (MITM) or abuses a monitoring-only agent to shut down a machine. | SPAKE2 (PAKE) bound to cert fingerprints; 60s TTL, single-use, attempt-limited PIN; pairing port closed by default; mTLS with Ed25519 + CRL revocation; RBAC (`Observer` default); fixed allowlisted actions; non-SYSTEM agent privilege. | PAKE MITM/expiry tests; RBAC denial tests; revoked-cert rejection tests. |
| **T11** | **v1.5 — MITM Against Router Connector** | Attacker intercepts OpenWrt SSH or MikroTik TLS connection to steal router credentials or inject config changes. | Mandatory SSH host key pinning and TLS certificate/fingerprint pinning; explicit user approval on fingerprint change; audit-logged mutations. | Changed host-key / invalid cert fail-closed tests. |

---

## 5. Required Security Verification Suite (Release Gate)

A release build cannot be published unless the following automated and manual checks pass (testing **both** success paths and **fail-closed** failure paths):

1. **Unit Tests:** Trust Guard transitions, RFC1918/VPN filtering, PIN backoff, CSV formula escaping, risk-score determinism, rule cooldowns.
2. **Fuzz Testing (`cargo-fuzz`):** Continuous corpus testing against mDNS, SSDP, XML, NetBIOS, and OUI parsers.
3. **IPC & CSP Tests:** Verify malformed schemas, Sandbox-mode active requests, external URL navigations, and unauthorized window capabilities are rejected.
4. **Privilege Boundary Tests:** Verify `aegis-app` runs unprivileged, `aegis-broker` rejects critical system binary blocking and non-AEGIS rule deletion, and fail-closed occurs when the broker is stopped.
5. **Privacy & Recovery Tests:** Verify zero secret/PII leakage in logs, masked exports redact sensitive fields, SQLCipher files contain no plaintext strings, and crash/uninstall leaves no orphaned WFP block rules.