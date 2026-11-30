# Security Policy

## Project Security Commitment

**AEGIS // LAN** is designed as a local-first, defensive home network visibility and management console built on **Zero-Offensive Architecture & Defense-in-Depth**.

* Official builds intentionally exclude offensive primitives (such as ARP spoofing, Wi-Fi deauthentication, credential brute-forcing, or active exploitation).
* Official builds run the desktop interface as a Standard User, isolate privileged OS operations into a minimal allowlisted broker service, and default to Passive Sandbox Mode on unknown or public networks.
* Security guarantees apply **only to official, unmodified builds**. We cannot verify or guarantee the behavior of modified or independently compiled forks.

---

## Supported Versions

| Version | Supported | Security Updates |
| :--- | :--- | :--- |
| `v1.0.x` (Latest Release) | Yes | Active |
| `< v1.0.0` (Pre-release / Dev) | No | Best-effort only |

---

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

To report a security issue privately and responsibly:

* **GitHub Private Vulnerability Reporting:**  
  Use the **"Report a vulnerability"** button under the repository's **Security → Advisories** tab (`https://github.com/MehmetKBN/AEGIS/security/advisories/new`) to submit a confidential report directly to the maintainers.

### What to Include in Your Report
* Affected component (`aegis-app`, `aegis-core`, `aegis-broker`, `aegis-agent`, or build pipeline) and exact version / commit SHA.
* Clear description of the vulnerability and the trust boundary violated (see `THREAT_MODEL.md`).
* Minimal reproduction steps or proof-of-concept payload (e.g., malformed mDNS/SSDP packet, IPC payload).
* Potential security impact and, if known, suggested remediation.

### Response Timeline
* **Acknowledgment:** Within 72 hours.
* **Initial Triage & Severity Assessment:** Within 7 days.
* **Fix & Coordinated Disclosure:** Target within 30 days for High/Critical issues, with credit given to the reporter unless anonymity is requested.

---

## Scope

### In Scope
* Remote crashes, memory corruption, SSRF, XXE, or DoS triggered by malicious LAN traffic (mDNS, SSDP, NetBIOS, UPnP).
* XSS, CSP bypass, or unauthorized Tauri IPC invocation from the WebView layer.
* Privilege escalation or allowlist bypass in `aegis-broker` (Named Pipe ACLs, WFP/Firewall rule handling).
* Cryptographic flaws in SQLCipher key management, DPAPI wrapping, memory zeroization, or (v1.5) SPAKE2/mTLS pairing and RBAC.
* Bypass of Passive Sandbox Mode, RFC1918 bounds, or VPN adapter exclusion.
* CSV formula injection or sensitive data leakage in exported reports/logs.

### Out of Scope
* Attacks requiring existing local Windows Administrator or `SYSTEM` privileges on the target machine.
* Same-user malware reading Windows DPAPI-protected data within the already-compromised user session.
* Misconfigured third-party routers (e.g., default `admin/admin` router credentials accessed by other devices).
* Security behavior of unofficial or modified forks.
* Social engineering or physical theft of an already unlocked session.

---

## Verifying Official Releases

Before installing any release binary from GitHub Releases:

1. Verify the **SHA-256 checksum** against the published `SHA256SUMS.txt`.
2. Verify build provenance using **GitHub Artifact Attestations** (`gh attestation verify <installer-file> --repo MehmetKBN/AEGIS`).
3. Inspect the accompanying **SBOM** (Software Bill of Materials) published with each release.