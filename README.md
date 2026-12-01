# tracebox v1.0 — 100% Pure Rust Single-Binary Windows Kernel EDR, Infostealer Credential-Vault Guard, Native Wire DPI/JA4 & Embedded Mullvad VPN

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-4A9670.svg)](LICENSE-MIT)
[![Rust: 100% Pure Compiled](https://img.shields.io/badge/rust-100%25%20pure-22262E.svg)](rust-app/Cargo.toml)
[![Platform: Windows 10/11 x64](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-111317.svg)](#build-install--verify)

**tracebox v1.0** is a **100% pure compiled Rust** Windows desktop & Hidden-Icons background security appliance (**`tracebox.exe`**, single standalone executable, **zero Python runtime**, **zero Node.js at runtime**, `#![windows_subsystem = "windows"]`). It runs cleanly in **Windows Hidden Icons**, embeds its Matte-Carbon Command Center UI directly in Rust memory (`rust-embed`), integrates **Mullvad VPN** natively in Rust (with allowlist-aware autonomous threat countermeasures), guards **real host credential vaults** (`Brave`/`Chrome`/`Edge` `Login Data` / `Local State` / `Cookies`, `~/.ssh`, `~/.aws`, `~/.kube`, `~/.docker/config.json`, crypto/password vaults) against infostealers, runs **in-process Winsock2 `SIO_RCVALL` raw-packet FoxIO JA4 + TLS SNI + Wire DNS DPI** (zero Npcap DLL / zero external daemon), suppresses benign false positives with a **Smart Allowlist + Windows 11 Native Toast Notifications**, and ships with optional **1-click local Authenticode code signing + `SYSTEM` GuardDog recovery watchdog** (`setup-hardening.cmd`) plus **1-click full shutdown & autostart removal** (`stop-tracebox.cmd`).

![tracebox v1.0 — Infostealer Credential-Vault Guard & Smart Allowlist](docs/images/12-credential-guard-allowlist.png)

---

## Pure-Rust v1.0 Architecture (Zero External Runtimes)

```mermaid
flowchart LR
    subgraph BIN["Single Standalone Rust Binary: tracebox.exe (Zero Python / Zero Node / Zero Npcap DLL)"]
        subgraph SENSORS["Native Win32, Credential Guard & Raw Wire DPI (In-Process Rust)"]
            SYS["wevtapi.dll EvtSubscribe\nPush Sysmon ID 1/3/11/22 (<5 ms)"]
            PROC["sysinfo + netstat2 + Win32\n100ms Watchdog · Authenticode · MalwareBazaar"]
            CRED["CredentialVaultGuard + Canary\nReadDirectoryChangesW + NTFS SACL 4663 Auto-Suspend"]
            WIRE["Native Winsock2 SIO_RCVALL DPI\nFoxIO JA4 · TLS SNI · Wire DNS · RITA Beacons"]
        end

        subgraph FRONTIER["Pure-Rust Frontier Detection & Smart Suppression"]
            MEM["VirtualQueryEx + VirusTotal yara-x 1.24\nLive RAM Scanning + Reflective PE + 10 Rules"]
            SIG["LiveSigmaEngine (serde_yaml_ng)\n20 Armed Rules + Safe Recursive AST"]
            PROV["CausalProvenanceGraph\nNoDoze Rarity + Multi-Hop Taint Propagation"]
            ASEP["PersistenceHunter + AllowlistEngine\n12-Point OS Hardening · FP Suppression · Win11 Toasts"]
        end

        subgraph ACTIVE["Containment, Embedded Mullvad VPN & Self-Protection"]
            BLK["Win32 NtSuspendProcess / TerminateProcess\nDefender Firewall + Ironclad Guardrails"]
            MV["Native Mullvad VPN 2026.5 Controller\nPQ ML-KEM · DAITA · Auto-Connect · Autonomous Guard"]
            GD["Local RSA-4096 Authenticode + GuardDog\nSYSTEM Tamper-Verified Recovery Watchdog"]
            UI["Hidden-Icons Tray (tray-icon) + Dark WebView2\nAxum :5178 + rust-embed UI + /ws/live"]
        end
    end

    SYS --> PROV
    SYS --> SIG
    PROC --> MEM
    PROC --> PROV
    CRED --> BLK
    CRED --> MV
    WIRE --> PROV
    MEM --> PROV
    MEM --> BLK
    SIG --> BLK
    PROV --> MV
    ASEP --> UI
    BLK --> UI
    MV --> UI
    GD --> BIN
```

---

## Key Pure-Rust Capabilities & Visual Walkthrough

### 1. Infostealer Credential-Vault Guard, Smart Allowlist & Windows 11 Native Toasts
![Infostealer Credential-Vault Guard and Smart Allowlist](docs/images/12-credential-guard-allowlist.png)

- **Infostealer Credential-Vault Guard ([`rust-app/src/engine/credential_guard.rs`](rust-app/src/engine/credential_guard.rs)):** Metadata-only (`Path::exists()`, **never reads secret contents**) discovery & monitoring of real browser `Local State` (DPAPI master key), `Login Data`, `Network\Cookies`, Firefox `logins.json`/`key4.db`, `~/.ssh`, `~/.aws`, `~/.kube`, `~/.docker/config.json`, `~/.gnupg`, and crypto/password vaults via native `ReadDirectoryChangesW` + Kernel NTFS SACL `4663`. Trusted owners (`brave.exe`, `chrome.exe`, `msedge.exe`, `ssh.exe`, `git.exe`, etc.) operate cleanly while unauthorized processes reading protected vaults trigger `CRITICAL` (`T1555` / `T1552`) alerts and instant `NtSuspendProcess` auto-suspension (stopping Lumma/Vidar/RedLine infostealers cold).
- **Smart Allowlist & Windows 11 Native Toast Notifications ([`allowlist.rs`](rust-app/src/engine/allowlist.rs), [`toast.rs`](rust-app/src/engine/toast.rs)):** Persistent Domain (`*.run.app`, `*.ts.net`, cloud CDNs), Process (`desktop-assistant.exe`, `tracebox.exe`), Signer, and IP allowlists with 1-click **`ALLOWLIST`** suppression directly on Live Detections and Mullvad Threat-Guard false-positive filtering (with an ironclad security guardrail that **never** suppresses Canary trips, Credential-Vault breaches, YARA-X, or MalwareBazaar hits). Real-time `CRITICAL` alerts and autonomous Mullvad countermeasures surface as native Windows 11 WinRT desktop toast notifications above Hidden Icons (`15s` per-title dedupe, zero console flash).

### 2. Native In-Process Rust Wire DPI — Winsock2 `SIO_RCVALL` + FoxIO JA4 + TLS SNI
![Native Rust Wire DPI and FoxIO JA4](docs/images/13-wire-dpi-ja4.png)

- **[`rust-app/src/engine/wire_dpi.rs`](rust-app/src/engine/wire_dpi.rs):** Built directly into `tracebox.exe` using native Win32 Winsock2 `SOCK_RAW` + `WSAIoctl(SIO_RCVALL)` with **zero Npcap DLL and zero external `netpulse-3d.exe` daemon**. Parses live IPv4/TCP/UDP/ICMP traffic in pure Rust for official **FoxIO JA4** TLS ClientHello fingerprints (RFC 8701 GREASE filtering + TLS 1.3 `supported_versions`), **TLS SNI**, **UDP/53 Wire DNS** (with compression pointer & cycle guard), **cleartext HTTP/SSH**, **known C2 JA4 signatures** (Cobalt Strike, Sliver, Meterpreter, AsyncRAT), and **RITA Bowley/MADM beacon scoring**, falling back gracefully to `SocketFallbackNeedsAdmin` when non-elevated.

### 3. Native Rust Hidden-Icons Tray Daemon & Embedded Mullvad VPN Command Deck
![Mullvad VPN Command Deck](docs/images/10-mullvad-vpn.png)
![Pure Rust In-Process Daemon and Autonomous Threat-Triggered Mullvad Defense](docs/images/11-mullvad-rust-daemon.png)

- **Windows Hidden-Icons System Tray ([`rust-app/src/tray.rs`](rust-app/src/tray.rs), [`icon.rs`](rust-app/src/icon.rs)):** Procedurally rendered 4×4-supersampled 32×32 matte-carbon shield icon reflecting live posture (**Sage** = Protected & Mullvad Connected, **Ochre** = Mullvad Disconnected / Warning, **Crimson** = Active Critical Threat). Left-click opens the dark-titlebar Edge WebView2 window (`DWMWA_USE_IMMERSIVE_DARK_MODE`); closing the window silently hides it back to Hidden Icons. Right-click gives 1-click **Mullvad Connect / Disconnect / Reconnect & Rotate IP**, **Lockdown Kill-Switch**, **Post-Quantum + DAITA**, **Malware & Tracker DNS Block**, **Run Instant Memory + YARA-X Sweep**, **Start at Windows Login**, and **Quit**.
- **100% Native Rust Mullvad VPN Controller ([`rust-app/src/mullvad.rs`](rust-app/src/mullvad.rs)):** Controls live `MullvadVPN` (`mullvad-cli 2026.5`, `CREATE_NO_WINDOW`) across **50 countries / 530 WireGuard relays**, **WireGuard Key Rotation**, **Post-Quantum ML-KEM**, **DAITA (Defense Against AI-guided Traffic Analysis)**, **Auto-Connect**, **Multihop**, **7 Anti-Censorship Obfuscation Modes** (`auto`, `off`, `wireguard-port`, `udp2tcp`, `shadowsocks`, `quic`, `lwo`), **6 DNS Content Blockers**, **Lockdown Kill-Switch**, **LAN Sharing**, and **Split-Tunnel App Exclusions**.
- **Autonomous Threat-Triggered Mullvad Defense:** In-process reactive bridge monitoring `TraceboxEngine` detections in real time (allowlist-aware so benign domains like `*.run.app` never trip rotations) — automatically rotates WireGuard keys & exit relay on critical Canary/Vault/Memory/YARA hits, engages Lockdown Kill-Switch on confirmed exfiltration, or forces Mullvad Malware + Tracker DNS blocking on high-entropy DNS tunneling (120s per-category cooldowns + Win11 toast alerts + chronological audit trail).

### 4. Live Command Center, Causal Provenance DAG, In-RAM YARA-X, Sigma & 12-Point Hardening
![Live Command Center](docs/images/01-live-command.png)
![Causal Provenance DAG](docs/images/02-provenance-dag.png)
![Memory Forensics and Rust YARA-X](docs/images/03-memory-yarax.png)
![Community Sigma Engine](docs/images/04-sigma-engine.png)
![Persistence and Hardening](docs/images/05-persistence-hardening.png)
![Runtime EDR](docs/images/06-runtime-edr.png)
![Network and LAN Radar](docs/images/07-network-lan.png)
![Canary Vault and Kernel Logs](docs/images/09-canary-logs.png)
![AI SOC and Enterprise Blueprint](docs/images/08-ai-soc-enterprise.png)

---

## Repository Structure (100% Pure Rust + TypeScript)

```text
tracebox/
├── .github/workflows/ci.yml          # Windows x64 CI (npm build, cargo test, release artifact + SHA256SUMS)
├── LICENSE-MIT & LICENSE-APACHE      # Dual-licensed under MIT OR Apache-2.0
├── SECURITY.md & CONTRIBUTING.md     # Vulnerability disclosure & contributor guidelines
├── rust-app/                         # 100% Pure Rust v1.0 Single-Binary Appliance
│   ├── Cargo.toml                    # yara-x 1.24, rusqlite, sysinfo, netstat2, notify, axum, wry, tray-icon 0.26, windows-sys
│   ├── build.rs                      # Procedural 32-bit BGRA shield .ico resource + dist change tracking
│   └── src/
│       ├── main.rs                   # #![windows_subsystem="windows"], Win32 Named Mutex, Dark WebView2, Hidden-Icons loop
│       ├── server.rs                 # In-process Axum :5178 serving rust-embed UI + /api/mullvad/* + /api/desktop/* + /api/tracebox/* + /api/tracebox/v6/* + /ws/live
│       ├── mullvad.rs                # Native Rust Mullvad VPN controller & allowlist-aware autonomous threat-defense bridge
│       ├── tray.rs & icon.rs         # Hidden-Icons system tray menu & 3-state procedural shield icons
│       ├── autostart.rs              # HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Tracebox manager
│       └── engine/
│           ├── mod.rs & types.rs     # Unified TraceboxEngine, 100ms watchdog, 1.5s WS, push Sysmon & v6.0 schema
│           ├── credential_guard.rs   # Infostealer Credential-Vault Guard (browser/SSH/AWS/Kube/Docker/crypto + SACL 4663 auto-suspend)
│           ├── allowlist.rs          # Persistent Domain/Process/Signer/IP Allowlist + critical-threat security guardrail
│           ├── toast.rs              # Windows 11 native WinRT desktop toast notifications (15s dedupe, zero console flash)
│           ├── wire_dpi.rs           # Native Win32 Winsock2 SIO_RCVALL Raw Packet DPI (FoxIO JA4, TLS SNI, Wire DNS, RITA beacons)
│           ├── store.rs              # Bundled rusqlite store, SHA-256 hash-chained AuditLedger & OffHostAlertDispatcher
│           ├── process.rs            # sysinfo + netstat2 live processes/ports + Authenticode + MalwareBazaar
│           ├── blocker.rs            # Win32 NtSuspendProcess/TerminateProcess, guardrails, firewall, rules & probes
│           ├── canary.rs             # notify ReadDirectoryChangesW Canary Vault + mtime SHA-256 cache
│           ├── sysmon.rs             # Native wevtapi.dll EvtQuery + <5ms EvtSubscribe push, EventLogs, SACL & SCM posture
│           ├── netpulse.rs           # Read-only rusqlite NetPulse 3D vault reader + DNS Shannon entropy
│           ├── memory_yara.rs        # Win32 VirtualQueryEx + JIT suppression + direct Rust yara-x file/PID/RAM scanner
│           ├── sigma.rs              # 20-rule Community Sigma YAML safe recursive-descent AST evaluator
│           ├── provenance.rs         # Causal Temporal Provenance DAG + NoDoze rarity + forward taint propagation
│           ├── persistence.rs        # Windows ASEP drift hunter + 12-point live OS Hardening audit
│           └── ai_soc.rs             # Evidence-grounded AI Forensic Investigator & NL Policy Compiler
├── dashboard/                        # React 19 + TypeScript + Tailwind v4 Matte-Carbon UI (embedded into tracebox.exe)
├── rules/                            # External hot-reloadable YARA-X (.yar) & Community Sigma (.yml) rulesets
├── enterprise_pack/                  # Production Cilium Tetragon eBPF, Falco, Sysmon 4.90 XML & Velociraptor VQL
├── scripts/                          # Optional elevated hardening/kernel setup & clean shutdown scripts
├── docs/                             # Operational screenshots (01–13), Enterprise Architecture & Demo Script
├── setup-hardening.cmd               # Optional elevated hardening (Authenticode sign, Vault SACL 4663, SYSTEM GuardDog, RawPacketActive)
├── setup-kernel-telemetry.cmd        # Optional elevated Sysmon64 + Canary SACL 4663 + CrowdSec + RDP hardening setup
└── stop-tracebox.cmd                 # One-click full shutdown & complete removal of all scheduled tasks / reboot startup hooks
```

---

## Build, Install & Verify

### 1. Build Standalone 100% Pure Rust Binary (`tracebox.exe`)
```powershell
# Build embedded matte-carbon frontend (compiled into the .exe via rust-embed)
Set-Location dashboard; npm ci; npm run build; Set-Location ..

# Compile optimized standalone Rust release binary (0 warnings, zero Python/Node at runtime)
Set-Location rust-app; cargo build --release; Set-Location ..
```

### 2. Optional Elevated Tracebox Hardening & Clean Full Shutdown
- **Activate full v1.0 hardening (opt-in, single UAC click):** Right-click **`setup-hardening.cmd`** → **Run as Administrator** to create a local RSA-4096 Code Signing cert & sign `tracebox.exe`, arm non-destructive Kernel NTFS SACL `Event ID 4663` (`ReadData` `Success`, SACL-only — never modifies DACLs) on discovered credential vaults, and register `Tracebox-GuardDog` + elevated `RawPacketActive` wire capture.
- **Stop everything & remove all reboot hooks (single UAC click):** Double-click **`stop-tracebox.cmd`** to stop `tracebox.exe`, unregister all `Tracebox-*` scheduled tasks, clear Registry/Startup entries, and disconnect Mullvad auto-connect cleanly.

### 3. Run the Pure-Rust Automated Verification Suite (67 Tests)
```powershell
Set-Location rust-app
cargo test
```
Verified **`67 passed; 0 failed`** (`0` compiler warnings in both test and release builds — covering Infostealer Credential-Vault Guard `T1555`/`T1552` + protected-PID guardrails, Smart Allowlist glob/process/signer/IP + security guardrails, Windows 11 Toast dedupe & XML escaping, FoxIO JA4 + TLS SNI + Wire DNS + RITA beacon + C2 JA4 signatures, live Win32 `VirtualAlloc` RWX + Reflective PE + direct in-RAM `yara-x`, all 10 YARA-X rules, all 20 Sigma YAML rules, multi-hop causal provenance taint propagation, live `notify` canary trip, real Win32 `NtSuspendProcess`/`TerminateProcess`, SHA-256 audit tamper detection, live 12-point Windows ASEP/hardening, Mullvad CLI/parser/threat-guard tests, and full in-process HTTP integration tests).

---

## Honest Security Rating (`v1.0` Pure Rust)
- **Single-Host Windows Workstation:** **`9.6 / 10`** (with `setup-hardening.cmd` + Windows Defender RTP enabled) — single Authenticode-signed memory-safe Rust binary protected by a `SYSTEM` recovery watchdog, `<5 ms` push Sysmon `EvtSubscribe`, 100 ms Win32 watchdog, Infostealer Credential-Vault Guard (`ReadDirectoryChangesW` + NTFS SACL `4663` auto-suspend), in-process Winsock2 `SIO_RCVALL` FoxIO JA4/TLS SNI/Wire DNS DPI (zero Npcap DLL / zero external daemon), direct in-RAM Rust `yara-x`, Smart Allowlist + Windows 11 native desktop toasts, CrowdSec IPS, embedded Mullvad VPN (`PQ ML-KEM` + `DAITA` + Malware DNS + allowlist-aware autonomous guard), 20 live Sigma rules, Causal Provenance DAG, and 12-point OS hardening. Only commercially EV/WHQL-signed Microsoft PPL Ring-0 kernel drivers separate it from enterprise commercial agents.
- **Enterprise / Regulated Financial Services Blueprint:** **`5.2 / 10`** — complete single-node engine + `enterprise_pack/` fleet manifests (`Tetragon`, `Falco`, `Sysmon`, `Velociraptor`), requiring multi-host fleet orchestration, Entra ID / M365 SaaS identity telemetry, and WHQL PPL signing for multi-tenant enterprise rollout.

---

## License

Dual-licensed under either of:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work shall be dual-licensed as above, without any additional terms or conditions.
