# tracebox — Enterprise Security Architecture

**Audience:** CISO, CTO, Chief Risk Officer, and Board Risk Committee  
**Target Environment:** Australian ASX-listed wealth management and stockbroking enterprises  
**Deployment Scope:** Non-invasive overlay across existing Microsoft Entra ID, EDR, SIEM, Kubernetes/Linux, and AI SOC workflows

---

## 1. The Split-Brain Security Model

Autonomous data-exfiltration defense fails when probabilistic AI sits inside the blocking path (high latency, hallucination risk, outage blast radius) or when static rules operate without business context (alert fatigue, disrupted trading desks). tracebox separates **deterministic millisecond enforcement** from **asynchronous AI reasoning**:

| Plane | Path & Latency | Technology | Responsibility |
| --- | --- | --- | --- |
| **Enforcement Plane (Hot Path)** | Inline, `< 5 ms` (deterministic) | Core Engine (`127.0.0.1:8787`), Cilium Tetragon eBPF, OS PID blocker, Honey-Canaries | Evaluate role baselines, circuit breakers, and canary trips; execute Tier-1/2 containment; append SHA-256 audit entries. **Zero LLM calls.** |
| **Intelligence Plane (Cold Path)** | Async, `2–15 s` (probabilistic + forensic) | AI SOC Investigator, Policy Compiler, Claude Enterprise via MCP (`ai_soc.mcp_server`) | Synthesize incident dossiers, map high-level ATT&CK tactics, assess OAIC NDB exposure, and compile plain-English directives into deterministic rules. |

**Architectural Invariant:** Even if external LLM APIs are unreachable or disabled, the Hot Path continues enforcing at `< 5 ms` and the Intelligence Plane fails over cleanly to the offline Deterministic Forensic Synthesizer.

---

## 2. Enterprise Integration Overlay Architecture

tracebox layers directly over incumbent identity, endpoint, and SIEM investments rather than replacing them:

```mermaid
flowchart TB
    subgraph Existing["Existing Enterprise Security Stack"]
        Entra["Microsoft Entra ID (SSO, Conditional Access, Token Revocation)"]
        EDR["Defender for Endpoint / CrowdStrike Falcon (Host Telemetry and Isolation)"]
        SIEM["Enterprise SIEM (Microsoft Sentinel / Splunk)"]
        Claude["Claude Enterprise / SOC Copilot (MCP Client)"]
    end

    subgraph Sensors["Enforcement and Telemetry Pack"]
        Tetragon["Cilium Tetragon eBPF (Kernel Sigkill / Override)"]
        Falco["Falco and Zeek (Runtime and Network Sensors)"]
        WinSens["Windows Sysmon 4.90 and Velociraptor VQL"]
        Canaries["Planted Honey-Clients and Decoy Files"]
    end

    subgraph Tracebox["tracebox Split-Brain Control Plane"]
        HotPath["Deterministic Hot-Path Enforcer (Sub-5ms Circuit Breakers and UEBA)"]
        Audit["Immutable SHA-256 Hash-Chained Audit Ledger"]
        ColdPath["Async AI SOC Engine (Dossiers, OAIC NDB, NL Policy Compiler)"]
        MCP["tracebox MCP Server (7 Governed SOC Tools)"]
        UI["Executive SOC Command Center (Port 5178)"]
    end

    Sensors --> HotPath
    EDR --> HotPath
    Entra <--> HotPath
    HotPath -->|"Tier-1 / Tier-2 Enforcement"| Tetragon
    HotPath -->|"Immutable Record"| Audit
    HotPath -->|"Confirmed Incidents"| ColdPath
    ColdPath -->|"Compiled Deterministic Policies"| HotPath
    ColdPath -->|"Sigma Rules and Dossiers"| SIEM
    Audit -->|"Tamper-Evident Logs"| SIEM
    Claude <-->|"JSON-RPC stdio MCP"| MCP
    MCP <--> HotPath
    MCP <--> ColdPath
    UI <-->|"REST and WebSocket"| HotPath
```

---

## 3. 3-Tier Graduated Autonomous Containment & Rollback Guarantees

To protect client data (TFN, HIN, passport, BSB) without halting legitimate wealth advisory or dealing-desk operations, containment scales by certainty and business impact:

| Tier | Trigger Conditions | Automated Actions | Approval & Rollback |
| --- | --- | --- | --- |
| **Tier 1 (`BLOCK_TIER1`)** | Zero-false-positive signals: honey-canary trip (`CLIENT-HONEY-*`), LOLBin/exfil binary (`rclone`, staged script), hard velocity circuit breaker | `< 10 ms` session revocation, egress IP block, strict-scope process kill (eBPF `Sigkill` / OS PID termination), forensic snapshot | Fully autonomous; reversible via `/api/containment/{action_id}/rollback` with dual-logged SHA-256 audit entry |
| **Tier 2 (`CONTAIN_TIER2`)** | Composite multi-plane UEBA risk `>= 75` (off-hours offshore VPN + anomalous PII query velocity + egress asymmetry) | Step-up MFA lock (`mfa_locked`), database query throttling, outbound transfer cap, auto-generation of Tier-3 proposal | Automated soft-containment preserves business continuity; escalates high-impact isolation to Tier 3 |
| **Tier 3 (`PENDING_TIER3`)** | Production-impacting containment (host isolation, Entra ID account suspension, global API key rotation, subnet egress block) | Queued pending human approval; never executed autonomously by AI or UEBA alone | Explicit SOC Lead / CISO 1-click approve (`/approve`) or rollback (`/rollback`), chained in SHA-256 audit ledger |

### Safety & Governance Guarantees
- **Business-Context Restraint:** Role-aware baselines distinguish authorized quarter-end reporting (e.g., paraplanner querying non-sensitive portfolio summaries during business hours from corporate ASN -> `ALLOW`) from malicious extraction.
- **Cryptographic Non-Repudiation:** Every containment decision, approval, rollback, and policy change is hash-linked (`prev_hash -> entry_hash`) and continuously verifiable via `GET /api/audit/verify`.
- **1-Click Safe Rollback:** Any over-broad session lock or block reverses deterministically without manual database intervention.

---

## 4. Australian Regulatory Alignment

| Framework | Relevant Obligation | tracebox Control Mapping |
| --- | --- | --- |
| **ACSC Essential Eight** | Application Control, Restrict Admin Privileges, MFA Enforcement | Tetragon `sys_execve` LOLBin `Sigkill`, service-account egress pinning, Tier-2 Entra ID step-up MFA lock, Sysmon 4.90 telemetry |
| **OAIC NDB Scheme** | Assess suspected eligible data breaches within 30 days; prevent unauthorized disclosure of PII (TFN, passport, BSB) | Pre-egress `< 10 ms` blocking stops data leaving the perimeter; AI Dossier delivers instant blast-radius proof (`records_exposed` vs `records_prevented`) to support non-notifiable determinations |
| **APRA CPS 230 & CPS 234** | Maintain operational resilience tolerances; detect, contain, and evidence security incidents (72-hour APRA notification readiness) | Graduated 3-tier containment avoids self-inflicted trading outages; SHA-256 audit ledger provides board-grade continuous control assurance |
| **ASIC Cyber Resilience** | Protect client assets, HIN/trading credentials, and market integrity across brokerage operations | Planted honey-client tripwires, credential-store kernel guards (`security_file_open`), and Velociraptor endpoint hunt artifacts |

---

## 5. 30 / 60 / 90-Day Phased Enterprise Rollout

| Phase | Days | Scope & Enforcement Mode | Exit Criteria |
| --- | --- | --- | --- |
| **Phase 1: Shadow Mode & Calibration** | Days 1–30 | Deploy tracebox Engine + read-only telemetry collectors (Entra ID, Sysmon, Falco, Zeek). All rules run in observe-only mode to learn per-role advisory, paraplanner, and dealing-desk baselines. | `< 0.5%` simulated false-positive rate across quarter-end reporting cycles; verified SIEM log pipeline. |
| **Phase 2: Honey-Data Tier-1 & MCP Copilot** | Days 31–60 | Plant synthetic honey-client records and decoy shared-drive files with **Tier-1 Auto-Block armed** (zero legitimate access). Connect Claude Enterprise via MCP (`ai_soc.mcp_server`) for 15-second incident dossiers and NL-to-Sigma/Tetragon policy drafting. | `< 10 ms` canary containment verified in purple-team drills; SOC triage time reduced from hours to `< 1 minute`. |
| **Phase 3: Graduated Auto-Containment & Assurance** | Days 61–90 | Enable Tetragon eBPF enforcement on Linux/K8s API & database tiers, activate Tier-2 soft-containment and Tier-3 HITL approvals, and feed SHA-256 audit summaries into quarterly APRA CPS 234 / Board Risk packs. | Full production coverage across core wealth databases, adviser endpoints, and trading infrastructure with audited rollback drills. |
