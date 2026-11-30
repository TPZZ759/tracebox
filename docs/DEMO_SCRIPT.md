# tracebox — 5-Minute Executive Demo Runbook

**Audience:** CTO, CISO, Head of Cyber, Executive Risk Stakeholders  
**Goal:** Prove sub-10ms deterministic exfiltration blocking, real OS process termination, zero false-positive restraint, 15-second AI investigation dossiers, and live NL-to-eBPF policy compilation.

---

## Pre-Flight Checklist (30 Seconds Before Entering the Room)

Verify all three local services are healthy:

| Service | URL | Quick Verification |
| --- | --- | --- |
| **Core tracebox Engine** | `http://127.0.0.1:8787/health` | `status: "ok"`, `audit_chain_valid: true` |
| **Synthetic Wealth Target** | `http://127.0.0.1:8788/health` | `clients_seeded: 2500`, `honey_clients: 10` |
| **Command Center UI** | `http://127.0.0.1:5178` | WebSocket LED green, **SHA-256 Audit Chain: VERIFIED** |

Click **Reset Demo** (`POST /api/tracebox/demo/reset`) so counters start clean and all 10 honey-canaries are armed.

---

## Minute-by-Minute Live Walkthrough

### `0:00 – 0:40` | Architecture Hook & Live Host Grounding
- **Show:** Top Command Telemetry Bar (`TRACEBOX — SPLIT-BRAIN EXFILTRATION DEFENSE`) and click the **Live Host Telemetry (NetPulse 3D)** tab briefly.
- **Say:** *"Most AI security tools put an LLM in the blocking path — too slow and prone to hallucination. tracebox splits the brain: deterministic eBPF and circuit breakers block exfiltration in under 5 milliseconds, while AI runs asynchronously to explain incidents and draft rules. Everything here is backed by live local telemetry and a SHA-256 tamper-evident audit chain."*

### `0:40 – 1:25` | Scenario 1: Zero-False-Positive Honey-Canary (`honey-record-tripwire`)
- **Action:** Click **VIP Honey-Client Tripwire** (`honey-record-tripwire`) in the Red-Team Simulator Dock.
- **What Happens Live:** An attacker queries `CLIENT-HONEY-9901` (*Lord Alistair Sterling — Sovereign VIP Decoy*) via `/api/clients`. tracebox trips Tier-1 containment in `< 10 ms`, revokes the session token immediately, and the attacker's follow-up API call fails with HTTP `403 BLOCKED_BY_TRACEBOX`.
- **Highlight:** Zero ambiguity, sub-10ms revocation, and the live **Kill-Chain Attack Graph** illuminating `Identity -> Session -> Honey Asset -> Session Revoked`.

### `1:25 – 2:25` | Scenario 2: Compromised Adviser Bulk Exfiltration + HITL Governance (`compromised-adviser-exfil`)
- **Action:** Click **Compromised Adviser Exfil** (`compromised-adviser-exfil`).
- **What Happens Live:** `adv.j.chen` logs in at `02:14 AEST` from offshore VPN `AS205100`, escalates bulk PII queries (`tfn`, `passport_no`, `bank_bsb` across 25 -> 180 -> 850 rows), and stages an `18 MB` outbound upload. tracebox fires Tier-1/2 containment, revokes the session (`403 BLOCKED_BY_TRACEBOX`), queues a **Tier-3 Approval Card**, and populates the **AI Investigation Dossier**.
- **Highlight:**
  1. Point to the **OAIC NDB Assessment** badge in the AI Dossier: explains why the event is **contained pre-egress**, arming Legal & Privacy with hard evidence.
  2. Click **Approve & Enforce** on the Tier-3 card — then click **Rollback** to prove instant, audited reversibility.

### `2:25 – 3:05` | Scenario 3: Real OS Process Kill (`lolbin-reverse-shell`)
- **Action:** Click **Live OS Process Kill** (`lolbin-reverse-shell`).
- **What Happens Live:** The target platform genuinely spawns a sandboxed Windows child process (`tracebox_sim_exfil_worker.py`) attempting to read a decoy file in `shared_drive/`. tracebox intercepts the `os_exec` event, terminates the real OS PID, and logs its executable SHA-256 hash and exact kill latency.
- **Highlight:** *"This is not a mocked animation — tracebox just killed a live process on this workstation and proved it cryptographically. On Linux/Kubernetes production nodes, our Cilium Tetragon `sys_execve` policy executes the same `Sigkill` inside the kernel."*

### `3:05 – 3:40` | Scenario 4: Business-Context Restraint — Zero False Positives (`quarter-end-benign`)
- **Action:** Click **Quarter-End Benign Test** (`quarter-end-benign`).
- **What Happens Live:** Authorized paraplanner `para.s.patel` queries 40 non-sensitive portfolio summary rows at `11:15 AEST` from trusted corporate ASN `AS38195`.
- **Highlight:** Outcome badge turns emerald **`ALLOW — ZERO FP`** with risk score `< 25`. *"CISOs fear autonomous tools breaking the dealing desk or quarter-end reporting. Because tracebox scores against per-role baselines and business context, legitimate work flows untouched."*

### `3:40 – 4:15` | Scenario 5: Stealth C2 Beacon & DNS Tunneling (`c2-beacon-dns-tunnel`)
- **Action:** Click **C2 Beacon & DNS Tunnel** (`c2-beacon-dns-tunnel`).
- **What Happens Live:** `WKSTN-SYD-009` (`deal.m.brooks`) emits periodic low-jitter C2 beacons and high-entropy DNS tunnel queries. tracebox flags both RITA periodicity and Shannon entropy anomalies and correlates them on the Kill-Chain Graph.

### `4:15 – 5:00` | Live NL-to-Tetragon Policy Compiler & Audit Chain Proof
- **Action:**
  1. Open **Policy Studio**, select or type: *"Block any adviser from exporting >50 TFN records after hours and revoke session"*, and click **Compile & Activate**.
  2. Show the newly active deterministic circuit breaker alongside the auto-generated **Cilium Tetragon eBPF YAML** and **SIEM Sigma YAML** tabs.
  3. Click the **SHA-256 Audit Chain (`VERIFIED`)** badge in the top bar (`GET /api/audit/verify`).
- **Close:** *"In 5 minutes we blocked a honey-canary theft in milliseconds, stopped an after-hours PII export with OAIC NDB evidence, killed a live exfiltration process, proved zero disruption to legitimate quarter-end work, and compiled plain English into production eBPF and SIEM rules — all backed by an immutable audit ledger and a 30/60/90-day non-disruptive rollout."*

---

## Rapid Executive Q&A Cheat Sheet

- **"Does this replace Defender / CrowdStrike / Entra ID?"** No — it sits above them as a deterministic exfiltration overlay and integrates with Claude Enterprise via MCP (`ai_soc/mcp_server.py`).
- **"What if the AI service goes down or hallucinates?"** The LLM is never in the kill-path; enforcement runs locally in `< 5 ms` with offline deterministic fallback for dossiers and rules.
- **"How do we deploy safely?"** 30 days Shadow Mode -> 30 days Honey-Canary Tier-1 + MCP Copilot -> 30 days Graduated Auto-Containment (see [ENTERPRISE_ARCHITECTURE.md](ENTERPRISE_ARCHITECTURE.md)).
