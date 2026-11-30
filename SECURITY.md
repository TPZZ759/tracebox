# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` (Pure Rust) | Yes |
| `< 1.0` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities (especially anything involving `NtSuspendProcess` guardrails, NTFS SACL handling, Authenticode verification, local HTTP API `127.0.0.1:5178`, or privileged scripts in `scripts/`).

Instead, report vulnerabilities privately via **GitHub Security Advisories** ("Report a vulnerability" under the repository's **Security** tab). Include:
- Steps to reproduce and affected file/line
- Expected vs. actual security boundary behavior
- Potential impact (e.g., privilege escalation, false-negative bypass, DoS)

## Architectural Security Boundaries

- **Local-only control plane:** The embedded Axum HTTP/WebSocket server binds strictly to `127.0.0.1:5178` and never listens on external network interfaces.
- **Metadata-only Credential-Vault Guard:** `CredentialVaultGuard` inspects paths via `Path::exists()`, `ReadDirectoryChangesW`, and Windows Security Event `4663` audit logs — it **never opens or reads** browser databases, SSH keys, cloud credentials, or wallet files.
- **Protected-PID guardrails:** Core Windows system processes (`System`, `csrss.exe`, `lsass.exe`, `smss.exe`, `wininit.exe`, `services.exe`, `explorer.exe`, `MsMpEng.exe`, and `tracebox.exe` itself) are hard-blocked from suspension or termination.
- **Non-destructive SACL auditing:** `scripts/setup-hardening.ps1` writes only `AccessControlSections::Audit` (SACL) and never modifies discretionary permissions (DACLs).
- **Clean opt-out / full shutdown:** Running `stop-tracebox.cmd` as Administrator stops `tracebox.exe`, removes all scheduled tasks (`Tracebox-GuardDog`, `Tracebox-Launch`, `Tracebox-SecTail`), clears startup entries, and leaves zero background services running.
