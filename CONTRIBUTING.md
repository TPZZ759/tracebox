# Contributing to tracebox

Thanks for your interest in contributing to **tracebox**!

## License & Dual-Licensing

All contributions submitted to this repository are dual-licensed under the **MIT License** ([LICENSE-MIT](LICENSE-MIT)) and the **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE)), at your option, without any additional terms or conditions.

## Development Setup (Windows 10/11 x64)

1. Install **Rust** (`rustup`, stable MSVC toolchain) and **Node.js 20+**.
2. Build the embedded Matte-Carbon UI:
   ```powershell
   Set-Location dashboard
   npm ci
   npm run build
   Set-Location ..
   ```
3. Run the pure-Rust test suite and release build:
   ```powershell
   Set-Location rust-app
   cargo test
   cargo build --release
   ```

## Pull Request Checklist

- **Zero mock/fake telemetry:** Every metric, rule hit, and posture check must reflect live OS state.
- **Zero compiler warnings:** `cargo test` and `cargo build --release` must compile cleanly with `0` warnings.
- **Zero live side effects in unit tests:** Never mutate live Mullvad tunnels, Windows Firewall rules, or protected system processes inside `cargo test`.
- **Safe-by-default UX:** Active containment (`NtSuspendProcess`, `GuardDog` watchdog, Mullvad Lockdown) must remain reversible and paired with clean opt-out (`stop-tracebox.cmd`).
- **Matte-Carbon UI discipline:** Stick to `#0A0B0D` canvas, `#111317` panels, `#22262E` hairline borders, `#E4E7EC` primary text, and muted `#4A9670` / `#C9963A` / `#D95353` semantic accents (no neon `cyan-`/`glow-`/`indigo-`/`sky-`/`rose-` classes).
