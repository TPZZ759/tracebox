use tray_icon::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tray_icon::{TrayIcon, TrayIconBuilder};

use crate::icon::{build_tray_icon, ShieldState};
use crate::mullvad::MullvadStatus;

pub const ID_OPEN_WINDOW: &str = "open_window";
pub const ID_OPEN_BROWSER: &str = "open_browser";
pub const ID_MULLVAD_HEADER: &str = "mullvad_header";
pub const ID_MULLVAD_CONNECT: &str = "mullvad_connect";
pub const ID_MULLVAD_DISCONNECT: &str = "mullvad_disconnect";
pub const ID_MULLVAD_RECONNECT: &str = "mullvad_reconnect";
pub const ID_MULLVAD_LOCKDOWN: &str = "mullvad_lockdown";
pub const ID_MULLVAD_PQ_DAITA: &str = "mullvad_pq_daita";
pub const ID_MULLVAD_DNS_SHIELD: &str = "mullvad_dns_shield";
pub const ID_AUTOSTART: &str = "toggle_autostart";
pub const ID_RESTART_ENGINE: &str = "restart_engine";
pub const ID_QUIT: &str = "quit";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraySnapshot {
    pub shield_state: ShieldState,
    pub tooltip: String,
    pub mullvad_header: String,
    pub lockdown_mode: bool,
    pub pq_daita: bool,
    pub dns_shield: bool,
    pub autostart_enabled: bool,
}

impl TraySnapshot {
    pub fn from_live(
        status: &MullvadStatus,
        critical_alert: bool,
        autostart_enabled: bool,
    ) -> Self {
        let shield_state = if critical_alert {
            ShieldState::Critical
        } else if !status.connected {
            ShieldState::Warning
        } else {
            ShieldState::Protected
        };

        let mut flags = Vec::new();
        if status.quantum_resistant {
            flags.push("PQ");
        }
        if status.daita {
            flags.push("DAITA");
        }
        if status.lockdown_mode {
            flags.push("LOCKDOWN");
        }
        let flag_suffix = if flags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", flags.join("+"))
        };

        let mullvad_header = if !status.installed {
            "Mullvad: Not Installed".to_string()
        } else if status.connected {
            let host = status.hostname.as_deref().unwrap_or("relay");
            match status.country.as_deref() {
                Some(country) if !country.is_empty() => {
                    format!("Mullvad: Connected · {host} ({country}){flag_suffix}")
                }
                _ => format!("Mullvad: Connected · {host}{flag_suffix}"),
            }
        } else if status.connecting {
            "Mullvad: Connecting...".to_string()
        } else if status.blocked {
            "Mullvad: BLOCKED (Lockdown Active)".to_string()
        } else {
            format!("Mullvad: Disconnected{flag_suffix}")
        };

        let raw_tooltip = if critical_alert {
            if status.connected {
                format!(
                    "tracebox v1.0 | CRITICAL ALERT | Mullvad: Connected ({})",
                    status.hostname.as_deref().unwrap_or("active")
                )
            } else {
                "tracebox v1.0 | CRITICAL ALERT | Mullvad: Disconnected".to_string()
            }
        } else if status.connected {
            format!(
                "tracebox v1.0 | Mullvad: Connected ({})",
                status.hostname.as_deref().unwrap_or("active")
            )
        } else if status.connecting {
            "tracebox v1.0 | Mullvad: Connecting...".to_string()
        } else if status.blocked {
            "tracebox v1.0 | Mullvad: Lockdown Blocked".to_string()
        } else {
            "tracebox v1.0 | Mullvad: Disconnected".to_string()
        };

        // Windows NOTIFYICONDATAW tooltip limit is 127 UTF-16 chars
        let tooltip: String = raw_tooltip.chars().take(120).collect();

        Self {
            shield_state,
            tooltip,
            mullvad_header,
            lockdown_mode: status.lockdown_mode,
            pq_daita: status.quantum_resistant && status.daita,
            dns_shield: status.dns_blocking.block_malware && status.dns_blocking.block_trackers,
            autostart_enabled,
        }
    }
}

pub struct TraceboxTray {
    tray_icon: TrayIcon,
    mullvad_header: MenuItem,
    mullvad_lockdown: CheckMenuItem,
    mullvad_pq_daita: CheckMenuItem,
    mullvad_dns_shield: CheckMenuItem,
    autostart: CheckMenuItem,
    last_shield_state: ShieldState,
}

impl TraceboxTray {
    pub fn new(autostart_enabled: bool) -> Result<Self, String> {
        let menu = Menu::new();

        let open_window = MenuItem::with_id(ID_OPEN_WINDOW, "Open tracebox", true, None);
        let open_browser = MenuItem::with_id(
            ID_OPEN_BROWSER,
            "Open in Browser (127.0.0.1:5178)",
            true,
            None,
        );
        let sep1 = PredefinedMenuItem::separator();

        let mullvad_header = MenuItem::with_id(
            ID_MULLVAD_HEADER,
            "Mullvad: Syncing status...",
            false,
            None,
        );
        let mullvad_connect =
            MenuItem::with_id(ID_MULLVAD_CONNECT, "Mullvad: Connect", true, None);
        let mullvad_disconnect =
            MenuItem::with_id(ID_MULLVAD_DISCONNECT, "Mullvad: Disconnect", true, None);
        let mullvad_reconnect = MenuItem::with_id(
            ID_MULLVAD_RECONNECT,
            "Mullvad: Reconnect & Rotate IP",
            true,
            None,
        );
        let mullvad_lockdown = CheckMenuItem::with_id(
            ID_MULLVAD_LOCKDOWN,
            "Mullvad: Toggle Lockdown Kill-Switch",
            true,
            false,
            None,
        );
        let mullvad_pq_daita = CheckMenuItem::with_id(
            ID_MULLVAD_PQ_DAITA,
            "Mullvad: Toggle Quantum-Resistant + DAITA",
            true,
            false,
            None,
        );
        let mullvad_dns_shield = CheckMenuItem::with_id(
            ID_MULLVAD_DNS_SHIELD,
            "Mullvad: Toggle Malware & Tracker DNS Block",
            true,
            false,
            None,
        );

        let sep2 = PredefinedMenuItem::separator();
        let autostart = CheckMenuItem::with_id(
            ID_AUTOSTART,
            "Start at Windows Login",
            true,
            autostart_enabled,
            None,
        );
        let restart_engine = MenuItem::with_id(
            ID_RESTART_ENGINE,
            "Run Instant Memory + YARA-X Sweep",
            true,
            None,
        );
        let quit = MenuItem::with_id(ID_QUIT, "Quit tracebox", true, None);

        menu.append_items(&[
            &open_window,
            &open_browser,
            &sep1,
            &mullvad_header,
            &mullvad_connect,
            &mullvad_disconnect,
            &mullvad_reconnect,
            &mullvad_lockdown,
            &mullvad_pq_daita,
            &mullvad_dns_shield,
            &sep2,
            &autostart,
            &restart_engine,
            &quit,
        ])
        .map_err(|e| format!("Failed to construct tray menu: {e}"))?;

        let initial_state = ShieldState::Protected;
        let icon = build_tray_icon(initial_state)?;

        let tray_icon = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("tracebox v1.0 | Starting...")
            .with_icon(icon)
            .build()
            .map_err(|e| format!("Failed to build Windows tray icon: {e}"))?;

        Ok(Self {
            tray_icon,
            mullvad_header,
            mullvad_lockdown,
            mullvad_pq_daita,
            mullvad_dns_shield,
            autostart,
            last_shield_state: initial_state,
        })
    }

    pub fn apply_snapshot(&mut self, snap: &TraySnapshot) {
        if snap.shield_state != self.last_shield_state {
            if let Ok(icon) = build_tray_icon(snap.shield_state) {
                let _ = self.tray_icon.set_icon(Some(icon));
                self.last_shield_state = snap.shield_state;
            }
        }
        let _ = self.tray_icon.set_tooltip(Some(&snap.tooltip));
        self.mullvad_header.set_text(&snap.mullvad_header);
        self.mullvad_lockdown.set_checked(snap.lockdown_mode);
        self.mullvad_pq_daita.set_checked(snap.pq_daita);
        self.mullvad_dns_shield.set_checked(snap.dns_shield);
        self.autostart.set_checked(snap.autostart_enabled);
    }

    pub fn lockdown_checked(&self) -> bool {
        self.mullvad_lockdown.is_checked()
    }

    pub fn pq_daita_checked(&self) -> bool {
        self.mullvad_pq_daita.is_checked()
    }

    pub fn dns_shield_checked(&self) -> bool {
        self.mullvad_dns_shield.is_checked()
    }

    pub fn autostart_checked(&self) -> bool {
        self.autostart.is_checked()
    }

    pub fn set_autostart_checked(&self, checked: bool) {
        self.autostart.set_checked(checked);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mullvad::{MullvadDnsBlocking, MullvadSplitTunnel, ThreatDefensePolicy};

    fn sample_status(connected: bool) -> MullvadStatus {
        MullvadStatus {
            installed: true,
            service_running: true,
            cli_version: Some("2026.5".into()),
            state: if connected { "connected" } else { "disconnected" }.into(),
            connected,
            connecting: false,
            blocked: false,
            hostname: connected.then(|| "sg-sin-wg-001".into()),
            country: connected.then(|| "Singapore".into()),
            country_code: connected.then(|| "sg".into()),
            city: connected.then(|| "Singapore".into()),
            exit_ipv4: connected.then(|| "138.199.60.10".into()),
            exit_ipv6: None,
            endpoint_address: None,
            protocol: Some("udp".into()),
            tunnel_interface: Some("Mullvad".into()),
            latitude: None,
            longitude: None,
            entry_hostname: None,
            entry_city: None,
            entry_country: None,
            quantum_resistant: true,
            daita: true,
            multihop: false,
            multihop_entry: None,
            lockdown_mode: false,
            auto_connect: false,
            lan_sharing: false,
            ipv6: false,
            obfuscation_mode: "auto".into(),
            wg_public_key: None,
            wg_key_created: None,
            location_constraint: None,
            dns_blocking: MullvadDnsBlocking {
                block_malware: true,
                block_trackers: true,
                ..Default::default()
            },
            split_tunnel: MullvadSplitTunnel::default(),
            threat_defense: ThreatDefensePolicy::default(),
            action_log: Vec::new(),
            error: None,
            updated_at: "2026-11-22T02:20:00Z".into(),
        }
    }

    #[test]
    fn tray_snapshot_maps_three_shield_states_and_bounds_tooltip() {
        let ok = TraySnapshot::from_live(&sample_status(true), false, true);
        assert_eq!(ok.shield_state, ShieldState::Protected);
        assert!(ok.tooltip.contains("sg-sin-wg-001"));
        assert!(ok.tooltip.len() <= 120);
        assert!(ok.pq_daita);
        assert!(ok.dns_shield);
        assert!(ok.autostart_enabled);

        let warn = TraySnapshot::from_live(&sample_status(false), false, false);
        assert_eq!(warn.shield_state, ShieldState::Warning);
        assert!(warn.tooltip.contains("Disconnected"));

        let crit = TraySnapshot::from_live(&sample_status(true), true, true);
        assert_eq!(crit.shield_state, ShieldState::Critical);
        assert!(crit.tooltip.contains("CRITICAL ALERT"));
    }
}
