use tao::window::Icon as WindowIcon;
use tray_icon::Icon as TrayIconImage;

/// Live operational posture reflected by the Windows System Tray & Window tracebox Shield icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShieldState {
    /// Mullvad Connected & Healthy (matte obsidian shield + sage #4A9670 checkmark/rim)
    Protected,
    /// Mullvad Disconnected or Elevated Warnings (matte obsidian shield + ochre #C9963A ring)
    Warning,
    /// Active CRITICAL Threat Alert (matte obsidian shield + crimson #D95353 core)
    Critical,
}

/// Procedurally renders a crisp supersampled RGBA matte-carbon tracebox Shield icon.
pub fn render_shield_rgba(state: ShieldState, size: u32) -> Vec<u8> {
    let mut rgba = vec![0u8; (size * size * 4) as usize];

    for y in 0..size {
        for x in 0..size {
            let mut acc_r = 0.0f32;
            let mut acc_g = 0.0f32;
            let mut acc_b = 0.0f32;
            let mut acc_a = 0.0f32;

            // 4x4 supersampling for institutional sharpness across Windows DPI scales
            for sy in 0..4 {
                for sx in 0..4 {
                    let fx = (x as f32 + (sx as f32 + 0.5) * 0.25) / size as f32;
                    let fy = (y as f32 + (sy as f32 + 0.5) * 0.25) / size as f32;
                    let (r, g, b, a) = sample_shield_pixel(state, fx, fy);
                    acc_r += r * a;
                    acc_g += g * a;
                    acc_b += b * a;
                    acc_a += a;
                }
            }

            let alpha = acc_a / 16.0;
            let idx = ((y * size + x) * 4) as usize;
            if alpha > 0.001 {
                rgba[idx] = ((acc_r / acc_a) * 255.0).clamp(0.0, 255.0) as u8;
                rgba[idx + 1] = ((acc_g / acc_a) * 255.0).clamp(0.0, 255.0) as u8;
                rgba[idx + 2] = ((acc_b / acc_a) * 255.0).clamp(0.0, 255.0) as u8;
                rgba[idx + 3] = (alpha * 255.0).clamp(0.0, 255.0) as u8;
            }
        }
    }

    rgba
}

pub fn build_tray_icon(state: ShieldState) -> Result<TrayIconImage, String> {
    let rgba = render_shield_rgba(state, 32);
    TrayIconImage::from_rgba(rgba, 32, 32).map_err(|e| format!("tray icon error: {e}"))
}

pub fn build_window_icon(state: ShieldState) -> Result<WindowIcon, String> {
    let rgba = render_shield_rgba(state, 32);
    WindowIcon::from_rgba(rgba, 32, 32).map_err(|e| format!("window icon error: {e}"))
}

fn shield_half_width(fy: f32) -> f32 {
    if !(0.06..=0.94).contains(&fy) {
        return -1.0;
    }
    if fy < 0.16 {
        let t = (fy - 0.06) / 0.10;
        0.10 + t * 0.32
    } else if fy < 0.52 {
        0.42
    } else {
        let t = (fy - 0.52) / 0.42;
        0.42 * (1.0 - t * t).max(0.0)
    }
}

fn sample_shield_pixel(state: ShieldState, fx: f32, fy: f32) -> (f32, f32, f32, f32) {
    let hw = shield_half_width(fy);
    let dx = (fx - 0.5).abs();
    if hw <= 0.0 || dx > hw {
        return (0.0, 0.0, 0.0, 0.0);
    }

    let edge_dist = (hw - dx).min(fy - 0.06).min(0.94 - fy);

    let (accent_r, accent_g, accent_b, bright_r, bright_g, bright_b) = match state {
        // Sage #4A9670 / highlight #5EB387
        ShieldState::Protected => (
            0x4A as f32 / 255.0,
            0x96 as f32 / 255.0,
            0x70 as f32 / 255.0,
            0x5E as f32 / 255.0,
            0xB3 as f32 / 255.0,
            0x87 as f32 / 255.0,
        ),
        // Ochre #C9963A / highlight #DFAC4D
        ShieldState::Warning => (
            0xC9 as f32 / 255.0,
            0x96 as f32 / 255.0,
            0x3A as f32 / 255.0,
            0xDF as f32 / 255.0,
            0xAC as f32 / 255.0,
            0x4D as f32 / 255.0,
        ),
        // Crimson #D95353 / highlight #EB6A6A
        ShieldState::Critical => (
            0xD9 as f32 / 255.0,
            0x53 as f32 / 255.0,
            0x53 as f32 / 255.0,
            0xEB as f32 / 255.0,
            0x6A as f32 / 255.0,
            0x6A as f32 / 255.0,
        ),
    };

    // Crisp accent outer rim
    if edge_dist < 0.060 {
        return (accent_r, accent_g, accent_b, 1.0);
    }

    // Hairline obsidian steel inner border (#22262E)
    if edge_dist < 0.095 {
        return (
            0x22 as f32 / 255.0,
            0x26 as f32 / 255.0,
            0x2E as f32 / 255.0,
            1.0,
        );
    }

    // Distinct central glyph per live security posture
    match state {
        ShieldState::Protected => {
            // Precision sage checkmark
            let left_leg = point_to_segment_dist(fx, fy, 0.33, 0.50, 0.45, 0.63) < 0.056;
            let right_leg = point_to_segment_dist(fx, fy, 0.45, 0.63, 0.68, 0.37) < 0.056;
            if left_leg || right_leg {
                return (bright_r, bright_g, bright_b, 1.0);
            }
        }
        ShieldState::Warning => {
            // Ochre ring + central caution indicator
            let dist = ((fx - 0.5).powi(2) + (fy - 0.48).powi(2)).sqrt();
            if (0.145..=0.205).contains(&dist) {
                return (bright_r, bright_g, bright_b, 1.0);
            }
            let bar = (fx - 0.5).abs() < 0.036 && (0.39..=0.51).contains(&fy);
            let dot = ((fx - 0.5).powi(2) + (fy - 0.565).powi(2)).sqrt() < 0.036;
            if bar || dot {
                return (bright_r, bright_g, bright_b, 1.0);
            }
        }
        ShieldState::Critical => {
            // Crimson solid tactical diamond core
            let manhattan = (fx - 0.5).abs() + (fy - 0.48).abs();
            if manhattan < 0.21 {
                if manhattan < 0.09 {
                    return (bright_r, bright_g, bright_b, 1.0);
                }
                return (accent_r, accent_g, accent_b, 1.0);
            }
        }
    }

    // Matte-carbon shield interior (#111317 left facet / #0C0E11 right facet)
    let shade = if fx < 0.5 { 1.0 } else { 0.84 };
    (
        (0x11 as f32 / 255.0) * shade,
        (0x13 as f32 / 255.0) * shade,
        (0x17 as f32 / 255.0) * shade,
        1.0,
    )
}

fn point_to_segment_dist(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let abx = bx - ax;
    let aby = by - ay;
    let apx = px - ax;
    let apy = py - ay;
    let ab_len_sq = abx * abx + aby * aby;
    let t = if ab_len_sq > 0.0 {
        ((apx * abx + apy * aby) / ab_len_sq).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let cx = ax + t * abx;
    let cy = ay + t * aby;
    ((px - cx).powi(2) + (py - cy).powi(2)).sqrt()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_distinct_32x32_shield_states() {
        let protected = render_shield_rgba(ShieldState::Protected, 32);
        let warning = render_shield_rgba(ShieldState::Warning, 32);
        let critical = render_shield_rgba(ShieldState::Critical, 32);

        assert_eq!(protected.len(), 32 * 32 * 4);
        assert_eq!(warning.len(), 32 * 32 * 4);
        assert_eq!(critical.len(), 32 * 32 * 4);

        // Top-left corner outside shield should be fully transparent
        assert_eq!(protected[3], 0);
        // Center pixel inside shield should be opaque
        let center_idx = ((16 * 32 + 16) * 4) as usize;
        assert_eq!(protected[center_idx + 3], 255);
        assert_eq!(critical[center_idx + 3], 255);

        // All three icons must differ visually
        assert_ne!(protected, warning);
        assert_ne!(protected, critical);
        assert_ne!(warning, critical);

        // Critical center core must be predominantly red (#D95353 / #EB6A6A)
        assert!(critical[center_idx] > 180);
        assert!(critical[center_idx] > critical[center_idx + 1] + 80);
    }
}
