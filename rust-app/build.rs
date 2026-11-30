use std::env;
use std::fs;
use std::path::PathBuf;

/// Procedurally renders a 32x32 RGBA matte-carbon tracebox Shield icon (sage protected accent)
/// and encodes it as a standard 32-bit BGRA Windows .ico file so the compiled executable
/// and Start Menu / Desktop shortcuts display a crisp institutional shield without binary assets.
fn generate_tracebox_ico_bytes() -> Vec<u8> {
    let size: u32 = 32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];

    for y in 0..size {
        for x in 0..size {
            let mut acc_r = 0.0f32;
            let mut acc_g = 0.0f32;
            let mut acc_b = 0.0f32;
            let mut acc_a = 0.0f32;

            // 4x4 supersampling for clean anti-aliased edges
            for sy in 0..4 {
                for sx in 0..4 {
                    let fx = (x as f32 + (sx as f32 + 0.5) * 0.25) / size as f32;
                    let fy = (y as f32 + (sy as f32 + 0.5) * 0.25) / size as f32;
                    let (r, g, b, a) = sample_shield(fx, fy);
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

    encode_rgba_as_ico(&rgba, size)
}

fn shield_half_width(fy: f32) -> f32 {
    if !(0.07..=0.94).contains(&fy) {
        return -1.0;
    }
    if fy < 0.17 {
        let t = (fy - 0.07) / 0.10;
        0.10 + t * 0.31
    } else if fy < 0.52 {
        0.41
    } else {
        let t = (fy - 0.52) / 0.42;
        0.41 * (1.0 - t * t).max(0.0)
    }
}

fn sample_shield(fx: f32, fy: f32) -> (f32, f32, f32, f32) {
    let hw = shield_half_width(fy);
    let dx = (fx - 0.5).abs();
    if hw <= 0.0 || dx > hw {
        return (0.0, 0.0, 0.0, 0.0);
    }

    // Distance inside outer edge
    let edge_dist = (hw - dx).min(fy - 0.07).min(0.94 - fy);

    // Outer sage-accented steel rim
    if edge_dist < 0.055 {
        return (0x4A as f32 / 255.0, 0x96 as f32 / 255.0, 0x70 as f32 / 255.0, 1.0);
    }
    // Inner dark hairline bevel
    if edge_dist < 0.095 {
        return (0x22 as f32 / 255.0, 0x26 as f32 / 255.0, 0x2E as f32 / 255.0, 1.0);
    }

    // Checkmark glyph in sage green (#4A9670 -> #62B48A highlight)
    let on_check_left = point_to_segment_dist(fx, fy, 0.34, 0.51, 0.46, 0.64) < 0.055;
    let on_check_right = point_to_segment_dist(fx, fy, 0.46, 0.64, 0.67, 0.39) < 0.055;
    if on_check_left || on_check_right {
        return (0x57 as f32 / 255.0, 0xAE as f32 / 255.0, 0x82 as f32 / 255.0, 1.0);
    }

    // Matte-carbon obsidian body (#0F1115 with subtle vertical shading)
    let shade = if fx < 0.5 { 1.0 } else { 0.88 };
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

fn encode_rgba_as_ico(rgba: &[u8], size: u32) -> Vec<u8> {
    let width = size;
    let height = size;
    let xor_size = width * height * 4;
    let and_row_bytes = ((width + 31) / 32) * 4;
    let and_size = and_row_bytes * height;
    let dib_header_size = 40u32;
    let image_bytes_size = dib_header_size + xor_size + and_size;

    let mut out = Vec::with_capacity((22 + image_bytes_size) as usize);

    // ICONDIR (6 bytes)
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // type = 1 (ICO)
    out.extend_from_slice(&1u16.to_le_bytes()); // count = 1

    // ICONDIRENTRY (16 bytes)
    out.push(if width >= 256 { 0 } else { width as u8 });
    out.push(if height >= 256 { 0 } else { height as u8 });
    out.push(0); // color count
    out.push(0); // reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // planes
    out.extend_from_slice(&32u16.to_le_bytes()); // bit count
    out.extend_from_slice(&image_bytes_size.to_le_bytes());
    out.extend_from_slice(&22u32.to_le_bytes()); // offset to DIB

    // BITMAPINFOHEADER (40 bytes)
    out.extend_from_slice(&dib_header_size.to_le_bytes());
    out.extend_from_slice(&(width as i32).to_le_bytes());
    out.extend_from_slice(&((height * 2) as i32).to_le_bytes()); // XOR + AND height
    out.extend_from_slice(&1u16.to_le_bytes()); // planes
    out.extend_from_slice(&32u16.to_le_bytes()); // bpp
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&xor_size.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    // XOR bitmap data (bottom-up BGRA)
    for y in (0..height).rev() {
        for x in 0..width {
            let idx = ((y * width + x) * 4) as usize;
            out.push(rgba[idx + 2]); // B
            out.push(rgba[idx + 1]); // G
            out.push(rgba[idx]);     // R
            out.push(rgba[idx + 3]); // A
        }
    }

    // AND mask (bottom-up, 1 bit per pixel, 1 = transparent)
    for y in (0..height).rev() {
        let mut row = vec![0u8; and_row_bytes as usize];
        for x in 0..width {
            let idx = ((y * width + x) * 4) as usize;
            if rgba[idx + 3] < 16 {
                row[(x / 8) as usize] |= 1 << (7 - (x % 8));
            }
        }
        out.extend_from_slice(&row);
    }

    out
}

fn main() {
    println!("cargo:rerun-if-changed=../dashboard/dist");
    println!("cargo:rerun-if-changed=build.rs");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let ico_path = out_dir.join("tracebox-shield.ico");
    let ico_bytes = generate_tracebox_ico_bytes();
    if let Err(e) = fs::write(&ico_path, &ico_bytes) {
        println!("cargo:warning=Failed to generate tracebox-shield.ico: {e}");
        return;
    }

    #[cfg(target_os = "windows")]
    {
        let mut res = winres::WindowsResource::new();
        res.set_icon(ico_path.to_str().unwrap_or_default());
        res.set("ProductName", "tracebox v1.0");
        res.set(
            "FileDescription",
            "tracebox v1.0 — Frontier Kernel EDR & Mullvad VPN",
        );
        res.set("LegalCopyright", "tracebox");
        if let Err(e) = res.compile() {
            println!("cargo:warning=winres resource embedding skipped: {e}");
        }
    }
}
