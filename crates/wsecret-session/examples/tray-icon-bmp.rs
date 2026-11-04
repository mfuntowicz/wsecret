//! Write the tray icon as a 24-bit BMP so a human can look at it.
//!
//! The notification area cannot be screenshotted by this harness, and an icon
//! that renders as a blob (or upside down) would only be noticed by the user.
//! This example composites the same raster the tray installs over the dark and
//! light taskbar colours, side by side, and writes a plain BMP (no deps):
//!
//! ```text
//! cargo run -p wsecret-session --example tray-icon-bmp -- target/tray-icon.bmp
//! ```

use std::io::Write;

use wsecret_ops::tray_icon::{self, Taskbar};

fn main() -> std::io::Result<()> {
    let path = std::env::args().nth(1).unwrap_or_else(|| {
        std::env::temp_dir()
            .join("tray-icon.bmp")
            .to_string_lossy()
            .into_owned()
    });
    let side = tray_icon::SIDE;
    let width = side * 2 + 8;
    let height = side + 8;
    // Two 32 px icons side by side on their own taskbar colour, with a margin.
    let mut rgb = vec![0u8; width * height * 3];
    for pixel in rgb.chunks_mut(3) {
        pixel.copy_from_slice(&[0x40, 0x40, 0x40]);
    }
    for (index, taskbar) in [Taskbar::Dark, Taskbar::Light].into_iter().enumerate() {
        let background: [u8; 3] = match taskbar {
            Taskbar::Dark => [0x20, 0x20, 0x20],
            Taskbar::Light => [0xF3, 0xF3, 0xF3],
        };
        let origin_x = 4 + index * side;
        let origin_y = 4;
        // Paint the taskbar background behind this icon.
        for y in 0..side {
            for x in 0..side {
                let at = ((origin_y + y) * width + origin_x + x) * 3;
                rgb[at..at + 3].copy_from_slice(&background);
            }
        }
        let pixels = tray_icon::padlock(taskbar);
        for y in 0..side {
            for x in 0..side {
                let alpha = pixels[(y * side + x) * 4 + 3] as u32;
                if alpha == 0 {
                    continue;
                }
                let at = ((origin_y + y) * width + origin_x + x) * 3;
                let source = (y * side + x) * 4;
                for channel in 0..3 {
                    let ink = pixels[source + channel] as u32;
                    let under = rgb[at + channel] as u32;
                    rgb[at + channel] = ((ink * alpha + under * (255 - alpha)) / 255) as u8;
                }
            }
        }
    }
    // BMP rows are bottom-up, 4-byte aligned.
    let stride = width * 3;
    let mut file = Vec::new();
    let header_size = 14 + 40;
    file.extend_from_slice(b"BM");
    file.extend_from_slice(&((header_size + rgb.len()) as u32).to_le_bytes());
    file.extend_from_slice(&[0, 0, 0, 0]);
    file.extend_from_slice(&(header_size as u32).to_le_bytes());
    file.extend_from_slice(&40u32.to_le_bytes());
    file.extend_from_slice(&(width as i32).to_le_bytes());
    file.extend_from_slice(&(height as i32).to_le_bytes());
    file.extend_from_slice(&1u16.to_le_bytes());
    file.extend_from_slice(&24u16.to_le_bytes());
    file.extend_from_slice(&0u32.to_le_bytes());
    file.extend_from_slice(&(rgb.len() as u32).to_le_bytes());
    file.extend_from_slice(&[0u8; 16]);
    for row in (0..height).rev() {
        let start = row * stride;
        for x in 0..width {
            let at = start + x * 3;
            file.extend_from_slice(&[rgb[at + 2], rgb[at + 1], rgb[at]]);
        }
    }
    let mut out = std::fs::File::create(&path)?;
    out.write_all(&file)?;
    println!("wrote {path} ({width}x{height})");
    Ok(())
}
