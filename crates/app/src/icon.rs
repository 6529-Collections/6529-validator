//! The tray or menu-bar icon: 6529's logo (`packaging/icons/6529.ico`, the
//! images `icons.py` draws) with a small mark for today's state in the
//! lower right corner.
//!
//! The marks follow the page's colours (node-ui `app.css`: green holds,
//! rose only when you must act, grey waits; no amber anywhere): a hollow
//! ring for stopped, and two bars, the pause sign, for paused (a tester:
//! the two looked the same).

use crate::state::Dot;

/// The logo, as the release's programs carry it.
pub const ICO: &[u8] = include_bytes!("../../../packaging/icons/6529.ico");

/// The sizes `6529.ico` holds as plain bitmaps (the larger are PNG).
pub const SIZES: [u32; 5] = [16, 24, 32, 48, 64];

/// Green: holds (node-ui's `--holds`).
const GREEN: [u8; 3] = [0x3c, 0xcb, 0x7f];
/// Rose: you must act (`--fails`).
const ROSE: [u8; 3] = [0xf9, 0x70, 0x66];
/// Grey: waiting (`--ink-3`).
const GREY: [u8; 3] = [0x93, 0x93, 0x9f];
/// The ring of stopped and the bars of paused (`--ink-2`).
const RING: [u8; 3] = [0xce, 0xcf, 0xd4];

/// RGBA pixels, row by row from the top.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    /// Width and height.
    pub size: u32,
    /// `size * size * 4` bytes.
    pub rgba: Vec<u8>,
}

/// The logo at `size` (one of [`SIZES`]), from the `.ico`'s bitmap.
///
/// # Errors
///
/// Not in the `.ico`, or not a 32-bit bitmap.
pub fn logo(size: u32) -> Result<Image, String> {
    let u16_at = |at: usize| ICO.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |at: usize| ICO.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let count = u16_at(4).ok_or("not an icon")?;
    for n in 0..usize::from(count) {
        let e = 6 + 16 * n;
        let w = u32::from(*ICO.get(e).ok_or("short directory")?);
        let w = if w == 0 { 256 } else { w };
        if w != size {
            continue;
        }
        let at = u32_at(e + 12).ok_or("short directory")? as usize;
        let dib = ICO.get(at..).ok_or("past the end")?;
        if dib.starts_with(b"\x89PNG") {
            return Err(format!("the {size} pixel image is a PNG"));
        }
        let hsize = u32::from_le_bytes(dib.get(0..4).ok_or("short bitmap")?.try_into().map_err(|_| "header")?);
        let bpp = u16::from_le_bytes(dib.get(14..16).ok_or("short bitmap")?.try_into().map_err(|_| "header")?);
        if bpp != 32 {
            return Err(format!("the {size} pixel image has {bpp} bits per pixel, not 32"));
        }
        let row = size as usize * 4;
        let pixels = dib.get(hsize as usize..hsize as usize + row * size as usize).ok_or("short pixels")?;
        let mut rgba = Vec::with_capacity(row * size as usize);
        // Bottom-up BGRA rows.
        for y in (0..size as usize).rev() {
            for px in pixels[y * row..(y + 1) * row].chunks_exact(4) {
                rgba.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
            }
        }
        return Ok(Image { size, rgba });
    }
    Err(format!("6529.ico has no {size} pixel image"))
}

/// The size to draw for an icon shown at `want` pixels: the smallest of
/// [`SIZES`] at least that big, so the logo's bars stay whole pixels.
pub fn size_for(want: u32) -> u32 {
    SIZES.iter().copied().find(|s| *s >= want).unwrap_or(64)
}

/// The logo at `size` with `dot`'s mark.
///
/// # Errors
///
/// As [`logo`].
pub fn with_dot(size: u32, dot: Dot) -> Result<Image, String> {
    let mut img = logo(size)?;
    let s = size as f32;
    // A mark of 7/16 of the icon, in the lower right corner, with a dark
    // outline that keeps it apart from the logo and from any taskbar.
    let r = s * 7.0 / 32.0;
    let (cx, cy) = (s - r, s - r);
    let outline = (s / 16.0).max(1.0);
    for y in 0..size {
        for x in 0..size {
            let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
            let d = ((px - cx).powi(2) + (py - cy).powi(2)).sqrt();
            let i = ((y * size + x) * 4) as usize;
            // Coverage, smoothed over one pixel at each edge.
            let cover = |edge: f32| (edge - d + 0.5).clamp(0.0, 1.0);
            let outer = cover(r);
            if outer <= 0.0 {
                continue;
            }
            let inner = cover(r - outline);
            let fill = match dot {
                Dot::Paused => {
                    // A dark disc with two light bars.
                    blend(&mut img.rgba[i..i + 4], [0, 0, 0], outer);
                    let (w, gap, h) = (s * 2.5 / 32.0, s * 2.0 / 32.0, s * 6.0 / 32.0);
                    let span = |a: f32, b: f32, at: f32| ((at + 1.0).min(b) - at.max(a)).clamp(0.0, 1.0);
                    let (x0, y0) = (x as f32, y as f32);
                    let rows = span(cy - h / 2.0, cy + h / 2.0, y0);
                    let left = span(cx - gap / 2.0 - w, cx - gap / 2.0, x0);
                    let right = span(cx + gap / 2.0, cx + gap / 2.0 + w, x0);
                    blend(&mut img.rgba[i..i + 4], RING, rows * (left + right) * inner);
                    continue;
                }
                Dot::Off => {
                    // A ring: the outline, a light band, a dark centre.
                    let band = cover(r - outline) - cover(r - outline - (s / 10.0).max(1.5));
                    blend(&mut img.rgba[i..i + 4], [0, 0, 0], outer);
                    blend(&mut img.rgba[i..i + 4], RING, band);
                    continue;
                }
                Dot::Signed => GREEN,
                Dot::Attention => ROSE,
                Dot::Waiting => GREY,
            };
            blend(&mut img.rgba[i..i + 4], [0, 0, 0], outer);
            blend(&mut img.rgba[i..i + 4], fill, inner);
        }
    }
    Ok(img)
}

/// `colour` over the pixel at `alpha`.
fn blend(px: &mut [u8], colour: [u8; 3], alpha: f32) {
    if alpha <= 0.0 {
        return;
    }
    let a0 = f32::from(px[3]) / 255.0;
    let out_a = alpha + a0 * (1.0 - alpha);
    for c in 0..3 {
        let under = f32::from(px[c]) * a0 * (1.0 - alpha);
        px[c] = ((f32::from(colour[c]) * alpha + under) / out_a.max(f32::EPSILON)).round() as u8;
    }
    px[3] = (out_a * 255.0).round() as u8;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn px(img: &Image, x: u32, y: u32) -> [u8; 4] {
        let i = ((y * img.size + x) * 4) as usize;
        img.rgba[i..i + 4].try_into().unwrap()
    }

    #[test]
    fn the_logo_reads_from_the_releases_icon() {
        for s in SIZES {
            let img = logo(s).unwrap();
            assert_eq!(img.rgba.len(), (s * s * 4) as usize);
            // The black square: an opaque black corner.
            assert_eq!(px(&img, 0, 0), [0, 0, 0, 255], "{s}");
            // The white mark: some light pixels.
            assert!(img.rgba.chunks_exact(4).any(|p| p[0] > 150 && p[1] > 150 && p[2] > 150), "{s}");
        }
        assert!(logo(128).is_err(), "PNG images are not read here");
        assert!(logo(20).is_err());
    }

    #[test]
    fn sizes() {
        assert_eq!(size_for(16), 16);
        assert_eq!(size_for(20), 24);
        assert_eq!(size_for(32), 32);
        assert_eq!(size_for(40), 48);
        assert_eq!(size_for(200), 64);
    }

    #[test]
    fn each_state_has_its_mark() {
        for s in [16, 32, 64] {
            // The pixel at the mark's centre.
            let c = (s as f32 - s as f32 * 7.0 / 32.0 - 0.5).floor() as u32;
            let centre = |d| px(&with_dot(s, d).unwrap(), c, c);
            assert_eq!(centre(Dot::Signed)[..3], GREEN, "{s}");
            assert_eq!(centre(Dot::Attention)[..3], ROSE, "{s}");
            assert_eq!(centre(Dot::Waiting)[..3], GREY, "{s}");
            // Hollow: the centre stays dark.
            assert_eq!(centre(Dot::Off)[..3], [0, 0, 0], "{s}");
            // Paused: the gap between its bars dark too, but a bar light,
            // and the ring's band dark above the bars.
            assert_eq!(centre(Dot::Paused)[..3], [0, 0, 0], "{s}");
            let sf = s as f32;
            let (cx, cy) = (sf - sf * 7.0 / 32.0, sf - sf * 7.0 / 32.0);
            let bar = ((cx + sf * 2.25 / 32.0).floor() as u32, cy.floor() as u32);
            let above = (cx.floor() as u32, (cy - sf * 4.0 / 32.0).floor() as u32);
            if s >= 32 {
                assert_eq!(px(&with_dot(s, Dot::Paused).unwrap(), bar.0, bar.1)[..3], RING, "{s}");
                assert_eq!(px(&with_dot(s, Dot::Paused).unwrap(), above.0, above.1)[..3], [0, 0, 0], "{s}");
                assert_ne!(px(&with_dot(s, Dot::Off).unwrap(), above.0, above.1)[..3], [0, 0, 0], "{s}");
            }
            // The logo's top left is untouched.
            assert_eq!(px(&with_dot(s, Dot::Signed).unwrap(), 1, 1), px(&logo(s).unwrap(), 1, 1));
        }
        assert_ne!(with_dot(32, Dot::Signed).unwrap(), with_dot(32, Dot::Waiting).unwrap());
        for s in [16, 24, 32, 64] {
            assert_ne!(with_dot(s, Dot::Paused).unwrap(), with_dot(s, Dot::Off).unwrap(), "{s}");
        }
    }
}
