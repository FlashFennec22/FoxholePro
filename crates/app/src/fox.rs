//! The fox head, drawn at runtime (no image files): the tray icon, the window icon and the logo.
#![cfg_attr(not(windows), allow(dead_code))]

pub const GREEN: [u8; 3] = [46, 160, 67];
pub const GREY: [u8; 3] = [128, 128, 128];
pub const AMBER: [u8; 3] = [230, 160, 30];
pub const RED: [u8; 3] = [200, 60, 60];
/// The brand colour, used for the window icon and logo.
pub const ORANGE: [u8; 3] = [232, 115, 44];

// Fox head, drawn at runtime (no asset files). Shapes are in a unit square, y pointing down,
// and symmetric about x = 0.5; the eye is given for the left side and mirrored.
const FOX_HEAD: &[(f32, f32)] = &[
    (0.05, 0.02), (0.36, 0.28), (0.64, 0.28), (0.95, 0.02), // ear tips and the top of the head
    (0.91, 0.44), (1.00, 0.62), (0.60, 0.88), (0.50, 0.98), // right cheek, snout
    (0.40, 0.88), (0.00, 0.62), (0.09, 0.44), // left cheek
];
/// Light cheeks and chin.
const FOX_MUZZLE: &[(f32, f32)] = &[(0.00, 0.62), (0.30, 0.63), (0.50, 0.74), (0.70, 0.63), (1.00, 0.62), (0.50, 0.98)];
/// The tip of the snout keeps the head colour, inside the muzzle.
const FOX_NOSE: &[(f32, f32)] = &[(0.40, 0.86), (0.60, 0.86), (0.50, 0.98)];
/// Cut out (transparent), so the eyes work on light and dark taskbars alike.
const FOX_EYE: &[(f32, f32)] = &[(0.22, 0.45), (0.43, 0.52), (0.35, 0.58)];
/// A sleepy, closed eye: a thin downward curve.
const FOX_EYE_SHUT: &[(f32, f32)] = &[(0.22, 0.50), (0.33, 0.55), (0.43, 0.50), (0.43, 0.555), (0.33, 0.605), (0.22, 0.555)];

/// Even-odd point-in-polygon test.
fn inside(poly: &[(f32, f32)], x: f32, y: f32) -> bool {
    let mut hit = false;
    let mut j = poly.len() - 1;
    for i in 0..poly.len() {
        let ((xi, yi), (xj, yj)) = (poly[i], poly[j]);
        if (yi > y) != (yj > y) && x < (xj - xi) * (y - yi) / (yj - yi) + xi {
            hit = !hit;
        }
        j = i;
    }
    hit
}

/// `n`×`n` RGBA pixels (straight alpha), 4×4 samples per pixel for smooth edges.
pub fn fox_rgba(n: u32, rgb: [u8; 3], muzzle: [u8; 3], eyes_open: bool) -> Vec<u8> {
    const SS: u32 = 4;
    let eye = if eyes_open { FOX_EYE } else { FOX_EYE_SHUT };
    let mut px = Vec::with_capacity((n * n * 4) as usize);
    for py in 0..n {
        for pxl in 0..n {
            let (mut sum, mut hits) = ([0u32; 3], 0u32);
            for sy in 0..SS {
                for sx in 0..SS {
                    let x = (pxl as f32 + (sx as f32 + 0.5) / SS as f32) / n as f32;
                    let y = (py as f32 + (sy as f32 + 0.5) / SS as f32) / n as f32;
                    if !inside(FOX_HEAD, x, y) || inside(eye, x, y) || inside(eye, 1.0 - x, y) {
                        continue;
                    }
                    let light = inside(FOX_MUZZLE, x, y) && !inside(FOX_NOSE, x, y);
                    let c = if light { muzzle } else { rgb };
                    for k in 0..3 {
                        sum[k] += c[k] as u32;
                    }
                    hits += 1;
                }
            }
            let a = (hits * 255 / (SS * SS)) as u8;
            let c = |k: usize| sum[k].checked_div(hits).unwrap_or(0) as u8;
            px.extend_from_slice(&[c(0), c(1), c(2), a]);
        }
    }
    px
}

/// `rgb` mixed `t` of the way to white.
pub fn tint(rgb: [u8; 3], t: f32) -> [u8; 3] {
    rgb.map(|c| (c as f32 + (255.0 - c as f32) * t) as u8)
}
