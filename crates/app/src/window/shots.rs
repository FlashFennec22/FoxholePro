//! Debug builds only: with FOXHOLEPRO_SCREENSHOTS=<folder>, step through every page, save a
//! screenshot of each as <folder>/<page>.ppm, then quit. For checking layout changes.

use super::Tab;
use eframe::egui;
use std::sync::{Arc, Mutex};

pub struct Shooter {
    dir: std::path::PathBuf,
    pending: Vec<Tab>,
    frames: u32,
    requested: bool,
    taken: Arc<Mutex<Option<Arc<egui::ColorImage>>>>,
}

impl Shooter {
    pub fn from_env() -> Option<Self> {
        let dir = std::env::var_os("FOXHOLEPRO_SCREENSHOTS")?;
        let mut pending = Tab::ALL.to_vec();
        pending.reverse();
        Some(Self { dir: dir.into(), pending, frames: 0, requested: false, taken: Arc::default() })
    }

    /// Returns the tab to show, or None when done (then the window closes).
    pub fn step(&mut self, ctx: &egui::Context) -> Option<Tab> {
        let tab = *self.pending.last()?;
        let shot = self.taken.lock().unwrap().take();
        if let Some(img) = shot {
            let mut ppm = format!("P6 {} {} 255\n", img.width(), img.height()).into_bytes();
            for p in &img.pixels {
                ppm.extend_from_slice(&[p.r(), p.g(), p.b()]);
            }
            let _ = std::fs::write(self.dir.join(format!("{tab:?}.ppm").to_lowercase()), ppm);
            self.pending.pop();
            self.frames = 0;
            self.requested = false;
            if self.pending.is_empty() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return None;
            }
            return self.pending.last().copied();
        }
        self.frames += 1;
        // Let data arrive and layout settle before taking the picture.
        if self.frames > 90 && !self.requested {
            self.requested = true;
            let slot = self.taken.clone();
            let c = ctx.clone();
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::ScreenshotCallback::new(move |img| {
                *slot.lock().unwrap() = Some(img);
                c.request_repaint();
            })));
        }
        ctx.request_repaint();
        Some(tab)
    }
}
