//! Foxhole Pro's resolver engine, shared by the service (`foxholepro.exe`) and the app
//! (`foxholepro-app.exe`).
//!
//! Everything except `sysdns` and `win` also builds and runs off Windows, for development and
//! tests: `foxholepro run --no-system-dns --port 5353`.

pub mod bootstrap;
pub mod cache;
pub mod config;
pub mod dns;
pub mod engine;
pub mod ipc;
pub mod lists;
pub mod paths;
pub mod presets;
pub mod querylog;
pub mod rules;
pub mod stamp;
pub mod store;
pub mod sysdns;
pub mod upstream;
pub mod wire;
#[cfg(windows)]
pub mod win;

pub use config::Config;
