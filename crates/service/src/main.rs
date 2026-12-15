//! `foxholepro.exe`: the Windows service, the command line, and the installer's helper commands.

#[cfg(windows)]
mod datadir;
mod migrate;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod winctl;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use foxhole_core::{
    engine,
    ipc::{self, Request, Response},
    paths, Config,
};
use std::{path::PathBuf, sync::{Arc, Mutex}};
use tokio::sync::Notify;

#[derive(Parser)]
#[command(name = "foxholepro", version, about = "Foxhole Pro: system-wide DNS ad blocker with DNS-over-HTTPS")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    /// Internal: set on the copy started through UAC, so it never tries to elevate again.
    #[arg(long, hide = true, global = true)]
    elevated: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Turn protection on (and restart it, to apply hand edits to config.toml)
    On {
        #[arg(long, hide = true)]
        pause: bool,
        #[arg(long, hide = true)]
        no_app: bool,
    },
    /// Turn protection off and restore the original DNS settings
    Off,
    /// Show whether protection is running, with counters
    Status,
    /// Download all blocklists again now
    Refresh,
    /// Open the uninstaller (restores your DNS settings and removes Foxhole Pro)
    Uninstall,
    /// Run in the foreground for debugging (Ctrl+C to stop)
    Run {
        /// Don't touch Windows' DNS settings; just listen on loopback
        #[arg(long)]
        no_system_dns: bool,
        /// Port to listen on (53 unless testing)
        #[arg(long, default_value_t = 53)]
        port: u16,
    },
    /// Internal (app, through UAC): apply a settings change saved by the app
    #[command(hide = true)]
    Apply { file: PathBuf },
    /// Internal: entry point used by the Windows Service Control Manager
    #[command(hide = true)]
    Service,
    /// Internal (installer): register the service for this exe and start it
    #[command(hide = true)]
    InstallService {
        /// Register it with protection off (manual start), e.g. when upgrading an install that was off
        #[arg(long)]
        off: bool,
    },
    /// Internal (installer): stop the service and the app before an upgrade replaces the files
    #[command(hide = true)]
    PrepareUpgrade,
    /// Internal (uninstaller): restore DNS and remove the service
    #[command(hide = true)]
    UninstallService,
}

fn init_logging(to_file: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if to_file {
        let path = paths::log_path();
        // crude rotation: start fresh once the log passes 5 MB
        if std::fs::metadata(&path).map(|m| m.len() > 5_000_000).unwrap_or(false) {
            let _ = std::fs::remove_file(&path);
        }
        if let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            tracing_subscriber::fmt().with_env_filter(filter).with_ansi(false).with_writer(Mutex::new(f)).init();
            return;
        }
    }
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).init();
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Some(Cmd::Run { no_system_dns, port }) => run_foreground(!no_system_dns, port),
        Some(Cmd::Status) => print_status(),
        Some(Cmd::Refresh) => {
            ipc::call(&Request::RefreshLists { force: true })?;
            println!("Downloading the blocklists again. `foxholepro status` shows when it's done.");
            Ok(())
        }
        other => windows_cmd(other.unwrap_or(Cmd::On { pause: true, no_app: false }), cli.elevated),
    }
}

fn run_foreground(manage_dns: bool, port: u16) -> Result<()> {
    init_logging(false);
    let _ = std::fs::create_dir_all(paths::data_dir());
    let cfg = Config::load_or_create()?;
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async {
        let shutdown = Arc::new(Notify::new());
        let s2 = shutdown.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            s2.notify_one();
        });
        engine::run(cfg, shutdown, manage_dns, engine::Listen { port }, || {}).await
    })
}

fn fmt_num(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn print_status() -> Result<()> {
    #[cfg(windows)]
    {
        use foxhole_core::win::svc::State;
        let state = winctl::status();
        if state != State::Running {
            println!(
                "{}",
                match state {
                    State::Stopped => "OFF (service stopped)",
                    State::Retrying => "OFF (couldn't start; trying again shortly)",
                    State::NotInstalled => "not installed",
                    _ => "starting/stopping",
                }
            );
            return Ok(());
        }
    }
    let Response::Status { status: s } = ipc::call(&Request::Status)? else { anyhow::bail!("unexpected reply from the service") };
    println!("ON (version {})", s.version);
    let pct = (s.blocked * 100).checked_div(s.queries).unwrap_or(0);
    println!("Queries: {}  blocked: {} ({pct}%)  cache hits: {}", fmt_num(s.queries), fmt_num(s.blocked), fmt_num(s.cache_hits));
    println!("Blocked domains: {}  (own rules: {})", fmt_num(s.blocked_domains), fmt_num(s.custom_rules));
    println!("\nResolvers:");
    for r in &s.resolvers {
        let ms = r.avg_ms.map(|m| format!(", {m:.0} ms")).unwrap_or_default();
        println!("  {:<32} {:?}{ms}  ({} queries, {} errors)", r.name, r.state, r.queries, r.errors);
    }
    if s.fallback_queries > 0 {
        println!("  {} queries used the unencrypted fallback", fmt_num(s.fallback_queries));
    }
    println!("\nBlocklists{}:", if s.refreshing { " (updating…)" } else { "" });
    for l in &s.lists {
        let rules = l.rules.map(fmt_num).unwrap_or_else(|| "not downloaded yet".into());
        let state = if l.enabled { "" } else { " [off]" };
        println!("  {:<32} {rules}{state}", l.name);
        if let Some(e) = &l.error {
            println!("      last update failed: {e}");
        }
    }
    Ok(())
}

/// The elevated half of the app's Apply button: hand the change to the running service, or
/// save it directly when the service isn't running.
fn apply_file(file: &std::path::Path) -> Result<()> {
    let meta = std::fs::metadata(file).with_context(|| format!("reading {}", file.display()))?;
    anyhow::ensure!(meta.len() <= ipc::MAX_MESSAGE as u64, "the settings change is too large");
    let update: foxhole_core::store::ConfigUpdate =
        serde_json::from_slice(&std::fs::read(file)?).context("reading the settings change")?;
    match ipc::Client::connect() {
        Ok(mut c) => {
            c.call(&Request::SetConfig { update: Box::new(update) })?.ok()?;
            Ok(())
        }
        Err(e) => {
            #[cfg(windows)]
            if winctl::status() != foxhole_core::win::svc::State::Running {
                datadir::secure()?;
                let mut update = update;
                update.validate()?;
                return foxhole_core::store::apply(&update);
            }
            Err(e)
        }
    }
}

/// Written next to the request for the app to read; the exit code says the same.
fn write_apply_result(file: &std::path::Path, r: &Result<()>) {
    let json = serde_json::json!({
        "ok": r.is_ok(),
        "message": r.as_ref().err().map(|e| format!("{e:#}")),
    });
    let _ = std::fs::write(file.with_extension("result.json"), json.to_string());
}

#[cfg(not(windows))]
fn windows_cmd(cmd: Cmd, _: bool) -> Result<()> {
    if let Cmd::Apply { file } = cmd {
        let r = apply_file(&file);
        write_apply_result(&file, &r);
        return r;
    }
    anyhow::bail!("this command is only available on Windows (use `run --no-system-dns --port 5353` to test elsewhere)")
}

/// Secures the data folder, then starts logging into it. The error is logged too, because this is
/// where someone would look; a planted log file can't do more harm than receive that one message.
#[cfg(windows)]
fn secure_data_dir() -> Result<()> {
    let r = datadir::secure();
    init_logging(true);
    datadir::log_notes();
    if let Err(e) = &r {
        tracing::error!(error = %format!("{e:#}"), "could not secure the data folder");
    }
    r
}

#[cfg(windows)]
fn windows_cmd(cmd: Cmd, elevated: bool) -> Result<()> {
    use foxhole_core::win::shell;

    // If we aren't elevated, hands the job to an elevated copy of ourselves and returns its exit code.
    let elevate = |args: &[&str]| -> Result<Option<u32>> {
        if shell::is_admin() {
            return Ok(None);
        }
        if elevated {
            anyhow::bail!("this needs administrator rights, but the elevated copy didn't get them");
        }
        println!("Requesting administrator permission...");
        // `--elevated` lets the copy detect that elevation didn't actually happen, instead of looping.
        let params = args.iter().copied().chain(["--elevated"]).collect::<Vec<_>>().join(" "); // space-free literals
        shell::run_elevated(&std::env::current_exe()?, &params, true).map(Some)
    };
    fn pause() {
        println!("\nPress Enter to close...");
        let mut s = String::new();
        let _ = std::io::stdin().read_line(&mut s);
    }

    match cmd {
        Cmd::On { pause: p, no_app } => {
            // The elevated copy skips the app; we launch it afterwards un-elevated, as the user.
            let mut args = vec!["on", "--no-app"];
            if p {
                args.push("--pause");
            }
            if let Some(code) = elevate(&args)? {
                if code == 0 {
                    winctl::launch_app();
                }
                std::process::exit(code as i32);
            }
            let r = winctl::turn_on();
            match &r {
                Ok(()) => println!("\nFoxhole Pro is ON. Ads and trackers are now blocked system-wide."),
                Err(e) => println!("\nCould not start Foxhole Pro: {e:#}"),
            }
            if r.is_ok() && !no_app {
                winctl::launch_app();
            }
            if p {
                pause();
            }
            // The error was already shown above; just report it through the exit code.
            if r.is_err() {
                std::process::exit(1);
            }
            Ok(())
        }
        Cmd::Off => {
            if let Some(code) = elevate(&["off"])? {
                std::process::exit(code as i32);
            }
            init_logging(false);
            // Restoring DNS reads dns-state.json, so check the folder first. A failure is no reason
            // to leave the machine's DNS pointed at a stopped resolver.
            let secured = datadir::secure();
            datadir::log_notes();
            if let Err(e) = secured {
                tracing::warn!(error = %format!("{e:#}"), "could not secure the data folder");
            }
            winctl::turn_off()?;
            println!("Foxhole Pro is OFF. Your original DNS settings were restored.");
            Ok(())
        }
        Cmd::Uninstall => winctl::run_uninstaller(),
        Cmd::Apply { file } => {
            anyhow::ensure!(shell::is_admin(), "this command is for the Foxhole Pro app and needs administrator rights");
            init_logging(false);
            let r = apply_file(&file);
            write_apply_result(&file, &r);
            r
        }
        Cmd::Service => {
            // Before the log file or config are touched. Refuse to run on files we can't trust.
            if let Err(e) = secure_data_dir() {
                // The adapters may still point at us from a run that never restored them. The saved
                // originals are in the folder we couldn't secure, so don't read them: just take our
                // addresses off, rather than leave the machine with a resolver that isn't there.
                if let Err(e) = foxhole_core::sysdns::clear_loopback() {
                    tracing::error!(error = %format!("{e:#}"), "could not take Foxhole Pro out of the DNS settings; run `foxholepro off`");
                }
                return Err(e);
            }
            service::dispatch().map_err(Into::into)
        }
        // Run by the (already elevated) installer with no console; details go to foxholepro.log.
        Cmd::InstallService { .. } | Cmd::PrepareUpgrade | Cmd::UninstallService => {
            if !shell::is_admin() {
                init_logging(false);
                anyhow::bail!("this command is for the installer and needs administrator rights");
            }
            let secured = secure_data_dir();
            let r = match cmd {
                // Removal carries on regardless, but never start protection on an unsafe folder.
                Cmd::InstallService { off } => secured.and_then(|()| winctl::install_service(off)),
                Cmd::PrepareUpgrade => winctl::prepare_upgrade(),
                _ => winctl::uninstall_service(),
            };
            if let Err(e) = &r {
                tracing::error!(error = %format!("{e:#}"), "installer step failed");
            }
            r
        }
        Cmd::Run { .. } | Cmd::Status | Cmd::Refresh => unreachable!(),
    }
}
