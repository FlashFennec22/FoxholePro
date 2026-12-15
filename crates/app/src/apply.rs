//! Applying a settings change. Changing the resolvers or blocklists changes DNS for everyone on
//! the PC, so it needs an administrator: the change is saved to a file in the user's own app-data
//! folder and handed to `foxholepro.exe apply`, started through UAC. That helper passes it to the
//! service, which checks again that its caller is an elevated administrator.
//!
//! Anything running as this user could also edit that file before the helper reads it, but such
//! a program could just as well click Apply itself: the UAC prompt is what stands between it and
//! the change, and the user sees it either way.

use anyhow::Result;
use foxhole_core::store::ConfigUpdate;

#[cfg(windows)]
pub fn apply(update: ConfigUpdate) -> Result<()> {
    use anyhow::{bail, Context};
    use foxhole_core::{paths, win::shell};
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Outcome {
        ok: bool,
        message: Option<String>,
    }

    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis());
    let file = paths::local_dir().join(format!("apply-{}-{stamp}.json", std::process::id()));
    let result_file = file.with_extension("result.json");
    std::fs::write(&file, serde_json::to_vec(&update)?).context("saving the change")?;

    let exe = std::env::current_exe()?.with_file_name(paths::SERVICE_EXE);
    let run = shell::run_elevated(&exe, &format!("apply {}", shell::quote_arg(&file.to_string_lossy())), false);
    let outcome = std::fs::read(&result_file).ok().and_then(|b| serde_json::from_slice::<Outcome>(&b).ok());
    let _ = std::fs::remove_file(&file);
    let _ = std::fs::remove_file(&result_file);

    let code = match run {
        Ok(code) => code,
        Err(_) => bail!("Administrator permission wasn't given, so nothing was changed."),
    };
    match outcome {
        Some(o) if o.ok => Ok(()),
        Some(o) => bail!(o.message.unwrap_or_else(|| "the change couldn't be applied".into())),
        None if code == 0 => Ok(()),
        None => bail!("the change couldn't be applied (error {code}); see %ProgramData%\\FoxholePro\\foxholepro.log"),
    }
}

/// Development builds talk to `foxholepro run` directly.
#[cfg(not(windows))]
pub fn apply(update: ConfigUpdate) -> Result<()> {
    use foxhole_core::ipc::{self, Request};
    ipc::call(&Request::SetConfig { update: Box::new(update) })?;
    Ok(())
}
