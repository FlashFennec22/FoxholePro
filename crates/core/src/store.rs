//! Saving a settings change from the app: config.toml, the user's own rules, and the content of
//! imported lists. The service does this when it is running; the elevated `apply` helper does it
//! directly when it isn't. Either way it runs with administrator rights, after validation.

use crate::{
    config::{write_atomic, Config, MAX_CUSTOM_RULES_BYTES, MAX_LIST_BYTES},
    paths, rules,
};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Everything the app can change in one go.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigUpdate {
    pub config: Config,
    /// The full text of the user's own rules (AdGuard syntax).
    pub custom_rules: String,
    /// Content for imported lists that are new or were re-imported.
    #[serde(default)]
    pub uploads: Vec<Upload>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Upload {
    pub id: String,
    pub content: String,
}

impl ConfigUpdate {
    /// Checks the update and tidies the config. Call before `apply`.
    pub fn validate(&mut self) -> Result<()> {
        self.config.normalize();
        self.config.validate()?;
        ensure!(
            self.custom_rules.len() <= MAX_CUSTOM_RULES_BYTES,
            "your own rules are longer than {} MB",
            MAX_CUSTOM_RULES_BYTES / (1024 * 1024)
        );
        let mut seen = HashSet::new();
        for u in &self.uploads {
            let Some(list) = self.config.lists.iter().find(|l| l.id == u.id) else {
                bail!("imported content for a list that isn't configured ({})", u.id);
            };
            ensure!(list.is_imported(), "\"{}\" is downloaded from a URL, so it can't be imported", list.name);
            ensure!(seen.insert(u.id.as_str()), "\"{}\" was imported twice", list.name);
            ensure!(u.content.len() <= MAX_LIST_BYTES, "\"{}\" is larger than {} MB", list.name, MAX_LIST_BYTES / (1024 * 1024));
            ensure!(rules::has_rules(&u.content), "\"{}\" contains no rules Foxhole Pro can use", list.name);
        }
        for l in self.config.lists.iter().filter(|l| l.is_imported()) {
            ensure!(
                seen.contains(l.id.as_str()) || paths::list_path(&l.id).exists(),
                "the imported list \"{}\" has no content; import its file again",
                l.name
            );
        }
        Ok(())
    }
}

pub fn load_custom_rules() -> String {
    std::fs::read_to_string(paths::custom_rules_path()).unwrap_or_default()
}

/// Writes a validated update to disk, and removes the files of lists that were deleted.
pub fn apply(u: &ConfigUpdate) -> Result<()> {
    for up in &u.uploads {
        write_atomic(&paths::list_path(&up.id), up.content.as_bytes()).context("saving an imported list")?;
    }
    write_atomic(&paths::custom_rules_path(), u.custom_rules.as_bytes()).context("saving your own rules")?;
    u.config.save().context("saving the settings")?;
    remove_orphans(&u.config);
    Ok(())
}

/// Cached copies of lists no longer configured.
fn remove_orphans(cfg: &Config) {
    let keep: HashSet<String> = cfg.lists.iter().map(|l| format!("{}.txt", l.id)).collect();
    let Ok(dir) = std::fs::read_dir(paths::lists_dir()) else { return };
    for entry in dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".txt") && !keep.contains(&name) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}
