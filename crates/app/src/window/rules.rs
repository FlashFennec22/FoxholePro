//! The user's own rules, in AdGuard syntax. They beat every blocklist rule.

use super::{
    theme::{self, card, error_text, fmt_num, AMBER},
    App,
};
use eframe::egui::{self, RichText, Ui};
use foxhole_core::rules;

#[derive(Default)]
pub struct State {
    domain: String,
    domain_error: Option<String>,
    /// The text last analysed (by hash), and what was found in it.
    analysis: Option<(u64, Analysis)>,
}

/// Rule count, and the lines (number, text) that aren't usable rules.
type Analysis = (usize, Vec<(usize, String)>);

fn hash(s: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

fn analyse(text: &str) -> Analysis {
    let mut count = 0;
    let mut unknown = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('!') || t.starts_with('#') {
            continue;
        }
        let mut found = 0;
        rules::parse_line(line, &mut |_| found += 1);
        if found == 0 {
            unknown.push((i + 1, t.to_string()));
        }
        count += found;
    }
    (count, unknown)
}

/// Adds `||domain^` (block) or `@@||domain^` (allow) unless that exact rule is there already.
/// The opposite rule for the same domain is removed, so the button does what it says.
pub fn add_rule(text: &mut String, domain: &str, allow: bool) -> Result<(), String> {
    let d = rules::normalize(domain.trim().trim_start_matches("||").trim_end_matches('^')).ok_or_else(|| format!("\"{}\" isn't a domain name", domain.trim()))?;
    let rule = format!("{}||{d}^", if allow { "@@" } else { "" });
    let opposite = format!("{}||{d}^", if allow { "" } else { "@@" });
    let mut lines: Vec<&str> = text.lines().filter(|l| l.trim() != opposite).collect();
    if !lines.iter().any(|l| l.trim() == rule) {
        lines.push(&rule);
    }
    let mut out = lines.join("\n");
    out.push('\n');
    *text = out;
    Ok(())
}

pub fn page(app: &mut App, ui: &mut Ui) {
    theme::page_title(
        ui,
        "My rules",
        "Your own block and allow rules. They take priority over every blocklist, so this is also where to fix a false positive.",
    );
    let Some(draft) = app.draft.as_mut() else { return };

    card(ui, |ui| {
        ui.label(RichText::new("Quick add").strong());
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut app.rules.domain).hint_text("example.com").desired_width(320.0));
            for (label, allow) in [("Block", false), ("Allow", true)] {
                if ui.add_enabled(!app.rules.domain.trim().is_empty(), egui::Button::new(label)).clicked() {
                    match add_rule(&mut draft.custom_rules, &app.rules.domain, allow) {
                        Ok(()) => {
                            app.rules.domain.clear();
                            app.rules.domain_error = None;
                        }
                        Err(e) => app.rules.domain_error = Some(e),
                    }
                }
            }
        });
        theme::weak(ui, "Both apply to the domain and all its subdomains.");
        if let Some(e) = &app.rules.domain_error {
            error_text(ui, e);
        }
    });
    ui.add_space(8.0);

    egui::CollapsingHeader::new("Rule syntax").default_open(false).show(ui, |ui| {
        egui::Grid::new("syntax").num_columns(2).spacing([20.0, 4.0]).show(ui, |ui| {
            for (rule, what) in [
                ("||example.com^", "block example.com and all its subdomains"),
                ("@@||example.com^", "never block example.com or its subdomains"),
                ("|example.com^", "block example.com only, not its subdomains"),
                ("0.0.0.0 example.com", "hosts-file style: block example.com only"),
                ("example.com", "block example.com and its subdomains"),
                ("! a comment", "ignored, as are lines starting with #"),
            ] {
                ui.label(RichText::new(rule).monospace());
                ui.label(what);
                ui.end_row();
            }
        });
        theme::weak(ui, "Within your rules an allow beats a block. Cosmetic rules, regular expressions and modifiers other than $important and $badfilter don't apply at the DNS level and are ignored.");
    });
    ui.add_space(6.0);

    ui.add(
        egui::TextEdit::multiline(&mut draft.custom_rules)
            .code_editor()
            .desired_rows(18)
            .desired_width(f32::INFINITY)
            .hint_text("||ads.example.com^\n@@||safe.example.com^"),
    );

    let h = hash(&draft.custom_rules);
    if app.rules.analysis.as_ref().is_none_or(|(old, ..)| *old != h) {
        let (n, unknown) = analyse(&draft.custom_rules);
        app.rules.analysis = Some((h, (n, unknown)));
    }
    let (_, (n, unknown)) = app.rules.analysis.as_ref().unwrap();
    ui.label(RichText::new(format!("{} rule{}", fmt_num(*n as u64), if *n == 1 { "" } else { "s" })).weak());
    if !unknown.is_empty() {
        ui.label(RichText::new(format!("{} line(s) aren't rules Foxhole Pro can use and will be ignored:", unknown.len())).color(AMBER));
        for (line, text) in unknown.iter().take(8) {
            ui.label(RichText::new(format!("line {line}: {text}")).monospace().small().weak());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_rule_replaces_the_opposite() {
        let mut t = String::from("! mine\n||ads.example^\n");
        add_rule(&mut t, "Ads.Example", true).unwrap();
        assert_eq!(t, "! mine\n@@||ads.example^\n");
        add_rule(&mut t, "||other.example^", false).unwrap();
        add_rule(&mut t, "other.example", false).unwrap();
        assert_eq!(t, "! mine\n@@||ads.example^\n||other.example^\n");
        assert!(add_rule(&mut t, "not a domain", false).is_err());
    }

    #[test]
    fn analysis_flags_unusable_lines() {
        let (n, unknown) = analyse("||a.example^\nexample.com##.ad\n\n! c\n0.0.0.0 b.example c.example\n");
        assert_eq!(n, 3);
        assert_eq!(unknown, vec![(2, "example.com##.ad".to_string())]);
    }
}
