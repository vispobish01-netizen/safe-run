use crate::diff::{BoundedFile, ChangeKind, ChangeSet, FileChange, RiskLevel, read_bounded_file};
use owo_colors::OwoColorize;
use similar::{ChangeTag, TextDiff};
use std::io::{self, Write};
use std::path::Path;

const MAX_DIFF_BYTES: u64 = 1024 * 1024;

/// Prints a compact, color-coded summary of all mutations in `changeset`.
/// Build/cache artifacts (`is_ignored`) are collapsed into a single footer line
/// so commands like `cargo test` or `npm test` never flood the terminal.
pub fn print_summary(changeset: &ChangeSet) {
    let mut out = io::stdout().lock();
    if changeset.is_empty() {
        let _ = writeln!(out, "{}", "No filesystem changes detected.".dimmed());
        return;
    }

    let visible: Vec<&FileChange> = changeset.changes.iter().filter(|c| !c.is_ignored).collect();
    let ignored_count = changeset.changes.len().saturating_sub(visible.len());

    let (mut added, mut modified, mut deleted, mut high) = (0usize, 0usize, 0usize, 0usize);
    for ch in &visible {
        match ch.kind {
            ChangeKind::Added => added += 1,
            ChangeKind::Modified | ChangeKind::TypeChanged => modified += 1,
            ChangeKind::Deleted => deleted += 1,
        }
        if ch.risk == RiskLevel::High {
            high += 1;
        }
    }

    let risk_tag = if high > 0 {
        format!(" | {}", format!("{high} HIGH RISK").red().bold())
    } else {
        String::new()
    };
    let ignored_tag = if ignored_count > 0 {
        format!(" · {ignored_count} ignored")
    } else {
        String::new()
    };

    let _ = writeln!(
        out,
        "\n{} {}{} ({} {} {}){}",
        "Behavioral Diff:".bold(),
        format!("{} change(s)", visible.len()).cyan(),
        ignored_tag.dimmed(),
        format!("+{added}").green(),
        format!("~{modified}").yellow(),
        format!("-{deleted}").red(),
        risk_tag,
    );

    for change in &visible {
        let suffix = if change.is_dir { "/" } else { "" };
        let clean_path = sanitize_display(&change.rel_path);
        let risk_badge = if change.is_deferred_exec {
            format!(" {}", "[EXEC]".magenta().bold())
        } else {
            match change.risk {
                RiskLevel::High => format!(" {}", "[HIGH]".red().bold()),
                RiskLevel::Medium | RiskLevel::Low => String::new(),
            }
        };
        let res = match change.kind {
            ChangeKind::Added => writeln!(
                out,
                "  {} {}{}{}",
                "+".green().bold(),
                clean_path.green(),
                suffix,
                risk_badge
            ),
            ChangeKind::Modified => writeln!(
                out,
                "  {} {}{}{}",
                "~".yellow().bold(),
                clean_path.yellow(),
                suffix,
                risk_badge
            ),
            ChangeKind::Deleted => writeln!(
                out,
                "  {} {}{}{}",
                "-".red().bold(),
                clean_path.red(),
                suffix,
                risk_badge
            ),
            ChangeKind::TypeChanged => writeln!(
                out,
                "  {} {}{} {}{}",
                "!".magenta().bold(),
                clean_path.magenta(),
                suffix,
                "(type changed)".dimmed(),
                risk_badge
            ),
        };
        if res.is_err() {
            return;
        }
    }

    if ignored_count > 0 {
        let _ = writeln!(
            out,
            "  {}",
            format!("... {ignored_count} ignored build/cache artifact(s) omitted.").dimmed()
        );
    }
}

/// Prints unified line-by-line diffs for modified/added/deleted regular files.
pub fn print_unified_diff(target_dir: &Path, upper_dir: &Path, changeset: &ChangeSet) {
    for change in &changeset.changes {
        if change.is_dir || change.is_ignored {
            continue;
        }
        render_file_diff(target_dir, upper_dir, change);
    }
}

fn sanitize_display(path: &Path) -> String {
    path.to_string_lossy()
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn render_file_diff(target_dir: &Path, upper_dir: &Path, change: &FileChange) {
    let lower_path = target_dir.join(&change.rel_path);
    let upper_path = upper_dir.join(&change.rel_path);
    let mut out = io::stdout().lock();

    if writeln!(
        out,
        "\n{}",
        format!("--- {}", sanitize_display(&change.rel_path)).bold()
    )
    .is_err()
    {
        return;
    }

    match change.kind {
        ChangeKind::Added => match read_bounded_file(&upper_path, MAX_DIFF_BYTES) {
            BoundedFile::Text(new_text) => print_text_diff(&mut out, "", &new_text),
            other => {
                let _ = writeln!(out, "  {}", format!("+ {}", other.describe()).green());
            }
        },
        ChangeKind::Deleted => match read_bounded_file(&lower_path, MAX_DIFF_BYTES) {
            BoundedFile::Text(old_text) => print_text_diff(&mut out, &old_text, ""),
            other => {
                let _ = writeln!(out, "  {}", format!("- {}", other.describe()).red());
            }
        },
        ChangeKind::Modified | ChangeKind::TypeChanged => {
            let old_p = read_bounded_file(&lower_path, MAX_DIFF_BYTES);
            let new_p = read_bounded_file(&upper_path, MAX_DIFF_BYTES);
            match (old_p, new_p) {
                (BoundedFile::Text(old_text), BoundedFile::Text(new_text)) => {
                    print_text_diff(&mut out, &old_text, &new_text);
                }
                (old_other, new_other) => {
                    let _ = writeln!(out, "  - {}", old_other.describe().red());
                    let _ = writeln!(out, "  + {}", new_other.describe().green());
                }
            }
        }
    }
}

fn print_text_diff(out: &mut impl Write, old: &str, new: &str) {
    let diff = TextDiff::from_lines(old, new);
    for hunk in diff.unified_diff().context_radius(3).iter_hunks() {
        if writeln!(out, "{}", hunk.header().cyan()).is_err() {
            return;
        }
        for change in hunk.iter_changes() {
            let res = match change.tag() {
                ChangeTag::Delete => write!(out, "{}{}", "-".red(), change.value().red()),
                ChangeTag::Insert => write!(out, "{}{}", "+".green(), change.value().green()),
                ChangeTag::Equal => write!(out, " {}", change.value()),
            };
            if res.is_err() {
                return;
            }
            if change.missing_newline() && writeln!(out).is_err() {
                return;
            }
        }
    }
}
