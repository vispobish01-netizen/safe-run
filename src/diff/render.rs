use crate::diff::{ChangeKind, ChangeSet, FileChange, RiskLevel};
use owo_colors::OwoColorize;
use similar::{ChangeTag, TextDiff};
use std::fs;
use std::path::Path;

const MAX_DIFF_BYTES: u64 = 1024 * 1024; // 1 MiB cap for inline text diff

/// Prints a compact, color-coded summary of all mutations in `changeset`.
pub fn print_summary(changeset: &ChangeSet) {
    if changeset.is_empty() {
        println!("{}", "No filesystem changes detected.".dimmed());
        return;
    }

    let (added, modified, deleted) = changeset.counts();
    let high = changeset.high_risk_count();
    let risk_tag = if high > 0 {
        format!(" | {}", format!("{high} HIGH RISK").red().bold())
    } else {
        String::new()
    };

    println!(
        "\n{} {} ({} {} {}){}",
        "Behavioral Diff:".bold(),
        format!("{} change(s)", changeset.changes.len()).cyan(),
        format!("+{added}").green(),
        format!("~{modified}").yellow(),
        format!("-{deleted}").red(),
        risk_tag,
    );

    for change in &changeset.changes {
        let suffix = if change.is_dir { "/" } else { "" };
        let risk_badge = match change.risk {
            RiskLevel::High => format!(" {}", "[HIGH]".red().bold()),
            RiskLevel::Medium | RiskLevel::Low => String::new(),
        };
        match change.kind {
            ChangeKind::Added => {
                println!(
                    "  {} {}{}{}",
                    "+".green().bold(),
                    change.rel_path.display().green(),
                    suffix,
                    risk_badge
                );
            }
            ChangeKind::Modified => {
                println!(
                    "  {} {}{}{}",
                    "~".yellow().bold(),
                    change.rel_path.display().yellow(),
                    suffix,
                    risk_badge
                );
            }
            ChangeKind::Deleted => {
                println!(
                    "  {} {}{}{}",
                    "-".red().bold(),
                    change.rel_path.display().red(),
                    suffix,
                    risk_badge
                );
            }
            ChangeKind::TypeChanged => {
                println!(
                    "  {} {}{} {}{}",
                    "!".magenta().bold(),
                    change.rel_path.display().magenta(),
                    suffix,
                    "(type changed)".dimmed(),
                    risk_badge
                );
            }
        }
    }
}

/// Prints unified line-by-line diffs for modified/added/deleted regular files.
pub fn print_unified_diff(target_dir: &Path, upper_dir: &Path, changeset: &ChangeSet) {
    for change in &changeset.changes {
        if change.is_dir {
            continue;
        }
        render_file_diff(target_dir, upper_dir, change);
    }
}

fn render_file_diff(target_dir: &Path, upper_dir: &Path, change: &FileChange) {
    let lower_path = target_dir.join(&change.rel_path);
    let upper_path = upper_dir.join(&change.rel_path);

    println!("\n{}", format!("--- {}", change.rel_path.display()).bold());

    match change.kind {
        ChangeKind::Added => match read_text_preview(&upper_path) {
            Preview::Text(new_text) => print_text_diff("", &new_text),
            Preview::Symlink(dst) => {
                println!("  {}", format!("+ symlink -> {}", dst.display()).green())
            }
            Preview::Binary(size) => {
                println!("  {}", format!("+ <binary file, {size} bytes>").green())
            }
            Preview::TooLarge(size) => {
                println!("  {}", format!("+ <large file, {size} bytes>").green())
            }
            Preview::Unavailable => {}
        },
        ChangeKind::Deleted => match read_text_preview(&lower_path) {
            Preview::Text(old_text) => print_text_diff(&old_text, ""),
            Preview::Symlink(dst) => {
                println!("  {}", format!("- symlink -> {}", dst.display()).red())
            }
            Preview::Binary(size) => {
                println!("  {}", format!("- <binary file, {size} bytes>").red())
            }
            Preview::TooLarge(size) => {
                println!("  {}", format!("- <large file, {size} bytes>").red())
            }
            Preview::Unavailable => {}
        },
        ChangeKind::Modified | ChangeKind::TypeChanged => {
            let old_p = read_text_preview(&lower_path);
            let new_p = read_text_preview(&upper_path);
            match (old_p, new_p) {
                (Preview::Text(old_text), Preview::Text(new_text)) => {
                    print_text_diff(&old_text, &new_text);
                }
                (old_other, new_other) => {
                    println!("  - {}", old_other.describe().red());
                    println!("  + {}", new_other.describe().green());
                }
            }
        }
    }
}

fn print_text_diff(old: &str, new: &str) {
    let diff = TextDiff::from_lines(old, new);
    for hunk in diff.unified_diff().context_radius(3).iter_hunks() {
        println!("{}", hunk.header().cyan());
        for change in hunk.iter_changes() {
            match change.tag() {
                ChangeTag::Delete => print!("{}{}", "-".red(), change.value().red()),
                ChangeTag::Insert => print!("{}{}", "+".green(), change.value().green()),
                ChangeTag::Equal => print!(" {}", change.value()),
            }
            if change.missing_newline() {
                println!();
            }
        }
    }
}

enum Preview {
    Text(String),
    Symlink(std::path::PathBuf),
    Binary(u64),
    TooLarge(u64),
    Unavailable,
}

impl Preview {
    fn describe(&self) -> String {
        match self {
            Preview::Text(s) => format!("<text, {} bytes>", s.len()),
            Preview::Symlink(p) => format!("symlink -> {}", p.display()),
            Preview::Binary(n) => format!("<binary file, {n} bytes>"),
            Preview::TooLarge(n) => format!("<large file, {n} bytes>"),
            Preview::Unavailable => "<unavailable>".into(),
        }
    }
}

fn read_text_preview(path: &Path) -> Preview {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Preview::Unavailable;
    };
    if meta.file_type().is_symlink() {
        return fs::read_link(path)
            .map(Preview::Symlink)
            .unwrap_or(Preview::Unavailable);
    }
    if !meta.is_file() {
        return Preview::Unavailable;
    }
    if meta.len() > MAX_DIFF_BYTES {
        return Preview::TooLarge(meta.len());
    }
    let Ok(bytes) = fs::read(path) else {
        return Preview::Unavailable;
    };
    if bytes.contains(&0) {
        return Preview::Binary(meta.len());
    }
    match String::from_utf8(bytes) {
        Ok(text) => Preview::Text(text),
        Err(_) => Preview::Binary(meta.len()),
    }
}
