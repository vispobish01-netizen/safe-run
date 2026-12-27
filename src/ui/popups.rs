use crate::diff::{ChangeKind, RiskLevel};
use crate::ui::state::AppState;
use crate::ui::theme::{Theme, centered_rect};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph, Wrap};

pub(crate) fn render_confirm_modal(frame: &mut Frame, area: Rect, app: &AppState) {
    let t = &app.theme;
    let (total, deletions, high_risk) = app.selected_risk_summary();
    let popup = centered_rect(56, 10, area);
    frame.render_widget(Clear, popup);

    let lines = vec![
        Line::raw(""),
        Line::from(vec![
            Span::styled("  Selected changes : ", Style::default().fg(t.dim)),
            Span::styled(
                format!("{total}"),
                Style::default().fg(t.cyan).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("  High-risk items  : ", Style::default().fg(t.dim)),
            Span::styled(
                format!("{high_risk}"),
                Style::default().fg(t.red).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("  Permanent deletes: ", Style::default().fg(t.dim)),
            Span::styled(
                format!("{deletions}"),
                Style::default().fg(t.red).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::raw(""),
        Line::from(vec![
            Span::raw("  "),
            Span::styled(
                "[y / Enter] Confirm Apply",
                Style::default().fg(t.green).add_modifier(Modifier::BOLD),
            ),
            Span::raw("    "),
            Span::styled(
                "[n / Esc] Back",
                Style::default().fg(t.yellow).add_modifier(Modifier::BOLD),
            ),
        ]),
    ];

    frame.render_widget(
        Paragraph::new(lines)
            .style(t.surface_style())
            .wrap(Wrap { trim: false })
            .block(t.panel_surface(" Confirm High-Risk Apply ".into(), t.red)),
        popup,
    );
}

pub(crate) fn render_audit_modal(frame: &mut Frame, area: Rect, app: &AppState) {
    let t = &app.theme;
    let popup = centered_rect(68, 19, area);
    frame.render_widget(Clear, popup);

    let check_line = |ok: bool, warn: bool, name: &str, detail: &str| {
        let (mark, col) = if ok {
            ("✓", t.green)
        } else if warn {
            ("!", t.yellow)
        } else {
            ("✗", t.red)
        };
        Line::from(vec![
            Span::styled(
                format!("  {mark} "),
                Style::default().fg(col).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("{name:<22} "), Style::default().fg(t.cyan)),
            Span::styled(detail.to_string(), Style::default().fg(t.fg)),
        ])
    };

    let active: Vec<_> = app.changes.iter().filter(|c| !c.is_ignored).collect();
    let ignored_count = app.changes.len().saturating_sub(active.len());
    let high = active.iter().filter(|c| c.risk == RiskLevel::High).count();
    let deletes = active
        .iter()
        .filter(|c| c.kind == ChangeKind::Deleted)
        .count();
    let total_bytes: i64 = active
        .iter()
        .fold(0i64, |acc, c| acc.saturating_add(c.size_delta));

    let secrets_detail = if app.meta.masked_secrets.is_empty() {
        "no host credential dirs found (or exposed via --allow-secrets)".to_string()
    } else {
        format!(
            "{} host credential path(s) kernel-masked read-only",
            app.meta.masked_secrets.len()
        )
    };

    let mut lines = vec![
        Line::styled(
            "  KERNEL ISOLATION SHIELDS",
            Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
        ),
        check_line(
            true,
            false,
            "User+Mount+PID NS",
            "Unprivileged UID map + CLONE_NEWPID (zero leaked child procs)",
        ),
        check_line(
            true,
            false,
            "Self-OverlayFS",
            "Direct mount over target_dir (blocks absolute-path bypass)",
        ),
        check_line(
            app.meta.landlock_enabled,
            true,
            "Landlock LSM",
            &if !app.meta.landlock_enabled {
                "Disabled via --no-landlock".to_string()
            } else if app.meta.extra_rw_paths.is_empty() {
                "Kernel write-jail active (target_dir + private /tmp only)".to_string()
            } else {
                format!(
                    "Write-jail active (+{} --allow-write exception(s))",
                    app.meta.extra_rw_paths.len()
                )
            },
        ),
        check_line(
            app.meta.network_isolated,
            true,
            "Network NS",
            if app.meta.network_isolated {
                "Isolated (CLONE_NEWNET — zero outbound network)"
            } else {
                "Host network enabled (pass --no-net to isolate)"
            },
        ),
        check_line(
            !app.meta.masked_secrets.is_empty(),
            true,
            "Secret Masking",
            &secrets_detail,
        ),
        Line::raw(""),
        Line::styled(
            "  SESSION RISK SUMMARY",
            Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
        ),
        Line::from(vec![
            Span::styled("  Changes: ", Style::default().fg(t.dim)),
            Span::styled(
                if ignored_count > 0 {
                    format!("{} (+{} ignored)", active.len(), ignored_count)
                } else {
                    format!("{} total", active.len())
                },
                Style::default().fg(t.fg),
            ),
            Span::styled("  │  High-Risk: ", Style::default().fg(t.dim)),
            Span::styled(
                format!("{high}"),
                Style::default().fg(if high > 0 { t.red } else { t.green }),
            ),
            Span::styled("  │  Deletes: ", Style::default().fg(t.dim)),
            Span::styled(
                format!("{deletes}"),
                Style::default().fg(if deletes > 0 { t.red } else { t.green }),
            ),
            Span::styled(
                format!("  │  Net bytes: {total_bytes:+}B"),
                Style::default().fg(t.dim),
            ),
        ]),
        Line::raw(""),
        Line::styled("  Press i / Esc to close", Style::default().fg(t.dim)),
    ];

    if !app.meta.masked_secrets.is_empty() {
        let preview: Vec<String> = app
            .meta
            .masked_secrets
            .iter()
            .take(3)
            .map(|p| p.display().to_string())
            .collect();
        let extra = app.meta.masked_secrets.len().saturating_sub(3);
        let suffix = if extra > 0 {
            format!(" (+{extra} more)")
        } else {
            String::new()
        };
        lines.insert(
            6,
            Line::styled(
                format!("    masked: {}{suffix}", preview.join(", ")),
                Style::default().fg(t.dim),
            ),
        );
    }

    frame.render_widget(
        Paragraph::new(lines)
            .style(t.surface_style())
            .wrap(Wrap { trim: false })
            .block(t.panel_surface(" Sandbox Security & Audit Inspector ".into(), t.cyan)),
        popup,
    );
}

pub(crate) fn render_help_modal(frame: &mut Frame, area: Rect, t: &Theme) {
    let popup = centered_rect(72, 24, area);
    frame.render_widget(Clear, popup);

    let k = Style::default().fg(t.cyan).add_modifier(Modifier::BOLD);
    let g = Style::default().fg(t.green).add_modifier(Modifier::BOLD);
    let h = Style::default().fg(t.accent).add_modifier(Modifier::BOLD);

    let rows = vec![
        Line::from(Span::styled(" Sandbox Cockpit (Multi-Turn)", h)),
        Line::from(vec![
            Span::styled("  !                ", g),
            Span::raw("Run command/agent in SAME sandbox (e.g. claude, cargo test)"),
        ]),
        Line::from(vec![
            Span::styled("  $ / e            ", g),
            Span::raw("Open sandbox shell ($) or edit selected file in $EDITOR (e)"),
        ]),
        Line::from(vec![
            Span::styled("  f                ", k),
            Span::raw("Toggle Changes (Risk Radar) / Full Project Tree"),
        ]),
        Line::raw(""),
        Line::from(Span::styled(" Navigation & Diff", h)),
        Line::from(vec![
            Span::styled("  j / k / g / G    ", k),
            Span::raw("Move cursor / top / bottom (or scroll focused diff)"),
        ]),
        Line::from(vec![
            Span::styled("  Tab / h / l / 1-2", k),
            Span::raw("Switch focus between Files and Diff pane"),
        ]),
        Line::from(vec![
            Span::styled("  Ctrl+d / Ctrl+u  ", k),
            Span::raw("Half-page scroll diff from any pane"),
        ]),
        Line::from(vec![
            Span::styled("  ] / [            ", k),
            Span::raw("Jump to next / previous @@ diff hunk"),
        ]),
        Line::raw(""),
        Line::from(Span::styled(" Selection, Risk & Tools", h)),
        Line::from(vec![
            Span::styled("  Space            ", k),
            Span::raw("Toggle apply checkbox (or collapse/expand dir in Tree)"),
        ]),
        Line::from(vec![
            Span::styled("  a / n / x        ", k),
            Span::raw("Select all / none / drop all [HIGH] risk items"),
        ]),
        Line::from(vec![
            Span::styled("  v / s / t / c    ", k),
            Span::raw("Split diff / Sort / Cycle theme / OSC 52 copy"),
        ]),
        Line::from(vec![
            Span::styled("  i / I / / / :    ", k),
            Span::raw("Security Audit / Toggle ignored build files / Filter / Palette"),
        ]),
        Line::raw(""),
        Line::from(vec![
            Span::styled("  Enter / y        ", g),
            Span::raw("Apply selected   │  "),
            Span::styled(
                "q / Esc ",
                Style::default().fg(t.red).add_modifier(Modifier::BOLD),
            ),
            Span::raw("Rollback all"),
        ]),
    ];

    frame.render_widget(
        Paragraph::new(rows)
            .style(t.surface_style())
            .block(t.panel_surface(" Keyboard Shortcuts (? or Esc to close) ".into(), t.cyan)),
        popup,
    );
}
