use crate::diff::{ChangeKind, RiskLevel};
use crate::sandbox::landlock::LandlockEnforcement;
use crate::ui::state::AppState;
use crate::ui::theme::{Theme, centered_rect};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph, Wrap};

pub(crate) fn render_confirm_modal(frame: &mut Frame, area: Rect, app: &AppState) {
    let t = &app.theme;
    let (total, deletions, high_risk, deferred_exec) = app.selected_risk_summary();
    let popup_h = if deferred_exec > 0 { 11 } else { 10 };
    let popup = centered_rect(56, popup_h, area);
    frame.render_widget(Clear, popup);

    let mut lines = vec![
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
    ];
    if deferred_exec > 0 {
        lines.push(Line::from(vec![
            Span::styled("  Deferred exec    : ", Style::default().fg(t.dim)),
            Span::styled(
                format!("{deferred_exec}"),
                Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
            ),
        ]));
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(vec![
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
    ]));

    frame.render_widget(
        Paragraph::new(lines)
            .style(t.surface_style())
            .wrap(Wrap { trim: false })
            .block(t.panel_surface(" Confirm High-Risk Apply ".into(), t.red)),
        popup,
    );
}

pub(crate) fn render_confirm_rollback_modal(frame: &mut Frame, area: Rect, app: &AppState) {
    let t = &app.theme;
    let active_changes = app.active_change_count();
    let popup = centered_rect(58, 9, area);
    frame.render_widget(Clear, popup);

    let lines = vec![
        Line::raw(""),
        Line::from(vec![
            Span::styled("  Unsaved changes : ", Style::default().fg(t.dim)),
            Span::styled(
                format!("{active_changes}"),
                Style::default().fg(t.yellow).add_modifier(Modifier::BOLD),
            ),
            Span::styled(" (will be discarded)", Style::default().fg(t.dim)),
        ]),
        Line::raw(""),
        Line::from(vec![
            Span::raw("  "),
            Span::styled(
                "[y / q / Enter] Discard & Exit",
                Style::default().fg(t.red).add_modifier(Modifier::BOLD),
            ),
            Span::raw("   "),
            Span::styled(
                "[n / Esc] Stay",
                Style::default().fg(t.green).add_modifier(Modifier::BOLD),
            ),
        ]),
    ];

    frame.render_widget(
        Paragraph::new(lines)
            .style(t.surface_style())
            .wrap(Wrap { trim: false })
            .block(t.panel_surface(" Discard Sandbox Changes? ".into(), t.yellow)),
        popup,
    );
}

pub(crate) fn render_audit_modal(frame: &mut Frame, area: Rect, app: &AppState) {
    let t = &app.theme;
    let popup = centered_rect(82, 21, area);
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
            Span::styled(format!("{name:<19} "), Style::default().fg(t.cyan)),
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
        "None found (or exposed via --allow-secrets)".to_string()
    } else {
        format!(
            "{} host credential path(s) masked read-only",
            app.meta.masked_secrets.len()
        )
    };

    let (ll_ok, ll_warn, ll_detail) = match app.meta.landlock {
        LandlockEnforcement::FullyEnforced { kernel_abi } => (
            true,
            false,
            if app.meta.extra_rw_paths.is_empty() {
                format!("ABI v{kernel_abi} active (target_dir + private /tmp)")
            } else {
                format!(
                    "ABI v{kernel_abi} active (+{} --allow-write path(s))",
                    app.meta.extra_rw_paths.len()
                )
            },
        ),
        LandlockEnforcement::PartiallyEnforced {
            kernel_abi,
            missing,
        } => (
            false,
            true,
            format!("ABI v{kernel_abi} partial (missing: {missing})"),
        ),
        LandlockEnforcement::NotEnforced => (false, false, "Not enforced by kernel".to_string()),
        LandlockEnforcement::Disabled => (false, true, "Disabled via --no-landlock".to_string()),
    };

    let ipc_detail = format!(
        "{} runtime dir / system socket(s) masked",
        app.meta.ipc_masked
    );
    let home_detail = if app.meta.home_isolated {
        "tmpfs over $HOME (only project/allowed paths visible)"
    } else {
        "Host $HOME readable (pass --isolate-home or --strict)"
    };
    let tiocsti_detail = if app.meta.tiocsti_guarded {
        "seccomp-bpf blocking TIOCSTI / TIOCLINUX"
    } else {
        "Unsupported arch (relying on kernel legacy_tiocsti=0)"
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
            "Identity UID map + CLONE_NEWPID (zero leaked procs)",
        ),
        check_line(
            true,
            false,
            "Self-OverlayFS",
            "Mounted over target_dir (blocks abs-path bypass)",
        ),
        check_line(ll_ok, ll_warn, "Landlock LSM", &ll_detail),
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
        check_line(app.meta.ipc_masked > 0, true, "IPC & Sockets", &ipc_detail),
        check_line(app.meta.home_isolated, true, "Home Isolation", home_detail),
        check_line(
            app.meta.tiocsti_guarded,
            true,
            "TIOCSTI Guard",
            tiocsti_detail,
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
            9,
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
    let popup = centered_rect(80, 22, area);
    frame.render_widget(Clear, popup);

    let k = Style::default().fg(t.cyan).add_modifier(Modifier::BOLD);
    let g = Style::default().fg(t.green).add_modifier(Modifier::BOLD);
    let h = Style::default().fg(t.accent).add_modifier(Modifier::BOLD);

    let key_row = |keys: &str, style: Style, desc: &str| {
        Line::from(vec![
            Span::styled(format!("  {keys:<18}  "), style),
            Span::raw(desc.to_string()),
        ])
    };

    let rows = vec![
        Line::from(Span::styled("  Sandbox Cockpit (Multi-Turn)", h)),
        key_row(
            "!",
            g,
            "Run command/agent in sandbox (e.g. agy, cargo test)",
        ),
        key_row(
            "$ / e",
            g,
            "Open sandbox shell ($) or edit file in $EDITOR (e)",
        ),
        key_row("f", k, "Toggle Changes (Risk Radar) / Full Project Tree"),
        Line::raw(""),
        Line::from(Span::styled("  Navigation & Diff", h)),
        key_row(
            "j / k / g / G",
            k,
            "Move cursor / top / bottom (or scroll diff)",
        ),
        key_row(
            "Tab / h / l / 1-2",
            k,
            "Switch focus between Files and Diff pane",
        ),
        key_row("Ctrl+d / Ctrl+u", k, "Half-page scroll diff from any pane"),
        key_row("] / [", k, "Jump to next / previous @@ diff hunk"),
        Line::raw(""),
        Line::from(Span::styled("  Selection, Risk & Tools", h)),
        key_row("Space", k, "Toggle apply checkbox (or fold dir in Tree)"),
        key_row(
            "a / n / x",
            k,
            "Select all / none / drop all [HIGH] risk items",
        ),
        key_row(
            "v / s / t / c",
            k,
            "Split diff / Sort / Cycle theme / OSC 52 copy",
        ),
        key_row(
            "i · I · / · :",
            k,
            "Audit · Ignored artifacts · Filter · Palette",
        ),
        Line::raw(""),
        Line::from(vec![
            Span::styled(format!("  {:<18}  ", "Enter / y"), g),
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
            .wrap(Wrap { trim: false })
            .block(t.panel_surface(" Keyboard Shortcuts (? or Esc to close) ".into(), t.cyan)),
        popup,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::ChangeSet;
    use crate::ui::state::RunMeta;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use std::path::PathBuf;

    fn render_buffer_text(width: u16, height: u16, draw_fn: impl FnOnce(&mut Frame)) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        terminal.draw(draw_fn).expect("draw");
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..height {
            for x in 0..width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn help_and_audit_modals_fit_completely_without_clipping_at_84x26() {
        let theme = Theme::midnight();
        let help_txt = render_buffer_text(84, 26, |f| {
            render_help_modal(f, f.area(), &theme);
        });
        assert!(
            help_txt.contains("cargo test)"),
            "help `!` row must not clip"
        );
        assert!(
            help_txt.contains("$EDITOR (e)"),
            "help `e` row must not clip"
        );
        assert!(
            help_txt.contains("1-2   Switch focus"),
            "key column must keep spacing before description"
        );
        assert!(
            help_txt.contains("Palette"),
            "help last tools row must not clip"
        );
        assert!(
            help_txt.contains("Rollback all"),
            "help footer row must fit"
        );

        let meta = RunMeta {
            command_line: "cargo test".into(),
            exit_code: 0,
            elapsed_ms: 42,
            run_count: 1,
            network_isolated: true,
            landlock: LandlockEnforcement::FullyEnforced { kernel_abi: 6 },
            home_isolated: true,
            ipc_masked: 3,
            tiocsti_guarded: true,
            masked_secrets: vec![PathBuf::from("/home/u/.ssh")],
            extra_rw_paths: vec![],
        };
        let app = AppState::new(
            PathBuf::from("/tmp/proj"),
            meta,
            ChangeSet::default(),
            "midnight",
        );
        let audit_txt = render_buffer_text(84, 26, |f| {
            render_audit_modal(f, f.area(), &app);
        });
        assert!(audit_txt.contains("zero leaked procs)"));
        assert!(audit_txt.contains("Press i / Esc to close"));

        let rollback_txt = render_buffer_text(84, 26, |f| {
            render_confirm_rollback_modal(f, f.area(), &app);
        });
        assert!(rollback_txt.contains("Discard Sandbox Changes?"));
        assert!(rollback_txt.contains("[y / q / Enter] Discard & Exit"));
        assert!(rollback_txt.contains("[n / Esc] Stay"));
    }
}
