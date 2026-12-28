use crate::diff::{ChangeKind, RiskLevel};
use crate::sandbox::landlock::LandlockEnforcement;
use crate::ui::highlight::highlight_line;
use crate::ui::popups;
use crate::ui::state::{
    AppState, DiffLine, DiffViewMode, FocusPane, InputMode, Modal, SidebarMode, SortMode,
    sanitize_inline,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, List, ListItem, ListState, Paragraph, Scrollbar,
    ScrollbarOrientation, ScrollbarState,
};

const MIN_WIDTH: u16 = 52;
const MIN_HEIGHT: u16 = 14;
const NARROW_WIDTH: u16 = 88;

pub(crate) fn render(frame: &mut Frame, app: &AppState) {
    let area = frame.area();
    let t = &app.theme;

    frame.render_widget(Block::default().style(t.base_style()), area);

    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        let msg = Paragraph::new(vec![
            Line::styled(
                "Terminal too small for safe-run TUI",
                Style::default().fg(t.yellow).add_modifier(Modifier::BOLD),
            ),
            Line::styled(
                format!(
                    "Current: {}x{}  Required: >={}x{}",
                    area.width, area.height, MIN_WIDTH, MIN_HEIGHT
                ),
                Style::default().fg(t.dim),
            ),
            Line::styled(
                "Resize window or press q to rollback.",
                Style::default().fg(t.fg),
            ),
        ])
        .style(t.base_style());
        frame.render_widget(msg, area);
        return;
    }

    let show_prompt_bar = app.input_mode != InputMode::Normal
        || !app.filter_query.is_empty()
        || app.status_toast.is_some();

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(if show_prompt_bar { 1 } else { 0 }),
            Constraint::Min(8),
            Constraint::Length(1),
        ])
        .split(area);

    render_header(frame, chunks[0], app);
    if show_prompt_bar {
        render_prompt_bar(frame, chunks[1], app);
    }
    render_body(frame, chunks[2], app);
    render_footer(frame, chunks[3], app);

    match app.modal {
        Modal::Help => popups::render_help_modal(frame, area, t),
        Modal::ConfirmApply => popups::render_confirm_modal(frame, area, app),
        Modal::ConfirmRollback => popups::render_confirm_rollback_modal(frame, area, app),
        Modal::Audit => popups::render_audit_modal(frame, area, app),
        Modal::None => {}
    }
}

fn render_header(frame: &mut Frame, area: Rect, app: &AppState) {
    let t = &app.theme;
    let (added, modified, deleted) = count_kinds(app);
    let (sel_total, _, sel_high, _) = app.selected_risk_summary();

    let exit_badge = if app.meta.run_count == 0 {
        Span::styled(
            " READY ",
            Style::default()
                .fg(t.badge_fg)
                .bg(t.accent)
                .add_modifier(Modifier::BOLD),
        )
    } else if app.meta.exit_code == 0 {
        Span::styled(
            " 0 OK ",
            Style::default()
                .fg(t.badge_fg)
                .bg(t.green)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            format!(" EXIT {} ", app.meta.exit_code),
            Style::default()
                .fg(t.badge_fg)
                .bg(t.red)
                .add_modifier(Modifier::BOLD),
        )
    };

    let mut spans = vec![
        Span::styled(
            " safe-run ",
            Style::default()
                .fg(t.badge_fg)
                .bg(t.cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        exit_badge,
        Span::styled(
            if app.meta.run_count == 0 {
                " cockpit ".to_string()
            } else {
                format!(" #{} {}ms ", app.meta.run_count, app.meta.elapsed_ms)
            },
            Style::default().fg(t.dim),
        ),
        Span::styled("[OVERLAYFS]", Style::default().fg(t.cyan)),
        Span::raw(" "),
    ];

    match app.meta.landlock {
        LandlockEnforcement::FullyEnforced { kernel_abi } => {
            spans.push(Span::styled(
                format!("[LANDLOCK:v{kernel_abi}]"),
                Style::default().fg(t.green),
            ));
            spans.push(Span::raw(" "));
        }
        LandlockEnforcement::PartiallyEnforced { kernel_abi, .. } => {
            spans.push(Span::styled(
                format!("[LANDLOCK:v{kernel_abi}*]"),
                Style::default().fg(t.yellow),
            ));
            spans.push(Span::raw(" "));
        }
        LandlockEnforcement::NotEnforced => {
            spans.push(Span::styled(
                "[LANDLOCK:OFF]",
                Style::default().fg(t.red).add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::raw(" "));
        }
        LandlockEnforcement::Disabled => {}
    }
    if app.meta.home_isolated {
        spans.push(Span::styled("[HOME-ISO]", Style::default().fg(t.accent)));
        spans.push(Span::raw(" "));
    }
    if app.meta.network_isolated {
        spans.push(Span::styled("[NO-NET]", Style::default().fg(t.yellow)));
        spans.push(Span::raw(" "));
    }
    if !app.meta.masked_secrets.is_empty() {
        spans.push(Span::styled(
            format!("[SECRETS:{}]", app.meta.masked_secrets.len()),
            Style::default().fg(t.accent),
        ));
        spans.push(Span::raw(" "));
    }

    spans.push(Span::styled("│ ", Style::default().fg(t.border)));
    spans.push(Span::styled(
        format!("+{added} "),
        Style::default().fg(t.green),
    ));
    spans.push(Span::styled(
        format!("~{modified} "),
        Style::default().fg(t.yellow),
    ));
    spans.push(Span::styled(
        format!("-{deleted}"),
        Style::default().fg(t.red),
    ));

    if sel_high > 0 {
        spans.push(Span::styled(
            format!("  ● {sel_high} HIGH"),
            Style::default().fg(t.red).add_modifier(Modifier::BOLD),
        ));
    }

    let clean_cmd: String = app
        .meta
        .command_line
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let active_total = if app.hide_ignored {
        app.changes.len().saturating_sub(app.ignored_count())
    } else {
        app.changes.len()
    };
    let title = format!(
        " {} · {} ({}/{} sel) ",
        app.target_dir
            .file_name()
            .map_or_else(|| ".".into(), |n| sanitize_inline(&n.to_string_lossy())),
        truncate(&sanitize_inline(&clean_cmd), 44),
        sel_total,
        active_total,
    );

    let header = Paragraph::new(Line::from(spans)).block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .style(t.base_style())
            .border_style(Style::default().fg(t.border).bg(t.bg))
            .title(Span::styled(title, Style::default().fg(t.dim).bg(t.bg))),
    );
    frame.render_widget(header, area);
}

fn render_prompt_bar(frame: &mut Frame, area: Rect, app: &AppState) {
    let t = &app.theme;
    let line = match app.input_mode {
        InputMode::RunCommand => Line::from(vec![
            Span::styled(
                " ! sandbox $ ",
                Style::default().fg(t.green).add_modifier(Modifier::BOLD),
            ),
            Span::styled(&app.run_input, Style::default().fg(t.fg)),
            Span::styled("█", Style::default().fg(t.cyan)),
            Span::styled(
                "   (e.g. claude, codex, cargo test — Enter run, Esc cancel)",
                Style::default().fg(t.dim),
            ),
        ]),
        InputMode::Command => Line::from(vec![
            Span::styled(
                " : ",
                Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
            ),
            Span::styled(&app.command_input, Style::default().fg(t.fg)),
            Span::styled("█", Style::default().fg(t.cyan)),
            Span::styled(
                "   (:run <cmd> :shell :tree :changes :export <file> :theme :audit)",
                Style::default().fg(t.dim),
            ),
        ]),
        InputMode::Filter => Line::from(vec![
            Span::styled(
                " / ",
                Style::default().fg(t.cyan).add_modifier(Modifier::BOLD),
            ),
            Span::styled(&app.filter_query, Style::default().fg(t.fg)),
            Span::styled("█", Style::default().fg(t.cyan)),
            Span::styled(
                format!(
                    "   ({} matches — Enter lock, Esc clear)",
                    app.active_list_len()
                ),
                Style::default().fg(t.dim),
            ),
        ]),
        InputMode::Normal => {
            if let Some(ref toast) = app.status_toast {
                Line::from(vec![
                    Span::styled(
                        " ● ",
                        Style::default().fg(t.cyan).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(toast.as_str(), Style::default().fg(t.fg)),
                ])
            } else {
                Line::from(vec![
                    Span::styled(" / ", Style::default().fg(t.yellow)),
                    Span::styled(&app.filter_query, Style::default().fg(t.yellow)),
                    Span::styled(
                        format!("   ({} matches — / to edit)", app.active_list_len()),
                        Style::default().fg(t.dim),
                    ),
                ])
            }
        }
    };

    frame.render_widget(Paragraph::new(line).style(t.base_style()), area);
}

fn render_body(frame: &mut Frame, area: Rect, app: &AppState) {
    if area.width < NARROW_WIDTH {
        match app.focus {
            FocusPane::Files => render_sidebar(frame, area, app),
            FocusPane::Diff => render_diff_pane(frame, area, app),
        }
        return;
    }

    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(36), Constraint::Percentage(64)])
        .split(area);

    render_sidebar(frame, panes[0], app);
    render_diff_pane(frame, panes[1], app);
}

fn render_sidebar(frame: &mut Frame, area: Rect, app: &AppState) {
    match app.sidebar_mode {
        SidebarMode::Changes => render_changes_list(frame, area, app),
        SidebarMode::ProjectTree => render_project_tree(frame, area, app),
    }
}

fn render_changes_list(frame: &mut Frame, area: Rect, app: &AppState) {
    let t = &app.theme;
    let active = app.focus == FocusPane::Files;

    let sort_label = match app.sort_mode {
        SortMode::RiskDesc => "Risk",
        SortMode::PathAsc => "Path",
    };
    let ignored = app.ignored_count();
    let ign_tag = if ignored > 0 && app.hide_ignored {
        format!(" · {ignored} ignored [I]")
    } else {
        String::new()
    };
    let title = format!(
        " [1] Changes ({}) · sort:{sort_label}{ign_tag} · [f] Tree ",
        app.visible.len()
    );

    let items: Vec<ListItem> = app
        .visible
        .iter()
        .map(|&idx| {
            let ch = &app.changes[idx];
            let checked = if app.selected[idx] { "[x]" } else { "[ ]" };
            let check_color = if app.selected[idx] { t.cyan } else { t.dim };

            let (sym, sym_color) = match ch.kind {
                ChangeKind::Added => ("+", t.green),
                ChangeKind::Modified => ("~", t.yellow),
                ChangeKind::Deleted => ("-", t.red),
                ChangeKind::TypeChanged => ("!", t.accent),
            };

            let risk_span = if ch.is_deferred_exec {
                Span::styled(
                    "EXEC ",
                    Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
                )
            } else {
                match ch.risk {
                    RiskLevel::High => Span::styled(
                        "HIGH ",
                        Style::default().fg(t.red).add_modifier(Modifier::BOLD),
                    ),
                    RiskLevel::Medium => Span::styled("MED  ", Style::default().fg(t.yellow)),
                    RiskLevel::Low => Span::styled("LOW  ", Style::default().fg(t.dim)),
                }
            };

            let suffix = if ch.is_dir { "/" } else { "" };
            let mut spans = vec![
                Span::styled(checked, Style::default().fg(check_color)),
                Span::raw(" "),
                risk_span,
                Span::styled(
                    sym,
                    Style::default().fg(sym_color).add_modifier(Modifier::BOLD),
                ),
                Span::raw(" "),
                Span::styled(
                    format!(
                        "{}{}",
                        sanitize_inline(&ch.rel_path.to_string_lossy()),
                        suffix
                    ),
                    Style::default().fg(if app.selected[idx] { t.fg } else { t.dim }),
                ),
            ];

            if ch.lines_added > 0 || ch.lines_removed > 0 {
                spans.push(Span::raw(" "));
                if ch.lines_added > 0 {
                    spans.push(Span::styled(
                        format!("+{}", ch.lines_added),
                        Style::default().fg(t.green),
                    ));
                }
                if ch.lines_removed > 0 {
                    spans.push(Span::styled(
                        format!(" -{}", ch.lines_removed),
                        Style::default().fg(t.red),
                    ));
                }
            }

            ListItem::new(Line::from(spans))
        })
        .collect();

    let mut list_state = ListState::default();
    if !app.visible.is_empty() {
        list_state.select(Some(app.cursor));
    }

    let block = if active {
        t.panel_focused(title)
    } else {
        t.panel(title)
    };

    let list = List::new(items)
        .block(block)
        .highlight_style(Style::default().bg(t.sel_bg).add_modifier(Modifier::BOLD))
        .highlight_symbol("▸ ");

    frame.render_stateful_widget(list, area, &mut list_state);
}

fn render_project_tree(frame: &mut Frame, area: Rect, app: &AppState) {
    let t = &app.theme;
    let active = app.focus == FocusPane::Files;
    let active_changes = if app.hide_ignored {
        app.changes.len().saturating_sub(app.ignored_count())
    } else {
        app.changes.len()
    };
    let title = format!(
        " [1] Project Tree ({}) · [f] Changes({active_changes}) ",
        app.tree_entries.len(),
    );

    let items: Vec<ListItem> = app
        .tree_entries
        .iter()
        .map(|entry| {
            let indent = "  ".repeat(entry.depth);
            let mut spans = vec![Span::raw(indent)];

            if entry.is_dir {
                let glyph = if entry.collapsed { "▸ " } else { "▾ " };
                spans.push(Span::styled(glyph, Style::default().fg(t.cyan)));
                spans.push(Span::styled(
                    format!("{}/", sanitize_inline(&entry.name)),
                    Style::default()
                        .fg(
                            if entry.has_changed_descendant || entry.change_idx.is_some() {
                                t.cyan
                            } else {
                                t.fg
                            },
                        )
                        .add_modifier(Modifier::BOLD),
                ));
                if entry.has_changed_descendant {
                    spans.push(Span::styled(" ●", Style::default().fg(t.yellow)));
                }
            } else if let Some(idx) = entry.change_idx {
                let ch = &app.changes[idx];
                let checked = if app.selected[idx] { "[x] " } else { "[ ] " };
                let (sym, sym_col) = match ch.kind {
                    ChangeKind::Added => ("+ ", t.green),
                    ChangeKind::Modified => ("~ ", t.yellow),
                    ChangeKind::Deleted => ("- ", t.red),
                    ChangeKind::TypeChanged => ("! ", t.accent),
                };
                spans.push(Span::styled(
                    checked,
                    Style::default().fg(if app.selected[idx] { t.cyan } else { t.dim }),
                ));
                spans.push(Span::styled(
                    sym,
                    Style::default().fg(sym_col).add_modifier(Modifier::BOLD),
                ));
                spans.push(Span::styled(
                    sanitize_inline(&entry.name),
                    Style::default().fg(if app.selected[idx] { t.fg } else { t.dim }),
                ));
                if ch.risk == RiskLevel::High {
                    spans.push(Span::styled(
                        " HIGH",
                        Style::default().fg(t.red).add_modifier(Modifier::BOLD),
                    ));
                }
            } else {
                spans.push(Span::styled("  ", Style::default().fg(t.dim)));
                spans.push(Span::styled(
                    sanitize_inline(&entry.name),
                    Style::default().fg(t.dim),
                ));
            }

            ListItem::new(Line::from(spans))
        })
        .collect();

    let mut list_state = ListState::default();
    if !app.tree_entries.is_empty() {
        list_state.select(Some(app.cursor));
    }

    let block = if active {
        t.panel_focused(title)
    } else {
        t.panel(title)
    };

    let list = List::new(items)
        .block(block)
        .highlight_style(Style::default().bg(t.sel_bg).add_modifier(Modifier::BOLD))
        .highlight_symbol("▸ ");

    frame.render_stateful_widget(list, area, &mut list_state);
}

fn render_diff_pane(frame: &mut Frame, area: Rect, app: &AppState) {
    let t = &app.theme;
    let active = app.focus == FocusPane::Diff;

    let mode_tag = if app.cached_diff.is_unchanged_preview {
        "Preview"
    } else {
        match app.diff_mode {
            DiffViewMode::Unified => "Unified",
            DiffViewMode::SideBySide => "Split",
        }
    };

    let total_lines = app.diff_line_count();
    let cur_line = (app.diff_scroll as usize + 1).min(total_lines.max(1));
    let pos_tag = if total_lines > 0 {
        format!(" L{cur_line}/{total_lines}")
    } else {
        String::new()
    };

    let title = match app.current_change() {
        Some(ch) => format!(
            " [2] {} [{} · {}] ({mode_tag}{pos_tag}) ",
            sanitize_inline(&ch.rel_path.to_string_lossy()),
            ch.risk_reason,
            format_bytes(ch.size_delta),
        ),
        None => match app.current_tree_entry() {
            Some(entry) => format!(
                " [2] {} ({mode_tag}{pos_tag}) ",
                sanitize_inline(&entry.rel_path.to_string_lossy()),
            ),
            None => format!(" [2] Inspector ({mode_tag}) "),
        },
    };

    let inner_width = area.width.saturating_sub(3) as usize;
    let viewport_h = area.height.saturating_sub(2) as usize;
    let start = (app.diff_scroll as usize).min(total_lines);
    let end = start.saturating_add(viewport_h).min(total_lines);
    let lines: Vec<Line> = match app.diff_mode {
        DiffViewMode::Unified => render_unified_lines(app, start, end),
        DiffViewMode::SideBySide => render_split_lines(app, inner_width, start, end),
    };

    let block = if active {
        t.panel_focused(title)
    } else {
        t.panel(title)
    };

    let paragraph = Paragraph::new(lines).block(block);

    frame.render_widget(paragraph, area);

    // Render right-edge scrollbar when content exceeds viewport height.
    if total_lines > viewport_h {
        let mut sb_state = ScrollbarState::new(total_lines).position(app.diff_scroll as usize);
        let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .thumb_style(Style::default().fg(if active { t.cyan } else { t.dim }))
            .track_style(Style::default().fg(t.border));
        frame.render_stateful_widget(
            scrollbar,
            Rect::new(
                area.x,
                area.y.saturating_add(1),
                area.width,
                area.height.saturating_sub(2),
            ),
            &mut sb_state,
        );
    }
}

fn render_unified_lines(app: &AppState, start: usize, end: usize) -> Vec<Line<'static>> {
    let t = &app.theme;
    let lang = app.cached_diff.lang;
    app.cached_diff.unified[start..end]
        .iter()
        .map(|dl| match dl {
            DiffLine::Hunk(h) => Line::from(Span::styled(
                h.clone(),
                Style::default().fg(t.cyan).add_modifier(Modifier::BOLD),
            )),
            DiffLine::Context(old_ln, new_ln, text) => {
                let gutter = if app.cached_diff.is_unchanged_preview {
                    format!("{:>4} │ ", old_ln.unwrap_or(0))
                } else {
                    format!(
                        "{:>4} {:>4}  ",
                        old_ln.map_or_else(String::new, |n| n.to_string()),
                        new_ln.map_or_else(String::new, |n| n.to_string())
                    )
                };
                let mut spans = vec![Span::styled(gutter, Style::default().fg(t.dim))];
                spans.extend(highlight_line(text, lang, t));
                Line::from(spans)
            }
            DiffLine::Added(ln, text) => Line::from(vec![
                Span::styled(format!("     {:>4} ", ln), Style::default().fg(t.dim)),
                Span::styled(format!("+{text}"), Style::default().fg(t.green)),
            ]),
            DiffLine::Removed(ln, text) => Line::from(vec![
                Span::styled(format!("{:>4}      ", ln), Style::default().fg(t.dim)),
                Span::styled(format!("-{text}"), Style::default().fg(t.red)),
            ]),
            DiffLine::Notice(msg) => {
                Line::from(Span::styled(msg.clone(), Style::default().fg(t.yellow)))
            }
        })
        .collect()
}

fn render_split_lines(
    app: &AppState,
    inner_width: usize,
    start: usize,
    end: usize,
) -> Vec<Line<'static>> {
    let t = &app.theme;
    let half = inner_width.saturating_sub(3) / 2;

    app.cached_diff.split[start..end]
        .iter()
        .map(|row| {
            if let Some(ref h) = row.is_hunk {
                return Line::from(Span::styled(
                    h.clone(),
                    Style::default().fg(t.cyan).add_modifier(Modifier::BOLD),
                ));
            }

            let left_span = match &row.left {
                Some((ln, txt, deleted)) => {
                    let prefix = format!("{ln:>4} ");
                    let body_w = half.saturating_sub(prefix.len());
                    let s = format!("{prefix}{}", pad_to_width(txt, body_w));
                    Span::styled(s, Style::default().fg(if *deleted { t.red } else { t.fg }))
                }
                None => Span::raw(" ".repeat(half)),
            };

            let right_span = match &row.right {
                Some((ln, txt, added)) => {
                    let prefix = format!("{ln:>4} ");
                    let body_w = half.saturating_sub(prefix.len());
                    let s = format!("{prefix}{}", pad_to_width(txt, body_w));
                    Span::styled(s, Style::default().fg(if *added { t.green } else { t.fg }))
                }
                None => Span::raw(" ".repeat(half)),
            };

            Line::from(vec![
                left_span,
                Span::styled(" │ ", Style::default().fg(t.border)),
                right_span,
            ])
        })
        .collect()
}

fn render_footer(frame: &mut Frame, area: Rect, app: &AppState) {
    let t = &app.theme;
    let sel = app.selected_count();
    let k = Style::default().fg(t.cyan).add_modifier(Modifier::BOLD);
    let dim = Style::default().fg(t.dim);

    let line = Line::from(vec![
        Span::styled(
            " !",
            Style::default().fg(t.green).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" Run  ", dim),
        Span::styled(
            "$",
            Style::default().fg(t.green).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" Shell  ", dim),
        Span::styled(
            "e",
            Style::default().fg(t.green).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" Edit  ", dim),
        Span::styled("f", k),
        Span::styled(" Tree  ", dim),
        Span::styled("Space", k),
        Span::styled(" Toggle  ", dim),
        Span::styled("v", k),
        Span::styled(" Split  ", dim),
        Span::styled("]/[", k),
        Span::styled(" Hunk  ", dim),
        Span::styled("i", k),
        Span::styled(" Audit  ", dim),
        Span::styled(
            ":",
            Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" Cmd  ", dim),
        Span::styled(
            "Enter",
            Style::default().fg(t.green).add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!(" Apply({sel})  "), dim),
        Span::styled("q", Style::default().fg(t.red).add_modifier(Modifier::BOLD)),
        Span::styled(" Quit  ", dim),
        Span::styled("?", k),
        Span::styled(" Help", dim),
    ]);

    frame.render_widget(Paragraph::new(line).style(t.base_style()), area);
}

fn count_kinds(app: &AppState) -> (usize, usize, usize) {
    let (mut a, mut m, mut d) = (0, 0, 0);
    for ch in &app.changes {
        if app.hide_ignored && ch.is_ignored {
            continue;
        }
        match ch.kind {
            ChangeKind::Added => a += 1,
            ChangeKind::Modified | ChangeKind::TypeChanged => m += 1,
            ChangeKind::Deleted => d += 1,
        }
    }
    (a, m, d)
}

fn char_display_width(ch: char) -> usize {
    let mut buf = [0u8; 4];
    let s: &str = ch.encode_utf8(&mut buf);
    Span::raw(s).width()
}

fn truncate(s: &str, max_width: usize) -> String {
    if max_width == 0 {
        return String::new();
    }
    if Span::raw(s).width() <= max_width {
        return s.to_string();
    }
    let limit = max_width.saturating_sub(1);
    let mut out = String::new();
    let mut w = 0usize;
    for ch in s.chars() {
        let cw = char_display_width(ch);
        if w + cw > limit {
            break;
        }
        out.push(ch);
        w += cw;
    }
    out.push('…');
    out
}

/// Truncates `s` to at most `target_width` terminal cells and pads with spaces
/// to exactly `target_width` cells (keeps split-diff center rail straight on CJK/emoji/RTL).
fn pad_to_width(s: &str, target_width: usize) -> String {
    let mut out = truncate(s, target_width);
    let used = Span::raw(out.as_str()).width();
    if used < target_width {
        out.extend(std::iter::repeat_n(' ', target_width - used));
    }
    out
}

fn format_bytes(delta: i64) -> String {
    let sign = if delta >= 0 { "+" } else { "-" };
    let abs = delta.unsigned_abs();
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    const GB: u64 = 1024 * 1024 * 1024;
    if abs < KB {
        format!("{sign}{abs}B")
    } else if abs < MB {
        format!("{sign}{:.1}KB", abs as f64 / KB as f64)
    } else if abs < GB {
        format!("{sign}{:.1}MB", abs as f64 / MB as f64)
    } else {
        format!("{sign}{:.1}GB", abs as f64 / GB as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad_to_width_aligns_ascii_cjk_persian_and_truncates_cleanly() {
        for sample in [
            "hello",
            "سلام دنیا",
            "日本語テスト",
            "very long ascii line here",
        ] {
            let fitted = pad_to_width(sample, 10);
            assert_eq!(
                Span::raw(fitted.as_str()).width(),
                10,
                "fitted string `{fitted}` must have exact display width 10"
            );
        }
    }

    #[test]
    fn format_bytes_scales_across_units() {
        assert_eq!(format_bytes(512), "+512B");
        assert_eq!(format_bytes(-2048), "-2.0KB");
        assert_eq!(format_bytes(3 * 1024 * 1024), "+3.0MB");
    }
}
