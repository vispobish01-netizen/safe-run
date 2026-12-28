//! Adaptive TUI color themes (custom `~/.config/safe-run/theme.toml`, live Omarchy
//! `colors.toml` sync, pywal/wallust `colors.json`, plus built-in Midnight, Tokyo Night,
//! Catppuccin, and portable ANSI) and OSC 52 clipboard helper — zero extra dependencies.

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, BorderType, Borders};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

pub(crate) const BUILTIN_THEMES: [&str; 5] = [
    "auto",
    "midnight",
    "tokyo-night",
    "catppuccin",
    "terminal-ansi",
];

#[derive(Debug, Clone)]
pub(crate) struct Theme {
    pub label: String,
    pub bg: Color,
    pub surface: Color,
    pub sel_bg: Color,
    pub fg: Color,
    pub dim: Color,
    pub border: Color,
    pub active_border: Color,
    pub accent: Color,
    pub cyan: Color,
    pub green: Color,
    pub yellow: Color,
    pub red: Color,
    pub badge_fg: Color,
}

impl Theme {
    pub fn base_style(&self) -> Style {
        Style::default().fg(self.fg).bg(self.bg)
    }

    pub fn surface_style(&self) -> Style {
        Style::default().fg(self.fg).bg(self.surface)
    }

    pub fn panel(&self, title: String) -> Block<'static> {
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .title(title)
            .style(self.base_style())
            .border_style(Style::default().fg(self.border).bg(self.bg))
            .title_style(
                Style::default()
                    .fg(self.dim)
                    .bg(self.bg)
                    .add_modifier(Modifier::BOLD),
            )
    }

    pub fn panel_focused(&self, title: String) -> Block<'static> {
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .title(title)
            .style(self.base_style())
            .border_style(Style::default().fg(self.active_border).bg(self.bg))
            .title_style(
                Style::default()
                    .fg(self.cyan)
                    .bg(self.bg)
                    .add_modifier(Modifier::BOLD),
            )
    }

    pub fn panel_surface(&self, title: String, border_color: Color) -> Block<'static> {
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .title(title)
            .style(self.surface_style())
            .border_style(Style::default().fg(border_color).bg(self.surface))
            .title_style(
                Style::default()
                    .fg(border_color)
                    .bg(self.surface)
                    .add_modifier(Modifier::BOLD),
            )
    }

    pub fn midnight() -> Self {
        Self::from_rgb(
            "midnight".into(),
            (0x0B, 0x0E, 0x14),
            (0x12, 0x17, 0x22),
            (0x1B, 0x22, 0x34),
            (0xD8, 0xDE, 0xE9),
            (0x79, 0x86, 0x9E),
            (0x26, 0x30, 0x44),
            (0x56, 0xD4, 0xDD),
            (0xA6, 0x78, 0xF5),
            (0x56, 0xD4, 0xDD),
            (0x4A, 0xDE, 0x80),
            (0xF2, 0xB8, 0x4B),
            (0xF7, 0x76, 0x8E),
        )
    }

    pub fn tokyo_night() -> Self {
        Self::from_rgb(
            "tokyo-night".into(),
            (0x1A, 0x1B, 0x26),
            (0x24, 0x28, 0x3B),
            (0x2F, 0x35, 0x49),
            (0xC0, 0xCA, 0xF5),
            (0x73, 0x7A, 0xA2),
            (0x3B, 0x42, 0x61),
            (0x7A, 0xA2, 0xF7),
            (0xBB, 0x9A, 0xF7),
            (0x7D, 0xCF, 0xFF),
            (0x9E, 0xCE, 0x6A),
            (0xE0, 0xAF, 0x68),
            (0xF7, 0x76, 0x8E),
        )
    }

    pub fn catppuccin() -> Self {
        Self::from_rgb(
            "catppuccin".into(),
            (0x1E, 0x1E, 0x2E),
            (0x25, 0x25, 0x38),
            (0x31, 0x32, 0x44),
            (0xCD, 0xD6, 0xF4),
            (0x7F, 0x84, 0x9C),
            (0x45, 0x47, 0x5A),
            (0x89, 0xB4, 0xFA),
            (0xCB, 0xA6, 0xF7),
            (0x94, 0xE2, 0xD5),
            (0xA6, 0xE3, 0xA1),
            (0xF9, 0xE2, 0xAF),
            (0xF3, 0x8B, 0xA8),
        )
    }

    pub fn terminal_ansi() -> Self {
        Self {
            label: "terminal-ansi".into(),
            bg: Color::Reset,
            surface: Color::Reset,
            sel_bg: Color::DarkGray,
            fg: Color::Reset,
            dim: Color::DarkGray,
            border: Color::DarkGray,
            active_border: Color::Cyan,
            accent: Color::Magenta,
            cyan: Color::Cyan,
            green: Color::Green,
            yellow: Color::Yellow,
            red: Color::Red,
            badge_fg: Color::Black,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn from_rgb(
        label: String,
        bg: (u8, u8, u8),
        surface: (u8, u8, u8),
        sel_bg: (u8, u8, u8),
        fg: (u8, u8, u8),
        dim: (u8, u8, u8),
        border: (u8, u8, u8),
        active_border: (u8, u8, u8),
        accent: (u8, u8, u8),
        cyan: (u8, u8, u8),
        green: (u8, u8, u8),
        yellow: (u8, u8, u8),
        red: (u8, u8, u8),
    ) -> Self {
        Self {
            label,
            bg: Color::Rgb(bg.0, bg.1, bg.2),
            surface: Color::Rgb(surface.0, surface.1, surface.2),
            sel_bg: Color::Rgb(sel_bg.0, sel_bg.1, sel_bg.2),
            fg: Color::Rgb(fg.0, fg.1, fg.2),
            dim: Color::Rgb(dim.0, dim.1, dim.2),
            border: Color::Rgb(border.0, border.1, border.2),
            active_border: Color::Rgb(active_border.0, active_border.1, active_border.2),
            accent: Color::Rgb(accent.0, accent.1, accent.2),
            cyan: Color::Rgb(cyan.0, cyan.1, cyan.2),
            green: Color::Rgb(green.0, green.1, green.2),
            yellow: Color::Rgb(yellow.0, yellow.1, yellow.2),
            red: Color::Rgb(red.0, red.1, red.2),
            badge_fg: contrasting_text(cyan),
        }
    }
}

/// Resolves theme by name or auto-detects:
/// 1. `~/.config/safe-run/theme.toml`
/// 2. `~/.local/state/omarchy/current/theme/colors.toml` & `~/.config/omarchy/current/theme/colors.toml`
/// 3. `~/.cache/wal/colors.json` (pywal/wallust)
/// 4. Built-in `midnight` fallback.
pub(crate) fn resolve_theme(requested: &str) -> Theme {
    let norm = requested.trim().to_ascii_lowercase();
    match norm.as_str() {
        "midnight" => Theme::midnight(),
        "tokyo-night" => Theme::tokyo_night(),
        "catppuccin" => Theme::catppuccin(),
        "terminal-ansi" | "ansi" => Theme::terminal_ansi(),
        "omarchy" => load_omarchy_theme().unwrap_or_else(Theme::midnight),
        "pywal" | "wallust" => load_pywal_theme().unwrap_or_else(Theme::midnight),
        _ => load_custom_theme()
            .or_else(load_omarchy_theme)
            .or_else(load_pywal_theme)
            .unwrap_or_else(Theme::midnight),
    }
}

pub(crate) fn next_theme_name(current: &str) -> &'static str {
    let idx = BUILTIN_THEMES
        .iter()
        .position(|&name| name.eq_ignore_ascii_case(current))
        .map_or(1, |i| (i + 1) % BUILTIN_THEMES.len());
    BUILTIN_THEMES[idx]
}

fn user_home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn load_custom_theme() -> Option<Theme> {
    let cfg = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| user_home().map(|h| h.join(".config")))?;
    let raw = fs::read_to_string(cfg.join("safe-run/theme.toml")).ok()?;
    parse_key_value_palette(&raw, "custom")
}

fn load_omarchy_theme() -> Option<Theme> {
    let home = user_home()?;
    let candidates = [
        home.join(".local/state/omarchy/current"),
        home.join(".config/omarchy/current"),
    ];

    for dir in candidates {
        let colors_path = dir.join("theme/colors.toml");
        let Ok(raw) = fs::read_to_string(&colors_path) else {
            continue;
        };
        let label = fs::read_to_string(dir.join("theme.name"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "system".to_string());
        if let Some(theme) = parse_key_value_palette(&raw, &label) {
            return Some(theme);
        }
    }
    None
}

fn load_pywal_theme() -> Option<Theme> {
    let cache = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| user_home().map(|h| h.join(".cache")))?;
    let raw = fs::read_to_string(cache.join("wal/colors.json")).ok()?;
    parse_pywal_json(&raw)
}

/// Lightweight TOML `key = "#RRGGBB"` palette parser (avoids pulling `serde`/`toml`).
fn parse_key_value_palette(raw: &str, label: &str) -> Option<Theme> {
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
            continue;
        }
        let Some((k, v_raw)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let v_trimmed = v_raw.trim();
        let val = if let Some(rest) = v_trimmed.strip_prefix('"') {
            rest.split('"').next().unwrap_or("").trim()
        } else if let Some(rest) = v_trimmed.strip_prefix('\'') {
            rest.split('\'').next().unwrap_or("").trim()
        } else {
            // Unquoted value like `#1a1b26 # inline comment` -> take first whitespace token.
            v_trimmed.split_whitespace().next().unwrap_or("").trim()
        };
        if !key.is_empty() && !val.is_empty() {
            pairs.push((key, val));
        }
    }

    let get = |keys: &[&str]| -> Option<(u8, u8, u8)> {
        for &wanted in keys {
            if let Some((_, v)) = pairs.iter().find(|(k, _)| *k == wanted)
                && let Some(rgb) = parse_hex_color(v)
            {
                return Some(rgb);
            }
        }
        None
    };

    let bg = get(&["background"])?;
    let is_light = luminance(bg) > 0.65;
    let fg = get(&["foreground"]).unwrap_or(if is_light {
        (0x1E, 0x22, 0x2A)
    } else {
        (0xD8, 0xDE, 0xE9)
    });
    let surface = get(&["surface", "lighter_background", "selection"])
        .unwrap_or_else(|| shift_luma(bg, is_light, 14));
    let sel_bg =
        get(&["selection", "lighter_background"]).unwrap_or_else(|| shift_luma(bg, is_light, 24));
    let dim = get(&["dim", "muted", "color8"]).unwrap_or(if is_light {
        (0x5C, 0x63, 0x70)
    } else {
        (0x79, 0x86, 0x9E)
    });
    let border = get(&["border", "selection"]).unwrap_or(sel_bg);
    let active_border =
        get(&["active_border", "accent", "color4", "blue", "cyan"]).unwrap_or((0x56, 0xD4, 0xDD));
    let accent = get(&["accent", "magenta", "color5", "color13"]).unwrap_or((0xA6, 0x78, 0xF5));
    let cyan = get(&["cyan", "color6", "color14", "blue"]).unwrap_or((0x56, 0xD4, 0xDD));
    let green = get(&["green", "color2", "color10"]).unwrap_or((0x4A, 0xDE, 0x80));
    let yellow = get(&["yellow", "color3", "color11"]).unwrap_or((0xF2, 0xB8, 0x4B));
    let red = get(&["red", "color1", "color9"]).unwrap_or((0xF7, 0x76, 0x8E));

    Some(Theme::from_rgb(
        label.to_string(),
        bg,
        surface,
        sel_bg,
        fg,
        dim,
        border,
        active_border,
        accent,
        cyan,
        green,
        yellow,
        red,
    ))
}

fn parse_pywal_json(raw: &str) -> Option<Theme> {
    let find_hex = |key: &str| -> Option<(u8, u8, u8)> {
        let pat = format!("\"{key}\"");
        let mut search_from = 0usize;
        while let Some(rel_pos) = raw[search_from..].find(&pat) {
            let after_key = search_from + rel_pos + pat.len();
            search_from = after_key;
            let rest = raw[after_key..].trim_start();
            let Some(after_colon) = rest.strip_prefix(':') else {
                continue;
            };
            let after_colon = after_colon.trim_start();
            let Some(after_quote) = after_colon.strip_prefix('"') else {
                continue;
            };
            let Some(end_quote) = after_quote.find('"') else {
                continue;
            };
            if let Some(rgb) = parse_hex_color(&after_quote[..end_quote]) {
                return Some(rgb);
            }
        }
        None
    };

    let bg = find_hex("background").or_else(|| find_hex("color0"))?;
    let is_light = luminance(bg) > 0.65;
    let fg = find_hex("foreground")
        .or_else(|| find_hex("color7"))
        .unwrap_or(if is_light {
            (0x1E, 0x22, 0x2A)
        } else {
            (0xD8, 0xDE, 0xE9)
        });
    let cyan = find_hex("color6")
        .or_else(|| find_hex("color4"))
        .unwrap_or((0x56, 0xD4, 0xDD));

    Some(Theme::from_rgb(
        "pywal".into(),
        bg,
        shift_luma(bg, is_light, 12),
        shift_luma(bg, is_light, 24),
        fg,
        find_hex("color8").unwrap_or((0x79, 0x86, 0x9E)),
        shift_luma(bg, is_light, 28),
        cyan,
        find_hex("color5").unwrap_or((0xA6, 0x78, 0xF5)),
        cyan,
        find_hex("color2").unwrap_or((0x4A, 0xDE, 0x80)),
        find_hex("color3").unwrap_or((0xF2, 0xB8, 0x4B)),
        find_hex("color1").unwrap_or((0xF7, 0x76, 0x8E)),
    ))
}

fn parse_hex_color(raw: &str) -> Option<(u8, u8, u8)> {
    let hex = raw.trim().strip_prefix('#').unwrap_or(raw.trim());
    if !hex.is_ascii() || (hex.len() != 6 && hex.len() != 8) {
        return None;
    }
    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
    Some((r, g, b))
}

fn luminance(c: (u8, u8, u8)) -> f32 {
    (0.299 * f32::from(c.0) + 0.587 * f32::from(c.1) + 0.114 * f32::from(c.2)) / 255.0
}

fn contrasting_text(bg: (u8, u8, u8)) -> Color {
    if luminance(bg) > 0.45 {
        Color::Rgb(0x0B, 0x0E, 0x14)
    } else {
        Color::Rgb(0xF8, 0xFA, 0xFC)
    }
}

fn shift_luma(c: (u8, u8, u8), is_light: bool, delta: u8) -> (u8, u8, u8) {
    if is_light {
        (
            c.0.saturating_sub(delta),
            c.1.saturating_sub(delta),
            c.2.saturating_sub(delta),
        )
    } else {
        (
            c.0.saturating_add(delta),
            c.1.saturating_add(delta),
            c.2.saturating_add(delta),
        )
    }
}

pub(crate) fn centered_rect(width: u16, height: u16, area: Rect) -> Rect {
    let w = width.min(area.width.saturating_sub(2));
    let h = height.min(area.height.saturating_sub(2));
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}

/// Writes `text` to the host clipboard via terminal OSC 52 escape sequence
/// (works locally and over SSH without `xclip`/`wl-copy`).
pub(crate) fn osc52_copy(text: &str) -> io::Result<()> {
    let encoded = base64_encode(text.as_bytes());
    let mut out = io::stdout();
    write!(out, "\x1b]52;c;{encoded}\x07")?;
    out.flush()
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_omarchy_colors_toml_without_serde() {
        let sample = r##"
            background = "#1a1b26"
            foreground = "#c0caf5"
            accent = "#7aa2f7"
            green = "#9ece6a"
            red = "#f7768e"
        "##;
        let theme = parse_key_value_palette(sample, "omarchy:tokyo").unwrap();
        assert_eq!(theme.label, "omarchy:tokyo");
        assert_eq!(theme.bg, Color::Rgb(0x1a, 0x1b, 0x26));
        assert_eq!(theme.green, Color::Rgb(0x9e, 0xce, 0x6a));
    }

    #[test]
    fn encodes_base64_for_osc52() {
        assert_eq!(base64_encode(b"safe-run"), "c2FmZS1ydW4=");
    }

    #[test]
    fn parse_hex_color_rejects_multibyte_utf8_without_panicking() {
        for bad in ["🚀ab", "#🚀ab", "آبی", "سلام", "#آبی"] {
            assert_eq!(parse_hex_color(bad), None, "must safely reject `{bad}`");
        }
    }

    #[test]
    fn ignores_toml_comments_and_parses_unquoted_and_pywal_safely() {
        let toml = r##"
            # background = "#ff0000"
            [colors]
            background = "#101520"
            green = #44cc88 # inline comment
        "##;
        let theme = parse_key_value_palette(toml, "test").expect("parse toml");
        assert_eq!(theme.bg, Color::Rgb(0x10, 0x15, 0x20));
        assert_eq!(theme.green, Color::Rgb(0x44, 0xcc, 0x88));

        let pywal = r##"{
            "wallpaper": "/home/user/background.png",
            "special": {
                "background": "#f5f5f5",
                "cursor": "#111111"
            },
            "colors": {
                "color1": "#cc2233"
            }
        }"##;
        let wal = parse_pywal_json(pywal).expect("parse pywal");
        assert_eq!(wal.bg, Color::Rgb(0xf5, 0xf5, 0xf5));
        assert_eq!(wal.fg, Color::Rgb(0x1e, 0x22, 0x2a));
        assert_eq!(wal.red, Color::Rgb(0xcc, 0x22, 0x33));
    }
}
