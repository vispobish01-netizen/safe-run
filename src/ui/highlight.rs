//! Zero-dependency, theme-harmonized lexical syntax highlighter.
//! Maps tokens directly onto the active `Theme` palette (`accent`, `cyan`, `green`,
//! `yellow`, `red`, `dim`, `fg`) so code previews always match the active terminal/Omarchy
//! theme with zero binary bloat and sub-millisecond rendering.

use crate::ui::theme::Theme;
use ratatui::style::{Modifier, Style};
use ratatui::text::Span;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lang {
    Rust,
    JsTs,
    Python,
    CFamily,
    Go,
    Shell,
    TomlYaml,
    Json,
    Markdown,
    Plain,
}

impl Lang {
    pub fn from_path(path: &Path) -> Self {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if matches!(
            name.as_str(),
            "pkgbuild" | "dockerfile" | "makefile" | "justfile"
        ) {
            return Self::Shell;
        }

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        match ext.as_str() {
            "rs" => Self::Rust,
            "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" => Self::JsTs,
            "py" | "pyi" => Self::Python,
            "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "java" | "zig" | "qml" => Self::CFamily,
            "go" => Self::Go,
            "sh" | "bash" | "zsh" | "fish" | "service" | "conf" => Self::Shell,
            "toml" | "yaml" | "yml" | "ini" => Self::TomlYaml,
            "json" | "jsonc" => Self::Json,
            "md" | "markdown" => Self::Markdown,
            _ => Self::Plain,
        }
    }
}

/// Highlights a single sanitized line of code into `Theme`-colored spans.
pub(crate) fn highlight_line(line: &str, lang: Lang, t: &Theme) -> Vec<Span<'static>> {
    match lang {
        Lang::Plain => vec![Span::styled(line.to_string(), Style::default().fg(t.fg))],
        Lang::Markdown => highlight_markdown(line, t),
        Lang::TomlYaml => highlight_toml_yaml(line, t),
        Lang::Json => highlight_json(line, t),
        _ => highlight_code(line, lang, t),
    }
}

fn highlight_markdown(line: &str, t: &Theme) -> Vec<Span<'static>> {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        return vec![Span::styled(
            line.to_string(),
            Style::default().fg(t.cyan).add_modifier(Modifier::BOLD),
        )];
    }
    if trimmed.starts_with("```") {
        return vec![Span::styled(
            line.to_string(),
            Style::default().fg(t.accent),
        )];
    }
    if trimmed.starts_with("- ") || trimmed.starts_with("* ") || trimmed.starts_with("> ") {
        let indent = line.len() - trimmed.len();
        return vec![
            Span::raw(line[..indent].to_string()),
            Span::styled(trimmed[..2].to_string(), Style::default().fg(t.yellow)),
            Span::styled(trimmed[2..].to_string(), Style::default().fg(t.fg)),
        ];
    }
    vec![Span::styled(line.to_string(), Style::default().fg(t.fg))]
}

fn highlight_toml_yaml(line: &str, t: &Theme) -> Vec<Span<'static>> {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        return vec![Span::styled(
            line.to_string(),
            Style::default().fg(t.dim).add_modifier(Modifier::ITALIC),
        )];
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        return vec![Span::styled(
            line.to_string(),
            Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
        )];
    }
    if let Some((sep_idx, sep_len)) = find_kv_separator(line) {
        let key = &line[..sep_idx];
        let sep = &line[sep_idx..sep_idx + sep_len];
        let val = &line[sep_idx + sep_len..];
        let mut spans = vec![
            Span::styled(key.to_string(), Style::default().fg(t.cyan)),
            Span::styled(sep.to_string(), Style::default().fg(t.dim)),
        ];
        spans.extend(highlight_value_tokens(val, t));
        return spans;
    }
    highlight_value_tokens(line, t)
}

/// Finds the earliest top-level `=` or `: ` separator outside quotes and comments.
fn find_kv_separator(line: &str) -> Option<(usize, usize)> {
    let bytes = line.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => in_quote = Some(b),
            b'#' => break,
            b'=' => return Some((i, 1)),
            b':' if bytes.get(i + 1) == Some(&b' ') || i + 1 == bytes.len() => {
                let len = if bytes.get(i + 1) == Some(&b' ') {
                    2
                } else {
                    1
                };
                return Some((i, len));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn highlight_json(line: &str, t: &Theme) -> Vec<Span<'static>> {
    if let Some(colon) = line.find("\":") {
        let key_part = &line[..colon + 1];
        let rest = &line[colon + 1..];
        let mut spans = vec![Span::styled(
            key_part.to_string(),
            Style::default().fg(t.cyan),
        )];
        spans.extend(highlight_value_tokens(rest, t));
        return spans;
    }
    highlight_value_tokens(line, t)
}

fn highlight_value_tokens(s: &str, t: &Theme) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if c == '#' {
            let rest: String = chars[i..].iter().collect();
            spans.push(Span::styled(
                rest,
                Style::default().fg(t.dim).add_modifier(Modifier::ITALIC),
            ));
            break;
        }
        if c == '"' || c == '\'' {
            let quote = c;
            let start = i;
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 2;
                    continue;
                }
                if chars[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            let tok: String = chars[start..i].iter().collect();
            spans.push(Span::styled(tok, Style::default().fg(t.green)));
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || chars[i] == '.' || chars[i] == '_')
            {
                i += 1;
            }
            let tok: String = chars[start..i].iter().collect();
            spans.push(Span::styled(tok, Style::default().fg(t.yellow)));
            continue;
        }
        if c.is_ascii_alphabetic() {
            let start = i;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == '-')
            {
                i += 1;
            }
            let tok: String = chars[start..i].iter().collect();
            let col = if matches!(tok.as_str(), "true" | "false" | "null") {
                t.yellow
            } else {
                t.fg
            };
            spans.push(Span::styled(tok, Style::default().fg(col)));
            continue;
        }
        let start = i;
        while i < chars.len()
            && !matches!(chars[i], '"' | '\'' | '#')
            && !chars[i].is_ascii_alphanumeric()
        {
            i += 1;
        }
        let tok: String = chars[start..i].iter().collect();
        spans.push(Span::styled(tok, Style::default().fg(t.dim)));
    }
    spans
}

fn highlight_code(line: &str, lang: Lang, t: &Theme) -> Vec<Span<'static>> {
    let trimmed = line.trim_start();
    // Whole-line attributes/decorators (`#[derive(...)]`, `@decorator`).
    if (lang == Lang::Rust && (trimmed.starts_with("#[") || trimmed.starts_with("#![")))
        || (lang == Lang::Python && trimmed.starts_with('@'))
    {
        return vec![Span::styled(
            line.to_string(),
            Style::default().fg(t.yellow),
        )];
    }

    let hash_comment = matches!(lang, Lang::Python | Lang::Shell);
    let slash_comment = matches!(lang, Lang::Rust | Lang::JsTs | Lang::CFamily | Lang::Go);

    let chars: Vec<char> = line.chars().collect();
    let mut spans = Vec::new();
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];

        // Line comments (`//...` or `#...`).
        if (slash_comment && c == '/' && chars.get(i + 1) == Some(&'/'))
            || (hash_comment && c == '#')
        {
            let rest: String = chars[i..].iter().collect();
            spans.push(Span::styled(
                rest,
                Style::default().fg(t.dim).add_modifier(Modifier::ITALIC),
            ));
            break;
        }

        // String / template literals (`"..."`, `'...'`, `` `...` ``).
        // For Rust, avoid treating lifetimes like `'a` or `'static` as char literals.
        if c == '"'
            || (c == '`' && lang == Lang::JsTs)
            || (c == '\'' && !is_rust_lifetime(&chars, i, lang))
        {
            let quote = c;
            let start = i;
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 2;
                    continue;
                }
                if chars[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            let tok: String = chars[start..i].iter().collect();
            spans.push(Span::styled(tok, Style::default().fg(t.green)));
            continue;
        }

        // Rust lifetimes (`'a`, `'static`).
        if lang == Lang::Rust && is_rust_lifetime(&chars, i, lang) {
            let start = i;
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let tok: String = chars[start..i].iter().collect();
            spans.push(Span::styled(tok, Style::default().fg(t.yellow)));
            continue;
        }

        // Shell variables (`$FOO`, `${BAR}`).
        if lang == Lang::Shell && c == '$' {
            let start = i;
            i += 1;
            if chars.get(i) == Some(&'{') {
                while i < chars.len() && chars[i] != '}' {
                    i += 1;
                }
                if i < chars.len() {
                    i += 1;
                }
            } else {
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
            }
            let tok: String = chars[start..i].iter().collect();
            spans.push(Span::styled(tok, Style::default().fg(t.cyan)));
            continue;
        }

        // Numeric literals.
        if c.is_ascii_digit() {
            let start = i;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == '.')
            {
                i += 1;
            }
            let tok: String = chars[start..i].iter().collect();
            spans.push(Span::styled(tok, Style::default().fg(t.yellow)));
            continue;
        }

        // Identifiers, keywords, macros, types, and function calls.
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let is_macro = lang == Lang::Rust && chars.get(i) == Some(&'!');
            if is_macro {
                i += 1;
            }
            let tok: String = chars[start..i].iter().collect();

            let style = if is_macro || is_builtin_const(&tok, lang) || is_pascal_type(&tok) {
                Style::default().fg(t.yellow)
            } else if is_keyword(&tok, lang) {
                Style::default().fg(t.accent).add_modifier(Modifier::BOLD)
            } else if chars.get(i) == Some(&'(') {
                Style::default().fg(t.cyan)
            } else {
                Style::default().fg(t.fg)
            };
            spans.push(Span::styled(tok, style));
            continue;
        }

        // Punctuation & whitespace chunk.
        let start = i;
        while i < chars.len()
            && !chars[i].is_ascii_alphanumeric()
            && !matches!(chars[i], '_' | '"' | '\'' | '`' | '/' | '#' | '$')
        {
            i += 1;
        }
        if i == start {
            i += 1;
        }
        let tok: String = chars[start..i].iter().collect();
        let is_punct = tok.chars().all(|ch| ch.is_ascii_punctuation());
        spans.push(Span::styled(
            tok,
            Style::default().fg(if is_punct { t.dim } else { t.fg }),
        ));
    }

    spans
}

fn is_rust_lifetime(chars: &[char], i: usize, lang: Lang) -> bool {
    if lang != Lang::Rust || chars[i] != '\'' {
        return false;
    }
    let next_is_ident = chars
        .get(i + 1)
        .is_some_and(|c| c.is_ascii_alphabetic() || *c == '_');
    let closes_as_char = chars.get(i + 2) == Some(&'\'');
    next_is_ident && !closes_as_char
}

fn is_pascal_type(tok: &str) -> bool {
    let mut chs = tok.chars();
    let Some(first) = chs.next() else {
        return false;
    };
    first.is_ascii_uppercase() && chs.any(|c| c.is_ascii_lowercase())
}

fn is_builtin_const(tok: &str, lang: Lang) -> bool {
    match lang {
        Lang::Rust => matches!(tok, "true" | "false" | "Some" | "None" | "Ok" | "Err"),
        Lang::Python => matches!(tok, "True" | "False" | "None" | "self" | "cls"),
        Lang::JsTs => matches!(tok, "true" | "false" | "null" | "undefined" | "this"),
        Lang::Go => matches!(tok, "true" | "false" | "nil" | "iota"),
        Lang::CFamily => matches!(tok, "true" | "false" | "nullptr" | "NULL" | "this"),
        _ => false,
    }
}

fn is_keyword(tok: &str, lang: Lang) -> bool {
    match lang {
        Lang::Rust => matches!(
            tok,
            "fn" | "pub"
                | "let"
                | "mut"
                | "const"
                | "static"
                | "struct"
                | "enum"
                | "impl"
                | "trait"
                | "type"
                | "use"
                | "mod"
                | "crate"
                | "super"
                | "self"
                | "Self"
                | "if"
                | "else"
                | "match"
                | "for"
                | "in"
                | "while"
                | "loop"
                | "break"
                | "continue"
                | "return"
                | "where"
                | "as"
                | "ref"
                | "move"
                | "async"
                | "await"
                | "unsafe"
                | "extern"
                | "dyn"
        ),
        Lang::JsTs => matches!(
            tok,
            "function"
                | "const"
                | "let"
                | "var"
                | "return"
                | "if"
                | "else"
                | "for"
                | "while"
                | "switch"
                | "case"
                | "break"
                | "continue"
                | "import"
                | "export"
                | "from"
                | "default"
                | "class"
                | "interface"
                | "type"
                | "extends"
                | "implements"
                | "new"
                | "async"
                | "await"
                | "try"
                | "catch"
                | "finally"
                | "throw"
        ),
        Lang::Python => matches!(
            tok,
            "def"
                | "class"
                | "import"
                | "from"
                | "as"
                | "return"
                | "if"
                | "elif"
                | "else"
                | "for"
                | "in"
                | "while"
                | "break"
                | "continue"
                | "with"
                | "try"
                | "except"
                | "finally"
                | "raise"
                | "pass"
                | "yield"
                | "lambda"
                | "and"
                | "or"
                | "not"
                | "is"
                | "async"
                | "await"
        ),
        Lang::Go => matches!(
            tok,
            "package"
                | "import"
                | "func"
                | "type"
                | "struct"
                | "interface"
                | "var"
                | "const"
                | "return"
                | "if"
                | "else"
                | "for"
                | "range"
                | "switch"
                | "case"
                | "default"
                | "defer"
                | "go"
                | "chan"
                | "select"
                | "map"
        ),
        Lang::CFamily => matches!(
            tok,
            "if" | "else"
                | "for"
                | "while"
                | "do"
                | "switch"
                | "case"
                | "return"
                | "break"
                | "continue"
                | "struct"
                | "class"
                | "enum"
                | "const"
                | "static"
                | "void"
                | "int"
                | "bool"
                | "auto"
                | "namespace"
                | "using"
                | "public"
                | "private"
                | "protected"
                | "virtual"
                | "override"
                | "template"
                | "typename"
                | "include"
        ),
        Lang::Shell => matches!(
            tok,
            "if" | "then"
                | "else"
                | "elif"
                | "fi"
                | "for"
                | "in"
                | "do"
                | "done"
                | "while"
                | "case"
                | "esac"
                | "function"
                | "local"
                | "export"
                | "return"
                | "exit"
                | "set"
        ),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn highlights_rust_keywords_strings_and_comments() {
        let theme = Theme::midnight();
        let spans = highlight_line("pub fn main() { let s = \"hi\"; // ok", Lang::Rust, &theme);
        assert!(spans.len() >= 6);
        assert_eq!(spans[0].content.as_ref(), "pub");
        assert_eq!(spans[0].style.fg, Some(theme.accent));
        assert!(
            spans
                .iter()
                .any(|s| s.content == "\"hi\"" && s.style.fg == Some(theme.green))
        );
        assert!(
            spans
                .iter()
                .any(|s| s.content == "// ok" && s.style.fg == Some(theme.dim))
        );
    }

    #[test]
    fn yaml_colon_beats_equals_inside_quoted_value_and_unicode_not_dimmed() {
        let theme = Theme::midnight();
        let yaml_spans = highlight_line("url: \"https://ex.com?a=1\"", Lang::TomlYaml, &theme);
        assert_eq!(yaml_spans[0].content.as_ref(), "url");
        assert_eq!(yaml_spans[0].style.fg, Some(theme.cyan));

        let unicode_spans = highlight_line("سلام", Lang::Rust, &theme);
        assert_eq!(unicode_spans[0].style.fg, Some(theme.fg));
    }
}
