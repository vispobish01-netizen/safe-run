//! Stateful multi-line TextMate syntax highlighter powered by `syntect` and
//! `two-face` (`bat` grammar pack), mapped directly onto the active `Theme`.

use crate::ui::state::sanitize_inline;
use crate::ui::theme::Theme;
use ratatui::style::{Modifier, Style};
use ratatui::text::Span;
use std::path::Path;
use std::sync::OnceLock;
use syntect::parsing::{ParseState, Scope, ScopeStack, SyntaxReference, SyntaxSet};

/// Skip grammar parsing on very long minified lines to keep TUI previews responsive.
const MAX_HIGHLIGHT_LINE_BYTES: usize = 2048;
/// Hard ceiling on grammar-parsed lines per file preview.
const MAX_HIGHLIGHT_LINES: usize = 10_000;

/// Theme-agnostic semantic token class emitted by the TextMate scope mapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenKind {
    Plain,
    Comment,
    String,
    Keyword,
    Type,
    Function,
    Variable,
    Constant,
    Punctuation,
    EmbeddedTag,
    Error,
}

impl TokenKind {
    fn style(self, t: &Theme) -> Style {
        match self {
            Self::Plain => Style::default().fg(t.fg),
            Self::Comment => Style::default().fg(t.dim).add_modifier(Modifier::ITALIC),
            Self::String => Style::default().fg(t.green),
            Self::Keyword => Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
            Self::Type => Style::default().fg(t.yellow),
            Self::Function => Style::default().fg(t.cyan),
            Self::Variable => Style::default().fg(t.cyan),
            Self::Constant => Style::default().fg(t.yellow),
            Self::Punctuation => Style::default().fg(t.dim),
            Self::EmbeddedTag | Self::Error => {
                Style::default().fg(t.red).add_modifier(Modifier::BOLD)
            }
        }
    }
}

/// Pre-tokenized, terminal-sanitized line cached so theme switches are O(viewport).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct HighlightedLine {
    pub tokens: Vec<(TokenKind, String)>,
}

impl HighlightedLine {
    pub(crate) fn plain(text: String) -> Self {
        if text.is_empty() {
            Self { tokens: Vec::new() }
        } else {
            Self {
                tokens: vec![(TokenKind::Plain, text)],
            }
        }
    }

    fn push(&mut self, kind: TokenKind, text: &str) {
        if text.is_empty() {
            return;
        }
        let clean = sanitize_inline(text);
        if clean.is_empty() {
            return;
        }
        if let Some((prev_kind, prev_text)) = self.tokens.last_mut()
            && *prev_kind == kind
        {
            prev_text.push_str(&clean);
            return;
        }
        self.tokens.push((kind, clean));
    }

    pub(crate) fn to_spans(&self, t: &Theme) -> Vec<Span<'static>> {
        self.tokens
            .iter()
            .map(|(kind, text)| Span::styled(text.clone(), kind.style(t)))
            .collect()
    }
}

struct ScopeMatchers {
    comment: Option<Scope>,
    invalid: Option<Scope>,
    embedded_tag: Option<Scope>,
    string_delim: Option<Scope>,
    keyword_op_word: Option<Scope>,
    keyword_op: Option<Scope>,
    keyword: Option<Scope>,
    storage: Option<Scope>,
    entity_tag: Option<Scope>,
    meta_at_rule: Option<Scope>,
    markup_bold: Option<Scope>,
    entity_fn: Option<Scope>,
    support_fn: Option<Scope>,
    variable_fn: Option<Scope>,
    entity_attr: Option<Scope>,
    support_prop: Option<Scope>,
    markup_heading: Option<Scope>,
    entity_type: Option<Scope>,
    entity_class: Option<Scope>,
    entity_struct: Option<Scope>,
    entity_enum: Option<Scope>,
    entity_trait: Option<Scope>,
    entity_iface: Option<Scope>,
    entity_inherited: Option<Scope>,
    support_type: Option<Scope>,
    support_class: Option<Scope>,
    meta_attribute: Option<Scope>,
    meta_annotation: Option<Scope>,
    constant: Option<Scope>,
    support_constant: Option<Scope>,
    variable_lang: Option<Scope>,
    markup_list: Option<Scope>,
    markup_quote: Option<Scope>,
    variable_other: Option<Scope>,
    variable_param: Option<Scope>,
    support_variable: Option<Scope>,
    string_quoted: Option<Scope>,
    string_interp: Option<Scope>,
    string_regexp: Option<Scope>,
    string_template: Option<Scope>,
    string_any: Option<Scope>,
    markup_raw: Option<Scope>,
    markup_inline_raw: Option<Scope>,
    punctuation: Option<Scope>,
    markup_italic: Option<Scope>,
}

impl ScopeMatchers {
    fn new() -> Self {
        let s = |name: &str| Scope::new(name).ok();
        Self {
            comment: s("comment"),
            invalid: s("invalid"),
            embedded_tag: s("punctuation.section.embedded"),
            string_delim: s("punctuation.definition.string"),
            keyword_op_word: s("keyword.operator.word"),
            keyword_op: s("keyword.operator"),
            keyword: s("keyword"),
            storage: s("storage"),
            entity_tag: s("entity.name.tag"),
            meta_at_rule: s("meta.at-rule"),
            markup_bold: s("markup.bold"),
            entity_fn: s("entity.name.function"),
            support_fn: s("support.function"),
            variable_fn: s("variable.function"),
            entity_attr: s("entity.other.attribute-name"),
            support_prop: s("support.type.property-name"),
            markup_heading: s("markup.heading"),
            entity_type: s("entity.name.type"),
            entity_class: s("entity.name.class"),
            entity_struct: s("entity.name.struct"),
            entity_enum: s("entity.name.enum"),
            entity_trait: s("entity.name.trait"),
            entity_iface: s("entity.name.interface"),
            entity_inherited: s("entity.other.inherited-class"),
            support_type: s("support.type"),
            support_class: s("support.class"),
            meta_attribute: s("meta.attribute"),
            meta_annotation: s("meta.annotation"),
            constant: s("constant"),
            support_constant: s("support.constant"),
            variable_lang: s("variable.language"),
            markup_list: s("markup.list"),
            markup_quote: s("markup.quote"),
            variable_other: s("variable.other"),
            variable_param: s("variable.parameter"),
            support_variable: s("support.variable"),
            string_quoted: s("string.quoted"),
            string_interp: s("string.interpolated"),
            string_regexp: s("string.regexp"),
            string_template: s("string.template"),
            string_any: s("string"),
            markup_raw: s("markup.raw"),
            markup_inline_raw: s("markup.inline.raw"),
            punctuation: s("punctuation"),
            markup_italic: s("markup.italic"),
        }
    }
}

fn syntax_set() -> &'static SyntaxSet {
    static SET: OnceLock<SyntaxSet> = OnceLock::new();
    SET.get_or_init(two_face::syntax::extra_newlines)
}

fn scope_matchers() -> &'static ScopeMatchers {
    static MATCHERS: OnceLock<ScopeMatchers> = OnceLock::new();
    MATCHERS.get_or_init(ScopeMatchers::new)
}

#[inline]
fn has_prefix(scope: Scope, prefix: Option<Scope>) -> bool {
    prefix.is_some_and(|p| p.is_prefix_of(scope))
}

fn classify_scopes(scopes: &[Scope], m: &ScopeMatchers) -> TokenKind {
    // Walk innermost to outermost so embedded languages (e.g. CSS inside PHP `<<<'CSS'`
    // or JS inside HTML `<script>`) win over outer meta/heredoc/string scopes.
    for &scope in scopes.iter().rev() {
        if has_prefix(scope, m.comment) {
            return TokenKind::Comment;
        }
        if has_prefix(scope, m.invalid) {
            return TokenKind::Error;
        }
        if has_prefix(scope, m.embedded_tag) {
            return TokenKind::EmbeddedTag;
        }
        if has_prefix(scope, m.string_delim) {
            return TokenKind::String;
        }
        if has_prefix(scope, m.keyword_op_word) {
            return TokenKind::Keyword;
        }
        if has_prefix(scope, m.keyword_op) {
            return TokenKind::Punctuation;
        }
        if has_prefix(scope, m.keyword)
            || has_prefix(scope, m.storage)
            || has_prefix(scope, m.entity_tag)
            || has_prefix(scope, m.meta_at_rule)
            || has_prefix(scope, m.markup_bold)
        {
            return TokenKind::Keyword;
        }
        if has_prefix(scope, m.entity_fn)
            || has_prefix(scope, m.support_fn)
            || has_prefix(scope, m.variable_fn)
            || has_prefix(scope, m.entity_attr)
            || has_prefix(scope, m.support_prop)
            || has_prefix(scope, m.markup_heading)
        {
            return TokenKind::Function;
        }
        if has_prefix(scope, m.entity_type)
            || has_prefix(scope, m.entity_class)
            || has_prefix(scope, m.entity_struct)
            || has_prefix(scope, m.entity_enum)
            || has_prefix(scope, m.entity_trait)
            || has_prefix(scope, m.entity_iface)
            || has_prefix(scope, m.entity_inherited)
            || has_prefix(scope, m.support_type)
            || has_prefix(scope, m.support_class)
            || has_prefix(scope, m.meta_attribute)
            || has_prefix(scope, m.meta_annotation)
        {
            return TokenKind::Type;
        }
        if has_prefix(scope, m.constant)
            || has_prefix(scope, m.support_constant)
            || has_prefix(scope, m.variable_lang)
            || has_prefix(scope, m.markup_list)
            || has_prefix(scope, m.markup_quote)
        {
            return TokenKind::Constant;
        }
        if has_prefix(scope, m.variable_other)
            || has_prefix(scope, m.variable_param)
            || has_prefix(scope, m.support_variable)
        {
            return TokenKind::Variable;
        }
        if has_prefix(scope, m.string_quoted)
            || has_prefix(scope, m.string_interp)
            || has_prefix(scope, m.string_regexp)
            || has_prefix(scope, m.string_template)
            || has_prefix(scope, m.markup_raw)
            || has_prefix(scope, m.markup_inline_raw)
        {
            return TokenKind::String;
        }
        if has_prefix(scope, m.punctuation) {
            return TokenKind::Punctuation;
        }
        if has_prefix(scope, m.markup_italic) {
            return TokenKind::Comment;
        }
    }

    // Fallback check for unquoted strings (e.g. heredoc bodies without embedded syntax)
    // only after confirming no inner code token matched above.
    for &scope in scopes.iter().rev() {
        if has_prefix(scope, m.string_any) {
            return TokenKind::String;
        }
    }

    TokenKind::Plain
}

fn find_syntax<'a>(ss: &'a SyntaxSet, path: &Path, first_line: &str) -> &'a SyntaxReference {
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let lower_name = file_name.to_ascii_lowercase();

    if !file_name.is_empty()
        && let Some(syn) = ss
            .find_syntax_by_extension(file_name)
            .or_else(|| ss.find_syntax_by_extension(&lower_name))
    {
        return syn;
    }

    if lower_name == ".env" || lower_name.starts_with(".env.") {
        for cand in ["env", "sh", "ini"] {
            if let Some(syn) = ss.find_syntax_by_extension(cand) {
                return syn;
            }
        }
    }

    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower_ext = ext.to_ascii_lowercase();
        if let Some(syn) = ss.find_syntax_by_extension(&lower_ext) {
            return syn;
        }
        let alias = match lower_ext.as_str() {
            "phtml" => Some("php"),
            "service" | "timer" | "socket" | "conf" => Some("ini"),
            "jsonc" => Some("json"),
            _ => None,
        };
        if let Some(a) = alias
            && let Some(syn) = ss.find_syntax_by_extension(a)
        {
            return syn;
        }
    }

    if lower_name == "justfile"
        && let Some(syn) = ss.find_syntax_by_extension("Makefile")
    {
        return syn;
    }

    if !first_line.is_empty()
        && let Some(syn) = ss.find_syntax_by_first_line(first_line)
    {
        return syn;
    }

    ss.find_syntax_plain_text()
}

#[cfg(test)]
pub(crate) fn detected_syntax_name(path: &Path, first_line: &str) -> &'static str {
    find_syntax(syntax_set(), path, first_line).name.as_str()
}

/// Parses an entire document sequentially with TextMate state tracking so
/// multi-line comments, heredocs, and embedded languages (e.g. CSS/HTML/JS inside
/// PHP) highlight accurately across line boundaries.
pub(crate) fn highlight_document(path: &Path, text: &str) -> Vec<HighlightedLine> {
    let ss = syntax_set();
    let matchers = scope_matchers();
    let first_line = text.lines().next().map_or("", |l| l.trim_end_matches('\r'));
    let syntax = find_syntax(ss, path, first_line);

    if syntax.name == "Plain Text" {
        return text
            .lines()
            .map(|l| HighlightedLine::plain(sanitize_inline(l.trim_end_matches('\r'))))
            .collect();
    }

    let mut parse_state = ParseState::new(syntax);
    let mut scope_stack = ScopeStack::new();
    let mut out = Vec::new();
    let mut line_buf = String::new();

    for (idx, line) in text.lines().enumerate() {
        let raw = line.trim_end_matches('\r');
        if idx >= MAX_HIGHLIGHT_LINES || raw.len() > MAX_HIGHLIGHT_LINE_BYTES {
            out.push(HighlightedLine::plain(sanitize_inline(raw)));
            continue;
        }

        line_buf.clear();
        line_buf.push_str(raw);
        line_buf.push('\n');

        let Ok(ops) = parse_state.parse_line(&line_buf, ss) else {
            out.push(HighlightedLine::plain(sanitize_inline(raw)));
            continue;
        };

        let mut hl = HighlightedLine::default();
        let mut prev = 0usize;
        for (offset, op) in ops {
            let end = offset.min(raw.len());
            if end > prev {
                let kind = classify_scopes(scope_stack.as_slice(), matchers);
                hl.push(kind, &raw[prev..end]);
                prev = end;
            }
            let _ = scope_stack.apply(&op);
        }
        if prev < raw.len() {
            let kind = classify_scopes(scope_stack.as_slice(), matchers);
            hl.push(kind, &raw[prev..]);
        }

        out.push(hl);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token_kind_of(hl: &HighlightedLine, needle: &str) -> Option<TokenKind> {
        hl.tokens
            .iter()
            .find(|(_, text)| text.contains(needle))
            .map(|(k, _)| *k)
    }

    #[test]
    fn detects_broad_languages_dotfiles_and_shebangs() {
        assert_eq!(detected_syntax_name(Path::new("main.rs"), ""), "Rust");
        assert_eq!(detected_syntax_name(Path::new("admin.php"), ""), "PHP");
        assert_eq!(detected_syntax_name(Path::new("view.phtml"), ""), "PHP");
        assert_eq!(detected_syntax_name(Path::new("index.html"), ""), "HTML");
        assert_eq!(detected_syntax_name(Path::new("style.css"), ""), "CSS");
        assert_eq!(detected_syntax_name(Path::new("schema.sql"), ""), "SQL");
        assert_eq!(detected_syntax_name(Path::new("app.ts"), ""), "TypeScript");
        assert_eq!(detected_syntax_name(Path::new("script.py"), ""), "Python");
        assert_eq!(detected_syntax_name(Path::new("main.go"), ""), "Go");
        assert_eq!(detected_syntax_name(Path::new("Cargo.toml"), ""), "TOML");
        assert_eq!(detected_syntax_name(Path::new("ci.yml"), ""), "YAML");
        assert_eq!(detected_syntax_name(Path::new("pkg.json"), ""), "JSON");
        assert_eq!(
            detected_syntax_name(Path::new("Dockerfile"), ""),
            "Dockerfile"
        );
        assert_ne!(
            detected_syntax_name(Path::new(".htaccess"), ""),
            "Plain Text"
        );
        assert_ne!(
            detected_syntax_name(Path::new(".env.local"), ""),
            "Plain Text"
        );
        assert_eq!(
            detected_syntax_name(Path::new("tool"), "#!/usr/bin/env python3"),
            "Python"
        );
    }

    #[test]
    fn highlights_rust_and_multiline_comments() {
        let doc = "pub fn main() {\n    let s = \"hi\"; // ok\n    /* line1\n       line2 */\n}\n";
        let lines = highlight_document(Path::new("main.rs"), doc);
        assert_eq!(lines.len(), 5);
        assert_eq!(token_kind_of(&lines[0], "pub"), Some(TokenKind::Keyword));
        assert_eq!(token_kind_of(&lines[0], "main"), Some(TokenKind::Function));
        assert_eq!(token_kind_of(&lines[1], "hi"), Some(TokenKind::String));
        assert_eq!(token_kind_of(&lines[1], "ok"), Some(TokenKind::Comment));
        assert_eq!(token_kind_of(&lines[2], "line1"), Some(TokenKind::Comment));
        assert_eq!(token_kind_of(&lines[3], "line2"), Some(TokenKind::Comment));
    }

    #[test]
    fn highlights_php_with_embedded_css_nowdoc() {
        let doc = "\
<?php
require __DIR__ . '/config.php';
if (!empty($_SERVER['HTTPS'])) { session_start(); }
$CSS = <<<'CSS'
:root{--ink:#2a0f46;}
header.top{background:var(--ink);color:#f3ead7}
CSS;
";
        let lines = highlight_document(Path::new("admin.php"), doc);
        assert_eq!(lines.len(), 7);
        assert_eq!(
            token_kind_of(&lines[0], "<?php"),
            Some(TokenKind::EmbeddedTag)
        );
        assert_eq!(
            token_kind_of(&lines[1], "require"),
            Some(TokenKind::Keyword)
        );
        assert_eq!(
            token_kind_of(&lines[1], "/config.php"),
            Some(TokenKind::String)
        );
        assert_eq!(
            token_kind_of(&lines[2], "SERVER"),
            Some(TokenKind::Variable)
        );
        assert_eq!(
            token_kind_of(&lines[2], "session_start"),
            Some(TokenKind::Function)
        );
        // Embedded CSS inside PHP `<<<'CSS'` must be highlighted as CSS, not flat text/string!
        assert_eq!(
            token_kind_of(&lines[5], "background"),
            Some(TokenKind::Function)
        );
        assert_eq!(
            token_kind_of(&lines[5], "f3ead7"),
            Some(TokenKind::Constant),
            "css line tokens: {:?}",
            lines[5].tokens
        );
    }

    #[test]
    fn handles_unicode_and_oversized_minified_lines_safely() {
        let persian = highlight_document(Path::new("app.php"), "<?php\n$msg = \"سلام دنیا\";\n");
        assert_eq!(token_kind_of(&persian[1], "سلام"), Some(TokenKind::String));

        let long_line = format!(
            "let x = \"{}\";",
            "a".repeat(MAX_HIGHLIGHT_LINE_BYTES + 200)
        );
        let lines = highlight_document(Path::new("min.js"), &long_line);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].tokens.len(), 1);
        assert_eq!(lines[0].tokens[0].0, TokenKind::Plain);
    }
}
