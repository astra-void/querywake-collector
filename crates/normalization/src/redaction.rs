//! Conservative SQL text sanitization for the opt-in query text feature.
//!
//! pg_stat_statements already replaces most constants with `$n`, but not all:
//! utility statements (e.g. `ALTER ROLE … PASSWORD '…'`) keep literals, comments
//! are kept verbatim, and some constants are not normalised. This module
//! therefore re-tokenizes the text and:
//!
//! * replaces every string, bit-string, dollar-quoted and numeric literal
//!   with `?`;
//! * removes all comments;
//! * keeps identifiers, keywords, operators and `$n` parameters;
//! * **withholds** the whole text when tokenization is ambiguous (unterminated
//!   literal or comment, backslashes in standard strings whose meaning depends
//!   on `standard_conforming_strings`, unexpected characters) or the statement
//!   class is credential-bearing (roles, user mappings, servers,
//!   subscriptions, anything mentioning PASSWORD, `COPY … PROGRAM`).
//!
//! Identifiers (table, column, schema names) are retained by design: that is
//! what the operator opted in to. They may still be sensitive.

// Tokenizer index arithmetic is bounded by the input length (checked before
// every access via `get`/`at`); release builds run with overflow-checks.
#![allow(clippy::arithmetic_side_effects)]

use querywake_protocol::metrics::QueryText;
use sha2::{Digest, Sha256};

/// Maximum sanitized length kept; longer text is cut at a token boundary.
pub const MAX_SANITIZED_LEN: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithheldReason {
    UnterminatedLiteral,
    UnterminatedComment,
    AmbiguousBackslash,
    UnexpectedCharacter,
    CredentialBearingStatement,
    InsufficientPrivilege,
    Empty,
}

impl WithheldReason {
    pub fn as_str(self) -> &'static str {
        match self {
            WithheldReason::UnterminatedLiteral => "unterminated_literal",
            WithheldReason::UnterminatedComment => "unterminated_comment",
            WithheldReason::AmbiguousBackslash => "ambiguous_backslash",
            WithheldReason::UnexpectedCharacter => "unexpected_character",
            WithheldReason::CredentialBearingStatement => "credential_bearing_statement",
            WithheldReason::InsufficientPrivilege => "insufficient_privilege",
            WithheldReason::Empty => "empty",
        }
    }
}

/// Sanitizes `raw` and wraps the result as protocol [`QueryText`].
pub fn sanitize_query_text(raw: &str) -> QueryText {
    match sanitize(raw) {
        Ok(text) => {
            let fingerprint = hex(&Sha256::digest(text.as_bytes()));
            QueryText::Sanitized { text, fingerprint }
        }
        Err(reason) => QueryText::Withheld { reason: reason.as_str().to_string() },
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(HEX[usize::from(b >> 4)]));
        s.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    s
}

/// Returns sanitized text or the reason it must be withheld.
pub fn sanitize(raw: &str) -> Result<String, WithheldReason> {
    if raw == "<insufficient privilege>" {
        return Err(WithheldReason::InsufficientPrivilege);
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len().min(MAX_SANITIZED_LEN));
    let mut words: Vec<String> = Vec::new();
    let mut i = 0usize;
    let n = chars.len();
    let at = |k: usize| -> Option<char> { chars.get(k).copied() };

    while i < n {
        let c = chars[i];
        // Whitespace → single space.
        if c.is_whitespace() {
            while i < n && chars[i].is_whitespace() {
                i += 1;
            }
            push_space(&mut out);
            continue;
        }
        // Line comment.
        if c == '-' && at(i + 1) == Some('-') {
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            push_space(&mut out);
            continue;
        }
        // Block comment (nestable in PostgreSQL).
        if c == '/' && at(i + 1) == Some('*') {
            let mut depth = 1usize;
            i += 2;
            while depth > 0 {
                match (at(i), at(i + 1)) {
                    (Some('/'), Some('*')) => {
                        depth += 1;
                        i += 2;
                    }
                    (Some('*'), Some('/')) => {
                        depth -= 1;
                        i += 2;
                    }
                    (Some(_), _) => i += 1,
                    (None, _) => return Err(WithheldReason::UnterminatedComment),
                }
            }
            push_space(&mut out);
            continue;
        }
        // Standard string literal.
        if c == '\'' {
            i = skip_quoted(&chars, i, false)?;
            out.push('?');
            continue;
        }
        // Quoted identifier: kept verbatim (it is an identifier, not data).
        if c == '"' {
            let start = i;
            i += 1;
            loop {
                match at(i) {
                    Some('"') if at(i + 1) == Some('"') => i += 2,
                    Some('"') => {
                        i += 1;
                        break;
                    }
                    Some(_) => i += 1,
                    None => return Err(WithheldReason::UnterminatedLiteral),
                }
            }
            out.extend(&chars[start..i]);
            continue;
        }
        // `$n` parameter or dollar-quoted string.
        if c == '$' {
            if at(i + 1).is_some_and(|d| d.is_ascii_digit()) {
                let start = i;
                i += 1;
                while at(i).is_some_and(|d| d.is_ascii_digit()) {
                    i += 1;
                }
                out.extend(&chars[start..i]);
                continue;
            }
            let mut j = i + 1;
            while at(j).is_some_and(|d| d.is_ascii_alphanumeric() || d == '_') {
                j += 1;
            }
            if at(j) == Some('$') {
                let tag: Vec<char> = chars[i..=j].to_vec();
                let mut k = j + 1;
                loop {
                    if k + tag.len() > n {
                        return Err(WithheldReason::UnterminatedLiteral);
                    }
                    if chars[k..k + tag.len()] == tag[..] {
                        i = k + tag.len();
                        break;
                    }
                    k += 1;
                }
                out.push('?');
                continue;
            }
            return Err(WithheldReason::UnexpectedCharacter);
        }
        // Numeric literal (including .5, 1e10, 0x1F, 1_000).
        if c.is_ascii_digit() || (c == '.' && at(i + 1).is_some_and(|d| d.is_ascii_digit())) {
            i += 1;
            while let Some(d) = at(i) {
                let exp_sign = (d == '+' || d == '-') && matches!(at(i.wrapping_sub(1)), Some('e' | 'E'));
                if d.is_ascii_alphanumeric() || d == '.' || d == '_' || exp_sign {
                    i += 1;
                } else {
                    break;
                }
            }
            out.push('?');
            continue;
        }
        // Identifier / keyword, possibly a string prefix (E'', B'', X'', N'', U&'').
        if c.is_alphabetic() || c == '_' {
            let start = i;
            while at(i).is_some_and(|d| d.is_alphanumeric() || d == '_' || d == '$') {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            let lower = word.to_ascii_lowercase();
            if at(i) == Some('\'') && matches!(lower.as_str(), "e" | "b" | "x" | "n") {
                i = skip_quoted(&chars, i, lower == "e")?;
                out.push('?');
                continue;
            }
            if lower == "u" && at(i) == Some('&') && at(i + 1) == Some('\'') {
                i = skip_quoted(&chars, i + 1, false)?;
                out.push('?');
                continue;
            }
            words.push(lower);
            out.push_str(&word);
            continue;
        }
        // Operators and punctuation.
        if "()[]{},;:.+-*/<>=~!@#%^&|`?".contains(c) {
            out.push(c);
            i += 1;
            continue;
        }
        return Err(WithheldReason::UnexpectedCharacter);
    }

    if is_credential_bearing(&words) {
        return Err(WithheldReason::CredentialBearingStatement);
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        return Err(WithheldReason::Empty);
    }
    Ok(truncate_at_boundary(trimmed, MAX_SANITIZED_LEN))
}

/// Skips a single-quoted literal starting at `start` (which points at `'`).
/// Returns the index just past the closing quote.
fn skip_quoted(chars: &[char], start: usize, backslash_escapes: bool) -> Result<usize, WithheldReason> {
    let mut i = start + 1;
    loop {
        match chars.get(i).copied() {
            Some('\'') if chars.get(i + 1) == Some(&'\'') => i += 2,
            Some('\'') => return Ok(i + 1),
            Some('\\') if backslash_escapes => i += 2,
            // In a standard string the meaning of a backslash depends on
            // standard_conforming_strings, so the literal's end is ambiguous.
            Some('\\') => return Err(WithheldReason::AmbiguousBackslash),
            Some(_) => i += 1,
            None => return Err(WithheldReason::UnterminatedLiteral),
        }
    }
}

fn push_space(out: &mut String) {
    if !out.is_empty() && !out.ends_with(' ') {
        out.push(' ');
    }
}

fn is_credential_bearing(words: &[String]) -> bool {
    let has = |w: &str| words.iter().any(|x| x == w);
    if has("password") || has("passwd") {
        return true;
    }
    let first = words.first().map(String::as_str);
    let second = words.get(1).map(String::as_str);
    let ddl = matches!(first, Some("create" | "alter" | "drop"));
    if ddl && matches!(second, Some("role" | "user" | "group" | "server" | "subscription")) {
        return true;
    }
    if has("mapping") && has("user") {
        return true;
    }
    if first == Some("copy") && has("program") {
        return true;
    }
    // Connection strings (dblink, postgres_fdw options, subscriptions).
    has("connection") || has("dblink") || has("dblink_connect")
}

fn truncate_at_boundary(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    let head = &s[..cut];
    let head = head.rfind(' ').map_or(head, |p| &head[..p]);
    format!("{head} …")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn replaces_literals_and_strips_comments() {
        let s = sanitize("SELECT * FROM users /* email=alice@example.com */ WHERE id = 42 AND name = 'O''Brien' -- token\n AND x = $1");
        assert_eq!(s.as_deref(), Ok("SELECT * FROM users WHERE id = ? AND name = ? AND x = $1"));
    }

    #[test]
    fn dollar_quotes_and_prefixed_strings() {
        assert_eq!(sanitize("select $tag$secret$tag$, E'a\\'b', X'FF', $$x$$").as_deref(), Ok("select ?, ?, ?, ?"));
    }

    #[test]
    fn withholds_credentials_and_ambiguity() {
        assert_eq!(sanitize("ALTER ROLE app PASSWORD 'hunter2'"), Err(WithheldReason::CredentialBearingStatement));
        assert_eq!(sanitize("create user mapping for x server s options (user 'u')"), Err(WithheldReason::CredentialBearingStatement));
        assert_eq!(sanitize("select 'unterminated"), Err(WithheldReason::UnterminatedLiteral));
        assert_eq!(sanitize("select 1 /* open"), Err(WithheldReason::UnterminatedComment));
        assert_eq!(sanitize("select 'a\\' or 1=1 --'"), Err(WithheldReason::AmbiguousBackslash));
        assert_eq!(sanitize("<insufficient privilege>"), Err(WithheldReason::InsufficientPrivilege));
        assert!(sanitize("select dblink_connect('host=x password=y')").is_err());
    }

    #[test]
    fn fingerprint_is_stable() {
        let a = sanitize_query_text("select  1");
        let b = sanitize_query_text("select 2 -- other");
        assert_eq!(a, b);
    }

    /// The text with every `"…"` quoted identifier (with `""` escapes) removed.
    fn outside_quoted_identifiers(text: &str) -> String {
        let mut out = String::new();
        let mut in_ident = false;
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match (in_ident, c) {
                (false, '"') => in_ident = true,
                (true, '"') if chars.peek() == Some(&'"') => {
                    chars.next();
                }
                (true, '"') => in_ident = false,
                (false, c) => out.push(c),
                (true, _) => {}
            }
        }
        out
    }

    fn secret() -> impl Strategy<Value = String> {
        "[A-Za-z0-9]{6,24}".prop_map(|s| format!("QWSECRET{s}"))
    }

    proptest! {
        /// Secrets placed in any literal or comment position never survive.
        #[test]
        fn secrets_in_literals_never_leak(s in secret(), template in 0usize..9, noise in "[a-z ]{0,20}") {
            let sql = match template {
                0 => format!("select * from t where a = '{s}' and b = 1"),
                1 => format!("/* {s} */ select {noise}"),
                2 => format!("select 1 -- {s}\n from t"),
                3 => format!("select $q${s}$q$ from t"),
                4 => format!("select E'{s}\\'{s}' from t"),
                5 => format!("insert into t values (B'0101', '{s}', '{s}''{s}')"),
                6 => format!("select /* nested /* {s} */ still */ 1"),
                7 => format!("set application_name = '{s}'"),
                _ => format!("select U&'{s}' {noise}"),
            };
            let out = sanitize_query_text(&sql);
            let rendered = format!("{out:?}");
            prop_assert!(!rendered.contains(&s), "leaked: {rendered}");
        }

        /// Arbitrary input never panics and sanitized output never contains a
        /// single quote outside a quoted identifier (all literals were
        /// replaced; quoted identifiers such as `"a'b"` are kept verbatim by
        /// design).
        #[test]
        fn arbitrary_input_is_safe(raw in ".{0,300}") {
            if let Ok(text) = sanitize(&raw) {
                prop_assert!(!outside_quoted_identifiers(&text).contains('\''), "{text}");
                prop_assert!(text.len() <= MAX_SANITIZED_LEN + 4);
            }
        }

        /// Numbers are never retained (they may be account ids, amounts…).
        #[test]
        fn digits_outside_identifiers_removed(num in "[0-9]{4,18}") {
            let out = sanitize(&format!("select * from t where id = {num} and v = -{num}.5e+3"));
            prop_assert!(out.is_ok());
            if let Ok(o) = out { prop_assert!(!o.contains(&num)); }
        }
    }
}
