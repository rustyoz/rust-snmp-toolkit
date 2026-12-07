//! Tokeniser for SMI (ASN.1 subset) MIB modules.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tok {
    /// Identifier or keyword (e.g. `sysDescr`, `OBJECT-TYPE`, `INTEGER`).
    Ident(String),
    /// Decimal number, possibly negative.
    Number(i128),
    /// Quoted string with the quotes removed.
    Str(String),
    /// Binary or hex literal such as `'0A'H`, kept as written.
    Literal(String),
    /// `::=`
    Assign,
    /// `..`
    Range,
    /// Any other single punctuation character.
    Punct(char),
}

#[derive(Debug, Clone)]
pub struct Token {
    pub tok: Tok,
    pub line: usize,
}

/// Split MIB text into tokens, dropping comments.
pub fn tokenize(src: &str) -> Vec<Token> {
    let chars: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let mut line = 1;
    let n = chars.len();
    while i < n {
        let c = chars[i];
        if c == '\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        // Comments: "--" to end of line or to the next "--".
        if c == '-' && i + 1 < n && chars[i + 1] == '-' {
            i += 2;
            while i < n && chars[i] != '\n' {
                if chars[i] == '-' && i + 1 < n && chars[i + 1] == '-' {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        let start_line = line;
        if c == '"' {
            i += 1;
            let mut s = String::new();
            while i < n {
                if chars[i] == '"' {
                    // ASN.1 escapes a quote by doubling it.
                    if i + 1 < n && chars[i + 1] == '"' {
                        s.push('"');
                        i += 2;
                        continue;
                    }
                    break;
                }
                if chars[i] == '\n' {
                    line += 1;
                }
                s.push(chars[i]);
                i += 1;
            }
            i += 1;
            out.push(Token { tok: Tok::Str(s), line: start_line });
            continue;
        }
        if c == '\'' {
            let mut s = String::from("'");
            i += 1;
            while i < n && chars[i] != '\'' {
                s.push(chars[i]);
                i += 1;
            }
            s.push('\'');
            i += 1;
            if i < n && chars[i].is_ascii_alphabetic() {
                s.push(chars[i]);
                i += 1;
            }
            out.push(Token { tok: Tok::Literal(s), line: start_line });
            continue;
        }
        if c == ':' && i + 2 < n && chars[i + 1] == ':' && chars[i + 2] == '=' {
            out.push(Token { tok: Tok::Assign, line });
            i += 3;
            continue;
        }
        if c == '.' && i + 1 < n && chars[i + 1] == '.' {
            out.push(Token { tok: Tok::Range, line });
            i += 2;
            continue;
        }
        let neg_number = c == '-' && i + 1 < n && chars[i + 1].is_ascii_digit();
        if c.is_ascii_digit() || neg_number {
            let start = i;
            i += 1;
            while i < n && chars[i].is_ascii_digit() {
                i += 1;
            }
            let text: String = chars[start..i].iter().collect();
            let tok = text.parse::<i128>().map(Tok::Number).unwrap_or(Tok::Ident(text));
            out.push(Token { tok, line });
            continue;
        }
        if c.is_alphabetic() || c == '_' {
            let start = i;
            while i < n {
                let ch = chars[i];
                let hyphen_inside = ch == '-' && i + 1 < n && chars[i + 1].is_alphanumeric();
                if ch.is_alphanumeric() || ch == '_' || hyphen_inside {
                    i += 1;
                } else {
                    break;
                }
            }
            out.push(Token { tok: Tok::Ident(chars[start..i].iter().collect()), line });
            continue;
        }
        out.push(Token { tok: Tok::Punct(c), line });
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basics() {
        let t: Vec<Tok> =
            tokenize("sysDescr OBJECT-TYPE -- comment\n SYNTAX INTEGER (-1..10) ::= { system 1 } \"a\"\"b\" 'FF'H")
                .into_iter()
                .map(|t| t.tok)
                .collect();
        assert_eq!(t[0], Tok::Ident("sysDescr".into()));
        assert_eq!(t[1], Tok::Ident("OBJECT-TYPE".into()));
        assert_eq!(t[5], Tok::Number(-1));
        assert_eq!(t[6], Tok::Range);
        assert!(t.contains(&Tok::Assign));
        assert!(t.contains(&Tok::Str("a\"b".into())));
        assert_eq!(*t.last().unwrap(), Tok::Literal("'FF'H".into()));
    }

    #[test]
    fn inline_comment_terminates() {
        let t: Vec<Tok> = tokenize("a -- note -- b").into_iter().map(|t| t.tok).collect();
        assert_eq!(t, vec![Tok::Ident("a".into()), Tok::Ident("b".into())]);
    }
}
