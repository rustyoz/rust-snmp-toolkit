//! Parser for SMIv1/SMIv2 MIB modules.
//!
//! This is a pragmatic parser: it understands the macros that define OIDs and object
//! metadata (OBJECT-TYPE, MODULE-IDENTITY, NOTIFICATION-TYPE, TRAP-TYPE, TEXTUAL-CONVENTION
//! and friends), and skips constructs it doesn't need, such as MACRO definitions and
//! compliance statements, rather than validating the full ASN.1 grammar.

use super::lexer::{tokenize, Tok, Token};

/// One component of an OID value, e.g. `system`, `1` or `org(3)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OidComponent {
    Name(String),
    Number(u32),
    NamedNumber(String, u32),
}

/// What macro or construct defined a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum DefKind {
    ObjectIdentifier,
    ObjectType,
    ModuleIdentity,
    ObjectIdentity,
    NotificationType,
    TrapType,
    ObjectGroup,
    NotificationGroup,
    ModuleCompliance,
    AgentCapabilities,
    Other,
}

impl DefKind {
    fn from_macro(m: &str) -> Self {
        match m {
            "OBJECT-TYPE" => DefKind::ObjectType,
            "MODULE-IDENTITY" => DefKind::ModuleIdentity,
            "OBJECT-IDENTITY" => DefKind::ObjectIdentity,
            "NOTIFICATION-TYPE" => DefKind::NotificationType,
            "TRAP-TYPE" => DefKind::TrapType,
            "OBJECT-GROUP" => DefKind::ObjectGroup,
            "NOTIFICATION-GROUP" => DefKind::NotificationGroup,
            "MODULE-COMPLIANCE" => DefKind::ModuleCompliance,
            "AGENT-CAPABILITIES" => DefKind::AgentCapabilities,
            _ => DefKind::Other,
        }
    }
}

/// A SYNTAX clause or type definition.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Syntax {
    /// The full type as written, e.g. `OCTET STRING (SIZE (0..255))`.
    pub text: String,
    /// The base type name, e.g. `OCTET STRING`, `INTEGER` or `DisplayString`.
    pub base: String,
    /// Named numbers for INTEGER enumerations and BITS.
    pub enums: Vec<(String, i64)>,
}

/// A definition that assigns an OID.
#[derive(Debug, Clone)]
pub struct Definition {
    pub name: String,
    pub kind: DefKind,
    /// The OID value. For TRAP-TYPE this is `{ enterprise 0 n }`.
    pub oid: Vec<OidComponent>,
    pub syntax: Option<Syntax>,
    pub access: Option<String>,
    pub status: Option<String>,
    pub description: Option<String>,
    pub reference: Option<String>,
    pub units: Option<String>,
    pub index: Vec<String>,
    pub augments: Option<String>,
    /// OBJECTS / VARIABLES / NOTIFICATIONS lists.
    pub objects: Vec<String>,
    pub defval: Option<String>,
    pub line: usize,
}

/// A type assignment such as a TEXTUAL-CONVENTION.
#[derive(Debug, Clone)]
pub struct TypeDef {
    pub name: String,
    pub syntax: Syntax,
    pub display_hint: Option<String>,
    pub description: Option<String>,
    pub is_textual_convention: bool,
}

/// A parsed MIB module.
#[derive(Debug, Clone, Default)]
pub struct Module {
    pub name: String,
    /// (symbol, module it is imported from)
    pub imports: Vec<(String, String)>,
    pub definitions: Vec<Definition>,
    pub types: Vec<TypeDef>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {message}")]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

struct Parser {
    toks: Vec<Token>,
    pos: usize,
}

/// Parse every module in `src`.
pub fn parse_modules(src: &str) -> Result<Vec<Module>, ParseError> {
    let mut p = Parser { toks: tokenize(src), pos: 0 };
    let mut out = Vec::new();
    while !p.at_end() {
        out.push(p.module()?);
    }
    if out.is_empty() {
        return Err(ParseError { line: 1, message: "no MIB module found".into() });
    }
    Ok(out)
}

impl Parser {
    fn at_end(&self) -> bool {
        self.pos >= self.toks.len()
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|t| &t.tok)
    }

    fn peek_at(&self, k: usize) -> Option<&Tok> {
        self.toks.get(self.pos + k).map(|t| &t.tok)
    }

    fn line(&self) -> usize {
        self.toks.get(self.pos).or(self.toks.last()).map(|t| t.line).unwrap_or(0)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).map(|t| t.tok.clone());
        self.pos += 1;
        t
    }

    fn err<T>(&self, message: impl Into<String>) -> Result<T, ParseError> {
        Err(ParseError { line: self.line(), message: message.into() })
    }

    fn is_ident(&self, s: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(x)) if x == s)
    }

    fn is_punct(&self, c: char) -> bool {
        matches!(self.peek(), Some(Tok::Punct(x)) if *x == c)
    }

    fn expect_ident(&mut self) -> Result<String, ParseError> {
        match self.next() {
            Some(Tok::Ident(s)) => Ok(s),
            other => {
                self.pos -= 1;
                self.err(format!("expected identifier, found {other:?}"))
            }
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<(), ParseError> {
        if self.is_ident(kw) {
            self.pos += 1;
            Ok(())
        } else {
            self.err(format!("expected '{kw}', found {:?}", self.peek()))
        }
    }

    fn expect_punct(&mut self, c: char) -> Result<(), ParseError> {
        if self.is_punct(c) {
            self.pos += 1;
            Ok(())
        } else {
            self.err(format!("expected '{c}', found {:?}", self.peek()))
        }
    }

    /// Skip a balanced group starting at the current open bracket, returning its tokens as text.
    fn balanced(&mut self, open: char, close: char) -> Result<String, ParseError> {
        self.expect_punct(open)?;
        let mut depth = 1;
        let mut parts = vec![open.to_string()];
        while let Some(t) = self.next() {
            match &t {
                Tok::Punct(c) if *c == open => depth += 1,
                Tok::Punct(c) if *c == close => {
                    depth -= 1;
                    if depth == 0 {
                        parts.push(close.to_string());
                        return Ok(join_tokens(&parts));
                    }
                }
                _ => {}
            }
            parts.push(tok_text(&t));
        }
        self.err(format!("unbalanced '{open}'"))
    }

    fn module(&mut self) -> Result<Module, ParseError> {
        let name = self.expect_ident()?;
        // Optional module OID: `FOO-MIB { iso ... }` (seen in some SMIv1 modules).
        if self.is_punct('{') {
            self.balanced('{', '}')?;
        }
        self.expect_kw("DEFINITIONS")?;
        // Optional tagging default, e.g. `DEFINITIONS IMPLICIT TAGS ::=`.
        while !matches!(self.peek(), Some(Tok::Assign) | None) {
            self.pos += 1;
        }
        self.next();
        self.expect_kw("BEGIN")?;
        let mut m = Module { name, ..Default::default() };
        loop {
            match self.peek() {
                None => return self.err(format!("module {} has no END", m.name)),
                Some(Tok::Ident(s)) if s == "END" => {
                    self.pos += 1;
                    return Ok(m);
                }
                Some(Tok::Ident(s)) if s == "IMPORTS" => {
                    self.pos += 1;
                    self.imports(&mut m)?;
                }
                Some(Tok::Ident(s)) if s == "EXPORTS" => while !matches!(self.next(), Some(Tok::Punct(';')) | None) {},
                Some(Tok::Ident(_)) => self.assignment(&mut m)?,
                Some(_) => {
                    // Stray punctuation; skip it rather than failing the whole module.
                    self.pos += 1;
                }
            }
        }
    }

    fn imports(&mut self, m: &mut Module) -> Result<(), ParseError> {
        let mut pending = Vec::new();
        loop {
            match self.next() {
                Some(Tok::Punct(';')) | None => return Ok(()),
                Some(Tok::Ident(s)) if s == "FROM" => {
                    let from = self.expect_ident()?;
                    for sym in pending.drain(..) {
                        m.imports.push((sym, from.clone()));
                    }
                    // Optional module OID after the module name.
                    if self.is_punct('{') {
                        self.balanced('{', '}')?;
                    }
                }
                Some(Tok::Ident(s)) => pending.push(s),
                Some(Tok::Punct(',')) => {}
                Some(_) => {}
            }
        }
    }

    fn assignment(&mut self, m: &mut Module) -> Result<(), ParseError> {
        let line = self.line();
        let name = self.expect_ident()?;
        match self.peek().cloned() {
            Some(Tok::Ident(kw)) if kw == "MACRO" => {
                // Skip a MACRO definition: `X MACRO ::= BEGIN ... END`.
                while let Some(t) = self.next() {
                    if t == Tok::Ident("END".into()) {
                        break;
                    }
                }
                Ok(())
            }
            Some(Tok::Ident(kw))
                if kw == "OBJECT" && matches!(self.peek_at(1), Some(Tok::Ident(x)) if x == "IDENTIFIER") =>
            {
                self.pos += 2;
                self.expect_assign()?;
                let oid = self.oid_value()?;
                m.definitions.push(Definition::new(name, DefKind::ObjectIdentifier, oid, line));
                Ok(())
            }
            Some(Tok::Assign) => {
                self.pos += 1;
                self.type_assignment(m, name)
            }
            Some(Tok::Ident(mac)) => {
                self.pos += 1;
                self.macro_invocation(m, name, &mac, line)
            }
            _ => {
                self.pos += 1;
                Ok(())
            }
        }
    }

    fn expect_assign(&mut self) -> Result<(), ParseError> {
        match self.next() {
            Some(Tok::Assign) => Ok(()),
            other => {
                self.pos -= 1;
                self.err(format!("expected '::=', found {other:?}"))
            }
        }
    }

    fn type_assignment(&mut self, m: &mut Module, name: String) -> Result<(), ParseError> {
        if self.is_ident("TEXTUAL-CONVENTION") {
            self.pos += 1;
            let mut td = TypeDef {
                name,
                syntax: Syntax::default(),
                display_hint: None,
                description: None,
                is_textual_convention: true,
            };
            while !self.at_end() {
                let Some(Tok::Ident(kw)) = self.peek().cloned() else {
                    break;
                };
                match kw.as_str() {
                    "DISPLAY-HINT" => {
                        self.pos += 1;
                        td.display_hint = self.string_value();
                    }
                    "STATUS" => {
                        self.pos += 2;
                    }
                    "DESCRIPTION" => {
                        self.pos += 1;
                        td.description = self.string_value();
                    }
                    "REFERENCE" => {
                        self.pos += 1;
                        self.string_value();
                    }
                    "SYNTAX" => {
                        self.pos += 1;
                        td.syntax = self.syntax()?;
                        break;
                    }
                    _ => break,
                }
            }
            m.types.push(td);
        } else {
            let syntax = self.syntax()?;
            m.types.push(TypeDef { name, syntax, display_hint: None, description: None, is_textual_convention: false });
        }
        Ok(())
    }

    fn string_value(&mut self) -> Option<String> {
        match self.peek() {
            Some(Tok::Str(_)) => match self.next() {
                Some(Tok::Str(s)) => Some(s),
                _ => None,
            },
            _ => None,
        }
    }

    /// Parse a type expression (SYNTAX clause or right side of a type assignment).
    fn syntax(&mut self) -> Result<Syntax, ParseError> {
        let mut parts: Vec<String> = Vec::new();
        // Tag prefix: [APPLICATION 4] IMPLICIT ...
        while self.is_punct('[') {
            self.balanced('[', ']')?;
            if self.is_ident("IMPLICIT") || self.is_ident("EXPLICIT") {
                self.pos += 1;
            }
        }
        let first = self.expect_ident()?;
        let base = match first.as_str() {
            "OCTET" => {
                self.expect_kw("STRING")?;
                "OCTET STRING".to_string()
            }
            "OBJECT" => {
                self.expect_kw("IDENTIFIER")?;
                "OBJECT IDENTIFIER".to_string()
            }
            "SEQUENCE" | "SET" if self.is_ident("OF") => {
                self.pos += 1;
                let inner = self.syntax()?;
                let text = format!("{first} OF {}", inner.text);
                return Ok(Syntax { text, base: format!("{first} OF"), enums: vec![] });
            }
            "SEQUENCE" | "SET" | "CHOICE" => {
                self.balanced('{', '}')?;
                return Ok(Syntax { text: first.clone(), base: first, enums: vec![] });
            }
            _ => first,
        };
        parts.push(base.clone());
        let mut enums = Vec::new();
        if self.is_punct('{') {
            enums = self.named_numbers()?;
            let list: Vec<String> = enums.iter().map(|(n, v)| format!("{n}({v})")).collect();
            parts.push(format!("{{ {} }}", list.join(", ")));
        }
        while self.is_punct('(') {
            parts.push(self.balanced('(', ')')?);
        }
        Ok(Syntax { text: parts.join(" "), base, enums })
    }

    fn named_numbers(&mut self) -> Result<Vec<(String, i64)>, ParseError> {
        self.expect_punct('{')?;
        let mut out = Vec::new();
        loop {
            match self.next() {
                Some(Tok::Punct('}')) => return Ok(out),
                Some(Tok::Ident(n)) => {
                    if self.is_punct('(') {
                        self.pos += 1;
                        if let Some(Tok::Number(v)) = self.next() {
                            out.push((n, v as i64));
                        }
                        self.expect_punct(')')?;
                    }
                }
                Some(_) => {}
                None => return self.err("unterminated enumeration"),
            }
        }
    }

    fn name_list(&mut self) -> Result<Vec<String>, ParseError> {
        self.expect_punct('{')?;
        let mut out = Vec::new();
        loop {
            match self.next() {
                Some(Tok::Punct('}')) => return Ok(out),
                Some(Tok::Ident(s)) if s == "IMPLIED" => {}
                Some(Tok::Ident(s)) => out.push(s),
                Some(_) => {}
                None => return self.err("unterminated list"),
            }
        }
    }

    fn oid_value(&mut self) -> Result<Vec<OidComponent>, ParseError> {
        self.expect_punct('{')?;
        let mut out = Vec::new();
        loop {
            match self.next() {
                Some(Tok::Punct('}')) => return Ok(out),
                Some(Tok::Number(n)) => out.push(OidComponent::Number(self.arc(n)?)),
                Some(Tok::Ident(s)) => {
                    if self.is_punct('(') {
                        self.pos += 1;
                        let n = match self.next() {
                            Some(Tok::Number(n)) => self.arc(n)?,
                            _ => return self.err("expected number in OID component"),
                        };
                        self.expect_punct(')')?;
                        out.push(OidComponent::NamedNumber(s, n));
                    } else {
                        out.push(OidComponent::Name(s));
                    }
                }
                Some(Tok::Punct(_)) => {}
                other => return self.err(format!("unexpected {other:?} in OID value")),
            }
        }
    }

    fn arc(&self, n: i128) -> Result<u32, ParseError> {
        u32::try_from(n).or_else(|_| self.err(format!("OID arc {n} out of range")))
    }

    fn macro_invocation(&mut self, m: &mut Module, name: String, mac: &str, line: usize) -> Result<(), ParseError> {
        let mut d = Definition::new(name, DefKind::from_macro(mac), Vec::new(), line);
        let mut enterprise: Option<String> = None;
        let mut in_revision = false;
        // Inside MODULE-COMPLIANCE / AGENT-CAPABILITIES the SYNTAX/DESCRIPTION clauses
        // belong to sub-statements, so only the first DESCRIPTION is kept.
        loop {
            match self.peek().cloned() {
                None => return self.err(format!("unexpected end of input in {}", d.name)),
                Some(Tok::Assign) => {
                    self.pos += 1;
                    break;
                }
                Some(Tok::Ident(kw)) => {
                    self.pos += 1;
                    match kw.as_str() {
                        "SYNTAX" if d.syntax.is_none() => d.syntax = Some(self.syntax()?),
                        "ACCESS" | "MAX-ACCESS" if d.access.is_none() => d.access = Some(self.expect_ident()?),
                        "STATUS" if d.status.is_none() => d.status = Some(self.expect_ident()?),
                        "DESCRIPTION" => {
                            let s = self.string_value();
                            if d.description.is_none() && !in_revision {
                                d.description = s;
                            }
                        }
                        "REFERENCE" => {
                            let s = self.string_value();
                            if d.reference.is_none() {
                                d.reference = s;
                            }
                        }
                        "REVISION" => {
                            in_revision = true;
                            self.string_value();
                        }
                        "UNITS" => d.units = self.string_value(),
                        "INDEX" if self.is_punct('{') => d.index = self.name_list()?,
                        "AUGMENTS" if self.is_punct('{') => d.augments = self.name_list()?.into_iter().next(),
                        "OBJECTS" | "VARIABLES" | "NOTIFICATIONS" if self.is_punct('{') && d.objects.is_empty() => {
                            d.objects = self.name_list()?
                        }
                        "ENTERPRISE" => enterprise = Some(self.expect_ident()?),
                        "DEFVAL" if self.is_punct('{') => {
                            let t = self.balanced('{', '}')?;
                            d.defval = Some(t.trim_start_matches('{').trim_end_matches('}').trim().to_string());
                        }
                        "END" => {
                            self.pos -= 1;
                            return self.err(format!("missing '::=' in definition of {}", d.name));
                        }
                        _ => {}
                    }
                }
                Some(Tok::Punct('{')) => {
                    self.balanced('{', '}')?;
                }
                Some(Tok::Punct('(')) => {
                    self.balanced('(', ')')?;
                }
                Some(_) => self.pos += 1,
            }
        }
        if d.kind == DefKind::TrapType {
            let n = match self.next() {
                Some(Tok::Number(n)) => self.arc(n)?,
                _ => return self.err("expected trap number"),
            };
            let ent = enterprise.ok_or_else(|| ParseError { line, message: "TRAP-TYPE without ENTERPRISE".into() })?;
            d.oid = vec![OidComponent::Name(ent), OidComponent::Number(0), OidComponent::Number(n)];
        } else if self.is_punct('{') {
            // Value could be an OID or something else entirely (DEFVAL-like); only OIDs matter.
            let save = self.pos;
            match self.oid_value() {
                Ok(oid) if !oid.is_empty() => d.oid = oid,
                _ => {
                    self.pos = save;
                    self.balanced('{', '}')?;
                    return Ok(());
                }
            }
        } else {
            // e.g. `maxValue INTEGER ::= 255` – a plain value assignment, not an OID.
            self.pos += 1;
            return Ok(());
        }
        m.definitions.push(d);
        Ok(())
    }
}

impl Definition {
    fn new(name: String, kind: DefKind, oid: Vec<OidComponent>, line: usize) -> Self {
        Definition {
            name,
            kind,
            oid,
            syntax: None,
            access: None,
            status: None,
            description: None,
            reference: None,
            units: None,
            index: Vec::new(),
            augments: None,
            objects: Vec::new(),
            defval: None,
            line,
        }
    }
}

fn tok_text(t: &Tok) -> String {
    match t {
        Tok::Ident(s) => s.clone(),
        Tok::Number(n) => n.to_string(),
        Tok::Str(s) => format!("\"{s}\""),
        Tok::Literal(s) => s.clone(),
        Tok::Assign => "::=".into(),
        Tok::Range => "..".into(),
        Tok::Punct(c) => c.to_string(),
    }
}

fn join_tokens(parts: &[String]) -> String {
    let mut s = String::new();
    for (i, p) in parts.iter().enumerate() {
        let prev = if i > 0 { parts[i - 1].as_str() } else { "" };
        let tight = i == 0 || p == ".." || prev == ".." || p == ")" || prev == "(" || p == "|" || prev == "|";
        if !tight {
            s.push(' ');
        }
        s.push_str(p);
    }
    s.replace("|", " | ").replace("  ", " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
TEST-MIB DEFINITIONS ::= BEGIN
IMPORTS
    MODULE-IDENTITY, OBJECT-TYPE, Integer32, enterprises FROM SNMPv2-SMI
    DisplayString FROM SNMPv2-TC;

testMIB MODULE-IDENTITY
    LAST-UPDATED "202612070000Z"
    ORGANIZATION "Example"
    CONTACT-INFO "nobody"
    DESCRIPTION "Test module."
    REVISION "202612070000Z"
    DESCRIPTION "First version."
    ::= { enterprises 99999 }

Status ::= TEXTUAL-CONVENTION
    DISPLAY-HINT "d"
    STATUS current
    DESCRIPTION "Up or down."
    SYNTAX INTEGER { up(1), down(2) }

testObjects OBJECT IDENTIFIER ::= { testMIB 1 }

testTable OBJECT-TYPE
    SYNTAX SEQUENCE OF TestEntry
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION "A table."
    ::= { testObjects 1 }

testEntry OBJECT-TYPE
    SYNTAX TestEntry
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION "A row."
    INDEX { testIndex }
    ::= { testTable 1 }

TestEntry ::= SEQUENCE { testIndex Integer32, testName DisplayString }

testIndex OBJECT-TYPE
    SYNTAX Integer32 (1..2147483647)
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION "Index."
    ::= { testEntry 1 }

testName OBJECT-TYPE
    SYNTAX DisplayString (SIZE (0..32))
    UNITS "chars"
    MAX-ACCESS read-write
    STATUS current
    DESCRIPTION "Name, with ""quotes""."
    DEFVAL { "x" }
    ::= { testEntry 2 }

oldTrap TRAP-TYPE
    ENTERPRISE testMIB
    VARIABLES { testName }
    DESCRIPTION "v1 trap"
    ::= 3
END
"#;

    #[test]
    fn parses_sample() {
        let mods = parse_modules(SAMPLE).unwrap();
        assert_eq!(mods.len(), 1);
        let m = &mods[0];
        assert_eq!(m.name, "TEST-MIB");
        assert!(m.imports.contains(&("DisplayString".into(), "SNMPv2-TC".into())));
        let names: Vec<&str> = m.definitions.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["testMIB", "testObjects", "testTable", "testEntry", "testIndex", "testName", "oldTrap"]);
        let ident = &m.definitions[0];
        assert_eq!(ident.description.as_deref(), Some("Test module."));
        let name = &m.definitions[5];
        assert_eq!(name.syntax.as_ref().unwrap().text, "DisplayString (SIZE (0..32))");
        assert_eq!(name.access.as_deref(), Some("read-write"));
        assert_eq!(name.units.as_deref(), Some("chars"));
        assert_eq!(name.description.as_deref(), Some("Name, with \"quotes\"."));
        assert_eq!(m.definitions[3].index, vec!["testIndex".to_string()]);
        let tc = m.types.iter().find(|t| t.name == "Status").unwrap();
        assert_eq!(tc.syntax.enums, vec![("up".to_string(), 1), ("down".to_string(), 2)]);
        assert_eq!(tc.display_hint.as_deref(), Some("d"));
        let trap = &m.definitions[6];
        assert_eq!(trap.kind, DefKind::TrapType);
        assert_eq!(
            trap.oid,
            vec![OidComponent::Name("testMIB".into()), OidComponent::Number(0), OidComponent::Number(3)]
        );
    }
}
