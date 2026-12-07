//! DISPLAY-HINT formatting (RFC 2579 section 3.1).

/// Format an OCTET STRING according to a display hint such as `255a`, `1x:` or `1d.1d.1d.1d`.
/// Returns `None` if the hint can't be parsed.
pub fn format_octets(hint: &str, data: &[u8]) -> Option<String> {
    let specs = parse_octet_hint(hint)?;
    let mut out = String::new();
    let mut pos = 0;
    let mut si = 0;
    while pos < data.len() {
        let spec = &specs[si.min(specs.len() - 1)];
        si += 1;
        let reps = if spec.repeat {
            let r = data[pos] as usize;
            pos += 1;
            r
        } else {
            1
        };
        for r in 0..reps {
            if pos >= data.len() {
                break;
            }
            let take = spec.len.min(data.len() - pos);
            let chunk = &data[pos..pos + take];
            pos += take;
            match spec.fmt {
                'x' => chunk.iter().for_each(|b| out.push_str(&format!("{b:02x}"))),
                'd' => out.push_str(&be_uint(chunk).to_string()),
                'o' => out.push_str(&format!("{:o}", be_uint(chunk))),
                'a' | 't' => out.push_str(&String::from_utf8_lossy(chunk)),
                _ => return None,
            }
            let last_rep = r + 1 == reps;
            if pos < data.len() {
                match (spec.repeat && last_rep, spec.term, spec.sep) {
                    (true, Some(t), _) => out.push(t),
                    (_, _, Some(s)) => out.push(s),
                    _ => {}
                }
            }
        }
    }
    Some(out)
}

/// Format an INTEGER according to a hint such as `d-2`, `x`, `o` or `b`.
pub fn format_integer(hint: &str, v: i64) -> Option<String> {
    let mut chars = hint.chars();
    match chars.next()? {
        'd' => {
            let rest = chars.as_str();
            if rest.is_empty() {
                return Some(v.to_string());
            }
            let places: usize = rest.strip_prefix('-')?.parse().ok()?;
            let neg = v < 0;
            let digits = format!("{:0>width$}", v.unsigned_abs(), width = places + 1);
            let (int, frac) = digits.split_at(digits.len() - places);
            Some(format!("{}{int}.{frac}", if neg { "-" } else { "" }))
        }
        'x' => Some(format!("{v:x}")),
        'o' => Some(format!("{v:o}")),
        'b' => Some(format!("{v:b}")),
        _ => None,
    }
}

struct Spec {
    repeat: bool,
    len: usize,
    fmt: char,
    sep: Option<char>,
    term: Option<char>,
}

fn parse_octet_hint(hint: &str) -> Option<Vec<Spec>> {
    let c: Vec<char> = hint.chars().collect();
    let mut i = 0;
    let mut specs = Vec::new();
    while i < c.len() {
        let repeat = c[i] == '*';
        if repeat {
            i += 1;
        }
        let start = i;
        while i < c.len() && c[i].is_ascii_digit() {
            i += 1;
        }
        let len: usize = c[start..i].iter().collect::<String>().parse().ok()?;
        let fmt = *c.get(i)?;
        if !matches!(fmt, 'x' | 'd' | 'o' | 'a' | 't') {
            return None;
        }
        i += 1;
        let is_sep = |ch: char| !ch.is_ascii_digit() && ch != '*';
        let sep = c.get(i).copied().filter(|ch| is_sep(*ch));
        if sep.is_some() {
            i += 1;
        }
        let term = if repeat {
            let t = c.get(i).copied().filter(|ch| is_sep(*ch));
            if t.is_some() {
                i += 1;
            }
            t
        } else {
            None
        };
        specs.push(Spec { repeat, len, fmt, sep, term });
    }
    if specs.is_empty() {
        None
    } else {
        Some(specs)
    }
}

fn be_uint(b: &[u8]) -> u128 {
    b.iter().fold(0u128, |a, x| (a << 8) | *x as u128)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn octet_hints() {
        assert_eq!(format_octets("1x:", &[0x00, 0x1b, 0x21, 0xaa, 0xbb, 0xcc]).unwrap(), "00:1b:21:aa:bb:cc");
        assert_eq!(format_octets("255a", b"hello").unwrap(), "hello");
        assert_eq!(format_octets("1d.1d.1d.1d", &[10, 0, 0, 1]).unwrap(), "10.0.0.1");
        assert_eq!(
            format_octets("2d-1d-1d,1d:1d:1d.1d,1a1d:1d", &[0x07, 0xEA, 12, 7, 15, 59, 30, 0, b'+', 11, 0]).unwrap(),
            "2026-12-7,15:59:30.0,+11:0"
        );
    }

    #[test]
    fn integer_hints() {
        assert_eq!(format_integer("d-2", 1234).unwrap(), "12.34");
        assert_eq!(format_integer("d-2", -5).unwrap(), "-0.05");
        assert_eq!(format_integer("x", 255).unwrap(), "ff");
    }
}
