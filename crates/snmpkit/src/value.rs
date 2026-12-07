//! SNMP variable values (the SMI data types).

use std::fmt;
use std::net::Ipv4Addr;

use crate::ber::{self, tag, Reader};
use crate::error::DecodeError;
use crate::oid::Oid;

/// A value carried in a variable binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Integer(i64),
    OctetString(Vec<u8>),
    Null,
    ObjectId(Oid),
    IpAddress(Ipv4Addr),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    Opaque(Vec<u8>),
    Counter64(u64),
    /// SNMPv2 exception: the object does not exist on the agent.
    NoSuchObject,
    /// SNMPv2 exception: the object exists but this instance does not.
    NoSuchInstance,
    /// SNMPv2 exception: no more objects after this one.
    EndOfMibView,
}

impl Value {
    /// The SMI type name, as net-snmp style tools print it.
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Integer(_) => "INTEGER",
            Value::OctetString(_) => "STRING",
            Value::Null => "NULL",
            Value::ObjectId(_) => "OID",
            Value::IpAddress(_) => "IpAddress",
            Value::Counter32(_) => "Counter32",
            Value::Gauge32(_) => "Gauge32",
            Value::TimeTicks(_) => "Timeticks",
            Value::Opaque(_) => "Opaque",
            Value::Counter64(_) => "Counter64",
            Value::NoSuchObject => "noSuchObject",
            Value::NoSuchInstance => "noSuchInstance",
            Value::EndOfMibView => "endOfMibView",
        }
    }

    /// True for the three SNMPv2 exception values.
    pub fn is_exception(&self) -> bool {
        matches!(self, Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMibView)
    }

    /// Convenience constructor for an OCTET STRING from text.
    pub fn string(s: impl Into<String>) -> Value {
        Value::OctetString(s.into().into_bytes())
    }

    /// Return the value as text if it is a printable OCTET STRING.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::OctetString(b) => std::str::from_utf8(b).ok().filter(|s| is_printable(s)),
            _ => None,
        }
    }

    /// Value as an unsigned integer, for any of the numeric types.
    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            Value::Integer(i) => u64::try_from(i).ok(),
            Value::Counter32(v) | Value::Gauge32(v) | Value::TimeTicks(v) => Some(v as u64),
            Value::Counter64(v) => Some(v),
            _ => None,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Value::Integer(v) => ber::encode_integer(tag::INTEGER, *v, out),
            Value::OctetString(b) => ber::encode_tlv(tag::OCTET_STRING, b, out),
            Value::Null => ber::encode_tlv(tag::NULL, &[], out),
            Value::ObjectId(o) => ber::encode_oid(o, out),
            Value::IpAddress(a) => ber::encode_tlv(tag::IP_ADDRESS, &a.octets(), out),
            Value::Counter32(v) => ber::encode_unsigned(tag::COUNTER32, *v as u64, out),
            Value::Gauge32(v) => ber::encode_unsigned(tag::GAUGE32, *v as u64, out),
            Value::TimeTicks(v) => ber::encode_unsigned(tag::TIMETICKS, *v as u64, out),
            Value::Opaque(b) => ber::encode_tlv(tag::OPAQUE, b, out),
            Value::Counter64(v) => ber::encode_unsigned(tag::COUNTER64, *v, out),
            Value::NoSuchObject => ber::encode_tlv(tag::NO_SUCH_OBJECT, &[], out),
            Value::NoSuchInstance => ber::encode_tlv(tag::NO_SUCH_INSTANCE, &[], out),
            Value::EndOfMibView => ber::encode_tlv(tag::END_OF_MIB_VIEW, &[], out),
        }
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Value, DecodeError> {
        let (t, c) = r.read_tlv()?;
        let u32_of = |c: &[u8]| -> Result<u32, DecodeError> {
            u32::try_from(ber::decode_unsigned(c)?).map_err(|_| DecodeError::IntegerOverflow)
        };
        Ok(match t {
            tag::INTEGER => Value::Integer(ber::decode_integer(c)?),
            tag::OCTET_STRING => Value::OctetString(c.to_vec()),
            tag::NULL => Value::Null,
            tag::OBJECT_IDENTIFIER => Value::ObjectId(ber::decode_oid(c)?),
            tag::IP_ADDRESS => {
                let o: [u8; 4] = c.try_into().map_err(|_| DecodeError::InvalidLength)?;
                Value::IpAddress(Ipv4Addr::from(o))
            }
            tag::COUNTER32 => Value::Counter32(u32_of(c)?),
            tag::GAUGE32 => Value::Gauge32(u32_of(c)?),
            tag::TIMETICKS => Value::TimeTicks(u32_of(c)?),
            tag::OPAQUE => Value::Opaque(c.to_vec()),
            tag::COUNTER64 => Value::Counter64(ber::decode_unsigned(c)?),
            tag::NO_SUCH_OBJECT => Value::NoSuchObject,
            tag::NO_SUCH_INSTANCE => Value::NoSuchInstance,
            tag::END_OF_MIB_VIEW => Value::EndOfMibView,
            other => return Err(DecodeError::UnsupportedTag(other)),
        })
    }
}

fn is_printable(s: &str) -> bool {
    s.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
}

/// Format bytes as space separated upper-case hex.
pub fn hex_string(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(" ")
}

/// Format TimeTicks (hundredths of a second) as `d days, h:mm:ss.cc`.
pub fn format_timeticks(t: u32) -> String {
    let cs = t % 100;
    let s = t / 100;
    let (d, h, m, sec) = (s / 86400, (s / 3600) % 24, (s / 60) % 60, s % 60);
    if d > 0 {
        format!("{d} day{}, {h}:{m:02}:{sec:02}.{cs:02}", if d == 1 { "" } else { "s" })
    } else {
        format!("{h}:{m:02}:{sec:02}.{cs:02}")
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Integer(v) => write!(f, "{v}"),
            Value::OctetString(b) => match std::str::from_utf8(b) {
                Ok(s) if is_printable(s) => write!(f, "\"{s}\""),
                _ => write!(f, "{}", hex_string(b)),
            },
            Value::Null => f.write_str("NULL"),
            Value::ObjectId(o) => write!(f, "{o}"),
            Value::IpAddress(a) => write!(f, "{a}"),
            Value::Counter32(v) | Value::Gauge32(v) => write!(f, "{v}"),
            Value::TimeTicks(t) => write!(f, "({t}) {}", format_timeticks(*t)),
            Value::Opaque(b) => write!(f, "{}", hex_string(b)),
            Value::Counter64(v) => write!(f, "{v}"),
            Value::NoSuchObject => f.write_str("No Such Object available on this agent at this OID"),
            Value::NoSuchInstance => f.write_str("No Such Instance currently exists at this OID"),
            Value::EndOfMibView => f.write_str("No more variables left in this MIB View"),
        }
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Value {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("Value", 2)?;
        st.serialize_field("type", self.type_name())?;
        match self {
            Value::Integer(v) => st.serialize_field("value", v)?,
            Value::Counter32(v) | Value::Gauge32(v) | Value::TimeTicks(v) => st.serialize_field("value", v)?,
            Value::Counter64(v) => st.serialize_field("value", v)?,
            Value::OctetString(b) => match self.as_str() {
                Some(t) => st.serialize_field("value", t)?,
                None => st.serialize_field("value", &hex_string(b))?,
            },
            other => st.serialize_field("value", &other.to_string())?,
        }
        st.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all() {
        let vals = vec![
            Value::Integer(-42),
            Value::string("hello"),
            Value::Null,
            Value::ObjectId("1.3.6.1.6.3.1.1.5.1".parse().unwrap()),
            Value::IpAddress(Ipv4Addr::new(192, 168, 1, 254)),
            Value::Counter32(u32::MAX),
            Value::Gauge32(1_000_000_000),
            Value::TimeTicks(123_456),
            Value::Opaque(vec![1, 2, 3]),
            Value::Counter64(u64::MAX),
            Value::NoSuchObject,
            Value::NoSuchInstance,
            Value::EndOfMibView,
        ];
        for v in vals {
            let mut out = Vec::new();
            v.encode(&mut out);
            let mut r = Reader::new(&out);
            assert_eq!(Value::decode(&mut r).unwrap(), v);
            assert!(r.is_empty());
        }
    }

    #[test]
    fn display() {
        assert_eq!(Value::TimeTicks(8_640_100).to_string(), "(8640100) 1 day, 0:00:01.00");
        assert_eq!(Value::OctetString(vec![0x00, 0x1A, 0xFF]).to_string(), "00 1A FF");
        assert_eq!(Value::string("Linux").to_string(), "\"Linux\"");
    }
}

/// Error from [`parse_typed`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {kind} value '{text}': {reason}")]
pub struct ValueParseError {
    pub kind: String,
    pub text: String,
    pub reason: String,
}

/// Parse a value given a net-snmp style type letter:
///
/// | letter | type | example |
/// |---|---|---|
/// | `i` | INTEGER | `-5` |
/// | `u` | Gauge32 / Unsigned32 | `100` |
/// | `c` | Counter32 | `7` |
/// | `C` | Counter64 | `7` |
/// | `t` | TimeTicks | `12345` |
/// | `a` | IpAddress | `10.0.0.1` |
/// | `o` | OBJECT IDENTIFIER (numeric) | `1.3.6.1.4.1` |
/// | `s` | OCTET STRING (text) | `hello` |
/// | `x` | OCTET STRING (hex) | `00 1A ff` or `001aff` |
/// | `d` | OCTET STRING (decimal bytes) | `10.0.0.1` |
/// | `n` | NULL | |
pub fn parse_typed(kind: char, text: &str) -> Result<Value, ValueParseError> {
    let err =
        |reason: &str| ValueParseError { kind: kind.to_string(), text: text.to_string(), reason: reason.to_string() };
    let t = text.trim();
    let num = |t: &str| -> Result<u64, ValueParseError> {
        let t = t.replace('_', "");
        if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            u64::from_str_radix(h, 16).map_err(|_| err("not a number"))
        } else {
            t.parse::<u64>().map_err(|_| err("not a non-negative number"))
        }
    };
    let u32_of = |t: &str| -> Result<u32, ValueParseError> {
        u32::try_from(num(t)?).map_err(|_| err("out of range for 32 bits"))
    };
    Ok(match kind {
        'i' => Value::Integer(t.parse::<i64>().map_err(|_| err("not an integer"))?),
        'u' => Value::Gauge32(u32_of(t)?),
        'c' => Value::Counter32(u32_of(t)?),
        'C' => Value::Counter64(num(t)?),
        't' => Value::TimeTicks(u32_of(t)?),
        'a' => Value::IpAddress(t.parse().map_err(|_| err("not an IPv4 address"))?),
        'o' => Value::ObjectId(t.parse().map_err(|_| err("not a numeric OID"))?),
        's' => Value::OctetString(text.as_bytes().to_vec()),
        'x' => Value::OctetString(parse_hex(t).ok_or_else(|| err("not a hex string"))?),
        'd' => Value::OctetString(
            t.split(['.', ' ', ':'])
                .filter(|p| !p.is_empty())
                .map(|p| p.parse::<u8>())
                .collect::<Result<_, _>>()
                .map_err(|_| err("bytes must be 0-255"))?,
        ),
        'n' => Value::Null,
        _ => return Err(err("unknown type letter (use i u c C t a o s x d n)")),
    })
}

/// Parse hex such as `001AFF`, `00 1A FF`, `00:1a:ff` or `0x001aff`.
pub fn parse_hex(t: &str) -> Option<Vec<u8>> {
    let t = t.trim();
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    let parts: Vec<&str> = t.split([' ', ':', '-']).filter(|p| !p.is_empty()).collect();
    if parts.len() > 1 {
        return parts.iter().map(|p| u8::from_str_radix(p, 16).ok()).collect();
    }
    if t.len() % 2 != 0 {
        return None;
    }
    (0..t.len()).step_by(2).map(|i| t.get(i..i + 2).and_then(|b| u8::from_str_radix(b, 16).ok())).collect()
}

#[cfg(test)]
mod parse_tests {
    use super::*;

    #[test]
    fn typed() {
        assert_eq!(parse_typed('i', "-3").unwrap(), Value::Integer(-3));
        assert_eq!(parse_typed('x', "00:1a:FF").unwrap(), Value::OctetString(vec![0, 0x1a, 0xff]));
        assert_eq!(parse_typed('x', "001aff").unwrap(), Value::OctetString(vec![0, 0x1a, 0xff]));
        assert_eq!(parse_typed('d', "10.0.0.1").unwrap(), Value::OctetString(vec![10, 0, 0, 1]));
        assert_eq!(parse_typed('a', "10.0.0.1").unwrap(), Value::IpAddress(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(parse_typed('u', "-1").is_err());
        assert!(parse_typed('c', "4294967296").is_err());
    }
}
