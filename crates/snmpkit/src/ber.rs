//! Minimal BER (Basic Encoding Rules) encoder and decoder covering what SNMP needs.
//!
//! SNMP only uses single-byte tags, definite lengths and a small set of universal and
//! application types, so this is deliberately small rather than a general ASN.1 library.

use crate::error::DecodeError;
use crate::oid::Oid;

pub mod tag {
    pub const INTEGER: u8 = 0x02;
    pub const OCTET_STRING: u8 = 0x04;
    pub const NULL: u8 = 0x05;
    pub const OBJECT_IDENTIFIER: u8 = 0x06;
    pub const SEQUENCE: u8 = 0x30;

    pub const IP_ADDRESS: u8 = 0x40;
    pub const COUNTER32: u8 = 0x41;
    pub const GAUGE32: u8 = 0x42;
    pub const TIMETICKS: u8 = 0x43;
    pub const OPAQUE: u8 = 0x44;
    pub const COUNTER64: u8 = 0x46;

    pub const NO_SUCH_OBJECT: u8 = 0x80;
    pub const NO_SUCH_INSTANCE: u8 = 0x81;
    pub const END_OF_MIB_VIEW: u8 = 0x82;

    pub const GET_REQUEST: u8 = 0xA0;
    pub const GET_NEXT_REQUEST: u8 = 0xA1;
    pub const RESPONSE: u8 = 0xA2;
    pub const SET_REQUEST: u8 = 0xA3;
    pub const TRAP_V1: u8 = 0xA4;
    pub const GET_BULK_REQUEST: u8 = 0xA5;
    pub const INFORM_REQUEST: u8 = 0xA6;
    pub const TRAP_V2: u8 = 0xA7;
    pub const REPORT: u8 = 0xA8;
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

pub fn encode_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = (len as u64).to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (8 - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

pub fn encode_tlv(tag: u8, content: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    encode_length(content.len(), out);
    out.extend_from_slice(content);
}

/// Encode a signed integer using the minimal two's complement form.
pub fn encode_integer(tag: u8, v: i64, out: &mut Vec<u8>) {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let b = bytes[start];
        let next_high = bytes[start + 1] & 0x80;
        if (b == 0x00 && next_high == 0) || (b == 0xFF && next_high != 0) {
            start += 1;
        } else {
            break;
        }
    }
    encode_tlv(tag, &bytes[start..], out);
}

/// Encode an unsigned integer (Counter32, Gauge32, TimeTicks, Counter64).
pub fn encode_unsigned(tag: u8, v: u64, out: &mut Vec<u8>) {
    let bytes = v.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(7);
    let mut content = Vec::with_capacity(9);
    if bytes[skip] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(&bytes[skip..]);
    encode_tlv(tag, &content, out);
}

fn encode_base128(mut v: u32, out: &mut Vec<u8>) {
    let mut tmp = [0u8; 5];
    let mut i = tmp.len();
    loop {
        i -= 1;
        tmp[i] = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    let last = tmp.len() - 1;
    for (j, b) in tmp.iter().enumerate().skip(i) {
        out.push(if j == last { *b } else { *b | 0x80 });
    }
}

pub fn encode_oid(oid: &Oid, out: &mut Vec<u8>) {
    let arcs = oid.arcs();
    let mut content = Vec::with_capacity(arcs.len() + 4);
    match arcs.len() {
        0 => content.push(0),
        1 => encode_base128(arcs[0] * 40, &mut content),
        _ => {
            encode_base128(arcs[0] * 40 + arcs[1], &mut content);
            for &a in &arcs[2..] {
                encode_base128(a, &mut content);
            }
        }
    }
    encode_tlv(tag::OBJECT_IDENTIFIER, &content, out);
}

/// Wrap whatever `f` writes in a constructed TLV with the given tag.
pub fn encode_constructed(tag: u8, out: &mut Vec<u8>, f: impl FnOnce(&mut Vec<u8>)) {
    let mut inner = Vec::new();
    f(&mut inner);
    encode_tlv(tag, &inner, out);
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

/// A cursor over a BER encoded buffer.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub fn peek_tag(&self) -> Result<u8, DecodeError> {
        self.buf.get(self.pos).copied().ok_or(DecodeError::Truncated)
    }

    fn read_length(&mut self) -> Result<usize, DecodeError> {
        let first = *self.buf.get(self.pos).ok_or(DecodeError::Truncated)?;
        self.pos += 1;
        if first & 0x80 == 0 {
            return Ok(first as usize);
        }
        let n = (first & 0x7F) as usize;
        if n == 0 || n > 4 {
            return Err(DecodeError::InvalidLength);
        }
        let bytes = self.buf.get(self.pos..self.pos + n).ok_or(DecodeError::Truncated)?;
        self.pos += n;
        Ok(bytes.iter().fold(0usize, |acc, b| (acc << 8) | *b as usize))
    }

    /// Read any TLV, returning its tag and content bytes.
    pub fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), DecodeError> {
        let tag = self.peek_tag()?;
        self.pos += 1;
        let len = self.read_length()?;
        let content = self.buf.get(self.pos..self.pos + len).ok_or(DecodeError::Truncated)?;
        self.pos += len;
        Ok((tag, content))
    }

    /// Read a TLV that must have the given tag.
    pub fn expect(&mut self, expected: u8) -> Result<&'a [u8], DecodeError> {
        let (found, content) = self.read_tlv()?;
        if found != expected {
            return Err(DecodeError::UnexpectedTag { expected, found });
        }
        Ok(content)
    }

    /// Read a constructed TLV with the given tag and return a reader over its contents.
    pub fn sequence(&mut self, expected: u8) -> Result<Reader<'a>, DecodeError> {
        self.expect(expected).map(Reader::new)
    }

    pub fn read_integer(&mut self) -> Result<i64, DecodeError> {
        decode_integer(self.expect(tag::INTEGER)?)
    }

    pub fn read_octet_string(&mut self) -> Result<&'a [u8], DecodeError> {
        self.expect(tag::OCTET_STRING)
    }

    pub fn read_oid(&mut self) -> Result<Oid, DecodeError> {
        decode_oid(self.expect(tag::OBJECT_IDENTIFIER)?)
    }
}

pub fn decode_integer(content: &[u8]) -> Result<i64, DecodeError> {
    if content.is_empty() {
        return Ok(0);
    }
    if content.len() > 8 {
        return Err(DecodeError::IntegerOverflow);
    }
    let mut v: i64 = if content[0] & 0x80 != 0 { -1 } else { 0 };
    for b in content {
        v = (v << 8) | *b as i64;
    }
    Ok(v)
}

pub fn decode_unsigned(content: &[u8]) -> Result<u64, DecodeError> {
    let trimmed = match content {
        [0, rest @ ..] if !rest.is_empty() => rest,
        c => c,
    };
    if trimmed.len() > 8 {
        return Err(DecodeError::IntegerOverflow);
    }
    Ok(trimmed.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64))
}

pub fn decode_oid(content: &[u8]) -> Result<Oid, DecodeError> {
    if content.is_empty() {
        return Err(DecodeError::InvalidOid);
    }
    let mut arcs = Vec::with_capacity(content.len() + 1);
    let mut acc: u64 = 0;
    let mut first = true;
    for (i, b) in content.iter().enumerate() {
        acc = (acc << 7) | (*b & 0x7F) as u64;
        if acc > u32::MAX as u64 + 80 {
            return Err(DecodeError::InvalidOid);
        }
        if b & 0x80 == 0 {
            if first {
                let (x, y) = if acc < 40 {
                    (0, acc)
                } else if acc < 80 {
                    (1, acc - 40)
                } else {
                    (2, acc - 80)
                };
                arcs.push(x as u32);
                arcs.push(u32::try_from(y).map_err(|_| DecodeError::InvalidOid)?);
                first = false;
            } else {
                arcs.push(acc as u32);
            }
            acc = 0;
        } else if i == content.len() - 1 {
            return Err(DecodeError::InvalidOid);
        }
    }
    Ok(Oid::new(arcs))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int_roundtrip(v: i64) {
        let mut out = Vec::new();
        encode_integer(tag::INTEGER, v, &mut out);
        let mut r = Reader::new(&out);
        assert_eq!(r.read_integer().unwrap(), v, "value {v} encoded {out:02x?}");
    }

    #[test]
    fn integers() {
        for v in [0, 1, 127, 128, 255, 256, -1, -128, -129, i32::MAX as i64, i32::MIN as i64, i64::MAX, i64::MIN] {
            int_roundtrip(v);
        }
        let mut out = Vec::new();
        encode_integer(tag::INTEGER, 128, &mut out);
        assert_eq!(out, [0x02, 0x02, 0x00, 0x80]);
        out.clear();
        encode_integer(tag::INTEGER, -129, &mut out);
        assert_eq!(out, [0x02, 0x02, 0xFF, 0x7F]);
    }

    #[test]
    fn unsigned() {
        for v in [0u64, 1, 0x80, 0xFFFF_FFFF, u64::MAX] {
            let mut out = Vec::new();
            encode_unsigned(tag::COUNTER64, v, &mut out);
            let mut r = Reader::new(&out);
            let c = r.expect(tag::COUNTER64).unwrap();
            assert_eq!(decode_unsigned(c).unwrap(), v);
        }
    }

    #[test]
    fn oids() {
        let o: Oid = "1.3.6.1.4.1.2680.1.2.7.3.2.0".parse().unwrap();
        let mut out = Vec::new();
        encode_oid(&o, &mut out);
        assert_eq!(&out[..4], &[0x06, 0x0D, 0x2B, 0x06]);
        let mut r = Reader::new(&out);
        assert_eq!(r.read_oid().unwrap(), o);

        let big: Oid = "2.999.4294967295".parse().unwrap();
        out.clear();
        encode_oid(&big, &mut out);
        assert_eq!(Reader::new(&out).read_oid().unwrap(), big);
    }

    #[test]
    fn long_lengths() {
        let content = vec![0x41u8; 300];
        let mut out = Vec::new();
        encode_tlv(tag::OCTET_STRING, &content, &mut out);
        assert_eq!(&out[..4], &[0x04, 0x82, 0x01, 0x2C]);
        assert_eq!(Reader::new(&out).read_octet_string().unwrap(), &content[..]);
    }

    #[test]
    fn truncated() {
        assert_eq!(Reader::new(&[0x04, 0x05, 0x01]).read_tlv(), Err(DecodeError::Truncated));
    }
}
