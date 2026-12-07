//! SNMP messages and PDUs for v1 and v2c.
//!
//! SNMPv3 uses a different outer message (with USM security parameters and a scoped PDU)
//! but reuses [`Pdu`] unchanged, so v3 support can be added as another [`Message`] encoder
//! without touching the PDU layer.

use std::fmt;
use std::net::Ipv4Addr;

use crate::ber::{self, tag, Reader};
use crate::error::DecodeError;
use crate::oid::Oid;
use crate::value::Value;

/// SNMP protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum Version {
    V1,
    V2c,
}

impl Version {
    pub fn wire_value(self) -> i64 {
        match self {
            Version::V1 => 0,
            Version::V2c => 1,
        }
    }

    pub fn from_wire(v: i64) -> Result<Self, DecodeError> {
        match v {
            0 => Ok(Version::V1),
            1 => Ok(Version::V2c),
            other => Err(DecodeError::UnsupportedVersion(other)),
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Version::V1 => "v1",
            Version::V2c => "v2c",
        })
    }
}

impl std::str::FromStr for Version {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "1" | "v1" => Ok(Version::V1),
            "2" | "2c" | "v2" | "v2c" => Ok(Version::V2c),
            "3" | "v3" => Err("SNMPv3 is not supported yet".into()),
            _ => Err(format!("unknown SNMP version '{s}'")),
        }
    }
}

/// Error status returned by an agent (RFC 3416).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorStatus {
    NoError,
    TooBig,
    NoSuchName,
    BadValue,
    ReadOnly,
    GenErr,
    NoAccess,
    WrongType,
    WrongLength,
    WrongEncoding,
    WrongValue,
    NoCreation,
    InconsistentValue,
    ResourceUnavailable,
    CommitFailed,
    UndoFailed,
    AuthorizationError,
    NotWritable,
    InconsistentName,
    Unknown(i64),
}

impl ErrorStatus {
    const TABLE: [ErrorStatus; 19] = [
        ErrorStatus::NoError,
        ErrorStatus::TooBig,
        ErrorStatus::NoSuchName,
        ErrorStatus::BadValue,
        ErrorStatus::ReadOnly,
        ErrorStatus::GenErr,
        ErrorStatus::NoAccess,
        ErrorStatus::WrongType,
        ErrorStatus::WrongLength,
        ErrorStatus::WrongEncoding,
        ErrorStatus::WrongValue,
        ErrorStatus::NoCreation,
        ErrorStatus::InconsistentValue,
        ErrorStatus::ResourceUnavailable,
        ErrorStatus::CommitFailed,
        ErrorStatus::UndoFailed,
        ErrorStatus::AuthorizationError,
        ErrorStatus::NotWritable,
        ErrorStatus::InconsistentName,
    ];

    pub fn from_code(c: i64) -> Self {
        usize::try_from(c).ok().and_then(|i| Self::TABLE.get(i).copied()).unwrap_or(ErrorStatus::Unknown(c))
    }

    pub fn code(self) -> i64 {
        match self {
            ErrorStatus::Unknown(c) => c,
            s => Self::TABLE.iter().position(|x| *x == s).unwrap() as i64,
        }
    }
}

impl fmt::Display for ErrorStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorStatus::Unknown(c) => write!(f, "unknown({c})"),
            s => {
                let name = format!("{s:?}");
                let mut chars = name.chars();
                let first = chars.next().unwrap().to_ascii_lowercase();
                write!(f, "{first}{}({})", chars.as_str(), s.code())
            }
        }
    }
}

/// A variable binding: an OID and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct VarBind {
    pub oid: Oid,
    pub value: Value,
}

impl VarBind {
    pub fn new(oid: Oid, value: Value) -> Self {
        VarBind { oid, value }
    }

    /// A binding with a NULL value, as used in requests.
    pub fn null(oid: Oid) -> Self {
        VarBind { oid, value: Value::Null }
    }
}

impl fmt::Display for VarBind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} = {}: {}", self.oid, self.value.type_name(), self.value)
    }
}

/// The type of a [`Pdu`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum PduType {
    GetRequest,
    GetNextRequest,
    Response,
    SetRequest,
    GetBulkRequest,
    InformRequest,
    TrapV2,
    Report,
}

impl PduType {
    pub fn tag(self) -> u8 {
        match self {
            PduType::GetRequest => tag::GET_REQUEST,
            PduType::GetNextRequest => tag::GET_NEXT_REQUEST,
            PduType::Response => tag::RESPONSE,
            PduType::SetRequest => tag::SET_REQUEST,
            PduType::GetBulkRequest => tag::GET_BULK_REQUEST,
            PduType::InformRequest => tag::INFORM_REQUEST,
            PduType::TrapV2 => tag::TRAP_V2,
            PduType::Report => tag::REPORT,
        }
    }

    pub fn from_tag(t: u8) -> Option<Self> {
        Some(match t {
            tag::GET_REQUEST => PduType::GetRequest,
            tag::GET_NEXT_REQUEST => PduType::GetNextRequest,
            tag::RESPONSE => PduType::Response,
            tag::SET_REQUEST => PduType::SetRequest,
            tag::GET_BULK_REQUEST => PduType::GetBulkRequest,
            tag::INFORM_REQUEST => PduType::InformRequest,
            tag::TRAP_V2 => PduType::TrapV2,
            tag::REPORT => PduType::Report,
            _ => return None,
        })
    }
}

/// A standard PDU (everything except the SNMPv1 Trap-PDU).
///
/// For GetBulkRequest, `error_status` holds non-repeaters and `error_index`
/// holds max-repetitions, exactly as on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdu {
    pub pdu_type: PduType,
    pub request_id: i32,
    pub error_status: i64,
    pub error_index: i64,
    pub varbinds: Vec<VarBind>,
}

impl Pdu {
    pub fn new(pdu_type: PduType, request_id: i32, varbinds: Vec<VarBind>) -> Self {
        Pdu { pdu_type, request_id, error_status: 0, error_index: 0, varbinds }
    }

    pub fn get_bulk(request_id: i32, non_repeaters: u32, max_repetitions: u32, varbinds: Vec<VarBind>) -> Self {
        Pdu {
            pdu_type: PduType::GetBulkRequest,
            request_id,
            error_status: non_repeaters as i64,
            error_index: max_repetitions as i64,
            varbinds,
        }
    }

    pub fn status(&self) -> ErrorStatus {
        ErrorStatus::from_code(self.error_status)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        ber::encode_constructed(self.pdu_type.tag(), out, |o| {
            ber::encode_integer(tag::INTEGER, self.request_id as i64, o);
            ber::encode_integer(tag::INTEGER, self.error_status, o);
            ber::encode_integer(tag::INTEGER, self.error_index, o);
            encode_varbinds(&self.varbinds, o);
        });
    }

    fn decode(pdu_type: PduType, mut r: Reader<'_>) -> Result<Self, DecodeError> {
        let request_id = r.read_integer()? as i32;
        let error_status = r.read_integer()?;
        let error_index = r.read_integer()?;
        let varbinds = decode_varbinds(&mut r)?;
        Ok(Pdu { pdu_type, request_id, error_status, error_index, varbinds })
    }
}

/// Generic trap types for SNMPv1 traps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenericTrap {
    ColdStart,
    WarmStart,
    LinkDown,
    LinkUp,
    AuthenticationFailure,
    EgpNeighborLoss,
    EnterpriseSpecific,
    Unknown(i64),
}

impl GenericTrap {
    pub fn from_code(c: i64) -> Self {
        match c {
            0 => GenericTrap::ColdStart,
            1 => GenericTrap::WarmStart,
            2 => GenericTrap::LinkDown,
            3 => GenericTrap::LinkUp,
            4 => GenericTrap::AuthenticationFailure,
            5 => GenericTrap::EgpNeighborLoss,
            6 => GenericTrap::EnterpriseSpecific,
            c => GenericTrap::Unknown(c),
        }
    }
}

/// The SNMPv1 Trap-PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrapV1Pdu {
    pub enterprise: Oid,
    pub agent_addr: Ipv4Addr,
    pub generic_trap: i64,
    pub specific_trap: i64,
    pub timestamp: u32,
    pub varbinds: Vec<VarBind>,
}

impl TrapV1Pdu {
    /// The equivalent SNMPv2 snmpTrapOID value, per RFC 3584 section 3.1.
    pub fn trap_oid(&self) -> Oid {
        if (0..6).contains(&self.generic_trap) {
            Oid::from([1, 3, 6, 1, 6, 3, 1, 1, 5]).child(self.generic_trap as u32 + 1)
        } else {
            self.enterprise.join(&[0, self.specific_trap as u32])
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        ber::encode_constructed(tag::TRAP_V1, out, |o| {
            ber::encode_oid(&self.enterprise, o);
            ber::encode_tlv(tag::IP_ADDRESS, &self.agent_addr.octets(), o);
            ber::encode_integer(tag::INTEGER, self.generic_trap, o);
            ber::encode_integer(tag::INTEGER, self.specific_trap, o);
            ber::encode_unsigned(tag::TIMETICKS, self.timestamp as u64, o);
            encode_varbinds(&self.varbinds, o);
        });
    }

    fn decode(mut r: Reader<'_>) -> Result<Self, DecodeError> {
        let enterprise = r.read_oid()?;
        let addr = r.expect(tag::IP_ADDRESS)?;
        let agent_addr = <[u8; 4]>::try_from(addr).map(Ipv4Addr::from).unwrap_or(Ipv4Addr::UNSPECIFIED);
        let generic_trap = r.read_integer()?;
        let specific_trap = r.read_integer()?;
        let ts = ber::decode_unsigned(r.expect(tag::TIMETICKS)?)?;
        let varbinds = decode_varbinds(&mut r)?;
        Ok(TrapV1Pdu { enterprise, agent_addr, generic_trap, specific_trap, timestamp: ts as u32, varbinds })
    }
}

/// The PDU carried in a community-based message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PduBody {
    Pdu(Pdu),
    TrapV1(TrapV1Pdu),
}

/// A community-based (v1/v2c) SNMP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub version: Version,
    pub community: Vec<u8>,
    pub body: PduBody,
}

impl Message {
    pub fn new(version: Version, community: impl Into<Vec<u8>>, pdu: Pdu) -> Self {
        Message { version, community: community.into(), body: PduBody::Pdu(pdu) }
    }

    pub fn pdu(&self) -> Option<&Pdu> {
        match &self.body {
            PduBody::Pdu(p) => Some(p),
            PduBody::TrapV1(_) => None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        ber::encode_constructed(tag::SEQUENCE, &mut out, |o| {
            ber::encode_integer(tag::INTEGER, self.version.wire_value(), o);
            ber::encode_tlv(tag::OCTET_STRING, &self.community, o);
            match &self.body {
                PduBody::Pdu(p) => p.encode(o),
                PduBody::TrapV1(t) => t.encode(o),
            }
        });
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, DecodeError> {
        let mut outer = Reader::new(buf);
        let mut r = outer.sequence(tag::SEQUENCE)?;
        let version = Version::from_wire(r.read_integer()?)?;
        let community = r.read_octet_string()?.to_vec();
        let (t, content) = r.read_tlv()?;
        let body = if t == tag::TRAP_V1 {
            PduBody::TrapV1(TrapV1Pdu::decode(Reader::new(content))?)
        } else {
            let pt = PduType::from_tag(t).ok_or(DecodeError::UnsupportedTag(t))?;
            PduBody::Pdu(Pdu::decode(pt, Reader::new(content))?)
        };
        Ok(Message { version, community, body })
    }
}

fn encode_varbinds(vbs: &[VarBind], out: &mut Vec<u8>) {
    ber::encode_constructed(tag::SEQUENCE, out, |o| {
        for vb in vbs {
            ber::encode_constructed(tag::SEQUENCE, o, |o| {
                ber::encode_oid(&vb.oid, o);
                vb.value.encode(o);
            });
        }
    });
}

fn decode_varbinds(r: &mut Reader<'_>) -> Result<Vec<VarBind>, DecodeError> {
    let mut list = r.sequence(tag::SEQUENCE)?;
    let mut out = Vec::new();
    while !list.is_empty() {
        let mut vb = list.sequence(tag::SEQUENCE)?;
        let oid = vb.read_oid()?;
        let value = Value::decode(&mut vb)?;
        out.push(VarBind { oid, value });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_request_matches_reference_bytes() {
        // snmpget -v2c -c public host 1.3.6.1.2.1.1.1.0 with request-id 1
        let msg = Message::new(
            Version::V2c,
            "public",
            Pdu::new(PduType::GetRequest, 1, vec![VarBind::null("1.3.6.1.2.1.1.1.0".parse().unwrap())]),
        );
        let expected: [u8; 40] = [
            0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xA0, 0x19, 0x02, 0x01, 0x01,
            0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0E, 0x30, 0x0C, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01,
            0x01, 0x00, 0x05, 0x00,
        ];
        let enc = msg.encode();
        assert_eq!(enc, expected);
        assert_eq!(Message::decode(&enc).unwrap(), msg);
    }

    #[test]
    fn trap_v1_roundtrip() {
        let t = TrapV1Pdu {
            enterprise: "1.3.6.1.4.1.8072".parse().unwrap(),
            agent_addr: Ipv4Addr::new(10, 0, 0, 1),
            generic_trap: 6,
            specific_trap: 17,
            timestamp: 1234,
            varbinds: vec![VarBind::new("1.3.6.1.2.1.1.5.0".parse().unwrap(), Value::string("router1"))],
        };
        let msg = Message { version: Version::V1, community: b"public".to_vec(), body: PduBody::TrapV1(t.clone()) };
        let dec = Message::decode(&msg.encode()).unwrap();
        assert_eq!(dec, msg);
        assert_eq!(t.trap_oid().to_string(), "1.3.6.1.4.1.8072.0.17");
    }

    #[test]
    fn error_status_names() {
        assert_eq!(ErrorStatus::from_code(2).to_string(), "noSuchName(2)");
        assert_eq!(ErrorStatus::NotWritable.code(), 17);
        assert_eq!(ErrorStatus::from_code(99), ErrorStatus::Unknown(99));
    }
}
