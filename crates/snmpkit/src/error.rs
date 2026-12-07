//! Error types for the library.

use thiserror::Error;

/// Errors produced while encoding or decoding BER data.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DecodeError {
    #[error("unexpected end of input")]
    Truncated,
    #[error("unexpected tag 0x{found:02x}, expected 0x{expected:02x}")]
    UnexpectedTag { expected: u8, found: u8 },
    #[error("unsupported tag 0x{0:02x}")]
    UnsupportedTag(u8),
    #[error("invalid length encoding")]
    InvalidLength,
    #[error("integer value out of range")]
    IntegerOverflow,
    #[error("invalid object identifier encoding")]
    InvalidOid,
    #[error("unsupported SNMP version {0}")]
    UnsupportedVersion(i64),
    #[error("trailing data after message")]
    TrailingData,
}

/// Errors produced by the SNMP client and trap listener.
#[derive(Debug, Error)]
pub enum SnmpError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("decode error: {0}")]
    Decode(#[from] DecodeError),
    #[error("request timed out after {0} attempt(s)")]
    Timeout(u32),
    #[error("agent returned error-status {status} at index {index}")]
    Agent { status: crate::pdu::ErrorStatus, index: u32 },
    #[error("invalid OID: {0}")]
    InvalidOid(String),
    #[error("{0}")]
    Other(String),
}

pub type Result<T, E = SnmpError> = std::result::Result<T, E>;
