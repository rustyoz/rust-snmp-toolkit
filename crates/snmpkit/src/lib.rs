//! # snmpkit
//!
//! An SNMP v1/v2c toolkit for Rust:
//!
//! * [`ber`], [`pdu`], [`value`]: BER codec and SNMP message types
//! * [`client::Client`]: async manager with get, get-next, get-bulk, set and walk
//! * [`trap::TrapListener`]: trap and inform receiver (informs are acknowledged)
//! * [`mib::MibTree`]: SMIv1/SMIv2 MIB parser with name and OID lookup and value formatting
//! * [`agent::SimpleAgent`]: a small in-memory agent for tests and demos
//!
//! ```no_run
//! # async fn demo() -> snmpkit::Result<()> {
//! use snmpkit::{Client, ClientConfig, MibTree};
//! let mibs = MibTree::with_builtin();
//! let client = Client::connect("192.0.2.1", ClientConfig::default()).await?;
//! for vb in client.walk(&mibs.resolve("system").unwrap()).await? {
//!     println!("{} = {}", mibs.name_of(&vb.oid, false), mibs.format_value(&vb.oid, &vb.value));
//! }
//! # Ok(()) }
//! ```

pub mod agent;
pub mod ber;
pub mod client;
pub mod error;
pub mod mib;
pub mod oid;
pub mod pdu;
pub mod trap;
pub mod value;

pub use client::{Client, ClientConfig};
pub use error::{DecodeError, Result, SnmpError};
pub use mib::MibTree;
pub use oid::Oid;
pub use pdu::{ErrorStatus, Message, Pdu, PduType, VarBind, Version};
pub use trap::{Notification, NotificationKind, TrapListener};
pub use value::Value;
