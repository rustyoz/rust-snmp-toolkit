//! Trap and inform receiver.

use std::net::{IpAddr, SocketAddr};
use std::time::SystemTime;

use tokio::net::UdpSocket;

use crate::client::{snmp_trap_oid_0, sys_uptime_0};
use crate::error::{DecodeError, Result};
use crate::oid::Oid;
use crate::pdu::{Message, Pdu, PduBody, PduType, TrapV1Pdu, VarBind, Version};
use crate::value::Value;

/// What kind of notification was received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum NotificationKind {
    TrapV1,
    TrapV2,
    Inform,
}

/// Fields specific to an SNMPv1 Trap-PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct V1Fields {
    pub enterprise: Oid,
    pub agent_addr: IpAddr,
    pub generic_trap: i64,
    pub specific_trap: i64,
}

/// A received trap or inform, normalised so v1 and v2c look alike.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Notification {
    pub source: SocketAddr,
    #[cfg_attr(feature = "serde", serde(serialize_with = "ser_time"))]
    pub received: SystemTime,
    pub version: Version,
    pub community: String,
    pub kind: NotificationKind,
    /// sysUpTime of the sender, in hundredths of a second.
    pub uptime: Option<u32>,
    /// snmpTrapOID (for v1 traps, converted per RFC 3584).
    pub trap_oid: Option<Oid>,
    pub v1: Option<V1Fields>,
    /// Bindings other than sysUpTime.0 and snmpTrapOID.0.
    pub varbinds: Vec<VarBind>,
}

#[cfg(feature = "serde")]
fn ser_time<S: serde::Serializer>(t: &SystemTime, s: S) -> std::result::Result<S::Ok, S::Error> {
    let secs = t.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
    s.serialize_f64(secs)
}

impl Notification {
    /// Build a notification from a decoded message, or `None` if it isn't a trap or inform.
    pub fn from_message(msg: Message, source: SocketAddr, received: SystemTime) -> Option<Self> {
        let community = String::from_utf8_lossy(&msg.community).into_owned();
        match msg.body {
            PduBody::TrapV1(t) => Some(Self::from_v1(t, source, received, community)),
            PduBody::Pdu(p) => {
                let kind = match p.pdu_type {
                    PduType::TrapV2 => NotificationKind::TrapV2,
                    PduType::InformRequest => NotificationKind::Inform,
                    _ => return None,
                };
                let mut uptime = None;
                let mut trap_oid = None;
                let mut varbinds = Vec::with_capacity(p.varbinds.len());
                for vb in p.varbinds {
                    match (&vb.value, vb.oid == sys_uptime_0(), vb.oid == snmp_trap_oid_0()) {
                        (Value::TimeTicks(t), true, _) => uptime = Some(*t),
                        (Value::ObjectId(o), _, true) => trap_oid = Some(o.clone()),
                        _ => varbinds.push(vb),
                    }
                }
                Some(Notification {
                    source,
                    received,
                    version: msg.version,
                    community,
                    kind,
                    uptime,
                    trap_oid,
                    v1: None,
                    varbinds,
                })
            }
        }
    }

    fn from_v1(t: TrapV1Pdu, source: SocketAddr, received: SystemTime, community: String) -> Self {
        Notification {
            source,
            received,
            version: Version::V1,
            community,
            kind: NotificationKind::TrapV1,
            uptime: Some(t.timestamp),
            trap_oid: Some(t.trap_oid()),
            v1: Some(V1Fields {
                enterprise: t.enterprise.clone(),
                agent_addr: IpAddr::V4(t.agent_addr),
                generic_trap: t.generic_trap,
                specific_trap: t.specific_trap,
            }),
            varbinds: t.varbinds,
        }
    }
}

/// Listens for traps and informs on a UDP socket. Informs are acknowledged automatically.
#[derive(Debug)]
pub struct TrapListener {
    socket: UdpSocket,
    /// If set, notifications with any other community are dropped (and informs not acknowledged).
    pub community_filter: Option<Vec<String>>,
    buf: Vec<u8>,
}

/// Something that arrived on the trap port.
#[derive(Debug)]
pub enum Received {
    Notification(Notification),
    /// A packet that could not be decoded, with the reason.
    Malformed {
        source: SocketAddr,
        error: DecodeError,
        bytes: Vec<u8>,
    },
    /// A valid SNMP message that wasn't a notification, or was filtered out.
    Ignored {
        source: SocketAddr,
        reason: String,
    },
}

impl TrapListener {
    /// Bind to e.g. `0.0.0.0:162` (port 162 normally needs elevated privileges).
    pub async fn bind(addr: &str) -> Result<Self> {
        let socket = UdpSocket::bind(addr).await?;
        Ok(TrapListener { socket, community_filter: None, buf: vec![0u8; 65_535] })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }

    /// Wait for the next packet.
    pub async fn recv(&mut self) -> Result<Received> {
        let (n, source) = self.socket.recv_from(&mut self.buf).await?;
        let received = SystemTime::now();
        let bytes = &self.buf[..n];
        let msg = match Message::decode(bytes) {
            Ok(m) => m,
            Err(error) => return Ok(Received::Malformed { source, error, bytes: bytes.to_vec() }),
        };
        if let Some(allowed) = &self.community_filter {
            let c = String::from_utf8_lossy(&msg.community);
            if !allowed.iter().any(|a| *a == c) {
                return Ok(Received::Ignored { source, reason: format!("community '{c}' not accepted") });
            }
        }
        let ack = match &msg.body {
            PduBody::Pdu(p) if p.pdu_type == PduType::InformRequest => {
                let mut resp = Pdu::new(PduType::Response, p.request_id, p.varbinds.clone());
                resp.error_status = 0;
                Some(Message::new(msg.version, msg.community.clone(), resp).encode())
            }
            _ => None,
        };
        match Notification::from_message(msg, source, received) {
            Some(n) => {
                if let Some(ack) = ack {
                    self.socket.send_to(&ack, source).await?;
                }
                Ok(Received::Notification(n))
            }
            None => Ok(Received::Ignored { source, reason: "not a trap or inform".into() }),
        }
    }

    /// Wait for the next valid notification, skipping malformed or ignored packets.
    pub async fn next_notification(&mut self) -> Result<Notification> {
        loop {
            if let Received::Notification(n) = self.recv().await? {
                return Ok(n);
            }
        }
    }
}
