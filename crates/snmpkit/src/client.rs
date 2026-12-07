//! Async SNMP v1/v2c manager (client).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::error::{Result, SnmpError};
use crate::oid::Oid;
use crate::pdu::{ErrorStatus, Message, Pdu, PduBody, PduType, TrapV1Pdu, VarBind, Version};
use crate::value::Value;

/// Default UDP port for SNMP agents.
pub const AGENT_PORT: u16 = 161;
/// Default UDP port for trap receivers.
pub const TRAP_PORT: u16 = 162;

/// Settings shared by every request a [`Client`] makes.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub version: Version,
    pub community: String,
    /// Time to wait for each attempt.
    pub timeout: Duration,
    /// Extra attempts after the first one times out.
    pub retries: u32,
    /// max-repetitions used by [`Client::walk`] on v2c.
    pub max_repetitions: u32,
}

impl Default for ClientConfig {
    fn default() -> Self {
        ClientConfig {
            version: Version::V2c,
            community: "public".into(),
            timeout: Duration::from_secs(2),
            retries: 1,
            max_repetitions: 20,
        }
    }
}

/// Resolve `host`, `host:port`, `[v6addr]` or `[v6addr]:port`, using `default_port` when none is given.
pub async fn resolve(target: &str, default_port: u16) -> Result<SocketAddr> {
    let t = target.trim();
    let with_port = if t.parse::<SocketAddr>().is_ok() {
        t.to_string()
    } else if t.starts_with('[') {
        if t.ends_with(']') {
            format!("{t}:{default_port}")
        } else {
            t.to_string()
        }
    } else if t.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{t}]:{default_port}")
    } else if t.contains(':') {
        t.to_string()
    } else {
        format!("{t}:{default_port}")
    };
    let addr = tokio::net::lookup_host(with_port.as_str()).await?.next();
    addr.ok_or_else(|| SnmpError::Other(format!("could not resolve '{target}'")))
}

/// An SNMP manager session bound to one agent.
#[derive(Debug)]
pub struct Client {
    socket: UdpSocket,
    peer: SocketAddr,
    config: ClientConfig,
    next_id: AtomicI32,
}

impl Client {
    /// Create a client for `target` (see [`resolve`] for accepted forms; port defaults to 161).
    pub async fn connect(target: &str, config: ClientConfig) -> Result<Self> {
        let peer = resolve(target, AGENT_PORT).await?;
        Self::with_addr(peer, config).await
    }

    pub async fn with_addr(peer: SocketAddr, config: ClientConfig) -> Result<Self> {
        let bind: SocketAddr = if peer.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
        let socket = UdpSocket::bind(bind).await?;
        socket.connect(peer).await?;
        // Seed request ids from the clock so restarted tools don't reuse recent ids.
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as i32 & 0x3FFF_FFFF)
            .unwrap_or(1);
        Ok(Client { socket, peer, config, next_id: AtomicI32::new(seed.max(1)) })
    }

    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    fn request_id(&self) -> i32 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if id <= 0 {
            self.next_id.store(2, Ordering::Relaxed);
            1
        } else {
            id
        }
    }

    /// Send a PDU and wait for the matching Response, retrying on timeout.
    /// The response is returned even when it carries a non-zero error-status.
    pub async fn send_pdu(&self, mut pdu: Pdu) -> Result<Pdu> {
        pdu.request_id = self.request_id();
        let id = pdu.request_id;
        let bytes = Message::new(self.config.version, self.config.community.as_bytes(), pdu).encode();
        let mut buf = vec![0u8; 65_535];
        let attempts = self.config.retries + 1;
        for _ in 0..attempts {
            self.socket.send(&bytes).await?;
            let deadline = tokio::time::Instant::now() + self.config.timeout;
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let n = match timeout(remaining, self.socket.recv(&mut buf)).await {
                    Err(_) => break,
                    Ok(r) => r?,
                };
                // Ignore anything that isn't a well-formed response to this request.
                if let Ok(Message { body: PduBody::Pdu(resp), .. }) = Message::decode(&buf[..n]) {
                    if resp.request_id == id && resp.pdu_type == PduType::Response {
                        return Ok(resp);
                    }
                }
            }
        }
        Err(SnmpError::Timeout(attempts))
    }

    async fn request(&self, pdu: Pdu) -> Result<Vec<VarBind>> {
        let resp = self.send_pdu(pdu).await?;
        match resp.status() {
            ErrorStatus::NoError => Ok(resp.varbinds),
            status => Err(SnmpError::Agent { status, index: resp.error_index.max(0) as u32 }),
        }
    }

    pub async fn get(&self, oids: &[Oid]) -> Result<Vec<VarBind>> {
        let vbs = oids.iter().cloned().map(VarBind::null).collect();
        self.request(Pdu::new(PduType::GetRequest, 0, vbs)).await
    }

    pub async fn get_next(&self, oids: &[Oid]) -> Result<Vec<VarBind>> {
        let vbs = oids.iter().cloned().map(VarBind::null).collect();
        self.request(Pdu::new(PduType::GetNextRequest, 0, vbs)).await
    }

    /// GetBulkRequest (v2c only).
    pub async fn get_bulk(&self, non_repeaters: u32, max_repetitions: u32, oids: &[Oid]) -> Result<Vec<VarBind>> {
        if self.config.version == Version::V1 {
            return Err(SnmpError::Other("GetBulk is not available in SNMPv1".into()));
        }
        let vbs = oids.iter().cloned().map(VarBind::null).collect();
        self.request(Pdu::get_bulk(0, non_repeaters, max_repetitions, vbs)).await
    }

    pub async fn set(&self, varbinds: Vec<VarBind>) -> Result<Vec<VarBind>> {
        self.request(Pdu::new(PduType::SetRequest, 0, varbinds)).await
    }

    /// Walk the subtree under `root`, calling `f` for each binding as it arrives.
    /// Uses GetBulk on v2c and GetNext on v1. Returns the number of bindings seen.
    pub async fn walk_with(&self, root: &Oid, mut f: impl FnMut(&VarBind)) -> Result<usize> {
        let mut current = root.clone();
        let mut count = 0usize;
        loop {
            let batch = match self.config.version {
                Version::V2c => {
                    self.get_bulk(0, self.config.max_repetitions.max(1), std::slice::from_ref(&current)).await?
                }
                Version::V1 => match self.get_next(std::slice::from_ref(&current)).await {
                    Err(SnmpError::Agent { status: ErrorStatus::NoSuchName, .. }) => return Ok(count),
                    r => r?,
                },
            };
            if batch.is_empty() {
                return Ok(count);
            }
            for vb in batch {
                if vb.value == Value::EndOfMibView || !vb.oid.starts_with(root) || vb.oid == *root && count > 0 {
                    return Ok(count);
                }
                if vb.oid <= current {
                    return Err(SnmpError::Other(format!("agent returned OIDs out of order at {}", vb.oid)));
                }
                current = vb.oid.clone();
                count += 1;
                f(&vb);
            }
        }
    }

    /// Walk the subtree under `root` and collect the results.
    pub async fn walk(&self, root: &Oid) -> Result<Vec<VarBind>> {
        let mut out = Vec::new();
        self.walk_with(root, |vb| out.push(vb.clone())).await?;
        Ok(out)
    }

    /// Send an SNMPv2 trap (fire and forget). `sysUpTime.0` and `snmpTrapOID.0` are prepended.
    pub async fn trap_v2(&self, uptime: u32, trap_oid: Oid, varbinds: Vec<VarBind>) -> Result<()> {
        let pdu = Pdu::new(PduType::TrapV2, self.request_id(), notification_varbinds(uptime, trap_oid, varbinds));
        let bytes = Message::new(self.config.version, self.config.community.as_bytes(), pdu).encode();
        self.socket.send(&bytes).await?;
        Ok(())
    }

    /// Send an InformRequest and wait for the receiver's acknowledgement.
    pub async fn inform(&self, uptime: u32, trap_oid: Oid, varbinds: Vec<VarBind>) -> Result<()> {
        let pdu = Pdu::new(PduType::InformRequest, 0, notification_varbinds(uptime, trap_oid, varbinds));
        self.request(pdu).await.map(|_| ())
    }

    /// Send an SNMPv1 Trap-PDU (fire and forget).
    pub async fn trap_v1(&self, trap: TrapV1Pdu) -> Result<()> {
        let msg = Message {
            version: Version::V1,
            community: self.config.community.as_bytes().to_vec(),
            body: PduBody::TrapV1(trap),
        };
        self.socket.send(&msg.encode()).await?;
        Ok(())
    }
}

/// OID of sysUpTime.0.
pub fn sys_uptime_0() -> Oid {
    Oid::from([1, 3, 6, 1, 2, 1, 1, 3, 0])
}

/// OID of snmpTrapOID.0.
pub fn snmp_trap_oid_0() -> Oid {
    Oid::from([1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0])
}

fn notification_varbinds(uptime: u32, trap_oid: Oid, rest: Vec<VarBind>) -> Vec<VarBind> {
    let mut v = vec![
        VarBind::new(sys_uptime_0(), Value::TimeTicks(uptime)),
        VarBind::new(snmp_trap_oid_0(), Value::ObjectId(trap_oid)),
    ];
    v.extend(rest);
    v
}
