//! A small in-memory SNMP agent (responder).
//!
//! Useful for tests, demos, and trying the MIB browser without real hardware.
//! It serves GET, GETNEXT, GETBULK and SET over v1 and v2c from a sorted map.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::{Arc, Mutex};

use tokio::net::UdpSocket;

use crate::error::Result;
use crate::oid::Oid;
use crate::pdu::{ErrorStatus, Message, Pdu, PduBody, PduType, VarBind, Version};
use crate::value::Value;

/// In-memory agent data and access settings.
#[derive(Debug, Clone)]
pub struct SimpleAgent {
    data: Arc<Mutex<BTreeMap<Oid, Value>>>,
    pub read_community: String,
    pub write_community: String,
}

impl SimpleAgent {
    pub fn new(read_community: &str, write_community: &str) -> Self {
        SimpleAgent {
            data: Arc::new(Mutex::new(BTreeMap::new())),
            read_community: read_community.into(),
            write_community: write_community.into(),
        }
    }

    /// Agent pre-populated with a small system group and interface table.
    pub fn demo() -> Self {
        let a = SimpleAgent::new("public", "private");
        let sys = |n: u32| Oid::from([1, 3, 6, 1, 2, 1, 1, n, 0]);
        a.insert(sys(1), Value::string("snmpkit demo agent"));
        a.insert(sys(2), Value::ObjectId(Oid::from([1, 3, 6, 1, 4, 1, 8072, 3, 2, 10])));
        a.insert(sys(3), Value::TimeTicks(0));
        a.insert(sys(4), Value::string("admin@example.com"));
        a.insert(sys(5), Value::string("demo-agent"));
        a.insert(sys(6), Value::string("Braybrook lab"));
        a.insert(sys(7), Value::Integer(72));
        a.insert(Oid::from([1, 3, 6, 1, 2, 1, 2, 1, 0]), Value::Integer(2));
        for (i, (name, speed)) in [("lo", 10_000_000u32), ("eth0", 1_000_000_000)].iter().enumerate() {
            let idx = i as u32 + 1;
            let col = |c: u32| Oid::from([1, 3, 6, 1, 2, 1, 2, 2, 1, c, idx]);
            a.insert(col(1), Value::Integer(idx as i64));
            a.insert(col(2), Value::string(*name));
            a.insert(col(3), Value::Integer(if i == 0 { 24 } else { 6 }));
            a.insert(col(4), Value::Integer(if i == 0 { 65536 } else { 1500 }));
            a.insert(col(5), Value::Gauge32(*speed));
            let mac = if i == 0 { vec![] } else { vec![0x02, 0x00, 0x5e, 0x10, 0x20, 0x30] };
            a.insert(col(6), Value::OctetString(mac));
            a.insert(col(7), Value::Integer(1));
            a.insert(col(8), Value::Integer(1));
            a.insert(col(10), Value::Counter32(1000 * idx));
            a.insert(col(16), Value::Counter32(2000 * idx));
        }
        a
    }

    pub fn insert(&self, oid: Oid, value: Value) {
        self.data.lock().unwrap().insert(oid, value);
    }

    pub fn get_value(&self, oid: &Oid) -> Option<Value> {
        self.data.lock().unwrap().get(oid).cloned()
    }

    fn next_after(data: &BTreeMap<Oid, Value>, oid: &Oid) -> Option<(Oid, Value)> {
        data.range((Bound::Excluded(oid.clone()), Bound::Unbounded)).next().map(|(k, v)| (k.clone(), v.clone()))
    }

    /// Process one request message and build the response, if any.
    pub fn handle(&self, msg: &Message) -> Option<Message> {
        let PduBody::Pdu(req) = &msg.body else {
            return None;
        };
        let community = String::from_utf8_lossy(&msg.community);
        let is_set = req.pdu_type == PduType::SetRequest;
        let allowed = community == self.write_community || (!is_set && community == self.read_community);
        if !allowed {
            return None; // RFC behaviour: silently drop (and count snmpInBadCommunityNames).
        }
        let v1 = msg.version == Version::V1;
        let mut resp = Pdu::new(PduType::Response, req.request_id, Vec::new());
        let fail = |resp: &mut Pdu, status: ErrorStatus, idx: usize| {
            resp.error_status = status.code();
            resp.error_index = idx as i64 + 1;
            resp.varbinds = req.varbinds.clone();
        };
        let mut data = self.data.lock().unwrap();
        match req.pdu_type {
            PduType::GetRequest => {
                for (i, vb) in req.varbinds.iter().enumerate() {
                    match data.get(&vb.oid) {
                        Some(v) => resp.varbinds.push(VarBind::new(vb.oid.clone(), v.clone())),
                        None if v1 => {
                            fail(&mut resp, ErrorStatus::NoSuchName, i);
                            break;
                        }
                        None => {
                            let exc = if data.keys().any(|k| k.parent().as_ref() == vb.oid.parent().as_ref()) {
                                Value::NoSuchInstance
                            } else {
                                Value::NoSuchObject
                            };
                            resp.varbinds.push(VarBind::new(vb.oid.clone(), exc));
                        }
                    }
                }
            }
            PduType::GetNextRequest => {
                for (i, vb) in req.varbinds.iter().enumerate() {
                    match Self::next_after(&data, &vb.oid) {
                        Some((o, v)) => resp.varbinds.push(VarBind::new(o, v)),
                        None if v1 => {
                            fail(&mut resp, ErrorStatus::NoSuchName, i);
                            break;
                        }
                        None => resp.varbinds.push(VarBind::new(vb.oid.clone(), Value::EndOfMibView)),
                    }
                }
            }
            PduType::GetBulkRequest if !v1 => {
                let n = (req.error_status.max(0) as usize).min(req.varbinds.len());
                let m = req.error_index.clamp(0, 1000) as usize;
                for vb in &req.varbinds[..n] {
                    let (o, v) = Self::next_after(&data, &vb.oid).unwrap_or((vb.oid.clone(), Value::EndOfMibView));
                    resp.varbinds.push(VarBind::new(o, v));
                }
                let mut cursors: Vec<Oid> = req.varbinds[n..].iter().map(|v| v.oid.clone()).collect();
                'rep: for _ in 0..m {
                    let mut all_end = true;
                    for c in cursors.iter_mut() {
                        match Self::next_after(&data, c) {
                            Some((o, v)) => {
                                *c = o.clone();
                                resp.varbinds.push(VarBind::new(o, v));
                                all_end = false;
                            }
                            None => resp.varbinds.push(VarBind::new(c.clone(), Value::EndOfMibView)),
                        }
                    }
                    if all_end || resp.varbinds.len() > 2000 {
                        break 'rep;
                    }
                }
            }
            PduType::SetRequest => {
                // Validate everything first so the SET is all-or-nothing.
                for (i, vb) in req.varbinds.iter().enumerate() {
                    match data.get(&vb.oid) {
                        None => {
                            fail(&mut resp, if v1 { ErrorStatus::NoSuchName } else { ErrorStatus::NoCreation }, i);
                            return Some(Message::new(msg.version, msg.community.clone(), resp));
                        }
                        Some(old) if std::mem::discriminant(old) != std::mem::discriminant(&vb.value) => {
                            fail(&mut resp, if v1 { ErrorStatus::BadValue } else { ErrorStatus::WrongType }, i);
                            return Some(Message::new(msg.version, msg.community.clone(), resp));
                        }
                        _ => {}
                    }
                }
                for vb in &req.varbinds {
                    data.insert(vb.oid.clone(), vb.value.clone());
                }
                resp.varbinds = req.varbinds.clone();
            }
            _ => return None,
        }
        Some(Message::new(msg.version, msg.community.clone(), resp))
    }

    /// Serve requests on `socket` forever. sysUpTime.0 is kept current if present.
    pub async fn serve(self, socket: UdpSocket) -> Result<()> {
        let start = std::time::Instant::now();
        let uptime_oid = Oid::from([1, 3, 6, 1, 2, 1, 1, 3, 0]);
        let mut buf = vec![0u8; 65_535];
        loop {
            let (n, peer) = socket.recv_from(&mut buf).await?;
            if self.get_value(&uptime_oid).is_some() {
                self.insert(uptime_oid.clone(), Value::TimeTicks((start.elapsed().as_millis() / 10) as u32));
            }
            let Ok(msg) = Message::decode(&buf[..n]) else {
                continue;
            };
            if let Some(resp) = self.handle(&msg) {
                socket.send_to(&resp.encode(), peer).await?;
            }
        }
    }
}
