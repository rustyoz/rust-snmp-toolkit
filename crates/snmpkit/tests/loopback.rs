//! End-to-end tests: client and trap listener against the in-memory agent over UDP loopback.

use std::time::Duration;

use snmpkit::agent::SimpleAgent;
use snmpkit::pdu::TrapV1Pdu;
use snmpkit::{
    Client, ClientConfig, ErrorStatus, MibTree, NotificationKind, Oid, SnmpError, TrapListener, Value, VarBind, Version,
};
use tokio::net::UdpSocket;

async fn start_agent() -> (SimpleAgent, std::net::SocketAddr) {
    let agent = SimpleAgent::demo();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(agent.clone().serve(sock));
    (agent, addr)
}

fn cfg(version: Version, community: &str) -> ClientConfig {
    ClientConfig {
        version,
        community: community.into(),
        timeout: Duration::from_millis(300),
        retries: 0,
        max_repetitions: 3,
    }
}

fn oid(s: &str) -> Oid {
    MibTree::with_builtin().resolve(s).unwrap()
}

#[tokio::test]
async fn get_and_getnext_v2c() {
    let (_a, addr) = start_agent().await;
    let c = Client::with_addr(addr, cfg(Version::V2c, "public")).await.unwrap();
    let r = c.get(&[oid("sysName.0"), oid("sysLocation.0"), oid("sysName.1")]).await.unwrap();
    assert_eq!(r[0].value, Value::string("demo-agent"));
    assert_eq!(r[1].value, Value::string("Braybrook lab"));
    assert_eq!(r[2].value, Value::NoSuchInstance);
    let n = c.get_next(&[oid("sysName")]).await.unwrap();
    assert_eq!(n[0].oid, oid("sysName.0"));
}

#[tokio::test]
async fn walk_v1_and_v2c_agree() {
    let (_a, addr) = start_agent().await;
    let v1 = Client::with_addr(addr, cfg(Version::V1, "public")).await.unwrap();
    let v2 = Client::with_addr(addr, cfg(Version::V2c, "public")).await.unwrap();
    let root = oid("ifTable");
    let a = v1.walk(&root).await.unwrap();
    let b = v2.walk(&root).await.unwrap();
    assert_eq!(a.len(), 20);
    assert_eq!(a, b);
    assert!(a.iter().all(|vb| vb.oid.starts_with(&root)));
    // Walking to the end of the MIB must terminate cleanly in both versions.
    assert!(v1.walk(&oid("ifEntry.16")).await.unwrap().len() == 2);
    assert!(v2.walk(&oid("ifEntry.16")).await.unwrap().len() == 2);
}

#[tokio::test]
async fn get_bulk_returns_repetitions() {
    let (_a, addr) = start_agent().await;
    let c = Client::with_addr(addr, cfg(Version::V2c, "public")).await.unwrap();
    let r = c.get_bulk(1, 2, &[oid("sysDescr"), oid("ifDescr")]).await.unwrap();
    assert_eq!(r.len(), 3);
    assert_eq!(r[0].oid, oid("sysDescr.0"));
    assert_eq!(r[1].oid, oid("ifDescr.1"));
    assert_eq!(r[2].oid, oid("ifDescr.2"));
}

#[tokio::test]
async fn set_requires_write_community_and_type() {
    let (agent, addr) = start_agent().await;
    let ro = Client::with_addr(addr, cfg(Version::V2c, "public")).await.unwrap();
    let rw = Client::with_addr(addr, cfg(Version::V2c, "private")).await.unwrap();
    let target = oid("sysContact.0");
    // Wrong community: the agent drops it, so we time out.
    let e = ro.set(vec![VarBind::new(target.clone(), Value::string("x"))]).await.unwrap_err();
    assert!(matches!(e, SnmpError::Timeout(1)));
    // Wrong type.
    let e = rw.set(vec![VarBind::new(target.clone(), Value::Integer(1))]).await.unwrap_err();
    assert!(matches!(e, SnmpError::Agent { status: ErrorStatus::WrongType, index: 1 }));
    rw.set(vec![VarBind::new(target.clone(), Value::string("Russell"))]).await.unwrap();
    assert_eq!(agent.get_value(&target), Some(Value::string("Russell")));
}

#[tokio::test]
async fn v1_get_missing_is_no_such_name() {
    let (_a, addr) = start_agent().await;
    let c = Client::with_addr(addr, cfg(Version::V1, "public")).await.unwrap();
    let e = c.get(&[oid("sysName.0"), oid("sysName.9")]).await.unwrap_err();
    assert!(matches!(e, SnmpError::Agent { status: ErrorStatus::NoSuchName, index: 2 }));
}

#[tokio::test]
async fn traps_and_informs_are_received() {
    let mut listener = TrapListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recv = tokio::spawn(async move {
        let mut got = Vec::new();
        for _ in 0..3 {
            got.push(listener.next_notification().await.unwrap());
        }
        got
    });

    let v2 = Client::with_addr(addr, cfg(Version::V2c, "public")).await.unwrap();
    v2.trap_v2(4200, oid("linkDown"), vec![VarBind::new(oid("ifIndex.2"), Value::Integer(2))]).await.unwrap();
    // inform() only returns Ok once the listener has acknowledged it.
    let mut c = cfg(Version::V2c, "public");
    c.timeout = Duration::from_secs(2);
    let inf = Client::with_addr(addr, c).await.unwrap();
    inf.inform(4300, oid("coldStart"), vec![]).await.unwrap();
    let v1 = Client::with_addr(addr, cfg(Version::V1, "public")).await.unwrap();
    v1.trap_v1(TrapV1Pdu {
        enterprise: "1.3.6.1.4.1.8072".parse().unwrap(),
        agent_addr: "10.1.2.3".parse().unwrap(),
        generic_trap: 3,
        specific_trap: 0,
        timestamp: 99,
        varbinds: vec![],
    })
    .await
    .unwrap();

    let got = tokio::time::timeout(Duration::from_secs(5), recv).await.unwrap().unwrap();
    assert_eq!(got[0].kind, NotificationKind::TrapV2);
    assert_eq!(got[0].trap_oid, Some(oid("linkDown")));
    assert_eq!(got[0].uptime, Some(4200));
    assert_eq!(got[0].varbinds.len(), 1);
    assert_eq!(got[1].kind, NotificationKind::Inform);
    assert_eq!(got[1].trap_oid, Some(oid("coldStart")));
    assert_eq!(got[2].kind, NotificationKind::TrapV1);
    assert_eq!(got[2].trap_oid, Some(oid("linkUp")));
    assert_eq!(got[2].v1.as_ref().unwrap().agent_addr.to_string(), "10.1.2.3");
}
