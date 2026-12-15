//! Background SNMP work. Requests run on a tokio runtime and report back over a channel,
//! waking the UI with `request_repaint`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use eframe::egui;
use snmpkit::agent::SimpleAgent;
use snmpkit::trap::Received;
use snmpkit::{Client, ClientConfig, Notification, Oid, VarBind};

/// Messages from background tasks to the UI.
pub enum Event {
    /// Results for request `op` (walks deliver several batches).
    Rows {
        op: u64,
        rows: Vec<VarBind>,
    },
    Done {
        op: u64,
        count: usize,
        elapsed: Duration,
    },
    Failed {
        op: u64,
        error: String,
    },
    TrapListening(SocketAddr),
    Trap(Box<Notification>),
    TrapNote(String),
    TrapFailed(String),
    AgentStarted(SocketAddr),
    AgentFailed(String),
    /// Result of the MIB file or folder dialog; `None` if it was cancelled.
    MibsPicked(Option<Vec<PathBuf>>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Get,
    GetNext,
    GetBulk,
    Walk,
    Table,
    Set,
}

impl Operation {
    pub fn label(self) -> &'static str {
        match self {
            Operation::Get => "GET",
            Operation::GetNext => "GETNEXT",
            Operation::GetBulk => "GETBULK",
            Operation::Walk => "WALK",
            Operation::Table => "TABLE",
            Operation::Set => "SET",
        }
    }
}

pub struct Request {
    pub op_id: u64,
    pub op: Operation,
    pub target: String,
    pub config: ClientConfig,
    pub oid: Oid,
    pub set_value: Option<VarBind>,
    pub non_repeaters: u32,
}

/// Run one request, streaming results back.
pub async fn run_request(req: Request, tx: Sender<Event>, ctx: egui::Context) {
    let start = Instant::now();
    let op = req.op_id;
    let send = |e: Event| {
        let _ = tx.send(e);
        ctx.request_repaint();
    };
    let result: snmpkit::Result<usize> = async {
        let client = Client::connect(&req.target, req.config.clone()).await?;
        let oids = std::slice::from_ref(&req.oid);
        match req.op {
            Operation::Get => deliver(&send, op, client.get(oids).await?),
            Operation::GetNext => deliver(&send, op, client.get_next(oids).await?),
            Operation::GetBulk => {
                deliver(&send, op, client.get_bulk(req.non_repeaters, req.config.max_repetitions, oids).await?)
            }
            Operation::Set => {
                let vb = req.set_value.clone().expect("set value");
                deliver(&send, op, client.set(vec![vb]).await?)
            }
            Operation::Walk | Operation::Table => {
                let mut batch = Vec::new();
                let mut last_flush = Instant::now();
                let n = client
                    .walk_with(&req.oid, |vb| {
                        batch.push(vb.clone());
                        if batch.len() >= 200 || last_flush.elapsed() > Duration::from_millis(100) {
                            send(Event::Rows { op, rows: std::mem::take(&mut batch) });
                            last_flush = Instant::now();
                        }
                    })
                    .await?;
                if !batch.is_empty() {
                    send(Event::Rows { op, rows: batch });
                }
                if n == 0 && req.op == Operation::Walk {
                    // Walking a single instance: fall back to GET, as snmpwalk does.
                    return deliver(&send, op, client.get(oids).await?);
                }
                Ok(n)
            }
        }
    }
    .await;
    match result {
        Ok(count) => send(Event::Done { op, count, elapsed: start.elapsed() }),
        Err(e) => send(Event::Failed { op, error: e.to_string() }),
    }
}

fn deliver(send: &impl Fn(Event), op: u64, rows: Vec<VarBind>) -> snmpkit::Result<usize> {
    let n = rows.len();
    send(Event::Rows { op, rows });
    Ok(n)
}

/// Listen for traps until the task is aborted.
pub async fn run_trap_listener(bind: String, tx: Sender<Event>, ctx: egui::Context) {
    let send = |e: Event| {
        let _ = tx.send(e);
        ctx.request_repaint();
    };
    let mut listener = match snmpkit::TrapListener::bind(&bind).await {
        Ok(l) => l,
        Err(e) => {
            let hint =
                if bind.ends_with(":162") { " (port 162 needs administrator/root rights; try port 1162)" } else { "" };
            send(Event::TrapFailed(format!("could not listen on {bind}: {e}{hint}")));
            return;
        }
    };
    if let Ok(a) = listener.local_addr() {
        send(Event::TrapListening(a));
    }
    loop {
        match listener.recv().await {
            Ok(Received::Notification(n)) => send(Event::Trap(Box::new(n))),
            Ok(Received::Malformed { source, error, .. }) => {
                send(Event::TrapNote(format!("malformed packet from {source}: {error}")))
            }
            Ok(Received::Ignored { source, reason }) => {
                send(Event::TrapNote(format!("ignored packet from {source}: {reason}")))
            }
            Err(e) => {
                send(Event::TrapFailed(e.to_string()));
                return;
            }
        }
    }
}

/// Run the in-memory demo agent until aborted.
pub async fn run_demo_agent(bind: String, tx: Sender<Event>, ctx: egui::Context) {
    let send = |e: Event| {
        let _ = tx.send(e);
        ctx.request_repaint();
    };
    match tokio::net::UdpSocket::bind(&bind).await {
        Ok(sock) => {
            if let Ok(a) = sock.local_addr() {
                send(Event::AgentStarted(a));
            }
            if let Err(e) = SimpleAgent::demo().serve(sock).await {
                send(Event::AgentFailed(e.to_string()));
            }
        }
        Err(e) => send(Event::AgentFailed(format!("could not bind {bind}: {e}"))),
    }
}

/// Send a v2c test trap (linkDown) to `target`.
pub async fn send_test_trap(target: String, community: String, tx: Sender<Event>, ctx: egui::Context) {
    let r: snmpkit::Result<()> = async {
        let addr = snmpkit::client::resolve(&target, snmpkit::client::TRAP_PORT).await?;
        let c = Client::with_addr(addr, ClientConfig { community, ..Default::default() }).await?;
        let if_index = Oid::from([1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 2]);
        let oper = Oid::from([1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 2]);
        c.trap_v2(
            4242,
            Oid::from([1, 3, 6, 1, 6, 3, 1, 1, 5, 3]),
            vec![VarBind::new(if_index, snmpkit::Value::Integer(2)), VarBind::new(oper, snmpkit::Value::Integer(2))],
        )
        .await
    }
    .await;
    if let Err(e) = r {
        let _ = tx.send(Event::TrapNote(format!("test trap failed: {e}")));
        ctx.request_repaint();
    }
}
