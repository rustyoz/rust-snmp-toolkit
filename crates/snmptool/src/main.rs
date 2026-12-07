//! snmptool: SNMP query tool, trap receiver and MIB lookup utility.

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use snmpkit::agent::SimpleAgent;
use snmpkit::mib::{MibNode, MibTree};
use snmpkit::pdu::TrapV1Pdu;
use snmpkit::trap::Received;
use snmpkit::value::parse_typed;
use snmpkit::{Client, ClientConfig, Notification, Oid, TrapListener, Value, VarBind, Version};

#[derive(Parser)]
#[command(name = "snmptool", version, about = "SNMP v1/v2c query tool, trap receiver and MIB browser")]
struct Cli {
    /// Directory of MIB files to load (repeatable). Also read from MIBDIRS (':' or ';' separated).
    #[arg(short = 'M', long = "mib-dir", global = true)]
    mib_dirs: Vec<PathBuf>,
    /// Individual MIB file to load (repeatable).
    #[arg(short = 'm', long = "mib", global = true)]
    mib_files: Vec<PathBuf>,
    /// Print numeric OIDs instead of names.
    #[arg(short = 'n', long, global = true)]
    numeric: bool,
    /// Print results as JSON lines.
    #[arg(long, global = true)]
    json: bool,
    /// Show MIB loading warnings.
    #[arg(long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Clone)]
struct AgentOpts {
    /// Agent address: host, host:port, or [ipv6]:port (port defaults to 161).
    agent: String,
    /// SNMP version: 1 or 2c.
    #[arg(short = 'v', long = "snmp-version", default_value = "2c")]
    version: Version,
    /// Community string.
    #[arg(short, long, default_value = "public")]
    community: String,
    /// Timeout per attempt, in seconds.
    #[arg(short, long, default_value_t = 2.0)]
    timeout: f64,
    /// Retries after a timeout.
    #[arg(short, long, default_value_t = 1)]
    retries: u32,
}

#[derive(Subcommand)]
enum Cmd {
    /// GET one or more objects.
    Get {
        #[command(flatten)]
        agent: AgentOpts,
        #[arg(required = true)]
        oids: Vec<String>,
    },
    /// GETNEXT: fetch the object following each OID.
    Getnext {
        #[command(flatten)]
        agent: AgentOpts,
        #[arg(required = true)]
        oids: Vec<String>,
    },
    /// GETBULK (v2c).
    Getbulk {
        #[command(flatten)]
        agent: AgentOpts,
        /// Non-repeaters.
        #[arg(short = 'N', long, default_value_t = 0)]
        non_repeaters: u32,
        /// Max-repetitions.
        #[arg(short = 'R', long, default_value_t = 10)]
        max_repetitions: u32,
        #[arg(required = true)]
        oids: Vec<String>,
    },
    /// Walk a subtree (GETBULK on v2c, GETNEXT on v1).
    Walk {
        #[command(flatten)]
        agent: AgentOpts,
        /// Subtree root (default: mib-2).
        #[arg(default_value = "1.3.6.1.2.1")]
        oid: String,
        /// Max-repetitions per GETBULK.
        #[arg(short = 'R', long, default_value_t = 20)]
        max_repetitions: u32,
    },
    /// Walk a table and print it as rows and columns.
    Table {
        #[command(flatten)]
        agent: AgentOpts,
        /// Table name or OID, e.g. ifTable.
        table: String,
    },
    /// SET objects. Give OID TYPE VALUE triples; TYPE is one of i u c C t a o s x d n,
    /// or '=' to take the type from the MIB (enum labels like 'down' are accepted).
    Set {
        #[command(flatten)]
        agent: AgentOpts,
        #[arg(required = true, num_args = 3.., value_names = ["OID", "TYPE", "VALUE"])]
        triples: Vec<String>,
    },
    /// Receive and print traps and informs.
    Listen {
        /// Address to listen on. Port 162 usually needs root or CAP_NET_BIND_SERVICE.
        #[arg(short, long, default_value = "0.0.0.0:162")]
        bind: String,
        /// Only accept these communities (repeatable). Default: accept all.
        #[arg(short, long)]
        community: Vec<String>,
        /// Also report malformed and ignored packets.
        #[arg(long)]
        show_ignored: bool,
    },
    /// Send a trap or inform.
    Trap {
        /// Receiver address (port defaults to 162).
        receiver: String,
        /// Notification OID, e.g. linkDown or 1.3.6.1.4.1.8072.2.3.0.1.
        trap_oid: String,
        #[arg(short = 'v', long = "snmp-version", default_value = "2c")]
        version: Version,
        #[arg(short, long, default_value = "public")]
        community: String,
        /// Send an InformRequest and wait for the acknowledgement (v2c).
        #[arg(long)]
        inform: bool,
        /// sysUpTime to report, in hundredths of a second.
        #[arg(long, default_value_t = 0)]
        uptime: u32,
        /// Extra variable bindings as OID TYPE VALUE triples.
        #[arg(num_args = 0.., value_names = ["OID", "TYPE", "VALUE"])]
        varbinds: Vec<String>,
    },
    /// Translate between names and numeric OIDs.
    Translate {
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Show everything the loaded MIBs say about an object.
    Info { name: String },
    /// Print the MIB tree below a node.
    Tree {
        #[arg(default_value = "iso")]
        root: String,
        /// Maximum depth to print.
        #[arg(short, long)]
        depth: Option<usize>,
    },
    /// Search object names (case-insensitive substring).
    Search { pattern: String },
    /// List loaded MIB modules.
    Modules,
    /// Run a small in-memory demo agent for testing.
    Agent {
        #[arg(short, long, default_value = "127.0.0.1:1161")]
        bind: String,
        #[arg(long, default_value = "public")]
        ro_community: String,
        #[arg(long, default_value = "private")]
        rw_community: String,
    },
}

struct Ctx {
    mibs: MibTree,
    numeric: bool,
    json: bool,
}

impl Ctx {
    fn resolve(&self, s: &str) -> Result<Oid> {
        self.mibs.resolve(s).map_err(|e| anyhow!("{e}"))
    }

    fn oid_text(&self, oid: &Oid) -> String {
        if self.numeric {
            format!(".{oid}")
        } else {
            self.mibs.name_of(oid, true)
        }
    }

    fn print_vb(&self, vb: &VarBind) {
        if self.json {
            let j = serde_json::json!({
                "oid": vb.oid.to_string(),
                "name": self.mibs.name_of(&vb.oid, true),
                "type": vb.value.type_name(),
                "value": serde_json::to_value(&vb.value).ok().and_then(|v| v.get("value").cloned()),
                "display": self.mibs.format_value(&vb.oid, &vb.value),
            });
            println!("{j}");
        } else if vb.value.is_exception() {
            println!("{} = {}", self.oid_text(&vb.oid), vb.value);
        } else {
            println!(
                "{} = {}: {}",
                self.oid_text(&vb.oid),
                vb.value.type_name(),
                self.mibs.format_value(&vb.oid, &vb.value)
            );
        }
    }

    /// Parse OID TYPE VALUE triples.
    fn varbinds(&self, triples: &[String]) -> Result<Vec<VarBind>> {
        if triples.len() % 3 != 0 {
            bail!("variable bindings must be given as OID TYPE VALUE triples");
        }
        triples
            .chunks(3)
            .map(|t| {
                let oid = self.resolve(&t[0])?;
                let value = match t[1].as_str() {
                    "=" => self.mibs.parse_value(&oid, &t[2]).map_err(|e| anyhow!("{}: {e}", t[0]))?,
                    k if k.chars().count() == 1 => {
                        let kind = k.chars().next().unwrap();
                        if kind == 'o' {
                            Value::ObjectId(self.resolve(&t[2])?)
                        } else {
                            parse_typed(kind, &t[2])?
                        }
                    }
                    k => bail!("unknown type '{k}' (use i u c C t a o s x d n or =)"),
                };
                Ok(VarBind::new(oid, value))
            })
            .collect()
    }
}

fn load_mibs(cli: &Cli) -> Result<MibTree> {
    let mut mibs = MibTree::with_builtin();
    let mut dirs = cli.mib_dirs.clone();
    if let Ok(env) = std::env::var("MIBDIRS") {
        dirs.extend(env.split([':', ';']).filter(|s| !s.is_empty() && !s.starts_with('+')).map(PathBuf::from));
    }
    for d in &dirs {
        let (_, errors) = mibs.load_dir(d)?;
        if cli.verbose {
            for e in errors {
                eprintln!("warning: {e}");
            }
        }
    }
    for f in &cli.mib_files {
        mibs.load_file(f)?;
    }
    if cli.verbose {
        for w in &mibs.warnings {
            eprintln!("warning: {w}");
        }
    }
    Ok(mibs)
}

async fn client(a: &AgentOpts, max_rep: u32) -> Result<Client> {
    let cfg = ClientConfig {
        version: a.version,
        community: a.community.clone(),
        timeout: Duration::from_secs_f64(a.timeout.max(0.05)),
        retries: a.retries,
        max_repetitions: max_rep,
    };
    Client::connect(&a.agent, cfg).await.with_context(|| format!("connecting to {}", a.agent))
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli).await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    let mibs = load_mibs(&cli)?;
    let ctx = Ctx { mibs, numeric: cli.numeric, json: cli.json };
    match cli.cmd {
        Cmd::Get { agent, oids } => {
            let oids = oids.iter().map(|o| ctx.resolve(o)).collect::<Result<Vec<_>>>()?;
            client(&agent, 10).await?.get(&oids).await?.iter().for_each(|vb| ctx.print_vb(vb));
        }
        Cmd::Getnext { agent, oids } => {
            let oids = oids.iter().map(|o| ctx.resolve(o)).collect::<Result<Vec<_>>>()?;
            client(&agent, 10).await?.get_next(&oids).await?.iter().for_each(|vb| ctx.print_vb(vb));
        }
        Cmd::Getbulk { agent, non_repeaters, max_repetitions, oids } => {
            let oids = oids.iter().map(|o| ctx.resolve(o)).collect::<Result<Vec<_>>>()?;
            let c = client(&agent, max_repetitions).await?;
            c.get_bulk(non_repeaters, max_repetitions, &oids).await?.iter().for_each(|vb| ctx.print_vb(vb));
        }
        Cmd::Walk { agent, oid, max_repetitions } => {
            let root = ctx.resolve(&oid)?;
            let c = client(&agent, max_repetitions).await?;
            let n = c.walk_with(&root, |vb| ctx.print_vb(vb)).await?;
            if n == 0 {
                // Walking a scalar instance returns nothing; try a plain GET like snmpwalk does.
                for vb in c.get(std::slice::from_ref(&root)).await? {
                    ctx.print_vb(&vb);
                }
            }
        }
        Cmd::Table { agent, table } => {
            let root = ctx.resolve(&table)?;
            let c = client(&agent, 25).await?;
            let rows = c.walk(&root).await?;
            print_table(&ctx, &root, &rows);
        }
        Cmd::Set { agent, triples } => {
            let vbs = ctx.varbinds(&triples)?;
            client(&agent, 10).await?.set(vbs).await?.iter().for_each(|vb| ctx.print_vb(vb));
        }
        Cmd::Listen { bind, community, show_ignored } => listen(&ctx, &bind, community, show_ignored).await?,
        Cmd::Trap { receiver, trap_oid, version, community, inform, uptime, varbinds } => {
            let trap_oid = ctx.resolve(&trap_oid)?;
            let vbs = ctx.varbinds(&varbinds)?;
            let addr = snmpkit::client::resolve(&receiver, snmpkit::client::TRAP_PORT).await?;
            let cfg = ClientConfig { version, community, ..Default::default() };
            let c = Client::with_addr(addr, cfg).await?;
            match (version, inform) {
                (Version::V1, true) => bail!("informs need SNMP v2c"),
                (Version::V1, false) => c.trap_v1(v1_trap_from_oid(&trap_oid, uptime, vbs)).await?,
                (Version::V2c, true) => {
                    c.inform(uptime, trap_oid.clone(), vbs).await?;
                    eprintln!("inform acknowledged by {addr}");
                }
                (Version::V2c, false) => c.trap_v2(uptime, trap_oid, vbs).await?,
            }
        }
        Cmd::Translate { names } => {
            for n in names {
                let oid = ctx.resolve(&n)?;
                if n.trim_start_matches('.').parse::<Oid>().is_ok() {
                    println!("{}", ctx.mibs.name_of(&oid, true));
                } else {
                    println!(".{oid}");
                }
            }
        }
        Cmd::Info { name } => {
            let oid = ctx.resolve(&name)?;
            let (id, _) = ctx.mibs.find_prefix(&oid).ok_or_else(|| anyhow!("no MIB node for {oid}"))?;
            print_info(&ctx.mibs, ctx.mibs.node(id));
        }
        Cmd::Tree { root, depth } => {
            let oid = ctx.resolve(&root)?;
            let id = ctx.mibs.find_oid(&oid).ok_or_else(|| anyhow!("no MIB node for {oid}"))?;
            print_tree(&ctx.mibs, id, "", true, 0, depth.unwrap_or(usize::MAX), true);
        }
        Cmd::Search { pattern } => {
            for id in ctx.mibs.search(&pattern) {
                let n = ctx.mibs.node(id);
                println!("{:<40} {:<32} {}", format!("{}::{}", n.module, n.name), n.oid, n.kind_label());
            }
        }
        Cmd::Modules => {
            let mut names = ctx.mibs.module_names();
            names.sort();
            names.iter().for_each(|n| println!("{n}"));
        }
        Cmd::Agent { bind, ro_community, rw_community } => {
            let mut agent = SimpleAgent::demo();
            agent.read_community = ro_community;
            agent.write_community = rw_community;
            let sock = tokio::net::UdpSocket::bind(&bind).await.with_context(|| format!("binding {bind}"))?;
            eprintln!(
                "demo agent listening on {} (read community '{}', write community '{}'). Ctrl-C to stop.",
                sock.local_addr()?,
                agent.read_community,
                agent.write_community
            );
            agent.serve(sock).await?;
        }
    }
    Ok(())
}

/// Build a v1 trap from a v2 notification OID (RFC 3584 section 3.2).
fn v1_trap_from_oid(oid: &Oid, uptime: u32, varbinds: Vec<VarBind>) -> TrapV1Pdu {
    let snmp_traps = Oid::from([1, 3, 6, 1, 6, 3, 1, 1, 5]);
    let arcs = oid.arcs();
    let (enterprise, generic, specific) =
        if oid.parent().as_ref() == Some(&snmp_traps) && (1..=6).contains(&arcs[arcs.len() - 1]) {
            (snmp_traps, arcs[arcs.len() - 1] as i64 - 1, 0)
        } else if arcs.len() >= 2 && arcs[arcs.len() - 2] == 0 {
            (Oid::from(&arcs[..arcs.len() - 2]), 6, arcs[arcs.len() - 1] as i64)
        } else {
            (oid.parent().unwrap_or_default(), 6, *arcs.last().unwrap_or(&0) as i64)
        };
    TrapV1Pdu {
        enterprise,
        agent_addr: std::net::Ipv4Addr::UNSPECIFIED,
        generic_trap: generic,
        specific_trap: specific,
        timestamp: uptime,
        varbinds,
    }
}

async fn listen(ctx: &Ctx, bind: &str, community: Vec<String>, show_ignored: bool) -> Result<()> {
    let mut l = TrapListener::bind(bind).await.with_context(|| {
        format!("binding {bind} (port 162 needs root or CAP_NET_BIND_SERVICE; try --bind 0.0.0.0:1162)")
    })?;
    if !community.is_empty() {
        l.community_filter = Some(community);
    }
    eprintln!("listening for traps on {}", l.local_addr()?);
    loop {
        match l.recv().await? {
            Received::Notification(n) => print_notification(ctx, &n),
            Received::Malformed { source, error, bytes } if show_ignored => {
                eprintln!(
                    "{} malformed packet from {source} ({} bytes): {error}",
                    timestamp(SystemTime::now()),
                    bytes.len()
                )
            }
            Received::Ignored { source, reason } if show_ignored => {
                eprintln!("{} ignored packet from {source}: {reason}", timestamp(SystemTime::now()))
            }
            _ => {}
        }
    }
}

fn print_notification(ctx: &Ctx, n: &Notification) {
    if ctx.json {
        let mut j = serde_json::to_value(n).unwrap_or_default();
        if let Some(o) = &n.trap_oid {
            j["trap_name"] = serde_json::Value::String(ctx.mibs.name_of(o, true));
        }
        println!("{j}");
        return;
    }
    let kind = match n.kind {
        snmpkit::NotificationKind::TrapV1 => "TRAP (v1)",
        snmpkit::NotificationKind::TrapV2 => "TRAP (v2c)",
        snmpkit::NotificationKind::Inform => "INFORM (v2c, acknowledged)",
    };
    println!("{} {} from {} community \"{}\"", timestamp(n.received), kind, n.source, n.community);
    if let Some(o) = &n.trap_oid {
        println!("  trap:   {}", ctx.oid_text(o));
    }
    if let Some(u) = n.uptime {
        println!("  uptime: {}", snmpkit::value::format_timeticks(u));
    }
    if let Some(v1) = &n.v1 {
        println!(
            "  v1:     enterprise {} agent {} generic {} specific {}",
            ctx.oid_text(&v1.enterprise),
            v1.agent_addr,
            v1.generic_trap,
            v1.specific_trap
        );
    }
    for vb in &n.varbinds {
        print!("  ");
        ctx.print_vb(vb);
    }
    println!();
}

/// Local time with UTC offset, e.g. `2026-12-07 15:59:16 +11:00`.
fn timestamp(t: SystemTime) -> String {
    chrono::DateTime::<chrono::Local>::from(t).format("%Y-%m-%d %H:%M:%S%.3f %:z").to_string()
}

fn print_info(mibs: &MibTree, n: &MibNode) {
    let field = |k: &str, v: &str| println!("{k:<12} {v}");
    field("Name", &format!("{}::{}", n.module, n.name));
    field("OID", &format!(".{}", n.oid));
    field("Kind", n.kind_label());
    if let Some(s) = &n.syntax {
        let et = mibs.effective_type(n);
        let mut text = s.text.clone();
        if let Some(tc) = et.textual_convention.filter(|tc| *tc != s.base) {
            text.push_str(&format!("  [textual convention {tc}]"));
        }
        if et.base != s.base {
            text.push_str(&format!("  [base {}]", et.base));
        }
        field("Syntax", &text);
        if !et.enums.is_empty() && s.enums.is_empty() {
            let list: Vec<String> = et.enums.iter().map(|(k, v)| format!("{k}({v})")).collect();
            field("Values", &list.join(", "));
        }
        if let Some(h) = &et.display_hint {
            field("Hint", h);
        }
    }
    for (k, v) in [
        ("Access", &n.access),
        ("Status", &n.status),
        ("Units", &n.units),
        ("Default", &n.defval),
        ("Augments", &n.augments),
    ] {
        if let Some(v) = v {
            field(k, v);
        }
    }
    if !n.index.is_empty() {
        field("Index", &n.index.join(", "));
    }
    if !n.objects.is_empty() {
        field("Objects", &n.objects.join(", "));
    }
    if let Some(p) = n.parent {
        field("Parent", &mibs.node(p).name);
    }
    if !n.children.is_empty() {
        let names: Vec<&str> = n.children.iter().map(|c| mibs.node(*c).name.as_str()).collect();
        field("Children", &names.join(", "));
    }
    if let Some(d) = &n.description {
        println!("\n{}", dedent(d));
    }
    if let Some(r) = &n.reference {
        println!("\nReference: {}", dedent(r));
    }
}

fn dedent(s: &str) -> String {
    let lines: Vec<&str> = s.lines().collect();
    let indent = lines
        .iter()
        .skip(1)
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);
    lines
        .iter()
        .enumerate()
        .map(|(i, l)| if i == 0 { l.trim() } else { l.get(indent..).unwrap_or(l.trim()) })
        .collect::<Vec<_>>()
        .join("\n")
}

fn print_tree(mibs: &MibTree, id: usize, prefix: &str, last: bool, depth: usize, max: usize, is_root: bool) {
    let n = mibs.node(id);
    let arc = n.oid.arcs().last().copied().unwrap_or(0);
    let extra = match (&n.syntax, &n.access) {
        (Some(s), Some(a)) if n.is_leaf_object() => format!("  {} {}", s.base, a),
        _ if n.kind_label() != "node" && n.kind_label() != "object" => {
            format!("  [{}]", n.kind_label())
        }
        _ => String::new(),
    };
    if is_root {
        println!("{}({arc}){extra}", n.name);
    } else {
        println!("{prefix}{}{}({arc}){extra}", if last { "└── " } else { "├── " }, n.name);
    }
    if depth >= max {
        return;
    }
    let child_prefix =
        if is_root { String::new() } else { format!("{prefix}{}", if last { "    " } else { "│   " }) };
    for (i, c) in n.children.iter().enumerate() {
        print_tree(mibs, *c, &child_prefix, i + 1 == n.children.len(), depth + 1, max, false);
    }
}

fn print_table(ctx: &Ctx, root: &Oid, vbs: &[VarBind]) {
    let t = ctx.mibs.tabulate(root, vbs);
    if ctx.json {
        for (idx, cells) in &t.rows {
            let mut obj = serde_json::Map::new();
            obj.insert("index".into(), idx.to_string().into());
            for ((_, name), v) in t.columns.iter().zip(cells) {
                if let Some(v) = v {
                    obj.insert(name.clone(), v.clone().into());
                }
            }
            println!("{}", serde_json::Value::Object(obj));
        }
        return;
    }
    let headers: Vec<String> = std::iter::once("index".to_string())
        .chain(t.columns.iter().map(|(c, n)| if ctx.numeric { c.to_string() } else { n.clone() }))
        .collect();
    let table: Vec<Vec<String>> = t
        .rows
        .iter()
        .map(|(idx, cells)| {
            std::iter::once(idx.to_string()).chain(cells.iter().map(|c| c.clone().unwrap_or_default())).collect()
        })
        .collect();
    let widths: Vec<usize> = (0..headers.len())
        .map(|i| {
            table.iter().map(|r| r[i].chars().count()).chain([headers[i].chars().count()]).max().unwrap_or(0).min(40)
        })
        .collect();
    let line = |cells: &[String]| {
        let parts: Vec<String> = cells
            .iter()
            .zip(&widths)
            .map(|(c, w)| {
                let t: String = c.chars().take(*w).collect();
                format!("{t:<w$}")
            })
            .collect();
        println!("{}", parts.join("  ").trim_end());
    };
    line(&headers);
    println!("{}", widths.iter().map(|w| "-".repeat(*w)).collect::<Vec<_>>().join("  "));
    for r in &table {
        line(r);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_conversion() {
        let t = v1_trap_from_oid(&"1.3.6.1.6.3.1.1.5.3".parse().unwrap(), 5, vec![]);
        assert_eq!((t.generic_trap, t.specific_trap), (2, 0));
        let t = v1_trap_from_oid(&"1.3.6.1.4.1.8072.2.3.0.1".parse().unwrap(), 5, vec![]);
        assert_eq!(t.enterprise.to_string(), "1.3.6.1.4.1.8072.2.3");
        assert_eq!((t.generic_trap, t.specific_trap), (6, 1));
    }
}
