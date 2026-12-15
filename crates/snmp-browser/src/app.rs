//! The egui application: MIB tree on the left, query and trap tabs in the middle.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use eframe::egui::{self, Color32, RichText};
use snmpkit::mib::{clean_path_input, split_mib_dirs, MibTree, NodeId, TableData};
use snmpkit::value::parse_typed;
use snmpkit::{ClientConfig, Notification, NotificationKind, Oid, VarBind, Version};
use tokio::task::JoinHandle;

use crate::worker::{self, Event, Operation, Request};

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Query,
    Traps,
}

/// One row in the results grid.
struct ResultRow {
    oid: Oid,
    name: String,
    type_name: &'static str,
    value: String,
    exception: bool,
}

/// How to interpret the text in the SET value box.
#[derive(PartialEq, Eq, Clone, Copy)]
enum SetType {
    FromMib,
    Letter(char),
}

const SET_TYPES: &[(SetType, &str)] = &[
    (SetType::FromMib, "From MIB"),
    (SetType::Letter('i'), "INTEGER (i)"),
    (SetType::Letter('u'), "Unsigned32 / Gauge32 (u)"),
    (SetType::Letter('c'), "Counter32 (c)"),
    (SetType::Letter('C'), "Counter64 (C)"),
    (SetType::Letter('t'), "TimeTicks (t)"),
    (SetType::Letter('a'), "IpAddress (a)"),
    (SetType::Letter('o'), "OBJECT IDENTIFIER (o)"),
    (SetType::Letter('s'), "STRING (s)"),
    (SetType::Letter('x'), "Hex STRING (x)"),
    (SetType::Letter('d'), "Decimal STRING (d)"),
];

pub struct BrowserApp {
    ctx: egui::Context,
    rt: tokio::runtime::Runtime,
    tx: Sender<Event>,
    rx: Receiver<Event>,
    mibs: Arc<MibTree>,

    // Agent settings
    host: String,
    port: u16,
    version: Version,
    community: String,
    write_community: String,
    timeout_s: f32,
    retries: u32,
    max_repetitions: u32,
    non_repeaters: u32,

    // MIB tree
    search: String,
    selected: Option<NodeId>,
    reveal_selected: bool,
    mib_path: String,
    mib_dialog_open: bool,
    mib_messages: Vec<String>,

    // Query
    tab: Tab,
    oid_input: String,
    set_value: String,
    set_type: SetType,
    results: Vec<ResultRow>,
    raw_results: Vec<VarBind>,
    table: Option<TableData>,
    show_as_table: bool,
    current: Option<(u64, Operation, Oid, Instant, JoinHandle<()>)>,
    next_op: u64,
    status: String,
    status_error: bool,

    // Traps
    trap_bind: String,
    trap_task: Option<JoinHandle<()>>,
    trap_addr: Option<SocketAddr>,
    traps: Vec<Notification>,
    selected_trap: Option<usize>,
    trap_log: Vec<String>,

    // Demo agent
    agent_task: Option<JoinHandle<()>>,
    agent_addr: Option<SocketAddr>,
}

impl BrowserApp {
    pub fn new(cc: &eframe::CreationContext<'_>, paths: Vec<String>) -> Self {
        let rt =
            tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("tokio runtime");
        let (tx, rx) = channel();
        let mut app = BrowserApp {
            ctx: cc.egui_ctx.clone(),
            rt,
            tx,
            rx,
            mibs: Arc::new(MibTree::with_builtin()),
            host: "127.0.0.1".into(),
            port: 161,
            version: Version::V2c,
            community: "public".into(),
            write_community: "private".into(),
            timeout_s: 2.0,
            retries: 1,
            max_repetitions: 20,
            non_repeaters: 0,
            search: String::new(),
            selected: None,
            reveal_selected: false,
            mib_path: String::new(),
            mib_dialog_open: false,
            mib_messages: Vec::new(),
            tab: Tab::Query,
            oid_input: "system".into(),
            set_value: String::new(),
            set_type: SetType::FromMib,
            results: Vec::new(),
            raw_results: Vec::new(),
            table: None,
            show_as_table: false,
            current: None,
            next_op: 1,
            status: "Ready. Pick an object in the MIB tree, or type a name or OID, then choose an operation.".into(),
            status_error: false,
            trap_bind: "0.0.0.0:1162".into(),
            trap_task: None,
            trap_addr: None,
            traps: Vec::new(),
            selected_trap: None,
            trap_log: Vec::new(),
            agent_task: None,
            agent_addr: None,
        };
        let mut to_load: Vec<PathBuf> = std::env::var("MIBDIRS").map(|v| split_mib_dirs(&v)).unwrap_or_default();
        to_load.extend(paths.iter().map(|p| clean_path_input(p)));
        for p in to_load {
            app.load_mibs(&p);
        }
        if let Some(id) = app.mibs.find_name("system", None) {
            app.selected = Some(id);
            app.reveal_selected = true;
        }
        app
    }

    // ------------------------------------------------------------------
    // Actions
    // ------------------------------------------------------------------

    fn load_mibs(&mut self, p: &Path) {
        if p.as_os_str().is_empty() {
            return;
        }
        let path = p.display();
        let mut tree = (*self.mibs).clone();
        let before = tree.len();
        let msg = if p.is_dir() {
            match tree.load_dir(p) {
                Ok((loaded, errors)) => {
                    for e in &errors {
                        self.mib_messages.push(format!("error: {e}"));
                    }
                    format!("Loaded {} modules from {path} ({} files failed)", loaded.len(), errors.len())
                }
                Err(e) => format!("error: {e}"),
            }
        } else {
            match tree.load_file(p) {
                Ok(names) => format!("Loaded {} from {path}", names.join(", ")),
                Err(e) => format!("error: {e}"),
            }
        };
        for w in &tree.warnings {
            self.mib_messages.push(format!("warning: {w}"));
        }
        self.set_status(
            format!("{msg}; tree now has {} nodes (+{})", tree.len(), tree.len().saturating_sub(before)),
            msg.starts_with("error"),
        );
        self.mib_messages.push(msg);
        // Node ids change when the tree is rebuilt, so re-find the selection by OID.
        let sel_oid = self.selected.map(|id| self.mibs.node(id).oid.clone());
        self.mibs = Arc::new(tree);
        self.selected = sel_oid.and_then(|o| self.mibs.find_oid(&o));
    }

    /// Open the native file or folder dialog. The dialog runs off the UI thread (rfd's async
    /// dialogs use their own thread with COM initialised on Windows) so the egui event loop
    /// keeps running, and the result comes back as [`Event::MibsPicked`].
    fn pick_mibs(&mut self, folder: bool, frame: &eframe::Frame) {
        if self.mib_dialog_open {
            return;
        }
        let mut dialog = rfd::AsyncFileDialog::new().set_title(if folder {
            "Choose a folder of MIB files"
        } else {
            "Choose MIB files"
        });
        // Owning the dialog keeps it in front of the browser window on Windows.
        dialog = dialog.set_parent(frame);
        let current = clean_path_input(&self.mib_path);
        if current.is_dir() {
            dialog = dialog.set_directory(&current);
        } else if let Some(parent) = current.parent().filter(|p| p.is_dir()) {
            dialog = dialog.set_directory(parent);
        }
        // Create the dialog future here, on the UI (main) thread, as macOS requires; it is
        // awaited on the runtime.
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        self.mib_dialog_open = true;
        if folder {
            let fut = dialog.pick_folder();
            self.rt.spawn(async move {
                let picked = fut.await.map(|h| vec![h.path().to_path_buf()]);
                let _ = tx.send(Event::MibsPicked(picked));
                ctx.request_repaint();
            });
        } else {
            let fut = dialog.pick_files();
            self.rt.spawn(async move {
                let picked = fut.await.map(|v| v.iter().map(|h| h.path().to_path_buf()).collect());
                let _ = tx.send(Event::MibsPicked(picked));
                ctx.request_repaint();
            });
        }
    }

    fn set_status(&mut self, s: impl Into<String>, error: bool) {
        self.status = s.into();
        self.status_error = error;
    }

    fn target(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') && self.host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{}]:{}", self.host.trim(), self.port)
        } else {
            format!("{}:{}", self.host.trim(), self.port)
        }
    }

    fn select_node(&mut self, id: NodeId) {
        self.selected = Some(id);
        let n = self.mibs.node(id);
        let scalar = n.is_leaf_object() && !n.parent.is_some_and(|p| self.mibs.node(p).is_row());
        self.oid_input = if scalar { format!("{}.0", n.name) } else { n.name.clone() };
    }

    fn start(&mut self, op: Operation) {
        if let Some((_, _, _, _, h)) = self.current.take() {
            h.abort();
        }
        let mut oid = match self.mibs.resolve(&self.oid_input) {
            Ok(o) => o,
            Err(e) => return self.set_status(format!("{e}"), true),
        };
        // GET or SET on a bare scalar object name means instance .0.
        if matches!(op, Operation::Get | Operation::Set) {
            if let Some(id) = self.mibs.find_oid(&oid) {
                let n = self.mibs.node(id);
                if n.is_leaf_object() && !n.parent.is_some_and(|p| self.mibs.node(p).is_row()) {
                    oid = oid.child(0);
                }
            }
        }
        if op == Operation::GetBulk && self.version == Version::V1 {
            return self.set_status("GETBULK needs SNMP v2c", true);
        }
        let set_value = if op == Operation::Set {
            let v = match self.set_type {
                SetType::FromMib => self.mibs.parse_value(&oid, &self.set_value),
                SetType::Letter('o') => {
                    self.mibs.resolve(&self.set_value).map(snmpkit::Value::ObjectId).map_err(|e| e.to_string())
                }
                SetType::Letter(k) => parse_typed(k, &self.set_value).map_err(|e| e.to_string()),
            };
            match v {
                Ok(v) => Some(VarBind::new(oid.clone(), v)),
                Err(e) => return self.set_status(format!("SET value: {e}"), true),
            }
        } else {
            None
        };
        let config = ClientConfig {
            version: self.version,
            community: if op == Operation::Set { self.write_community.clone() } else { self.community.clone() },
            timeout: Duration::from_secs_f32(self.timeout_s.max(0.1)),
            retries: self.retries,
            max_repetitions: self.max_repetitions.max(1),
        };
        let op_id = self.next_op;
        self.next_op += 1;
        if op != Operation::Set {
            self.results.clear();
            self.raw_results.clear();
            self.table = None;
        }
        self.show_as_table = op == Operation::Table;
        let req = Request {
            op_id,
            op,
            target: self.target(),
            config,
            oid: oid.clone(),
            set_value,
            non_repeaters: self.non_repeaters,
        };
        let target = req.target.clone();
        let handle = self.rt.spawn(worker::run_request(req, self.tx.clone(), self.ctx.clone()));
        self.set_status(format!("{} {} on {target}…", op.label(), self.mibs.name_of(&oid, false)), false);
        self.current = Some((op_id, op, oid, Instant::now(), handle));
    }

    fn handle_events(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                Event::Rows { op, rows } if self.current.as_ref().is_some_and(|c| c.0 == op) => {
                    let is_set = self.current.as_ref().is_some_and(|c| c.1 == Operation::Set);
                    for vb in rows {
                        let row = ResultRow {
                            name: self.mibs.name_of(&vb.oid, true),
                            type_name: vb.value.type_name(),
                            value: self.mibs.format_value(&vb.oid, &vb.value),
                            exception: vb.value.is_exception(),
                            oid: vb.oid.clone(),
                        };
                        if is_set {
                            // Update the matching row in place if it is already shown.
                            if let Some(r) = self.results.iter_mut().find(|r| r.oid == row.oid) {
                                *r = row;
                                continue;
                            }
                        }
                        self.results.push(row);
                        self.raw_results.push(vb);
                    }
                }
                Event::Done { op, count, elapsed } if self.current.as_ref().is_some_and(|c| c.0 == op) => {
                    let (_, kind, oid, _, _) = self.current.take().unwrap();
                    if kind == Operation::Table {
                        self.table = Some(self.mibs.tabulate(&oid, &self.raw_results));
                    }
                    let what = if kind == Operation::Set {
                        "set".to_string()
                    } else {
                        format!("{count} result{}", if count == 1 { "" } else { "s" })
                    };
                    self.set_status(
                        format!("{} done: {what} in {:.0} ms", kind.label(), elapsed.as_secs_f64() * 1000.0),
                        false,
                    );
                }
                Event::Failed { op, error } if self.current.as_ref().is_some_and(|c| c.0 == op) => {
                    let (_, kind, _, _, _) = self.current.take().unwrap();
                    self.set_status(format!("{} failed: {error}", kind.label()), true);
                }
                Event::Rows { .. } | Event::Done { .. } | Event::Failed { .. } => {}
                Event::TrapListening(a) => {
                    self.trap_addr = Some(a);
                    self.trap_log.push(format!("{} listening on {a}", now()));
                }
                Event::Trap(n) => {
                    self.traps.push(*n);
                    if self.traps.len() > 5000 {
                        self.traps.remove(0);
                        self.selected_trap = self.selected_trap.and_then(|s| s.checked_sub(1));
                    }
                }
                Event::TrapNote(s) => self.trap_log.push(format!("{} {s}", now())),
                Event::TrapFailed(s) => {
                    self.trap_log.push(format!("{} {s}", now()));
                    self.trap_task = None;
                    self.trap_addr = None;
                    self.set_status(s, true);
                }
                Event::AgentStarted(a) => {
                    self.agent_addr = Some(a);
                    self.host = a.ip().to_string();
                    self.port = a.port();
                    self.community = "public".into();
                    self.write_community = "private".into();
                    self.set_status(format!("Demo agent running on {a} (communities public / private). Agent settings updated to use it."), false);
                }
                Event::MibsPicked(picked) => {
                    self.mib_dialog_open = false;
                    for p in picked.unwrap_or_default() {
                        self.mib_path = p.display().to_string();
                        self.load_mibs(&p);
                    }
                }
                Event::AgentFailed(s) => {
                    self.agent_task = None;
                    self.agent_addr = None;
                    self.set_status(format!("Demo agent: {s}"), true);
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // UI pieces
    // ------------------------------------------------------------------

    fn agent_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label("Agent");
            ui.add(egui::TextEdit::singleline(&mut self.host).desired_width(140.0).hint_text("host or IP"));
            ui.label("Port");
            ui.add(egui::DragValue::new(&mut self.port).range(1..=65535));
            ui.separator();
            egui::ComboBox::from_id_salt("version").width(60.0).selected_text(self.version.to_string()).show_ui(
                ui,
                |ui| {
                    ui.selectable_value(&mut self.version, Version::V1, "v1");
                    ui.selectable_value(&mut self.version, Version::V2c, "v2c");
                },
            );
            ui.label("Read community");
            ui.add(egui::TextEdit::singleline(&mut self.community).desired_width(90.0));
            ui.label("Write community");
            ui.add(egui::TextEdit::singleline(&mut self.write_community).desired_width(90.0));
            ui.separator();
            ui.label("Timeout s");
            ui.add(egui::DragValue::new(&mut self.timeout_s).range(0.1..=60.0).speed(0.1));
            ui.label("Retries");
            ui.add(egui::DragValue::new(&mut self.retries).range(0..=10));
            ui.label("Max-reps");
            ui.add(egui::DragValue::new(&mut self.max_repetitions).range(1..=200));
        });
    }

    fn mib_tree(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("MIB tree");
            ui.weak(format!("{} nodes", self.mibs.len()));
        });
        ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("Search names…").desired_width(f32::INFINITY));
        ui.separator();
        let mibs = self.mibs.clone();
        let mut clicked: Option<(NodeId, bool)> = None;
        egui::ScrollArea::both().id_salt("tree").auto_shrink([false, false]).show(ui, |ui| {
            if self.search.trim().is_empty() {
                let reveal =
                    self.reveal_selected.then_some(self.selected).flatten().map(|id| mibs.node(id).oid.clone());
                for root in mibs.roots() {
                    self.tree_node(ui, &mibs, root, reveal.as_ref(), &mut clicked);
                }
                self.reveal_selected = false;
            } else {
                let hits = mibs.search(self.search.trim());
                ui.weak(format!("{} matches", hits.len()));
                for id in hits.into_iter().take(1000) {
                    let n = mibs.node(id);
                    let r = ui
                        .selectable_label(self.selected == Some(id), format!("{}  ({})", n.name, n.module))
                        .on_hover_text(n.oid.to_string());
                    if r.clicked() {
                        clicked = Some((id, false));
                    }
                    if r.double_clicked() {
                        clicked = Some((id, true));
                    }
                }
            }
        });
        if let Some((id, double)) = clicked {
            self.select_node(id);
            if double {
                let n = mibs.node(id);
                self.start(if n.is_leaf_object() && n.parent.is_some_and(|p| !mibs.node(p).is_row()) {
                    Operation::Get
                } else if n.is_table() {
                    Operation::Table
                } else {
                    Operation::Walk
                });
            }
            if !self.search.is_empty() {
                self.reveal_selected = true;
            }
        }
    }

    fn tree_node(
        &self,
        ui: &mut egui::Ui,
        mibs: &MibTree,
        id: NodeId,
        reveal: Option<&Oid>,
        clicked: &mut Option<(NodeId, bool)>,
    ) {
        let n = mibs.node(id);
        let icon = match n.kind_label() {
            "table" => "▦",
            "row" => "≡",
            "object" if n.access.as_deref().is_some_and(|a| a.contains("write") || a.contains("create")) => "✏",
            "object" => "•",
            "notification" => "🔔",
            "module" => "📦",
            "group" | "compliance" => "◇",
            _ => "📁",
        };
        let label = format!("{icon} {}({})", n.name, n.oid.arcs().last().copied().unwrap_or(0));
        let selected = self.selected == Some(id);
        let mut handle = |r: egui::Response| {
            if selected && reveal.is_some() {
                r.scroll_to_me(Some(egui::Align::Center));
            }
            if r.double_clicked() {
                *clicked = Some((id, true));
            } else if r.clicked() {
                *clicked = Some((id, false));
            }
        };
        if n.children.is_empty() {
            ui.horizontal(|ui| {
                ui.add_space(ui.spacing().indent);
                handle(ui.selectable_label(selected, label));
            });
            return;
        }
        let uid = ui.make_persistent_id(("mibnode", &n.oid));
        let mut state =
            egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), uid, n.oid.len() <= 1);
        if reveal.is_some_and(|r| r.starts_with(&n.oid) && *r != n.oid) {
            state.set_open(true);
        }
        let mut child_click = None;
        let (_, header, _) = state.show_header(ui, |ui| ui.selectable_label(selected, label)).body(|ui| {
            for c in &n.children {
                self.tree_node(ui, mibs, *c, reveal, &mut child_click);
            }
        });
        handle(header.inner);
        if child_click.is_some() {
            *clicked = child_click;
        }
    }

    fn node_details(&self, ui: &mut egui::Ui) {
        let Some(id) = self.selected else {
            ui.weak("No object selected.");
            return;
        };
        let mibs = &self.mibs;
        let n = mibs.node(id);
        ui.horizontal(|ui| {
            ui.heading(&n.name);
            if !n.module.is_empty() {
                ui.weak(&n.module);
            }
            ui.weak(n.kind_label());
        });
        egui::Grid::new("details").num_columns(2).spacing([12.0, 2.0]).show(ui, |ui| {
            let mut row = |k: &str, v: String| {
                ui.strong(k);
                ui.add(egui::Label::new(v).wrap());
                ui.end_row();
            };
            row("OID", format!(".{}", n.oid));
            if let Some(s) = &n.syntax {
                let et = mibs.effective_type(n);
                let mut t = s.text.clone();
                if let Some(tc) = et.textual_convention.filter(|tc| *tc != s.base) {
                    t.push_str(&format!("   (textual convention {tc})"));
                }
                if et.base != s.base {
                    t.push_str(&format!("   base {}", et.base));
                }
                row("Syntax", t);
                if s.enums.is_empty() && !et.enums.is_empty() {
                    row("Values", et.enums.iter().map(|(k, v)| format!("{k}({v})")).collect::<Vec<_>>().join(", "));
                }
                if let Some(h) = et.display_hint {
                    row("Display hint", h);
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
                    row(k, v.clone());
                }
            }
            if !n.index.is_empty() {
                row("Index", n.index.join(", "));
            }
            if !n.objects.is_empty() {
                row("Objects", n.objects.join(", "));
            }
        });
        if let Some(d) = &n.description {
            egui::CollapsingHeader::new("Description").default_open(true).show(ui, |ui| {
                egui::ScrollArea::vertical().id_salt("desc").max_height(110.0).show(ui, |ui| {
                    ui.add(egui::Label::new(tidy(d)).wrap());
                    if let Some(r) = &n.reference {
                        ui.add_space(4.0);
                        ui.add(egui::Label::new(RichText::new(format!("Reference: {}", tidy(r))).weak()).wrap());
                    }
                });
            });
        }
    }

    fn query_controls(&mut self, ui: &mut egui::Ui) {
        let busy = self.current.is_some();
        ui.horizontal(|ui| {
            ui.label("OID");
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.oid_input)
                    .desired_width(320.0)
                    .hint_text("sysDescr.0, ifTable or 1.3.6.1.2.1.1"),
            );
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                self.start(Operation::Get);
            }
            if let Ok(o) = self.mibs.resolve(&self.oid_input) {
                ui.weak(format!(".{o}"));
            } else if !self.oid_input.trim().is_empty() {
                ui.colored_label(Color32::LIGHT_RED, "unknown name");
            }
        });
        ui.horizontal(|ui| {
            for (op, tip) in [
                (Operation::Get, "Fetch this instance (scalar names get .0 added)"),
                (Operation::GetNext, "Fetch the next instance after this OID"),
                (Operation::GetBulk, "GETBULK with the Max-reps setting (v2c)"),
                (Operation::Walk, "Fetch everything under this OID"),
                (Operation::Table, "Walk and show as rows and columns"),
            ] {
                if ui.add_enabled(!busy, egui::Button::new(op.label())).on_hover_text(tip).clicked() {
                    self.start(op);
                }
            }
            if busy {
                ui.spinner();
                if ui.button("Stop").clicked() {
                    if let Some((_, op, _, _, h)) = self.current.take() {
                        h.abort();
                        self.set_status(format!("{} stopped", op.label()), false);
                    }
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("Set value");
            ui.add(egui::TextEdit::singleline(&mut self.set_value).desired_width(200.0));
            let label = SET_TYPES.iter().find(|(t, _)| *t == self.set_type).map(|(_, l)| *l).unwrap_or("?");
            egui::ComboBox::from_id_salt("settype").selected_text(label).show_ui(ui, |ui| {
                for (t, l) in SET_TYPES {
                    ui.selectable_value(&mut self.set_type, *t, *l);
                }
            });
            if ui.add_enabled(!busy, egui::Button::new("SET")).on_hover_text("Uses the write community").clicked() {
                self.start(Operation::Set);
            }
        });
    }

    fn results_view(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.strong(format!("Results ({})", self.results.len()));
            if self.table.is_some() {
                ui.selectable_value(&mut self.show_as_table, false, "List");
                ui.selectable_value(&mut self.show_as_table, true, "Table");
            }
            if ui.button("Copy all").clicked() {
                let text: String =
                    self.results.iter().map(|r| format!("{} = {}: {}\n", r.name, r.type_name, r.value)).collect();
                ui.ctx().copy_text(text);
            }
            if ui.button("Clear").clicked() {
                self.results.clear();
                self.raw_results.clear();
                self.table = None;
            }
        });
        if self.show_as_table {
            if let Some(t) = &self.table {
                table_grid(ui, t);
                return;
            }
        }
        let row_h = ui.text_style_height(&egui::TextStyle::Body) + 4.0;
        let w = ui.available_width();
        let (wn, wt) = ((w * 0.38).max(200.0), 90.0);
        let mut select: Option<Oid> = None;
        ui.horizontal(|ui| {
            cell(ui, [wn, row_h], egui::Label::new(RichText::new("Name / OID").strong()).truncate());
            cell(ui, [wt, row_h], egui::Label::new(RichText::new("Type").strong()).truncate());
            ui.add(egui::Label::new(RichText::new("Value").strong()));
        });
        egui::ScrollArea::both().id_salt("results").auto_shrink([false, false]).show_rows(
            ui,
            row_h,
            self.results.len(),
            |ui, range| {
                for r in &self.results[range] {
                    ui.horizontal(|ui| {
                        let name =
                            cell(ui, [wn, row_h], egui::Label::new(&r.name).truncate().sense(egui::Sense::click()));
                        let name = name.on_hover_text(format!(".{}", r.oid));
                        cell(ui, [wt, row_h], egui::Label::new(RichText::new(r.type_name).weak()).truncate());
                        let text = if r.exception {
                            RichText::new(&r.value).italics().weak()
                        } else {
                            RichText::new(&r.value)
                        };
                        let val = ui.add(egui::Label::new(text).sense(egui::Sense::click()));
                        for resp in [&name, &val] {
                            resp.context_menu(|ui| {
                                if ui.button("Copy name").clicked() {
                                    ui.ctx().copy_text(r.name.clone());
                                    ui.close();
                                }
                                if ui.button("Copy numeric OID").clicked() {
                                    ui.ctx().copy_text(format!(".{}", r.oid));
                                    ui.close();
                                }
                                if ui.button("Copy value").clicked() {
                                    ui.ctx().copy_text(r.value.clone());
                                    ui.close();
                                }
                                if ui.button("Show in MIB tree").clicked() {
                                    select = Some(r.oid.clone());
                                    ui.close();
                                }
                            });
                        }
                        if name.double_clicked() {
                            select = Some(r.oid.clone());
                        }
                    });
                }
            },
        );
        if let Some(oid) = select {
            if let Some((id, _)) = self.mibs.find_prefix(&oid) {
                self.selected = Some(id);
                self.reveal_selected = true;
                self.oid_input = self.mibs.name_of(&oid, false);
            }
        }
    }

    fn traps_view(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Listen on");
            ui.add_enabled(
                self.trap_task.is_none(),
                egui::TextEdit::singleline(&mut self.trap_bind).desired_width(160.0),
            );
            if self.trap_task.is_none() {
                if ui.button("▶ Start").on_hover_text("Port 162 needs administrator/root rights").clicked() {
                    let h = self.rt.spawn(worker::run_trap_listener(
                        self.trap_bind.clone(),
                        self.tx.clone(),
                        self.ctx.clone(),
                    ));
                    self.trap_task = Some(h);
                }
            } else {
                if ui.button("⏹ Stop").clicked() {
                    if let Some(h) = self.trap_task.take() {
                        h.abort();
                    }
                    self.trap_log.push(format!("{} stopped", now()));
                    self.trap_addr = None;
                }
                match self.trap_addr {
                    Some(a) => ui.colored_label(Color32::LIGHT_GREEN, format!("listening on {a}")),
                    None => ui.spinner(),
                };
                if let Some(a) = self.trap_addr {
                    if ui.button("Send test trap").on_hover_text("Send a linkDown trap to this listener").clicked() {
                        let target =
                            if a.ip().is_unspecified() { format!("127.0.0.1:{}", a.port()) } else { a.to_string() };
                        self.rt.spawn(worker::send_test_trap(
                            target,
                            self.community.clone(),
                            self.tx.clone(),
                            self.ctx.clone(),
                        ));
                    }
                }
            }
            ui.separator();
            ui.label(format!("{} received", self.traps.len()));
            if ui.button("Clear").clicked() {
                self.traps.clear();
                self.selected_trap = None;
            }
        });
        ui.separator();
        let avail = ui.available_height();
        let row_h = ui.text_style_height(&egui::TextStyle::Body) + 4.0;
        let mibs = self.mibs.clone();
        egui::ScrollArea::vertical()
            .id_salt("traplist")
            .max_height(avail * 0.45)
            .auto_shrink([false, true])
            .stick_to_bottom(true)
            .show_rows(ui, row_h, self.traps.len(), |ui, range| {
                for i in range {
                    let n = &self.traps[i];
                    let kind = match n.kind {
                        NotificationKind::TrapV1 => "v1 trap",
                        NotificationKind::TrapV2 => "v2c trap",
                        NotificationKind::Inform => "inform",
                    };
                    let name = n.trap_oid.as_ref().map(|o| mibs.name_of(o, true)).unwrap_or_else(|| "?".into());
                    let text = format!("{}   {:<22}  {:<8}  {}", local_time(n.received), n.source, kind, name);
                    if ui.selectable_label(self.selected_trap == Some(i), RichText::new(text).monospace()).clicked() {
                        self.selected_trap = Some(i);
                    }
                }
            });
        ui.separator();
        match self.selected_trap.and_then(|i| self.traps.get(i)) {
            Some(n) => {
                egui::ScrollArea::vertical()
                    .id_salt("trapdetail")
                    .auto_shrink([false, false])
                    .max_height(ui.available_height() - 80.0)
                    .show(ui, |ui| {
                        trap_details(ui, &mibs, n);
                    });
            }
            None => {
                ui.weak("Select a notification to see its variable bindings.");
            }
        }
        if !self.trap_log.is_empty() {
            egui::CollapsingHeader::new(format!("Listener log ({})", self.trap_log.len())).show(ui, |ui| {
                egui::ScrollArea::vertical().id_salt("traplog").max_height(80.0).stick_to_bottom(true).show(ui, |ui| {
                    for l in &self.trap_log {
                        ui.monospace(l);
                    }
                });
            });
        }
    }
}

/// A fixed-size, left-aligned cell.
fn cell(ui: &mut egui::Ui, size: [f32; 2], widget: impl egui::Widget) -> egui::Response {
    ui.allocate_ui_with_layout(size.into(), egui::Layout::left_to_right(egui::Align::Center), |ui| {
        ui.set_min_size(size.into());
        ui.add(widget)
    })
    .inner
}

fn tidy(s: &str) -> String {
    // MIB descriptions are indented to match the source file; reflow into paragraphs.
    s.split("\n\n").map(|p| p.split_whitespace().collect::<Vec<_>>().join(" ")).collect::<Vec<_>>().join("\n\n")
}

fn local_time(t: SystemTime) -> String {
    chrono::DateTime::<chrono::Local>::from(t).format("%Y-%m-%d %H:%M:%S").to_string()
}

fn now() -> String {
    local_time(SystemTime::now())
}

fn trap_details(ui: &mut egui::Ui, mibs: &MibTree, n: &Notification) {
    egui::Grid::new("trapdetails").num_columns(2).striped(true).spacing([12.0, 3.0]).show(ui, |ui| {
        let mut row = |k: &str, v: String| {
            ui.strong(k);
            ui.add(egui::Label::new(v).wrap());
            ui.end_row();
        };
        row("Received", local_time(n.received));
        row("From", n.source.to_string());
        row("Version", format!("{} community \"{}\"", n.version, n.community));
        if let Some(o) = &n.trap_oid {
            row("Notification", format!("{}   (.{o})", mibs.name_of(o, true)));
            if let Some((id, rest)) = mibs.find_prefix(o) {
                if rest.is_empty() {
                    if let Some(d) = &mibs.node(id).description {
                        row("Meaning", tidy(d));
                    }
                }
            }
        }
        if let Some(u) = n.uptime {
            row("Sender uptime", snmpkit::value::format_timeticks(u));
        }
        if let Some(v1) = &n.v1 {
            row("Enterprise", mibs.name_of(&v1.enterprise, true));
            row("Agent address", v1.agent_addr.to_string());
            row("Generic / specific", format!("{} / {}", v1.generic_trap, v1.specific_trap));
        }
        for vb in &n.varbinds {
            ui.label(mibs.name_of(&vb.oid, true)).on_hover_text(format!(".{}", vb.oid));
            ui.label(format!("{}: {}", vb.value.type_name(), mibs.format_value(&vb.oid, &vb.value)));
            ui.end_row();
        }
    });
}

fn table_grid(ui: &mut egui::Ui, t: &TableData) {
    if t.rows.is_empty() {
        ui.weak("No rows.");
        return;
    }
    egui::ScrollArea::both().id_salt("tablegrid").auto_shrink([false, false]).show(ui, |ui| {
        egui::Grid::new("table").striped(true).spacing([14.0, 3.0]).show(ui, |ui| {
            ui.strong("index");
            for (_, name) in &t.columns {
                ui.strong(name);
            }
            ui.end_row();
            for (idx, cells) in &t.rows {
                ui.monospace(idx.to_string());
                for c in cells {
                    ui.label(c.as_deref().unwrap_or(""));
                }
                ui.end_row();
            }
        });
    });
}

impl eframe::App for BrowserApp {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        self.handle_events();

        // MIB files or folders dropped onto the window.
        let dropped: Vec<PathBuf> = ui.ctx().input(|i| {
            i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).filter(|p| !p.as_os_str().is_empty()).collect()
        });
        for p in dropped {
            self.mib_path = p.display().to_string();
            self.load_mibs(&p);
        }

        egui::Panel::top("menu").show(ui, |ui| {
            egui::MenuBar::new().ui(ui, |ui| {
                ui.menu_button("MIBs", |ui| {
                    ui.label("Load a MIB file or a folder of MIBs:");
                    ui.horizontal(|ui| {
                        let picking = !self.mib_dialog_open;
                        if ui.add_enabled(picking, egui::Button::new("📂 Choose folder…")).clicked() {
                            self.pick_mibs(true, frame);
                            ui.close();
                        }
                        if ui.add_enabled(picking, egui::Button::new("📄 Choose files…")).clicked() {
                            self.pick_mibs(false, frame);
                            ui.close();
                        }
                    });
                    ui.label("or type / paste a path:");
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.mib_path)
                            .hint_text(if cfg!(windows) { r"C:\usr\share\snmp\mibs" } else { "/usr/share/snmp/mibs" })
                            .desired_width(320.0),
                    );
                    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if ui.button("Load").clicked() || enter {
                        let p = clean_path_input(&self.mib_path);
                        self.load_mibs(&p);
                        ui.close();
                    }
                    ui.weak("You can also drop MIB files or folders onto the window.");
                    ui.separator();
                    ui.label(format!("{} modules loaded", self.mibs.module_names().len()));
                    if !self.mib_messages.is_empty() {
                        egui::ScrollArea::vertical().max_height(200.0).show(ui, |ui| {
                            for m in &self.mib_messages {
                                ui.label(m);
                            }
                        });
                    }
                });
                ui.menu_button("Tools", |ui| {
                    if self.agent_task.is_none() {
                        if ui.button("Start demo agent on 127.0.0.1:1161").clicked() {
                            self.agent_task = Some(self.rt.spawn(worker::run_demo_agent(
                                "127.0.0.1:1161".into(),
                                self.tx.clone(),
                                self.ctx.clone(),
                            )));
                            ui.close();
                        }
                    } else if ui.button("Stop demo agent").clicked() {
                        if let Some(h) = self.agent_task.take() {
                            h.abort();
                        }
                        self.agent_addr = None;
                        self.set_status("Demo agent stopped", false);
                        ui.close();
                    }
                });
                ui.separator();
                ui.selectable_value(&mut self.tab, Tab::Query, "🔎 Query");
                let traps_label = if self.traps.is_empty() {
                    "🔔 Traps".to_string()
                } else {
                    format!("🔔 Traps ({})", self.traps.len())
                };
                ui.selectable_value(&mut self.tab, Tab::Traps, traps_label);
            });
            ui.add_space(2.0);
            self.agent_bar(ui);
            ui.add_space(2.0);
        });

        egui::Panel::bottom("status").show(ui, |ui| {
            ui.horizontal(|ui| {
                if self.status_error {
                    ui.colored_label(Color32::LIGHT_RED, &self.status);
                } else {
                    ui.label(&self.status);
                }
                if let Some(a) = self.agent_addr {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.weak(format!("demo agent on {a}"));
                    });
                }
            });
        });

        egui::Panel::left("tree").resizable(true).default_size(330.0).min_size(200.0).show(ui, |ui| self.mib_tree(ui));

        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Query => {
                self.node_details(ui);
                ui.separator();
                self.query_controls(ui);
                ui.separator();
                self.results_view(ui);
            }
            Tab::Traps => self.traps_view(ui),
        });
    }
}
