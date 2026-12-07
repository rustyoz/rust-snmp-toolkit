//! The resolved MIB tree: name and OID lookup, node metadata and value formatting.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use super::hint;
use super::parser::{parse_modules, DefKind, Definition, Module, OidComponent, ParseError, Syntax, TypeDef};
use crate::oid::Oid;
use crate::value::Value;

/// MIB modules compiled into the library.
pub const BUILTIN_MIBS: &[(&str, &str)] = &[
    ("SNMPv2-SMI", include_str!("../../mibs/SNMPv2-SMI.txt")),
    ("SNMPv2-TC", include_str!("../../mibs/SNMPv2-TC.txt")),
    ("SNMPv2-MIB", include_str!("../../mibs/SNMPv2-MIB.txt")),
    ("IF-MIB", include_str!("../../mibs/IF-MIB.txt")),
];

/// Index of a node in a [`MibTree`].
pub type NodeId = usize;

/// A node of the OID tree, with whatever metadata its defining MIB gave it.
#[derive(Debug, Clone)]
pub struct MibNode {
    pub name: String,
    pub oid: Oid,
    /// Module that defined the node, or empty for implied intermediate nodes.
    pub module: String,
    pub kind: DefKind,
    pub syntax: Option<Syntax>,
    pub access: Option<String>,
    pub status: Option<String>,
    pub description: Option<String>,
    pub reference: Option<String>,
    pub units: Option<String>,
    pub index: Vec<String>,
    pub augments: Option<String>,
    pub objects: Vec<String>,
    pub defval: Option<String>,
    pub parent: Option<NodeId>,
    /// Children, sorted by their final arc.
    pub children: Vec<NodeId>,
}

impl MibNode {
    fn placeholder(name: String, oid: Oid, parent: Option<NodeId>) -> Self {
        MibNode {
            name,
            oid,
            module: String::new(),
            kind: DefKind::ObjectIdentifier,
            syntax: None,
            access: None,
            status: None,
            description: None,
            reference: None,
            units: None,
            index: Vec::new(),
            augments: None,
            objects: Vec::new(),
            defval: None,
            parent,
            children: Vec::new(),
        }
    }

    /// True for a table (SYNTAX SEQUENCE OF ...).
    pub fn is_table(&self) -> bool {
        self.syntax.as_ref().is_some_and(|s| s.base == "SEQUENCE OF")
    }

    /// True for a table row (has INDEX or AUGMENTS).
    pub fn is_row(&self) -> bool {
        !self.index.is_empty() || self.augments.is_some()
    }

    /// True for a scalar or columnar object that holds a value.
    pub fn is_leaf_object(&self) -> bool {
        self.kind == DefKind::ObjectType && !self.is_table() && !self.is_row()
    }

    /// A short label for the node type, for display in browsers.
    pub fn kind_label(&self) -> &'static str {
        match self.kind {
            DefKind::ObjectType if self.is_table() => "table",
            DefKind::ObjectType if self.is_row() => "row",
            DefKind::ObjectType => "object",
            DefKind::NotificationType | DefKind::TrapType => "notification",
            DefKind::ModuleIdentity => "module",
            DefKind::ObjectGroup | DefKind::NotificationGroup => "group",
            DefKind::ModuleCompliance | DefKind::AgentCapabilities => "compliance",
            _ => "node",
        }
    }
}

/// Error returned when a name cannot be turned into an OID.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LookupError {
    #[error("unknown object name '{0}'")]
    UnknownName(String),
    #[error("'{part}' is not a child of {parent}")]
    UnknownChild { parent: String, part: String },
    #[error("empty OID")]
    Empty,
}

/// Error from loading MIB files.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("{path}: {source}")]
    Io { path: String, source: std::io::Error },
    #[error("{path}: {source}")]
    Parse { path: String, source: ParseError },
}

/// A set of loaded MIB modules resolved into one OID tree.
#[derive(Debug, Clone)]
pub struct MibTree {
    modules: Vec<Module>,
    nodes: Vec<MibNode>,
    by_oid: BTreeMap<Oid, NodeId>,
    by_name: HashMap<String, Vec<NodeId>>,
    /// Preferred definition of each type name, with the module defining it.
    types: HashMap<String, (String, TypeDef)>,
    /// Types keyed by (module, name).
    module_types: HashMap<(String, String), TypeDef>,
    /// For each module, imported symbol -> source module.
    imports: HashMap<String, HashMap<String, String>>,
    /// Problems found while resolving, such as OIDs whose parent is unknown.
    pub warnings: Vec<String>,
}

impl Default for MibTree {
    fn default() -> Self {
        Self::with_builtin()
    }
}

impl MibTree {
    /// An empty tree containing only the three root arcs.
    pub fn empty() -> Self {
        let mut t = MibTree {
            modules: Vec::new(),
            nodes: Vec::new(),
            by_oid: BTreeMap::new(),
            by_name: HashMap::new(),
            types: HashMap::new(),
            module_types: HashMap::new(),
            imports: HashMap::new(),
            warnings: Vec::new(),
        };
        t.rebuild();
        t
    }

    /// A tree with the bundled SNMPv2-SMI, SNMPv2-TC, SNMPv2-MIB and IF-MIB modules loaded.
    pub fn with_builtin() -> Self {
        let mut t = MibTree::empty();
        for (name, text) in BUILTIN_MIBS {
            let mods = parse_modules(text).unwrap_or_else(|e| panic!("built-in MIB {name} failed to parse: {e}"));
            t.modules.extend(mods);
        }
        t.rebuild();
        t
    }

    /// Parse and add the modules in `text`. A module with the same name as one already
    /// loaded replaces it. Returns the module names added.
    pub fn load_str(&mut self, text: &str) -> Result<Vec<String>, ParseError> {
        let mods = parse_modules(text)?;
        let names: Vec<String> = mods.iter().map(|m| m.name.clone()).collect();
        self.modules.retain(|m| !names.contains(&m.name));
        self.modules.extend(mods);
        self.rebuild();
        Ok(names)
    }

    pub fn load_file(&mut self, path: impl AsRef<Path>) -> Result<Vec<String>, LoadError> {
        let path = path.as_ref();
        let p = path.display().to_string();
        let bytes = std::fs::read(path).map_err(|source| LoadError::Io { path: p.clone(), source })?;
        self.load_str(&String::from_utf8_lossy(&bytes)).map_err(|source| LoadError::Parse { path: p, source })
    }

    /// Load every file in a directory (non-recursive). Files that fail to parse are
    /// returned as errors but don't stop the others from loading.
    pub fn load_dir(&mut self, dir: impl AsRef<Path>) -> Result<(Vec<String>, Vec<LoadError>), LoadError> {
        let dir = dir.as_ref();
        let rd = std::fs::read_dir(dir).map_err(|source| LoadError::Io { path: dir.display().to_string(), source })?;
        let mut paths: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_file()).collect();
        paths.sort();
        let mut loaded = Vec::new();
        let mut errors = Vec::new();
        for p in paths {
            let pd = p.display().to_string();
            let text = match std::fs::read(&p) {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(source) => {
                    errors.push(LoadError::Io { path: pd, source });
                    continue;
                }
            };
            match parse_modules(&text) {
                Ok(mods) => {
                    for m in mods {
                        loaded.push(m.name.clone());
                        self.modules.retain(|x| x.name != m.name);
                        self.modules.push(m);
                    }
                }
                Err(source) => errors.push(LoadError::Parse { path: pd, source }),
            }
        }
        self.rebuild();
        Ok((loaded, errors))
    }

    pub fn module_names(&self) -> Vec<&str> {
        self.modules.iter().map(|m| m.name.as_str()).collect()
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn node(&self, id: NodeId) -> &MibNode {
        &self.nodes[id]
    }

    /// Root nodes (ccitt, iso, joint-iso-ccitt).
    pub fn roots(&self) -> Vec<NodeId> {
        (0..self.nodes.len()).filter(|i| self.nodes[*i].parent.is_none()).collect()
    }

    /// Node with exactly this OID.
    pub fn find_oid(&self, oid: &Oid) -> Option<NodeId> {
        self.by_oid.get(oid).copied()
    }

    /// Deepest node that is `oid` or an ancestor of it, with the remaining suffix arcs.
    pub fn find_prefix<'a>(&self, oid: &'a Oid) -> Option<(NodeId, &'a [u32])> {
        let arcs = oid.arcs();
        (1..=arcs.len()).rev().find_map(|n| self.by_oid.get(&Oid::from(&arcs[..n])).map(|id| (*id, &arcs[n..])))
    }

    /// Find a node by name, optionally restricted to a module.
    pub fn find_name(&self, name: &str, module: Option<&str>) -> Option<NodeId> {
        let ids = self.by_name.get(name)?;
        match module {
            Some(m) => ids.iter().copied().find(|i| self.nodes[*i].module == m),
            None => ids.first().copied(),
        }
    }

    /// Case-insensitive substring search over node names, returning matches in OID order.
    pub fn search(&self, pattern: &str) -> Vec<NodeId> {
        let p = pattern.to_ascii_lowercase();
        self.by_oid.values().copied().filter(|i| self.nodes[*i].name.to_ascii_lowercase().contains(&p)).collect()
    }

    /// Iterate over all nodes in OID order.
    pub fn iter(&self) -> impl Iterator<Item = (NodeId, &MibNode)> {
        self.by_oid.values().map(move |i| (*i, &self.nodes[*i]))
    }

    /// Turn a textual OID into numeric form. Accepts `1.3.6.1.2.1.1.1.0`, `.1.3.6...`,
    /// `sysDescr.0`, `SNMPv2-MIB::sysDescr.0`, `system.1.0` and `iso.org.dod.internet`.
    pub fn resolve(&self, text: &str) -> Result<Oid, LookupError> {
        let t = text.trim();
        if let Ok(o) = t.parse::<Oid>() {
            return Ok(o);
        }
        let (module, rest) = match t.split_once("::") {
            Some((m, r)) => (Some(m), r),
            None => (None, t),
        };
        let mut parts = rest.split('.').filter(|p| !p.is_empty());
        let first = parts.next().ok_or(LookupError::Empty)?;
        let (mut arcs, mut node): (Vec<u32>, Option<NodeId>) = match first.parse::<u32>() {
            Ok(n) => (vec![n], self.find_oid(&Oid::from([n]))),
            Err(_) => {
                let id = self.find_name(first, module).ok_or_else(|| LookupError::UnknownName(first.to_string()))?;
                (self.nodes[id].oid.arcs().to_vec(), Some(id))
            }
        };
        for part in parts {
            if let Ok(n) = part.parse::<u32>() {
                arcs.push(n);
                node = node.and_then(|id| {
                    self.nodes[id].children.iter().copied().find(|c| self.nodes[*c].oid.arcs().last() == Some(&n))
                });
                continue;
            }
            let parent = node.ok_or_else(|| LookupError::UnknownChild {
                parent: Oid::from(arcs.clone()).to_string(),
                part: part.into(),
            })?;
            let child =
                self.nodes[parent].children.iter().copied().find(|c| self.nodes[*c].name == part).ok_or_else(|| {
                    LookupError::UnknownChild { parent: self.nodes[parent].name.clone(), part: part.into() }
                })?;
            arcs = self.nodes[child].oid.arcs().to_vec();
            node = Some(child);
        }
        Ok(Oid::new(arcs))
    }

    /// Symbolic form of an OID, e.g. `sysDescr.0` or `IF-MIB::ifDescr.2` with `with_module`.
    pub fn name_of(&self, oid: &Oid, with_module: bool) -> String {
        match self.find_prefix(oid) {
            Some((id, suffix)) => {
                let n = &self.nodes[id];
                let mut s = if with_module && !n.module.is_empty() {
                    format!("{}::{}", n.module, n.name)
                } else {
                    n.name.clone()
                };
                for a in suffix {
                    s.push('.');
                    s.push_str(&a.to_string());
                }
                s
            }
            None => oid.to_string(),
        }
    }

    /// Look up a type by name (including TEXTUAL-CONVENTIONs).
    pub fn type_def(&self, name: &str) -> Option<&TypeDef> {
        self.types.get(name).map(|(_, t)| t)
    }

    /// Look up a type as seen from `module`: its own definitions, then its imports, then
    /// the preferred global definition. Returns the type and the module that defines it.
    fn type_in(&self, module: &str, name: &str) -> Option<(&TypeDef, String)> {
        if let Some(t) = self.module_types.get(&(module.to_string(), name.to_string())) {
            return Some((t, module.to_string()));
        }
        if let Some(from) = self.imports.get(module).and_then(|m| m.get(name)) {
            if let Some(t) = self.module_types.get(&(from.clone(), name.to_string())) {
                return Some((t, from.clone()));
            }
        }
        self.types.get(name).map(|(m, t)| (t, m.clone()))
    }

    /// Follow textual conventions to find enums and display hint for a node.
    pub fn effective_type(&self, node: &MibNode) -> EffectiveType {
        let mut et = EffectiveType::default();
        let Some(mut syn) = node.syntax.clone() else {
            return et;
        };
        et.base = syn.base.clone();
        let mut module = node.module.clone();
        for _ in 0..8 {
            if et.enums.is_empty() && !syn.enums.is_empty() {
                et.enums = syn.enums.clone();
            }
            let Some((td, found_in)) = self.type_in(&module, &syn.base) else {
                break;
            };
            module = found_in;
            if et.display_hint.is_none() {
                et.display_hint = td.display_hint.clone();
            }
            if td.is_textual_convention && et.textual_convention.is_none() {
                et.textual_convention = Some(td.name.clone());
            }
            if td.syntax.base == syn.base {
                break;
            }
            syn = td.syntax.clone();
            et.base = syn.base.clone();
        }
        et
    }

    /// Render a value using what the MIB knows about `oid`: enum labels, display hints,
    /// symbolic OIDs and units.
    pub fn format_value(&self, oid: &Oid, value: &Value) -> String {
        let node = self.find_prefix(oid).map(|(id, _)| &self.nodes[id]).filter(|n| n.kind == DefKind::ObjectType);
        let et = node.map(|n| self.effective_type(n)).unwrap_or_default();
        let mut s = match value {
            Value::Integer(i) => {
                if let Some((name, _)) = et.enums.iter().find(|(_, v)| v == i) {
                    format!("{name}({i})")
                } else if let Some(h) = et.display_hint.as_deref().and_then(|h| hint::format_integer(h, *i)) {
                    h
                } else {
                    i.to_string()
                }
            }
            Value::OctetString(b) => match et.display_hint.as_deref().and_then(|h| hint::format_octets(h, b)) {
                Some(h) if et.display_hint.as_deref().is_some_and(|h| h.contains('a') || h.contains('t')) => {
                    format!("\"{h}\"")
                }
                Some(h) => h,
                None => value.to_string(),
            },
            Value::ObjectId(o) => self.name_of(o, false),
            _ => value.to_string(),
        };
        if let Some(u) = node.and_then(|n| n.units.as_deref()) {
            if !value.is_exception() {
                s.push(' ');
                s.push_str(u);
            }
        }
        s
    }

    /// Parse text into a value of the type the MIB declares for `oid`.
    /// INTEGER enums accept labels (`up`) as well as numbers; OCTET STRINGs with a hex
    /// display hint (such as MAC addresses) accept hex; OIDs accept names.
    pub fn parse_value(&self, oid: &Oid, text: &str) -> Result<Value, String> {
        use crate::value::parse_typed;
        let node = self
            .find_prefix(oid)
            .map(|(id, _)| &self.nodes[id])
            .filter(|n| n.kind == DefKind::ObjectType)
            .ok_or_else(|| format!("no MIB definition for {oid}; give an explicit type"))?;
        let et = self.effective_type(node);
        let t = text.trim();
        let typed = |k: char| parse_typed(k, text).map_err(|e| e.to_string());
        match et.base.as_str() {
            "INTEGER" | "Integer32" => {
                let label = t.split('(').next().unwrap_or(t);
                if let Some((_, v)) = et.enums.iter().find(|(n, _)| n == label) {
                    return Ok(Value::Integer(*v));
                }
                typed('i')
            }
            "Unsigned32" | "Gauge32" => typed('u'),
            "Counter32" => typed('c'),
            "Counter64" => typed('C'),
            "TimeTicks" => typed('t'),
            "IpAddress" => typed('a'),
            "OBJECT IDENTIFIER" => self.resolve(t).map(Value::ObjectId).map_err(|e| e.to_string()),
            "OCTET STRING" | "Opaque" => {
                let hexy = et.display_hint.as_deref().is_some_and(|h| h.contains('x') && !h.contains('a'));
                if hexy {
                    typed('x')
                } else {
                    typed('s')
                }
            }
            "BITS" => typed('x'),
            other => Err(format!("don't know how to build a value of type {other}; give an explicit type")),
        }
    }

    /// Arrange the results of walking a table (or row) into rows and columns.
    pub fn tabulate(&self, root: &Oid, varbinds: &[crate::pdu::VarBind]) -> TableData {
        let entry = self
            .find_oid(root)
            .and_then(|id| {
                let n = &self.nodes[id];
                if n.is_row() {
                    Some(n.oid.clone())
                } else {
                    n.children.first().map(|c| self.nodes[*c].oid.clone())
                }
            })
            .unwrap_or_else(|| root.child(1));
        let mut cols: Vec<u32> = Vec::new();
        let mut rows: BTreeMap<Oid, BTreeMap<u32, String>> = BTreeMap::new();
        for vb in varbinds {
            if !vb.oid.starts_with(&entry) || vb.oid.len() <= entry.len() + 1 {
                continue;
            }
            let col = vb.oid.arcs()[entry.len()];
            if !cols.contains(&col) {
                cols.push(col);
            }
            let index = Oid::from(&vb.oid.arcs()[entry.len() + 1..]);
            rows.entry(index).or_default().insert(col, self.format_value(&vb.oid, &vb.value));
        }
        cols.sort_unstable();
        TableData {
            columns: cols.iter().map(|c| (*c, self.name_of(&entry.child(*c), false))).collect(),
            rows: rows
                .into_iter()
                .map(|(idx, cells)| (idx, cols.iter().map(|c| cells.get(c).cloned()).collect()))
                .collect(),
            entry,
        }
    }

    // ------------------------------------------------------------------
    // Resolution
    // ------------------------------------------------------------------

    fn rebuild(&mut self) {
        self.nodes.clear();
        self.by_oid.clear();
        self.by_name.clear();
        self.types.clear();
        self.module_types.clear();
        self.imports.clear();
        self.warnings.clear();
        for (name, arc) in [("ccitt", 0u32), ("iso", 1), ("joint-iso-ccitt", 2)] {
            self.insert_placeholder(name, Oid::from([arc]));
        }

        for m in &self.modules {
            self.imports.insert(m.name.clone(), m.imports.iter().map(|(s, f)| (s.clone(), f.clone())).collect());
            for td in &m.types {
                self.module_types.insert((m.name.clone(), td.name.clone()), td.clone());
                // Prefer textual conventions, and SMIv2 modules over legacy RFC ones.
                let score = |module: &str, t: &TypeDef| (t.is_textual_convention, !module.starts_with("RFC"));
                let better = match self.types.get(&td.name) {
                    None => true,
                    Some((om, ot)) => score(&m.name, td) > score(om, ot),
                };
                if better {
                    self.types.insert(td.name.clone(), (m.name.clone(), td.clone()));
                }
            }
        }

        // Iteratively resolve definitions whose first OID component is already known.
        let mut resolved: HashMap<(String, String), Oid> = HashMap::new();
        let mut global: HashMap<String, Oid> = [("ccitt", 0u32), ("iso", 1), ("joint-iso-ccitt", 2)]
            .into_iter()
            .map(|(n, a)| (n.to_string(), Oid::from([a])))
            .collect();
        let imports: Vec<HashMap<&str, &str>> =
            self.modules.iter().map(|m| m.imports.iter().map(|(s, f)| (s.as_str(), f.as_str())).collect()).collect();
        let mut pending: Vec<(usize, usize)> = self
            .modules
            .iter()
            .enumerate()
            .flat_map(|(mi, m)| (0..m.definitions.len()).map(move |di| (mi, di)))
            .collect();
        let mut out: Vec<Resolved> = Vec::new();
        loop {
            let before = pending.len();
            pending.retain(|&(mi, di)| {
                let m = &self.modules[mi];
                let d = &m.definitions[di];
                let lookup = |name: &str| -> Option<Oid> {
                    resolved
                        .get(&(m.name.clone(), name.to_string()))
                        .or_else(|| {
                            imports[mi].get(name).and_then(|from| resolved.get(&(from.to_string(), name.to_string())))
                        })
                        .or_else(|| global.get(name))
                        .cloned()
                };
                match resolve_components(&d.oid, lookup) {
                    Some((oid, named)) => {
                        resolved.insert((m.name.clone(), d.name.clone()), oid.clone());
                        global.entry(d.name.clone()).or_insert_with(|| oid.clone());
                        for (n, o) in &named {
                            global.entry(n.clone()).or_insert_with(|| o.clone());
                        }
                        out.push((oid, mi, di, named));
                        false
                    }
                    None => true,
                }
            });
            if pending.is_empty() || pending.len() == before {
                break;
            }
        }
        for (mi, di) in &pending {
            let m = &self.modules[*mi];
            let d = &m.definitions[*di];
            self.warnings.push(format!(
                "{}::{} (line {}): could not resolve OID {}",
                m.name,
                d.name,
                d.line,
                describe_components(&d.oid)
            ));
        }

        // Where two modules define the same OID, prefer SMIv2 modules over legacy RFC ones
        // (e.g. SNMPv2-MIB::sysDescr over RFC1213-MIB::sysDescr).
        let legacy = |mi: usize| self.modules[mi].name.starts_with("RFC");
        out.sort_by(|a, b| a.0.cmp(&b.0).then(legacy(a.1).cmp(&legacy(b.1))));
        for (oid, mi, di, named) in out {
            for (n, o) in named {
                if !self.by_oid.contains_key(&o) {
                    self.insert_placeholder(&n, o);
                }
            }
            let module = self.modules[mi].name.clone();
            let def = self.modules[mi].definitions[di].clone();
            self.insert_definition(oid, module, def);
        }
    }

    fn ensure_parent(&mut self, oid: &Oid) -> Option<NodeId> {
        let parent = oid.parent()?;
        if parent.is_empty() {
            return None;
        }
        if let Some(id) = self.by_oid.get(&parent) {
            return Some(*id);
        }
        let name = parent.arcs().last().unwrap().to_string();
        Some(self.insert_placeholder(&name, parent))
    }

    fn insert_placeholder(&mut self, name: &str, oid: Oid) -> NodeId {
        if let Some(id) = self.by_oid.get(&oid) {
            return *id;
        }
        let parent = self.ensure_parent(&oid);
        let id = self.nodes.len();
        self.nodes.push(MibNode::placeholder(name.to_string(), oid.clone(), parent));
        self.attach(id, parent, &oid, name);
        id
    }

    fn attach(&mut self, id: NodeId, parent: Option<NodeId>, oid: &Oid, name: &str) {
        self.by_oid.insert(oid.clone(), id);
        self.by_name.entry(name.to_string()).or_default().push(id);
        if let Some(p) = parent {
            let last = *oid.arcs().last().unwrap();
            let pos = self.nodes[p].children.partition_point(|c| *self.nodes[*c].oid.arcs().last().unwrap() < last);
            self.nodes[p].children.insert(pos, id);
        }
    }

    fn insert_definition(&mut self, oid: Oid, module: String, d: Definition) {
        if let Some(&id) = self.by_oid.get(&oid) {
            let n = &mut self.nodes[id];
            if n.module.is_empty() {
                // Replace an implied placeholder with the real definition.
                let old_name = std::mem::replace(&mut n.name, d.name.clone());
                n.module = module;
                fill(n, d);
                if old_name != self.nodes[id].name {
                    if let Some(v) = self.by_name.get_mut(&old_name) {
                        v.retain(|x| *x != id);
                    }
                    self.by_name.entry(self.nodes[id].name.clone()).or_default().insert(0, id);
                }
            } else {
                // Same OID defined again (e.g. RFC1213-MIB and SNMPv2-MIB): keep the first
                // definition but allow lookup by the other name too.
                let v = self.by_name.entry(d.name.clone()).or_default();
                if !v.contains(&id) {
                    v.push(id);
                }
            }
            return;
        }
        let parent = self.ensure_parent(&oid);
        let id = self.nodes.len();
        let mut node = MibNode::placeholder(d.name.clone(), oid.clone(), parent);
        node.module = module;
        let name = d.name.clone();
        fill(&mut node, d);
        self.nodes.push(node);
        self.attach(id, parent, &oid, &name);
    }
}

fn fill(n: &mut MibNode, d: Definition) {
    n.kind = d.kind;
    n.syntax = d.syntax;
    n.access = d.access;
    n.status = d.status;
    n.description = d.description;
    n.reference = d.reference;
    n.units = d.units;
    n.index = d.index;
    n.augments = d.augments;
    n.objects = d.objects;
    n.defval = d.defval;
}

/// A resolved definition: its OID, module and definition indexes, and named intermediate arcs.
type Resolved = (Oid, usize, usize, Vec<(String, Oid)>);

/// A table assembled by [`MibTree::tabulate`].
#[derive(Debug, Clone, Default)]
pub struct TableData {
    /// OID of the table's entry (row) node.
    pub entry: Oid,
    /// Column sub-identifier and name.
    pub columns: Vec<(u32, String)>,
    /// Row index (the instance suffix) and formatted cells, one per column.
    pub rows: Vec<(Oid, Vec<Option<String>>)>,
}

/// Type information after following textual conventions.
#[derive(Debug, Clone, Default)]
pub struct EffectiveType {
    pub base: String,
    pub enums: Vec<(String, i64)>,
    pub display_hint: Option<String>,
    pub textual_convention: Option<String>,
}

fn resolve_components(
    comps: &[OidComponent],
    lookup: impl Fn(&str) -> Option<Oid>,
) -> Option<(Oid, Vec<(String, Oid)>)> {
    let mut arcs: Vec<u32> = Vec::new();
    let mut named = Vec::new();
    for (i, c) in comps.iter().enumerate() {
        match c {
            OidComponent::Number(n) => arcs.push(*n),
            OidComponent::NamedNumber(name, n) => {
                arcs.push(*n);
                named.push((name.clone(), Oid::from(arcs.clone())));
            }
            OidComponent::Name(name) if i == 0 => arcs = lookup(name)?.arcs().to_vec(),
            OidComponent::Name(_) => return None,
        }
    }
    if arcs.is_empty() {
        None
    } else {
        Some((Oid::new(arcs), named))
    }
}

fn describe_components(c: &[OidComponent]) -> String {
    let parts: Vec<String> = c
        .iter()
        .map(|x| match x {
            OidComponent::Name(n) => n.clone(),
            OidComponent::Number(n) => n.to_string(),
            OidComponent::NamedNumber(n, v) => format!("{n}({v})"),
        })
        .collect();
    format!("{{ {} }}", parts.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_resolves() {
        let t = MibTree::with_builtin();
        assert!(t.warnings.is_empty(), "{:?}", t.warnings);
        assert_eq!(t.resolve("sysDescr.0").unwrap().to_string(), "1.3.6.1.2.1.1.1.0");
        assert_eq!(t.resolve("SNMPv2-MIB::sysUpTime.0").unwrap().to_string(), "1.3.6.1.2.1.1.3.0");
        assert_eq!(t.resolve("iso.org.dod.internet.mgmt.mib-2.system").unwrap().to_string(), "1.3.6.1.2.1.1");
        assert_eq!(t.resolve("ifDescr.3").unwrap().to_string(), "1.3.6.1.2.1.2.2.1.2.3");
        assert_eq!(t.resolve(".1.3.6.1").unwrap().to_string(), "1.3.6.1");
        assert!(t.resolve("noSuchThing").is_err());
        assert_eq!(t.name_of(&"1.3.6.1.2.1.31.1.1.1.6.7".parse().unwrap(), true), "IF-MIB::ifHCInOctets.7");
        assert_eq!(t.name_of(&"1.3.6.1.6.3.1.1.5.4".parse().unwrap(), false), "linkUp");
    }

    #[test]
    fn formatting_uses_mib() {
        let t = MibTree::with_builtin();
        let oper = t.resolve("ifOperStatus.1").unwrap();
        assert_eq!(t.format_value(&oper, &Value::Integer(2)), "down(2)");
        let mac = t.resolve("ifPhysAddress.1").unwrap();
        assert_eq!(t.format_value(&mac, &Value::OctetString(vec![0, 0x1b, 0x21, 1, 2, 3])), "00:1b:21:01:02:03");
        let ty = t.resolve("ifType.1").unwrap();
        assert_eq!(t.format_value(&ty, &Value::Integer(6)), "ethernetCsmacd(6)");
        let octets = t.resolve("ifInOctets.1").unwrap();
        assert_eq!(t.format_value(&octets, &Value::Counter32(5)), "5 octets");
        let admin = t.resolve("ifAdminStatus.1").unwrap();
        assert_eq!(t.parse_value(&admin, "down").unwrap(), Value::Integer(2));
        assert_eq!(
            t.parse_value(&mac, "00:11:22:33:44:55").unwrap(),
            Value::OctetString(vec![0, 0x11, 0x22, 0x33, 0x44, 0x55])
        );
        assert_eq!(t.parse_value(&t.resolve("sysName.0").unwrap(), "box").unwrap(), Value::string("box"));
    }

    #[test]
    fn prefers_smiv2_definitions_over_legacy_duplicates() {
        let mut t = MibTree::with_builtin();
        t.load_str(
            r#"RFC1213-MIB DEFINITIONS ::= BEGIN
               IMPORTS mib-2 FROM RFC1155-SMI OBJECT-TYPE FROM RFC-1212;
               PhysAddress ::= OCTET STRING
               system OBJECT IDENTIFIER ::= { mib-2 1 }
               sysDescr OBJECT-TYPE SYNTAX OCTET STRING ACCESS read-only STATUS mandatory ::= { system 1 }
               END"#,
        )
        .unwrap();
        let id = t.find_oid(&t.resolve("sysDescr").unwrap()).unwrap();
        assert_eq!(t.node(id).module, "SNMPv2-MIB");
        let mac = t.resolve("ifPhysAddress.1").unwrap();
        assert_eq!(t.format_value(&mac, &Value::OctetString(vec![1, 2, 3, 4, 5, 6])), "01:02:03:04:05:06");
    }

    #[test]
    fn loads_extra_module_and_tree_structure() {
        let mut t = MibTree::with_builtin();
        t.load_str(
            r#"ACME-MIB DEFINITIONS ::= BEGIN
               IMPORTS enterprises, OBJECT-TYPE FROM SNMPv2-SMI;
               acme OBJECT IDENTIFIER ::= { enterprises 424242 }
               acmeTemp OBJECT-TYPE SYNTAX INTEGER UNITS "degC" MAX-ACCESS read-only STATUS current
                   DESCRIPTION "Temperature." ::= { acme 1 }
               END"#,
        )
        .unwrap();
        let id = t.find_name("acmeTemp", None).unwrap();
        let n = t.node(id);
        assert_eq!(n.oid.to_string(), "1.3.6.1.4.1.424242.1");
        assert_eq!(t.node(n.parent.unwrap()).name, "acme");
        let ent = t.find_name("enterprises", None).unwrap();
        assert!(t.node(ent).children.iter().any(|c| t.node(*c).name == "acme"));
        assert_eq!(t.format_value(&n.oid.child(0), &Value::Integer(21)), "21 degC");
    }
}
