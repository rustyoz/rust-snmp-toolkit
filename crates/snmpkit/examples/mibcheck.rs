//! Load a directory of MIB files and report parse errors and unresolved OIDs.
//!
//! Usage: cargo run -p snmpkit --example mibcheck -- /usr/share/snmp/mibs

fn main() {
    let dir = std::env::args().nth(1).expect("usage: mibcheck <dir>");
    let mut tree = snmpkit::MibTree::with_builtin();
    let (loaded, errors) = tree.load_dir(&dir).expect("read dir");
    println!("loaded {} modules, {} nodes", loaded.len(), tree.len());
    for e in &errors {
        println!("error: {e}");
    }
    for w in &tree.warnings {
        println!("warning: {w}");
    }
}
