# rust-snmp-toolkit

An SNMP toolkit written in Rust:

| Crate | What it is |
|---|---|
| [`snmpkit`](crates/snmpkit) | Library: BER codec, SNMP v1/v2c messages, async client (get, get-next, get-bulk, set, walk), trap and inform receiver, SMIv1/SMIv2 MIB parser, and a small in-memory agent |
| [`snmptool`](crates/snmptool) | Command-line query tool, trap receiver/sender and MIB lookup utility |
| [`snmp-browser`](crates/snmp-browser) | Desktop MIB browser built with [egui](https://github.com/emilk/egui): browse the MIB tree, query agents, view tables, SET values and watch traps |

![MIB browser showing ifTable](docs/browser-table.png)

## Download

Prebuilt binaries for Linux (x86_64), Windows (x86_64) and macOS (Apple Silicon and Intel) are on the
[Releases](https://github.com/rustyoz/rust-snmp-toolkit/releases) page. Each archive contains
`snmptool` and `snmp-browser`. The binaries are not code-signed: on macOS run
`xattr -d com.apple.quarantine snmptool snmp-browser` after unpacking, and on Windows choose
"More info → Run anyway" if SmartScreen warns.

## Building

Requires Rust 1.85 or later.

```sh
cargo build --release
# binaries: target/release/snmptool and target/release/snmp-browser
```

On Linux the GUI needs the usual X11/Wayland desktop libraries at runtime (for example
`libxkbcommon-x11-0` on Debian/Ubuntu). It draws with OpenGL by default; set
`SNMP_BROWSER_RENDERER=wgpu` to use the wgpu renderer (Vulkan/DirectX 12/Metal) instead.

## Trying it without hardware

Both tools include a demo agent with a system group and a two-row `ifTable`:

```sh
snmptool agent --bind 127.0.0.1:1161          # read community public, write community private
snmptool walk 127.0.0.1:1161 system
```

In the browser, use **Tools → Start demo agent**, which also points the agent settings at it.

## MIBs

`SNMPv2-SMI`, `SNMPv2-TC`, `SNMPv2-MIB` and `IF-MIB` (condensed) are built in. Load more with
`-M <dir>` / `-m <file>` on the CLI, by passing files or folders to `snmp-browser`, from the
**MIBs** menu in the browser (native file and folder dialogs, a path box, or drag and drop onto the
window), or with the `MIBDIRS` environment variable (`;` separated, and also `:` on Linux and macOS;
on Windows `:` is left alone so drive letters such as `C:\mibs` work).
The net-snmp MIB directory (`/usr/share/snmp/mibs`) works well. The parser handles SMIv1 and
SMIv2 modules, textual conventions, display hints and enumerations.

## snmptool

```text
snmptool get      <agent> <oid>...                 GET
snmptool getnext  <agent> <oid>...                 GETNEXT
snmptool getbulk  <agent> [-N n] [-R n] <oid>...   GETBULK (v2c)
snmptool walk     <agent> [oid]                    walk a subtree (default mib-2)
snmptool table    <agent> <table>                  walk a table and print rows and columns
snmptool set      <agent> <oid> <type> <value>...  SET (type: i u c C t a o s x d n, or = for "from MIB")
snmptool listen   [--bind 0.0.0.0:162]             receive traps and informs (informs are acknowledged)
snmptool trap     <receiver> <trap-oid> [oid type value]... [--inform] [-v 1]
snmptool translate | info | tree | search | modules   MIB lookups
snmptool agent    [--bind 127.0.0.1:1161]          demo agent
```

Agent options: `-v 1|2c` (default 2c), `-c <community>` (default public), `-t <seconds>`, `-r <retries>`.
Global options: `-M <mib dir>`, `-m <mib file>`, `-n` numeric OIDs, `--json` for JSON lines output.

Examples:

```sh
snmptool get 192.0.2.10 sysDescr.0 sysUpTime.0
snmptool table -c public 192.0.2.10 ifXTable
snmptool set -c private 192.0.2.10 ifAdminStatus.3 = down sysLocation.0 s "Rack 4"
snmptool -M /usr/share/snmp/mibs info ifOperStatus
sudo snmptool listen                       # or: snmptool listen --bind 0.0.0.0:1162
snmptool trap 127.0.0.1:1162 linkDown ifIndex.2 i 2 --inform
```

Port 162 is privileged on Linux and macOS. Run the listener as root, grant the binary
`CAP_NET_BIND_SERVICE` (`sudo setcap cap_net_bind_service=+ep target/release/snmptool`), or
listen on a high port.

## Library example

```rust
use snmpkit::{Client, ClientConfig, MibTree};

#[tokio::main]
async fn main() -> snmpkit::Result<()> {
    let mibs = MibTree::with_builtin();
    let client = Client::connect("192.0.2.10", ClientConfig::default()).await?;
    for vb in client.walk(&mibs.resolve("system").unwrap()).await? {
        println!("{} = {}", mibs.name_of(&vb.oid, true), mibs.format_value(&vb.oid, &vb.value));
    }
    Ok(())
}
```

## Design notes and roadmap

* SNMP v1 and v2c are implemented. The PDU layer (`snmpkit::pdu::Pdu`) is independent of the
  message wrapper, so SNMPv3 (USM authentication and privacy, engine discovery) can be added as
  another message type without changing the client API much. That is the main item on the roadmap.
* IPv4 and IPv6 agents are supported; v1 trap agent addresses are IPv4 as the protocol requires.

![Trap viewer](docs/browser-traps.png)

## Licence

MIT. See [LICENSE](LICENSE).
