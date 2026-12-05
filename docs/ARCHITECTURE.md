# Architecture

MultiGate VPN is a Cargo workspace with two Rust binaries and a static web UI.

```
multigate-vpn/
├── src-tauri/            the app (Tauri 2): menu bar, window, connection manager
│   └── src/
│       ├── main.rs       tray menu, window, Tauri commands, helper installer
│       ├── vpn.rs        one supervised tunnel process per profile, log parsing, state
│       ├── routes.rs     reads the routing table, finds overlapping networks
│       └── profiles.rs   profile store (JSON), Keychain, FortiClient import
├── helper/               multigate-helper: the only code that runs as root
├── ui/                   window UI (plain HTML/CSS/JS, no build step)
└── tools/icons.swift     draws the app and menu bar icons from SF Symbols
```

## Components

### The app (`multigate-vpn`)
- Runs as a menu bar app with no Dock icon. Closing the window hides it, and only **Quit** exits. Quitting first disconnects every tunnel.
- Profiles are kept in `~/Library/Application Support/com.hzkucuk.multigatevpn/profiles.json`. Passwords are **not** stored there; they live in the macOS Keychain under the service `MultiGate VPN`.
- For each connection the app runs `sudo -n multigate-helper connect …`, writes the password to the helper's stdin, and reads the merged output line by line:

  | Log line | Meaning |
  |---|---|
  | `Tunnel is up and running.` | connected |
  | `Interface pppN is UP.` | the interface that belongs to this profile |
  | `Got addresses: [a.b.c.d] …` | tunnel IP |
  | `--trusted-cert <sha256>` | unknown certificate; ask the user |
  | `ERROR: …` / `MULTIGATE-ERROR: …` | the first meaningful error is shown |

- After a tunnel comes up, and whenever one goes down, `routes.rs` parses `netstat -rn -f inet`. It groups the routes by `ppp` interface and checks them against each other and against directly connected LAN routes. It reports overlapping subnets and full tunnels (`0/0`, `0/1`).
- At startup, `multigate-helper status` lists tunnels that are still running from an earlier session, and the app shows them as connected.

### The helper (`multigate-helper`)
A small Rust binary installed at `/usr/local/libexec/multigate-helper`, owned by root. A single sudoers rule lets the logged-in user run it without a password. It has four subcommands: `version`, `status`, `connect`, `disconnect`. See [SECURITY.md](SECURITY.md) for how it validates its input.

### The tunnel engine (`openfortivpn`)
[openfortivpn](https://github.com/adrienverge/openfortivpn) implements the Fortinet SSL VPN protocol: PPP over TLS, then `pppd` brings up a `pppN` interface. Each profile gets its own openfortivpn process, so tunnels are fully independent. They are always started with `set-dns = 0` and `pppd-use-peerdns = 0`, so that two tunnels never fight over the system resolver.

## Adding other VPN protocols

Today the connection manager is specific to openfortivpn: it builds the helper arguments and parses openfortivpn's log. The [roadmap](ROADMAP.md) turns this into a **backend** abstraction:

```rust
trait Backend {
    fn kind(&self) -> &'static str;                 // "fortinet-ssl", "openconnect", "openvpn", "wireguard"
    fn helper_args(&self, p: &Profile) -> Vec<String>;
    fn parse_line(&self, line: &str) -> Option<Event>; // Up, Iface(..), Ip(..), Cert(..), Error(..)
}
```

The helper would get one validated `connect-<kind>` subcommand per backend. Route analysis and the UI already work on interfaces and subnets, not on protocol details, so they carry over unchanged. Only the interface prefix differs: `ppp` for openfortivpn, `utun` for OpenConnect, OpenVPN and WireGuard.
